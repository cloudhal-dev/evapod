//! What passes through an agent, in both directions. An origin can be slower than its visitors and a
//! visitor slower than its origin, and then data waits here. It is counted, so that all of it together
//! stays below a limit.
//!
//! What a visitor sends waits in two places. In front of TLS it is the window of the visitor's stream.
//! Behind TLS, HTTP/2 has a window of its own, which fills even while the stream is read. And every
//! request has a connection to its origin, with buffers in the kernel. For each of these, a task takes
//! what arrives and hands it on, and notices when nobody wants it.

use std::{
    io,
    net::IpAddr,
    pin::{Pin, pin},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::{Buf, Bytes};
use futures_util::FutureExt;
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use tokio::{
    io::{AsyncRead, ReadBuf},
    sync::mpsc,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use crate::{
    limits::{Waiter, WaitingRoom},
    splice::{CHUNK, KEEPS_UP},
    transport::RecvStream,
};

/// What one HTTP/2 connection may have sent and not seen taken, over all its requests.
pub const H2_WINDOW: u32 = 1 << 20;
/// The size of each buffer of a connection to an origin. Left alone, Linux lets them grow to several
/// megabytes, and one HTTP/2 visitor can make the agent open hundreds of these connections. Origins
/// are near, so this is enough: at 1 ms it allows 160 MB/s.
pub const ORIGIN_BUFFER: u32 = 128 * 1024;
/// Linux doubles the size that a program asks for, for its own bookkeeping.
const IN_THE_KERNEL: u64 = 2 * ORIGIN_BUFFER as u64;
/// The most that the HTTP client reads from an origin at once. Smaller pieces make HTTP/2 slower.
pub const ORIGIN_CHUNK: usize = 2 * CHUNK;
/// The most that waits for one answer besides the kernel's buffer: a piece on its way to the visitor
/// and one with the HTTP client.
const ANSWER: u64 = 2 * ORIGIN_CHUNK as u64;

/// The most that can wait of what one visitor sends: both windows, and a piece in each hand.
fn most_per_visitor(stream_window: u32) -> u64 {
    u64::from(stream_window) + u64::from(H2_WINDOW) + 4 * CHUNK as u64
}

/// What a room must have for one upload to be able to wait. Over HTTP/2 it can count twice, once as a request
/// and once as the stream that it came on. With less, a visitor would push itself out.
pub fn least_room(stream_window: u32) -> u64 {
    most_per_visitor(stream_window) + 2 * IN_THE_KERNEL
}

/// How long a request that came through `cloudflared` may wait without anything moving. The gateway of
/// evapod has a setting for this, and cuts its visitors itself.
const PATIENCE: Duration = Duration::from_secs(30 * 60);

/// Answers of evapod itself, such as 404, that one visitor may leave unread. Each costs some kilobytes. They are
/// so short that a visitor who reads at all never has many of them.
const MAX_REFUSALS: usize = 32;

/// One visitor connection, or one request that `cloudflared` passes on.
#[derive(Debug)]
pub struct Visitor {
    address: IpAddr,
    /// `http` or `https`, as the visitor sees it.
    scheme: &'static str,
    /// Whether nobody counts the visitor's bytes before they are part of a request.
    is_request: bool,
    room: Arc<WaitingRoom>,
    windows: u64,
    /// Another visitor needed the memory.
    pushed_out: CancellationToken,
    left: CancellationToken,
    uploads: Mutex<Uploads>,
    refusals: AtomicUsize,
}

/// Counts an answer of evapod itself until it is sent.
pub struct Refusal(Arc<Visitor>);

impl Drop for Refusal {
    fn drop(&mut self) {
        self.0.refusals.fetch_sub(1, Ordering::Relaxed);
    }
}

/// All uploads of a visitor share the windows, so these count once.
#[derive(Debug, Default)]
struct Uploads {
    waiting: usize,
    windows: Option<Waiter>,
}

/// One upload that waits, until it is dropped.
struct UploadWaits {
    visitor: Arc<Visitor>,
    _connection: Waiter,
}

impl Visitor {
    pub fn new(address: IpAddr, room: Arc<WaitingRoom>, stream_window: u32) -> Arc<Self> {
        Arc::new(Self {
            address,
            scheme: "https",
            is_request: false,
            room,
            windows: most_per_visitor(stream_window),
            pushed_out: CancellationToken::new(),
            left: CancellationToken::new(),
            uploads: Mutex::default(),
            refusals: AtomicUsize::new(0),
        })
    }

    /// One request on a connection of `cloudflared`. When `out` is cancelled, that connection must end.
    pub fn of_request(
        address: IpAddr,
        scheme: &'static str,
        room: Arc<WaitingRoom>,
        out: CancellationToken,
    ) -> Arc<Self> {
        Arc::new(Self {
            address,
            scheme,
            is_request: true,
            room,
            // What came from `cloudflared` and was not read, and a piece in each hand.
            windows: IN_THE_KERNEL + ANSWER,
            left: out.clone(),
            pushed_out: out,
            uploads: Mutex::default(),
            refusals: AtomicUsize::new(0),
        })
    }

    pub fn scheme(&self) -> &'static str {
        self.scheme
    }

    pub fn is_request(&self) -> bool {
        self.is_request
    }

    pub fn address(&self) -> IpAddr {
        self.address
    }

    /// Returns when this visitor cannot be served any longer, and says why. Whoever serves it must
    /// then drop everything that belongs to it.
    pub async fn cut(&self) -> &'static str {
        tokio::select! {
            () = self.pushed_out.cancelled() => "the memory for waiting data is full",
            () = self.left.cancelled() => "the visitor has left",
        }
    }

    /// To keep together with an answer of evapod itself. No limit on requests counts these, and a visitor
    /// who takes none of them would let them pile up. So one with too many is cut off.
    pub fn refused(self: &Arc<Self>) -> Refusal {
        if self.refusals.fetch_add(1, Ordering::Relaxed) >= MAX_REFUSALS {
            self.left.cancel();
        }
        Refusal(self.clone())
    }

    fn waits(&self, bytes: u64) -> Waiter {
        self.room
            .enter(self.address, bytes, self.pushed_out.clone())
    }

    /// `size` is the size of the whole upload, if it is known.
    fn upload_waits(self: &Arc<Self>, size: Option<u64>) -> UploadWaits {
        let mut uploads = self.uploads.lock().expect("no panic while counting");
        uploads.waiting += 1;
        if uploads.windows.is_none() {
            uploads.windows = Some(self.waits(self.windows));
        }
        UploadWaits {
            visitor: self.clone(),
            _connection: self.waits(size.unwrap_or(u64::MAX).min(IN_THE_KERNEL)),
        }
    }

    /// `size` is the size of the whole answer, if it is known.
    fn answer_waits(&self, size: Option<u64>) -> Waiter {
        self.waits(size.unwrap_or(u64::MAX).min(IN_THE_KERNEL + ANSWER))
    }
}

/// Hands `item` on and returns when it has been taken. An error means that nobody will take it any more.
async fn hand_on<T, W>(to: &mpsc::Sender<T>, item: T, waits: impl FnOnce() -> W) -> Result<(), ()> {
    to.send(item).await.map_err(drop)?;
    taken(to, waits).await
}

/// Returns when nothing is left in the channel, which has one place. If that takes a while, it counts
/// as waiting.
async fn taken<T, W>(to: &mpsc::Sender<T>, waits: impl FnOnce() -> W) -> Result<(), ()> {
    let mut free = pin!(to.reserve());
    let free = match timeout(KEEPS_UP, free.as_mut()).await {
        Ok(free) => free,
        Err(_) => {
            let _waits = waits();
            free.await
        }
    };
    free.map(drop).map_err(drop)
}

impl Drop for UploadWaits {
    fn drop(&mut self) {
        let mut uploads = self
            .visitor
            .uploads
            .lock()
            .expect("no panic while counting");
        uploads.waiting -= 1;
        if uploads.waiting == 0 {
            uploads.windows = None;
        }
    }
}

/// The bytes of a visitor's stream.
#[derive(Debug)]
pub struct Reader {
    chunks: mpsc::Receiver<io::Result<Bytes>>,
    chunk: Bytes,
}

impl Reader {
    /// `gone` returns when the visitor has left. The gateway then cuts both directions, and the other
    /// one shows it also while data waits in this one.
    pub fn new(
        visitor: Arc<Visitor>,
        mut recv: RecvStream,
        gone: impl Future<Output = ()> + Send + 'static,
    ) -> Self {
        let (sender, chunks) = mpsc::channel(1);
        tokio::spawn(async move {
            let mut gone = pin!(gone);
            loop {
                let read = tokio::select! {
                    read = recv.read_chunk(CHUNK) => read,
                    // Dropping the stream tells the visitor's side to send no more.
                    () = sender.closed() => return,
                };
                let Some(read) = read.map_err(io::Error::other).transpose() else {
                    return;
                };
                let last = read.is_err();
                tokio::select! {
                    handed_on = hand_on(&sender, read, || visitor.upload_waits(None)) => {
                        if handed_on.is_err() || last {
                            return;
                        }
                    }
                    // The one who should take the data may itself be stuck, and would not notice.
                    () = &mut gone, if !last => return visitor.left.cancel(),
                }
            }
        });
        Self {
            chunks,
            chunk: Bytes::new(),
        }
    }
}

impl AsyncRead for Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while self.chunk.is_empty() {
            match ready!(self.chunks.poll_recv(context)) {
                Some(chunk) => self.chunk = chunk?,
                None => return Poll::Ready(Ok(())),
            }
        }
        let length = self.chunk.len().min(buffer.remaining());
        buffer.put_slice(&self.chunk[..length]);
        self.chunk.advance(length);
        Poll::Ready(Ok(()))
    }
}

/// The body of a request or an answer, read by a task of its own.
#[derive(Debug)]
pub struct Passing {
    frames: mpsc::Receiver<Result<Frame<Bytes>, hyper::Error>>,
    /// Decides how the message is framed on its way on, so it must be the one of the real body.
    size: SizeHint,
}

impl Passing {
    /// The body of a request.
    pub fn upload(visitor: Arc<Visitor>, body: Incoming) -> Self {
        let size = body.size_hint().upper();
        Self::new(visitor.clone(), body, (), move || {
            visitor.upload_waits(size)
        })
    }

    /// The body of an answer. `connection` is dropped with it.
    pub fn answer(visitor: Arc<Visitor>, body: Incoming, connection: impl Send + 'static) -> Self {
        let size = body.size_hint().upper();
        Self::new(visitor.clone(), body, connection, move || {
            visitor.answer_waits(size)
        })
    }

    fn new<W: Send>(
        visitor: Arc<Visitor>,
        mut body: Incoming,
        connection: impl Send + 'static,
        waits: impl Fn() -> W + Send + Sync + 'static,
    ) -> Self {
        let size = body.size_hint();
        let (sender, frames) = mpsc::channel(1);
        // Usually the start has come with the head. Then both also leave together, in one packet.
        let mut last = false;
        if let Some(Some(first)) = body.frame().now_or_never() {
            last = first.is_err();
            sender.try_send(first).expect("the channel is empty");
        }
        tokio::spawn(async move {
            let _connection = connection;
            loop {
                let taken = taken(&sender, &waits);
                let taken = match visitor.is_request {
                    false => taken.await,
                    true => match timeout(PATIENCE, taken).await {
                        Ok(taken) => taken,
                        Err(_) => return visitor.left.cancel(),
                    },
                };
                if taken.is_err() || last {
                    return;
                }
                let next = tokio::select! {
                    next = body.frame() => next,
                    () = sender.closed() => return,
                };
                let Some(next) = next else { return };
                last = next.is_err();
                if sender.send(next).await.is_err() {
                    return;
                }
            }
        });
        Self { frames, size }
    }
}

impl Body for Passing {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let frame = ready!(self.frames.poll_recv(context));
        if let Some(Ok(frame)) = &frame
            && let Some(data) = frame.data_ref()
            && let Some(left) = self.size.exact()
        {
            self.size = SizeHint::with_exact(left.saturating_sub(data.len() as u64));
        }
        Poll::Ready(frame)
    }

    fn size_hint(&self) -> SizeHint {
        self.size
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn visitor(n: u8, room: &Arc<WaitingRoom>) -> Arc<Visitor> {
        Visitor::new(IpAddr::from([192, 0, 2, n]), room.clone(), 0)
    }

    fn is_cut(visitor: &Visitor) -> bool {
        visitor.cut().now_or_never().is_some()
    }

    #[test]
    fn the_windows_count_once_for_all_uploads_of_a_visitor() {
        let room = WaitingRoom::new(2 * (most_per_visitor(0) + 3 * IN_THE_KERNEL));
        let (a, b, c) = (visitor(1, &room), visitor(2, &room), visitor(3, &room));
        let uploads = [None; 3].map(|size| a.upload_waits(size));
        let _b = [None; 3].map(|size| b.upload_waits(size));
        assert!(!is_cut(&a) && !is_cut(&b));
        // The last one gives the place of the windows back.
        drop(uploads);
        let _c = [None; 3].map(|size| c.upload_waits(size));
        assert!(!is_cut(&b));
        let _a = a.upload_waits(None);
        assert!(is_cut(&b));
        assert!(!is_cut(&c));
    }

    #[test]
    fn small_answers_count_with_their_size() {
        let room = WaitingRoom::new(IN_THE_KERNEL + ANSWER);
        let a = visitor(1, &room);
        let _small = [Some(1000); 100].map(|size| a.answer_waits(size));
        assert!(!is_cut(&a));
        let _large = a.answer_waits(None);
        assert!(
            is_cut(&a),
            "one visitor alone cannot have more than the room"
        );
    }

    /// Over HTTP/2 the request waits and the stream that it came on, too.
    #[test]
    fn the_least_room_is_enough_for_one_upload() {
        let room = WaitingRoom::new(least_room(0));
        let (a, b) = (visitor(1, &room), visitor(2, &room));
        let _stream = a.upload_waits(None);
        let _request = a.upload_waits(None);
        assert!(!is_cut(&a), "nobody else needed the memory");
        let _b = b.upload_waits(None);
        assert!(is_cut(&a) && !is_cut(&b));
    }

    /// The clock stands still while somebody works, so a slow machine keeps up as well.
    #[tokio::test(start_paused = true)]
    async fn only_what_nobody_takes_counts_as_waiting() {
        let room = WaitingRoom::new(least_room(0));
        let (a, b) = (visitor(1, &room), visitor(2, &room));
        let _b = b.upload_waits(None);
        let waits = || a.upload_waits(None);
        let (sender, mut receiver) = mpsc::channel(1);
        let taker = async {
            for _ in 0..100 {
                receiver.recv().await.unwrap();
            }
        };
        let giver = async {
            for n in 0..100 {
                hand_on(&sender, n, waits).await.unwrap();
            }
        };
        tokio::join!(taker, giver);
        assert!(!is_cut(&b), "a kept up");
        // Also the last piece counts, although the task would have no other one to hand on.
        let stuck = timeout(KEEPS_UP * 10, hand_on(&sender, 0, waits));
        assert!(stuck.await.is_err());
        assert!(is_cut(&b));
    }
}
