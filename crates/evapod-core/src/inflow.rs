//! What visitors send, on its way to an origin. An origin can be slower than its visitors, and then
//! data waits here. It is counted, so that all of it together stays below a limit.
//!
//! Data waits in two places. In front of TLS it is the window of the visitor's stream. Behind TLS,
//! HTTP/2 has a window of its own, which fills even while the stream is read. For both, a task takes
//! what arrives and hands it on, and notices when nobody wants it.

use std::{
    io,
    net::IpAddr,
    pin::{Pin, pin},
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::{Buf, Bytes};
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
    splice::CHUNK,
    transport::RecvStream,
};

/// What one HTTP/2 connection may have sent and not seen taken, over all its requests.
pub const H2_WINDOW: u32 = 1 << 20;
/// An origin that takes the next piece within this time keeps up. Without it, every fast upload
/// would count as waiting between two pieces.
const KEEPS_UP: Duration = Duration::from_millis(20);

/// The most that can wait for one visitor: both windows, and a piece in each hand.
pub fn most_per_visitor(stream_window: u32) -> u64 {
    u64::from(stream_window) + u64::from(H2_WINDOW) + 4 * CHUNK as u64
}

/// One visitor connection. However many of its uploads wait, it takes one place in the room.
#[derive(Debug)]
pub struct Visitor {
    address: IpAddr,
    room: Arc<WaitingRoom>,
    /// Another visitor needed the memory.
    pushed_out: CancellationToken,
    left: CancellationToken,
    waiting: Mutex<Uploads>,
}

#[derive(Debug, Default)]
struct Uploads {
    number: usize,
    place: Option<Waiter>,
}

/// One upload that waits, until it is dropped.
struct Waits<'a>(&'a Visitor);

impl Visitor {
    pub fn new(address: IpAddr, room: Arc<WaitingRoom>) -> Arc<Self> {
        Arc::new(Self {
            address,
            room,
            pushed_out: CancellationToken::new(),
            left: CancellationToken::new(),
            waiting: Mutex::default(),
        })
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

    fn waits(&self) -> Waits<'_> {
        let mut waiting = self.waiting.lock().expect("no panic while counting");
        waiting.number += 1;
        if waiting.place.is_none() {
            let place = self.room.enter(self.address, self.pushed_out.clone());
            waiting.place = Some(place);
        }
        Waits(self)
    }

    /// Hands `item` on. An error means that nobody will take it any more.
    async fn hand_on<T>(&self, to: &mpsc::Sender<T>, item: T) -> Result<(), ()> {
        let mut free = pin!(to.reserve());
        let free = match timeout(KEEPS_UP, free.as_mut()).await {
            Ok(free) => free,
            Err(_) => {
                let _waits = self.waits();
                free.await
            }
        };
        free.map_err(drop)?.send(item);
        Ok(())
    }
}

impl Drop for Waits<'_> {
    fn drop(&mut self) {
        let mut waiting = self.0.waiting.lock().expect("no panic while counting");
        waiting.number -= 1;
        if waiting.number == 0 {
            waiting.place = None;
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
                    handed_on = visitor.hand_on(&sender, read) => {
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

/// The body of one HTTP/2 request.
#[derive(Debug)]
pub struct Upload {
    frames: mpsc::Receiver<Result<Frame<Bytes>, hyper::Error>>,
    /// Decides how the request to the origin is framed, so it must be the one of the real body.
    size: SizeHint,
}

impl Upload {
    pub fn new(visitor: Arc<Visitor>, mut body: Incoming) -> Self {
        let size = body.size_hint();
        let (sender, frames) = mpsc::channel(1);
        tokio::spawn(async move {
            loop {
                let frame = tokio::select! {
                    frame = body.frame() => frame,
                    () = sender.closed() => return,
                };
                let Some(frame) = frame else { return };
                let last = frame.is_err();
                if visitor.hand_on(&sender, frame).await.is_err() || last {
                    return;
                }
            }
        });
        Self { frames, size }
    }
}

impl Body for Upload {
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
    use futures_util::FutureExt;

    use super::*;

    fn visitor(n: u8, room: &Arc<WaitingRoom>) -> Arc<Visitor> {
        Visitor::new(IpAddr::from([192, 0, 2, n]), room.clone())
    }

    #[test]
    fn a_visitor_takes_one_place_for_all_its_uploads() {
        let room = WaitingRoom::new(2, 1);
        let (a, b, c) = (visitor(1, &room), visitor(2, &room), visitor(3, &room));
        let uploads = [a.waits(), a.waits(), a.waits()];
        let _b = b.waits();
        assert!(a.cut().now_or_never().is_none());
        assert!(b.cut().now_or_never().is_none());
        // The last one gives the place back.
        drop(uploads);
        let _c = c.waits();
        assert!(b.cut().now_or_never().is_none());
        let _a = a.waits();
        assert!(b.cut().now_or_never().is_some());
        assert!(c.cut().now_or_never().is_none());
    }

    #[tokio::test]
    async fn only_what_nobody_takes_counts_as_waiting() {
        let room = WaitingRoom::new(1, 1);
        let (a, b) = (visitor(1, &room), visitor(2, &room));
        let _b = b.waits();
        let (sender, mut receiver) = mpsc::channel(1);
        let taker = async {
            for _ in 0..100 {
                receiver.recv().await.unwrap();
            }
        };
        let giver = async {
            for n in 0..100 {
                a.hand_on(&sender, n).await.unwrap();
            }
        };
        tokio::join!(taker, giver);
        assert!(b.cut().now_or_never().is_none(), "a kept up");
        a.hand_on(&sender, 0).await.unwrap();
        let stuck = timeout(KEEPS_UP * 10, a.hand_on(&sender, 0));
        assert!(stuck.await.is_err());
        assert!(b.cut().now_or_never().is_some());
    }
}
