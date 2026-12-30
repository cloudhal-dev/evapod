//! How an agent stops without cutting anybody off (RFC 0001, section 14): what is still under way, for each
//! visitor connection and for all of them together.

use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use tokio::{
    io::{self, AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
    time::{Instant, timeout, timeout_at},
};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

/// How long a visitor may stay without a request. Browsers connect again when they need to.
pub const IDLE: Duration = Duration::from_secs(120);
/// After that, how long the connection may take to end by itself.
pub const GOODBYE: Duration = Duration::from_secs(5);
/// How long after its TLS handshake a visitor may still send its first request to an agent that leaves.
/// Browsers do not always try again when a new connection closes without an answer.
const FIRST_REQUEST: Duration = Duration::from_secs(5);

/// Whether an agent leaves, and what it has to finish before. Clones are about the same agent.
#[derive(Debug, Clone, Default)]
pub struct Leaving(Arc<Shared>);

#[derive(Debug, Default)]
struct Shared {
    begun: CancellationToken,
    under_way: watch::Sender<UnderWay>,
}

/// What an agent that ends now would cut.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnderWay {
    /// Connections that are worth waiting for. Some of them have no request.
    pub visitors: usize,
    pub requests: usize,
    /// Connections whose end the gateway has not confirmed.
    pub unconfirmed: usize,
}

impl Leaving {
    pub fn begin(&self) {
        self.0.begun.cancel();
    }

    pub fn has_begun(&self) -> bool {
        self.0.begun.is_cancelled()
    }

    /// Returns when the agent begins to leave.
    pub async fn begun(&self) {
        self.0.begun.cancelled().await;
    }

    pub fn under_way(&self) -> UnderWay {
        *self.0.under_way.borrow()
    }

    /// Returns when nothing is left that is worth waiting for.
    pub async fn finished(&self) {
        let mut under_way = self.0.under_way.subscribe();
        // The sender lives as long as `self`.
        let _ = under_way.wait_for(|now| now.visitors == 0).await;
    }

    /// For a new visitor connection.
    pub fn arrives(&self) -> Arc<Stay> {
        let stay = Stay {
            leaving: self.clone(),
            is_late: self.has_begun(),
            now: watch::Sender::new(Now::default()),
            moved: Mutex::new(Instant::now()),
            end_of_streams: CancellationToken::new(),
        };
        self.count(UnderWay::default(), stay.now.borrow().counts());
        Arc::new(stay)
    }

    fn count(&self, before: UnderWay, after: UnderWay) {
        if before == after {
            return;
        }
        self.0.under_way.send_if_modified(|all| {
            all.visitors = all.visitors + after.visitors - before.visitors;
            all.requests = all.requests + after.requests - before.requests;
            all.unconfirmed = all.unconfirmed + after.unconfirmed - before.unconfirmed;
            all.visitors == 0
        });
    }
}

/// One visitor connection, from its arrival until the gateway has confirmed its last byte.
#[derive(Debug)]
pub struct Stay {
    leaving: Leaving,
    /// It came when the agent was leaving already. So the gateway has no other agent for it, and it would only
    /// come back again and again.
    is_late: bool,
    now: watch::Sender<Now>,
    /// When a piece of an answer was written the last time.
    moved: Mutex<Instant>,
    /// Ends the streams of events.
    end_of_streams: CancellationToken,
}

#[derive(Debug, Clone, Copy, Default)]
struct Now {
    has_asked: bool,
    /// Requests that we or the origin are still busy with.
    open: usize,
    /// Requests whose answer has not been written to its end. The end can wait for the visitor.
    requests: usize,
    /// Streams of events. They have no end to wait for.
    streams: usize,
    /// The connection takes no more bytes at the moment.
    is_stuck: bool,
    is_unconfirmed: bool,
    /// It is a WebSocket now.
    is_switched: bool,
    is_let_go: bool,
}

impl Now {
    fn is_written(&self) -> bool {
        self.requests == 0 && !self.is_stuck
    }

    fn counts(&self) -> UnderWay {
        if self.is_let_go {
            return UnderWay::default();
        }
        UnderWay {
            visitors: 1,
            // What is stuck is the end of an answer.
            requests: self.requests.max((self.has_asked && self.is_stuck).into()),
            unconfirmed: self.is_unconfirmed.into(),
        }
    }
}

impl Stay {
    fn change(&self, change: impl FnOnce(&mut Now)) {
        self.now.send_if_modified(|now| {
            // Whoever waits is the task that serves the connection. It is not woken for every write.
            let seen = |now: &Now| {
                (
                    now.has_asked,
                    now.is_written(),
                    now.open == 0,
                    now.streams == 0,
                )
            };
            let (before, seen_before) = (now.counts(), seen(now));
            change(now);
            self.leaving.count(before, now.counts());
            seen(now) != seen_before
        });
    }

    async fn until(&self, wanted: impl FnMut(&Now) -> bool) {
        // The sender lives as long as `self`.
        let _ = self.now.subscribe().wait_for(wanted).await;
    }

    /// Whether nothing is under way that this connection may still take time for. The end of an answer waits here
    /// uncounted, so a visitor who does not read it may keep it only as long as the agent waits when it leaves.
    fn is_quiet(&self, now: &Now) -> bool {
        now.open == 0 && (now.is_written() || !self.leaving.has_begun())
    }

    /// Returns when there has been no request for a while, and nothing of an answer has moved either. The end of
    /// an answer can wait for a slow visitor long after the origin has sent it.
    pub async fn idle(&self) {
        let nothing = |now: &Now| now.open == 0 && now.streams == 0;
        let moved = || *self.moved.lock().expect("no panic while held");
        loop {
            self.until(nothing).await;
            let mut quiet_since = Instant::now();
            while timeout_at(quiet_since + IDLE, self.until(|now| !nothing(now)))
                .await
                .is_err()
            {
                if moved() <= quiet_since {
                    return;
                }
                quiet_since = moved();
            }
        }
    }

    /// Returns when the agent leaves and it is time to say goodbye. `since` is when the visitor could send its
    /// first request.
    pub async fn sent_away(&self, since: Instant) {
        self.leaving.begun().await;
        let _ = timeout_at(since + FIRST_REQUEST, self.until(|now| now.has_asked)).await;
    }

    /// To wait for the end of a connection after the goodbye. Returns when it has had its time and nothing is
    /// under way. A request that crossed the goodbye is finished first.
    pub async fn said_goodbye(&self) {
        loop {
            self.until(|now| self.is_quiet(now)).await;
            if !self.stays() {
                self.end_of_streams.cancel();
            }
            let next = self.until(|now| !self.is_quiet(now));
            // Asked again at the end, because the agent may have begun to leave.
            if timeout(GOODBYE, next).await.is_err() && self.is_quiet(&self.now.borrow()) {
                return;
            }
        }
    }

    /// Whether its WebSockets and streams of events go on until the agent ends.
    fn stays(&self) -> bool {
        self.is_late && self.leaving.has_begun()
    }

    /// Returns when a WebSocket has to end because the agent leaves.
    pub async fn socket_ends(&self) {
        match self.is_late {
            true => std::future::pending().await,
            false => self.leaving.begun().await,
        }
    }

    /// After [`Stay::said_goodbye`]: whether only streams of events are left that go on. Nobody waits for this
    /// connection any more then.
    pub fn is_let_go(&self) -> bool {
        let goes_on = self.stays() && self.now.borrow().streams > 0;
        if goes_on {
            self.change(|now| now.is_let_go = true);
        }
        goes_on
    }

    /// The connection becomes a WebSocket with this answer.
    pub fn switches(&self) {
        self.change(|now| now.is_switched = true);
    }

    /// `confirmed` returns when the gateway has everything. A WebSocket is not waited for.
    pub async fn ends(&self, confirmed: impl Future<Output = ()>) {
        if self.now.borrow().is_switched {
            self.change(|now| now.is_let_go = true);
            return;
        }
        self.change(|now| now.is_unconfirmed = true);
        confirmed.await;
    }

    /// A request begins. The first is for whoever answers it, and the second for its [`Answer`].
    pub fn asks(self: &Arc<Self>) -> (Request, Unwritten) {
        self.change(|now| {
            now.has_asked = true;
            now.open += 1;
            now.requests += 1;
        });
        let (stay, is_stream) = (self.clone(), false);
        let unwritten = Unwritten {
            stay: self.clone(),
            is_stream,
        };
        (Request { stay, is_stream }, unwritten)
    }
}

impl Drop for Stay {
    fn drop(&mut self) {
        let now = self.now.borrow().counts();
        self.leaving.count(now, UnderWay::default());
    }
}

/// One request, until its answer is there or its origin has sent all of it. What waits for the visitor then keeps
/// the connection only as long as it moves.
#[derive(Debug)]
pub struct Request {
    stay: Arc<Stay>,
    is_stream: bool,
}

impl Request {
    pub fn stay(&self) -> &Arc<Stay> {
        &self.stay
    }

    /// The answer is a stream of events.
    pub fn becomes_stream(&mut self) {
        if !std::mem::replace(&mut self.is_stream, true) {
            self.stay.change(|now| {
                now.open -= 1;
                now.streams += 1;
            });
        }
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        self.stay.change(|now| match self.is_stream {
            true => now.streams -= 1,
            false => now.open -= 1,
        });
    }
}

/// The same request, until its answer is written.
#[derive(Debug)]
pub struct Unwritten {
    stay: Arc<Stay>,
    is_stream: bool,
}

impl Unwritten {
    /// The answer is a stream of events.
    pub fn becomes_stream(&mut self) {
        if !std::mem::replace(&mut self.is_stream, true) {
            self.stay.change(|now| now.requests -= 1);
        }
    }
}

impl Drop for Unwritten {
    fn drop(&mut self) {
        if !self.is_stream {
            self.stay.change(|now| now.requests -= 1);
        }
    }
}

/// The body of an answer. Each piece of it belongs to its request until it is written: with HTTP/2 the server
/// takes a piece before the visitor has room for it.
pub struct Answer<B> {
    body: B,
    unwritten: Arc<Unwritten>,
    end: Option<Pin<Box<WaitForCancellationFutureOwned>>>,
    has_ended: bool,
}

impl<B> Answer<B> {
    pub fn new(body: B, unwritten: Unwritten) -> Self {
        let end = unwritten.stay.end_of_streams.clone();
        let end = unwritten.is_stream.then(|| Box::pin(end.cancelled_owned()));
        Self {
            body,
            unwritten: Arc::new(unwritten),
            end,
            has_ended: false,
        }
    }
}

impl<B: Body<Data = Bytes> + Unpin> Body for Answer<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        if self.has_ended {
            return Poll::Ready(None);
        }
        if let Some(end) = &mut self.end
            && end.as_mut().poll(context).is_ready()
        {
            self.has_ended = true;
            return Poll::Ready(None);
        }
        let unwritten = self.unwritten.clone();
        let frame = Pin::new(&mut self.body).poll_frame(context);
        let hold = |bytes| Bytes::from_owner(Piece(bytes, unwritten));
        frame.map(|frame| frame.map(|frame| frame.map(|frame| frame.map_data(hold))))
    }

    fn is_end_stream(&self) -> bool {
        self.has_ended || self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// Whoever drops it has written the bytes.
struct Piece(Bytes, Arc<Unwritten>);

impl Drop for Piece {
    fn drop(&mut self) {
        *self.1.stay.moved.lock().expect("no panic while held") = Instant::now();
    }
}

impl AsRef<[u8]> for Piece {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// A visitor connection that says when it takes no more bytes. What waits in front of it is a part of an answer.
#[derive(Debug)]
pub struct Watched<IO> {
    io: IO,
    stay: Arc<Stay>,
    is_stuck: bool,
}

impl<IO> Watched<IO> {
    pub fn new(io: IO, stay: Arc<Stay>) -> Self {
        Self {
            io,
            stay,
            is_stuck: false,
        }
    }

    fn note<T>(&mut self, result: Poll<T>) -> Poll<T> {
        let is_stuck = result.is_pending();
        if is_stuck != self.is_stuck {
            self.is_stuck = is_stuck;
            self.stay.change(|now| now.is_stuck = is_stuck);
        }
        result
    }
}

impl<IO> Drop for Watched<IO> {
    fn drop(&mut self) {
        let _ = self.note(Poll::Ready(()));
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for Watched<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(context, buffer)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Watched<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = Pin::new(&mut this.io).poll_write(context, bytes);
        this.note(written)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[std::io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = Pin::new(&mut this.io).poll_write_vectored(context, bytes);
        this.note(written)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let flushed = Pin::new(&mut this.io).poll_flush(context);
        this.note(flushed)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let shut = Pin::new(&mut this.io).poll_shutdown(context);
        this.note(shut)
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::sleep;

    use super::*;

    const LONG: Duration = Duration::from_secs(3600);

    /// How long `wait` takes. The time is not real.
    async fn takes(wait: impl Future<Output = ()>) -> u64 {
        let start = Instant::now();
        timeout(LONG, wait).await.unwrap();
        start.elapsed().as_secs()
    }

    /// Nothing else tells the visitor that the request got no answer.
    #[tokio::test(start_paused = true)]
    async fn a_request_that_crosses_the_goodbye_is_finished() {
        let stay = Leaving::default().arrives();
        assert_eq!(takes(stay.said_goodbye()).await, 5);
        let request = async {
            sleep(Duration::from_secs(3)).await;
            let request = stay.asks();
            sleep(Duration::from_secs(60)).await;
            drop(request);
        };
        let both = async {
            tokio::join!(stay.said_goodbye(), request);
        };
        assert_eq!(takes(both).await, 3 + 60 + 5);
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_visitor_has_five_seconds_for_its_first_request() {
        let leaving = Leaving::default();
        let (new, asks, old) = (leaving.arrives(), leaving.arrives(), leaving.arrives());
        let start = Instant::now();
        let begin = async {
            sleep(Duration::from_secs(20)).await;
            leaving.begin();
        };
        let ask = async {
            sleep(Duration::from_secs(22)).await;
            drop(asks.asks());
        };
        let at = |stay: Arc<Stay>, handshake: u64| async move {
            stay.sent_away(start + Duration::from_secs(handshake)).await;
            start.elapsed().as_secs()
        };
        let (_, _, new, asks, old) =
            tokio::join!(begin, ask, at(new, 19), at(asks.clone(), 19), at(old, 1));
        assert_eq!((new, asks, old), (24, 22, 20));
    }

    /// The origin has sent everything, and the visitor's line is slow.
    #[tokio::test(start_paused = true)]
    async fn a_visitor_that_goes_on_reading_an_answer_is_not_idle() {
        let stay = Leaving::default().arrives();
        let (request, unwritten) = stay.asks();
        drop(request);
        let unwritten = Arc::new(unwritten);
        let reads = async {
            for _ in 0..5 {
                let piece = Piece(Bytes::new(), unwritten.clone());
                sleep(IDLE - Duration::from_secs(1)).await;
                drop(piece);
            }
        };
        let both = async {
            tokio::join!(stay.idle(), reads);
        };
        assert_eq!(takes(both).await, 5 * 119 + 120);
    }

    /// What waits for it is counted nowhere, so it cannot stay for ever.
    #[tokio::test(start_paused = true)]
    async fn a_visitor_that_does_not_read_the_end_of_an_answer_is_idle_until_the_agent_leaves() {
        let leaving = Leaving::default();
        let stay = leaving.arrives();
        let (request, unwritten) = stay.asks();
        drop(request);
        assert_eq!(takes(stay.idle()).await, 120);
        assert_eq!(takes(stay.said_goodbye()).await, 5);
        assert_eq!(leaving.under_way().requests, 1);
        leaving.begin();
        let read = async {
            sleep(Duration::from_secs(20)).await;
            drop(unwritten);
        };
        let both = async {
            tokio::join!(stay.said_goodbye(), read);
        };
        assert_eq!(takes(both).await, 25);
    }

    #[tokio::test(start_paused = true)]
    async fn the_agent_waits_for_requests_and_not_for_streams_of_events() {
        let leaving = Leaving::default();
        let counts = |visitors, requests, unconfirmed| UnderWay {
            visitors,
            requests,
            unconfirmed,
        };
        leaving.begin();
        let stay = leaving.arrives();
        let (request, mut stream) = (stay.asks(), stay.asks());
        stream.0.becomes_stream();
        stream.1.becomes_stream();
        assert_eq!(leaving.under_way(), counts(1, 1, 0));
        assert!(!stay.end_of_streams.is_cancelled());
        drop(request);
        stay.said_goodbye().await;
        // It came to an agent that was leaving, so its stream may go on.
        assert!(!stay.end_of_streams.is_cancelled());
        assert!(stay.is_let_go());
        assert_eq!(leaving.under_way(), counts(0, 0, 0));
        assert_eq!(takes(leaving.finished()).await, 0);
        drop((stream, stay));
        assert_eq!(leaving.under_way(), counts(0, 0, 0));
    }

    /// The gateway had no other agent for it, so it stays, but it keeps nobody.
    #[tokio::test(start_paused = true)]
    async fn the_agent_does_not_wait_for_a_websocket_that_came_when_it_was_leaving() {
        let leaving = Leaving::default();
        leaving.begin();
        let stay = leaving.arrives();
        let request = stay.asks();
        stay.switches();
        drop(request);
        stay.ends(std::future::pending()).await;
        assert!(timeout(LONG, stay.socket_ends()).await.is_err());
        assert_eq!(takes(leaving.finished()).await, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_counts_until_the_gateway_has_confirmed_its_end() {
        let leaving = Leaving::default();
        let stay = leaving.arrives();
        drop(stay.asks());
        let ends = async {
            stay.ends(sleep(Duration::from_secs(4))).await;
            drop(stay);
        };
        let look = async {
            sleep(Duration::from_secs(1)).await;
            assert_eq!(leaving.under_way().unconfirmed, 1);
        };
        let all = async {
            tokio::join!(ends, look, leaving.finished());
        };
        assert_eq!(takes(all).await, 4);
        assert_eq!(leaving.under_way(), UnderWay::default());
    }
}
