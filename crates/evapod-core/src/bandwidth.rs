//! Keeps visitors from filling the agent's internet connection. Off unless it is configured.
//!
//! All visitor connections of an agent share one limit for each direction. They take turns with
//! small pieces, so a visitor who loads a page does not wait for the ones who load a film.

use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep, sleep_until},
};

use crate::config::BandwidthConfig;

/// How much the line may be behind and catch up. Timers are not more exact than this.
const CATCH_UP: Duration = Duration::from_millis(10);
/// A piece takes this long on the line, unless that makes it smaller than a packet or larger than
/// what TLS sends at once.
const TURN: Duration = Duration::from_millis(2);
const SMALLEST_PIECE: usize = 1_400;
const LARGEST_PIECE: usize = 16 * 1024;

/// One direction of the line, which everybody shares.
#[derive(Debug)]
struct Line {
    bytes_per_second: f64,
    piece: usize,
    /// When everything that got a turn so far is through.
    free_at: Mutex<Instant>,
}

impl Line {
    fn new(mbit: u32) -> Arc<Self> {
        let bytes_per_second = f64::from(mbit) * 1e6 / 8.0;
        let piece = (bytes_per_second * TURN.as_secs_f64()) as usize;
        Arc::new(Self {
            bytes_per_second,
            piece: piece.clamp(SMALLEST_PIECE, LARGEST_PIECE),
            free_at: Mutex::new(Instant::now()),
        })
    }

    /// The next turn for this many bytes. Whoever asks first comes first.
    fn turn(&self, bytes: usize, now: Instant) -> Instant {
        let mut free_at = self.free_at.lock().expect("no panic while counting");
        let turn = (*free_at).max(now - CATCH_UP);
        *free_at = turn + Duration::from_secs_f64(bytes as f64 / self.bytes_per_second);
        turn
    }
}

/// The limits of one agent.
#[derive(Debug, Clone, Default)]
pub struct Bandwidth {
    to_visitors: Option<Arc<Line>>,
    from_visitors: Option<Arc<Line>>,
}

impl Bandwidth {
    pub fn new(config: &BandwidthConfig) -> Self {
        let line = |mbit: Option<std::num::NonZeroU32>| mbit.map(|mbit| Line::new(mbit.get()));
        Self {
            to_visitors: line(config.to_visitors_mbit),
            from_visitors: line(config.from_visitors_mbit),
        }
    }

    /// Reading from the result is receiving from a visitor, writing is sending to them.
    pub fn limit<IO>(&self, io: IO) -> Limited<IO> {
        Limited {
            io,
            read: self.from_visitors.clone().map(Share::new),
            write: self.to_visitors.clone().map(Share::new),
        }
    }
}

/// What one connection has of a line.
#[derive(Debug)]
struct Share {
    line: Arc<Line>,
    turn: Pin<Box<Sleep>>,
    /// Whether `turn` is still to come. A timer costs a millisecond also when there is nothing to wait
    /// for.
    waits: bool,
    /// The bytes that may go when the turn has come.
    granted: usize,
}

impl Share {
    fn new(line: Arc<Line>) -> Self {
        Self {
            line,
            turn: Box::pin(sleep_until(Instant::now())),
            waits: false,
            granted: 0,
        }
    }

    fn ask(&mut self, bytes: usize) {
        let now = Instant::now();
        let turn = self.line.turn(bytes, now);
        self.waits = turn > now;
        if self.waits {
            self.turn.as_mut().reset(turn);
        }
    }

    fn poll_turn(&mut self, context: &mut Context<'_>) -> Poll<()> {
        if self.waits {
            ready!(self.turn.as_mut().poll(context));
            self.waits = false;
        }
        Poll::Ready(())
    }
}

/// A visitor connection that keeps to the limits.
#[derive(Debug)]
pub struct Limited<IO> {
    io: IO,
    read: Option<Share>,
    write: Option<Share>,
}

impl<IO: AsyncRead + Unpin> AsyncRead for Limited<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(share) = &mut this.read else {
            return Pin::new(&mut this.io).poll_read(context, buffer);
        };
        // What is read here is through the line already. So it is paid for afterwards, and until then
        // nothing more is read, which makes the sender wait.
        ready!(share.poll_turn(context));
        let most = share.line.piece.min(buffer.remaining());
        let mut piece = ReadBuf::new(buffer.initialize_unfilled_to(most));
        ready!(Pin::new(&mut this.io).poll_read(context, &mut piece))?;
        let read = piece.filled().len();
        buffer.advance(read);
        if read > 0 {
            share.ask(read);
        }
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Limited<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let Some(share) = &mut this.write else {
            return Pin::new(&mut this.io).poll_write(context, bytes);
        };
        if share.granted == 0 {
            share.granted = bytes.len().min(share.line.piece);
            share.ask(share.granted);
        }
        ready!(share.poll_turn(context));
        // The visitor may not be ready for all of it. The rest of the grant is for the next time.
        let piece = &bytes[..bytes.len().min(share.granted)];
        let written = ready!(Pin::new(&mut this.io).poll_write(context, piece))?;
        share.granted -= written;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    fn both(mbit: u32) -> Bandwidth {
        let mbit = std::num::NonZeroU32::new(mbit);
        Bandwidth::new(&BandwidthConfig {
            to_visitors_mbit: mbit,
            from_visitors_mbit: mbit,
        })
    }

    #[test]
    fn everybody_gets_a_turn_and_the_total_holds() {
        let line = Line::new(8);
        let start = Instant::now();
        // 1 MB in pieces, asked for all at once.
        let last = (0..1_000).fold(start, |_, _| line.turn(1_000, start));
        let took = (last - start).as_secs_f64();
        assert!((0.98..1.0).contains(&took), "{took}");
    }

    #[test]
    fn an_idle_line_saves_nothing_up() {
        let line = Line::new(8);
        let later = Instant::now() + Duration::from_secs(60);
        let last = (0..1_000).fold(later, |_, _| line.turn(1_000, later));
        assert!((last - later).as_secs_f64() > 0.98);
    }

    #[test]
    fn pieces_are_never_smaller_than_a_packet() {
        assert_eq!(Line::new(1).piece, SMALLEST_PIECE);
        assert_eq!(Line::new(20).piece, 5_000);
        assert_eq!(Line::new(1_000).piece, LARGEST_PIECE);
    }

    /// Half a megabyte at 1 MB/s, in one direction or the other.
    #[tokio::test]
    async fn both_directions_keep_to_the_limit_and_lose_nothing() {
        let data: Vec<_> = (0..500_000u32).map(|n| n as u8).collect();
        for reading in [true, false] {
            let (near, far) = duplex(64 * 1024);
            let (near, far) = match reading {
                true => (Bandwidth::default().limit(near), both(8).limit(far)),
                false => (both(8).limit(near), Bandwidth::default().limit(far)),
            };
            let (mut near, mut far) = (near, far);
            let start = Instant::now();
            let send = async {
                near.write_all(&data).await.unwrap();
                near.shutdown().await.unwrap();
            };
            // Not empty, so that a mistake with the filled part would show.
            let mut received = vec![1, 2, 3];
            let ((), read) = tokio::join!(send, far.read_to_end(&mut received));
            read.unwrap();
            let took = start.elapsed().as_secs_f64();
            assert!(received[3..] == data, "the data has changed");
            assert!((0.45..2.0).contains(&took), "reading {reading}: {took}");
        }
    }

    #[tokio::test]
    async fn a_small_answer_does_not_wait_for_the_large_ones() {
        let bandwidth = both(8);
        let mut large = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let (near, mut far) = duplex(64 * 1024);
            let mut near = bandwidth.limit(near);
            large.spawn(async move { near.write_all(&[0; 1 << 20]).await });
            large.spawn(async move {
                tokio::io::copy(&mut far, &mut tokio::io::sink())
                    .await
                    .map(drop)
            });
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (near, _far) = duplex(64 * 1024);
        let start = Instant::now();
        bandwidth.limit(near).write_all(&[0; 1_000]).await.unwrap();
        // One round of the others: 20 pieces of 2 ms.
        assert!(
            start.elapsed() < Duration::from_millis(300),
            "{:?}",
            start.elapsed()
        );
    }
}
