//! One stream of a connection, in both directions.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Bytes, BytesMut};
use futures_util::FutureExt;
use iroh::endpoint;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The direction to the peer. Dropping it ends the direction as if everything had been sent; use
/// [`SendStream::reset`] when that is not true.
#[derive(Debug)]
pub struct SendStream(pub(super) endpoint::SendStream);

/// The direction from the peer.
#[derive(Debug)]
pub struct RecvStream {
    stream: endpoint::RecvStream,
    /// Found while looking for more data, and still to be told.
    error: Option<ReadError>,
}

#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    /// The peer wants no more. What it sends may still be on its way.
    #[error("the other side stopped reading")]
    Stopped,
    #[error("the stream ended: {0}")]
    Ended(String),
}

/// The peer cut the stream, or the connection is gone.
#[derive(Debug, thiserror::Error)]
#[error("the stream ended early: {0}")]
pub struct ReadError(String);

impl From<endpoint::ReadError> for ReadError {
    fn from(error: endpoint::ReadError) -> Self {
        Self(error.to_string())
    }
}

/// Adds to `first` what `next` has without waiting, up to `max` bytes. `next` gets the most it may
/// return. An error comes with what was there before it.
fn gather<E>(
    first: Bytes,
    max: usize,
    mut next: impl FnMut(usize) -> Option<Result<Option<Bytes>, E>>,
) -> (Bytes, Option<E>) {
    let mut whole = BytesMut::new();
    let mut length = first.len();
    let mut error = None;
    while length < max {
        match next(max - length) {
            Some(Ok(Some(bytes))) => {
                if whole.is_empty() {
                    whole.extend_from_slice(&first);
                }
                whole.extend_from_slice(&bytes);
                length += bytes.len();
            }
            Some(Err(found)) => {
                error = Some(found);
                break;
            }
            // Nothing yet, or the end, which shows again at the next call.
            None | Some(Ok(None)) => break,
        }
    }
    let bytes = if whole.is_empty() {
        first
    } else {
        whole.freeze()
    };
    (bytes, error)
}

impl SendStream {
    pub async fn write_chunk(&mut self, chunk: Bytes) -> Result<(), WriteError> {
        self.0
            .write_chunk(chunk)
            .await
            .map_err(|error| match error {
                endpoint::WriteError::Stopped(_) => WriteError::Stopped,
                other => WriteError::Ended(other.to_string()),
            })
    }

    /// Says that everything has been sent.
    pub fn finish(&mut self) -> Result<(), WriteError> {
        let ended = |error: endpoint::ClosedStream| WriteError::Ended(error.to_string());
        self.0.finish().map_err(ended)
    }

    /// Returns when the peer reads no further or the connection is gone. After a normal end it never
    /// returns.
    ///
    /// There is something like it for the other direction, but it must not be used next to reading:
    /// when it is dropped and the next read finds the end, the connection keeps its waker for good.
    pub fn stopped(&self) -> impl Future<Output = ()> + Send + 'static {
        let stopped = self.0.stopped();
        async move {
            if let Ok(None) = stopped.await {
                std::future::pending().await
            }
        }
    }

    /// Returns when the peer has everything that was sent, up to the end, or when it will not get more: it
    /// reads no further, or the connection is gone. Before the direction ends it does not return.
    pub fn confirmed(&self) -> impl Future<Output = ()> + Send + 'static {
        self.0.stopped().map(drop)
    }

    /// Cuts the direction, so the peer does not take the end for a normal one. `code` is one of
    /// [`crate::wire::reset`].
    pub fn reset(&mut self, code: u32) {
        // An error means that it had ended already.
        let _ = self.0.reset(code.into());
    }
}

impl RecvStream {
    pub(super) fn new(stream: endpoint::RecvStream) -> Self {
        Self {
            stream,
            error: None,
        }
    }

    /// The next bytes, at most `max` of them, or `None` at the end. Everything that has arrived comes at
    /// once: the library hands out one packet at a time, and passing each on by itself costs a system
    /// call per packet. It never waits for more.
    pub async fn read_chunk(&mut self, max: usize) -> Result<Option<Bytes>, ReadError> {
        if let Some(error) = self.error.take() {
            return Err(error);
        }
        let Some(first) = self.stream.read_chunk(max).await? else {
            return Ok(None);
        };
        let (bytes, error) = gather(first, max, |room| {
            self.stream.read_chunk(room).now_or_never()
        });
        // The library tells an error once and calls it a normal end from then on.
        self.error = error.map(ReadError::from);
        Ok(Some(bytes))
    }

    /// Tells the peer to send no more and drops what waits here.
    pub fn stop(&mut self, code: u32) {
        let _ = self.stream.stop(code.into());
    }
}

impl AsyncWrite for SendStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.0), context, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.0), context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.0), context)
    }
}

impl AsyncRead for RecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(error) = self.error.take() {
            return Poll::Ready(Err(io::Error::other(error)));
        }
        AsyncRead::poll_read(Pin::new(&mut self.stream), context, buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gathered(
        first: &'static str,
        rest: &[Option<Result<Option<&'static str>, u32>>],
    ) -> (Bytes, Option<u32>) {
        let mut rest = rest.iter();
        gather(first.into(), 6, |room| {
            let next = rest.next().expect("asked once more than needed");
            next.map(|read| {
                read.map(|bytes| bytes.map(|text| Bytes::from(&text[..text.len().min(room)])))
            })
        })
    }

    #[test]
    fn gathering_stops_at_the_limit_and_when_nothing_is_there() {
        let more = |text| Some(Ok(Some(text)));
        assert_eq!(gathered("ab", &[None]), ("ab".into(), None));
        assert_eq!(gathered("abcdef", &[]), ("abcdef".into(), None));
        assert_eq!(gathered("ab", &[more("cd"), None]), ("abcd".into(), None));
        assert_eq!(
            gathered("ab", &[more("cd"), more("efgh")]),
            ("abcdef".into(), None)
        );
        assert_eq!(
            gathered("ab", &[more("cd"), Some(Ok(None))]),
            ("abcd".into(), None)
        );
    }

    /// Otherwise an answer that was cut would look complete.
    #[test]
    fn an_error_after_some_data_is_kept() {
        let cut = [Some(Ok(Some("cd"))), Some(Err(7))];
        assert_eq!(gathered("ab", &cut), ("abcd".into(), Some(7)));
    }
}
