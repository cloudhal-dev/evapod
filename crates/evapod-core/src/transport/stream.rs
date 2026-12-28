//! One stream of a connection, in both directions.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use iroh::endpoint;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The direction to the peer. Dropping it ends the direction as if everything had been sent; use
/// [`SendStream::reset`] when that is not true.
#[derive(Debug)]
pub struct SendStream(pub(super) endpoint::SendStream);

/// The direction from the peer.
#[derive(Debug)]
pub struct RecvStream(pub(super) endpoint::RecvStream);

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

    /// Cuts the direction, so the peer does not take the end for a normal one. `code` is one of
    /// [`crate::wire::reset`].
    pub fn reset(&mut self, code: u32) {
        // An error means that it had ended already.
        let _ = self.0.reset(code.into());
    }
}

impl RecvStream {
    /// The next bytes, at most `max` of them, or `None` at the end.
    pub async fn read_chunk(&mut self, max: usize) -> Result<Option<Bytes>, ReadError> {
        let read = self.0.read_chunk(max).await;
        read.map_err(|error| ReadError(error.to_string()))
    }

    /// Tells the peer to send no more and drops what waits here.
    pub fn stop(&mut self, code: u32) {
        let _ = self.0.stop(code.into());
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
        AsyncRead::poll_read(Pin::new(&mut self.0), context, buffer)
    }
}
