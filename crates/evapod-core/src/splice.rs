//! Carries bytes between a visitor's TCP connection and its QUIC stream.

use std::{
    future::{Future, poll_fn},
    io,
    net::IpAddr,
    pin::pin,
    sync::Arc,
    task::Poll,
    time::Duration,
};

use anyhow::{Context, bail};
use bytes::BytesMut;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::yield_now,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use crate::{
    limits::WaitingRoom,
    transport::{RecvStream, SendStream, WriteError},
    wire::reset,
};

pub const CHUNK: usize = 64 * 1024;
/// How long the visitor may keep its half open after the agent has finished.
const LINGER: Duration = Duration::from_secs(5);

/// Runs until both directions end. Reads from one side only as fast as the other side takes the
/// bytes, so what waits in between is bounded by the stream window and the socket buffers. `room`
/// bounds it for all visitors together.
pub async fn splice(
    mut tcp: TcpStream,
    mut send: SendStream,
    mut recv: RecvStream,
    visitor: IpAddr,
    room: &Arc<WaitingRoom>,
    stall: Duration,
) -> anyhow::Result<()> {
    let result = {
        let (mut from_visitor, mut to_visitor) = tcp.split();
        let up = async {
            let mut buffer = BytesMut::new();
            loop {
                buffer.reserve(CHUNK);
                if from_visitor.read_buf(&mut buffer).await? == 0 {
                    break;
                }
                // A visitor that has left cannot be told from one that waits while this is stuck.
                let write = timeout(stall, send.write_chunk(buffer.split().freeze()));
                match write.await.context("the origin stopped reading")? {
                    Ok(()) => {}
                    // The agent answered without reading everything, for example with a 413. The
                    // answer may still be on its way down.
                    Err(WriteError::Stopped) => return Ok(()),
                    Err(error) => return Err(error.into()),
                }
            }
            send.finish()?;
            anyhow::Ok(())
        };
        let down = async {
            while let Some(chunk) = recv.read_chunk(CHUNK).await? {
                let mut write = pin!(to_visitor.write_all(&chunk));
                // A visitor that keeps up takes no place in the room. The second try is there because
                // tokio also says "not yet" when a task has done a lot without a pause.
                let mut first = poll_fn(|cx| Poll::Ready(write.as_mut().poll(cx))).await;
                if first.is_pending() {
                    yield_now().await;
                    first = poll_fn(|cx| Poll::Ready(write.as_mut().poll(cx))).await;
                }
                if let Poll::Ready(done) = first {
                    done?;
                    continue;
                }
                let out = CancellationToken::new();
                let _place = room.enter(visitor, out.clone());
                tokio::select! {
                    done = write => done?,
                    () = out.cancelled() => bail!("the memory for waiting data is full"),
                    () = sleep(stall) => bail!("the visitor stopped reading"),
                }
            }
            to_visitor.shutdown().await.or_else(ignore_closed)?;
            anyhow::Ok(())
        };
        tokio::pin!(up, down);
        let mut up_done = false;
        loop {
            tokio::select! {
                result = &mut up, if !up_done => match result {
                    Ok(()) => up_done = true,
                    Err(error) => break Err(error),
                },
                result = &mut down => {
                    if result.is_ok() && !up_done {
                        let _ = timeout(LINGER, up).await;
                    }
                    break result;
                }
            }
        }
    };
    if result.is_err() {
        // Without this the other side would take the cut for a normal end.
        send.reset(reset::VISITOR_GONE);
        recv.stop(reset::VISITOR_GONE);
    }
    result
}

fn ignore_closed(error: io::Error) -> io::Result<()> {
    match error.kind() {
        io::ErrorKind::NotConnected => Ok(()),
        _ => Err(error),
    }
}
