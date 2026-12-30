//! Carries bytes between a visitor's TCP connection and its QUIC stream.

use std::{future::Future, io, net::IpAddr, pin::pin, sync::Arc, time::Duration};

use anyhow::bail;
use bytes::BytesMut;
use futures_util::FutureExt;
use socket2::SockRef;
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
/// Who takes the next piece within this time keeps up. Without it, every fast upload would count as
/// waiting between two pieces.
pub const KEEPS_UP: Duration = Duration::from_millis(20);
/// How long the visitor may keep its half open after the agent has finished.
const LINGER: Duration = Duration::from_secs(5);

/// Where the data of one visitor waits.
pub struct Room<'a> {
    pub room: &'a Arc<WaitingRoom>,
    pub visitor: IpAddr,
    pub stream_window: u32,
}

impl Room<'_> {
    /// Waits for `write`, which did not end at once. Meanwhile the data takes up `bytes` and the
    /// `buffer` that the kernel allows this socket now. The kernel makes it larger the faster the
    /// connection is, up to several megabytes.
    async fn wait_for<T>(
        &self,
        write: impl Future<Output = T>,
        bytes: usize,
        buffer: io::Result<usize>,
        stall: Duration,
        stalled: &'static str,
    ) -> anyhow::Result<T> {
        let out = CancellationToken::new();
        let bytes = (bytes + buffer.unwrap_or(0)) as u64;
        let _place = self.room.enter(self.visitor, bytes, out.clone());
        tokio::select! {
            done = write => Ok(done),
            () = out.cancelled() => bail!("the memory for waiting data is full"),
            () = sleep(stall) => bail!(stalled),
        }
    }
}

/// Runs until both directions end. Reads from one side only as fast as the other side takes the
/// bytes, so what waits in between is bounded by the stream window and the socket buffers. `room`
/// bounds it for all visitors together.
pub async fn splice(
    mut tcp: TcpStream,
    mut send: SendStream,
    mut recv: RecvStream,
    room: Room<'_>,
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
                let mut write = pin!(send.write_chunk(buffer.split().freeze()));
                let written = match timeout(KEEPS_UP, write.as_mut()).await {
                    Ok(written) => written,
                    // A visitor that has left cannot be told from one that waits while this is stuck.
                    Err(_) => {
                        let kernel = SockRef::from(from_visitor.as_ref()).recv_buffer_size();
                        let stalled = "the origin stopped reading";
                        room.wait_for(write, CHUNK, kernel, stall, stalled).await?
                    }
                };
                match written {
                    Ok(()) => {}
                    // The agent answered without reading everything, for example with a 413. The
                    // answer may still be on its way down.
                    Err(WriteError::Stopped) => return Ok(()),
                    // The agent has gone. What it sent before may still wait here for a slow visitor, and
                    // whether that is all of it shows on the way down.
                    Err(WriteError::Ended(_)) => return Ok(()),
                }
            }
            send.finish()?;
            anyhow::Ok(())
        };
        let down = async {
            while let Some(mut chunk) = recv.read_chunk(CHUNK).await? {
                // A visitor that keeps up takes no place in the room. The second try is there because
                // tokio also says "not yet" when a task has done a lot without a pause.
                let mut done = to_visitor.write_all_buf(&mut chunk).now_or_never();
                if done.is_none() {
                    yield_now().await;
                    done = to_visitor.write_all_buf(&mut chunk).now_or_never();
                }
                if let Some(done) = done {
                    done?;
                    continue;
                }
                // What has arrived is kept packet by packet, and that takes a third more than the data.
                let bytes = room.stream_window as usize / 3 * 4 + CHUNK;
                let kernel = SockRef::from(to_visitor.as_ref()).send_buffer_size();
                let write = to_visitor.write_all_buf(&mut chunk);
                let stalled = "the visitor stopped reading";
                room.wait_for(write, bytes, kernel, stall, stalled)
                    .await??;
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
        // And without this the kernel would keep what it still has for a visitor that does not read,
        // for minutes, although nobody counts it any longer.
        let _ = SockRef::from(&tcp).set_linger(Some(Duration::ZERO));
    }
    result
}

fn ignore_closed(error: io::Error) -> io::Result<()> {
    match error.kind() {
        io::ErrorKind::NotConnected => Ok(()),
        _ => Err(error),
    }
}
