//! Carries bytes between a visitor's TCP connection and its QUIC stream.

use std::{io, time::Duration};

use anyhow::Context;
use bytes::BytesMut;
use iroh::endpoint::{RecvStream, SendStream, WriteError};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

use crate::wire::reset;

const CHUNK: usize = 64 * 1024;
/// How long the visitor may keep its half open after the agent has finished.
const LINGER: Duration = Duration::from_secs(5);

/// Runs until both directions end. Reads from one side only as fast as the other side takes the
/// bytes, so what waits in between is bounded by the stream window and the socket buffers.
pub async fn splice(
    mut tcp: TcpStream,
    mut send: SendStream,
    mut recv: RecvStream,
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
                match send.write_chunk(buffer.split().freeze()).await {
                    Ok(()) => {}
                    // The agent answered without reading everything, for example with a 413. The
                    // answer may still be on its way down.
                    Err(WriteError::Stopped(_)) => return Ok(()),
                    Err(error) => return Err(error.into()),
                }
            }
            send.finish()?;
            anyhow::Ok(())
        };
        let down = async {
            while let Some(chunk) = recv.read_chunk(CHUNK).await? {
                timeout(stall, to_visitor.write_all(&chunk))
                    .await
                    .context("the visitor stopped reading")??;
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
        let _ = send.reset(reset::VISITOR_GONE.into());
        let _ = recv.stop(reset::VISITOR_GONE.into());
    }
    result
}

fn ignore_closed(error: io::Error) -> io::Result<()> {
    match error.kind() {
        io::ErrorKind::NotConnected => Ok(()),
        _ => Err(error),
    }
}
