//! The test origin.

use std::{
    convert::Infallible,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt, stream};
use http_body_util::{BodyExt, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    Request, Response, StatusCode,
    body::{Frame, Incoming},
    header,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{handshake::derive_accept_key, protocol::Role},
};

use crate::blob;

type Body = UnsyncBoxBody<Bytes, Infallible>;

pub fn micros() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.expect("the clock is after 1970").as_micros() as u64
}

pub async fn run(addr: &str) -> anyhow::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    loop {
        let (stream, _) = listener.accept().await?;
        stream.set_nodelay(true)?;
        tokio::spawn(
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service_fn(answer))
                .with_upgrades(),
        );
    }
}

fn text(text: impl Into<Bytes>) -> Response<Body> {
    Response::new(Body::new(Full::new(text.into())))
}

async fn answer(request: Request<Incoming>) -> anyhow::Result<Response<Body>> {
    let path = request.uri().path().to_owned();
    let parts: Vec<&str> = path.split('/').skip(1).collect();
    Ok(match parts.as_slice() {
        ["hello"] => text("hello\n"),
        ["headers"] => {
            let headers: Vec<_> = request
                .headers()
                .iter()
                .map(|(name, value)| [name.as_str(), value.to_str().unwrap_or("?")])
                .collect();
            text(serde_json::to_vec(&headers)?)
        }
        ["slow", ms] => {
            tokio::time::sleep(Duration::from_millis(ms.parse()?)).await;
            text("slow\n")
        }
        // Takes a request and never reads its body.
        ["stuck"] => std::future::pending().await,
        ["blob", bytes] => {
            let bytes = bytes.parse()?;
            let mut response = Response::new(Body::new(StreamBody::new(blob::body(bytes))));
            response
                .headers_mut()
                .insert(header::CONTENT_LENGTH, bytes.into());
            response
        }
        ["upload", mode] => {
            let mut hash = (*mode == "check").then(Sha256::new);
            let mut body = request.into_body();
            let mut count = 0;
            while let Some(frame) = body.frame().await {
                if let Ok(data) = frame?.into_data() {
                    count += data.len();
                    if let Some(hash) = &mut hash {
                        hash.update(&data);
                    }
                }
            }
            let digest = hash.map(|hash| blob::hex(hash.finalize()));
            text(format!("{count} {}", digest.unwrap_or_default()))
        }
        ["sse", events, ms] => {
            let (events, pause) = (events.parse()?, Duration::from_millis(ms.parse()?));
            let events = stream::iter(0u32..events).then(move |n| async move {
                tokio::time::sleep(pause).await;
                Ok(Frame::data(Bytes::from(format!(
                    "data: {n} {}\n\n",
                    micros()
                ))))
            });
            let mut response = Response::new(Body::new(StreamBody::new(events)));
            let kind = header::HeaderValue::from_static("text/event-stream");
            response.headers_mut().insert(header::CONTENT_TYPE, kind);
            response
        }
        ["ws"] => echo_websocket(request),
        _ => {
            let mut response = text("no such page\n");
            *response.status_mut() = StatusCode::NOT_FOUND;
            response
        }
    })
}

fn echo_websocket(mut request: Request<Incoming>) -> Response<Body> {
    let Some(key) = request.headers().get("sec-websocket-key") else {
        let mut response = text("not a websocket\n");
        *response.status_mut() = StatusCode::BAD_REQUEST;
        return response;
    };
    let accept = derive_accept_key(key.as_bytes());
    let upgrade = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        let io = TokioIo::new(upgrade.await?);
        let mut socket = WebSocketStream::from_raw_socket(io, Role::Server, None).await;
        // Speaks first, so the test sees the origin's side of the traffic too.
        socket.send("welcome".into()).await?;
        while let Some(message) = socket.next().await {
            let message = message?;
            if message.is_text() || message.is_binary() {
                socket.send(message).await?;
            }
        }
        anyhow::Ok(())
    });
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header("sec-websocket-accept", accept)
        .body(Body::new(Full::default()))
        .expect("a valid response")
}
