//! Port 80: sends browsers to HTTPS, and does nothing else.

use std::{convert::Infallible, time::Duration};

use anyhow::Context;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, Uri, header::LOCATION};
use http_body_util::Empty;
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::timeout,
};

use crate::ingress::request_host;

/// For the first line and all headers together.
const LONGEST_REQUEST: usize = 16 * 1024;

/// Answers one request and closes the connection. `known` says which host names are ours.
pub async fn answer(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    within: Duration,
    known: impl Fn(&str) -> bool,
) -> anyhow::Result<()> {
    let service = service_fn(|request: Request<Incoming>| {
        let response = respond(request.uri(), request.headers(), &known);
        async { Ok::<_, Infallible>(response) }
    });
    let connection = http1::Builder::new()
        .keep_alive(false)
        .max_buf_size(LONGEST_REQUEST)
        .serve_connection(TokioIo::new(stream), service);
    timeout(within, connection)
        .await
        .context("no request in time")??;
    Ok(())
}

fn respond(uri: &Uri, headers: &HeaderMap, known: impl Fn(&str) -> bool) -> Response<Empty<Bytes>> {
    let mut response = Response::new(Empty::new());
    *response.status_mut() = match request_host(uri, headers) {
        Some(host) if known(&host) => {
            let path = uri.path_and_query().map_or("/", |path| path.as_str());
            // `OPTIONS *` is about the server and has no path.
            let path = if path.starts_with('/') { path } else { "/" };
            match HeaderValue::try_from(format!("https://{host}{path}")) {
                Ok(target) => {
                    response.headers_mut().insert(LOCATION, target);
                    // Unlike 301, this keeps a POST a POST.
                    StatusCode::PERMANENT_REDIRECT
                }
                Err(_) => StatusCode::BAD_REQUEST,
            }
        }
        Some(_) => StatusCode::NOT_FOUND,
        None => StatusCode::BAD_REQUEST,
    };
    response
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    async fn ask(request: &str) -> String {
        let (mut near, far) = duplex(64 * 1024);
        near.write_all(request.as_bytes()).await.unwrap();
        let _ = answer(far, Duration::from_millis(200), |host| host == "a.example").await;
        let mut text = String::new();
        near.read_to_string(&mut text).await.unwrap();
        text.to_ascii_lowercase()
    }

    #[tokio::test]
    async fn a_browser_is_sent_to_the_same_page() {
        for (request, location) in [
            (
                "GET /x/y?q=1&r=%20 HTTP/1.1\r\nhost: A.example:80",
                "https://a.example/x/y?q=1&r=%20",
            ),
            (
                "GET http://a.example/x HTTP/1.1\r\nhost: b.example",
                "https://a.example/x",
            ),
            (
                "OPTIONS * HTTP/1.1\r\nhost: a.example",
                "https://a.example/",
            ),
            // It stays on our host, whatever the path looks like.
            (
                "GET //evil.example/ HTTP/1.1\r\nhost: a.example",
                "https://a.example//evil.example/",
            ),
        ] {
            let answer = ask(&format!("{request}\r\n\r\n")).await;
            assert!(answer.starts_with("http/1.1 308 "), "{request}: {answer}");
            let location = format!("\r\nlocation: {location}\r\n");
            assert!(answer.contains(&location), "{request}: {answer}");
            assert!(answer.contains("\r\nconnection: close\r\n"), "{answer}");
        }
    }

    #[tokio::test]
    async fn nobody_is_sent_to_a_name_that_is_not_ours() {
        for (request, status) in [
            ("GET / HTTP/1.1\r\nhost: evil.example", "404"),
            (
                "GET http://evil.example/ HTTP/1.1\r\nhost: a.example",
                "404",
            ),
            ("GET / HTTP/1.1\r\nhost: a.example@evil.example", "404"),
            (
                "GET / HTTP/1.1\r\nhost: a.example\r\nhost: evil.example",
                "400",
            ),
            ("GET / HTTP/1.0\r\nx: y", "400"),
        ] {
            let answer = ask(&format!("{request}\r\n\r\n")).await;
            assert_eq!(answer.get(9..12), Some(status), "{request}: {answer}");
            assert!(!answer.contains("location"), "{request}: {answer}");
        }
    }

    #[tokio::test]
    async fn who_sends_too_little_or_too_much_is_let_go() {
        assert_eq!(ask("GET / HTTP/1.1\r\nhost: a.exa").await, "");
        let path = "x".repeat(20_000);
        let request = format!("GET /{path} HTTP/1.1\r\nhost: a.example\r\n\r\n");
        assert!(!ask(&request).await.contains("location"));
    }
}
