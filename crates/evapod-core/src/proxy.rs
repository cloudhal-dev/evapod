//! Terminates a visitor's TLS and proxies its HTTP requests to the origin.

use std::{
    convert::Infallible,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, bail};
use bytes::Bytes;
use http::{
    Request, Response, StatusCode, Version,
    header::CONTENT_TYPE,
    uri::{Authority, Scheme},
};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::{
    body::{Body as _, Incoming},
    client::conn::http1,
    service::service_fn,
};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use socket2::SockRef;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::LazyConfigAcceptor;
use tokio_util::task::AbortOnDropHandle;
use tracing::debug;

use crate::{
    certs::SiteCertificate,
    config::SiteConfig,
    headers,
    inflow::{H2_WINDOW, ORIGIN_BUFFER, ORIGIN_CHUNK, Passing, Visitor},
    ingress::{Ingress, request_host},
    status::VisitorCounts,
    transport::POST_QUANTUM,
};

type Body = BoxBody<Bytes, hyper::Error>;

const TLS_HANDSHAKE: Duration = Duration::from_secs(10);
const ORIGIN_CONNECT: Duration = Duration::from_secs(5);
/// Shorter than the 5 seconds after which a common origin (Node.js) closes an idle connection, so
/// a request does not race with that close.
const ORIGIN_IDLE: Duration = Duration::from_secs(4);
const MAX_H2_STREAMS: u32 = 256;
/// What waits in one HTTP/2 answer when its visitor stops reading. All streams of a visitor can do
/// that at once, and the default of 400 KB would make it 100 MB.
const H2_ANSWER_BUFFER: usize = 32 * 1024;

/// One host name with its certificate and rules.
#[derive(Debug)]
pub struct Site {
    pub hostname: String,
    pub certificate: SiteCertificate,
    pub ingress: Ingress,
}

impl Site {
    pub fn new(config: &SiteConfig) -> anyhow::Result<Self> {
        let hostname = config.hostname.to_ascii_lowercase();
        let context = || format!("the site {hostname}");
        Ok(Self {
            certificate: SiteCertificate::new(&hostname, &config.certificate)
                .with_context(context)?,
            ingress: Ingress::new(&config.rules).with_context(context)?,
            hostname,
        })
    }
}

/// Keeps connections to the origins.
#[derive(Debug, Clone)]
pub struct Proxy {
    origins: Client<HttpConnector, Body>,
    counts: Arc<Counts>,
}

#[derive(Debug, Default)]
struct Counts {
    now: AtomicU64,
    since_start: AtomicU64,
    post_quantum: AtomicU64,
}

/// Counts a visitor as long as it is there.
struct Counted<'a>(&'a Counts);

impl<'a> Counted<'a> {
    fn new(counts: &'a Counts) -> Self {
        counts.now.fetch_add(1, Ordering::Relaxed);
        Self(counts)
    }
}

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.now.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Default for Proxy {
    fn default() -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(ORIGIN_CONNECT));
        connector.set_recv_buffer_size(Some(ORIGIN_BUFFER as usize));
        connector.set_send_buffer_size(Some(ORIGIN_BUFFER as usize));
        Self {
            origins: Client::builder(TokioExecutor::new())
                .pool_timer(TokioTimer::new())
                .pool_idle_timeout(ORIGIN_IDLE)
                .http1_max_buf_size(ORIGIN_CHUNK)
                .build(connector),
            counts: Arc::default(),
        }
    }
}

impl Proxy {
    pub fn visitors(&self) -> VisitorCounts {
        let read = |count: &AtomicU64| count.load(Ordering::Relaxed);
        VisitorCounts {
            now: read(&self.counts.now),
            since_start: read(&self.counts.since_start),
            post_quantum: read(&self.counts.post_quantum),
        }
    }

    /// Serves one visitor connection until it ends or is cut. The address of `visitor` must come
    /// from the gateway or, in a direct setup, from the socket.
    pub async fn serve<IO>(
        &self,
        io: IO,
        visitor: Arc<Visitor>,
        site: Arc<Site>,
    ) -> anyhow::Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let _counted = Counted::new(&self.counts);
        tokio::select! {
            served = self.serve_until_the_end(io, visitor.clone(), site) => served,
            reason = visitor.cut() => bail!(reason),
        }
    }

    async fn serve_until_the_end<IO>(
        &self,
        io: IO,
        visitor: Arc<Visitor>,
        site: Arc<Site>,
    ) -> anyhow::Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let handshake = async {
            let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io).await?;
            let (config, is_check) = site.certificate.choose(&start.accepted);
            anyhow::Ok((start.into_stream(config).await?, is_check))
        };
        let (tls, is_check) = timeout(TLS_HANDSHAKE, handshake)
            .await
            .context("the TLS handshake took too long")??;
        if is_check {
            return Ok(());
        }
        self.counts.since_start.fetch_add(1, Ordering::Relaxed);
        let key_exchange = tls.get_ref().1.negotiated_key_exchange_group();
        if key_exchange.is_some_and(|group| group.name() == POST_QUANTUM) {
            self.counts.post_quantum.fetch_add(1, Ordering::Relaxed);
        }

        let mut server = auto::Builder::new(TokioExecutor::new());
        server.http1().timer(TokioTimer::new());
        server
            .http2()
            .timer(TokioTimer::new())
            .max_concurrent_streams(MAX_H2_STREAMS)
            .initial_connection_window_size(H2_WINDOW)
            .initial_stream_window_size(H2_WINDOW)
            .max_send_buf_size(H2_ANSWER_BUFFER)
            .keep_alive_interval(Duration::from_secs(30));
        let service = service_fn(|request| {
            let (proxy, visitor, site) = (self.clone(), visitor.clone(), site.clone());
            async move { Ok::<_, Infallible>(proxy.answer(request, &visitor, &site).await) }
        });
        server
            .serve_connection_with_upgrades(TokioIo::new(tls), service)
            .await
            .map_err(|error| anyhow::anyhow!(error))
    }

    async fn answer(
        &self,
        request: Request<Incoming>,
        visitor: &Arc<Visitor>,
        site: &Site,
    ) -> Response<Body> {
        // A browser may reuse an HTTP/2 connection for another name on the same certificate. That
        // name can have another agent, so 421 sends it to a connection of its own.
        if request_host(request.uri(), request.headers()).as_ref() != Some(&site.hostname) {
            return message(StatusCode::MISDIRECTED_REQUEST);
        }
        match self.forward(request, visitor, site).await {
            Ok(Some(response)) => response,
            Ok(None) => message(StatusCode::NOT_FOUND),
            Err(error) => {
                debug!(
                    hostname = site.hostname,
                    error = format!("{error:#}"),
                    "the origin failed"
                );
                message(StatusCode::BAD_GATEWAY)
            }
        }
    }

    async fn forward(
        &self,
        mut request: Request<Incoming>,
        visitor: &Arc<Visitor>,
        site: &Site,
    ) -> anyhow::Result<Option<Response<Body>>> {
        let path = request
            .uri()
            .path_and_query()
            .map_or("/", |path| path.as_str());
        let Some(origin) = site.ingress.origin(request.uri().path()) else {
            return Ok(None);
        };
        *request.uri_mut() = http::Uri::builder()
            .scheme(Scheme::HTTP)
            .authority(origin.clone())
            .path_and_query(path)
            .build()?;

        let websocket = headers::wants_websocket(request.headers());
        let visitor_side = websocket.then(|| hyper::upgrade::on(&mut request));
        headers::rewrite_request(
            request.headers_mut(),
            visitor.address(),
            &site.hostname,
            websocket,
        );
        let is_h2 = request.version() == Version::HTTP_2;
        *request.version_mut() = Version::HTTP_11;
        let request = request.map(|body| {
            if is_h2 && !body.is_end_stream() {
                Passing::upload(visitor.clone(), body).boxed()
            } else {
                body.boxed()
            }
        });

        let (mut response, connection) = if request.body().is_end_stream() {
            (self.origins.request(request).await?, None)
        } else {
            let (response, connection) = upload(request, origin).await?;
            (response, Some(connection))
        };
        let switched = response.status() == StatusCode::SWITCHING_PROTOCOLS;
        if switched {
            let visitor_side = visitor_side.context("the origin switched protocols unasked")?;
            let origin_side = hyper::upgrade::on(&mut response);
            let visitor = visitor.clone();
            // `serve` ends with the switch, so this has to look after the cut itself.
            tokio::spawn(async move {
                let copy = async {
                    let (Ok(visitor), Ok(origin)) = tokio::join!(visitor_side, origin_side) else {
                        return;
                    };
                    let (mut visitor, mut origin) = (TokioIo::new(visitor), TokioIo::new(origin));
                    let _ = tokio::io::copy_bidirectional(&mut visitor, &mut origin).await;
                };
                tokio::select! {
                    () = copy => {}
                    reason = visitor.cut() => debug!(reason, "cut a WebSocket"),
                }
            });
        }
        headers::rewrite_response(response.headers_mut(), switched);
        *response.version_mut() = Version::default();
        Ok(Some(response.map(|body| {
            if body.is_end_stream() {
                body.boxed()
            } else {
                Passing::answer(visitor.clone(), body, connection).boxed()
            }
        })))
    }
}

/// Sends a request with a body on a connection of its own, which ends together with the request. One
/// from the pool would stay as long as the origin does not read, with all the data it holds, also
/// after the visitor has left. The answer ends when the connection is dropped.
async fn upload(
    mut request: Request<Body>,
    origin: &Authority,
) -> anyhow::Result<(Response<Incoming>, AbortOnDropHandle<hyper::Result<()>>)> {
    let path = request.uri().path_and_query().cloned();
    *request.uri_mut() = path.context("a request without a path")?.into();
    let tcp = timeout(ORIGIN_CONNECT, TcpStream::connect(origin.as_str()))
        .await
        .context("the origin did not accept a connection in time")??;
    tcp.set_nodelay(true)?;
    let socket = SockRef::from(&tcp);
    socket.set_recv_buffer_size(ORIGIN_BUFFER as usize)?;
    socket.set_send_buffer_size(ORIGIN_BUFFER as usize)?;
    let (mut sender, connection) = http1::Builder::new()
        .max_buf_size(ORIGIN_CHUNK)
        .handshake(TokioIo::new(tcp))
        .await?;
    let connection = AbortOnDropHandle::new(tokio::spawn(connection));
    let response = sender.send_request(request).await?;
    Ok((response, connection))
}

fn message(status: StatusCode) -> Response<Body> {
    let body = Full::from(format!("{status}\n")).map_err(|never| match never {});
    let mut response = Response::new(body.boxed());
    *response.status_mut() = status;
    let text = http::HeaderValue::from_static("text/plain; charset=utf-8");
    response.headers_mut().insert(CONTENT_TYPE, text);
    response
}
