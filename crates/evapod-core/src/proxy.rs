//! Terminates a visitor's TLS and proxies its HTTP requests to the origin.

use std::{convert::Infallible, net::IpAddr, sync::Arc, time::Duration};

use anyhow::Context;
use bytes::Bytes;
use http::{Request, Response, StatusCode, Version, header::CONTENT_TYPE, uri::Scheme};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::timeout,
};
use tokio_rustls::LazyConfigAcceptor;
use tracing::debug;

use crate::{
    certs::SiteCertificate,
    config::SiteConfig,
    headers,
    ingress::{Ingress, request_host},
};

type Body = BoxBody<Bytes, hyper::Error>;

const TLS_HANDSHAKE: Duration = Duration::from_secs(10);
const ORIGIN_CONNECT: Duration = Duration::from_secs(5);
/// Shorter than the 5 seconds after which a common origin (Node.js) closes an idle connection, so
/// a request does not race with that close.
const ORIGIN_IDLE: Duration = Duration::from_secs(4);
const MAX_H2_STREAMS: u32 = 256;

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
    origins: Client<HttpConnector, Incoming>,
}

impl Default for Proxy {
    fn default() -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(ORIGIN_CONNECT));
        Self {
            origins: Client::builder(TokioExecutor::new())
                .pool_timer(TokioTimer::new())
                .pool_idle_timeout(ORIGIN_IDLE)
                .build(connector),
        }
    }
}

impl Proxy {
    /// Serves one visitor connection until it ends. `visitor` must come from the gateway or, in a
    /// direct setup, from the socket.
    pub async fn serve<IO>(&self, io: IO, visitor: IpAddr, site: Arc<Site>) -> anyhow::Result<()>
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

        let mut server = auto::Builder::new(TokioExecutor::new());
        server.http1().timer(TokioTimer::new());
        server
            .http2()
            .timer(TokioTimer::new())
            .max_concurrent_streams(MAX_H2_STREAMS)
            .keep_alive_interval(Duration::from_secs(30));
        let service = service_fn(|request| {
            let (proxy, site) = (self.clone(), site.clone());
            async move { Ok::<_, Infallible>(proxy.answer(request, visitor, &site).await) }
        });
        server
            .serve_connection_with_upgrades(TokioIo::new(tls), service)
            .await
            .map_err(|error| anyhow::anyhow!(error))
    }

    async fn answer(
        &self,
        request: Request<Incoming>,
        visitor: IpAddr,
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
        visitor: IpAddr,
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
        headers::rewrite_request(request.headers_mut(), visitor, &site.hostname, websocket);
        *request.version_mut() = Version::HTTP_11;

        let mut response = self.origins.request(request).await?;
        let switched = response.status() == StatusCode::SWITCHING_PROTOCOLS;
        if switched {
            let visitor_side = visitor_side.context("the origin switched protocols unasked")?;
            let origin_side = hyper::upgrade::on(&mut response);
            tokio::spawn(async move {
                let (Ok(visitor), Ok(origin)) = tokio::join!(visitor_side, origin_side) else {
                    return;
                };
                let (mut visitor, mut origin) = (TokioIo::new(visitor), TokioIo::new(origin));
                let _ = tokio::io::copy_bidirectional(&mut visitor, &mut origin).await;
            });
        }
        headers::rewrite_response(response.headers_mut(), switched);
        *response.version_mut() = Version::default();
        Ok(Some(response.map(BodyExt::boxed)))
    }
}

fn message(status: StatusCode) -> Response<Body> {
    let body = Full::from(format!("{status}\n")).map_err(|never| match never {});
    let mut response = Response::new(body.boxed());
    *response.status_mut() = status;
    let text = http::HeaderValue::from_static("text/plain; charset=utf-8");
    response.headers_mut().insert(CONTENT_TYPE, text);
    response
}
