//! A visitor: opens connections to a target and sends requests on them.

use std::{convert::Infallible, net::SocketAddr, path::Path, sync::Arc};

use anyhow::{Context, bail};
use bytes::Bytes;
use http_body_util::{Empty, combinators::BoxBody};
use hyper::{
    Request, Response, Uri,
    body::Incoming,
    client::conn::{http1, http2},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;

pub type Body = BoxBody<Bytes, Infallible>;

pub fn empty() -> Body {
    BoxBody::new(Empty::new())
}

#[derive(Clone)]
pub struct Target {
    addr: SocketAddr,
    pub host: String,
    /// `None` speaks plain HTTP.
    roots: Option<Arc<RootCertStore>>,
}

pub enum Sender {
    H1(http1::SendRequest<Body>),
    H2(http2::SendRequest<Body>),
}

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

impl Target {
    pub fn new(addr: &str, host: &str, ca: &str) -> anyhow::Result<Self> {
        let roots = if ca == "plain" {
            None
        } else {
            let mut roots = RootCertStore::empty();
            let found = evapod_core::transport::read_certificates(Path::new(ca))?;
            roots.add_parsable_certificates(found);
            Some(Arc::new(roots))
        };
        Ok(Self {
            addr: addr.parse()?,
            host: host.into(),
            roots,
        })
    }

    pub async fn open(&self, alpn: &str) -> anyhow::Result<Box<dyn Io>> {
        let tcp = TcpStream::connect(self.addr).await?;
        tcp.set_nodelay(true)?;
        let Some(roots) = &self.roots else {
            return Ok(Box::new(tcp));
        };
        // A new configuration has no session to resume, so every handshake is a full one.
        let provider = evapod_core::transport::crypto_provider();
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        config.alpn_protocols = vec![alpn.into()];
        let name = ServerName::try_from(self.host.clone())?;
        let tls = TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await?;
        let agreed = tls.get_ref().1.alpn_protocol();
        anyhow::ensure!(
            agreed == Some(alpn.as_bytes()),
            "got the protocol {agreed:?}"
        );
        Ok(Box::new(tls))
    }

    pub async fn connect(&self, version: &str) -> anyhow::Result<Sender> {
        match version {
            "h1" => {
                let io = TokioIo::new(self.open("http/1.1").await?);
                let (sender, connection) = http1::handshake(io).await?;
                tokio::spawn(connection.with_upgrades());
                Ok(Sender::H1(sender))
            }
            "h2" => {
                let io = TokioIo::new(self.open("h2").await?);
                let (sender, connection) = http2::Builder::new(TokioExecutor::new())
                    .adaptive_window(true)
                    .handshake(io)
                    .await?;
                tokio::spawn(connection);
                Ok(Sender::H2(sender))
            }
            other => bail!("unknown version {other}"),
        }
    }

    pub fn request(&self, sender: &Sender, method: &str, path: &str) -> http::request::Builder {
        let builder = Request::builder().method(method);
        match sender {
            Sender::H1(_) => builder.uri(path).header("host", &self.host),
            Sender::H2(_) => {
                let uri = Uri::builder().scheme("https").authority(self.host.as_str());
                builder.uri(uri.path_and_query(path).build().expect("a valid path"))
            }
        }
    }
}

impl Sender {
    pub async fn send(&mut self, request: Request<Body>) -> anyhow::Result<Response<Incoming>> {
        let response = match self {
            Self::H1(sender) => {
                sender.ready().await?;
                sender.send_request(request).await
            }
            Self::H2(sender) => sender.send_request(request).await,
        };
        response.context("no response")
    }
}
