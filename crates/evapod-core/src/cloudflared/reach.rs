//! Finds out whether visitors of a site arrive here.
//!
//! Between a name and this process are the DNS, Cloudflare's settings, the tunnel's list of names and
//! `cloudflared`. evapod can see none of them, so it asks for its own site as a visitor would and looks
//! whether the question arrives.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, bail, ensure};
use bytes::Bytes;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{body::Incoming, client::conn::http1};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, pki_types::ServerName};
use serde::{Deserialize, Serialize};
use tokio::{
    net::{TcpStream, lookup_host},
    time::timeout,
};
use tokio_rustls::TlsConnector;
use tokio_util::task::AbortOnDropHandle;

use crate::{certs, config::CloudflareConfig, transport::SecretKey};

const ANSWER: Duration = Duration::from_secs(10);
const PATH: &str = "/.well-known/evapod/";

/// Whether visitors of a site arrive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Reach {
    /// Nobody has looked yet.
    Unknown,
    Here,
    /// And why not.
    No(String),
}

/// A question that only this process knows the answer to.
#[derive(Debug)]
pub struct Check {
    path: String,
    answer: String,
    tls: Arc<ClientConfig>,
    address: Option<SocketAddr>,
}

impl Check {
    pub fn new(config: &CloudflareConfig) -> anyhow::Result<Self> {
        let random = || SecretKey::generate().public().to_string();
        let mut tls = certs::for_asking(config.check_ca_file.as_deref())?;
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            path: format!("{PATH}{}", random()),
            answer: random(),
            tls: Arc::new(tls),
            address: config.check_address,
        })
    }

    /// The answer, if this is the question.
    pub fn answer(&self, request: &Request<Incoming>) -> Option<String> {
        (request.uri().path() == self.path).then(|| self.answer.clone())
    }

    pub async fn ask(&self, hostname: &str) -> Reach {
        match timeout(ANSWER, self.meet_ourselves(hostname)).await {
            Ok(Ok(())) => Reach::Here,
            Ok(Err(error)) => Reach::No(format!("{error:#}")),
            Err(_) => Reach::No("there is no answer in time".into()),
        }
    }

    async fn meet_ourselves(&self, hostname: &str) -> anyhow::Result<()> {
        let addresses: Vec<_> = match self.address {
            Some(address) => vec![address],
            None => match lookup_host((hostname, 443)).await {
                Ok(found) => found.collect(),
                Err(_) => bail!("the name has no address in the DNS"),
            },
        };
        let tcp = TcpStream::connect(addresses.as_slice())
            .await
            .context("cannot connect to where the name points")?;
        let tls = TlsConnector::from(self.tls.clone())
            .connect(ServerName::try_from(hostname.to_owned())?, tcp)
            .await
            .context("no TLS connection to where the name points")?;
        let (mut sender, connection) = http1::handshake(TokioIo::new(tls)).await?;
        let _connection = AbortOnDropHandle::new(tokio::spawn(connection));
        let request = Request::get(&self.path)
            .header(header::HOST, hostname)
            .header(header::USER_AGENT, "evapod")
            .body(Empty::<Bytes>::new())?;
        let answer = sender.send_request(request).await?;
        let (status, server) = (answer.status(), answer.headers().get(header::SERVER));
        let server = server.and_then(|name| name.to_str().ok()).unwrap_or("it");
        ensure!(
            status == StatusCode::OK,
            "{server} answers with {status}, and the question did not arrive here"
        );
        let body = Limited::new(answer.into_body(), 1024).collect().await;
        let is_ours = body.is_ok_and(|body| body.to_bytes() == self.answer);
        ensure!(is_ours, "something else answers there");
        Ok(())
    }
}
