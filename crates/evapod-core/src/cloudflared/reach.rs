//! Finds out whether visitors of a site arrive here.
//!
//! Between a name and this process are the DNS, Cloudflare's settings, the tunnel's list of names and
//! `cloudflared`. evapod can see none of them, so it asks for its own site as a visitor would and looks
//! whether the question arrives.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, bail, ensure};
use bytes::Bytes;
use http::{HeaderMap, Request, StatusCode, Uri, header};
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
    /// Cloudflare lets only some visitors through, and evapod is none of them. The owner wanted that, such
    /// as a login, so it is no fault. It also hides one.
    Guarded(String),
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
            Ok(Ok(reach)) => reach,
            Ok(Err(error)) => Reach::No(format!("{error:#}")),
            Err(_) => Reach::No("there is no answer in time".into()),
        }
    }

    async fn meet_ourselves(&self, hostname: &str) -> anyhow::Result<Reach> {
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
        if let Some(guard) = guard(answer.status(), answer.headers()) {
            return Ok(Reach::Guarded(guard));
        }
        let (status, server) = (answer.status(), answer.headers().get(header::SERVER));
        let server = server.and_then(|name| name.to_str().ok()).unwrap_or("it");
        ensure!(
            status == StatusCode::OK,
            "{server} answers with {status}, and the question did not arrive here"
        );
        let body = Limited::new(answer.into_body(), 1024).collect().await;
        let is_ours = body.is_ok_and(|body| body.to_bytes() == self.answer);
        ensure!(is_ours, "something else answers there");
        Ok(Reach::Here)
    }
}

/// What Cloudflare answers itself, when a login or a check for browsers stands in front of a site.
fn guard(status: StatusCode, headers: &HeaderMap) -> Option<String> {
    let text = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    let is_cloudflare = text("server") == Some("cloudflare");
    let target = text("location").and_then(|to| to.parse::<Uri>().ok());
    let is_login = target
        .as_ref()
        .and_then(Uri::host)
        .is_some_and(|host| host.ends_with(".cloudflareaccess.com"));
    match status {
        _ if is_cloudflare && status.is_redirection() && is_login => {
            Some("a login at Cloudflare stands in front of it".into())
        }
        // Without this header a refusal can also come from an old web server behind Cloudflare.
        _ if is_cloudflare && text("cf-mitigated") == Some("challenge") => {
            Some("Cloudflare checks there whether a visitor has a browser".into())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use http::{HeaderName, HeaderValue};

    use super::*;

    #[test]
    fn a_login_in_front_of_a_site_is_no_fault() {
        let is_guard = |status: u16, headers: &[(&'static str, &'static str)]| {
            let headers = headers.iter().map(|(name, value)| {
                let value = HeaderValue::from_static(value);
                (HeaderName::from_static(name), value)
            });
            guard(StatusCode::from_u16(status).unwrap(), &headers.collect()).is_some()
        };
        let cloudflare = ("server", "cloudflare");
        let nginx = ("server", "nginx");
        let login = (
            "location",
            "https://team.cloudflareaccess.com/cdn-cgi/access/login/app.example.com",
        );
        let check = ("cf-mitigated", "challenge");
        assert!(is_guard(302, &[cloudflare, login]));
        assert!(is_guard(403, &[cloudflare, check]));
        assert!(!is_guard(302, &[nginx, login]));
        assert!(!is_guard(403, &[nginx, check]));
        for elsewhere in [
            "https://elsewhere.example.com/",
            "https://notcloudflareaccess.com/",
        ] {
            assert!(!is_guard(302, &[cloudflare, ("location", elsewhere)]));
        }
        // An old web server behind Cloudflare, a record that leads to somebody else's tunnel, nothing
        // there, and a tunnel that is not connected.
        for status in [401, 403, 404, 530] {
            assert!(!is_guard(status, &[cloudflare]));
        }
    }
}
