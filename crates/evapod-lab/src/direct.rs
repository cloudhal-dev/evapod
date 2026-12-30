//! The agent's own TLS and proxy code on a plain TCP port: what evapod does without the tunnel.

use std::sync::Arc;

use evapod_core::{
    config::{CertificateConfig, CertificateFiles, IngressConfig, SiteConfig},
    inflow::Visitor,
    leaving::Leaving,
    limits::{self, WaitingRoom},
    proxy::{Proxy, TlsSite},
};
use tokio::net::TcpListener;

pub async fn run(
    addr: &str,
    cert: &str,
    key: &str,
    host: &str,
    origin: &str,
) -> anyhow::Result<()> {
    let site = Arc::new(TlsSite::new(&SiteConfig {
        hostname: host.into(),
        certificate: CertificateConfig::Files(CertificateFiles {
            cert_file: cert.into(),
            key_file: key.into(),
        }),
        rules: vec![IngressConfig {
            path: "/".into(),
            origin: origin.into(),
        }],
        shared: None,
    })?);
    let proxy = Proxy::new(Default::default());
    let room = WaitingRoom::new(limits::default_waiting_bytes());
    let listener = TcpListener::bind(addr).await?;
    loop {
        let (stream, visitor) = listener.accept().await?;
        stream.set_nodelay(true)?;
        let (proxy, site) = (proxy.clone(), site.clone());
        let visitor = Visitor::new(visitor.ip(), room.clone(), 0);
        let stay = Leaving::default().arrives();
        tokio::spawn(async move { proxy.serve(stream, visitor, site, &stay).await });
    }
}
