//! The agent's own TLS and proxy code on a plain TCP port: what evapod does without the tunnel.

use std::sync::Arc;

use evapod_core::{
    config::{CertificateConfig, CertificateFiles, IngressConfig, SiteConfig},
    inflow::Visitor,
    limits::{self, WaitingRoom},
    proxy::{Proxy, Site},
};
use tokio::net::TcpListener;

pub async fn run(
    addr: &str,
    cert: &str,
    key: &str,
    host: &str,
    origin: &str,
) -> anyhow::Result<()> {
    let site = Arc::new(Site::new(&SiteConfig {
        hostname: host.into(),
        certificate: CertificateConfig::Files(CertificateFiles {
            cert_file: cert.into(),
            key_file: key.into(),
        }),
        rules: vec![IngressConfig {
            path: "/".into(),
            origin: origin.into(),
        }],
    })?);
    let proxy = Proxy::default();
    let room = WaitingRoom::new(limits::default_waiting_bytes(), 1 << 20);
    let listener = TcpListener::bind(addr).await?;
    loop {
        let (stream, visitor) = listener.accept().await?;
        stream.set_nodelay(true)?;
        let (proxy, site) = (proxy.clone(), site.clone());
        let visitor = Visitor::new(visitor.ip(), room.clone());
        tokio::spawn(async move { proxy.serve(stream, visitor, site).await });
    }
}
