//! TLS server certificates, from files or by ACME.

use std::{convert::Infallible, sync::Arc};

use anyhow::Context;
use futures_util::StreamExt;
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{PrivateKeyDer, pem::PemObject},
    server::{Accepted, ResolvesServerCert},
};
use tokio::task::AbortHandle;
use tokio_rustls_acme::{AcmeConfig as AcmeClient, acme::ACME_TLS_ALPN_NAME, caches::DirCache};
use tracing::{info, warn};

use crate::{
    config::{AcmeConfig, CertificateConfig, CertificateFiles},
    keys,
    transport::{self, crypto_provider},
};

/// What a site offers visitors.
pub const HTTP_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

fn with_resolver(resolver: Arc<dyn ResolvesServerCert>, alpn: &[&[u8]]) -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("the provider supports the default versions")
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = alpn.iter().map(|name| name.to_vec()).collect();
    Arc::new(config)
}

pub fn from_files(files: &CertificateFiles, alpn: &[&[u8]]) -> anyhow::Result<Arc<ServerConfig>> {
    keys::require_private(&files.key_file)?;
    let chain = transport::read_certificates(&files.cert_file)?;
    let key = PrivateKeyDer::from_pem_file(&files.key_file)
        .with_context(|| format!("cannot read a key from {}", files.key_file.display()))?;
    let mut config = ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    config.alpn_protocols = alpn.iter().map(|name| name.to_vec()).collect();
    Ok(Arc::new(config))
}

/// The TLS settings of one site.
#[derive(Debug)]
pub struct SiteCertificate {
    visitors: Arc<ServerConfig>,
    acme: Option<Acme>,
}

#[derive(Debug)]
struct Acme {
    /// Answers only the certificate authority's TLS-ALPN-01 check.
    challenge: Arc<ServerConfig>,
    task: AbortHandle,
}

impl Drop for Acme {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl SiteCertificate {
    /// Must run inside a Tokio runtime: ACME orders and renews in the background.
    pub fn new(hostname: &str, config: &CertificateConfig) -> anyhow::Result<Self> {
        match config {
            CertificateConfig::Files(files) => Ok(Self {
                visitors: from_files(files, HTTP_ALPN)?,
                acme: None,
            }),
            CertificateConfig::Acme(config) => Self::order(hostname, config),
        }
    }

    fn order(hostname: &str, config: &AcmeConfig) -> anyhow::Result<Self> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots());
        if let Some(path) = &config.ca_file {
            roots.add_parsable_certificates(transport::read_certificates(path)?);
        }
        let client = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client: AcmeClient<Infallible> =
            AcmeClient::new_with_client_tls_config([hostname], Arc::new(client));
        let mut state = client
            .directory(&config.directory_url)
            .cache(DirCache::new(config.cache_dir.clone()))
            .state();
        let resolver = state.resolver();
        let hostname = hostname.to_owned();
        let task = tokio::spawn(async move {
            while let Some(event) = state.next().await {
                match event {
                    Ok(event) => info!(hostname, ?event, "certificate"),
                    Err(error) => warn!(hostname, ?error, "certificate"),
                }
            }
        });
        Ok(Self {
            visitors: with_resolver(resolver.clone(), HTTP_ALPN),
            acme: Some(Acme {
                challenge: with_resolver(resolver, &[ACME_TLS_ALPN_NAME]),
                task: task.abort_handle(),
            }),
        })
    }

    /// Picks the settings for one connection. The second value is true when the connection is a
    /// certificate authority's check, which ends after the handshake.
    pub fn choose(&self, accepted: &Accepted) -> (Arc<ServerConfig>, bool) {
        let is_check = accepted
            .client_hello()
            .alpn()
            .is_some_and(|names| names.eq([ACME_TLS_ALPN_NAME]));
        match &self.acme {
            Some(acme) if is_check => (acme.challenge.clone(), true),
            _ => (self.visitors.clone(), false),
        }
    }
}

fn webpki_roots() -> impl Iterator<Item = rustls::pki_types::TrustAnchor<'static>> {
    webpki_roots::TLS_SERVER_ROOTS.iter().cloned()
}
