//! TLS server certificates, from files or by ACME.

use std::{
    convert::Infallible,
    fmt,
    sync::{Arc, Mutex},
};

use anyhow::Context;
use futures_util::StreamExt;
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{PrivateKeyDer, pem::PemObject},
    server::{Accepted, ResolvesServerCert},
};
use serde::{Deserialize, Serialize};
use tokio::task::AbortHandle;
use tokio_rustls_acme::{
    AcmeConfig as AcmeClient, EventOk, acme::ACME_TLS_ALPN_NAME, caches::DirCache,
};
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

/// How a site's certificate is doing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CertificateState {
    Files,
    /// Ordered from the authority, and not there yet.
    Ordered,
    /// Came from the authority, and is renewed by itself.
    Issued,
    /// The authority is asked again later.
    Problem(String),
}

impl fmt::Display for CertificateState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Files => f.write_str("from files"),
            Self::Ordered => f.write_str("ordered, not there yet"),
            Self::Issued => f.write_str("there, and renewed by itself"),
            Self::Problem(problem) => write!(f, "a problem: {problem}"),
        }
    }
}

/// The TLS settings of one site.
#[derive(Debug)]
pub struct SiteCertificate {
    visitors: Arc<ServerConfig>,
    acme: Option<Acme>,
    state: Arc<Mutex<CertificateState>>,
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
                state: Arc::new(Mutex::new(CertificateState::Files)),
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
        let shown = Arc::new(Mutex::new(CertificateState::Ordered));
        let show = shown.clone();
        let task = tokio::spawn(async move {
            let show = |state| *show.lock().expect("no panic while held") = state;
            while let Some(event) = state.next().await {
                match event {
                    Ok(event) => {
                        info!(hostname, ?event, "certificate");
                        if matches!(
                            event,
                            EventOk::DeployedCachedCert | EventOk::DeployedNewCert
                        ) {
                            show(CertificateState::Issued);
                        }
                    }
                    Err(error) => {
                        warn!(hostname, ?error, "certificate");
                        show(CertificateState::Problem(error.to_string()));
                    }
                }
            }
        });
        Ok(Self {
            visitors: with_resolver(resolver.clone(), HTTP_ALPN),
            acme: Some(Acme {
                challenge: with_resolver(resolver, &[ACME_TLS_ALPN_NAME]),
                task: task.abort_handle(),
            }),
            state: shown,
        })
    }

    /// For `evapod status`.
    pub fn state(&self) -> CertificateState {
        self.state.lock().expect("no panic while held").clone()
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

#[cfg(test)]
mod tests {
    use rustls::{
        ClientConfig, ClientConnection, NamedGroup, ServerConnection,
        crypto::CryptoProvider,
        pki_types::{CertificateDer, ServerName},
    };

    use super::*;
    use crate::transport::POST_QUANTUM;

    fn write_private(path: &std::path::Path, text: &str) {
        std::fs::write(path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    /// What a visitor that offers `groups`, in this order, agrees on with a site.
    fn agreed(groups: &[NamedGroup]) -> Option<NamedGroup> {
        let dir = tempfile::tempdir().unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(["app.example.com".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let files = CertificateFiles {
            cert_file: dir.path().join("cert.pem"),
            key_file: dir.path().join("key.pem"),
        };
        std::fs::write(&files.cert_file, cert.pem()).unwrap();
        write_private(&files.key_file, &key.serialize_pem());
        let mut server = ServerConnection::new(from_files(&files, HTTP_ALPN).unwrap()).unwrap();

        let known = crypto_provider();
        let find = |name: &NamedGroup| known.kx_groups.iter().find(|group| group.name() == *name);
        let provider = CryptoProvider {
            kx_groups: groups.iter().map(|name| *find(name).unwrap()).collect(),
            ..(*known).clone()
        };
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(cert)).unwrap();
        let client = ClientConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from("app.example.com").unwrap();
        let mut client = ClientConnection::new(client.into(), name).unwrap();
        while client.is_handshaking() || server.is_handshaking() {
            let mut bytes = Vec::new();
            client.write_tls(&mut bytes).unwrap();
            server.read_tls(&mut bytes.as_slice()).unwrap();
            server.process_new_packets().unwrap();
            bytes.clear();
            server.write_tls(&mut bytes).unwrap();
            client.read_tls(&mut bytes.as_slice()).unwrap();
            client.process_new_packets().unwrap();
        }
        let group = server.negotiated_key_exchange_group()?;
        Some(group.name())
    }

    #[test]
    fn a_visitor_that_can_gets_a_post_quantum_key_exchange() {
        assert_eq!(
            agreed(&[POST_QUANTUM, NamedGroup::X25519]),
            Some(POST_QUANTUM)
        );
        // Also when it would rather have the older one.
        assert_eq!(
            agreed(&[NamedGroup::X25519, POST_QUANTUM]),
            Some(POST_QUANTUM)
        );
    }

    #[test]
    fn an_older_visitor_is_not_locked_out() {
        assert_eq!(agreed(&[NamedGroup::X25519]), Some(NamedGroup::X25519));
    }
}
