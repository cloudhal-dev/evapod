//! TLS server certificates, from files or from an authority.

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use anyhow::Context;
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{Accepted, ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use serde::{Deserialize, Serialize};
use tokio::task::AbortHandle;

use crate::{
    acme,
    config::{AcmeConfig, CertificateConfig, CertificateFiles},
    keys,
    state::now,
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

/// Returns the certificates too. A file that is read twice can have been renewed in between.
fn from_files(
    files: &CertificateFiles,
    alpn: &[&[u8]],
) -> anyhow::Result<(Arc<ServerConfig>, Vec<CertificateDer<'static>>)> {
    keys::require_private(&files.key_file)?;
    let chain = transport::read_certificates(&files.cert_file)?;
    let key = PrivateKeyDer::from_pem_file(&files.key_file)
        .with_context(|| format!("cannot read a key from {}", files.key_file.display()))?;
    let mut config = ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain.clone(), key)?;
    config.alpn_protocols = alpn.iter().map(|name| name.to_vec()).collect();
    Ok((Arc::new(config), chain))
}

/// From when and until when a certificate is valid, in seconds since 1970.
pub(crate) fn validity(certificate: &[u8]) -> anyhow::Result<(u64, u64)> {
    let (_, parsed) = x509_parser::parse_x509_certificate(certificate)?;
    // A date before 1970 is odd and no reason to refuse it: it says "since ever".
    let seconds = |time: x509_parser::time::ASN1Time| time.timestamp().max(0) as u64;
    let validity = parsed.validity();
    Ok((seconds(validity.not_before), seconds(validity.not_after)))
}

/// Two weeks before the end somebody should renew it, or in the last third of a short life.
const RENEW: u64 = 14 * 24 * 60 * 60;

/// Of the first certificate, which is the site's own.
fn dates(file: &Path, chain: Vec<CertificateDer<'static>>) -> anyhow::Result<Source> {
    let first = chain.first().context("no certificate")?;
    let (from, until) =
        validity(first).with_context(|| format!("cannot read the dates in {}", file.display()))?;
    Ok(Source::Files {
        until,
        late_at: until - RENEW.min(until.saturating_sub(from) / 3),
        chain,
    })
}

/// For asking a server. It trusts the public authorities, and the one in `ca_file` too.
pub(crate) fn for_asking(ca_file: Option<&Path>) -> anyhow::Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(file) = ca_file {
        roots.add_parsable_certificates(transport::read_certificates(file)?);
    }
    Ok(ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

fn read_authority(config: &AcmeConfig) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let file = config.ca_file.as_deref();
    Ok(file
        .map(transport::read_certificates)
        .transpose()?
        .unwrap_or_default())
}

/// How the certificate of a host name is doing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CertificateState {
    /// The owner has to renew it, and then evapod has to read its configuration again.
    Files {
        /// In seconds since 1970.
        until: u64,
        /// When it is time to renew it.
        late_at: u64,
    },
    /// Not there yet.
    Ordered,
    /// From the authority, and renewed by itself.
    Issued {
        /// In seconds since 1970.
        until: u64,
        /// If it is still this one then, renewing has failed for a long time.
        late_at: u64,
        /// Why the last try to renew it failed.
        problem: Option<String>,
    },
    /// There is none, and evapod tries again later.
    Problem(String),
}

/// The TLS settings of one host name: a site of an agent, or the gateway's relay.
#[derive(Debug)]
pub struct HostCertificate {
    config: CertificateConfig,
    clients: Arc<ServerConfig>,
    source: Source,
    /// What clients see until this one is there and valid.
    before: Option<Arc<ServerConfig>>,
}

#[derive(Debug)]
enum Source {
    Files {
        until: u64,
        late_at: u64,
        chain: Vec<CertificateDer<'static>>,
    },
    Acme(Acme),
}

#[derive(Debug)]
struct Acme {
    /// Answers only the certificate authority's check.
    check: Arc<ServerConfig>,
    shown: Arc<acme::Shown>,
    /// What was in `ca_file`.
    authority: Vec<CertificateDer<'static>>,
    orders: Mutex<Orders>,
}

/// Whether somebody looks after the certificate.
enum Orders {
    NotYet(Box<acme::Keeper>),
    Begun(AbortHandle),
    Stopped,
}

impl std::fmt::Debug for Orders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotYet(_) => "NotYet",
            Self::Begun(_) => "Begun",
            Self::Stopped => "Stopped",
        })
    }
}

impl Acme {
    fn stop_orders(&self) {
        let mut orders = self.orders.lock().expect("no panic while held");
        if let Orders::Begun(task) = std::mem::replace(&mut *orders, Orders::Stopped) {
            task.abort();
        }
    }
}

impl Drop for Acme {
    fn drop(&mut self) {
        self.stop_orders();
    }
}

#[derive(Debug)]
struct ForClients(Arc<acme::Shown>);

impl ResolvesServerCert for ForClients {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.certificate()
    }
}

#[derive(Debug)]
struct ForChecks(Arc<acme::Shown>);

impl ResolvesServerCert for ForChecks {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.check()
    }
}

/// How a host name answers a certificate authority's check.
pub(crate) fn for_checks(shown: Arc<acme::Shown>) -> Arc<ServerConfig> {
    with_resolver(Arc::new(ForChecks(shown)), &[acme::CHECK_ALPN])
}

impl HostCertificate {
    /// `alpn` is what clients are offered. An authority hears nothing before [`Self::begin_orders`].
    pub fn new(hostname: &str, config: &CertificateConfig, alpn: &[&[u8]]) -> anyhow::Result<Self> {
        match config {
            CertificateConfig::Files(files) => {
                let (clients, chain) = from_files(files, alpn)?;
                Ok(Self {
                    config: config.clone(),
                    clients,
                    source: dates(&files.cert_file, chain)?,
                    before: None,
                })
            }
            CertificateConfig::Acme(acme) => {
                // Before the keeper reads it too: if somebody changes it in between, the next change notices.
                let authority = read_authority(acme)?;
                let shown = Arc::new(acme::Shown::default());
                let keeper = acme::Keeper::new(hostname, acme, shown.clone())?;
                Ok(Self {
                    config: config.clone(),
                    clients: with_resolver(Arc::new(ForClients(shown.clone())), alpn),
                    source: Source::Acme(Acme {
                        check: for_checks(shown.clone()),
                        shown,
                        authority,
                        orders: Mutex::new(Orders::NotYet(keeper.into())),
                    }),
                    before: None,
                })
            }
        }
    }

    /// Whether [`Self::new`] would take this. It leaves no trace, so it does not see whether an authority's certificate
    /// could be kept.
    pub fn check(hostname: &str, config: &CertificateConfig) -> anyhow::Result<()> {
        match config {
            CertificateConfig::Files(_) => Self::new(hostname, config, &[]).map(drop),
            CertificateConfig::Acme(acme) => acme::check(hostname, acme).map(drop),
        }
    }

    /// Shows the certificate that is kept, and orders one when it is time, in the background. Must run inside a
    /// Tokio runtime.
    pub fn begin_orders(&self) {
        let Some(acme) = self.acme() else { return };
        let mut orders = acme.orders.lock().expect("no panic while held");
        if let Orders::NotYet(_) = *orders
            && let Orders::NotYet(keeper) = std::mem::replace(&mut *orders, Orders::Stopped)
        {
            *orders = Orders::Begun(tokio::spawn(keeper.run()).abort_handle());
        }
    }

    /// Orders none and renews none from now on. What is there stays.
    pub fn stop_orders(&self) {
        if let Some(acme) = self.acme() {
            acme.stop_orders();
        }
    }

    #[cfg(test)]
    pub fn is_ordering(&self) -> bool {
        let orders = self.acme().map(|acme| acme.orders.lock().unwrap());
        orders.is_some_and(|orders| matches!(*orders, Orders::Begun(_)))
    }

    /// What a change of the configuration to `config` means: `None` if this one can stay. Files are read
    /// again, because the owner may have renewed what is in them.
    pub fn changed(
        &self,
        hostname: &str,
        config: &CertificateConfig,
        alpn: &[&[u8]],
    ) -> anyhow::Result<Option<Self>> {
        let is_same = self.config == *config;
        if let (true, Some(known), CertificateConfig::Acme(acme)) = (is_same, self.acme(), config)
            && known.authority == read_authority(acme)?
        {
            return Ok(None);
        }
        let mut new = Self::new(hostname, config, alpn)?;
        if new.acme().is_some() {
            new.before = Some(self.for_clients());
        }
        let is_same = is_same
            && matches!((&self.source, &new.source),
                (Source::Files { chain, .. }, Source::Files { chain: new, .. }) if chain == new);
        Ok((!is_same).then_some(new))
    }

    fn acme(&self) -> Option<&Acme> {
        match &self.source {
            Source::Files { .. } => None,
            Source::Acme(acme) => Some(acme),
        }
    }

    /// For `evapod status`.
    pub fn state(&self) -> CertificateState {
        let acme = match &self.source {
            Source::Files { until, late_at, .. } => {
                return CertificateState::Files {
                    until: *until,
                    late_at: *late_at,
                };
            }
            Source::Acme(acme) => acme,
        };
        match acme.shown.progress() {
            (Some((until, late_at)), problem) if until > now() => CertificateState::Issued {
                until,
                late_at,
                problem,
            },
            (_, Some(problem)) => CertificateState::Problem(problem),
            (_, None) => CertificateState::Ordered,
        }
    }

    /// The DNS record that lets only this evapod get certificates for the name.
    pub fn caa(&self) -> Option<String> {
        self.acme()?.shown.caa()
    }

    /// Picks the settings for one connection. The second value is true when the connection is a
    /// certificate authority's check, which ends after the handshake.
    pub fn choose(&self, accepted: &Accepted) -> (Arc<ServerConfig>, bool) {
        match self.for_checks() {
            Some(check) if acme::is_check(&accepted.client_hello()) => (check, true),
            _ => (self.for_clients(), false),
        }
    }

    /// Whether there is one to show. Until the first order is done there is none.
    pub fn is_there(&self) -> bool {
        self.acme()
            .is_none_or(|acme| acme.shown.certificate().is_some())
    }

    pub fn for_clients(&self) -> Arc<ServerConfig> {
        // One that was kept in the folder can have run out long ago.
        let is_valid = || {
            self.acme()
                .and_then(|acme| acme.shown.progress().0)
                .is_some_and(|(until, _)| until > now())
        };
        match &self.before {
            Some(before) if !is_valid() => before.clone(),
            _ => self.clients.clone(),
        }
    }

    /// `None` if the certificate does not come from an authority.
    pub fn for_checks(&self) -> Option<Arc<ServerConfig>> {
        Some(self.acme()?.check.clone())
    }
}

#[cfg(test)]
mod tests {
    use rustls::{
        ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConnection,
        crypto::CryptoProvider,
        pki_types::{CertificateDer, ServerName},
    };

    use super::*;
    use crate::transport::POST_QUANTUM;

    #[tokio::test]
    async fn no_certificate_is_ordered_after_the_orders_were_stopped() {
        let folder = tempfile::tempdir().unwrap();
        let config = CertificateConfig::Acme(crate::config::AcmeConfig {
            directory_url: "https://127.0.0.1:1/dir".into(),
            cache_dir: folder.path().join("acme"),
            ca_file: None,
            check_address: None,
        });
        let certificate = HostCertificate::new("app.example.com", &config, HTTP_ALPN).unwrap();
        certificate.begin_orders();
        let task = match &*certificate.acme().unwrap().orders.lock().unwrap() {
            Orders::Begun(task) => task.clone(),
            other => panic!("{other:?}"),
        };
        assert!(!task.is_finished());
        certificate.stop_orders();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(task.is_finished());
        // It does not begin again either: a certificate that was replaced has nothing to say any more.
        certificate.begin_orders();
        let orders = certificate.acme().unwrap().orders.lock().unwrap();
        assert!(matches!(*orders, Orders::Stopped));
    }

    fn files(dir: &std::path::Path) -> CertificateConfig {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(["app.example.com".to_owned()]).unwrap();
        let files = CertificateFiles {
            cert_file: dir.join("cert.pem"),
            key_file: dir.join("key.pem"),
        };
        std::fs::write(&files.cert_file, params.self_signed(&key).unwrap().pem()).unwrap();
        write_private(&files.key_file, &key.serialize_pem());
        CertificateConfig::Files(files)
    }

    #[test]
    fn visitors_see_the_certificate_from_before_until_the_new_one_is_there() {
        const NAME: &str = "app.example.com";
        let dir = tempfile::tempdir().unwrap();
        let config = files(dir.path());
        let first = HostCertificate::new(NAME, &config, HTTP_ALPN).unwrap();
        let change = |from: &HostCertificate, to: &_| from.changed(NAME, to, HTTP_ALPN).unwrap();
        assert!(change(&first, &config).is_none());

        let acme = |folder: &str| {
            CertificateConfig::Acme(crate::config::AcmeConfig {
                directory_url: "https://127.0.0.1:1/dir".into(),
                cache_dir: dir.path().join(folder),
                ca_file: None,
                check_address: None,
            })
        };
        let ordered = change(&first, &acme("one")).unwrap();
        assert!(!ordered.is_there());
        assert!(Arc::ptr_eq(&ordered.for_clients(), &first.for_clients()));
        assert!(change(&ordered, &acme("one")).is_none());
        // Also after another change, when none of the two has come.
        let again = change(&ordered, &acme("two")).unwrap();
        assert!(Arc::ptr_eq(&again.for_clients(), &first.for_clients()));

        let renewed = change(&first, &files(dir.path())).unwrap();
        assert!(!Arc::ptr_eq(&renewed.for_clients(), &first.for_clients()));
    }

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
        let mut server = ServerConnection::new(from_files(&files, HTTP_ALPN).unwrap().0).unwrap();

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
    fn a_certificate_from_files_is_late_in_the_last_two_weeks_or_the_last_third() {
        const DAY: i64 = 86400;
        let dates = |from: i64, until: i64| {
            let folder = tempfile::tempdir().unwrap();
            let mut params = rcgen::CertificateParams::new(["a.example".to_owned()]).unwrap();
            let date = |seconds| time::OffsetDateTime::from_unix_timestamp(seconds).unwrap();
            (params.not_before, params.not_after) = (date(from), date(until));
            let key = rcgen::KeyPair::generate().unwrap();
            let file = folder.path().join("a.pem");
            std::fs::write(&file, params.self_signed(&key).unwrap().pem()).unwrap();
            match super::dates(&file, transport::read_certificates(&file).unwrap()).unwrap() {
                Source::Files { until, late_at, .. } => (until as i64, late_at as i64),
                Source::Acme(_) => panic!("not from files"),
            }
        };
        let start = 20_000 * DAY;
        assert_eq!(
            dates(start, start + 90 * DAY),
            (start + 90 * DAY, start + 76 * DAY)
        );
        assert_eq!(
            dates(start, start + 6 * DAY),
            (start + 6 * DAY, start + 4 * DAY)
        );
        // Older than the time that computers count from.
        assert_eq!(dates(-7300 * DAY, start), (start, start - 14 * DAY));
        assert_eq!(dates(-7300 * DAY, -1), (0, 0));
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
