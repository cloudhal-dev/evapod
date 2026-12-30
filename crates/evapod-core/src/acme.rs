//! Certificates from an authority: ordering (RFC 8555), proving who we are inside TLS on port 443
//! (TLS-ALPN-01, RFC 8737), and renewing when the authority wants it (RFC 9773).
//!
//! An authority counts every check that fails, and after a few it lets nobody try that name for a
//! while. So evapod first makes the connection that the authority is going to make, and orders
//! when it meets itself there. That tests the DNS, the gateway and the port in one go.

use std::{
    collections::BTreeMap,
    fs,
    future::Future,
    hash::{BuildHasher, Hasher, RandomState},
    net::SocketAddr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, bail, ensure};
use bytes::Bytes;
use http::{Request, header::USER_AGENT};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse,
    CertificateIdentifier, ChallengeType, Error, HttpClient, Identifier, NewAccount, NewOrder,
    Order, OrderStatus, Problem, RetryPolicy,
};
use rcgen::{CertificateParams, CustomExtension, DistinguishedName, KeyPair};
use rustls::{
    ClientConfig, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
    server::ClientHello,
    sign::CertifiedKey,
};
use serde::{Deserialize, Serialize};
use tokio::{
    net::{TcpStream, lookup_host},
    sync::OwnedMutexGuard,
    time::{sleep, timeout},
};
use tokio_rustls::TlsConnector;
use tracing::{info, warn};

use crate::{
    certs,
    config::AcmeConfig,
    files::{self, can_be_folder, create_private_folders, write_private},
    keys,
    state::now,
    status::plain,
    transport::crypto_provider,
};

/// The protocol name of an authority's check.
pub const CHECK_ALPN: &[u8] = b"acme-tls/1";

/// Whether a connection is an authority's check. Such a one ends after the handshake.
pub fn is_check(hello: &ClientHello<'_>) -> bool {
    hello.alpn().is_some_and(|names| names.eq([CHECK_ALPN]))
}

/// One question to the authority.
const REQUEST: Duration = Duration::from_secs(30);
/// How long it may take to check us, and then to sign.
const PATIENCE: RetryPolicy = RetryPolicy::new().timeout(Duration::from_secs(120));
const WHOLE_ORDER: Duration = Duration::from_secs(10 * 60);

const LOOKUP: Duration = Duration::from_secs(5);
const KNOCK: Duration = Duration::from_secs(10);
/// Failed looks before it is called a problem. The first ones come before an agent is connected.
const LOOKS_BEFORE_A_PROBLEM: u32 = 3;
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(60 * 60);
/// After each failed order. Let's Encrypt allows five failed checks per name and hour.
const AFTER_FAILURE: [Duration; 6] = [
    MINUTE,
    Duration::from_secs(5 * 60),
    Duration::from_secs(15 * 60),
    Duration::from_secs(30 * 60),
    HOUR,
    Duration::from_secs(3 * 60 * 60),
];

/// How long to wait for what.
#[derive(Debug, Clone, Copy)]
struct Pace {
    /// Between two looks whether we can be reached. It grows from the first to the second.
    look_again: [Duration; 2],
    /// Some networks do not let a machine reach its own public address, and the authority still can.
    /// So after this time we order without having met ourselves.
    order_anyway: Duration,
    /// When that has failed, the name probably leads to somebody else: an evapod that stands by for
    /// a move looks like this for months. So this long we only look, and order when we meet ourselves.
    order_anyway_again: Duration,
    after_failure: [Duration; 6],
}

const PACE: Pace = Pace {
    look_again: [Duration::from_secs(1), MINUTE],
    order_anyway: Duration::from_secs(10 * 60),
    order_anyway_again: Duration::from_secs(24 * 60 * 60),
    after_failure: AFTER_FAILURE,
};

/// How often the authority is asked when it wants us to renew: as often as it says, within these.
const ASK_AGAIN: [Duration; 2] = [MINUTE, Duration::from_secs(24 * 60 * 60)];

/// All names of one process share one account, so that one is made when several start at once.
static ACCOUNT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// What the TLS side needs and what `evapod status` shows.
#[derive(Debug, Default)]
pub struct Shown {
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    certificate: Option<Arc<CertifiedKey>>,
    /// The answer for a check that is under way.
    check: Option<Arc<CertifiedKey>>,
    until: u64,
    /// See [`certs::CertificateState::Issued`].
    late_at: u64,
    problem: Option<String>,
    caa: Option<String>,
}

impl Shown {
    fn change<T>(&self, change: impl FnOnce(&mut State) -> T) -> T {
        change(&mut self.state.lock().expect("no panic while held"))
    }

    pub fn certificate(&self) -> Option<Arc<CertifiedKey>> {
        self.change(|state| state.certificate.clone())
    }

    pub fn check(&self) -> Option<Arc<CertifiedKey>> {
        self.change(|state| state.check.clone())
    }

    /// Until when the certificate is valid and from when on that is alarming, in seconds since 1970, and
    /// what went wrong last.
    pub fn progress(&self) -> (Option<(u64, u64)>, Option<String>) {
        self.change(|state| {
            let times = (state.until, state.late_at);
            (
                state.certificate.is_some().then_some(times),
                state.problem.clone(),
            )
        })
    }

    /// The DNS record that lets only this evapod's account get certificates for the name.
    pub fn caa(&self) -> Option<String> {
        self.change(|state| state.caa.clone())
    }

    fn problem(&self, problem: impl Into<Option<String>>) {
        let problem = problem.into().map(|problem| plain(&problem));
        self.change(|state| state.problem = problem);
    }

    fn deploy(&self, certificate: &Certificate) {
        self.change(|state| {
            state.certificate = Some(certificate.key.clone());
            state.until = certificate.not_after;
            // The first try is at a sixth at the latest.
            state.late_at = certificate.renew_at(1.0 / 3.0);
        });
    }
}

/// Gets the certificate of one name and keeps it fresh.
pub struct Keeper {
    hostname: String,
    directory_url: String,
    /// Where the authority comes in, if not at port 443 of the name.
    check_address: Option<SocketAddr>,
    folder: PathBuf,
    http: Http,
    shown: Arc<Shown>,
    pace: Pace,
}

/// What can be seen without a trace on the disk or at the authority.
pub fn check(hostname: &str, config: &AcmeConfig) -> anyhow::Result<Http> {
    // It becomes a file name, and it can come from somebody else's code.
    ensure!(
        matches!(ServerName::try_from(hostname), Ok(ServerName::DnsName(_))),
        "{hostname:?} is not a host name"
    );
    can_be_folder(&config.cache_dir).with_context(|| {
        format!(
            "no certificate can be kept in {}",
            config.cache_dir.display()
        )
    })?;
    Http::new(config.ca_file.as_deref())
}

impl Keeper {
    /// An error if the certificate could not be kept: then every start would order another one.
    pub fn new(hostname: &str, config: &AcmeConfig, shown: Arc<Shown>) -> anyhow::Result<Self> {
        let http = check(hostname, config)?;
        let folder = config.cache_dir.join(folder_name(&config.directory_url));
        create_private_folders(&folder)?;
        // Two can try it at the same time, when one of them waited long for a disk.
        static TRIES: AtomicUsize = AtomicUsize::new(0);
        let number = TRIES.fetch_add(1, Ordering::Relaxed);
        let test = folder.join(format!("{hostname}.{number}.test"));
        write_private(&test, b"")
            .and_then(|()| Ok(fs::remove_file(&test)?))
            .with_context(|| format!("no certificate can be kept in {}", folder.display()))?;
        // One name for each file, see `turn`.
        let folder = folder.canonicalize()?;
        Ok(Self {
            hostname: hostname.to_owned(),
            directory_url: config.directory_url.clone(),
            check_address: config.check_address,
            http,
            folder,
            shown,
            pace: PACE,
        })
    }

    /// Never ends.
    pub async fn run(self) {
        match self.read_account().await {
            Ok(Some(account)) => self.show_caa(&account),
            Ok(None) => {}
            Err(error) => self.failed(&error),
        }
        let mut certificate = match self.read_certificate().await {
            Ok(certificate) => certificate,
            Err(error) => {
                warn!(
                    hostname = self.hostname,
                    error = format!("{error:#}"),
                    "the kept certificate"
                );
                None
            }
        };
        if let Some(certificate) = &certificate {
            self.shown.deploy(certificate);
        }
        loop {
            let mut replaces = None;
            if let Some(certificate) = &certificate {
                replaces = self.wait_until_due(certificate).await;
                info!(
                    hostname = self.hostname,
                    "the certificate is due for renewal"
                );
            }
            certificate = Some(self.obtain(replaces).await);
        }
    }

    fn failed(&self, error: &anyhow::Error) {
        let error = format!("{error:#}");
        warn!(
            hostname = self.hostname,
            error, "trouble with the certificate"
        );
        self.shown.problem(error);
    }

    /// Orders until there is a new certificate.
    async fn obtain(&self, mut replaces: Option<CertificateIdentifier<'static>>) -> Certificate {
        let mut pauses = self.pace.after_failure.into_iter();
        let mut pause = Duration::ZERO;
        let mut anyway = self.pace.order_anyway;
        loop {
            let met_ourselves = self.wait_until_reachable(anyway).await;
            info!(
                hostname = self.hostname,
                met_ourselves, "ordering a certificate"
            );
            let order = timeout(WHOLE_ORDER, self.order(replaces.take())).await;
            self.shown.change(|state| state.check = None);
            let (error, limited) = match order {
                Ok(Ok((certificate, pem))) => {
                    info!(
                        hostname = self.hostname,
                        until = certificate.not_after,
                        "a new certificate"
                    );
                    self.shown.deploy(&certificate);
                    let kept = keep(self.certificate_file(), pem.into()).await;
                    if certificate.renew_at(1.0) > now() {
                        match kept {
                            Ok(()) => self.shown.problem(None),
                            // It works until the next start, so it is no reason to order again.
                            Err(error) => self.failed(&error),
                        }
                        return certificate;
                    }
                    // Otherwise we would order without end.
                    let error = "the new certificate is due for renewal already; is this machine's \
                                 clock right?";
                    (anyhow::anyhow!(error), true)
                }
                Ok(Err(error)) => {
                    let limited = is_rate_limit(&error);
                    (error, limited)
                }
                Err(_) => (anyhow::anyhow!("the authority took too long"), false),
            };
            self.failed(&error);
            if limited || met_ourselves {
                pause = pauses.next().unwrap_or(pause);
                sleep(if limited { pause.max(HOUR) } else { pause }).await;
            }
            anyway = match met_ourselves {
                true => self.pace.order_anyway,
                false => self.pace.order_anyway_again,
            };
        }
    }

    /// Returns the certificate, and the text to keep.
    async fn order(
        &self,
        replaces: Option<CertificateIdentifier<'static>>,
    ) -> anyhow::Result<(Certificate, String)> {
        let account = self.account().await?;
        let names = [Identifier::Dns(self.hostname.clone())];
        let mut order = NewOrder::new(&names);
        if let Some(replaces) = replaces {
            order = order.replaces(replaces);
        }
        let mut order = account.new_order(&order).await.map_err(in_words)?;
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization.map_err(in_words)?;
            match authorization.status {
                // From an order a short time ago.
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                status => bail!("the authority says that the permission is {status:?}"),
            }
            let mut challenge = authorization.challenge(ChallengeType::TlsAlpn01).context(
                "this authority does not offer the check that evapod can pass, tls-alpn-01",
            )?;
            let digest = challenge.key_authorization().digest();
            self.answer_checks_with(Some(digest.as_ref()))?;
            challenge.set_ready().await.map_err(in_words)?;
        }
        match order.poll_ready(&PATIENCE).await.map_err(in_words)? {
            OrderStatus::Ready => {}
            _ => bail!("{}", why_refused(&mut order).await),
        }

        let mut request = CertificateParams::new([self.hostname.clone()])?;
        request.distinguished_name = DistinguishedName::new();
        let key = KeyPair::generate()?;
        let request = request.serialize_request(&key)?;
        order.finalize_csr(request.der()).await.map_err(in_words)?;
        let chain = order.poll_certificate(&PATIENCE).await.map_err(in_words)?;
        let pem = format!("{}\n{chain}", key.serialize_pem());
        let certificate = Certificate::read(pem.as_bytes())
            .context("the authority sent something that is not our certificate")?;
        Ok((certificate, pem))
    }

    /// Returns the certificate that a check gets from now on. The authority wants to see a digest in
    /// it; when we look for ourselves there is none.
    fn answer_checks_with(&self, digest: Option<&[u8]>) -> anyhow::Result<CertificateDer<'static>> {
        let mut params = CertificateParams::new([self.hostname.clone()])?;
        params.custom_extensions = digest
            .map(CustomExtension::new_acme_identifier)
            .into_iter()
            .collect();
        let key = KeyPair::generate()?;
        let certificate = params.self_signed(&key)?.der().clone();
        let key = PrivateKeyDer::try_from(key.serialize_der()).map_err(anyhow::Error::msg)?;
        // Not `from_der`: it refuses a certificate with the digest, which few programs know.
        let key = crypto_provider().key_provider.load_private_key(key)?;
        let answer = CertifiedKey::new(vec![certificate.clone()], key);
        self.shown.change(|state| state.check = Some(answer.into()));
        Ok(certificate)
    }

    /// Waits until a connection to the name ends here, and says whether it did. It gives up after
    /// `anyway` when that may be only the fault of this network.
    async fn wait_until_reachable(&self, anyway: Duration) -> bool {
        let start = tokio::time::Instant::now();
        let mut pause = self.pace.look_again[0];
        for looks in 1_u32.. {
            let problem = match self.meet_ourselves().await {
                Ok(()) => return true,
                Err(problem) => problem,
            };
            let may_be_only_here = !matches!(problem, NotReached::NoRecord(_));
            if may_be_only_here && start.elapsed() >= anyway {
                return false;
            }
            if looks == LOOKS_BEFORE_A_PROBLEM {
                warn!(hostname = self.hostname, %problem, "not ordering a certificate yet");
            }
            if looks >= LOOKS_BEFORE_A_PROBLEM {
                self.shown.problem(problem.to_string());
            }
            sleep(pause).await;
            pause = (pause * 2).min(self.pace.look_again[1]);
        }
        unreachable!("the looks never end")
    }

    /// Makes the connection that the authority is going to make.
    async fn meet_ourselves(&self) -> Result<(), NotReached> {
        let expected = self
            .answer_checks_with(None)
            .map_err(|error| NotReached::Nobody(format!("{error:#}")))?;
        let addresses = match self.check_address {
            Some(address) => vec![address],
            None => match timeout(LOOKUP, lookup_host((self.hostname.as_str(), 443))).await {
                Ok(Ok(found)) => found.collect(),
                _ => vec![],
            },
        };
        if addresses.is_empty() {
            return Err(NotReached::NoRecord(self.hostname.clone()));
        }
        let mut client = ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("the provider supports the default versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(OnlyThis(expected)))
            .with_no_client_auth();
        client.alpn_protocols = vec![CHECK_ALPN.to_vec()];
        let client = TlsConnector::from(Arc::new(client));
        let name = ServerName::try_from(self.hostname.clone())
            .map_err(|error| NotReached::Nobody(error.to_string()))?;

        let (mut met, mut nobody) = (false, None);
        for address in addresses {
            let stream = match timeout(KNOCK, TcpStream::connect(address)).await {
                Ok(Ok(stream)) => stream,
                // One of the two protocols may be missing in this network.
                _ => {
                    nobody = Some(NotReached::Nobody(format!("nothing answers at {address}")));
                    continue;
                }
            };
            match timeout(KNOCK, client.connect(name.clone(), stream)).await {
                Ok(Ok(_)) => met = true,
                _ => return Err(NotReached::SomebodyElse(address)),
            }
        }
        match nobody {
            Some(nobody) if !met => Err(nobody),
            _ => Ok(()),
        }
    }

    /// Returns what the new certificate replaces, for an authority that wants to know.
    async fn wait_until_due(
        &self,
        certificate: &Certificate,
    ) -> Option<CertificateIdentifier<'static>> {
        // Spreads the renewals of many agents over the time the authority names.
        let part = random_part();
        loop {
            let asked = now();
            let (due, ask_again, replaces) = match self.ask_when(certificate).await {
                Ok((start, end, ask_again, id)) => {
                    let due = start + (end.saturating_sub(start) as f64 * part) as u64;
                    // Whatever it says, a certificate must not run out.
                    let due = due.min(certificate.renew_at(0.5));
                    (due, ask_again.clamp(ASK_AGAIN[0], ASK_AGAIN[1]), Some(id))
                }
                Err(_) => (certificate.renew_at(1.0), HOUR, None),
            };
            loop {
                let now = now();
                if now >= due {
                    return replaces;
                }
                if now >= asked + ask_again.as_secs() {
                    break;
                }
                // Short steps, because a sleeping computer does not count the time.
                sleep(Duration::from_secs((due - now).min(60))).await;
            }
        }
    }

    /// The time span in which the authority wants the renewal, and when to ask again.
    async fn ask_when(
        &self,
        certificate: &Certificate,
    ) -> anyhow::Result<(u64, u64, Duration, CertificateIdentifier<'static>)> {
        let id = CertificateIdentifier::try_from(&certificate.key.cert[0])
            .map_err(anyhow::Error::msg)?
            .into_owned();
        let ask = async { anyhow::Ok(self.account().await?.renewal_info(&id).await?) };
        let (info, ask_again) = timeout(WHOLE_ORDER, ask).await??;
        let window = info.suggested_window;
        let seconds = |time: i64| u64::try_from(time).unwrap_or(0);
        Ok((
            seconds(window.start.unix_timestamp()),
            seconds(window.end.unix_timestamp()),
            ask_again,
            id,
        ))
    }

    async fn account(&self) -> anyhow::Result<Account> {
        let _alone = ACCOUNT.lock().await;
        let builder = Account::builder_with_http(Box::new(self.http.clone()));
        if let Some(kept) = self.read_account().await? {
            self.show_caa(&kept);
            let account = builder.from_credentials(kept.credentials).await;
            return account.map_err(in_words);
        }
        let authority = self.http.authority(&self.directory_url).await?;
        let new = NewAccount {
            contact: &[],
            terms_of_service_agreed: true,
            only_return_existing: false,
        };
        let account = builder.create(&new, self.directory_url.clone(), None).await;
        let (account, credentials) = account.map_err(in_words)?;
        let kept = KeptAccount {
            uri: account.id().to_owned(),
            authority,
            credentials,
        };
        keep(self.account_file(), serde_json::to_vec_pretty(&kept)?).await?;
        info!(uri = kept.uri, "a new account at the certificate authority");
        self.show_caa(&kept);
        Ok(account)
    }

    fn show_caa(&self, account: &KeptAccount) {
        let caa = account.caa(&self.hostname);
        self.shown.change(|state| state.caa = caa);
    }

    fn account_file(&self) -> PathBuf {
        self.folder.join("account.json")
    }

    fn certificate_file(&self) -> PathBuf {
        self.folder.join(format!("{}.pem", self.hostname))
    }

    async fn read_account(&self) -> anyhow::Result<Option<KeptAccount>> {
        let file = self.account_file();
        let Some(text) = read_private(file.clone()).await? else {
            return Ok(None);
        };
        // Never replaced by itself: a CAA record may name this account.
        let account = serde_json::from_slice(&text).with_context(|| {
            format!(
                "{} is damaged; without that file evapod makes a new account",
                file.display()
            )
        })?;
        Ok(Some(account))
    }

    async fn read_certificate(&self) -> anyhow::Result<Option<Certificate>> {
        let file = self.certificate_file();
        let Some(pem) = read_private(file.clone()).await? else {
            return Ok(None);
        };
        let certificate = Certificate::read(&pem);
        certificate
            .map(Some)
            .with_context(|| format!("{} is damaged", file.display()))
    }
}

#[derive(Debug, PartialEq, thiserror::Error)]
enum NotReached {
    #[error("{0} points nowhere yet; it needs a DNS record with the gateway's address")]
    NoRecord(String),
    #[error("{0}")]
    Nobody(String),
    #[error("{0} answers for this name, but that is not this evapod")]
    SomebodyElse(SocketAddr),
}

/// Trusts one certificate and nothing else.
#[derive(Debug)]
struct OnlyThis(CertificateDer<'static>);

impl ServerCertVerifier for OnlyThis {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match *end_entity == self.0 {
            true => Ok(ServerCertVerified::assertion()),
            false => Err(rustls::Error::General("this is somebody else".into())),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let known = crypto_provider().signature_verification_algorithms;
        verify_tls12_signature(message, cert, signature, &known)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let known = crypto_provider().signature_verification_algorithms;
        verify_tls13_signature(message, cert, signature, &known)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A certificate with its key. The times are in seconds since 1970.
#[derive(Debug)]
struct Certificate {
    key: Arc<CertifiedKey>,
    not_before: u64,
    not_after: u64,
}

impl Certificate {
    /// Reads a key and the chain that belongs to it.
    fn read(pem: &[u8]) -> anyhow::Result<Self> {
        let key = PrivateKeyDer::from_pem_slice(pem).context("no key")?;
        let chain: Vec<_> = CertificateDer::pem_slice_iter(pem).collect::<Result<_, _>>()?;
        let first = chain.first().context("no certificate")?;
        let (not_before, not_after) = certs::validity(first)?;
        ensure!(not_before < not_after, "it is never valid");
        Ok(Self {
            key: CertifiedKey::from_der(chain, key, &crypto_provider())?.into(),
            not_before,
            not_after,
        })
    }

    /// Usually when a third of its life is left. `share` makes that part smaller.
    fn renew_at(&self, share: f64) -> u64 {
        let life = (self.not_after - self.not_before) as f64;
        self.not_after - (life / 3.0 * share) as u64
    }
}

/// From 0 to 1. Nothing secret depends on it.
fn random_part() -> f64 {
    RandomState::new().build_hasher().finish() as f64 / u64::MAX as f64
}

#[derive(Serialize, Deserialize)]
struct KeptAccount {
    uri: String,
    /// The name that the authority looks for in CAA records.
    authority: Option<String>,
    credentials: AccountCredentials,
}

impl KeptAccount {
    fn caa(&self, hostname: &str) -> Option<String> {
        // Both come from the authority and end up in a terminal and in somebody's DNS.
        let plain = |text: &str| {
            text.bytes()
                .all(|b| b.is_ascii_graphic() && !b"\";\\".contains(&b))
        };
        let authority = self.authority.as_deref()?;
        (plain(authority) && plain(&self.uri)).then(|| {
            format!(
                "{hostname}. CAA 0 issue \"{authority}; accounturi={}; validationmethods=tls-alpn-01\"",
                self.uri
            )
        })
    }
}

/// The part of an authority's directory that our library keeps to itself.
#[derive(Deserialize)]
struct Directory {
    #[serde(default)]
    meta: Meta,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Meta {
    #[serde(default)]
    caa_identities: Vec<String>,
}

#[derive(Clone)]
pub struct Http(Client<HttpsConnector<HttpConnector>, BodyWrapper<Bytes>>);

impl Http {
    fn new(ca_file: Option<&Path>) -> anyhow::Result<Self> {
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(certs::for_asking(ca_file)?)
            .https_only()
            .enable_http1()
            .build();
        Ok(Self(Client::builder(TokioExecutor::new()).build(connector)))
    }

    /// The authority's name in CAA records, if it has one.
    async fn authority(&self, directory_url: &str) -> anyhow::Result<Option<String>> {
        // Authorities refuse a request that does not say what program sends it.
        let request = Request::get(directory_url).header(USER_AGENT, "evapod");
        let request = request.body(BodyWrapper::default())?;
        let mut answer = self.request(request).await.map_err(in_words)?;
        let status = answer.parts.status;
        ensure!(status.is_success(), "{directory_url} answers with {status}");
        let body = answer
            .body
            .into_bytes()
            .await
            .map_err(anyhow::Error::from_boxed)?;
        let directory: Directory =
            serde_json::from_slice(&body).context("the authority sent no directory")?;
        Ok(directory.meta.caa_identities.into_iter().next())
    }
}

impl HttpClient for Http {
    fn request(
        &self,
        request: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, Error>> + Send>> {
        let answer = self.0.request(request);
        Box::pin(async move {
            match timeout(REQUEST, answer).await {
                Ok(Ok(answer)) => Ok(answer.into()),
                Ok(Err(error)) => Err(Error::Other(error.into())),
                Err(_) => Err(Error::Other("it does not answer in time".into())),
            }
        })
    }
}

/// The authority's own words, without the technical names around them.
fn in_words(error: Error) -> anyhow::Error {
    match error {
        Error::Api(problem) => Refused(problem).into(),
        error => anyhow::Error::from(error).context("cannot talk to the certificate authority"),
    }
}

/// Keeps the kind of the problem for [`is_rate_limit`].
#[derive(Debug)]
struct Refused(Problem);

impl std::error::Error for Refused {}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let details = self.0.subproblems.iter().map(|problem| &problem.detail);
        let details: Vec<_> = [&self.0.detail]
            .into_iter()
            .chain(details)
            .filter_map(Option::as_deref)
            .collect();
        let details = match details.is_empty() {
            true => self.0.r#type.as_deref().unwrap_or("no reason given").into(),
            false => details.join("; "),
        };
        // It may repeat what a stranger's server sent.
        let details: String = details.chars().filter(|c| !c.is_control()).collect();
        write!(f, "the certificate authority says: {details}")
    }
}

fn is_rate_limit(error: &anyhow::Error) -> bool {
    let kind = error
        .downcast_ref()
        .and_then(|Refused(problem)| problem.r#type.as_deref());
    kind.is_some_and(|kind| kind.ends_with(":rateLimited"))
}

async fn why_refused(order: &mut Order) -> String {
    let mut authorizations = order.authorizations();
    while let Some(Ok(mut authorization)) = authorizations.next().await {
        let Ok(state) = authorization.refresh().await else {
            continue;
        };
        let mut problems = state.challenges.iter().filter_map(|one| one.error.clone());
        if let Some(problem) = problems.next() {
            return Refused(problem).to_string();
        }
    }
    "the certificate authority refused, without a reason".into()
}

/// Certificates of two directories never mix, so changing it takes effect at once.
fn folder_name(directory_url: &str) -> String {
    let url = directory_url.trim_start_matches("https://");
    let plain = |c: char| {
        if c.is_ascii_alphanumeric() || c == '.' {
            c
        } else {
            '-'
        }
    };
    // Not hidden, and never the folder above.
    url.chars()
        .map(plain)
        .collect::<String>()
        .trim_matches(['.', '-'])
        .into()
}

/// One after the other for each file. An order that was given up can still be writing, and whoever comes next must find
/// what it wrote, and not write at the same time.
async fn turn(file: &Path) -> OwnedMutexGuard<()> {
    static FILES: Mutex<BTreeMap<PathBuf, Arc<tokio::sync::Mutex<()>>>> =
        Mutex::new(BTreeMap::new());
    let file = {
        let mut files = FILES.lock().expect("no panic while held");
        files.entry(file.to_owned()).or_default().clone()
    };
    file.lock_owned().await
}

async fn read_private(file: PathBuf) -> anyhow::Result<Option<Vec<u8>>> {
    let turn = turn(&file).await;
    let read = move || {
        let _turn = turn;
        if !file.exists() {
            return Ok(None);
        }
        keys::require_private(&file)?;
        let content = fs::read(&file);
        let content = content.with_context(|| format!("cannot read {}", file.display()))?;
        Ok(Some(content))
    };
    files::aside(move |_| read()).await?
}

async fn keep(file: PathBuf, content: Vec<u8>) -> anyhow::Result<()> {
    let (turn, writing) = (turn(&file).await, files::Writing::begin());
    let write = files::aside(move |_| {
        let _until_then = (turn, writing);
        write_private(&file, &content)
    });
    write.await?
}

#[cfg(test)]
mod tests {
    use tokio::{net::TcpListener, sync::watch};
    use tokio_rustls::LazyConfigAcceptor;

    use super::*;
    use crate::{certs::HostCertificate, config::CertificateConfig};

    const NAME: &str = "app.example.com";

    fn config(folder: &Path, check_address: Option<SocketAddr>) -> AcmeConfig {
        AcmeConfig {
            // Nobody listens there.
            directory_url: "https://127.0.0.1:1/dir".into(),
            cache_dir: folder.into(),
            ca_file: None,
            check_address,
        }
    }

    fn keeper(folder: &Path, check_address: Option<SocketAddr>) -> Keeper {
        Keeper::new(NAME, &config(folder, check_address), Arc::default()).unwrap()
    }

    /// A key and a certificate for the seconds between the two times.
    fn pem(from: i64, until: i64) -> String {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new([NAME.to_string()]).unwrap();
        let time = |seconds| time::OffsetDateTime::from_unix_timestamp(seconds).unwrap();
        (params.not_before, params.not_after) = (time(from), time(until));
        let certificate = params.self_signed(&key).unwrap();
        format!("{}\n{}", key.serialize_pem(), certificate.pem())
    }

    /// Answers checks the way an agent does, with what `shown` holds.
    async fn site(shown: Arc<Shown>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let site = crate::certs::for_checks(shown);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
                if let Ok(start) = start.await {
                    let _ = start.into_stream(site.clone()).await;
                }
            }
        });
        address
    }

    #[tokio::test]
    async fn an_agent_recognises_itself_and_nobody_else() {
        let folder = tempfile::tempdir().unwrap();
        let shown = Arc::new(Shown::default());
        let mine = site(shown.clone()).await;
        let keeper = Keeper::new(NAME, &config(folder.path(), Some(mine)), shown).unwrap();
        assert_eq!(keeper.meet_ourselves().await, Ok(()));

        // Another agent for the same name, which is being checked too.
        let shown = Arc::new(Shown::default());
        let other = site(shown.clone()).await;
        let its = Keeper::new(NAME, &config(folder.path(), Some(other)), shown).unwrap();
        its.answer_checks_with(None).unwrap();
        let elsewhere = self::keeper(folder.path(), Some(other));
        let problem = Err(NotReached::SomebodyElse(other));
        assert_eq!(elsewhere.meet_ourselves().await, problem);

        // Nobody at all.
        let nobody = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = nobody.local_addr().unwrap();
        drop(nobody);
        let elsewhere = self::keeper(folder.path(), Some(address));
        let met = elsewhere.meet_ourselves().await;
        assert!(matches!(met, Err(NotReached::Nobody(_))), "{met:?}");
    }

    #[tokio::test]
    async fn the_answer_for_the_authority_carries_the_digest() {
        let folder = tempfile::tempdir().unwrap();
        let answer = keeper(folder.path(), None).answer_checks_with(Some(&[7; 32]));
        let answer = answer.unwrap();
        let (_, answer) = x509_parser::parse_x509_certificate(&answer).unwrap();
        // RFC 8737, section 3: critical, and an octet string of 32 bytes.
        let oid = x509_parser::oid_registry::asn1_rs::oid!(1.3.6.1.5.5.7.1.31);
        let digest = answer.get_extension_unique(&oid).unwrap().unwrap();
        assert!(digest.critical);
        assert_eq!(digest.value, [&[4, 32][..], &[7; 32]].concat());
    }

    #[tokio::test]
    async fn a_name_without_a_record_is_never_ordered() {
        let folder = tempfile::tempdir().unwrap();
        let config = config(folder.path(), None);
        let keeper = Keeper::new("app.invalid", &config, Arc::default()).unwrap();
        let met = keeper.meet_ourselves().await;
        assert_eq!(met, Err(NotReached::NoRecord("app.invalid".into())));
    }

    #[tokio::test(start_paused = true)]
    async fn it_orders_without_having_met_itself_after_a_while() {
        let folder = tempfile::tempdir().unwrap();
        let stranger = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = stranger.local_addr().unwrap();
        tokio::spawn(async move { while stranger.accept().await.is_ok() {} });
        let keeper = keeper(folder.path(), Some(address));
        let start = tokio::time::Instant::now();
        let anyway = PACE.order_anyway;
        assert!(!keeper.wait_until_reachable(anyway).await);
        let waited = start.elapsed();
        assert!(waited >= anyway && waited < anyway * 2, "{waited:?}");
        assert!(keeper.shown.progress().1.is_some());
    }

    /// Passes connections on to the address in the channel, like a name whose record can change.
    async fn name(leads_to: watch::Receiver<SocketAddr>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut visitor, _)) = listener.accept().await {
                let to = *leads_to.borrow();
                tokio::spawn(async move {
                    let mut end = TcpStream::connect(to).await?;
                    tokio::io::copy_bidirectional(&mut visitor, &mut end).await
                });
            }
        });
        address
    }

    /// Whoever prepares a move starts the new agent while the name still leads to the old way. On the
    /// day of the move the certificate has to come at once.
    #[tokio::test]
    async fn an_agent_that_stands_by_orders_as_soon_as_the_name_leads_to_it() {
        let folder = tempfile::tempdir().unwrap();
        let stranger = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (moved, leads_to) = watch::channel(stranger.local_addr().unwrap());
        tokio::spawn(async move { while stranger.accept().await.is_ok() {} });

        // An authority that takes connections and never gives an answer.
        let authority = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = config(folder.path(), Some(name(leads_to).await));
        config.directory_url = format!("https://{}/dir", authority.local_addr().unwrap());
        let (count, mut asked) = watch::channel(0);
        tokio::spawn(async move {
            while authority.accept().await.is_ok() {
                count.send_modify(|count| *count += 1);
            }
        });

        let shown = Arc::new(Shown::default());
        let mine = site(shown.clone()).await;
        let mut keeper = Keeper::new(NAME, &config, shown).unwrap();
        keeper.pace.look_again = [Duration::from_millis(5), Duration::from_millis(20)];
        keeper.pace.order_anyway = Duration::from_millis(100);
        let keeper = tokio::spawn(keeper.run());

        let soon = Duration::from_secs(5);
        let first = asked.wait_for(|asked| *asked > 0);
        timeout(soon, first).await.expect("one try").unwrap();
        // What belongs to this try, and then it must be quiet.
        sleep(Duration::from_millis(300)).await;
        let before = *asked.borrow();
        sleep(Duration::from_millis(500)).await;
        assert_eq!(*asked.borrow(), before, "it asks again and again");

        moved.send(mine).unwrap();
        let next = asked.wait_for(|asked| *asked > before);
        timeout(soon, next)
            .await
            .expect("no order after the move")
            .unwrap();
        keeper.abort();
    }

    #[test]
    fn failed_orders_stay_below_the_limit_of_five_an_hour() {
        let mut times = vec![Duration::ZERO];
        for pause in AFTER_FAILURE {
            times.push(*times.last().unwrap() + pause);
        }
        for (i, start) in times.iter().enumerate() {
            let within = times[i..].iter().filter(|time| **time < *start + HOUR);
            assert!(within.count() <= 5, "from {start:?} on");
        }
    }

    /// All other sites of the agent are served by the same threads.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_file_that_does_not_answer_stops_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let keeper = keeper(dir.path(), None);
        // Whoever reads it waits until somebody writes.
        let file = keeper.account_file();
        let made = std::process::Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&file)
            .status();
        assert!(made.unwrap().success());
        let (go_on, waits) = std::sync::mpsc::channel::<()>();
        let writer = std::thread::spawn(move || {
            let went_on = waits.recv_timeout(Duration::from_secs(10)).is_ok();
            fs::write(file, "").unwrap();
            went_on
        });
        let orders = tokio::spawn(keeper.run());
        sleep(Duration::from_millis(100)).await;
        let _ = go_on.send(());
        assert!(writer.join().unwrap(), "everything waited");
        orders.abort();
    }

    #[tokio::test]
    async fn a_kept_certificate_is_used_at_once_and_only_for_its_directory() {
        let folder = tempfile::tempdir().unwrap();
        let keeper = keeper(folder.path(), None);
        let now = now() as i64;
        write_private(
            &keeper.certificate_file(),
            pem(now - 100, now + 8000).as_bytes(),
        )
        .unwrap();

        let mut config = config(folder.path(), None);
        let site =
            HostCertificate::new(NAME, &CertificateConfig::Acme(config.clone()), &[]).unwrap();
        config.directory_url = "https://127.0.0.1:1/other".into();
        let other = HostCertificate::new(NAME, &CertificateConfig::Acme(config), &[]).unwrap();
        site.begin_orders();
        other.begin_orders();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let expected = crate::certs::CertificateState::Issued {
            until: now as u64 + 8000,
            late_at: now as u64 + 7100,
            problem: None,
        };
        assert_eq!(site.state(), expected);
        assert_ne!(other.state(), expected);
    }

    /// The folder can be from long ago, when the site was served from there before.
    #[tokio::test]
    async fn a_kept_certificate_that_has_run_out_does_not_replace_a_good_one() {
        let folder = tempfile::tempdir().unwrap();
        let keep = |file: &Path, from, until| {
            let pem = pem(from, until);
            write_private(file, pem.as_bytes()).unwrap();
        };
        let now = now() as i64;
        let good = folder.path().join("good.pem");
        keep(&good, now - 100, now + 8000);
        let files = CertificateConfig::Files(crate::config::CertificateFiles {
            cert_file: good.clone(),
            key_file: good,
        });
        let good = HostCertificate::new(NAME, &files, &[]).unwrap();
        for (until, is_shown) in [(now - 50, false), (now + 8000, true)] {
            let kept = keeper(folder.path(), None).certificate_file();
            keep(&kept, now - 100, until);
            let config = CertificateConfig::Acme(config(folder.path(), None));
            let site = good.changed(NAME, &config, &[]).unwrap().unwrap();
            site.begin_orders();
            let there = async {
                while !site.is_there() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            timeout(Duration::from_secs(5), there).await.unwrap();
            let shows_the_good_one = Arc::ptr_eq(&site.for_clients(), &good.for_clients());
            assert_eq!(shows_the_good_one, !is_shown);
        }
    }

    #[test]
    fn a_certificate_is_renewed_before_the_last_third() {
        let certificate = Certificate::read(pem(1_000_000, 1_000_900).as_bytes()).unwrap();
        assert_eq!(certificate.renew_at(1.0), 1_000_600);
        assert_eq!(certificate.renew_at(0.5), 1_000_750);
    }

    #[test]
    fn a_certificate_needs_its_own_key() {
        let (one, other) = (pem(0, 9), pem(0, 9));
        let key = one.split("-----BEGIN CERTIFICATE").next().unwrap();
        let start = other.find("-----BEGIN CERTIFICATE").unwrap();
        assert!(Certificate::read(format!("{key}{}", &other[start..]).as_bytes()).is_err());
        assert!(Certificate::read(key.as_bytes()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn it_does_not_order_what_it_cannot_keep() {
        use std::os::unix::fs::PermissionsExt;
        let folder = tempfile::tempdir().unwrap();
        let config = config(folder.path(), None);
        let inner = folder.path().join(folder_name(&config.directory_url));
        fs::create_dir(&inner).unwrap();
        let mode = |mode| fs::set_permissions(&inner, fs::Permissions::from_mode(mode)).unwrap();
        mode(0o500);
        let refused = Keeper::new(NAME, &config, Arc::default()).is_err();
        mode(0o700);
        // The administrator can write everywhere.
        let is_root = fs::metadata("/proc/self")
            .is_ok_and(|me| std::os::unix::fs::MetadataExt::uid(&me) == 0);
        assert!(refused || is_root);
        assert!(Keeper::new(NAME, &config, Arc::default()).is_ok());
        assert_eq!(
            fs::read_dir(&inner).unwrap().count(),
            0,
            "it leaves nothing"
        );
    }

    #[test]
    fn a_name_cannot_lead_out_of_the_folder() {
        let folder = tempfile::tempdir().unwrap();
        let config = config(folder.path(), None);
        for name in ["../../x", "a/b", "", ".", "..", "192.0.2.1"] {
            let refused = Keeper::new(name, &config, Arc::default()).err();
            let refused = refused.expect(name).to_string();
            assert!(refused.contains("is not a host name"), "{refused}");
        }
    }

    /// The next one has to find the account, because a CAA record may name it.
    #[tokio::test]
    async fn who_comes_next_waits_for_a_file_that_somebody_gave_up_writing() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("account.json");
        let (turn, writing) = (turn(&file).await, files::Writing::begin());
        let (writes, wrote) = (file.clone(), std::time::Duration::from_millis(300));
        let given_up = tokio::spawn(files::aside(move |_| {
            let _until_then = (turn, writing);
            std::thread::sleep(wrote);
            write_private(&writes, b"one").unwrap();
        }));
        sleep(Duration::from_millis(50)).await;
        given_up.abort();
        assert_eq!(read_private(file.clone()).await.unwrap().unwrap(), b"one");
    }

    #[tokio::test]
    async fn kept_files_are_private() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("account.json");
        write_private(&file, b"one").unwrap();
        write_private(&file, b"two").unwrap();
        assert_eq!(read_private(file.clone()).await.unwrap().unwrap(), b"two");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn the_name_for_caa_records_is_read_from_the_directory() {
        let read = |text| {
            let directory: Directory = serde_json::from_str(text).unwrap();
            directory.meta.caa_identities
        };
        let full =
            r#"{"newOrder": "x", "meta": {"website": "x", "caaIdentities": ["ca.example"]}}"#;
        assert_eq!(read(full), ["ca.example"]);
        assert!(read(r#"{"newOrder": "x"}"#).is_empty());
    }

    #[test]
    fn the_caa_record_names_the_account_and_nothing_strange() {
        let caa = |authority: Option<&str>, uri: &str| {
            let credentials = r#"{"id": "", "key_pkcs8": "", "directory": ""}"#;
            let account = KeptAccount {
                uri: uri.into(),
                authority: authority.map(Into::into),
                credentials: serde_json::from_str(credentials).unwrap(),
            };
            account.caa(NAME)
        };
        assert_eq!(
            caa(Some("ca.example"), "https://ca.example/acct/1").unwrap(),
            "app.example.com. CAA 0 issue \"ca.example; accounturi=https://ca.example/acct/1; \
             validationmethods=tls-alpn-01\""
        );
        assert_eq!(caa(None, "https://ca.example/acct/1"), None);
        assert_eq!(caa(Some("ca.example"), "x\"\nevil"), None);
    }

    #[test]
    fn every_directory_has_its_own_folder() {
        let name = folder_name(crate::config::LETS_ENCRYPT);
        assert_eq!(name, "acme-v02.api.letsencrypt.org-directory");
        assert_ne!(name, folder_name(crate::config::LETS_ENCRYPT_STAGING));
        assert_eq!(folder_name("https://../../x"), "x");
    }
}
