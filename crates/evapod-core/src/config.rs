//! The two configuration files. Unknown fields are errors, so a typo never passes silently.

use std::{
    net::SocketAddr,
    num::{NonZeroU32, NonZeroUsize},
    ops::Range,
    path::Path,
    path::PathBuf,
    time::Duration,
};

use anyhow::Context;
use rustls::pki_types::DnsName;
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned, de::Error as _};
use toml::de::{DeTable, DeValue, ValueDeserializer};

use crate::{
    link::Shared,
    transport::{PeerKey, RelayUrl},
    wire::MAX_CONNECTIONS,
};

/// Reads a configuration. Paths in it start at the folder of the file, wherever evapod was started, so
/// that a service finds them and the whole folder can move to another machine.
pub fn load<T: DeserializeOwned + Paths>(path: &Path) -> anyhow::Result<T> {
    let mut config: T = read(path)?;
    let folder = path.parent().unwrap_or(Path::new(""));
    config.each_path(&mut |path| *path = folder.join(&*path));
    Ok(config)
}

fn read<T: DeserializeOwned>(path: &Path) -> anyhow::Result<T> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    toml::from_str(&text)
        .map_err(|error| without_text(&error, &text))
        .with_context(|| format!("{} is not valid", path.display()))
}

/// Where the mistake is and what it is. The error itself quotes the whole line, and this goes into the log and the
/// status: somebody may have named a file with a key.
fn without_text(error: &toml::de::Error, text: &str) -> anyhow::Error {
    let closer = in_connector(error, text);
    let error = closer.as_ref().unwrap_or(error);
    let mut message = error.message().to_owned();
    if let (Some(start), Some(end)) = (message.find(": string \""), message.rfind("\", expected "))
    {
        message.replace_range(start..=end, ": a text");
    }
    let Some(span) = error.span() else {
        return anyhow::anyhow!("{message}");
    };
    let line = text.get(..span.start).unwrap_or(text).matches('\n').count() + 1;
    let is_one_line = !text
        .get(span.clone())
        .is_some_and(|place| place.contains('\n'));
    let table = DeTable::parse(text).ok();
    match table.and_then(|table| field_at(table.get_ref(), &span)) {
        Some((field, true)) if is_one_line => {
            anyhow::anyhow!("in line {line}, `{field}`: {message}")
        }
        // For a field that is missing it only knows the section.
        Some((field, _)) => anyhow::anyhow!("from line {line} on, `{field}`: {message}"),
        None => anyhow::anyhow!("from line {line} on: {message}"),
    }
}

/// The same mistake with its place. Which fields a connector has depends on its `kind`, and whoever has to look at
/// that first knows only where the whole connector begins.
fn in_connector(error: &toml::de::Error, text: &str) -> Option<toml::de::Error> {
    let mut table = DeTable::parse(text).ok()?;
    let mut connector = table.get_mut().remove("connector")?;
    if error.span()? != connector.span() {
        return None;
    }
    let DeValue::Table(fields) = connector.get_mut() else {
        return None;
    };
    let kind = fields.remove("kind")?;
    let connector = ValueDeserializer::from(connector);
    match kind.get_ref().as_str()? {
        "evapod" => EvapodConfig::deserialize(connector).err(),
        "cloudflare" => CloudflareConfig::deserialize(connector).err(),
        _ => None,
    }
}

/// The name of the field with the value at this place, and whether that is a single value and not a section.
fn field_at(table: &DeTable<'_>, place: &Range<usize>) -> Option<(String, bool)> {
    let inside = |value: &DeValue<'_>| match value {
        DeValue::Table(table) => field_at(table, place),
        DeValue::Array(values) => {
            let mut tables = values.iter().filter_map(|value| value.get_ref().as_table());
            tables.find_map(|table| field_at(table, place))
        }
        _ => None,
    };
    table.iter().find_map(|(name, value)| {
        let list = value.get_ref().as_array();
        let mut places =
            std::iter::once(value).chain(list.into_iter().flat_map(|list| list.iter()));
        if let Some(value) = places.find(|value| value.span() == *place) {
            return Some((name.get_ref().to_string(), !value.get_ref().is_table()));
        }
        let (field, is_single) = inside(value.get_ref())?;
        Some((format!("{}.{field}", name.get_ref()), is_single))
    })
}

/// What can still be read of a file that has a mistake somewhere, for commands that cannot wait until it is corrected.
/// Any of it can be wrong.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Remains {
    pub status_socket: Option<PathBuf>,
    /// The file with the key or the token, next to which the socket is.
    pub secret_file: Option<PathBuf>,
    /// Only if every line can be read. Otherwise the mistake can be in this value, or it stands there twice, and
    /// whoever takes a right in the wrong folder believes that it is gone.
    pub state_dir: Option<PathBuf>,
    pub share_domain: Option<String>,
}

pub fn remains(path: &Path) -> Remains {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Remains::default();
    };
    let folder = path.parent().unwrap_or(Path::new(""));
    let (table, mistakes) = DeTable::parse_recoverable(&text);
    let table = table.get_ref();
    let text = |section: Option<&DeTable<'_>>, name: &str| {
        let value = section?.get(name)?.get_ref().as_str()?;
        (!value.is_empty()).then(|| value.to_owned())
    };
    let section = |name: &str| table.get(name)?.get_ref().as_table();
    // Only an agent has one.
    let main = section("connector").unwrap_or(table);
    let file = |name: &str| text(Some(main), name).map(|file| folder.join(file));
    Remains {
        status_socket: file("status_socket"),
        secret_file: file("secret_key_file").or_else(|| file("token_file")),
        state_dir: text(section("join"), "state_dir")
            .filter(|_| mistakes.is_empty())
            .map(|dir| folder.join(dir)),
        share_domain: text(section("join"), "share_domain"),
    }
}

/// `gateway.example.com:443` or `192.0.2.1:443`. Without a port nobody can dial it, and that showed only in
/// the log of a running agent.
pub(crate) fn has_port(address: &str) -> bool {
    let is_name = |name: &str| DnsName::try_from(name).is_ok();
    let named = |(name, port): (&str, &str)| is_name(name) && port.parse::<u16>().is_ok();
    address.parse::<SocketAddr>().is_ok() || address.rsplit_once(':').is_some_and(named)
}

fn addresses<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    let addresses = Vec::<String>::deserialize(deserializer)?;
    // Without repeating it: this goes into the log and the status.
    match addresses.iter().all(|address| has_port(address)) {
        true => Ok(addresses),
        false => Err(D::Error::custom(
            "each address needs a name or an IP address and a port, such as gateway.example.com:443 or [2001:db8::1]:443",
        )),
    }
}

/// A configuration that names files and folders.
pub trait Paths {
    fn each_path(&mut self, change: &mut dyn FnMut(&mut PathBuf));
}

impl Paths for GatewayConfig {
    fn each_path(&mut self, change: &mut dyn FnMut(&mut PathBuf)) {
        change(&mut self.secret_key_file);
        self.status_socket.iter_mut().for_each(&mut *change);
        if let Some(relay) = &mut self.relay {
            relay.certificate.each_path(change);
            relay.ca_file.iter_mut().for_each(&mut *change);
        }
        if let Some(join) = &mut self.join {
            change(&mut join.state_dir);
        }
    }
}

impl Paths for AgentConfig {
    fn each_path(&mut self, change: &mut dyn FnMut(&mut PathBuf)) {
        match &mut self.connector {
            ConnectorConfig::Evapod(config) => {
                change(&mut config.secret_key_file);
                config.status_socket.iter_mut().for_each(&mut *change);
                let ca_file = &mut config.gateway.relay_ca_file;
                ca_file.iter_mut().for_each(&mut *change);
                for site in &mut config.sites {
                    site.certificate.each_path(change);
                }
            }
            // It does not use the certificates of its sites.
            ConnectorConfig::Cloudflare(config) => {
                // A name alone is looked for in the PATH.
                if config.binary.components().count() > 1 {
                    change(&mut config.binary);
                }
                change(&mut config.token_file);
                config.status_socket.iter_mut().for_each(&mut *change);
                config.check_ca_file.iter_mut().for_each(&mut *change);
            }
        }
    }
}

impl Paths for CertificateConfig {
    fn each_path(&mut self, change: &mut dyn FnMut(&mut PathBuf)) {
        match self {
            Self::Files(files) => {
                change(&mut files.cert_file);
                change(&mut files.key_file);
            }
            Self::Acme(acme) => {
                change(&mut acme.cache_dir);
                acme.ca_file.iter_mut().for_each(change);
            }
        }
    }
}

/// Either of the two files.
#[derive(Debug)]
#[expect(clippy::large_enum_variant, reason = "a process has only one")]
pub enum Config {
    Gateway(GatewayConfig),
    Agent(AgentConfig),
}

/// For commands that work on both sides. Only an agent has a connector.
pub fn load_either(path: &Path) -> anyhow::Result<Config> {
    let table: toml::Table = read(path)?;
    if table.contains_key("connector") {
        load(path).map(Config::Agent)
    } else {
        load(path).map(Config::Gateway)
    }
}

/// A certificate chain and its key, both PEM.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateFiles {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

/// QUIC settings both sides share.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TransportSettings {
    /// How much one visitor stream may buffer on the receiving side. One stalled visitor costs
    /// the gateway up to this much memory; one visitor's speed is at most this per round trip.
    pub stream_window_bytes: u32,
    /// How often an idle connection proves it is alive.
    pub keep_alive_ms: u64,
    /// How long without a packet until the other side counts as gone.
    pub idle_timeout_ms: u64,
    pub congestion: Congestion,
}

/// How a sender reacts to lost packets. The visitors on one connection share this.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Congestion {
    /// Slows down at every loss. What most TCP connections do.
    #[default]
    Cubic,
    /// Follows the measured bandwidth and tolerates some loss.
    Bbr,
}

impl Default for TransportSettings {
    fn default() -> Self {
        Self {
            stream_window_bytes: 2 * 1024 * 1024,
            keep_alive_ms: 2_000,
            idle_timeout_ms: 10_000,
            congestion: Congestion::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    /// Where visitors and agents that cannot use UDP connect (TCP).
    pub listen: SocketAddr,
    /// Where agents connect (UDP). As for `listen`, `[::]` takes IPv4 too.
    pub quic_listen: SocketAddr,
    /// Where browsers arrive that ask for `http://`, usually port 80. They are sent to HTTPS. Without
    /// a value nobody listens there.
    pub redirect_listen: Option<SocketAddr>,
    pub secret_key_file: PathBuf,
    /// Where `evapod status` asks. Without a value: next to the secret key, with the ending `.sock`.
    pub status_socket: Option<PathBuf>,
    pub relay: Option<GatewayRelayConfig>,
    /// Lets agents join with a code. Without it, only the ones in this file have rights.
    pub join: Option<JoinConfig>,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub transport: TransportSettings,
    /// Who may serve what. A key or a host name that is not here is refused.
    #[serde(default, rename = "agent")]
    pub agents: Vec<AllowedAgent>,
}

/// The relay for agents whose network blocks UDP. It shares the visitors' port: connections that
/// name its host go to the relay, all others to an agent.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayRelayConfig {
    /// The URL agents dial, for example `https://relay.example.com`.
    pub url: RelayUrl,
    pub certificate: CertificateConfig,
    /// A certificate authority to trust for `url` besides the public ones.
    pub ca_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinConfig {
    /// Where the gateway keeps invitations and the agents that joined. Whoever can write there
    /// decides who may serve what.
    pub state_dir: PathBuf,
    /// Where agents reach `quic_listen` from outside, for example `gateway.example.com:443`.
    #[serde(deserialize_with = "addresses")]
    pub addresses: Vec<String>,
    /// Names for `evapod share` are made below this one. `share.example.com` needs a record for
    /// `*.share.example.com` in the DNS.
    pub share_domain: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedAgent {
    pub key: PeerKey,
    pub hostnames: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsConfig {
    /// How long a visitor may take to send its ClientHello.
    pub hello_timeout_ms: u64,
    pub max_visitors: usize,
    /// Per IPv4 address or IPv6 /64. An IPv6 /48 may have four times as many, and come four times as often.
    pub max_visitors_per_address: usize,
    /// New visitor connections per second and address, after a first burst.
    pub new_visitors_per_second: NonZeroU32,
    pub new_visitors_burst: NonZeroU32,
    /// How long 64 KB may wait for a visitor, or for the origin it sends them to, before the visitor
    /// is cut off.
    pub stall_timeout_ms: u64,
    /// Memory for data that waits for visitors who read slowly or not at all, in total. When it is
    /// full, one visitor is cut off: of the address with the most of them, the one that has waited
    /// longest. Without a value: a quarter of the machine's memory, and at least 128 MB.
    pub waiting_bytes: Option<u64>,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            hello_timeout_ms: 5_000,
            max_visitors: 4_096,
            max_visitors_per_address: 256,
            new_visitors_per_second: NonZeroU32::new(50).expect("not zero"),
            new_visitors_burst: NonZeroU32::new(200).expect("not zero"),
            // Browsers stop reading while a video or a download is paused.
            stall_timeout_ms: 30 * 60 * 1000,
            waiting_bytes: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub connector: ConnectorConfig,
}

/// The closed list of ways to reach the internet. The person picks one; nothing switches by
/// itself.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ConnectorConfig {
    Evapod(EvapodConfig),
    Cloudflare(CloudflareConfig),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvapodConfig {
    pub secret_key_file: PathBuf,
    /// Where `evapod status` asks. Without a value: next to the secret key, with the ending `.sock`.
    pub status_socket: Option<PathBuf>,
    pub gateway: GatewayAddress,
    /// How many connections to keep to the gateway. A lost packet slows down only the visitors of
    /// the connection it was lost on.
    #[serde(default)]
    pub connections: Connections,
    /// Memory for uploads that wait for a slow origin, in total. When it is full, one visitor is cut
    /// off: of the address with the most of them, the one that has waited longest. Without a value: a
    /// quarter of the machine's memory, and at least 128 MB.
    pub waiting_bytes: Option<u64>,
    #[serde(default)]
    pub max_requests_per_address: RequestLimit,
    #[serde(default)]
    pub bandwidth: BandwidthConfig,
    #[serde(default)]
    pub transport: TransportSettings,
    #[serde(rename = "site")]
    pub sites: Vec<SiteConfig>,
    /// The longest pause before asking again when the gateway does not allow this agent's key. Without a
    /// value the agent ends. Who starts evapod decides that, not the file.
    #[serde(skip)]
    pub keep_trying: Option<Duration>,
}

impl EvapodConfig {
    /// The settings besides the sites that are different in `other`.
    pub(crate) fn differs_in(&self, other: &Self) -> Vec<&'static str> {
        // All are named here, so that a new one is not forgotten.
        let Self {
            secret_key_file,
            status_socket,
            gateway,
            connections,
            waiting_bytes,
            max_requests_per_address,
            bandwidth,
            transport,
            sites: _,
            keep_trying: _,
        } = self;
        names_of(&[
            ("secret_key_file", *secret_key_file != other.secret_key_file),
            ("status_socket", *status_socket != other.status_socket),
            ("gateway", *gateway != other.gateway),
            ("connections", *connections != other.connections),
            ("waiting_bytes", *waiting_bytes != other.waiting_bytes),
            (
                "max_requests_per_address",
                *max_requests_per_address != other.max_requests_per_address,
            ),
            ("bandwidth", *bandwidth != other.bandwidth),
            ("transport", *transport != other.transport),
        ])
    }
}

fn names_of(settings: &[(&'static str, bool)]) -> Vec<&'static str> {
    let changed = settings.iter().filter(|(_, is_changed)| *is_changed);
    changed.map(|(name, _)| *name).collect()
}

/// How many requests of one visitor address may be under way at once, WebSockets included. Each has a
/// connection to the origin. IPv6 counts as in [`LimitsConfig::max_visitors_per_address`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct RequestLimit(pub NonZeroUsize);

impl Default for RequestLimit {
    fn default() -> Self {
        Self(NonZeroUsize::new(256).expect("not zero"))
    }
}

/// How much of the agent's internet connection all visitors together may use, in megabits per second.
/// Without a value there is no limit. It counts what visitors get and send; what the connection to
/// the gateway needs for itself comes on top, a few percent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BandwidthConfig {
    /// Pages and downloads. They take the upload side of the internet connection, which is the narrow
    /// one in most homes.
    pub to_visitors_mbit: Option<NonZeroU32>,
    /// What visitors upload.
    pub from_visitors_mbit: Option<NonZeroU32>,
}

/// From 1 to [`MAX_CONNECTIONS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "u8")]
pub struct Connections(u8);

impl Connections {
    pub fn get(self) -> u8 {
        self.0
    }
}

impl Default for Connections {
    fn default() -> Self {
        Self(4)
    }
}

impl TryFrom<u8> for Connections {
    type Error = String;

    fn try_from(number: u8) -> Result<Self, String> {
        if (1..=MAX_CONNECTIONS).contains(&number) {
            Ok(Self(number))
        } else {
            Err(format!("connections must be from 1 to {MAX_CONNECTIONS}"))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayAddress {
    /// The gateway's public key. The agent talks to nobody else.
    pub id: PeerKey,
    /// `host:port` pairs to dial over UDP.
    #[serde(default, deserialize_with = "addresses")]
    pub addresses: Vec<String>,
    /// The gateway's relay, for networks that block UDP.
    pub relay_url: Option<RelayUrl>,
    /// A certificate authority to trust for `relay_url` besides the public ones.
    pub relay_ca_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteConfig {
    pub hostname: String,
    pub certificate: CertificateConfig,
    #[serde(rename = "ingress")]
    pub rules: Vec<IngressConfig>,
    /// It is not for the file: `evapod share` makes a new link each time.
    #[serde(skip)]
    pub shared: Option<Shared>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "from", rename_all = "lowercase")]
pub enum CertificateConfig {
    Files(CertificateFiles),
    Acme(AcmeConfig),
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    /// Let's Encrypt, unless another authority is named.
    #[serde(default = "lets_encrypt")]
    pub directory_url: String,
    /// Keeps the account key and the certificate over restarts.
    pub cache_dir: PathBuf,
    /// A certificate authority to trust for `directory_url` besides the public ones.
    pub ca_file: Option<PathBuf>,
    /// Before it orders, evapod tries whether a connection to port 443 of the name ends at itself.
    /// This is the address to try instead, for a network in which the name leads somewhere else.
    pub check_address: Option<SocketAddr>,
}

fn lets_encrypt() -> String {
    LETS_ENCRYPT.into()
}

/// Its certificates are trusted by browsers.
pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// For trying things out: mistakes cost nothing, and browsers do not trust the certificates.
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressConfig {
    /// A path prefix that ends at a `/`.
    #[serde(default = "root")]
    pub path: String,
    /// `http://host:port`
    pub origin: String,
}

fn root() -> String {
    "/".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudflareConfig {
    #[serde(default = "cloudflared")]
    pub binary: PathBuf,
    /// A file with the tunnel token that only its owner can read. The token has no field here, so
    /// it cannot end up in this file or on a command line.
    pub token_file: PathBuf,
    /// Where `evapod status` asks. Without a value: next to the token, with the ending `.sock`.
    pub status_socket: Option<PathBuf>,
    /// Where `cloudflared` brings the visitors. Only this machine may reach it, because whoever does can
    /// claim to be any visitor.
    #[serde(default = "local_address")]
    pub listen: SocketAddr,
    /// As for the `evapod` connector.
    pub waiting_bytes: Option<u64>,
    /// As for the `evapod` connector.
    #[serde(default)]
    pub max_requests_per_address: RequestLimit,
    #[serde(default)]
    pub bandwidth: BandwidthConfig,
    /// evapod asks for each site over the internet and looks whether the question arrives at itself.
    /// This is the address to ask instead, for a network in which the names lead somewhere else.
    pub check_address: Option<SocketAddr>,
    /// A certificate authority to trust in that check besides the public ones.
    pub check_ca_file: Option<PathBuf>,
    #[serde(rename = "site")]
    pub sites: Vec<CloudflareSiteConfig>,
}

impl CloudflareConfig {
    /// As [`EvapodConfig::differs_in`].
    pub(crate) fn differs_in(&self, other: &Self) -> Vec<&'static str> {
        let Self {
            binary,
            token_file,
            status_socket,
            listen,
            waiting_bytes,
            max_requests_per_address,
            bandwidth,
            check_address,
            check_ca_file,
            sites: _,
        } = self;
        names_of(&[
            ("binary", *binary != other.binary),
            ("token_file", *token_file != other.token_file),
            ("status_socket", *status_socket != other.status_socket),
            ("listen", *listen != other.listen),
            ("waiting_bytes", *waiting_bytes != other.waiting_bytes),
            (
                "max_requests_per_address",
                *max_requests_per_address != other.max_requests_per_address,
            ),
            ("bandwidth", *bandwidth != other.bandwidth),
            ("check_address", *check_address != other.check_address),
            ("check_ca_file", *check_ca_file != other.check_ca_file),
        ])
    }
}

/// The same as for the `evapod` connector, so that a site can move without a change.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudflareSiteConfig {
    pub hostname: String,
    /// Not used: visitors get a certificate from Cloudflare.
    pub certificate: Option<CertificateConfig>,
    #[serde(rename = "ingress")]
    pub rules: Vec<IngressConfig>,
}

fn cloudflared() -> PathBuf {
    "cloudflared".into()
}

fn local_address() -> SocketAddr {
    ([127, 0, 0, 1], 2001).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6";

    /// Each is named once and none is missed.
    #[test]
    fn what_needs_a_restart_is_named() {
        const EVAPOD: &str = r#"
            [connector]
            kind = "evapod"
            secret_key_file = "a"
            gateway = { id = "KEY", addresses = [] }
            site = []
            "#;
        const CLOUDFLARE: &str = r#"
            [connector]
            kind = "cloudflare"
            token_file = "a"
            site = []
            "#;
        let read = |text: &str| {
            let config: AgentConfig = toml::from_str(&text.replace("KEY", KEY)).unwrap();
            config.connector
        };
        let differs = |text: &str, line: &str| {
            let name = line.split(' ').next().unwrap();
            let kept: Vec<_> = text
                .lines()
                .filter(|kept| !kept.trim().starts_with(name))
                .collect();
            let changed = kept.join("\n") + "\n" + line;
            let names = match (read(text), read(&changed)) {
                (ConnectorConfig::Evapod(one), ConnectorConfig::Evapod(other)) => {
                    one.differs_in(&other)
                }
                (ConnectorConfig::Cloudflare(one), ConnectorConfig::Cloudflare(other)) => {
                    one.differs_in(&other)
                }
                _ => panic!("two connectors"),
            };
            assert_eq!(names, [name]);
        };
        for line in [
            r#"secret_key_file = "b""#,
            r#"status_socket = "b""#,
            r#"gateway = { id = "KEY", addresses = ["192.0.2.1:443"] }"#,
            "connections = 2",
            "waiting_bytes = 1",
            "max_requests_per_address = 1",
            "bandwidth = { to_visitors_mbit = 1 }",
            "transport = { keep_alive_ms = 1 }",
        ] {
            differs(EVAPOD, line);
        }
        for line in [
            r#"binary = "b""#,
            r#"token_file = "b""#,
            r#"status_socket = "b""#,
            r#"listen = "127.0.0.1:1""#,
            "waiting_bytes = 1",
            "max_requests_per_address = 1",
            "bandwidth = { to_visitors_mbit = 1 }",
            r#"check_address = "127.0.0.1:1""#,
            r#"check_ca_file = "b""#,
        ] {
            differs(CLOUDFLARE, line);
        }
    }

    /// Every path is here, so that none is forgotten.
    #[test]
    fn paths_start_at_the_folder_of_the_file() {
        const GATEWAY: &str = r#"
            listen = "127.0.0.1:1"
            quic_listen = "127.0.0.1:1"
            secret_key_file = "a"
            status_socket = "b"
            join = { state_dir = "c", addresses = [] }
            [relay]
            url = "https://r.example"
            ca_file = "d"
            certificate = { from = "files", cert_file = "e", key_file = "/f" }
            "#;
        const CLOUDFLARE: &str = r#"
            [connector]
            kind = "cloudflare"
            binary = "cloudflared"
            token_file = "a"
            status_socket = "b"
            check_ca_file = "/f"
            site = []
            "#;
        let evapod = format!(
            r#"
            [connector]
            kind = "evapod"
            secret_key_file = "a"
            status_socket = "b"
            gateway = {{ id = "{KEY}", relay_ca_file = "c" }}
            [[connector.site]]
            hostname = "app.example.com"
            certificate = {{ from = "acme", cache_dir = "d", ca_file = "/f" }}
            ingress = []
            "#
        );
        let dir = tempfile::tempdir().unwrap();
        let paths = |text: &str| {
            let file = dir.path().join("config.toml");
            std::fs::write(&file, text).unwrap();
            let mut paths = Vec::new();
            let mut note = |path: &mut PathBuf| {
                let inside = path.strip_prefix(dir.path()).unwrap_or(path);
                paths.push(inside.to_str().unwrap().to_owned());
            };
            match load_either(&file).unwrap() {
                Config::Gateway(mut config) => config.each_path(&mut note),
                Config::Agent(mut config) => config.each_path(&mut note),
            }
            paths.sort();
            paths.join(" ")
        };
        assert_eq!(paths(GATEWAY), "/f a b c d e");
        assert_eq!(paths(&evapod), "/f a b c d");
        // `cloudflared` comes from the PATH.
        assert_eq!(paths(CLOUDFLARE), "/f a b");
        let own = CLOUDFLARE.replace("cloudflared", "bin/cloudflared");
        assert_eq!(paths(&own), "/f a b bin/cloudflared");
    }

    #[test]
    fn an_agent_file_is_read() {
        let config: AgentConfig = toml::from_str(&format!(
            r#"
            [connector]
            kind = "evapod"
            secret_key_file = "agent.key"
            gateway = {{ id = "{KEY}", addresses = ["gateway.example.com:443"] }}
            bandwidth = {{ to_visitors_mbit = 20 }}

            [[connector.site]]
            hostname = "app.example.com"
            certificate = {{ from = "acme", directory_url = "https://acme.example/dir", cache_dir = "acme" }}
            ingress = [{{ path = "/api", origin = "http://127.0.0.1:1" }}, {{ origin = "http://127.0.0.1:2" }}]
            "#
        ))
        .unwrap();
        let ConnectorConfig::Evapod(config) = config.connector else {
            panic!("the wrong connector");
        };
        assert_eq!(config.sites[0].rules[1].path, "/");
        assert_eq!(config.connections.get(), 4);
        assert_eq!(config.bandwidth.to_visitors_mbit, NonZeroU32::new(20));
        assert_eq!(config.bandwidth.from_visitors_mbit, None);
    }

    #[test]
    fn the_number_of_connections_has_bounds() {
        for (number, good) in [(0, false), (1, true), (16, true), (17, false)] {
            assert_eq!(Connections::try_from(number).is_ok(), good, "{number}");
        }
    }

    #[test]
    fn a_token_in_the_file_is_an_error() {
        let result: Result<AgentConfig, _> = toml::from_str(
            r#"connector = { kind = "cloudflare", token_file = "t", site = [], token = "secret" }"#,
        );
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("unknown field `token`")
        );
    }

    /// Whoever moves changes the lines above the sites and nothing below.
    #[test]
    fn the_sites_are_written_the_same_way_for_both_connectors() {
        let sites = r#"
            [[connector.site]]
            hostname = "app.example.com"
            certificate = { from = "acme", cache_dir = "acme" }
            ingress = [{ path = "/api", origin = "http://127.0.0.1:1" }, { origin = "http://127.0.0.1:2" }]
        "#;
        let read = |head: &str| -> ConnectorConfig {
            let text = format!("[connector]\n{head}\n{sites}");
            toml::from_str::<AgentConfig>(&text).unwrap().connector
        };
        let gateway = format!(r#"gateway = {{ id = "{KEY}", addresses = [] }}"#);
        let evapod = read(&format!(
            "kind = \"evapod\"\nsecret_key_file = \"k\"\n{gateway}"
        ));
        let cloudflare = read("kind = \"cloudflare\"\ntoken_file = \"t\"");
        let (ConnectorConfig::Evapod(evapod), ConnectorConfig::Cloudflare(cloudflare)) =
            (evapod, cloudflare)
        else {
            panic!("the wrong connectors");
        };
        assert_eq!(evapod.sites[0].hostname, cloudflare.sites[0].hostname);
        assert_eq!(evapod.sites[0].rules.len(), cloudflare.sites[0].rules.len());
        assert!(cloudflare.listen.ip().is_loopback());
    }

    #[test]
    fn an_unknown_connector_is_an_error() {
        let result: Result<AgentConfig, _> = toml::from_str(r#"connector = { kind = "other" }"#);
        assert!(result.is_err());
    }
}
