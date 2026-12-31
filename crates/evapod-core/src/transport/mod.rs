//! The connection between a gateway and its agents, in our own types.
//!
//! **This folder is the only place that may name iroh.** The test `tests/boundary.rs` checks it, so
//! that iroh can be replaced without touching the rest (RFC 0001, section 2).
//!
//! The endpoint starts from `presets::Minimal`: no public relay, no address lookup service. With the resolver below, the only hosts it contacts are the
//! system's name servers and the ones in the configuration.

mod relay;
mod stream;

use std::{
    collections::BTreeSet,
    fmt,
    mem::ManuallyDrop,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    str::FromStr,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, bail};
use futures_util::{Stream, StreamExt};
use iroh::{
    EndpointAddr, NetReportConfig, RelayConfig, RelayMap, RelayMode, RelayProtocolVersion,
    TransportAddr,
    dns::DnsResolver,
    endpoint::{
        Builder, ConnectError, ConnectOptions, ConnectingError, ConnectionError, IncomingAddr,
        PathList, PortmapperConfig, QuicTransportConfig, VarInt, presets,
    },
    tls::CaTlsConfig,
};
use noq_proto::{
    congestion::{Bbr3Config, ControllerFactory, CubicConfig},
    crypto::rustls::HandshakeData,
};
use rustls::{
    NamedGroup,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, pem::PemObject},
};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;
use tracing::warn;

use crate::{
    config::{Congestion, TransportSettings},
    limits::Source,
    status::plain,
    wire,
};

pub use relay::RelayServer;
pub use stream::{ReadError, RecvStream, SendStream, WriteError};

/// The most visitor connections one connection of an agent carries at once.
const MAX_VISITOR_STREAMS: u32 = 4_096;
/// An agent opens one stream, to register. The gateway closes the connection when there is another one.
const MAX_AGENT_STREAMS: u32 = 1;

/// How long a gateway may take to answer.
const DIAL: Duration = Duration::from_secs(10);
const LOOKUP: Duration = Duration::from_secs(5);
/// How long the other sides may take to hear that an endpoint closes. A connection that is just being made needs 3
/// seconds. QUIC would wait longer when the first packets were slow, and up to a minute.
const CLOSE: Duration = Duration::from_secs(5);
const BLOCKED_UDP: &str = "https://github.com/cloudhal-dev/evapod#networks-that-block-udp";

/// For a log filter. The relay's client calls it an error when a connection that has done its work is closed.
pub const HARMLESS_ERRORS: &str = "iroh::socket::transports::relay=off";

/// For a log: when connections begin and end, and each change of their way.
pub const CONNECTION_EVENTS: &str = "iroh::_events=debug";

/// X25519 and ML-KEM-768 together (RFC 10024). Who records a connection today cannot read it with a
/// quantum computer later, and it is never weaker than X25519 alone.
pub const POST_QUANTUM: NamedGroup = NamedGroup::X25519MLKEM768;

/// The secret that identifies a gateway or an agent.
#[derive(Debug, Clone)]
pub struct SecretKey(iroh::SecretKey);

impl SecretKey {
    pub fn generate() -> Self {
        Self(iroh::SecretKey::generate())
    }

    pub fn public(&self) -> PeerKey {
        PeerKey(self.0.public())
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(iroh::SecretKey::from_bytes(bytes))
    }

    /// What [`FromStr`] reads.
    pub fn to_hex(&self) -> String {
        let bytes = self.0.to_bytes();
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

impl FromStr for SecretKey {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> anyhow::Result<Self> {
        // Without the cause: it could repeat a part of the secret.
        let key = text.parse().map_err(|_| anyhow::anyhow!("not a key"))?;
        Ok(Self(key))
    }
}

/// The public half of a [`SecretKey`]. It says who a gateway or an agent is.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(transparent)]
pub struct PeerKey(iroh::EndpointId);

impl PeerKey {
    pub fn to_bytes(&self) -> [u8; 32] {
        *self.0.as_bytes()
    }

    /// `None` when these bytes are no key.
    pub fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        iroh::EndpointId::from_bytes(bytes).ok().map(Self)
    }

    /// Enough of the key to tell agents apart in a log.
    pub fn short(&self) -> impl fmt::Display + use<'_> {
        self.0.fmt_short()
    }
}

impl FromStr for PeerKey {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> anyhow::Result<Self> {
        Ok(Self(text.parse()?))
    }
}

/// As text in every format, like a configuration file has it.
impl Serialize for PeerKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl fmt::Display for PeerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for PeerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Where a relay is, for example `https://relay.example.com`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RelayUrl(iroh::RelayUrl);

impl RelayUrl {
    pub fn host(&self) -> Option<&str> {
        self.0.host_str()
    }
}

impl FromStr for RelayUrl {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> anyhow::Result<Self> {
        Ok(Self(text.parse()?))
    }
}

impl fmt::Display for RelayUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The relay an endpoint uses when UDP does not get through.
pub struct Relay<'a> {
    pub url: &'a RelayUrl,
    pub ca_file: Option<&'a Path>,
}

/// One side: the gateway listens on it, an agent dials from it.
#[derive(Debug, Clone)]
pub struct Endpoint(iroh::Endpoint);

impl Endpoint {
    /// For an agent. It accepts no connections.
    pub async fn dialing(
        key: SecretKey,
        relay: Option<Relay<'_>>,
        settings: &TransportSettings,
    ) -> anyhow::Result<Self> {
        let builder = builder(key, relay, settings, MAX_VISITOR_STREAMS)?;
        Ok(Self(builder.bind().await?))
    }

    /// Like an agent whose network blocks UDP. Otherwise two on one machine find a direct way within
    /// milliseconds.
    #[cfg(test)]
    pub async fn dialing_without_udp(
        key: SecretKey,
        relay: Relay<'_>,
        settings: &TransportSettings,
    ) -> anyhow::Result<Self> {
        let builder = builder(key, Some(relay), settings, MAX_VISITOR_STREAMS)?;
        Ok(Self(builder.clear_ip_transports().bind().await?))
    }

    /// For a gateway. `[::]` means every address, over IPv4 too, as it does for TCP.
    pub async fn listening(
        key: SecretKey,
        address: SocketAddr,
        relay: Option<Relay<'_>>,
        settings: &TransportSettings,
    ) -> anyhow::Result<Self> {
        let mut builder = builder(key, relay, settings, MAX_AGENT_STREAMS)?
            // An agent that knows both gets the first.
            .alpns(vec![wire::ALPN.to_vec(), wire::ALPN_BEFORE.to_vec()])
            .clear_ip_transports()
            .bind_addr(address)?;
        let mut addresses = address.to_string();
        // iroh opens a socket for IPv6 that takes nothing else, so IPv4 needs one of its own.
        if address.ip() == Ipv6Addr::UNSPECIFIED {
            let ipv4 = SocketAddr::from((Ipv4Addr::UNSPECIFIED, address.port()));
            builder = builder.bind_addr(ipv4)?;
            addresses = format!("{address} and {ipv4}");
        }
        let endpoint = builder
            .bind()
            .await
            .with_context(|| format!("cannot listen on {addresses} (UDP)"))?;
        Ok(Self(endpoint))
    }

    pub fn key(&self) -> PeerKey {
        PeerKey(self.0.id())
    }

    pub fn bound_addresses(&self) -> Vec<SocketAddr> {
        self.0.bound_sockets()
    }

    /// Dials `peer` on every address at once and uses the way that works best. Nobody else can
    /// answer: the handshake proves the key.
    pub async fn connect(
        &self,
        peer: PeerKey,
        addresses: impl IntoIterator<Item = SocketAddr>,
        relay: Option<&RelayUrl>,
    ) -> anyhow::Result<Connection> {
        let addresses: BTreeSet<_> = addresses.into_iter().collect();
        let mut target = EndpointAddr::new(peer.0);
        target
            .addrs
            .extend(addresses.iter().copied().map(TransportAddr::Ip));
        if let Some(url) = relay {
            target = target.with_relay_url(url.0.clone());
        }
        anyhow::ensure!(!target.is_empty(), "no address of the gateway is known");
        let before = vec![wire::ALPN_BEFORE.to_vec()];
        let options = ConnectOptions::new().with_additional_alpns(before);
        let dial = async {
            let connecting = self.0.connect_with_opts(target, wire::ALPN, options);
            Ok(connecting.await?.await?)
        };
        match timeout(DIAL, dial).await {
            Ok(Ok(connection)) => Ok(Connection(connection)),
            Ok(Err(error)) if !is_silence(&error) => Err(error.into()),
            _ => bail!(no_answer(&addresses, relay)),
        }
    }

    /// Like an agent of the version before.
    #[cfg(test)]
    pub async fn connect_as_before(
        &self,
        peer: PeerKey,
        address: SocketAddr,
    ) -> anyhow::Result<Connection> {
        let target = EndpointAddr::new(peer.0).with_ip_addr(address);
        Ok(Connection(self.0.connect(target, wire::ALPN_BEFORE).await?))
    }

    /// From now on like a gateway of the version before.
    #[cfg(test)]
    pub fn listen_as_before(&self) {
        self.0.set_alpns(vec![wire::ALPN_BEFORE.to_vec()]);
    }

    /// The next peer that dials, or `None` once the endpoint is closed. A UDP sender has proved its
    /// address by then, so nobody makes us spend a handshake with a forged one.
    pub async fn accept(&self) -> Option<Incoming> {
        loop {
            let incoming = self.0.accept().await?;
            let forgeable = matches!(incoming.remote_addr(), IncomingAddr::Ip(_));
            if !forgeable || incoming.remote_addr_validated() {
                return Some(Incoming(incoming));
            }
            // An error means that it cannot be asked again. Then it is dropped.
            let _ = incoming.retry();
        }
    }

    /// Closes every connection and waits until the other sides know, but not for long. The UDP port is free a moment
    /// after that. Only when it did not wait to the end, the port can stay in use for up to a minute.
    pub async fn close(&self) {
        // When the process ends before the endpoint has closed, this one is not dropped. Dropping it would log an
        // error that says that nobody closed it.
        let endpoint = ManuallyDrop::new(self.0.clone());
        // It tells the other sides first. After that it only waits for their answers, and tells them again.
        let closes = tokio::spawn(async move {
            endpoint.close().await;
            drop(ManuallyDrop::into_inner(endpoint));
        });
        if timeout(CLOSE, closes).await.is_err() {
            warn!(
                "the other side has not confirmed the end of a connection; not waiting any longer"
            );
        }
    }
}

/// The addresses behind `host:port` pairs. One that cannot be resolved is left out.
pub(crate) async fn resolve(names: &[String]) -> Vec<SocketAddr> {
    let mut addresses = Vec::new();
    for name in names {
        match timeout(LOOKUP, tokio::net::lookup_host(name)).await {
            Ok(Ok(found)) => addresses.extend(found),
            Ok(Err(error)) => warn!(name, %error, "cannot resolve a gateway address"),
            Err(_) => warn!(name, "the DNS does not answer for a gateway address"),
        }
    }
    addresses
}

/// The limit for silence of the connection itself can come first, and means the same.
fn is_silence(error: &ConnectError) -> bool {
    matches!(
        error,
        ConnectError::Connecting {
            source: ConnectingError::ConnectionError {
                source: ConnectionError::TimedOut,
                ..
            },
            ..
        } | ConnectError::Connection {
            source: ConnectionError::TimedOut,
            ..
        }
    )
}

/// A network that blocks UDP and a gateway that is not there look the same from here, so it names both.
fn no_answer(addresses: &BTreeSet<SocketAddr>, relay: Option<&RelayUrl>) -> String {
    let list: Vec<_> = addresses.iter().map(ToString::to_string).collect();
    let list = list.join(", ");
    match relay {
        None => format!(
            "no answer over UDP from {list}. Either no gateway answers there: is the address right, does it run, and does its \
             firewall let UDP in? Or this network blocks UDP: then the gateway needs [relay] in gateway.toml and this agent \
             its relay_url, see {BLOCKED_UDP}"
        ),
        Some(url) if list.is_empty() => format!(
            "no answer over the relay {url}: is the address right, and does the gateway run?"
        ),
        Some(url) => format!(
            "no answer from {list} over UDP, and none over the relay {url}: are the addresses right, and does the gateway run?"
        ),
    }
}

/// A peer that dials and is not let in yet.
pub struct Incoming(iroh::endpoint::Incoming);

impl Incoming {
    pub async fn accept(self) -> anyhow::Result<Connection> {
        Ok(Connection(self.0.accept()?.await?))
    }

    pub fn refuse(self) {
        self.0.refuse();
    }

    /// Who takes the place while it is let in.
    pub fn source(&self) -> Source {
        match self.0.remote_addr() {
            IncomingAddr::Ip(address) => address.ip().into(),
            IncomingAddr::Relay { endpoint_id, .. } => Source::Agent(PeerKey(endpoint_id)),
            // There are no others here, and together they would count as one.
            _ => IpAddr::V4(Ipv4Addr::UNSPECIFIED).into(),
        }
    }
}

/// A connection to one peer. Clones are the same connection.
#[derive(Debug, Clone)]
pub struct Connection(iroh::endpoint::Connection);

impl Connection {
    pub fn peer(&self) -> PeerKey {
        PeerKey(self.0.remote_id())
    }

    /// Differs from every other connection of this process.
    pub fn id(&self) -> usize {
        self.0.stable_id()
    }

    /// Whether the other side knows what it means when an agent leaves.
    pub fn knows_leaving(&self) -> bool {
        self.0.alpn() == wire::ALPN
    }

    pub async fn open(&self) -> Result<(SendStream, RecvStream), Closed> {
        let (send, recv) = self.0.open_bi().await?;
        Ok((SendStream(send), RecvStream::new(recv)))
    }

    pub async fn accept(&self) -> Result<(SendStream, RecvStream), Closed> {
        let (send, recv) = self.0.accept_bi().await?;
        Ok((SendStream(send), RecvStream::new(recv)))
    }

    /// `code` is one of [`wire::close`].
    pub fn close(&self, code: u32, reason: &str) {
        self.0.close(code.into(), reason.as_bytes());
    }

    pub async fn closed(&self) -> Closed {
        self.0.closed().await.into()
    }

    pub fn close_reason(&self) -> Option<Closed> {
        self.0.close_reason().map(Into::into)
    }

    /// How the two sides agreed on the key that encrypts this connection. Read from the connection
    /// itself, so it says what happened and not what was asked for.
    pub fn key_exchange(&self) -> Option<NamedGroup> {
        let data = self.0.handshake_data()?.downcast::<HandshakeData>().ok()?;
        data.negotiated_key_exchange_group
    }

    /// The way the packets take now, and again whenever that is looked at anew.
    pub fn ways(&self) -> impl Stream<Item = Way> + Unpin {
        self.0
            .paths_stream()
            .filter_map(|paths| std::future::ready(selected(&paths)))
    }

    /// The way the packets take now. `None` until one is chosen. On the side that accepted the connection it
    /// can stay `None` although data passes: iroh 1.7 misses a change of the way that comes before it has
    /// taken note of the connection. The side that dialled makes the changes and always knows.
    pub fn way(&self) -> Option<Way> {
        selected(&self.0.paths())
    }
}

fn selected(paths: &PathList<'_>) -> Option<Way> {
    let path = paths.iter().find(|path| path.is_selected())?;
    Some(match path.remote_addr() {
        TransportAddr::Ip(address) => Way::Direct(*address),
        TransportAddr::Relay(url) => Way::Relay(RelayUrl(url.clone())),
        other => Way::Other(format!("{other:?}")),
    })
}

/// How packets reach the other side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Way {
    Direct(SocketAddr),
    Relay(RelayUrl),
    Other(String),
}

impl fmt::Display for Way {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct(address) => write!(f, "direct, {address}"),
            Self::Relay(url) => write!(f, "over the relay {url}"),
            Self::Other(way) => f.write_str(way),
        }
    }
}

/// Why a connection is over.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Closed {
    /// The peer closed it, with one of the codes in [`wire::close`].
    #[error("closed by the other side: {reason} (code {code})")]
    ByPeer { code: u64, reason: String },
    #[error("lost: {0}")]
    Lost(String),
}

impl From<ConnectionError> for Closed {
    fn from(error: ConnectionError) -> Self {
        // Both can have words of the other side in them, whoever that is.
        match error {
            ConnectionError::ApplicationClosed(closed) => Self::ByPeer {
                code: closed.error_code.into_inner(),
                reason: plain(&String::from_utf8_lossy(&closed.reason)),
            },
            other => Self::Lost(plain(&other.to_string())),
        }
    }
}

/// The cryptography for TLS with everybody else, such as visitors and certificate authorities: ring,
/// with [`POST_QUANTUM`] first. Browsers from before it, and TLS 1.2, still get a connection.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    iroh::tls::default_provider()
}

/// The cryptography between a gateway and its agents, the relay included. Both ends are evapod, so
/// nothing older has to be let in, and nobody can talk one of them out of [`POST_QUANTUM`].
fn tunnel_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = (*crypto_provider()).clone();
    provider
        .kx_groups
        .retain(|group| group.name() == POST_QUANTUM);
    Arc::new(provider)
}

fn builder(
    key: SecretKey,
    relay: Option<Relay<'_>>,
    settings: &TransportSettings,
    streams_from_peer: u32,
) -> anyhow::Result<Builder> {
    let transport = quic(settings, streams_from_peer)?;

    let mut net_report = NetReportConfig::default();
    // It would ask the relay's port 80, which the gateway does not serve.
    net_report.captive_portal_check = false;

    let mut builder = iroh::Endpoint::builder(presets::Minimal)
        .crypto_provider(tunnel_crypto_provider())
        .secret_key(key.0)
        .transport_config(transport)
        .portmapper_config(PortmapperConfig::Disabled)
        .net_report_config(net_report)
        // The default resolver asks public ones when the system's do not answer.
        .dns_resolver(
            DnsResolver::builder()
                .with_system_defaults()
                .disable_fallback()
                .build(),
        )
        .min_relay_protocol_version(RelayProtocolVersion::V3);
    if let Some(relay) = relay {
        let url = relay.url.0.clone();
        let map = RelayMap::empty();
        map.insert(url.clone(), RelayConfig::new(url, None).into());
        builder = builder.relay_mode(RelayMode::Custom(map));
        if let Some(path) = relay.ca_file {
            builder = builder
                .ca_tls_config(CaTlsConfig::embedded().with_extra_roots(read_certificates(path)?));
        }
    }
    Ok(builder)
}

/// Whether an endpoint would take these.
pub fn check(settings: &TransportSettings) -> anyhow::Result<()> {
    quic(settings, MAX_AGENT_STREAMS).map(drop)
}

fn quic(
    settings: &TransportSettings,
    streams_from_peer: u32,
) -> anyhow::Result<QuicTransportConfig> {
    let idle = Duration::from_millis(settings.idle_timeout_ms);
    let congestion: Arc<dyn ControllerFactory + Send + Sync> = match settings.congestion {
        Congestion::Cubic => Arc::new(CubicConfig::default()),
        Congestion::Bbr => Arc::new(Bbr3Config::default()),
    };
    Ok(QuicTransportConfig::builder()
        .congestion_controller_factory(congestion)
        // The default of 100 would make the 101st visitor of a connection wait.
        .max_concurrent_bidi_streams(streams_from_peer.into())
        .max_concurrent_uni_streams(0u32.into())
        .stream_receive_window(settings.stream_window_bytes.into())
        // No limit for the whole connection: with one, a few visitors that stop reading would
        // use it up and block everybody else. `limits::WaitingRoom` bounds the total instead.
        .receive_window(VarInt::MAX)
        .max_idle_timeout(Some(
            idle.try_into().context("idle_timeout_ms is too long")?,
        ))
        .default_path_max_idle_timeout(idle)
        .default_path_keep_alive_interval(Duration::from_millis(settings.keep_alive_ms))
        .build())
}

pub fn read_certificates(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect)
        .with_context(|| format!("cannot read certificates from {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The connection as both see it. It ends with the endpoints.
    async fn connect(agent: Builder) -> anyhow::Result<([Connection; 2], [Endpoint; 2])> {
        let settings = TransportSettings::default();
        let address = "127.0.0.1:0".parse()?;
        let gateway = SecretKey::generate();
        let gateway = Endpoint::listening(gateway, address, None, &settings).await?;
        let agent = Endpoint(agent.bind().await?);
        let accept = async { gateway.accept().await.context("closed")?.accept().await };
        let dial = agent.connect(gateway.key(), gateway.bound_addresses(), None);
        let (dialed, accepted) = tokio::try_join!(dial, accept)?;
        Ok(([dialed, accepted], [agent, gateway]))
    }

    #[tokio::test]
    async fn agents_connect_with_a_post_quantum_key_exchange() {
        let settings = TransportSettings::default();
        let agent = builder(SecretKey::generate(), None, &settings, 1).unwrap();
        let ([agent, gateway], _endpoints) = connect(agent).await.unwrap();
        assert_eq!(agent.key_exchange(), Some(POST_QUANTUM));
        assert_eq!(gateway.key_exchange(), Some(POST_QUANTUM));
    }

    #[tokio::test]
    async fn a_peer_without_a_post_quantum_key_exchange_gets_no_connection() {
        let mut classical = (*crypto_provider()).clone();
        classical
            .kx_groups
            .retain(|group| group.name() != POST_QUANTUM);
        let settings = TransportSettings::default();
        let agent = builder(SecretKey::generate(), None, &settings, 1).unwrap();
        let agent = agent.crypto_provider(Arc::new(classical));
        assert!(connect(agent).await.is_err());
    }

    #[tokio::test]
    async fn every_address_means_one_port_for_ipv4_and_ipv6_or_an_error() {
        let settings = TransportSettings::default();
        let taken = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let port = taken.local_addr().unwrap().port();
        let address = SocketAddr::from((Ipv6Addr::UNSPECIFIED, port));
        let listen = Endpoint::listening(SecretKey::generate(), address, None, &settings);
        // Without IPv4 it would look healthy and lose every agent that comes that way.
        let error = listen.await.unwrap_err().to_string();
        let both = format!("cannot listen on [::]:{port} and 0.0.0.0:{port} (UDP)");
        assert_eq!(error, both);
        // Another port, because iroh gives those of the failed try back a moment later.
        let free = std::net::UdpSocket::bind("[::]:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let address = SocketAddr::from((Ipv6Addr::UNSPECIFIED, port));
        let listen = Endpoint::listening(SecretKey::generate(), address, None, &settings);
        let mut bound = listen.await.unwrap().bound_addresses();
        bound.sort();
        assert_eq!(bound, [(Ipv4Addr::UNSPECIFIED, port).into(), address]);
    }

    /// What somebody reads whose gateway does not answer within a moment.
    async fn silence(relay: Option<&str>) -> String {
        // It takes what arrives and never answers, as a network that blocks UDP looks from inside.
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = silent.local_addr().unwrap();
        let url: Option<RelayUrl> = relay.map(|url| url.parse().unwrap());
        let relay = url.as_ref().map(|url| Relay { url, ca_file: None });
        let settings = TransportSettings {
            idle_timeout_ms: 300,
            ..Default::default()
        };
        let agent = Endpoint::dialing(SecretKey::generate(), relay, &settings);
        let agent = agent.await.unwrap();
        let gateway = SecretKey::generate().public();
        let dialed = agent.connect(gateway, [address], url.as_ref()).await;
        let text = format!("{:#}", dialed.unwrap_err());
        assert!(text.contains(&format!("from {address}")), "{text}");
        text
    }

    #[tokio::test]
    async fn silence_over_udp_names_both_causes_and_what_to_do() {
        let text = silence(None).await;
        for part in [
            "Either no gateway answers there: is the address right",
            "Or this network blocks UDP: then the gateway needs [relay] in gateway.toml and this agent its relay_url",
            "#networks-that-block-udp",
        ] {
            assert!(text.contains(part), "{part:?} is not in {text:?}");
        }
    }

    /// Who has a relay already would look for the fault in the wrong place.
    #[tokio::test]
    async fn silence_with_a_relay_does_not_advise_one() {
        let text = silence(Some("https://127.0.0.1:1")).await;
        assert!(
            text.contains("none over the relay https://127.0.0.1:1"),
            "{text}"
        );
        assert!(!text.contains("[relay]"), "{text}");
    }

    #[tokio::test]
    async fn what_has_arrived_is_read_at_once() {
        let settings = TransportSettings::default();
        let agent = builder(SecretKey::generate(), None, &settings, 1).unwrap();
        let ([agent, gateway], _endpoints) = connect(agent).await.unwrap();
        let data: Vec<_> = (0..100_000u32).map(|n| n as u8).collect();
        let (mut send, _recv) = agent.open().await.unwrap();
        send.write_chunk(data.clone().into()).await.unwrap();
        send.finish().unwrap();
        // The peer confirms the end once it has all of it.
        send.0.stopped().await.unwrap();
        let (_send, mut recv) = gateway.accept().await.unwrap();
        let first = recv.read_chunk(60_000).await.unwrap().unwrap();
        let second = recv.read_chunk(60_000).await.unwrap().unwrap();
        assert_eq!((first.len(), second.len()), (60_000, 40_000));
        assert!([first, second].concat() == data, "the data has changed");
        assert!(recv.read_chunk(60_000).await.unwrap().is_none());
    }
}
