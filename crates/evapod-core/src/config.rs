//! The two configuration files. Unknown fields are errors, so a typo never passes silently.

use std::{net::SocketAddr, num::NonZeroU8, path::Path, path::PathBuf};

use anyhow::Context;
use iroh::{EndpointId, RelayUrl};
use serde::{Deserialize, de::DeserializeOwned};

pub fn load<T: DeserializeOwned>(path: &Path) -> anyhow::Result<T> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("{} is not valid", path.display()))
}

/// A certificate chain and its key, both PEM.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateFiles {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

/// QUIC settings both sides share.
#[derive(Debug, Clone, Deserialize)]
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

/// How a sender reacts to lost packets. All visitors of an agent share one connection, so they
/// share this too.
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
    /// Where agents connect (UDP).
    pub quic_listen: SocketAddr,
    pub secret_key_file: PathBuf,
    pub relay: Option<GatewayRelayConfig>,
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
    pub certificate: CertificateFiles,
    /// A certificate authority to trust for `url` besides the public ones.
    pub ca_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedAgent {
    pub key: EndpointId,
    pub hostnames: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsConfig {
    /// How long a visitor may take to send its ClientHello.
    pub hello_timeout_ms: u64,
    pub max_visitors: usize,
    /// Per IPv4 address or IPv6 /64.
    pub max_visitors_per_address: usize,
    /// How long a visitor may leave 64 KB unread before it is cut off.
    pub stall_timeout_ms: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            hello_timeout_ms: 5_000,
            max_visitors: 4_096,
            max_visitors_per_address: 256,
            stall_timeout_ms: 120_000,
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
    pub gateway: GatewayAddress,
    /// How many connections to keep to the gateway. A lost packet slows down only the visitors of
    /// the connection it was lost on.
    #[serde(default = "one")]
    pub connections: NonZeroU8,
    #[serde(default)]
    pub transport: TransportSettings,
    #[serde(rename = "site")]
    pub sites: Vec<SiteConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayAddress {
    /// The gateway's public key. The agent talks to nobody else.
    pub id: EndpointId,
    /// `host:port` pairs to dial over UDP.
    #[serde(default)]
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
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "from", rename_all = "lowercase")]
pub enum CertificateConfig {
    Files(CertificateFiles),
    Acme(AcmeConfig),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    pub directory_url: String,
    /// Keeps the account key and the certificate over restarts.
    pub cache_dir: PathBuf,
    /// A certificate authority to trust for `directory_url` besides the public ones.
    pub ca_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressConfig {
    /// A path prefix that ends at a `/`.
    #[serde(default = "root")]
    pub path: String,
    /// `http://host:port`
    pub origin: String,
}

fn one() -> NonZeroU8 {
    NonZeroU8::MIN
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
}

fn cloudflared() -> PathBuf {
    "cloudflared".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6";

    #[test]
    fn an_agent_file_is_read() {
        let config: AgentConfig = toml::from_str(&format!(
            r#"
            [connector]
            kind = "evapod"
            secret_key_file = "agent.key"
            gateway = {{ id = "{KEY}", addresses = ["gateway.example.com:443"] }}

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
    }

    #[test]
    fn a_token_in_the_file_is_an_error() {
        let result: Result<AgentConfig, _> = toml::from_str(
            r#"connector = { kind = "cloudflare", token_file = "t", token = "secret" }"#,
        );
        assert!(result.is_err());
    }

    #[test]
    fn an_unknown_connector_is_an_error() {
        let result: Result<AgentConfig, _> = toml::from_str(r#"connector = { kind = "other" }"#);
        assert!(result.is_err());
    }
}
