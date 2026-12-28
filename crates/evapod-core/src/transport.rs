//! The iroh endpoint both sides use. It starts from `presets::Minimal`, which sets only the crypto
//! provider: no public relay, no address lookup service. With the resolver below, the only hosts it
//! contacts are the system's name servers and the ones in the configuration.

use std::{path::Path, sync::Arc, time::Duration};

use anyhow::Context;
use iroh::{
    Endpoint, NetReportConfig, RelayConfig, RelayMap, RelayMode, RelayProtocolVersion, RelayUrl,
    SecretKey,
    dns::DnsResolver,
    endpoint::{Builder, PortmapperConfig, QuicTransportConfig, VarInt, presets},
    tls::CaTlsConfig,
};
use noq_proto::congestion::{Bbr3Config, ControllerFactory, CubicConfig};
use rustls::{
    crypto::CryptoProvider,
    pki_types::{CertificateDer, pem::PemObject},
};

use crate::config::{Congestion, TransportSettings};

/// The most visitor connections one agent serves at once.
pub const MAX_VISITOR_STREAMS: u32 = 4_096;

pub struct Relay<'a> {
    pub url: RelayUrl,
    pub ca_file: Option<&'a Path>,
}

/// The cryptography of every TLS connection here: ring, with a post-quantum key exchange first.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    iroh::tls::default_provider()
}

pub fn builder(
    secret_key: SecretKey,
    relay: Option<Relay<'_>>,
    settings: &TransportSettings,
) -> anyhow::Result<Builder> {
    let idle = Duration::from_millis(settings.idle_timeout_ms);
    let congestion: Arc<dyn ControllerFactory + Send + Sync> = match settings.congestion {
        Congestion::Cubic => Arc::new(CubicConfig::default()),
        Congestion::Bbr => Arc::new(Bbr3Config::default()),
    };
    let transport = QuicTransportConfig::builder()
        .congestion_controller_factory(congestion)
        // The default of 100 would make the 101st visitor of an agent wait.
        .max_concurrent_bidi_streams(MAX_VISITOR_STREAMS.into())
        .max_concurrent_uni_streams(0u32.into())
        .stream_receive_window(settings.stream_window_bytes.into())
        // No limit for the whole connection: with one, a few visitors that stop reading would
        // use it up and block everybody else.
        .receive_window(VarInt::MAX)
        .max_idle_timeout(Some(idle.try_into()?))
        .default_path_max_idle_timeout(idle)
        .default_path_keep_alive_interval(Duration::from_millis(settings.keep_alive_ms))
        .build();

    let mut net_report = NetReportConfig::default();
    // It would ask the relay's port 80, which the gateway does not serve.
    net_report.captive_portal_check = false;

    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(secret_key)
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
        let map = RelayMap::empty();
        map.insert(relay.url.clone(), RelayConfig::new(relay.url, None).into());
        builder = builder.relay_mode(RelayMode::Custom(map));
        if let Some(path) = relay.ca_file {
            builder = builder
                .ca_tls_config(CaTlsConfig::embedded().with_extra_roots(read_certificates(path)?));
        }
    }
    Ok(builder)
}

pub fn read_certificates(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect)
        .with_context(|| format!("cannot read certificates from {}", path.display()))
}
