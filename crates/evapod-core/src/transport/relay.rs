//! The relay for agents whose network blocks UDP. It forwards packets between the clients it lets
//! in and cannot read them.

use std::{fmt, sync::Arc, time::Duration};

use anyhow::Context;
use iroh::RelayProtocolVersion;
use iroh_relay::server::{
    Access, AccessControl, ClientRequest, Handlers, RelayService, RelayUrls,
    http_server::{BytesBody, TlsConfig},
};
use tokio::net::TcpStream;

use super::{PeerKey, RelayUrl};

const HANDSHAKE: Duration = Duration::from_secs(10);

pub struct RelayServer {
    hostname: String,
    service: RelayService,
    tls: TlsConfig,
}

struct OnlyKnown<F>(F);

impl<F> fmt::Debug for OnlyKnown<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OnlyKnown")
    }
}

impl<F: Fn(&PeerKey) -> bool + Send + Sync + 'static> AccessControl for OnlyKnown<F> {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        if (self.0)(&PeerKey(request.endpoint_id())) {
            Access::Allow
        } else {
            Access::Deny { reason: None }
        }
    }
}

impl RelayServer {
    /// The relay forwards packets between any two clients it lets in, so `known` must be true only
    /// for the gateway itself and its agents.
    pub fn new(
        url: &RelayUrl,
        tls: Arc<rustls::ServerConfig>,
        known: impl Fn(&PeerKey) -> bool + Send + Sync + 'static,
    ) -> anyhow::Result<Self> {
        let mut handlers = Handlers::default();
        // Endpoints measure the way to their relay with this request.
        handlers.insert(
            (http::Method::GET, "/ping"),
            Box::new(|_request, response| {
                let body: BytesBody = Box::new(http_body_util::Empty::new());
                Ok(response.status(http::StatusCode::OK).body(body)?)
            }),
        );
        let service = RelayService::builder()
            .handlers(handlers)
            .key_cache(iroh_relay::KeyCache::new(1024))
            .access(Arc::new(OnlyKnown(known)))
            // Version 3 binds a client's proof to this relay's URL (GHSA-6c8f-xpqm-ff3v).
            .min_protocol_version(RelayProtocolVersion::V3)
            .relay_urls(RelayUrls::new([url.0.clone()])?)
            .build()?;
        Ok(Self {
            hostname: url
                .host()
                .context("the relay URL has no host")?
                .to_ascii_lowercase(),
            service,
            tls: TlsConfig::new(tls),
        })
    }

    /// Connections that name this host are for the relay.
    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    pub async fn serve(&self, stream: TcpStream) {
        let service = self.service.clone();
        service
            .handle_connection(stream, Some(self.tls.clone()), HANDSHAKE)
            .await;
    }

    /// Ends the connections of a client that `known` lets in no longer.
    pub fn disconnect(&self, key: &PeerKey) {
        self.service.clients().disconnect(key.0, None);
    }

    pub async fn shutdown(&self) {
        self.service.shutdown().await;
    }
}
