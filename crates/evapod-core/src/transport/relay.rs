//! The relay for agents whose network blocks UDP. It forwards packets between the clients it lets
//! in and cannot read them.

use std::{
    collections::{HashMap, HashSet},
    fmt,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::Context;
use iroh::{EndpointId, RelayProtocolVersion};
use iroh_relay::server::{
    Access, AccessControl, ClientRequest, ConnectionId, Handlers, RelayService, RelayUrls,
    http_server::{BytesBody, TlsConfig},
};
use tokio::{io::AsyncWriteExt, net::TcpStream};
use tokio_rustls::TlsAcceptor;

use super::{PeerKey, RelayUrl};
use crate::certs::HostCertificate;

const HANDSHAKE: Duration = Duration::from_secs(10);
/// Connections of one key. An agent has one. After a restart or in another network, the old one stays until
/// it is noticed that nobody answers there. The library itself takes any number.
const MAX_CONNECTIONS: usize = 4;

pub struct RelayServer {
    hostname: String,
    clients: Arc<OnlyKnown>,
    service: RelayService,
    certificate: HostCertificate,
    tls: TlsConfig,
}

/// It can take a while: whether somebody is invited is in a file.
type Known = dyn Fn(PeerKey) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync;

struct OnlyKnown {
    known: Box<Known>,
    connected: Mutex<HashMap<EndpointId, usize>>,
}

impl fmt::Debug for OnlyKnown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OnlyKnown")
    }
}

impl AccessControl for OnlyKnown {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        let key = request.endpoint_id();
        if !(self.known)(PeerKey(key)).await {
            return Access::Deny { reason: None };
        }
        let mut connected = self.connected.lock().expect("no panic while counting");
        let count = connected.entry(key).or_default();
        if *count >= MAX_CONNECTIONS {
            return Access::Deny { reason: None };
        }
        *count += 1;
        Access::Allow
    }

    /// The library calls it once for each that was let in.
    fn on_disconnect(&self, key: EndpointId, _: ConnectionId) {
        let mut connected = self.connected.lock().expect("no panic while counting");
        if let Some(count) = connected.get_mut(&key) {
            *count -= 1;
            if *count == 0 {
                connected.remove(&key);
            }
        }
    }
}

impl RelayServer {
    /// The relay forwards packets between any two clients it lets in, so `known` must be true only
    /// for the gateway itself and its agents.
    pub fn new<F: Future<Output = bool> + Send + 'static>(
        url: &RelayUrl,
        certificate: HostCertificate,
        known: impl Fn(PeerKey) -> F + Send + Sync + 'static,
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
        let clients = Arc::new(OnlyKnown {
            known: Box::new(move |key| Box::pin(known(key))),
            connected: Mutex::default(),
        });
        let service = RelayService::builder()
            .handlers(handlers)
            .key_cache(iroh_relay::KeyCache::new(1024))
            .access(clients.clone())
            // Version 3 binds a client's proof to this relay's URL (GHSA-6c8f-xpqm-ff3v).
            .min_protocol_version(RelayProtocolVersion::V3)
            .relay_urls(RelayUrls::new([url.0.clone()])?)
            .build()?;
        Ok(Self {
            hostname: url
                .host()
                .context("the relay URL has no host")?
                .to_ascii_lowercase(),
            clients,
            service,
            // It asks for the certificate at every handshake, so a new one needs no restart.
            tls: TlsConfig::new(certificate.for_clients()),
            certificate,
        })
    }

    /// Connections that name this host are for the relay.
    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    pub fn certificate(&self) -> &HostCertificate {
        &self.certificate
    }

    /// Answers a certificate authority that checks who has this host name.
    pub async fn answer_check(&self, stream: TcpStream) -> anyhow::Result<()> {
        let answer = self.certificate.for_checks();
        let answer = answer.context("the relay orders no certificates")?;
        let handshake = async {
            let mut stream = TlsAcceptor::from(answer).accept(stream).await?;
            stream.shutdown().await
        };
        let handshake = tokio::time::timeout(HANDSHAKE, handshake).await;
        Ok(handshake.context("the check took too long")??)
    }

    /// Whoever comes here is a visitor until the relay has let them in, and keeps a visitor's place.
    pub async fn serve(&self, stream: TcpStream) {
        let service = self.service.clone();
        service
            .handle_connection(stream, Some(self.tls.clone()), HANDSHAKE)
            .await;
        // It returns as soon as the connection has become a WebSocket. The client then has this long to
        // prove its key, and nothing says whether it did.
        tokio::time::sleep(HANDSHAKE).await;
    }

    /// Ends the connections of clients that `known` lets in no longer, if they were among the strangers
    /// `before` already. In between they can hear over the relay why they were cut off. Returns the
    /// strangers of now.
    pub async fn end_strangers(&self, before: &HashSet<PeerKey>) -> HashSet<PeerKey> {
        let connected: Vec<_> = {
            let connected = self.clients.connected.lock();
            let connected = connected.expect("no panic while counting");
            connected.keys().map(|key| PeerKey(*key)).collect()
        };
        let mut strangers = HashSet::new();
        for key in connected {
            if !(self.clients.known)(key).await {
                strangers.insert(key);
            }
        }
        for key in strangers.intersection(before) {
            self.service.clients().disconnect(key.0, None);
        }
        strangers
    }

    pub async fn shutdown(&self) {
        self.service.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use iroh::{SecretKey, dns::DnsResolver};
    use iroh_relay::client::{Client, ClientBuilder};
    use rcgen::{CertificateParams, KeyPair};
    use tokio::{net::TcpListener, time::timeout};

    use super::*;
    use crate::{
        certs,
        config::{CertificateConfig, CertificateFiles},
    };

    async fn until(done: impl Fn() -> bool) {
        let wait = async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(Duration::from_secs(10), wait).await.unwrap();
    }

    /// The library keeps every connection of a key, each with a queue of its own.
    #[tokio::test]
    async fn a_key_has_few_connections_and_loses_them_with_its_rights() {
        let dir = tempfile::tempdir().unwrap();
        let files = CertificateFiles {
            cert_file: dir.path().join("cert.pem"),
            key_file: dir.path().join("key.pem"),
        };
        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(["localhost".to_owned()]).unwrap();
        std::fs::write(&files.cert_file, params.self_signed(&key).unwrap().pem()).unwrap();
        crate::keys::create(&files.key_file).unwrap();
        std::fs::write(&files.key_file, key.serialize_pem()).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url: RelayUrl = format!("https://localhost:{port}").parse().unwrap();
        let allowed = Arc::new(AtomicBool::new(true));
        let known = {
            let allowed = allowed.clone();
            move |_| std::future::ready(allowed.load(Ordering::Relaxed))
        };
        let certificate = CertificateConfig::Files(files.clone());
        let certificate = HostCertificate::new("localhost", &certificate, &[]).unwrap();
        let relay = Arc::new(RelayServer::new(&url, certificate, known).unwrap());
        let serving = relay.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let relay = serving.clone();
                tokio::spawn(async move { relay.serve(stream).await });
            }
        });

        let connect = async |key: &SecretKey| -> Option<Client> {
            let dns = DnsResolver::builder().build();
            let tls = certs::for_asking(Some(&files.cert_file)).unwrap();
            let client = ClientBuilder::new(url.0.clone(), key.clone(), dns).tls_client_config(tls);
            client.connect().await.ok()
        };
        let count = |key: &SecretKey| {
            let connected = relay.clients.connected.lock().unwrap();
            connected.get(&key.public()).copied().unwrap_or(0)
        };
        let (one, other) = (SecretKey::generate(), SecretKey::generate());
        let mut clients = Vec::new();
        for _ in 0..2 * MAX_CONNECTIONS {
            clients.extend(connect(&one).await);
        }
        assert_eq!(
            (clients.len(), count(&one)),
            (MAX_CONNECTIONS, MAX_CONNECTIONS)
        );
        let _other = connect(&other).await.expect("it has done nothing");

        clients.pop();
        until(|| count(&one) < MAX_CONNECTIONS).await;
        clients.extend(connect(&one).await);
        assert_eq!(clients.len(), MAX_CONNECTIONS);

        assert!(relay.end_strangers(&HashSet::new()).await.is_empty());
        allowed.store(false, Ordering::Relaxed);
        let strangers = relay.end_strangers(&HashSet::new()).await;
        assert_eq!((strangers.len(), count(&one)), (2, MAX_CONNECTIONS));
        relay.end_strangers(&strangers).await;
        until(|| count(&one) + count(&other) == 0).await;
    }
}
