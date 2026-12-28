//! The public side. It reads the server name of each visitor connection and forwards the bytes to
//! the agent registered for it. It has no certificate for the sites and cannot read the traffic.

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{Arc, RwLock},
    time::Duration,
};

use anyhow::{Context, ensure};
use iroh::{
    Endpoint, EndpointId, RelayProtocolVersion, SecretKey,
    endpoint::{Connection, Incoming, IncomingAddr},
};
use iroh_relay::server::{
    Access, AccessControl, ClientRequest, Handlers, RelayService, RelayUrls,
    http_server::{BytesBody, TlsConfig},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::{
    certs,
    config::{AllowedAgent, GatewayConfig, GatewayRelayConfig, LimitsConfig},
    hello, keys,
    limits::{Place, VisitorCap},
    splice::splice,
    transport,
    wire::{self, Register, Registered, VisitorHeader, close},
};

const AGENT_HANDSHAKE: Duration = Duration::from_secs(10);
const OPEN_STREAM: Duration = Duration::from_secs(5);
const REFUSE: Duration = Duration::from_secs(1);
const RELAY_HANDSHAKE: Duration = Duration::from_secs(10);
/// Agent handshakes under way at once. More are refused, so a flood cannot pile them up.
const MAX_HANDSHAKES: usize = 64;

/// Which key may serve which host names.
#[derive(Debug, Clone, Default)]
pub struct AllowList(HashMap<EndpointId, HashSet<String>>);

impl AllowList {
    pub fn new(agents: &[AllowedAgent]) -> anyhow::Result<Self> {
        let mut list = HashMap::<_, HashSet<_>>::new();
        for agent in agents {
            for hostname in &agent.hostnames {
                ensure!(
                    !hostname.is_empty() && *hostname == hostname.to_ascii_lowercase(),
                    "the host name {hostname:?} must be in lower case"
                );
                list.entry(agent.key).or_default().insert(hostname.clone());
            }
        }
        Ok(Self(list))
    }

    pub fn knows(&self, key: &EndpointId) -> bool {
        self.0.contains_key(key)
    }

    /// Sorts what an agent asks for into what it may serve and what it may not.
    pub fn check(&self, key: &EndpointId, request: Register) -> Registered {
        let allowed = self.0.get(key);
        let (accepted, refused) = request
            .hostnames
            .into_iter()
            .partition(|name| allowed.is_some_and(|names| names.contains(name)));
        Registered { accepted, refused }
    }
}

/// The relay forwards packets between any two clients it lets in, so only our own may in.
#[derive(Debug)]
struct RelayAccess {
    gateway: EndpointId,
    agents: AllowList,
}

impl AccessControl for RelayAccess {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        let id = request.endpoint_id();
        if id == self.gateway || self.agents.knows(&id) {
            Access::Allow
        } else {
            Access::Deny { reason: None }
        }
    }
}

struct Relay {
    hostname: String,
    service: RelayService,
    tls: TlsConfig,
}

impl Relay {
    fn new(
        config: &GatewayRelayConfig,
        gateway: EndpointId,
        agents: AllowList,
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
            .access(Arc::new(RelayAccess { gateway, agents }))
            // Version 3 binds a client's proof to this relay's URL (GHSA-6c8f-xpqm-ff3v).
            .min_protocol_version(RelayProtocolVersion::V3)
            .relay_urls(RelayUrls::new([config.url.clone()])?)
            .build()?;
        let hostname = config.url.host_str().context("the relay URL has no host")?;
        Ok(Self {
            hostname: hostname.to_ascii_lowercase(),
            service,
            tls: TlsConfig::new(certs::from_files(&config.certificate, &[])?),
        })
    }
}

struct Shared {
    allowed: AllowList,
    /// The newest connection of a host name is last and is tried first.
    agents: RwLock<HashMap<String, Vec<Connection>>>,
    relay: Option<Relay>,
    limits: LimitsConfig,
}

/// A running gateway.
pub struct Gateway {
    endpoint: Endpoint,
    visitor_address: SocketAddr,
    shared: Arc<Shared>,
    stop: CancellationToken,
    tasks: JoinSet<()>,
}

impl Gateway {
    pub async fn start(config: GatewayConfig) -> anyhow::Result<Self> {
        let secret_key = keys::load(&config.secret_key_file)?;
        Self::start_with_key(config, secret_key).await
    }

    async fn start_with_key(config: GatewayConfig, key: SecretKey) -> anyhow::Result<Self> {
        let allowed = AllowList::new(&config.agents)?;
        let relay = match &config.relay {
            Some(relay) => Some(Relay::new(relay, key.public(), allowed.clone())?),
            None => None,
        };

        // Listening comes first: the endpoint connects to our own relay through this port.
        let listener = TcpListener::bind(config.listen)
            .await
            .with_context(|| format!("cannot listen on {} (TCP)", config.listen))?;
        let visitor_address = listener.local_addr()?;

        let endpoint_relay = config.relay.as_ref().map(|relay| transport::Relay {
            url: relay.url.clone(),
            ca_file: relay.ca_file.as_deref(),
        });
        let endpoint = transport::builder(key, endpoint_relay, &config.transport)?
            .alpns(vec![wire::ALPN.to_vec()])
            .clear_ip_transports()
            .bind_addr(config.quic_listen)?
            .bind()
            .await
            .with_context(|| format!("cannot listen on {} (UDP)", config.quic_listen))?;

        let shared = Arc::new(Shared {
            allowed,
            agents: RwLock::default(),
            relay,
            limits: config.limits,
        });
        let stop = CancellationToken::new();
        let mut tasks = JoinSet::new();
        tasks.spawn(accept_visitors(listener, shared.clone(), stop.clone()));
        tasks.spawn(accept_agents(endpoint.clone(), shared.clone()));
        info!(id = %endpoint.id(), visitors = %visitor_address, "the gateway is running");
        Ok(Self {
            endpoint,
            visitor_address,
            shared,
            stop,
            tasks,
        })
    }

    pub fn id(&self) -> EndpointId {
        self.endpoint.id()
    }

    pub fn visitor_address(&self) -> SocketAddr {
        self.visitor_address
    }

    pub fn quic_addresses(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_sockets()
    }

    /// Host names that have at least one agent now.
    pub fn served(&self) -> Vec<String> {
        let agents = self.shared.agents.read().expect("no panic while held");
        agents.keys().cloned().collect()
    }

    /// Tells every agent that the gateway goes away, so they reconnect at once instead of waiting
    /// for a timeout.
    pub async fn shutdown(mut self) {
        self.stop.cancel();
        let agents = std::mem::take(&mut *self.shared.agents.write().expect("no panic while held"));
        for connection in agents.into_values().flatten() {
            connection.close(close::SHUTDOWN.into(), b"the gateway is stopping");
        }
        self.endpoint.close().await;
        if let Some(relay) = &self.shared.relay {
            relay.service.shutdown().await;
        }
        self.tasks.shutdown().await;
    }
}

async fn accept_visitors(listener: TcpListener, shared: Arc<Shared>, stop: CancellationToken) {
    let cap = VisitorCap::new(
        shared.limits.max_visitors,
        shared.limits.max_visitors_per_address,
    );
    let mut visitors = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            Some(_) = visitors.join_next() => continue,
            () = stop.cancelled() => return,
        };
        match accepted {
            Ok((stream, address)) => match cap.enter(address.ip()) {
                Some(place) => {
                    visitors.spawn(serve_visitor(stream, address, shared.clone(), place));
                }
                None => debug!(%address, "refused a visitor: too many connections"),
            },
            Err(error) => {
                // Usually out of file descriptors; accepting again at once would spin.
                warn!(%error, "cannot accept a visitor");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn serve_visitor(stream: TcpStream, address: SocketAddr, shared: Arc<Shared>, _place: Place) {
    if let Err(error) = forward_visitor(stream, address, &shared).await {
        debug!(%address, error = format!("{error:#}"), "a visitor connection ended early");
    }
}

async fn forward_visitor(
    stream: TcpStream,
    address: SocketAddr,
    shared: &Shared,
) -> anyhow::Result<()> {
    stream.set_nodelay(true)?;
    let deadline = Duration::from_millis(shared.limits.hello_timeout_ms);
    let hello = timeout(deadline, hello::peek_hello(&stream))
        .await
        .context("no ClientHello in time")??;

    if let Some(relay) = &shared.relay
        && relay.hostname == hello.server_name
    {
        let service = relay.service.clone();
        service
            .handle_connection(stream, Some(relay.tls.clone()), RELAY_HANDSHAKE)
            .await;
        return Ok(());
    }

    let candidates = {
        let agents = shared.agents.read().expect("no panic while held");
        agents.get(&hello.server_name).cloned()
    };
    let Some(candidates) = candidates else {
        refuse(stream, hello::ALERT_UNRECOGNIZED_NAME).await;
        anyhow::bail!("no agent serves {:?}", hello.server_name);
    };
    let header = VisitorHeader {
        address,
        server_name: hello.server_name,
    }
    .encode();
    for agent in candidates.iter().rev() {
        let opened = timeout(OPEN_STREAM, async {
            let (mut send, recv) = agent.open_bi().await?;
            send.write_all(&header).await?;
            anyhow::Ok((send, recv))
        });
        if let Ok(Ok((send, recv))) = opened.await {
            let stall = Duration::from_millis(shared.limits.stall_timeout_ms);
            return splice(stream, send, recv, stall).await;
        }
    }
    refuse(stream, hello::ALERT_INTERNAL_ERROR).await;
    anyhow::bail!("no agent took the connection")
}

/// Tells a visitor why there is no answer. The ClientHello is still unread, and closing a socket
/// with unread bytes sends a reset that can overtake the alert, so it is read first.
async fn refuse(mut stream: TcpStream, alert: u8) {
    let _ = timeout(REFUSE, async {
        stream.write_all(&hello::fatal_alert(alert)).await?;
        stream.shutdown().await?;
        let mut rest = stream.take(hello::MAX_HELLO as u64);
        tokio::io::copy(&mut rest, &mut tokio::io::sink()).await
    })
    .await;
}

async fn accept_agents(endpoint: Endpoint, shared: Arc<Shared>) {
    let handshakes = Arc::new(Semaphore::new(MAX_HANDSHAKES));
    let mut agents = JoinSet::new();
    loop {
        let incoming = tokio::select! {
            incoming = endpoint.accept() => incoming,
            Some(_) = agents.join_next() => continue,
        };
        let Some(incoming) = incoming else { return };
        // Make a UDP sender prove its address before spending a handshake on it.
        if matches!(incoming.remote_addr(), IncomingAddr::Ip(_))
            && !incoming.remote_addr_validated()
        {
            let _ = incoming.retry();
            continue;
        }
        let Ok(permit) = handshakes.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let shared = shared.clone();
        agents.spawn(async move {
            match timeout(AGENT_HANDSHAKE, admit_agent(incoming, &shared)).await {
                Ok(Ok((connection, hostnames))) => {
                    drop(permit);
                    let reason = connection.closed().await;
                    remove_agent(&shared, &connection, &hostnames);
                    info!(agent = %connection.remote_id().fmt_short(), %reason, "an agent left");
                }
                Ok(Err(error)) => warn!(error = format!("{error:#}"), "refused an agent"),
                Err(_) => warn!("an agent did not register in time"),
            }
        });
    }
}

async fn admit_agent(
    incoming: Incoming,
    shared: &Shared,
) -> anyhow::Result<(Connection, Vec<String>)> {
    let connection = incoming.accept()?.await?;
    let key = connection.remote_id();
    if !shared.allowed.knows(&key) {
        connection.close(close::UNKNOWN_KEY.into(), b"this key is not allowed here");
        anyhow::bail!("the key {key} is not on the allow-list");
    }
    let (mut send, mut recv) = connection.accept_bi().await?;
    let answer = shared
        .allowed
        .check(&key, wire::read_message(&mut recv).await?);
    add_agent(shared, &connection, &answer.accepted);
    wire::write_message(&mut send, &answer).await?;
    send.finish()?;
    info!(agent = %key.fmt_short(), accepted = ?answer.accepted, refused = ?answer.refused, "an agent registered");
    Ok((connection, answer.accepted))
}

fn add_agent(shared: &Shared, connection: &Connection, hostnames: &[String]) {
    let mut agents = shared.agents.write().expect("no panic while held");
    for hostname in hostnames {
        let connections = agents.entry(hostname.clone()).or_default();
        connections.push(connection.clone());
    }
}

fn remove_agent(shared: &Shared, connection: &Connection, hostnames: &[String]) {
    let mut agents = shared.agents.write().expect("no panic while held");
    for hostname in hostnames {
        if let Some(connections) = agents.get_mut(hostname) {
            connections.retain(|other| other.stable_id() != connection.stable_id());
            if connections.is_empty() {
                agents.remove(hostname);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(agents: &[(EndpointId, &[&str])]) -> anyhow::Result<AllowList> {
        let agents: Vec<_> = agents
            .iter()
            .map(|(key, names)| AllowedAgent {
                key: *key,
                hostnames: names.iter().map(|name| name.to_string()).collect(),
            })
            .collect();
        AllowList::new(&agents)
    }

    fn ask(names: &[&str]) -> Register {
        Register {
            hostnames: names.iter().map(|name| name.to_string()).collect(),
        }
    }

    #[test]
    fn a_key_gets_only_its_own_names() {
        let (a, b) = (
            SecretKey::generate().public(),
            SecretKey::generate().public(),
        );
        let list = list(&[(a, &["a.example"]), (b, &["b.example"])]).unwrap();
        let answer = list.check(&a, ask(&["a.example", "b.example", "sub.a.example", ""]));
        assert_eq!(answer.accepted, ["a.example"]);
        assert_eq!(answer.refused, ["b.example", "sub.a.example", ""]);
    }

    #[test]
    fn an_unknown_key_gets_nothing() {
        let list = list(&[(SecretKey::generate().public(), &["a.example"])]).unwrap();
        let stranger = SecretKey::generate().public();
        assert!(!list.knows(&stranger));
        assert!(
            list.check(&stranger, ask(&["a.example"]))
                .accepted
                .is_empty()
        );
    }

    #[test]
    fn a_name_that_can_never_match_is_an_error() {
        let key = SecretKey::generate().public();
        assert!(list(&[(key, &["App.Example.com"])]).is_err());
        assert!(list(&[(key, &[""])]).is_err());
    }
}
