//! The private side. It dials out to the gateway, keeps that connection and serves the visitors
//! that arrive on it.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, ensure};
use futures_util::{StreamExt, future::try_join_all};
use tokio::{sync::watch, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::{
    config::{EvapodConfig, GatewayAddress},
    connector::Status,
    inflow::{self, Reader, Visitor},
    keys,
    limits::{self, WaitingRoom},
    proxy::{Proxy, Site},
    transport::{Closed, Connection, Endpoint, RecvStream, Relay, SendStream},
    wire::{self, Register, Registered, VisitorHeader, close},
};

const CONNECT: Duration = Duration::from_secs(10);
const HEADER: Duration = Duration::from_secs(5);
const FIRST_RETRY: Duration = Duration::from_millis(100);
const LONGEST_RETRY: Duration = Duration::from_secs(5);

/// Serves the sites until `stop`. It returns early only for an error that retrying cannot fix.
pub async fn run(
    config: EvapodConfig,
    status: watch::Sender<Status>,
    stop: CancellationToken,
) -> anyhow::Result<()> {
    let secret_key = keys::load(&config.secret_key_file)?;
    ensure!(!config.sites.is_empty(), "the configuration names no site");
    let mut sites = HashMap::new();
    for site in &config.sites {
        let site = Site::new(site)?;
        let previous = sites.insert(site.hostname.clone(), Arc::new(site));
        ensure!(previous.is_none(), "a site is configured twice");
    }
    let relay = config.gateway.relay_url.as_ref().map(|url| Relay {
        url,
        ca_file: config.gateway.relay_ca_file.as_deref(),
    });
    let endpoint = Endpoint::dialing(secret_key, relay, &config.transport).await?;
    let waiting_bytes = config.waiting_bytes;
    let waiting_bytes = waiting_bytes.unwrap_or_else(limits::default_waiting_bytes);
    let per_visitor = inflow::most_per_visitor(config.transport.stream_window_bytes);
    let waiting_room = WaitingRoom::new(waiting_bytes, per_visitor);
    info!(
        waiting_bytes,
        visitors = waiting_room.places(),
        "the memory for uploads that wait for an origin"
    );
    let agent = Agent {
        waiting_room,
        endpoint: endpoint.clone(),
        gateway: config.gateway,
        sites: Arc::new(sites),
        proxy: Proxy::default(),
        // A later start has a higher number, as far as the clock is right.
        run: SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as u64,
        connected: Mutex::new(0),
        status,
    };
    let connections = (0..config.connections.get()).map(|_| agent.keep_connected());
    let result = tokio::select! {
        result = try_join_all(connections) => result.map(|_| ()),
        () = stop.cancelled() => Ok(()),
    };
    // Sends the close, so the gateway stops choosing this agent at once.
    endpoint.close().await;
    result
}

struct Agent {
    endpoint: Endpoint,
    gateway: GatewayAddress,
    sites: Arc<HashMap<String, Arc<Site>>>,
    proxy: Proxy,
    waiting_room: Arc<WaitingRoom>,
    run: u64,
    /// How many connections there are now.
    connected: Mutex<usize>,
    status: watch::Sender<Status>,
}

impl Agent {
    /// Says how one connection is doing. As long as another one is up, the agent is connected.
    fn report(&self, status: Status, change: isize) {
        let mut connected = self.connected.lock().expect("no panic while held");
        *connected = connected.saturating_add_signed(change);
        self.status.send_replace(match *connected {
            0 => status,
            _ => Status::Connected,
        });
    }

    /// Keeps one of the connections.
    async fn keep_connected(&self) -> anyhow::Result<()> {
        let mut retry = FIRST_RETRY;
        loop {
            self.report(Status::Connecting, 0);
            match timeout(CONNECT, self.connect()).await {
                Ok(Ok(connection)) => {
                    retry = FIRST_RETRY;
                    self.report(Status::Connected, 1);
                    let reason = self.serve(&connection).await;
                    self.report(Status::Waiting, -1);
                    if is_closed_with(&reason, close::PUSHED_ASIDE) {
                        error!("another agent with this key is running, and it is newer");
                    } else {
                        warn!(%reason, "lost a connection to the gateway");
                    }
                    stop_if_refused(&reason)?;
                }
                Ok(Err(error)) => {
                    if let Some(reason) = error.downcast_ref::<Closed>() {
                        stop_if_refused(reason)?;
                    }
                    warn!(error = format!("{error:#}"), "cannot reach the gateway");
                }
                Err(_) => warn!("cannot reach the gateway in time"),
            }
            self.report(Status::Waiting, 0);
            tokio::time::sleep(retry).await;
            retry = (retry * 2).min(LONGEST_RETRY);
        }
    }

    async fn connect(&self) -> anyhow::Result<Connection> {
        let mut addresses = Vec::new();
        for name in &self.gateway.addresses {
            // Resolved on every try, so a gateway that moved is found again.
            match tokio::net::lookup_host(name).await {
                Ok(found) => addresses.extend(found),
                Err(error) => warn!(name, %error, "cannot resolve a gateway address"),
            }
        }
        let connection = self
            .endpoint
            .connect(self.gateway.id, addresses, self.gateway.relay_url.as_ref())
            .await?;
        let answer = match self.register(&connection).await {
            Ok(answer) => answer,
            // The reason for a refusal is on the connection, not on the stream.
            Err(error) => match connection.close_reason() {
                Some(reason) => return Err(reason.into()),
                None => return Err(error.context("the gateway did not answer")),
            },
        };
        if !answer.refused.is_empty() {
            warn!(refused = ?answer.refused, "the gateway does not let this agent serve these");
        }
        ensure!(
            !answer.accepted.is_empty(),
            "the gateway accepted no host name"
        );
        info!(accepted = ?answer.accepted, "connected to the gateway");
        Ok(connection)
    }

    async fn register(&self, connection: &Connection) -> anyhow::Result<Registered> {
        let (mut send, mut recv) = connection.open().await?;
        let request = Register {
            hostnames: self.sites.keys().cloned().collect(),
            run: self.run,
        };
        wire::write_message(&mut send, &request).await?;
        wire::read_message(&mut recv).await
    }

    async fn serve(&self, connection: &Connection) -> Closed {
        let mut visitors = JoinSet::new();
        let mut ways = connection.ways();
        let mut current = None;
        loop {
            tokio::select! {
                Some(way) = ways.next() => {
                    if current.as_ref() != Some(&way) {
                        info!("the way to the gateway: {way}");
                        current = Some(way);
                    }
                }
                accepted = connection.accept() => match accepted {
                    Ok((send, recv)) => {
                        let (proxy, sites) = (self.proxy.clone(), self.sites.clone());
                        let room = self.waiting_room.clone();
                        visitors.spawn(async move {
                            let served = serve_visitor(proxy, &sites, room, send, recv);
                            if let Err(error) = served.await {
                                debug!(error = format!("{error:#}"), "a visitor connection ended early");
                            }
                        });
                    }
                    Err(reason) => return reason,
                },
                Some(_) = visitors.join_next() => {}
            }
        }
    }
}

/// Trying again cannot help a key that is not on the gateway's list.
fn stop_if_refused(reason: &Closed) -> anyhow::Result<()> {
    ensure!(
        !is_closed_with(reason, close::UNKNOWN_KEY),
        "the gateway does not allow this agent's key"
    );
    Ok(())
}

fn is_closed_with(reason: &Closed, wanted: u32) -> bool {
    matches!(reason, Closed::ByPeer { code, .. } if *code == u64::from(wanted))
}

async fn serve_visitor(
    proxy: Proxy,
    sites: &HashMap<String, Arc<Site>>,
    room: Arc<WaitingRoom>,
    send: SendStream,
    mut recv: RecvStream,
) -> anyhow::Result<()> {
    let header = timeout(HEADER, VisitorHeader::read(&mut recv))
        .await
        .context("no visitor header in time")??;
    let site = sites
        .get(&header.server_name)
        .with_context(|| format!("no site {:?} here", header.server_name))?;
    let visitor = Visitor::new(header.address.ip(), room);
    let io = tokio::io::join(Reader::new(visitor.clone(), recv), send);
    proxy.serve(io, visitor, site.clone()).await
}
