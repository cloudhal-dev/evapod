//! The private side. It dials out to the gateway, keeps that connection and serves the visitors
//! that arrive on it.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, ensure};
use futures_util::{StreamExt, future::try_join_all};
use tokio::{
    sync::{Notify, watch},
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::{
    bandwidth::Bandwidth,
    config::{BandwidthConfig, EvapodConfig, GatewayAddress},
    connector::Status,
    inflow::{self, Reader, Visitor},
    keys,
    limits::{self, WaitingRoom},
    proxy::{Proxy, TlsSite},
    state::now,
    status::{self, AgentReport, Health, Report, SiteReport, plain},
    transport::{Closed, Connection, Endpoint, RecvStream, Relay, SendStream, resolve},
    wire::{self, Register, Registered, VisitorHeader, close},
};

const REGISTER: Duration = Duration::from_secs(10);
const HEADER: Duration = Duration::from_secs(5);
const FIRST_RETRY: Duration = Duration::from_millis(100);
const LONGEST_RETRY: Duration = Duration::from_secs(5);
/// The same words for a key that was never known, so nobody learns more than that.
const REFUSED: &str = "the gateway does not allow this agent's key. Its owner can allow it again, or give you a new code \
    for a new folder: \
    https://github.com/cloudhal-dev/evapod/blob/main/docs/service.md#when-the-gateway-does-not-allow-an-agent-any-more";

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
        let site = TlsSite::new(site)?;
        let previous = sites.insert(site.site.hostname.clone(), Arc::new(site));
        ensure!(previous.is_none(), "a site is configured twice");
    }
    let relay = config.gateway.relay_url.as_ref().map(|url| Relay {
        url,
        ca_file: config.gateway.relay_ca_file.as_deref(),
    });
    let endpoint = Endpoint::dialing(secret_key, relay, &config.transport).await?;
    let waiting_bytes = config.waiting_bytes;
    let waiting_bytes = waiting_bytes.unwrap_or_else(limits::default_waiting_bytes);
    // However little is configured, one upload may wait.
    let least = inflow::least_room(config.transport.stream_window_bytes);
    let waiting_bytes = waiting_bytes.max(least);
    info!(waiting_bytes, "the memory for data that waits");
    let agent = Agent {
        waiting_room: WaitingRoom::new(waiting_bytes),
        stream_window: config.transport.stream_window_bytes,
        endpoint: endpoint.clone(),
        gateway: config.gateway,
        sites: Arc::new(sites),
        proxy: Proxy::new(config.max_requests_per_address),
        limits: config.bandwidth,
        bandwidth: Bandwidth::new(&config.bandwidth),
        keep_trying: config.keep_trying,
        is_back: Notify::new(),
        // A later start has a higher number, as far as the clock is right.
        run: SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as u64,
        state: Mutex::new(State {
            links: Vec::new(),
            since: now(),
            problem: None,
            is_refused: false,
        }),
        status,
    };
    let socket = status::socket(config.status_socket.as_deref(), &config.secret_key_file);
    let connections = (0..config.connections.get()).map(|_| agent.keep_connected());
    let result = tokio::select! {
        result = try_join_all(connections) => result.map(|_| ()),
        () = stop.cancelled() => Ok(()),
        () = status::serve(socket, || Report::Agent(agent.tell())) => unreachable!("it never ends"),
    };
    // Sends the close, so the gateway stops choosing this agent at once.
    endpoint.close().await;
    result
}

struct Agent {
    endpoint: Endpoint,
    gateway: GatewayAddress,
    sites: Arc<HashMap<String, Arc<TlsSite>>>,
    proxy: Proxy,
    limits: BandwidthConfig,
    bandwidth: Bandwidth,
    waiting_room: Arc<WaitingRoom>,
    stream_window: u32,
    keep_trying: Option<Duration>,
    /// Tells the other connections when one comes up.
    is_back: Notify,
    run: u64,
    state: Mutex<State>,
    status: watch::Sender<Status>,
}

struct State {
    /// The connections there are now, with the host names that the gateway accepted on each.
    links: Vec<(Connection, Vec<String>)>,
    /// When the first of them came or the last one went.
    since: u64,
    problem: Option<String>,
    /// The gateway has said that it does not allow the key, and no connection has come up since.
    is_refused: bool,
}

impl Agent {
    /// Changes the state and says how one connection is doing. As long as another one is up, the agent
    /// is connected.
    fn report(&self, status: Status, change: impl FnOnce(&mut State)) {
        let mut state = self.state.lock().expect("no panic while held");
        let was_connected = !state.links.is_empty();
        change(&mut state);
        let is_connected = !state.links.is_empty();
        if was_connected != is_connected {
            state.since = now();
        }
        self.status.send_replace(match is_connected {
            true => Status::Connected,
            false => status,
        });
    }

    /// For `evapod status`.
    fn tell(&self) -> AgentReport {
        let state = self.state.lock().expect("no panic while held");
        let served = |hostname| {
            state
                .links
                .iter()
                .any(|(_, names)| names.contains(hostname))
        };
        let mut sites: Vec<_> = self
            .sites
            .values()
            .map(|site| SiteReport {
                hostname: site.site.hostname.clone(),
                served: served(&site.site.hostname),
                certificate: site.certificate.state(),
                caa: site.certificate.caa(),
                origins_down: site.site.ingress.down(),
            })
            .collect();
        sites.sort_by(|a, b| a.hostname.cmp(&b.hostname));
        AgentReport {
            health: Health {
                state: *self.status.borrow(),
                since: state.since,
                problem: state.problem.clone(),
            },
            gateway: self.gateway.id,
            links: state.links.iter().map(|(link, _)| link.into()).collect(),
            sites,
            visitors: self.proxy.visitors(),
            bandwidth: self.limits,
        }
    }

    /// Keeps one of the connections.
    async fn keep_connected(&self) -> anyhow::Result<()> {
        let mut pause = FIRST_RETRY;
        loop {
            self.report(Status::Connecting, |_| {});
            let (is_refused, problem) = match self.connect().await {
                Ok((connection, accepted)) => {
                    pause = FIRST_RETRY;
                    self.report(Status::Connected, |state| {
                        state.links.push((connection.clone(), accepted));
                        state.problem = None;
                        state.is_refused = false;
                    });
                    self.is_back.notify_waiters();
                    let reason = self.serve(&connection).await;
                    self.report(Status::Waiting, |state| {
                        state.links.retain(|(link, _)| link.id() != connection.id());
                    });
                    if is_closed_with(&reason, close::UNKNOWN_KEY) {
                        (true, REFUSED.into())
                    } else if is_closed_with(&reason, close::PUSHED_ASIDE) {
                        let problem = "another agent with this key is running, and it is newer";
                        error!("{problem}");
                        (false, problem.into())
                    } else {
                        warn!(%reason, "lost a connection to the gateway");
                        (false, format!("lost a connection to the gateway: {reason}"))
                    }
                }
                Err(error) => match error.downcast_ref::<Closed>() {
                    Some(reason) if is_closed_with(reason, close::UNKNOWN_KEY) => {
                        (true, REFUSED.into())
                    }
                    _ => {
                        let error = format!("{error:#}");
                        if !self.state.lock().expect("no panic while held").is_refused {
                            warn!(error, "cannot reach the gateway");
                        }
                        (false, format!("cannot reach the gateway: {error}"))
                    }
                },
            };
            // From here on it hears of another connection that comes up.
            let is_back = self.is_back.notified();
            let longest = self.note(is_refused, &problem)?;
            tokio::select! {
                () = tokio::time::sleep(pause.min(longest)) => pause = (pause * 2).min(longest),
                () = is_back => pause = FIRST_RETRY,
            }
        }
    }

    /// Remembers why there is no connection. Returns the longest pause before the next try, or an error if
    /// nobody wants another one.
    fn note(&self, is_refused: bool, problem: &str) -> anyhow::Result<Duration> {
        let mut longest = LONGEST_RETRY;
        if is_refused {
            self.keep_trying.context(REFUSED)?;
        }
        self.report(Status::Waiting, |state| {
            // As long as another connection is up, the gateway may just have changed its mind.
            if is_refused && state.links.is_empty() && !state.is_refused {
                error!("evapod asks again, more and more seldom: {REFUSED}");
                state.is_refused = true;
            }
            // Behind the relay it hears that only once: afterwards nothing answers a key without rights.
            // So this stays the reason until a connection comes up.
            if let (true, Some(seldom)) = (state.is_refused, self.keep_trying) {
                longest = seldom;
                state.problem = Some(REFUSED.into());
            } else {
                state.problem = Some(plain(problem));
            }
        });
        Ok(longest)
    }

    /// Returns the host names that the gateway accepted, too.
    async fn connect(&self) -> anyhow::Result<(Connection, Vec<String>)> {
        // Resolved on every try, so a gateway that moved is found again.
        let addresses = resolve(&self.gateway.addresses).await;
        let connection = self
            .endpoint
            .connect(self.gateway.id, addresses, self.gateway.relay_url.as_ref())
            .await?;
        let answer = timeout(REGISTER, self.register(&connection)).await;
        let answer = match answer.context("it takes too long").flatten() {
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
        Ok((connection, answer.accepted))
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
                        let (room, window) = (self.waiting_room.clone(), self.stream_window);
                        let bandwidth = self.bandwidth.clone();
                        visitors.spawn(async move {
                            let visitor = |address| Visitor::new(address, room, window);
                            let served = serve_visitor(proxy, &sites, visitor, bandwidth, send, recv);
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

fn is_closed_with(reason: &Closed, wanted: u32) -> bool {
    matches!(reason, Closed::ByPeer { code, .. } if *code == u64::from(wanted))
}

async fn serve_visitor(
    proxy: Proxy,
    sites: &HashMap<String, Arc<TlsSite>>,
    visitor: impl FnOnce(IpAddr) -> Arc<Visitor>,
    bandwidth: Bandwidth,
    send: SendStream,
    mut recv: RecvStream,
) -> anyhow::Result<()> {
    let header = timeout(HEADER, VisitorHeader::read(&mut recv))
        .await
        .context("no visitor header in time")??;
    let site = sites
        .get(&header.server_name)
        .with_context(|| format!("no site {:?} here", header.server_name))?;
    let visitor = visitor(header.address.ip());
    let reader = Reader::new(visitor.clone(), recv, send.stopped());
    // An upload that waits for its turn waits in the room, like one that waits for its origin.
    let io = bandwidth.limit(tokio::io::join(reader, send));
    proxy.serve(io, visitor, site.clone()).await
}
