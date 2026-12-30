//! The private side. It dials out to the gateway, keeps that connection and serves the visitors
//! that arrive on it.

use std::{
    net::IpAddr,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, bail, ensure};
use futures_util::{
    FutureExt, StreamExt,
    future::{BoxFuture, try_join_all},
};
use tokio::{
    sync::{Notify, watch},
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::{
    bandwidth::Bandwidth,
    config::{ConnectorConfig, EvapodConfig},
    connector::{Status, Stop},
    inflow::{self, Reader, Visitor},
    keys,
    leaving::{Leaving, Stay},
    limits::{self, WaitingRoom},
    proxy::Proxy,
    reload::{Change, Reload, TlsSites, refused, say_what_needs_a_restart},
    state::now,
    status::{self, AgentReport, Health, Report, SiteReport, plain},
    transport::{Closed, Connection, Endpoint, RecvStream, Relay, SendStream, resolve},
    wire::{self, Register, Registered, VisitorHeader, close, reset},
};

const REGISTER: Duration = Duration::from_secs(10);
const HEADER: Duration = Duration::from_secs(5);
const FIRST_RETRY: Duration = Duration::from_millis(100);
const LONGEST_RETRY: Duration = Duration::from_secs(5);
/// How long an agent that leaves may take to finish what is under way. The service files allow 45 seconds.
const LEAVE: Duration = Duration::from_secs(30);
/// How long it waits until the gateway knows. On a very bad line that can take longer.
const CONFIRM: Duration = Duration::from_secs(2);
/// After that, a visitor may still be on the way here.
const LAST_VISITORS: Duration = Duration::from_secs(1);
/// How long the connections with new sites may take to come up before the ones before begin to leave.
/// A second change waits until both times are over.
const TAKE_OVER: Duration = Duration::from_secs(5);
/// The same words for a key that was never known, so nobody learns more than that.
const REFUSED: &str = "the gateway does not allow this agent's key. Its owner can allow it again, or give you a new code \
    for a new folder: \
    https://github.com/cloudhal-dev/evapod/blob/main/docs/service.md#when-the-gateway-does-not-allow-an-agent-any-more";

/// Serves the sites until `stop`, and then finishes what is under way. It returns early only for an error that
/// retrying cannot fix.
pub async fn run(
    config: EvapodConfig,
    status: watch::Sender<Status>,
    stop: Stop,
    reload: Reload,
) -> anyhow::Result<()> {
    let secret_key = keys::load(&config.secret_key_file)?;
    let none = TlsSites::new();
    let sites = Change::of_tls_sites(&config.sites, &none)?;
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
    let first = Run::new(0, sites.apply(&none))?;
    // Nothing is there that would have to leave first.
    first.may_grow.cancel();
    let agent = Agent {
        waiting_room: WaitingRoom::new(waiting_bytes),
        endpoint: endpoint.clone(),
        proxy: Proxy::new(config.max_requests_per_address),
        bandwidth: Bandwidth::new(&config.bandwidth),
        is_back: Notify::new(),
        state: Mutex::new(State {
            run: Arc::new(first),
            links: Vec::new(),
            since: now(),
            problem: None,
            is_refused: false,
            refused_change: None,
        }),
        status,
        config,
    };
    let config = &agent.config;
    let socket = status::socket(config.status_socket.as_deref(), &config.secret_key_file);
    let result = tokio::select! {
        result = agent.work(&stop, &reload) => result,
        () = status::serve(socket, || Report::Agent(agent.tell())) => unreachable!("it never ends"),
    };
    // Sends the close, so the gateway stops choosing this agent at once.
    endpoint.close().await;
    result
}

struct Agent {
    endpoint: Endpoint,
    /// As it was at the start. The sites in it may have changed since.
    config: EvapodConfig,
    proxy: Proxy,
    bandwidth: Bandwidth,
    waiting_room: Arc<WaitingRoom>,
    /// Tells the other connections when one comes up.
    is_back: Notify,
    state: Mutex<State>,
    status: watch::Sender<Status>,
}

struct State {
    /// The newest one.
    run: Arc<Run>,
    /// The connections there are now, of all runs.
    links: Vec<Served>,
    /// When the first of them came or the last one went.
    since: u64,
    problem: Option<String>,
    /// The gateway has said that it does not allow the key, and no connection has come up since.
    is_refused: bool,
    /// Why the configuration was not taken when it was read again.
    refused_change: Option<String>,
}

struct Served {
    run: u64,
    connection: Connection,
    /// The host names that the gateway accepted.
    names: Vec<String>,
}

/// The connections that have registered the same names. A new or a removed site needs a new run, and the one before
/// leaves. The gateway sees no difference to another start of the agent.
struct Run {
    number: u64,
    sites: RwLock<Arc<TlsSites>>,
    leaving: Leaving,
    /// Cancelled when the gateway has confirmed that this run leaves.
    gateway_knows: CancellationToken,
    /// Cancelled when the first connection is up.
    is_up: CancellationToken,
    /// Cancelled when the gateway has room for more than the first connection. With many of them, the others would
    /// push connections aside that do not leave yet.
    may_grow: CancellationToken,
}

impl Run {
    /// A later one has a higher number than `before`, also when the clock was set back.
    fn new(before: u64, sites: TlsSites) -> anyhow::Result<Self> {
        let clock = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as u64;
        Ok(Self {
            number: clock.max(before + 1),
            sites: RwLock::new(sites.into()),
            leaving: Leaving::default(),
            gateway_knows: CancellationToken::new(),
            is_up: CancellationToken::new(),
            may_grow: CancellationToken::new(),
        })
    }

    fn sites(&self) -> Arc<TlsSites> {
        self.sites.read().expect("no panic while held").clone()
    }

    async fn register(&self, connection: &Connection) -> anyhow::Result<(Registered, Line)> {
        let (send, recv) = connection.open().await?;
        let mut line = Line {
            send,
            recv,
            is_over: false,
        };
        let request = Register {
            hostnames: self.sites().keys().cloned().collect(),
            run: self.number,
        };
        wire::write_message(&mut line.send, &request).await?;
        let answer = wire::read_message(&mut line.recv).await?;
        if !connection.knows_leaving() {
            line.end();
        }
        Ok((answer, line))
    }

    /// Visitors that are here already keep what they have.
    fn change(&self, sites: Arc<TlsSites>) {
        *self.sites.write().expect("no panic while held") = sites;
    }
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
                .any(|served| served.names.contains(hostname))
        };
        let mut sites: Vec<_> = state
            .run
            .sites()
            .values()
            .map(|site| SiteReport {
                hostname: site.site.hostname.clone(),
                served: served(&site.site.hostname),
                certificate: site.certificate.state(),
                caa: site.certificate.caa(),
                origins_down: site.site.ingress().down(),
            })
            .collect();
        sites.sort_by(|a, b| a.hostname.cmp(&b.hostname));
        AgentReport {
            health: Health {
                state: *self.status.borrow(),
                since: state.since,
                problem: state.problem.clone(),
                refused_change: state.refused_change.clone(),
            },
            gateway: self.config.gateway.id,
            links: state.links.iter().map(|s| (&s.connection).into()).collect(),
            sites,
            visitors: self.proxy.visitors(),
            bandwidth: self.config.bandwidth,
            leaves_after: {
                let leaving = &state.run.leaving;
                leaving.has_begun().then(|| leaving.under_way().requests)
            },
        }
    }

    /// Keeps the agent connected until `stop`. Between, it changes what `reload` brings.
    async fn work(&self, stop: &Stop, reload: &Reload) -> anyhow::Result<()> {
        let mut run = self.state.lock().expect("no panic while held").run.clone();
        let mut connections = self.keep(run.clone()).boxed();
        // The run before this one, as long as it leaves.
        let mut before: Option<BoxFuture<'_, ()>> = None;
        let mut is_asked = false;
        loop {
            tokio::select! {
                result = &mut connections => return result,
                () = async { before.as_mut().expect("asked before").await }, if before.is_some() => before = None,
                () = reload.asked() => is_asked = true,
                () = stop.asked() => break,
            }
            if !is_asked {
                continue;
            }
            match self.read_again(&run, reload, before.is_some()) {
                Ok(Next::Goes(None)) => {}
                Ok(Next::Goes(Some(next))) => {
                    let old = std::mem::replace(&mut run, next.clone());
                    let after = self.keep(next.clone()).boxed();
                    let leaves = std::mem::replace(&mut connections, after);
                    before = Some(self.hand_over(old, leaves, next, stop).boxed());
                }
                // Asked again when that one has left. The file is read again then.
                Ok(Next::Waits) => {
                    info!("the sites change when the connections of the change before have ended");
                    continue;
                }
                Err(error) => {
                    let problem = refused(&error);
                    self.state
                        .lock()
                        .expect("no panic while held")
                        .refused_change = Some(problem);
                }
            }
            is_asked = false;
        }

        for site in run.sites().values() {
            site.certificate.stop_orders();
        }
        let last = async {
            tokio::select! {
                // An agent that leaves makes no new ones, so this ends when it has lost all.
                result = &mut connections => result,
                () = self.leave(&run, stop) => Ok(()),
            }
        };
        let before = async {
            if let Some(before) = before {
                before.await;
            }
        };
        tokio::join!(last, before).0
    }

    /// Takes the sites and the rules from the configuration as it is now, or nothing of it. With other names it
    /// returns a new run, but not as long as another one `is_leaving`.
    fn read_again(&self, run: &Run, reload: &Reload, is_leaving: bool) -> anyhow::Result<Next> {
        let ConnectorConfig::Evapod(config) = reload.read()? else {
            bail!("another connector needs a restart");
        };
        let now = run.sites();
        let change = Change::of_tls_sites(&config.sites, &now)?;
        let mut needs_restart = self.config.differs_in(&config);
        if keys::load(&config.secret_key_file)?.public() != self.endpoint.key()
            && !needs_restart.contains(&"secret_key_file")
        {
            needs_restart.push("secret_key_file");
        }
        let has_other_names = change.has_other_names();
        if has_other_names && is_leaving {
            return Ok(Next::Waits);
        }
        // From here on nothing can fail.
        let (new, gone) = (change.new.join(", "), change.gone.join(", "));
        let certificates = change.certificates.join(", ");
        let next = match has_other_names {
            true => Some(Arc::new(Run::new(run.number, TlsSites::new())?)),
            false => None,
        };
        let sites = Arc::new(change.apply(&now));
        // The old one as well: until it has left, the gateway can send visitors of a removed site there.
        run.change(sites.clone());
        info!(
            new_sites = new,
            removed_sites = gone,
            new_certificates = certificates,
            "read the configuration again; its rules are in force"
        );
        say_what_needs_a_restart(&needs_restart);
        let mut state = self.state.lock().expect("no panic while held");
        state.refused_change = None;
        if let Some(next) = &next {
            next.change(sites);
            state.run = next.clone();
        }
        Ok(Next::Goes(next))
    }

    /// Lets the run `old` leave when `new` is there, so that visitors always find one of them.
    async fn hand_over(
        &self,
        old: Arc<Run>,
        mut connections: BoxFuture<'_, anyhow::Result<()>>,
        new: Arc<Run>,
        stop: &Stop,
    ) {
        let leaves = async {
            tokio::select! {
                () = new.is_up.cancelled() => {}
                () = stop.asked() => {}
                () = sleep(TAKE_OVER) => warn!("there is no connection with the new sites yet; the old ones end anyway"),
            }
            let leaves = async {
                self.leave(&old, stop).await;
            };
            let room = async {
                let _ = timeout(CONFIRM, old.gateway_knows.cancelled()).await;
                new.may_grow.cancel();
            };
            tokio::join!(leaves, room);
        };
        tokio::select! {
            _ = &mut connections => {}
            () = leaves => {}
        }
        new.may_grow.cancel();
        self.report(Status::Connecting, |state| {
            state.links.retain(|served| {
                let is_old = served.run == old.number;
                if is_old {
                    let reason = "the sites of this agent have changed";
                    served.connection.close(close::SHUTDOWN, reason);
                }
                !is_old
            });
        });
    }

    /// Tells the gateway that `run` leaves, and returns when nothing of it is under way any more, or when the time is
    /// up.
    async fn leave(&self, run: &Run, stop: &Stop) {
        let knows = {
            let state = self.state.lock().expect("no panic while held");
            let mut links = state.links.iter().filter(|link| link.run == run.number);
            links.any(|link| link.connection.knows_leaving())
        };
        // Without a connection nothing can be finished. And a gateway of the version before would go on
        // sending every new visitor here.
        if !knows || stop.is_at_once() {
            return;
        }
        run.leaving.begin();
        let seconds = LEAVE.as_secs();
        match stop.is_asked() {
            true => info!(
                "leaving: finishing what is under way, for {seconds} seconds at most. A second signal ends it at once"
            ),
            false => info!(
                "the connections with the old sites finish what is under way, for {seconds} seconds at most"
            ),
        }
        let finished = async {
            if timeout(CONFIRM, run.gateway_knows.cancelled())
                .await
                .is_err()
            {
                warn!("the gateway has not confirmed that this agent leaves");
            }
            sleep(LAST_VISITORS).await;
            run.leaving.finished().await;
        };
        let why = tokio::select! {
            () = finished => return info!("everything under way is finished"),
            () = sleep(LEAVE) => "the time is up",
            () = stop.asked_at_once() => "asked to stop at once",
        };
        let left = run.leaving.under_way();
        warn!(
            requests = left.requests,
            unconfirmed = left.unconfirmed,
            "{why}: cut the requests under way, and the connections whose end the gateway has not confirmed"
        );
    }

    /// Keeps all connections of a run.
    async fn keep(&self, run: Arc<Run>) -> anyhow::Result<()> {
        let run = &run;
        let connections = (0..self.config.connections.get()).map(|number| async move {
            if number > 0 {
                tokio::select! {
                    () = run.may_grow.cancelled() => {}
                    () = run.leaving.begun() => {}
                }
            }
            self.keep_connected(run).await
        });
        try_join_all(connections).await.map(drop)
    }

    /// Keeps one of the connections.
    async fn keep_connected(&self, run: &Run) -> anyhow::Result<()> {
        let mut pause = FIRST_RETRY;
        while !run.leaving.has_begun() {
            self.report(Status::Connecting, |_| {});
            let (is_refused, problem) = match self.connect(run).await {
                Ok((connection, accepted, line)) => {
                    pause = FIRST_RETRY;
                    self.report(Status::Connected, |state| {
                        state.links.push(Served {
                            run: run.number,
                            connection: connection.clone(),
                            names: accepted,
                        });
                        state.problem = None;
                        state.is_refused = false;
                    });
                    run.is_up.cancel();
                    self.is_back.notify_waiters();
                    let reason = self.serve(run, &connection, line).await;
                    self.report(Status::Waiting, |state| {
                        let is_other = |link: &Served| link.connection.id() != connection.id();
                        state.links.retain(is_other);
                    });
                    if run.leaving.has_begun() {
                        warn!(%reason, "lost a connection to the gateway while leaving");
                        break;
                    }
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
                () = sleep(pause.min(longest)) => pause = (pause * 2).min(longest),
                () = is_back => pause = FIRST_RETRY,
                () = run.leaving.begun() => {}
            }
        }
        Ok(())
    }

    /// Remembers why there is no connection. Returns the longest pause before the next try, or an error if
    /// nobody wants another one.
    fn note(&self, is_refused: bool, problem: &str) -> anyhow::Result<Duration> {
        let mut longest = LONGEST_RETRY;
        if is_refused {
            self.config.keep_trying.context(REFUSED)?;
        }
        self.report(Status::Waiting, |state| {
            // As long as another connection is up, the gateway may just have changed its mind.
            if is_refused && state.links.is_empty() && !state.is_refused {
                error!("evapod asks again, more and more seldom: {REFUSED}");
                state.is_refused = true;
            }
            // Behind the relay it hears that only once: afterwards nothing answers a key without rights.
            // So this stays the reason until a connection comes up.
            if let (true, Some(seldom)) = (state.is_refused, self.config.keep_trying) {
                longest = seldom;
                state.problem = Some(REFUSED.into());
            } else {
                state.problem = Some(plain(problem));
            }
        });
        Ok(longest)
    }

    /// Returns the host names that the gateway accepted, too.
    async fn connect(&self, run: &Run) -> anyhow::Result<(Connection, Vec<String>, Line)> {
        let gateway = &self.config.gateway;
        // Resolved on every try, so a gateway that moved is found again.
        let addresses = resolve(&gateway.addresses).await;
        let connection = self
            .endpoint
            .connect(gateway.id, addresses, gateway.relay_url.as_ref())
            .await?;
        // Once it has registered, a visitor can be on the way here. So from then on it is finished.
        ensure!(!run.leaving.has_begun(), "this agent is leaving");
        let answer = timeout(REGISTER, run.register(&connection)).await;
        let (answer, line) = match answer.context("it takes too long").flatten() {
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
        Ok((connection, answer.accepted, line))
    }

    async fn serve(&self, run: &Run, connection: &Connection, mut line: Line) -> Closed {
        let mut visitors = JoinSet::new();
        let mut ways = connection.ways();
        let mut current = None;
        let mut waits_for_gateway = false;
        loop {
            tokio::select! {
                () = run.leaving.begun(), if !line.is_over => {
                    line.end();
                    waits_for_gateway = true;
                }
                heard = line.recv.read_chunk(1), if waits_for_gateway => {
                    waits_for_gateway = false;
                    if let Ok(None) = heard {
                        run.gateway_knows.cancel();
                    }
                }
                Some(way) = ways.next() => {
                    if current.as_ref() != Some(&way) {
                        info!("the way to the gateway: {way}");
                        current = Some(way);
                    }
                }
                accepted = connection.accept() => match accepted {
                    Ok((send, recv)) => {
                        let (proxy, sites) = (self.proxy.clone(), run.sites());
                        let (room, window) = (self.waiting_room.clone(), self.config.transport.stream_window_bytes);
                        let bandwidth = self.bandwidth.clone();
                        let stay = run.leaving.arrives();
                        visitors.spawn(async move {
                            let visitor = |address| Visitor::new(address, room, window);
                            let served =
                                serve_visitor(proxy, &sites, visitor, bandwidth, send, recv, &stay);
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

/// What reading the configuration again leads to.
enum Next {
    /// It is in force. With other names there is a new run.
    Goes(Option<Arc<Run>>),
    /// It has other names, and has to wait.
    Waits,
}

/// The stream on which this agent has registered.
struct Line {
    send: SendStream,
    recv: RecvStream,
    is_over: bool,
}

impl Line {
    /// Says that this agent leaves, or with the version before that it has registered.
    fn end(&mut self) {
        self.is_over = true;
        // An error means that the connection has ended.
        let _ = self.send.finish();
    }
}

impl Drop for Line {
    /// The stream would end by itself, and the gateway would take that for leaving.
    fn drop(&mut self) {
        if !self.is_over {
            self.send.reset(reset::NOT_LEAVING);
        }
    }
}

fn is_closed_with(reason: &Closed, wanted: u32) -> bool {
    matches!(reason, Closed::ByPeer { code, .. } if *code == u64::from(wanted))
}

async fn serve_visitor(
    proxy: Proxy,
    sites: &TlsSites,
    visitor: impl FnOnce(IpAddr) -> Arc<Visitor>,
    bandwidth: Bandwidth,
    send: SendStream,
    mut recv: RecvStream,
    stay: &Arc<Stay>,
) -> anyhow::Result<()> {
    let header = timeout(HEADER, VisitorHeader::read(&mut recv))
        .await
        .context("no visitor header in time")??;
    let site = sites
        .get(&header.server_name)
        .with_context(|| format!("no site {:?} here", header.server_name))?;
    let visitor = visitor(header.address.ip());
    let confirmed = send.confirmed();
    let reader = Reader::new(visitor.clone(), recv, send.stopped());
    // An upload that waits for its turn waits in the room, like one that waits for its origin.
    let io = bandwidth.limit(tokio::io::join(reader, send));
    proxy.serve(io, visitor, site.clone(), stay).await?;
    stay.ends(confirmed).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The gateway prefers the newest. It would send every new visitor to the one that leaves.
    #[test]
    fn the_next_run_is_newer_also_when_the_clock_was_set_back() {
        let far = u64::MAX - 1;
        assert_eq!(Run::new(far, TlsSites::new()).unwrap().number, far + 1);
        let first = Run::new(0, TlsSites::new()).unwrap();
        assert!(first.number > 1);
    }
}
