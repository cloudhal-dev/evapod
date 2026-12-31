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
    future::{BoxFuture, join_all, try_join_all},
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
    proxy::{Proxy, TlsSite},
    reload::{self, Change, Reload, TlsSites, contents, refused, say_what_needs_a_restart},
    state::now,
    status::{self, AgentReport, Health, Report, SiteReport, plain},
    transport::{Closed, Connection, Endpoint, RecvStream, Relay, SendStream, resolve},
    wire::{self, MAX_CONNECTIONS, Register, Registered, VisitorHeader, close, reset},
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
/// When the connections with new sites take longer than this to come up, the log says so.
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
    let first = Run::new(0)?;
    first.is_alone.cancel();
    let agent = Agent {
        waiting_room: WaitingRoom::new(waiting_bytes),
        endpoint: endpoint.clone(),
        proxy: Proxy::new(config.max_requests_per_address),
        bandwidth: Bandwidth::new(&config.bandwidth),
        is_back: Notify::new(),
        sites: RwLock::new(sites.apply(&none).into()),
        relay_ca: contents(config.gateway.relay_ca_file.as_deref()),
        state: Mutex::new(State {
            run: Arc::new(first),
            before: None,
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
    match result {
        // It can hear of a refusal in the same moment, before its connections know that it leaves.
        Err(error) if stop.is_asked() => {
            warn!(
                error = format!("{error:#}"),
                "the agent was told to stop, and ends"
            );
            Ok(())
        }
        result => result,
    }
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
    /// Those of the configuration as it was read last, for all runs: until an old one has left, the gateway can send
    /// visitors of a removed site there.
    sites: RwLock<Arc<TlsSites>>,
    /// What was in `relay_ca_file` at the start.
    relay_ca: Option<Vec<u8>>,
    state: Mutex<State>,
    status: watch::Sender<Status>,
}

struct State {
    /// The newest one.
    run: Arc<Run>,
    /// The one before, until its last connection has ended.
    before: Option<Arc<Run>>,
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
    leaving: Leaving,
    /// Cancelled when the gateway has confirmed that this run leaves.
    gateway_knows: CancellationToken,
    /// Cancelled when the first connection is up.
    is_up: CancellationToken,
    /// Cancelled when no run from before has connections any more. The gateway takes [`MAX_CONNECTIONS`] of one key, and
    /// would close some of the run before to make room.
    is_alone: CancellationToken,
}

impl Run {
    /// A later one has a higher number than `before`, also when the clock was set back.
    fn new(before: u64) -> anyhow::Result<Self> {
        let clock = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as u64;
        Ok(Self {
            number: clock.max(before + 1),
            leaving: Leaving::default(),
            gateway_knows: CancellationToken::new(),
            is_up: CancellationToken::new(),
            is_alone: CancellationToken::new(),
        })
    }

    /// Takes the place of `run`, which never had a connection. Whoever waits for that one waits for this one then.
    fn instead_of(run: &Self) -> anyhow::Result<Self> {
        Ok(Self {
            is_up: run.is_up.clone(),
            is_alone: run.is_alone.clone(),
            ..Self::new(run.number)?
        })
    }

    async fn register(
        &self,
        connection: &Connection,
        sites: &TlsSites,
    ) -> anyhow::Result<(Registered, Line)> {
        let (send, recv) = connection.open().await?;
        let mut line = Line {
            send,
            recv,
            is_over: false,
        };
        let request = Register {
            hostnames: sites.keys().cloned().collect(),
            run: self.number,
        };
        wire::write_message(&mut line.send, &request).await?;
        let answer = wire::read_message(&mut line.recv).await?;
        if !connection.knows_leaving() {
            line.end();
        }
        Ok((answer, line))
    }
}

impl Agent {
    /// Visitors that are here already keep what they have.
    fn sites(&self) -> Arc<TlsSites> {
        self.sites.read().expect("no panic while held").clone()
    }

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
        let mut sites: Vec<_> = self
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
            // During a change of the sites only the run before leaves, and the agent stays.
            leaves_after: state.run.leaving.has_begun().then(|| {
                let runs = [Some(&state.run), state.before.as_ref()];
                let requests = |run: &Arc<Run>| run.leaving.under_way().requests;
                runs.into_iter().flatten().map(requests).sum()
            }),
        }
    }

    /// Keeps the agent connected until `stop`. Between, it changes what `reload` brings.
    async fn work(&self, stop: &Stop, reload: &Reload) -> anyhow::Result<()> {
        let mut run = self.state.lock().expect("no panic while held").run.clone();
        let mut connections = self.keep(run.clone()).boxed();
        // Those of the run before this one, until they have ended.
        let mut before: Option<BoxFuture<'_, anyhow::Result<()>>> = None;
        // The configuration is being read again, for one who asked.
        let mut reading: Option<BoxFuture<'_, anyhow::Result<Read>>> = None;
        let (mut is_asked, mut waits) = (false, false);
        loop {
            if is_asked && !waits && reading.is_none() {
                is_asked = false;
                reading = Some(self.read(reload).boxed());
            }
            let read = tokio::select! {
                result = &mut connections => return result,
                result = async { before.as_mut().expect("asked before").await }, if before.is_some() => {
                    before = None;
                    waits = false;
                    result?;
                    continue;
                }
                () = reload.asked() => {
                    (is_asked, waits) = (true, false);
                    continue;
                }
                read = async { reading.as_mut().expect("asked before").await }, if reading.is_some() => {
                    reading = None;
                    read
                }
                () = stop.asked() => break,
            };
            match read.and_then(|read| self.take(&run, read, before.is_some())) {
                Ok(Next::Goes(None)) => {}
                Ok(Next::Goes(Some(next))) => {
                    let old = std::mem::replace(&mut run, next.clone());
                    let after = self.keep(next.clone()).boxed();
                    let leaves = std::mem::replace(&mut connections, after);
                    // A run that never had a connection just ends here. The one before it goes on waiting.
                    if old.is_up.is_cancelled() {
                        before = Some(self.hand_over(old, leaves, next, stop).boxed());
                    }
                }
                // It is read again when that one has left.
                Ok(Next::Waits) => {
                    info!("the sites change when the connections of the change before have ended");
                    (is_asked, waits) = (true, true);
                }
                Err(error) => {
                    let problem = refused(&error);
                    self.state
                        .lock()
                        .expect("no panic while held")
                        .refused_change = Some(problem);
                }
            }
        }

        for site in self.sites().values() {
            site.certificate.stop_orders();
        }
        let old = self
            .state
            .lock()
            .expect("no panic while held")
            .before
            .clone();
        let runs: Vec<_> = [Some(run), old].into_iter().flatten().collect();
        // All of them go on until the last one has finished: the gateway still sends visitors to each.
        let connections = async {
            let before = async {
                match before {
                    Some(before) => before.await,
                    None => Ok(()),
                }
            };
            let (result, before) = tokio::join!(connections, before);
            result.and(before)
        };
        tokio::select! {
            // An agent that leaves makes no new ones, so this ends when it has lost all.
            result = connections => result,
            () = self.leave(&runs, stop) => Ok(()),
        }
    }

    /// Reads the configuration as it is now, and checks all of it. Nothing is in force after that. Only one may be read at
    /// a time.
    async fn read(&self, reload: &Reload) -> anyhow::Result<Read> {
        let (reload, now, before) = (reload.clone(), self.sites(), self.config.clone());
        let (key, relay_ca) = (self.endpoint.key(), self.relay_ca.clone());
        reload::aside(move |is_wanted| {
            let config = reload.read()?;
            // First, because it leaves no trace when there is a mistake.
            reload::check(&config)?;
            let ConnectorConfig::Evapod(config) = config else {
                bail!("another connector needs a restart");
            };
            // The next step can make folders for certificates.
            ensure!(is_wanted(), "it was read too late");
            let change = Change::of_tls_sites(&config.sites, &now)?;
            let mut needs_restart = before.differs_in(&config);
            let is_other_key = keys::load(&config.secret_key_file)?.public() != key;
            let is_other_ca = contents(config.gateway.relay_ca_file.as_deref()) != relay_ca;
            for (is_other, name) in [(is_other_key, "secret_key_file"), (is_other_ca, "gateway")] {
                if is_other && !needs_restart.contains(&name) {
                    needs_restart.push(name);
                }
            }
            Ok(Read {
                change,
                needs_restart,
            })
        })
        .await
    }

    /// Puts in force what was read, or nothing of it. With other names it returns a new run, but not as long as
    /// another one `is_leaving`, unless `run` never had a connection.
    fn take(&self, run: &Run, read: Read, is_leaving: bool) -> anyhow::Result<Next> {
        let Read {
            change,
            needs_restart,
        } = read;
        let has_other_names = change.has_other_names();
        let was_up = run.is_up.is_cancelled();
        if has_other_names && is_leaving && was_up {
            // There is nothing wrong with it.
            self.state
                .lock()
                .expect("no panic while held")
                .refused_change = None;
            return Ok(Next::Waits);
        }
        // From here on nothing can fail.
        let (new, gone) = (change.new.join(", "), change.gone.join(", "));
        let certificates = change.certificates.join(", ");
        let next = match has_other_names {
            true if was_up => Some(Arc::new(Run::new(run.number)?)),
            true => Some(Arc::new(Run::instead_of(run)?)),
            false => None,
        };
        let sites = Arc::new(change.apply(&self.sites()));
        *self.sites.write().expect("no panic while held") = sites;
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
            let old = std::mem::replace(&mut state.run, next.clone());
            if was_up {
                state.before = Some(old);
            }
        }
        Ok(Next::Goes(next))
    }

    /// Lets the run `old` leave when `new` is there, so that visitors always find one of them. The error is one that
    /// `old` ended with before that.
    async fn hand_over(
        &self,
        old: Arc<Run>,
        connections: BoxFuture<'_, anyhow::Result<()>>,
        new: Arc<Run>,
        stop: &Stop,
    ) -> anyhow::Result<()> {
        let leaves = async {
            if timeout(TAKE_OVER, new.is_up.cancelled()).await.is_err() {
                warn!(
                    "there is no connection with the new sites yet; the ones from before stay until there is"
                );
                new.is_up.cancelled().await;
            }
            let runs = [old.clone()];
            tokio::select! {
                biased;
                // Now it leaves together with the other one.
                () = stop.asked() => std::future::pending().await,
                () = self.leave(&runs, stop) => {}
            }
        };
        let result = tokio::select! {
            result = connections => result,
            () = leaves => Ok(()),
        };
        self.report(Status::Connecting, |state| {
            state.before = None;
            state.links.retain(|served| {
                let is_old = served.run == old.number;
                if is_old {
                    let reason = "the sites of this agent have changed";
                    served.connection.close(close::SHUTDOWN, reason);
                }
                !is_old
            });
        });
        new.is_alone.cancel();
        result
    }

    /// Tells the gateway that `runs` leave, and returns when nothing of them is under way any more, or when the time is
    /// up.
    async fn leave(&self, runs: &[Arc<Run>], stop: &Stop) {
        let told: Vec<_> = {
            let state = self.state.lock().expect("no panic while held");
            let knows = |run: &&Arc<Run>| {
                let mut links = state.links.iter().filter(|link| link.run == run.number);
                links.any(|link| link.connection.knows_leaving())
            };
            runs.iter().filter(knows).collect()
        };
        // Also one that has no connection yet: it must not get one now and look like an agent that stays.
        for run in runs {
            run.leaving.begin();
        }
        // Without a connection nothing can be finished. And a gateway of the version before would go on
        // sending every new visitor here.
        if told.is_empty() || stop.is_at_once() {
            return;
        }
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
            let confirmed = join_all(told.iter().map(|run| run.gateway_knows.cancelled()));
            if timeout(CONFIRM, confirmed).await.is_err() {
                warn!("the gateway has not confirmed that this agent leaves");
            }
            sleep(LAST_VISITORS).await;
            // While one finishes, a visitor can come to another.
            while runs.iter().any(|run| run.leaving.under_way().visitors > 0) {
                join_all(runs.iter().map(|run| run.leaving.finished())).await;
            }
        };
        let why = tokio::select! {
            () = finished => return info!("everything under way is finished"),
            () = sleep(LEAVE) => "the time is up",
            () = stop.asked_at_once() => "asked to stop at once",
        };
        let left = || runs.iter().map(|run| run.leaving.under_way());
        warn!(
            requests = left().map(|left| left.requests).sum::<usize>(),
            unconfirmed = left().map(|left| left.unconfirmed).sum::<usize>(),
            "{why}: cut the requests under way, and the connections whose end the gateway has not confirmed"
        );
    }

    /// Keeps all connections of a run.
    async fn keep(&self, run: Arc<Run>) -> anyhow::Result<()> {
        let run = &run;
        let all = self.config.connections.get();
        // As many as fit next to those of the run before, and one in any case.
        let at_once = (MAX_CONNECTIONS - all).max(1);
        let connections = (0..all).map(|number| async move {
            if number >= at_once {
                tokio::select! {
                    () = run.is_alone.cancelled() => {}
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
                    } else if is_closed_with(&reason, close::PUSHED_ASIDE) && !self.is_newest(run) {
                        info!("this connection made room for one with the new sites");
                        break;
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
            // An error here would also cut what the other connections still finish.
            if run.leaving.has_begun() {
                break;
            }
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

    fn is_newest(&self, run: &Run) -> bool {
        let state = self.state.lock().expect("no panic while held");
        state.run.number == run.number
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
        let answer = timeout(REGISTER, run.register(&connection, &self.sites())).await;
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
                        let (proxy, sites) = (self.proxy.clone(), self.sites());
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

/// A configuration that was read again.
struct Read {
    change: Change<TlsSite>,
    needs_restart: Vec<&'static str>,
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
        assert_eq!(Run::new(far).unwrap().number, far + 1);
        let first = Run::new(0).unwrap();
        assert!(first.number > 1);
    }
}
