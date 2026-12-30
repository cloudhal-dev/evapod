//! The public side. It reads the server name of each visitor connection and forwards the bytes to
//! the agent registered for it. It has no certificate for the sites and cannot read the traffic.

use std::{
    cmp::Reverse,
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{
        Arc, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, ensure};
use socket2::{SockRef, TcpKeepalive};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex, OwnedMutexGuard, Semaphore, watch},
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::{
    certs::{self, HostCertificate},
    config::{AllowedAgent, GatewayConfig, LimitsConfig},
    files, hello, keys,
    limits::{self, ArrivalRate, ConnectionCap, Place, WaitingRoom},
    redirect,
    splice::{Room, splice},
    state::{State, now},
    status::{self, GatewayReport, RelayReport, Report, ServingAgent},
    transport::{
        self, Closed, Connection, Endpoint, Incoming, PeerKey, RecvStream, Relay, RelayServer,
        SecretKey, SendStream, Way,
    },
    wire::{
        self, Join, Joined, MAX_CONNECTIONS, Register, Registered, VisitorHeader, close, reset,
    },
};

const AGENT_HANDSHAKE: Duration = Duration::from_secs(10);
const OPEN_STREAM: Duration = Duration::from_secs(5);
const REFUSE: Duration = Duration::from_secs(1);
/// A visitor that answers none of these is gone after two minutes.
const KEEP_ALIVE: TcpKeepalive = TcpKeepalive::new()
    .with_time(Duration::from_secs(60))
    .with_interval(Duration::from_secs(15))
    .with_retries(4);
/// How long an agent may be leaving. It takes 30 seconds itself. Without this limit, somebody with a stolen key could
/// stay for good and would look like an agent that stops.
const LEAVING: Duration = Duration::from_secs(35);
const WATCH_STATE: Duration = Duration::from_secs(1);
/// Strangers whose keys are looked up at once. More wait, so that a slow disk does not hold a thread for each.
const MAX_LOOKUPS: usize = 4;
/// Agent handshakes under way at once. More are refused, so a flood cannot pile them up, and one
/// address cannot keep all agents out. Over the relay the key counts as the address. An agent begins up to
/// [`MAX_CONNECTIONS`] at once.
const MAX_HANDSHAKES: usize = 256;
const MAX_HANDSHAKES_PER_ADDRESS: usize = 32;

/// Which key may serve which host names. A name belongs to one key.
#[derive(Debug, Clone, Default)]
pub struct AllowList(HashMap<PeerKey, HashSet<String>>);

impl AllowList {
    pub fn new(agents: &[AllowedAgent]) -> anyhow::Result<Self> {
        let mut list = HashMap::<_, HashSet<_>>::new();
        let mut owners = HashMap::new();
        for agent in agents {
            for hostname in &agent.hostnames {
                ensure!(
                    !hostname.is_empty() && *hostname == hostname.to_ascii_lowercase(),
                    "the host name {hostname:?} must be in lower case"
                );
                let owner = *owners.entry(hostname).or_insert(agent.key);
                ensure!(
                    owner == agent.key,
                    "the host name {hostname:?} is given to two keys"
                );
                list.entry(agent.key).or_default().insert(hostname.clone());
            }
        }
        Ok(Self(list))
    }

    pub fn knows(&self, key: &PeerKey) -> bool {
        self.0.contains_key(key)
    }

    fn names(&self, hostname: &str) -> bool {
        self.0.values().any(|names| names.contains(hostname))
    }

    /// Sorts what an agent asks for into what it may serve and what it may not.
    pub fn check(&self, key: &PeerKey, hostnames: Vec<String>) -> Registered {
        let allowed = self.0.get(key);
        let mut seen = HashSet::new();
        let (accepted, refused) = hostnames
            .into_iter()
            .filter(|name| seen.insert(name.clone()))
            .partition(|name| allowed.is_some_and(|names| names.contains(name)));
        Registered { accepted, refused }
    }
}

/// One connection of an agent, with the run of the agent it belongs to.
#[derive(Clone)]
struct Served {
    run: u64,
    connection: Connection,
    leaves: Leaves,
}

/// Since when a run leaves, if it does. All its connections have the same one.
type Leaves = Arc<watch::Sender<Option<Instant>>>;

impl Served {
    fn is_leaving(&self) -> bool {
        self.leaves.borrow().is_some()
    }

    /// `has_relay` is whether this gateway has one.
    fn standing(&self, has_relay: bool) -> Standing {
        Standing {
            run: self.run,
            is_leaving: self.is_leaving(),
            // The way is not always known.
            by_relay: has_relay && !matches!(self.connection.way(), Some(Way::Direct(_))),
        }
    }
}

/// Who may serve what, and who does: the connections of agents, by what is asked of them. The newest
/// one is always last. Both are under one lock, so nobody registers with a right that is being taken
/// away.
#[derive(Default)]
struct Agents {
    allowed: AllowList,
    by_name: HashMap<String, Vec<Served>>,
    by_key: HashMap<PeerKey, Vec<Served>>,
}

impl Agents {
    fn remove(&mut self, connection: &Connection) {
        fn remove_from<K>(map: &mut HashMap<K, Vec<Served>>, id: usize) {
            map.retain(|_, served| {
                served.retain(|other| other.connection.id() != id);
                !served.is_empty()
            });
        }
        remove_from(&mut self.by_name, connection.id());
        remove_from(&mut self.by_key, connection.id());
    }

    /// Takes all connections out. The list stays: an agent that comes while the gateway stops must
    /// not hear that its key is unknown, because then it would never try again.
    fn take(&mut self) -> Vec<Served> {
        self.by_name.clear();
        let by_key = std::mem::take(&mut self.by_key);
        by_key.into_values().flatten().collect()
    }

    /// Puts a new list in place of the old one and returns the keys whose rights have changed.
    fn allow(&mut self, list: AllowList) -> Vec<PeerKey> {
        let old = std::mem::replace(&mut self.allowed, list);
        let keys: HashSet<_> = old.0.keys().chain(self.allowed.0.keys()).copied().collect();
        keys.into_iter()
            .filter(|key| old.0.get(key) != self.allowed.0.get(key))
            .collect()
    }
}

/// Where it is written who has rights. Who reads the list or changes it goes through [`Rights::with`].
#[derive(Clone)]
struct Rights {
    /// The agents in the configuration file.
    configured: Arc<Mutex<Vec<AllowedAgent>>>,
    /// Where the others are, who joined with a code.
    state: Option<State>,
    lookups: Arc<Semaphore>,
}

impl Rights {
    fn new(configured: Vec<AllowedAgent>, state: Option<State>) -> Self {
        Self {
            configured: Arc::new(Mutex::new(configured)),
            state,
            lookups: Arc::new(Semaphore::new(MAX_LOOKUPS)),
        }
    }

    /// Works with the files without stopping a connection, and one after the other, so an older list never replaces a
    /// newer one. The next one can begin when the guard is dropped.
    async fn with<T: Send + 'static>(
        &self,
        work: impl FnOnce(Option<&State>, &[AllowedAgent]) -> anyhow::Result<T> + Send + 'static,
    ) -> anyhow::Result<(T, OwnedMutexGuard<Vec<AllowedAgent>>)> {
        let configured = self.configured.clone().lock_owned().await;
        let state = self.state.clone();
        let done = files::aside(move |_| {
            // The guard comes along, because the work goes on when nobody waits for it any more.
            work(state.as_ref(), &configured).map(|result| (result, configured))
        });
        done.await?
    }

    /// Not one after the other with the rest: strangers must not hold up somebody who takes a right away.
    async fn is_invited(&self, key: PeerKey) -> bool {
        let Some(state) = self.state.clone() else {
            return false;
        };
        let place = self.lookups.clone().acquire_owned().await;
        let look = files::aside(move |_| {
            let _place = place;
            state.invitation(&key).is_some()
        });
        look.await.unwrap_or(false)
    }

    /// Waits until whoever changes the list now is done. A key that is unknown can have its right in a moment, and must
    /// not hear before that it has none: its agent would give up.
    async fn settled(&self) {
        drop(self.configured.lock().await);
    }
}

struct Shared {
    rights: Rights,
    agents: Arc<RwLock<Agents>>,
    /// Counts visitors, so the connections of one run take turns.
    turn: AtomicUsize,
    relay: Option<RelayServer>,
    limits: LimitsConfig,
    visitors: Arc<ConnectionCap>,
    rate: ArrivalRate,
    waiting_room: Arc<WaitingRoom>,
    stream_window: u32,
}

/// Where a visitor came in.
#[derive(Clone, Copy)]
enum Door {
    Https,
    /// Port 80, where nobody gets further than a redirect.
    Http,
}

impl Shared {
    /// For `evapod status`.
    fn tell(&self, key: PeerKey, since: u64) -> GatewayReport {
        let agents = self.agents.read().expect("no panic while held");
        let mut told: Vec<_> = agents
            .allowed
            .0
            .iter()
            .map(|(key, names)| {
                let served = agents.by_key.get(key).map_or(&[][..], Vec::as_slice);
                let runs = |leaving| {
                    let runs = served
                        .iter()
                        .filter(|served| served.is_leaving() == leaving);
                    runs.map(|served| served.run).collect::<HashSet<_>>().len()
                };
                let mut hostnames: Vec<_> = names.iter().cloned().collect();
                hostnames.sort();
                ServingAgent {
                    key: *key,
                    hostnames,
                    links: served.iter().map(|s| (&s.connection).into()).collect(),
                    runs: runs(false),
                    leaving_runs: runs(true),
                }
            })
            .collect();
        told.sort_by(|a, b| a.hostnames.cmp(&b.hostnames));
        GatewayReport {
            key,
            since,
            visitors: self.visitors.open(),
            relay: self.relay.as_ref().map(|relay| RelayReport {
                hostname: relay.hostname().into(),
                certificate: relay.certificate().state(),
                caa: relay.certificate().caa(),
            }),
            agents: told,
        }
    }

    /// Reads again who joined. Returns what is wrong with single files.
    async fn reload(&self) -> anyhow::Result<Vec<String>> {
        let read =
            |state: Option<&State>, configured: &[AllowedAgent]| allow_list(configured, state);
        let ((list, problems), _alone) = self.rights.with(read).await?;
        self.put_in_force(list);
        Ok(problems)
    }

    /// The caller holds the guard of [`Rights::with`], or is the work that has it.
    fn put_in_force(&self, list: AllowList) {
        let mut agents = self.agents.write().expect("no panic while held");
        for key in agents.allow(list) {
            let known = agents.allowed.knows(&key);
            info!(agent = %key.short(), allowed = known, "the rights of an agent have changed");
            let (code, reason) = match known {
                true => (close::NAMES_CHANGED, "the host names of this key changed"),
                false => (close::UNKNOWN_KEY, "this key is not allowed here any more"),
            };
            for served in agents.by_key.get(&key).cloned().unwrap_or_default() {
                served.connection.close(code, reason);
                agents.remove(&served.connection);
            }
        }
    }
}

/// The agents in the configuration and those that joined, and what is wrong with single files.
fn allow_list(
    configured: &[AllowedAgent],
    state: Option<&State>,
) -> anyhow::Result<(AllowList, Vec<String>)> {
    let joined = state.map(State::load).transpose()?.unwrap_or_default();
    let mut agents = configured.to_vec();
    agents.extend(joined.agents);
    Ok((AllowList::new(&agents)?, joined.problems))
}

/// Whether a gateway could start with this, as far as the files say. It changes nothing and asks nobody.
pub fn check(config: &GatewayConfig) -> anyhow::Result<()> {
    keys::load(&config.secret_key_file)?;
    transport::check(&config.transport)?;
    let joined = config.join.as_ref();
    let joined = joined.map(|join| State::look(&join.state_dir));
    let joined = joined.transpose()?.unwrap_or_default();
    AllowList::new(&[config.agents.clone(), joined.agents].concat())?;
    if let Some(relay) = &config.relay {
        let host = relay.url.host().context("the relay URL has no host")?;
        HostCertificate::check(host, &relay.certificate).context("the relay's certificate")?;
        certs::for_asking(relay.ca_file.as_deref())?;
    }
    Ok(())
}

/// A running gateway.
pub struct Gateway {
    endpoint: Endpoint,
    visitor_address: SocketAddr,
    redirect_address: Option<SocketAddr>,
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
        let state = config.join.as_ref();
        let state = state.map(|join| State::open(&join.state_dir)).transpose()?;
        let agents = Arc::new(RwLock::new(Agents {
            allowed: allow_list(&config.agents, state.as_ref())?.0,
            ..Default::default()
        }));
        let rights = Rights::new(config.agents, state);
        let relay = match &config.relay {
            Some(relay) => {
                let host = relay.url.host().context("the relay URL has no host")?;
                let certificate = HostCertificate::new(host, &relay.certificate, &[])
                    .context("the relay's certificate")?;
                certificate.begin_orders();
                let (gateway, agents, rights) = (key.public(), agents.clone(), rights.clone());
                let known = move |key: PeerKey| {
                    let (agents, rights) = (agents.clone(), rights.clone());
                    async move {
                        let is_agent = || {
                            let agents = agents.read().expect("no panic while held");
                            agents.allowed.knows(&key)
                        };
                        if key == gateway || is_agent() || rights.is_invited(key).await {
                            return true;
                        }
                        rights.settled().await;
                        is_agent()
                    }
                };
                Some(RelayServer::new(&relay.url, certificate, known)?)
            }
            None => None,
        };

        // Listening comes first: the endpoint connects to our own relay through this port.
        let listener = TcpListener::bind(config.listen)
            .await
            .with_context(|| format!("cannot listen on {} (TCP)", config.listen))?;
        let visitor_address = listener.local_addr()?;
        let redirect = match config.redirect_listen {
            Some(address) => Some(
                TcpListener::bind(address)
                    .await
                    .with_context(|| format!("cannot listen on {address} for the redirect"))?,
            ),
            None => None,
        };
        let redirect_address = redirect.as_ref().map(TcpListener::local_addr).transpose()?;

        let endpoint_relay = config.relay.as_ref().map(|relay| Relay {
            url: &relay.url,
            ca_file: relay.ca_file.as_deref(),
        });
        let endpoint =
            Endpoint::listening(key, config.quic_listen, endpoint_relay, &config.transport).await?;

        let waiting_bytes = config.limits.waiting_bytes;
        let waiting_bytes = waiting_bytes.unwrap_or_else(limits::default_waiting_bytes);
        info!(waiting_bytes, "the memory for data that waits");
        let shared = Arc::new(Shared {
            rights,
            agents,
            turn: AtomicUsize::new(0),
            relay,
            visitors: ConnectionCap::new(
                config.limits.max_visitors,
                config.limits.max_visitors_per_address,
            ),
            rate: ArrivalRate::new(
                config.limits.new_visitors_per_second,
                config.limits.new_visitors_burst,
            ),
            limits: config.limits,
            waiting_room: WaitingRoom::new(waiting_bytes),
            stream_window: config.transport.stream_window_bytes,
        });
        let stop = CancellationToken::new();
        let mut tasks = JoinSet::new();
        for (listener, door) in [(Some(listener), Door::Https), (redirect, Door::Http)] {
            if let Some(listener) = listener {
                tasks.spawn(accept_visitors(
                    listener,
                    door,
                    shared.clone(),
                    stop.clone(),
                ));
            }
        }
        tasks.spawn(accept_agents(endpoint.clone(), shared.clone()));
        tasks.spawn(watch_state(shared.clone()));
        tasks.spawn(watch_relay(shared.clone()));
        let socket = status::socket(config.status_socket.as_deref(), &config.secret_key_file);
        let (told, key, since) = (shared.clone(), endpoint.key(), now());
        tasks.spawn(status::serve(socket, move || {
            Report::Gateway(told.tell(key, since))
        }));
        info!(id = %endpoint.key(), visitors = %visitor_address, "the gateway is running");
        Ok(Self {
            endpoint,
            visitor_address,
            redirect_address,
            shared,
            stop,
            tasks,
        })
    }

    pub fn id(&self) -> PeerKey {
        self.endpoint.key()
    }

    pub fn visitor_address(&self) -> SocketAddr {
        self.visitor_address
    }

    pub fn redirect_address(&self) -> Option<SocketAddr> {
        self.redirect_address
    }

    pub fn quic_addresses(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_addresses()
    }

    /// Changes the agents that the configuration names. A key that is no longer on the list is cut off
    /// at once, together with its visitors. One that has other names than before is cut off too and
    /// registers again. All others notice nothing, and neither do the agents that joined with a code.
    /// After an error the old list still holds.
    pub async fn allow(&self, agents: &[AllowedAgent]) -> anyhow::Result<()> {
        let new = agents.to_vec();
        // However long it takes: who gives up here would leave somebody a right that was taken away.
        let read = self
            .shared
            .rights
            .with(move |state, _| allow_list(&new, state));
        let ((list, _), mut configured) = read.await?;
        self.shared.put_in_force(list);
        *configured = agents.to_vec();
        Ok(())
    }

    /// Host names that have at least one agent now.
    pub fn served(&self) -> Vec<String> {
        let agents = self.shared.agents.read().expect("no panic while held");
        agents.by_name.keys().cloned().collect()
    }

    /// How many connections serve this host name now.
    pub fn connections(&self, hostname: &str) -> usize {
        let agents = self.shared.agents.read().expect("no panic while held");
        agents.by_name.get(hostname).map_or(0, Vec::len)
    }

    /// Tells every agent that the gateway goes away, so they reconnect at once instead of waiting
    /// for a timeout.
    pub async fn shutdown(mut self) {
        self.stop.cancel();
        let served = self
            .shared
            .agents
            .write()
            .expect("no panic while held")
            .take();
        for served in served {
            let reason = "the gateway is stopping";
            served.connection.close(close::SHUTDOWN, reason);
        }
        self.endpoint.close().await;
        if let Some(relay) = &self.shared.relay {
            relay.shutdown().await;
        }
        self.tasks.shutdown().await;
    }
}

/// Ends the relay connections of keys that have no rights any more: revoked agents, and invitations that
/// were used, revoked, or never used.
async fn watch_relay(shared: Arc<Shared>) {
    let Some(relay) = &shared.relay else { return };
    let mut strangers = HashSet::new();
    loop {
        tokio::time::sleep(WATCH_STATE).await;
        strangers = relay.end_strangers(&strangers).await;
    }
}

/// Notices when the command has changed who joined. It puts the list in force every time and does not
/// ask whether the files have changed: who joins and is revoked between two looks has rights here,
/// and the files look as before.
async fn watch_state(shared: Arc<Shared>) {
    if shared.rights.state.is_none() {
        return;
    }
    let mut known_problems = Vec::new();
    loop {
        let problems = shared
            .reload()
            .await
            .unwrap_or_else(|error| vec![format!("nothing changed: {error:#}")]);
        if problems != known_problems {
            for problem in &problems {
                error!(problem, "the agents that joined");
            }
            known_problems = problems;
        }
        tokio::time::sleep(WATCH_STATE).await;
    }
}

async fn accept_visitors(
    listener: TcpListener,
    door: Door,
    shared: Arc<Shared>,
    stop: CancellationToken,
) {
    let mut visitors = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            Some(_) = visitors.join_next() => continue,
            () = stop.cancelled() => return,
        };
        match accepted {
            Ok((_, address)) if !shared.rate.admit(address.ip(), Instant::now()) => {
                debug!(%address, "refused a visitor: too many new connections");
            }
            Ok((stream, address)) => match shared.visitors.enter(address.ip()) {
                Some(place) => {
                    visitors.spawn(serve_visitor(stream, address, door, shared.clone(), place));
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

async fn serve_visitor(
    stream: TcpStream,
    address: SocketAddr,
    door: Door,
    shared: Arc<Shared>,
    _place: Place,
) {
    let served = match door {
        Door::Https => forward_visitor(stream, address, &shared).await,
        Door::Http => {
            let within = Duration::from_millis(shared.limits.hello_timeout_ms);
            // A name counts as ours also while its agent is away.
            redirect::answer(stream, within, |host| {
                let agents = shared.agents.read().expect("no panic while held");
                agents.allowed.names(host)
            })
            .await
        }
    };
    if let Err(error) = served {
        debug!(%address, error = format!("{error:#}"), "a visitor connection ended early");
    }
}

async fn forward_visitor(
    stream: TcpStream,
    address: SocketAddr,
    shared: &Shared,
) -> anyhow::Result<()> {
    stream.set_nodelay(true)?;
    // Someone who vanishes, like a phone without a network, says no goodbye. When nothing is on its way to
    // them, only this notices it.
    SockRef::from(&stream).set_tcp_keepalive(&KEEP_ALIVE)?;
    let deadline = Duration::from_millis(shared.limits.hello_timeout_ms);
    let hello = timeout(deadline, hello::peek_hello(&stream))
        .await
        .context("no ClientHello in time")??;

    if let Some(relay) = &shared.relay
        && relay.hostname() == hello.server_name
    {
        if hello.is_check {
            return relay.answer_check(stream).await;
        }
        if !relay.certificate().is_there() {
            refuse(stream, hello::ALERT_INTERNAL_ERROR).await;
            anyhow::bail!("the relay has no certificate yet");
        }
        relay.serve(stream).await;
        return Ok(());
    }

    let candidates = {
        let agents = shared.agents.read().expect("no panic while held");
        agents.by_name.get(&hello.server_name).cloned()
    };
    let turn = shared.turn.fetch_add(1, Ordering::Relaxed);
    let Some(mut candidates) = candidates else {
        refuse(stream, hello::ALERT_UNRECOGNIZED_NAME).await;
        anyhow::bail!("no agent serves {:?}", hello.server_name);
    };
    let header = VisitorHeader {
        address,
        server_name: hello.server_name,
    }
    .encode();
    let standing = |served: &Served| served.standing(shared.relay.is_some());
    loop {
        candidates = order(candidates, standing, turn);
        if candidates.is_empty() {
            break;
        }
        let agent = candidates.remove(0);
        let opened = timeout(OPEN_STREAM, async {
            let (mut send, recv) = agent.connection.open().await?;
            send.write_all(&header).await?;
            anyhow::Ok((send, recv))
        });
        if let Ok(Ok((mut send, recv))) = opened.await {
            // It may have begun to leave meanwhile. Nothing of the visitor has been read yet, so another one
            // can take the connection. If none does, this one comes back, as the last.
            let run = agent.run;
            let is_better = |other: &Served| standing(other).rank(run) > Rank::Leaving;
            if agent.is_leaving() && candidates.iter().any(is_better) {
                send.reset(reset::NOT_NEEDED);
                candidates.push(agent);
                continue;
            }
            let stall = Duration::from_millis(shared.limits.stall_timeout_ms);
            let room = Room {
                room: &shared.waiting_room,
                visitor: address.ip(),
                stream_window: shared.stream_window,
            };
            return splice(stream, send, recv, room, stall).await;
        }
    }
    refuse(stream, hello::ALERT_INTERNAL_ERROR).await;
    anyhow::bail!("no agent took the connection")
}

/// What decides who gets a new visitor.
#[derive(Debug, Clone, Copy)]
struct Standing {
    run: u64,
    is_leaving: bool,
    by_relay: bool,
}

/// Which connections come first, the best last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    /// The relay brings a key's packets only to the agent that came last. So as long as that is there, an older one
    /// hears nothing, although it looks alive until its idle timeout.
    Deaf,
    Leaving,
    Serving,
}

impl Standing {
    /// `newest` is the newest run that is connected.
    fn rank(self, newest: u64) -> Rank {
        match self {
            Self {
                by_relay: true,
                run,
                ..
            } if run < newest => Rank::Deaf,
            Self {
                is_leaving: true, ..
            } => Rank::Leaving,
            _ => Rank::Serving,
        }
    }
}

/// The order in which to try the connections of a host name. Those of the newest run that is not leaving take
/// turns at being first. Older runs come after it: an agent that was killed looks alive until its idle timeout.
/// An older run stays older when it reconnects.
fn order<T>(candidates: Vec<T>, standing: impl Fn(&T) -> Standing, turn: usize) -> Vec<T> {
    // Asked once for each, because a run can begin to leave at any moment.
    let candidates: Vec<_> = candidates
        .into_iter()
        .map(|one| (standing(&one), one))
        .collect();
    let newest = candidates.iter().map(|(standing, _)| standing.run).max();
    let rank = |standing: Standing| (standing.rank(newest.unwrap_or_default()), standing.run);
    let ranked = candidates
        .into_iter()
        .rev()
        .map(|(standing, one)| (rank(standing), one));
    let mut candidates: Vec<_> = ranked.collect();
    let Some(first) = candidates.iter().map(|(rank, _)| *rank).max() else {
        return Vec::new();
    };
    candidates.sort_by_key(|(rank, _)| (*rank != first, Reverse(rank.0)));
    let same = candidates.iter().filter(|(rank, _)| *rank == first);
    let same = same.count();
    candidates[..same].rotate_left(turn % same);
    candidates.into_iter().map(|(_, one)| one).collect()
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
    let handshakes = ConnectionCap::new(MAX_HANDSHAKES, MAX_HANDSHAKES_PER_ADDRESS);
    let mut agents = JoinSet::new();
    loop {
        let incoming = tokio::select! {
            incoming = endpoint.accept() => incoming,
            Some(_) = agents.join_next() => continue,
        };
        let Some(incoming) = incoming else { return };
        let Some(place) = handshakes.enter(incoming.source()) else {
            incoming.refuse();
            continue;
        };
        let shared = shared.clone();
        agents.spawn(async move {
            match timeout(AGENT_HANDSHAKE, admit_agent(incoming, shared)).await {
                Ok(Ok(None)) => {}
                Ok(Ok(Some((registration, stream)))) => {
                    drop(place);
                    let reason = registration.until_closed(stream).await;
                    let agent = registration.connection.peer();
                    info!(agent = %agent.short(), %reason, "a connection of an agent ended");
                }
                Ok(Err(error)) => warn!(error = format!("{error:#}"), "refused an agent"),
                Err(_) => warn!("an agent did not register in time"),
            }
        });
    }
}

/// The stream on which an agent has registered.
type Line = (SendStream, RecvStream);

/// Returns the stream when the agent will say on it that it leaves.
async fn admit_agent(
    incoming: Incoming,
    shared: Arc<Shared>,
) -> anyhow::Result<Option<(Registration, Option<Line>)>> {
    let connection = incoming.accept().await?;
    let key = connection.peer();
    let known = || {
        let agents = shared.agents.read().expect("no panic while held");
        agents.allowed.knows(&key)
    };
    if !known() {
        if shared.rights.is_invited(key).await {
            return let_join(&connection, shared).await.map(|()| None);
        }
        shared.rights.settled().await;
        if !known() {
            connection.close(close::UNKNOWN_KEY, "this key is not allowed here");
            anyhow::bail!("the key {key} is not on the allow-list");
        }
    }
    let (mut send, mut recv) = connection.accept().await?;
    let request: Register = wire::read_message(&mut recv).await?;
    // Before the answer, so an agent that hears it is already reachable.
    let (registration, answer) = match Registration::new(shared, &connection, request) {
        Ok(registered) => registered,
        Err((code, reason)) => {
            connection.close(code, reason);
            anyhow::bail!("{reason}: {key}");
        }
    };
    wire::write_message(&mut send, &answer).await?;
    info!(agent = %key.short(), accepted = ?answer.accepted, refused = ?answer.refused, "an agent registered");
    if connection.knows_leaving() {
        return Ok(Some((registration, Some((send, recv)))));
    }
    send.finish()?;
    Ok(Some((registration, None)))
}

/// Serves somebody who dialed with the key of an invitation.
async fn let_join(connection: &Connection, shared: Arc<Shared>) -> anyhow::Result<()> {
    let (mut send, mut recv) = connection.accept().await?;
    let Join { key } = wire::read_message(&mut recv).await?;
    let invited = connection.peer();
    // When this takes too long, nobody waits for it any more, but it still gives the rights. So it also puts them in
    // force before anybody else can look.
    let (writing, gives) = (files::Writing::begin(), shared.clone());
    let given = shared.rights.with(move |state, configured| {
        let _writing = writing;
        gives.put_in_force(give_rights(&invited, key, state, configured)?);
        Ok(())
    });
    if let Err(error) = given.await {
        let reason = "the gateway cannot let this agent join; its log says why";
        connection.close(close::NOT_JOINED, reason);
        return Err(error.context("an invitation could not be used"));
    }
    wire::write_message(&mut send, &Joined {}).await?;
    send.finish()?;
    // The other side closes once it has the answer.
    connection.closed().await;
    Ok(())
}

/// Returns the list with the new agent on it.
fn give_rights(
    invited: &PeerKey,
    key: PeerKey,
    state: Option<&State>,
    configured: &[AllowedAgent],
) -> anyhow::Result<AllowList> {
    let state = state.context("nobody can join here")?;
    let invitation = state.invitation(invited).context("it is used or too old")?;
    // Others have seen the code.
    ensure!(key != *invited, "the key of the code cannot be the agent's");
    let mut agents = configured.to_vec();
    agents.extend(state.load()?.agents);
    // Joining would replace the names it has.
    let is_new = agents.iter().all(|agent| agent.key != key);
    ensure!(is_new, "the key {key} has rights already");
    agents.push(AllowedAgent {
        key,
        hostnames: invitation.hostnames,
    });
    // Somebody else may have got a name since the invitation.
    let list = AllowList::new(&agents)?;
    state.join(invited, key)?;
    info!(agent = %key, "an agent joined");
    // Somebody may have been revoked meanwhile. The agent has its rights now, so an error must not tell it otherwise.
    Ok(allow_list(configured, Some(state)).map_or(list, |(list, _)| list))
}

/// The host names one connection serves. Dropping it takes them back, however the connection or its
/// registration ended.
struct Registration {
    shared: Arc<Shared>,
    connection: Connection,
    leaves: Leaves,
}

impl Registration {
    /// The error is what to close the connection with.
    fn new(
        shared: Arc<Shared>,
        connection: &Connection,
        request: Register,
    ) -> Result<(Self, Registered), (u32, &'static str)> {
        let run = request.run;
        let mut agents = shared.agents.write().expect("no panic while held");
        // It had rights when it came, and may have waited until they were gone.
        if !agents.allowed.knows(&connection.peer()) {
            return Err((close::UNKNOWN_KEY, "this key is not allowed here any more"));
        }
        let answer = agents.allowed.check(&connection.peer(), request.hostnames);
        let same_key = agents.by_key.entry(connection.peer()).or_default();
        if same_key.len() >= MAX_CONNECTIONS.into() {
            let runs = same_key.iter().map(|s| (s.run, s.is_leaving()));
            let too_many = (close::TOO_MANY, "this key has too many connections");
            let old = to_push_aside(&runs.collect::<Vec<_>>(), run).ok_or(too_many)?;
            let old = same_key[old].connection.clone();
            warn!(agent = %old.peer().short(), "another run of an agent took the place of this one");
            old.close(
                close::PUSHED_ASIDE,
                "another run of this key took the place",
            );
            agents.remove(&old);
        }
        let same_key = agents.by_key.entry(connection.peer()).or_default();
        let same_run = same_key.iter().find(|other| other.run == run);
        let leaves = same_run.map(|other| other.leaves.clone());
        if leaves.is_none() && same_key.iter().any(|other| !other.is_leaving()) {
            warn!(
                agent = %connection.peer().short(),
                "this key is connected twice: a restart or a change of its sites looks like this for a moment, a stolen key too"
            );
        }
        let leaves = leaves.unwrap_or_default();
        let served = Served {
            run,
            connection: connection.clone(),
            leaves: leaves.clone(),
        };
        same_key.push(served.clone());
        for hostname in &answer.accepted {
            let same_name = agents.by_name.entry(hostname.clone()).or_default();
            same_name.push(served.clone());
        }
        drop(agents);
        let registration = Self {
            shared,
            connection: connection.clone(),
            leaves,
        };
        Ok((registration, answer))
    }

    /// Waits for the end of the connection. Meanwhile the agent may say that it leaves, and nothing else.
    async fn until_closed(&self, line: Option<Line>) -> Closed {
        let agent = self.connection.peer();
        let (mut send, mut recv) = line.unzip();
        let unexpected = || {
            let reason = "an agent opens one stream, and says no more on it than that it leaves";
            self.connection.close(close::UNEXPECTED, reason);
        };
        let too_long = async {
            let mut leaves = self.leaves.subscribe();
            // The sender lives as long as `self`.
            let since = leaves.wait_for(Option::is_some).await.map(|since| *since);
            let since = since.ok().flatten().unwrap_or_else(Instant::now);
            sleep(LEAVING.saturating_sub(since.elapsed())).await;
            let reason = "it takes too long to leave";
            warn!(agent = %agent.short(), "closing a connection of an agent: {reason}");
            self.connection.close(close::UNEXPECTED, reason);
            std::future::pending::<()>().await;
        };
        let mut too_long = std::pin::pin!(too_long);
        loop {
            let listen = async {
                match &mut recv {
                    Some(recv) => recv.read_chunk(1).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                reason = self.connection.closed() => return reason,
                // What it sends there would wait in the memory, and nobody would read it.
                Ok(_) = self.connection.accept() => unexpected(),
                () = &mut too_long => {}
                heard = listen => {
                    // The first answer counts: after an error the library calls it a normal end.
                    recv = None;
                    match heard {
                        Ok(None) => {
                            // It says so on each of its connections.
                            let is_first = self.leaves.send_if_modified(|since| {
                                let is_first = since.is_none();
                                since.get_or_insert_with(Instant::now);
                                is_first
                            });
                            if is_first {
                                info!(agent = %agent.short(), "an agent is leaving");
                            }
                            // Dropping it ends it, and that is the answer.
                            drop(send.take());
                        }
                        Ok(Some(_)) => unexpected(),
                        Err(_) => {}
                    }
                }
            }
        }
    }
}

/// Which connection of a key makes room for one of `run`. For each it gets the run and whether that is
/// leaving. First goes the oldest run that leaves, and after those the oldest of all, but only for a newer one: if
/// a run could push a newer one aside, two of them would take each other's place for ever. A run that leaves
/// itself gets no place of another.
fn to_push_aside(runs: &[(u64, bool)], run: u64) -> Option<usize> {
    if runs.contains(&(run, true)) {
        return None;
    }
    let rank = |(run, is_leaving): (u64, bool)| (!is_leaving, run);
    let all = runs.iter().enumerate();
    let (index, (oldest, is_leaving)) = all.min_by_key(|(_, run)| rank(**run))?;
    (*is_leaving || *oldest < run).then_some(index)
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut agents = self.shared.agents.write().expect("no panic while held");
        agents.remove(&self.connection);
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

    use super::*;
    use crate::{
        config::{CertificateConfig, CertificateFiles, GatewayRelayConfig, TransportSettings},
        connector::{Status, Stop},
        reload::Reload,
        transport::{Relay, RelayUrl},
    };

    /// A gateway for one agent, on this machine only, and a function that finds its files.
    async fn small() -> (Gateway, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        for name in ["gateway", "agent"] {
            crate::keys::create(&dir.path().join(name)).unwrap();
        }
        let agent = crate::keys::load(&dir.path().join("agent")).unwrap();
        let gateway = Gateway::start(GatewayConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            quic_listen: "127.0.0.1:0".parse().unwrap(),
            redirect_listen: None,
            secret_key_file: dir.path().join("gateway"),
            status_socket: None,
            relay: None,
            join: None,
            limits: LimitsConfig::default(),
            transport: TransportSettings::default(),
            agents: vec![AllowedAgent {
                key: agent.public(),
                hostnames: vec!["app.example.com".into()],
            }],
        });
        (gateway.await.unwrap(), dir)
    }

    /// Its stream ends right after the registration, and the gateway must not take that for leaving.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_agent_of_the_version_before_is_served_as_before() {
        let (gateway, dir) = small().await;
        let key = crate::keys::load(&dir.path().join("agent")).unwrap();
        let settings = TransportSettings::default();
        let agent = Endpoint::dialing(key, None, &settings).await.unwrap();
        let address = gateway.quic_addresses()[0];
        let connection = agent.connect_as_before(gateway.id(), address).await;
        let connection = connection.unwrap();
        let (mut send, mut recv) = connection.open().await.unwrap();
        let register = Register {
            hostnames: vec!["app.example.com".into()],
            run: 1,
        };
        wire::write_message(&mut send, &register).await.unwrap();
        send.finish().unwrap();
        let answer: Registered = wire::read_message(&mut recv).await.unwrap();
        assert_eq!(answer.accepted, register.hostnames);
        // The gateway ends its half as well, and that is all.
        assert!(recv.read_chunk(1).await.unwrap().is_none());
        assert!(
            timeout(Duration::from_millis(300), connection.closed())
                .await
                .is_err()
        );
        let agents = gateway.shared.tell(gateway.id(), 0).agents;
        assert_eq!((agents[0].runs, agents[0].leaving_runs), (1, 0));
        agent.close().await;
        gateway.shutdown().await;
    }

    /// It would go on sending every new visitor to an agent that leaves.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_agent_does_not_wait_when_its_gateway_is_of_the_version_before() {
        let (gateway, dir) = small().await;
        gateway.endpoint.listen_as_before();
        let key = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(["app.example.com".to_owned()]).unwrap();
        let certificate = certificate.self_signed(&key).unwrap().pem();
        std::fs::write(dir.path().join("cert"), certificate).unwrap();
        // The file is there already, so its rights stay as they are.
        crate::keys::create(&dir.path().join("key")).unwrap();
        std::fs::write(dir.path().join("key"), key.serialize_pem()).unwrap();
        let config = serde_json::json!({
            "secret_key_file": dir.path().join("agent"),
            "gateway": {
                "id": gateway.id().to_string(),
                "addresses": [gateway.quic_addresses()[0].to_string()],
            },
            // One that is still being made when the agent stops can take three seconds to close.
            "connections": 1,
            "site": [{
                "hostname": "app.example.com",
                "certificate": {
                    "from": "files",
                    "cert_file": dir.path().join("cert"),
                    "key_file": dir.path().join("key"),
                },
                "ingress": [],
            }],
        });
        let config = serde_json::from_value(config).unwrap();
        let (sender, mut status) = tokio::sync::watch::channel(Status::Connecting);
        let stop = Stop::default();
        let agent = tokio::spawn(crate::agent::run(
            config,
            sender,
            stop.clone(),
            Reload::never(),
        ));
        let connected = status.wait_for(|status| *status == Status::Connected);
        timeout(Duration::from_secs(10), connected)
            .await
            .unwrap()
            .unwrap();
        stop.gently();
        // It would wait three seconds: until the gateway confirms, and for the last visitors.
        let ended = timeout(Duration::from_millis(2_500), agent).await;
        ended.expect("it waits").unwrap().unwrap();
        gateway.shutdown().await;
    }

    /// Everybody on the relay comes from no address.
    #[tokio::test(flavor = "multi_thread")]
    async fn one_agent_cannot_keep_the_others_from_the_relay() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        for name in ["gateway", "hostile", "other", "localhost"] {
            crate::keys::create(&path(name)).unwrap();
        }
        let load = |name: &str| crate::keys::load(&path(name)).unwrap();
        let (ca_key, key) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
        let mut ca = CertificateParams::new([]).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        std::fs::write(path("ca.pem"), ca.self_signed(&ca_key).unwrap().pem()).unwrap();
        let certificate = CertificateParams::new(["localhost".to_owned()]).unwrap();
        let certificate = certificate.signed_by(&key, &Issuer::new(ca, ca_key));
        std::fs::write(path("localhost.pem"), certificate.unwrap().pem()).unwrap();
        // The file is there already, so its rights stay as they are.
        std::fs::write(path("localhost"), key.serialize_pem()).unwrap();

        // The relay's URL is part of the configuration, so its port must be known first.
        let listen = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .unwrap();
        let url: RelayUrl = format!("https://localhost:{}", listen.port())
            .parse()
            .unwrap();
        let allowed = |name: &str| AllowedAgent {
            key: load(name).public(),
            hostnames: vec![format!("{name}.example.com")],
        };
        let gateway = Gateway::start(GatewayConfig {
            listen,
            quic_listen: "127.0.0.1:0".parse().unwrap(),
            redirect_listen: None,
            secret_key_file: path("gateway"),
            status_socket: None,
            relay: Some(GatewayRelayConfig {
                url: url.clone(),
                certificate: CertificateConfig::Files(CertificateFiles {
                    cert_file: path("localhost.pem"),
                    key_file: path("localhost"),
                }),
                ca_file: Some(path("ca.pem")),
            }),
            join: None,
            limits: LimitsConfig::default(),
            transport: TransportSettings::default(),
            agents: vec![allowed("hostile"), allowed("other")],
        });
        let gateway = gateway.await.unwrap();
        let settings = TransportSettings::default();
        let ca_file = path("ca.pem");
        let agent = async |name: &str| {
            let (url, ca_file) = (&url, Some(&*ca_file));
            let endpoint =
                Endpoint::dialing_without_udp(load(name), Relay { url, ca_file }, &settings);
            endpoint.await.unwrap()
        };

        // It never says what it wants to serve, so each of these keeps its place for a while.
        let hostile = agent("hostile").await;
        let began = Instant::now();
        let connections =
            (0..=MAX_HANDSHAKES_PER_ADDRESS).map(|_| hostile.connect(gateway.id(), [], Some(&url)));
        let connections = futures_util::future::join_all(connections).await;
        let held: Vec<_> = connections.into_iter().flatten().collect();
        // On a machine that needs longer than that for so many, places are free again. Then this test shows
        // nothing, but it does not fail either.
        if began.elapsed() < AGENT_HANDSHAKE {
            assert_eq!(held.len(), MAX_HANDSHAKES_PER_ADDRESS);
        }
        let other = agent("other").await;
        let connected = other.connect(gateway.id(), [], Some(&url)).await;
        connected.expect("there is a place left for the other agent");

        drop(held);
        other.close().await;
        hostile.close().await;
        gateway.shutdown().await;
    }

    fn list(agents: &[(PeerKey, &[&str])]) -> anyhow::Result<AllowList> {
        let agents: Vec<_> = agents
            .iter()
            .map(|(key, names)| AllowedAgent {
                key: *key,
                hostnames: names.iter().map(|name| name.to_string()).collect(),
            })
            .collect();
        AllowList::new(&agents)
    }

    fn ask(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn connections_of_the_newest_run_take_turns() {
        // Run 1 is still there while run 2 has three connections, and has just reconnected once.
        let all = vec![(1, 'a'), (2, 'c'), (2, 'd'), (2, 'e'), (1, 'b')];
        let of_all = |turn| tried(&all, None, turn);
        assert_eq!(of_all(0), "edcba");
        assert_eq!(of_all(1), "dceba");
        assert_eq!(of_all(2), "cedba");
        assert_eq!(of_all(3), "edcba");
        assert_eq!(tried(&[], None, 1), "");
    }

    /// The names of the connections in their order, when one of the runs leaves.
    fn tried(all: &[(u64, char)], leaving: Option<u64>, turn: usize) -> String {
        let standing = |(run, name): &(u64, char)| Standing {
            run: *run,
            is_leaving: leaving == Some(*run),
            by_relay: name.is_uppercase(),
        };
        let order = order(all.to_vec(), standing, turn);
        order.into_iter().map(|(_, name)| name).collect()
    }

    #[test]
    fn a_run_that_leaves_comes_last() {
        let all = [(3, 'x'), (3, 'y'), (1, 'a'), (2, 'b'), (2, 'c')];
        assert_eq!(tried(&all, Some(3), 0), "cbayx");
        assert_eq!(tried(&all, Some(3), 1), "bcayx");
        assert_eq!(tried(&all, Some(1), 0), "yxcba");
        // The only one goes on, and its connections take turns.
        assert_eq!(tried(&all[..2], Some(3), 0), "yx");
        assert_eq!(tried(&all[..2], Some(3), 1), "xy");
    }

    /// The relay brings nothing to it as long as the newer one is there, also when that leaves.
    #[test]
    fn an_older_run_behind_the_relay_comes_after_one_that_leaves() {
        assert_eq!(tried(&[(1, 'A'), (2, 'B')], Some(2), 0), "BA");
        assert_eq!(tried(&[(1, 'a'), (2, 'B')], Some(2), 0), "aB");
        assert_eq!(tried(&[(1, 'A'), (2, 'b')], Some(1), 0), "bA");
        // This is an update: the older one leaves, and the newer one hears.
        assert_eq!(tried(&[(1, 'A'), (2, 'B')], Some(1), 0), "BA");
        assert_eq!(tried(&[(1, 'A'), (2, 'B')], None, 0), "BA");
    }

    #[test]
    fn only_a_newer_run_pushes_a_connection_aside() {
        let stay = |runs: &[u64]| -> Vec<_> { runs.iter().map(|run| (*run, false)).collect() };
        assert_eq!(to_push_aside(&stay(&[2, 1, 1]), 3), Some(1));
        assert_eq!(to_push_aside(&stay(&[2, 2]), 2), None);
        assert_eq!(to_push_aside(&stay(&[2, 3]), 1), None);
    }

    #[test]
    fn a_run_that_leaves_makes_room_first_also_for_an_older_one() {
        assert_eq!(
            to_push_aside(&[(1, false), (3, true), (2, true)], 4),
            Some(2)
        );
        assert_eq!(to_push_aside(&[(2, false), (3, true)], 2), Some(1));
        // It takes nothing from the others itself.
        assert_eq!(to_push_aside(&[(1, false), (3, true)], 3), None);
        assert_eq!(to_push_aside(&[(1, true), (3, true)], 3), None);
    }

    #[test]
    fn a_name_asked_for_twice_counts_once() {
        let key = SecretKey::generate().public();
        let list = list(&[(key, &["a.example"])]).unwrap();
        let answer = list.check(&key, ask(&["a.example", "a.example"]));
        assert_eq!(answer.accepted, ["a.example"]);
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

    #[test]
    fn a_name_belongs_to_one_key() {
        let (a, b) = (
            SecretKey::generate().public(),
            SecretKey::generate().public(),
        );
        assert!(list(&[(a, &["a.example"]), (b, &["a.example"])]).is_err());
        assert!(list(&[(a, &["a.example"]), (a, &["a.example", "b.example"])]).is_ok());
    }

    #[test]
    fn a_gateway_that_stops_still_knows_its_agents() {
        let key = SecretKey::generate().public();
        let mut agents = Agents::default();
        agents.allow(list(&[(key, &["a.example"])]).unwrap());
        agents.take();
        assert!(agents.allowed.knows(&key));
    }

    #[test]
    fn only_keys_with_other_rights_are_touched() {
        let [a, b, c, d] = [(); 4].map(|()| SecretKey::generate().public());
        let mut agents = Agents::default();
        let old: &[(_, &[&str])] = &[
            (a, &["a.example"]),
            (b, &["b.example"]),
            (c, &["c.example"]),
        ];
        agents.allow(list(old).unwrap());
        let new: &[(_, &[&str])] = &[
            (a, &["a.example"]),
            (b, &["b2.example"]),
            (d, &["c.example"]),
        ];
        let changed: HashSet<_> = agents.allow(list(new).unwrap()).into_iter().collect();
        assert_eq!(changed, HashSet::from([b, c, d]));
    }
}
