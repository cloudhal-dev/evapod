//! The way out through Cloudflare. It runs `cloudflared` as a child process, keeps it running, and
//! serves the visitors that it brings with the same rules as those of a gateway.
//!
//! What it cannot do is change anything at Cloudflare: the tunnel, its token and its list of names are
//! made there by a person.

pub mod guard;
pub mod reach;
mod version;

use std::{
    collections::HashMap,
    ffi::OsStr,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, ensure};
use serde::Deserialize;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    sync::watch,
    task::{JoinHandle, JoinSet},
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use self::reach::{Check, Reach};
use crate::{
    bandwidth::Bandwidth,
    config::CloudflareConfig,
    connector::Status,
    inflow::{self, ORIGIN_BUFFER},
    keys,
    limits::{self, WaitingRoom},
    proxy::{Proxy, Site},
    state::now,
    status::{self, CloudflareReport, CloudflareSite, Health, Report},
};

/// Connections from `cloudflared` at the same time. It has one for each request under way.
const MAX_CONNECTIONS: usize = 4_096;

#[derive(Debug, Clone, Copy)]
pub struct Timing {
    pub first_retry: Duration,
    pub longest_retry: Duration,
    /// A run this long counts as good and resets the retry pause.
    pub stable: Duration,
    /// How long the child may take to stop before it is killed.
    pub grace: Duration,
    /// Between two looks at whether it is connected.
    pub look: Duration,
    /// Until the next check of the sites, when all of them are reached and when not.
    pub check_again: Duration,
    pub check_soon: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            first_retry: Duration::from_secs(1),
            longest_retry: Duration::from_secs(60),
            stable: Duration::from_secs(60),
            // cloudflared itself waits up to 30 seconds for requests under way.
            grace: Duration::from_secs(35),
            look: Duration::from_secs(1),
            check_again: Duration::from_secs(10 * 60),
            check_soon: Duration::from_secs(60),
        }
    }
}

/// This program, to be started as a [`guard`].
pub fn this_program() -> anyhow::Result<PathBuf> {
    // An update replaces the file, and then its path leads nowhere. This still leads to the old one.
    let running = Path::new("/proc/self/exe");
    match running.exists() {
        true => Ok(running.into()),
        false => std::env::current_exe().context("cannot find this program"),
    }
}

/// A child gets only what it needs of our environment.
fn command(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .envs(std::env::vars_os().filter(|(name, _)| {
            ["PATH", "HOME", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR"]
                .iter()
                .any(|kept| name == kept)
        }));
    command
}

/// The guard with `cloudflared` below it. The token's path goes into the environment and the token itself
/// nowhere: arguments are visible to every user of the machine.
fn start(
    config: &CloudflareConfig,
    guard: &Path,
    metrics: SocketAddr,
    grace: Duration,
) -> anyhow::Result<Child> {
    let mut command = command(guard);
    command
        .arg(guard::COMMAND)
        .arg(grace.as_millis().to_string())
        .arg(&config.binary)
        // Without this it would read a configuration that the person has for something else, and could
        // even run the tunnel that is named there.
        .args(["tunnel", "--config", "/dev/null", "--no-autoupdate", "run"])
        .env("TUNNEL_TOKEN_FILE", &config.token_file)
        .env("TUNNEL_METRICS", metrics.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Ctrl-C in a terminal goes to the whole group. `cloudflared` must hear it from us only.
    #[cfg(unix)]
    command.process_group(0);
    command
        .spawn()
        .with_context(|| format!("cannot start {}", guard.display()))
}

struct Engine {
    config: CloudflareConfig,
    guard: PathBuf,
    timing: Timing,
    status: watch::Sender<Status>,
    report: Mutex<CloudflareReport>,
    proxy: Proxy,
    sites: HashMap<String, Arc<Site>>,
    room: Arc<WaitingRoom>,
    bandwidth: Bandwidth,
    check: Check,
}

/// Runs the child until `stop` and starts it again when it ends. `guard` is a program that knows
/// [`guard::COMMAND`].
pub async fn run(
    config: CloudflareConfig,
    guard: PathBuf,
    timing: Timing,
    status: watch::Sender<Status>,
    stop: CancellationToken,
) -> anyhow::Result<()> {
    ensure!(!config.sites.is_empty(), "the configuration names no site");
    ensure!(
        config.listen.ip().is_loopback(),
        "cloudflared is on this machine, so `listen` must be an address that only this machine reaches, \
         such as 127.0.0.1:2001"
    );
    let mut sites = HashMap::new();
    for site in &config.sites {
        let site = Site::new(&site.hostname, &site.rules)?;
        let previous = sites.insert(site.hostname.clone(), Arc::new(site));
        ensure!(previous.is_none(), "a site is configured twice");
    }
    let version = version::check(&config).await?;
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("cannot listen on {} for cloudflared", config.listen))?;
    let service = format!("http://{}", listener.local_addr()?);
    let mut names: Vec<_> = sites.keys().cloned().collect();
    names.sort();
    info!(
        %version, sites = names.join(", "), service,
        "in the settings of the tunnel at Cloudflare, each site needs an entry with this service"
    );
    let waiting_bytes = config.waiting_bytes;
    let waiting_bytes = waiting_bytes.unwrap_or_else(limits::default_waiting_bytes);
    let engine = Engine {
        report: Mutex::new(CloudflareReport {
            health: Health {
                state: Status::Connecting,
                since: now(),
                problem: None,
            },
            version: version.to_string(),
            starts: 0,
            connections: 0,
            service,
            sites: names
                .into_iter()
                .map(|hostname| CloudflareSite {
                    hostname,
                    reach: Reach::Unknown,
                })
                .collect(),
            requests: 0,
        }),
        proxy: Proxy::default(),
        sites,
        room: WaitingRoom::new(waiting_bytes.max(inflow::least_room(0))),
        bandwidth: Bandwidth::new(&config.bandwidth),
        check: Check::new(&config)?,
        config,
        guard,
        timing,
        status,
    };
    let socket = status::socket(
        engine.config.status_socket.as_deref(),
        &engine.config.token_file,
    );
    let engine = Arc::new(engine);
    tokio::select! {
        result = engine.supervise(stop) => result,
        () = status::serve(socket, || Report::Cloudflare(engine.tell())) => unreachable!("it never ends"),
        () = engine.clone().accept(listener) => unreachable!("it never ends"),
        () = engine.check_sites() => unreachable!("it never ends"),
    }
}

impl Engine {
    /// For `evapod status`.
    fn tell(&self) -> CloudflareReport {
        let mut report = self.report.lock().expect("no panic while held").clone();
        report.requests = self.proxy.visitors().since_start;
        report
    }

    fn set(&self, state: Status, change: impl FnOnce(&mut CloudflareReport)) {
        let mut report = self.report.lock().expect("no panic while held");
        if (report.health.state == Status::Connected) != (state == Status::Connected) {
            report.health.since = now();
        }
        report.health.state = state;
        change(&mut report);
        self.status.send_if_modified(|status| {
            let is_new = *status != state;
            *status = state;
            is_new
        });
    }

    async fn supervise(&self, stop: CancellationToken) -> anyhow::Result<()> {
        let mut retry = self.timing.first_retry;
        loop {
            self.set(Status::Connecting, |_| {});
            keys::require_private(&self.config.token_file)?;
            let token = std::fs::read(&self.config.token_file)?;
            ensure!(
                !token.trim_ascii().is_empty(),
                "{} is empty",
                self.config.token_file.display()
            );
            let metrics = free_port()?;
            let mut child = start(&self.config, &self.guard, metrics, self.timing.grace)?;
            // As long as this is open, the guard knows that we are here. `wait` would close it.
            let here = child.stdin.take();
            let started = Instant::now();
            info!("started cloudflared");
            self.set(Status::Connecting, |report| report.starts += 1);
            let last_error = Arc::new(Mutex::new(None));
            let logs = [
                log_lines(child.stdout.take(), last_error.clone()),
                log_lines(child.stderr.take(), last_error.clone()),
            ];

            let ended = tokio::select! {
                ended = child.wait() => ended?,
                () = self.look(metrics, &last_error) => unreachable!("it never ends"),
                () = stop.cancelled() => {
                    drop(here);
                    return self.end(child).await;
                }
            };
            // Its last words are the reason, and they may still be on their way.
            for log in logs {
                let _ = timeout(Duration::from_secs(1), log).await;
            }
            warn!(status = %ended, "cloudflared ended");

            if started.elapsed() >= self.timing.stable {
                retry = self.timing.first_retry;
            }
            let said = last_error.lock().expect("no panic while held").take();
            self.set(Status::Waiting, |report| {
                report.connections = 0;
                report.health.problem = Some(match said {
                    Some(said) => format!("cloudflared ended ({ended}): {said}"),
                    None => format!("cloudflared ended: {ended}"),
                });
            });
            tokio::select! {
                () = sleep(retry) => {}
                () = stop.cancelled() => return Ok(()),
            }
            retry = (retry * 2).min(self.timing.longest_retry);
        }
    }

    /// Lets the child finish what it is doing after the guard has lost us. Meanwhile the sites are still
    /// served.
    async fn end(&self, mut child: Child) -> anyhow::Result<()> {
        let patience = self.timing.grace + Duration::from_secs(5);
        if timeout(patience, child.wait()).await.is_err() {
            child.kill().await?;
        }
        Ok(())
    }

    /// Asks again and again how many connections to Cloudflare there are.
    async fn look(&self, metrics: SocketAddr, last_error: &Mutex<Option<String>>) {
        let mut before = 0;
        loop {
            let connections = ready(metrics).await.unwrap_or(0);
            if connections > 0 {
                *last_error.lock().expect("no panic while held") = None;
            }
            let said = last_error.lock().expect("no panic while held").clone();
            let state = match (connections, before) {
                (0, 0) => Status::Connecting,
                (0, _) => Status::Waiting,
                _ => Status::Connected,
            };
            // Once it was connected, the loss of the connection is worth its own state.
            before = before.max(connections);
            self.set(state, |report| {
                report.connections = connections;
                if state == Status::Connected {
                    report.health.problem = None;
                } else if said.is_some() {
                    report.health.problem = said;
                }
            });
            sleep(self.timing.look).await;
        }
    }

    async fn accept(self: Arc<Self>, listener: TcpListener) {
        let mut connections = JoinSet::new();
        loop {
            let accepted = tokio::select! {
                accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => accepted,
                Some(_) = connections.join_next() => continue,
            };
            match accepted {
                Ok((stream, _)) => {
                    let engine = self.clone();
                    connections.spawn(async move {
                        if let Err(error) = engine.serve(stream).await {
                            debug!(error = format!("{error:#}"), "a connection ended early");
                        }
                    });
                }
                Err(error) => {
                    // Usually out of file descriptors; accepting again at once would spin.
                    warn!(%error, "cannot accept a connection of cloudflared");
                    sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    async fn serve(&self, stream: TcpStream) -> anyhow::Result<()> {
        stream.set_nodelay(true)?;
        // The kernel's share of what waits, see `inflow`.
        let socket = socket2::SockRef::from(&stream);
        socket.set_recv_buffer_size(ORIGIN_BUFFER as usize)?;
        socket.set_send_buffer_size(ORIGIN_BUFFER as usize)?;
        let io = self.bandwidth.limit(stream);
        let own = |request: &_| self.check.answer(request);
        self.proxy
            .serve_cloudflared(io, &self.sites, &self.room, own)
            .await
    }

    /// Looks whether visitors arrive, as long as `cloudflared` is connected.
    async fn check_sites(&self) {
        let mut status = self.status.subscribe();
        loop {
            if status
                .wait_for(|status| *status == Status::Connected)
                .await
                .is_err()
            {
                // The sender is ours, so this does not happen.
                return std::future::pending().await;
            }
            let mut all_good = true;
            for (number, site) in self.tell().sites.into_iter().enumerate() {
                let reach = self.check.ask(&site.hostname).await;
                all_good &= reach == Reach::Here;
                if reach != site.reach {
                    match &reach {
                        Reach::No(why) => {
                            warn!(site = site.hostname, why, "visitors do not arrive here");
                        }
                        _ => info!(site = site.hostname, "visitors arrive here"),
                    }
                }
                let mut report = self.report.lock().expect("no panic while held");
                report.sites[number].reach = reach;
            }
            sleep(match all_good {
                true => self.timing.check_again,
                false => self.timing.check_soon,
            })
            .await;
        }
    }
}

/// A port for the child's own status page. Should somebody take it first, the child ends and gets another.
fn free_port() -> anyhow::Result<SocketAddr> {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    Ok(listener.local_addr()?)
}

/// How many connections to Cloudflare the child has. `None` when it does not answer.
async fn ready(metrics: SocketAddr) -> Option<u32> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Ready {
        ready_connections: u32,
    }
    let ask = async {
        let mut stream = TcpStream::connect(metrics).await.ok()?;
        let request = format!("GET /ready HTTP/1.0\r\nHost: {metrics}\r\n\r\n");
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut answer = String::new();
        stream.take(4096).read_to_string(&mut answer).await.ok()?;
        let (_, body) = answer.split_once("\r\n\r\n")?;
        let ready: Ready = serde_json::from_str(body).ok()?;
        Some(ready.ready_connections)
    };
    timeout(Duration::from_secs(2), ask).await.ok()?
}

/// Passes the child's log on and keeps what it said about the last error.
fn log_lines(
    output: Option<impl AsyncRead + Unpin + Send + 'static>,
    last_error: Arc<Mutex<Option<String>>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Some(output) = output else { return };
        let mut lines = BufReader::new(output).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if line.contains("/dev/null") {
                // It complains that the configuration is empty, which is what we want.
                continue;
            }
            info!(target: "cloudflared", "{line}");
            if let Some(error) = error_in(&line) {
                *last_error.lock().expect("no panic while held") = Some(error.into());
            }
        }
    })
}

/// What a line of the child's log says about a failure. Before it gives up, it says why without the time
/// in front.
fn error_in(line: &str) -> Option<&str> {
    let error = match line.split_once(" ERR ") {
        Some((_, error)) => error,
        None if line.starts_with(|first: char| first.is_ascii_digit()) => return None,
        None => line,
    };
    // Advice follows, partly in indented lines.
    let is_advice = ["  ", "Please try", "See '"]
        .iter()
        .any(|start| error.starts_with(start));
    (!is_advice && !error.trim().is_empty()).then(|| error.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reason_is_found_in_the_log() {
        // As cloudflared 2025.9.1 writes them.
        for (line, reason) in [
            (
                "Provided Tunnel token is not valid.",
                Some("Provided Tunnel token is not valid."),
            ),
            ("See 'cloudflared tunnel run --help'.", None),
            ("2026-12-29T08:19:14Z INF Tunnel server stopped", None),
            (
                "2026-12-29T08:19:14Z ERR Initiating shutdown error=\"no\"",
                Some("Initiating shutdown error=\"no\""),
            ),
            (
                "2026-12-29T08:19:14Z ERR   1. ensure that argotunnel.com is",
                None,
            ),
            (
                "2026-12-29T08:19:14Z ERR Please try the following things",
                None,
            ),
            ("", None),
        ] {
            assert_eq!(error_in(line), reason, "{line}");
        }
    }
}
