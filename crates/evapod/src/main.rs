//! The `evapod` command.

mod release;
mod share;
mod status;

use std::{
    ffi::OsString,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, ensure};
use clap::{Args, CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use evapod_core::{
    cloudflared::guard,
    config::{self, AgentConfig, Config, ConnectorConfig, GatewayConfig},
    connector::{Connector, Status, Stop},
    files,
    gateway::{self, Gateway},
    join, keys,
    limits::raise_open_files,
    proxy::MAX_REQUESTS,
    reload::{self, Reload},
    state::State,
    transport::{self, PeerKey},
};
use tokio::{signal, sync::watch};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

/// Often enough for somebody who gives a right back, and seldom enough for the log and the gateway.
const LONGEST_PAUSE: Duration = Duration::from_secs(5 * 60);
/// How long the end of the program waits for a slow disk. An agent can need 37 seconds before that: 30 for requests, 5
/// for its goodbye, and 2 for what still runs. The system kills a service after 45.
const WRITES: Duration = Duration::from_secs(5);

/// A tunnel with your own gateway (an early version, for trying).
#[derive(Parser)]
#[command(
    name = "evapod",
    version,
    propagate_version = true,
    max_term_width = 100
)]
#[command(after_help = "EVAPOD_LOG sets the log level, for example EVAPOD_LOG=debug.")]
struct Arguments {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// On the server: forward visitors to the agents that serve their host names
    ///
    /// SIGHUP makes it read the agents in its configuration again.
    Gateway(GatewayArguments),
    /// On your machine: set up an agent in a new folder
    Join {
        /// What `evapod gateway invite` printed, or - to be asked for it. Other users of this machine can see
        /// a command and its arguments
        code: String,
        /// Your web server, for example http://127.0.0.1:3000
        origin: String,
        /// The new folder for the key, the configuration and the certificates
        folder: PathBuf,
    },
    /// On your machine: serve the sites in the configuration
    ///
    /// SIGHUP makes it read the sites and their rules in its configuration again. When its standard input is a
    /// terminal, SIGHUP ends it.
    Run {
        /// When the gateway does not allow this agent any more, go on asking instead of ending: soon at first, then every five minutes. For services.
        /// It changes nothing for the engine cloudflare
        #[arg(long)]
        keep_trying: bool,
        config: PathBuf,
    },
    /// On your machine: show a local port to others until you press Ctrl-C
    ///
    /// It prints a link, and only those who have it can see the page. The next time the address is the same and
    /// the link is new, so an old one opens nothing.
    Share {
        /// A port on this machine, or a web server such as http://127.0.0.1:3000
        what: String,
        /// Needed the first time only: what `evapod gateway invite --share` printed, or - to be asked for it
        #[arg(long)]
        code: Option<String>,
        /// Where the address and its certificate are kept [default: .evapod/share in your home]
        #[arg(long)]
        folder: Option<PathBuf>,
        /// Let in everybody who has the address, without a link. Strangers find it within a second: every
        /// certificate is published, with the name in it
        #[arg(long)]
        public: bool,
        /// It ends by itself after this time
        #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u32).range(1..=168))]
        hours: u32,
    },
    /// On both: show how the running gateway or agent is doing
    ///
    /// Ends with an error when nothing answers or when something needs a person: no agent, a certificate that
    /// runs out, a name that leads elsewhere, a web server that does not answer.
    Status {
        /// For programs. What needs a person is in `problems`
        #[arg(long)]
        json: bool,
        /// Do not look where the names lead. For a machine that sees other addresses than visitors do
        #[arg(long)]
        no_dns: bool,
        /// This agent stands by while another one serves, so it has no certificate from an authority yet, and
        /// the names lead elsewhere
        #[arg(long)]
        standby: bool,
        config: PathBuf,
    },
    /// On both: say whether a configuration is valid
    ///
    /// It reads the file and the files that it names, changes nothing and asks nobody. So it cannot see whether the
    /// gateway allows the names, or whether an authority gives a certificate.
    Check { config: PathBuf },
    /// On both: create a secret key and print its public key
    Keygen { file: PathBuf },
    /// Ends `cloudflared` when evapod is gone. evapod starts this by itself
    #[command(name = guard::COMMAND, hide = true)]
    Guard {
        grace_ms: u64,
        program: OsString,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
    /// Check that an evapod you have downloaded is a release of ours
    ///
    /// It has to lie next to the files SHA256SUMS and SHA256SUMS.sig of the same release. This evapod knows
    /// the keys with which releases are signed.
    Verify {
        /// For example evapod-0.1.0-x86_64-unknown-linux-gnu.tar.gz
        file: PathBuf,
    },
    /// Print a script with which your shell completes evapod's commands
    Completions { shell: Shell },
}

#[derive(Args)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
struct GatewayArguments {
    #[command(subcommand)]
    command: Option<GatewayCommand>,
    /// Run the gateway with this configuration
    #[arg(required = true)]
    config: Option<PathBuf>,
}

#[derive(Subcommand)]
enum GatewayCommand {
    /// Print a code with which one agent can join
    ///
    /// The code works once and for ten minutes.
    Invite {
        config: PathBuf,
        /// What the agent may serve
        #[arg(required_unless_present = "share")]
        hostnames: Vec<String>,
        /// For `evapod share`: make a random name below the share_domain in the configuration
        #[arg(long, conflicts_with = "hostnames")]
        share: bool,
    },
    /// Show who may serve what
    Agents { config: PathBuf },
    /// Take the rights of an agent that joined
    Revoke {
        config: PathBuf,
        /// A host name or the key of an agent
        name_or_key: String,
    },
}

fn main() -> anyhow::Result<()> {
    let Arguments { command } = Arguments::parse();
    let usual = match command {
        // It says itself how it is doing.
        Command::Share { .. } => &format!("error,{}", transport::HARMLESS_ERRORS),
        _ => "warn,evapod=info,evapod_core=info,cloudflared=info",
    };
    let no_color = std::env::var_os("NO_COLOR");
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_env("EVAPOD_LOG").unwrap_or_else(|_| EnvFilter::new(usual)),
        )
        .with_writer(io::stderr)
        // Codes for colours make a log in a file hard to read and to search.
        .with_ansi(io::stderr().is_terminal() && no_color.is_none_or(|value| value.is_empty()))
        .init();

    match command {
        Command::Gateway(GatewayArguments { command, config }) => match (command, config) {
            (Some(command), _) => change_gateway(command)?,
            (None, Some(config)) => {
                let result = runtime()?.block_on(gateway(&config));
                wait_for_writes();
                result?;
            }
            (None, None) => unreachable!("clap asks for one of them"),
        },
        Command::Join {
            code,
            origin,
            folder,
        } => runtime()?.block_on(join(&typed(code)?, &origin, &folder))?,
        Command::Run {
            keep_trying,
            config,
        } => {
            finish(run(&config, keep_trying))?;
        }
        Command::Share {
            what,
            code,
            folder,
            public,
            hours,
        } => {
            let code = code.map(typed).transpose()?;
            finish(share::share(&what, code.as_deref(), folder, public, hours))?;
        }
        Command::Status {
            json,
            no_dns,
            standby,
            config,
        } => {
            let expected = status::Expected { no_dns, standby };
            finish(status::show(&config, json, expected))?;
        }
        Command::Check { config } => {
            let file = config.clone();
            runtime()?.block_on(reload::aside(move |_| check(&file)))?;
            writeln!(io::stdout(), "{} is valid", config.display()).or_else(stdout_error)?;
        }
        Command::Keygen { file } => println!("{}", keys::create(&file)?),
        Command::Guard {
            grace_ms,
            program,
            args,
        } => {
            let grace = Duration::from_millis(grace_ms);
            let runtime = runtime()?;
            let code = runtime.block_on(guard::guard(program, args, grace))?;
            // Dropping the runtime would wait for standard input, which does not end while evapod lives.
            std::process::exit(code);
        }
        Command::Verify { file } => println!("{}", release::verify(&file)?),
        Command::Completions { shell } => {
            // Some shells' generators panic if a write fails.
            let mut script = Vec::new();
            clap_complete::generate(shell, &mut Arguments::command(), "evapod", &mut script);
            io::stdout().write_all(&script).or_else(stdout_error)?;
        }
    }
    Ok(())
}

fn check(file: &Path) -> anyhow::Result<()> {
    let checked = match config::load_either(file)? {
        Config::Gateway(config) => gateway::check(&config),
        Config::Agent(config) => reload::check(&config.connector),
    };
    checked.with_context(|| format!("{} is not valid", file.display()))
}

fn stdout_error(error: io::Error) -> anyhow::Result<()> {
    if error.kind() == io::ErrorKind::BrokenPipe {
        return Ok(());
    }
    Err(error.into())
}

fn change_gateway(command: GatewayCommand) -> anyhow::Result<()> {
    match command {
        GatewayCommand::Invite {
            config,
            hostnames,
            share,
        } => {
            let config = config::load(&config)?;
            let code = match share {
                true => join::invite_to_share(&config)?,
                false => join::invite(&config, hostnames)?,
            };
            println!("{code}");
            eprintln!("For {}.", code.hostnames().join(", "));
            eprintln!("The code works once and for ten minutes. Until then it is a secret.");
            if share {
                eprintln!("Use it with: evapod share <port> --code <code>");
            }
        }
        GatewayCommand::Agents { config } => agents(&config::load(&config)?)?,
        GatewayCommand::Revoke {
            config,
            name_or_key,
        } => {
            let name_or_key = name_or_key.to_ascii_lowercase();
            match config::load(&config) {
                Ok(config) => revoke(&config, &name_or_key)?,
                Err(error) => {
                    return Err(error.context(revoke_all_the_same(&config, &name_or_key)?));
                }
            }
        }
    }
    Ok(())
}

fn state(config: &GatewayConfig) -> anyhow::Result<Option<State>> {
    let join = config.join.as_ref();
    join.map(|join| State::open(&join.state_dir)).transpose()
}

fn agents(config: &GatewayConfig) -> anyhow::Result<()> {
    let mut out = io::stdout().lock();
    let mut show = |key: &PeerKey, hostnames: &[String], how: &str| {
        writeln!(out, "{key}  {how:<13}  {}", hostnames.join(" "))
    };
    for agent in &config.agents {
        if let Err(error) = show(&agent.key, &agent.hostnames, "configuration") {
            return stdout_error(error);
        }
    }
    let Some(state) = state(config)? else {
        return Ok(());
    };
    let loaded = state.load()?;
    for agent in &loaded.agents {
        if let Err(error) = show(&agent.key, &agent.hostnames, "joined") {
            return stdout_error(error);
        }
    }
    for (key, invitation) in state.invitations()? {
        if let Err(error) = show(&key, &invitation.hostnames, "invited") {
            return stdout_error(error);
        }
    }
    for problem in loaded.problems {
        error!(problem, "an agent that joined has no rights now");
    }
    Ok(())
}

fn revoke(config: &GatewayConfig, name_or_key: &str) -> anyhow::Result<()> {
    let state = state(config)?;
    let revoked = state.map(|state| state.revoke(name_or_key)).transpose()?;
    let revoked = revoked.unwrap_or_default();
    for key in &revoked {
        println!("revoked {key}");
    }
    let mut configured = config.agents.iter();
    ensure!(
        !configured.any(|agent| agent.key.to_string() == name_or_key
            || agent.hostnames.iter().any(|name| name == name_or_key)),
        "the configuration file gives rights to {name_or_key}; remove them there and send SIGHUP"
    );
    ensure!(!revoked.is_empty(), "nobody has rights for {name_or_key}");
    Ok(())
}

/// A right that has to go cannot wait until somebody has found the mistake in the file. Says what was done and what is
/// left to do.
fn revoke_all_the_same(file: &Path, name_or_key: &str) -> anyhow::Result<String> {
    // Without a new folder: what is left of the file may name a wrong one.
    let dir = config::remains(file).state_dir;
    let is_missing = |dir: &PathBuf| {
        let found = std::fs::metadata(dir.join("agents"));
        found.is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    };
    let Some(dir) = dir.filter(|dir| !is_missing(dir)) else {
        return Ok(format!(
            "nobody has lost a right, because evapod cannot see from {} where the rights are. Correct it and try \
             again. If that cannot wait, stop the gateway: then nobody is served",
            file.display()
        ));
    };
    let revoked = State::open(&dir)?.revoke(name_or_key)?;
    for key in &revoked {
        println!("revoked {key}");
    }
    let joined = match revoked.is_empty() {
        true => format!(
            "nobody who joined has rights for {name_or_key} in {}",
            dir.display()
        ),
        false => format!("the rights in {} are taken", dir.display()),
    };
    Ok(format!(
        "{joined}, but {} has a mistake, so evapod cannot see whether it gives rights to {name_or_key} as well. Look for \
         that under [[agent]], and correct the file before you send SIGHUP",
        file.display()
    ))
}

/// The code itself, or for `-` what somebody types or pipes in.
fn typed(code: String) -> anyhow::Result<String> {
    if code != "-" {
        return Ok(code);
    }
    let input = std::io::stdin();
    if input.is_terminal() {
        eprint!("The code: ");
    }
    let mut code = String::new();
    input.read_line(&mut code).context("cannot read the code")?;
    Ok(code.trim().into())
}

async fn join(code: &str, origin: &str, folder: &Path) -> anyhow::Result<()> {
    let hostnames = join::set_up(code, origin, folder, None).await?;
    let file = folder.join("agent.toml");
    println!("Joined. This agent may serve {}.", hostnames.join(", "));
    println!("The configuration is in {}. Start it with:", file.display());
    println!("  evapod run {}", file.display());
    println!("And see how it is doing with:");
    println!("  evapod status {}", file.display());
    Ok(())
}

/// Runs `work` to its end. What it leaves behind gets a moment to stop and no more: the system can take 20 seconds
/// for a name when no DNS server answers, and dropping the runtime would wait for that. Only what
/// [`files::Writing`] counts gets longer, so this is not for the commands that store rights and invitations.
fn finish<T>(work: impl Future<Output = anyhow::Result<T>>) -> anyhow::Result<T> {
    let runtime = runtime()?;
    let result = runtime.block_on(work);
    runtime.shutdown_timeout(Duration::from_secs(2));
    wait_for_writes();
    result
}

/// A certificate or the right of an agent that joins may be on its way to a slow disk.
fn wait_for_writes() {
    if !files::wait_for_writes(WRITES) {
        error!("the disk does not answer, so a file that was being written may be lost");
    }
}

fn runtime() -> anyhow::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("cannot start the runtime")
}

async fn gateway(file: &Path) -> anyhow::Result<()> {
    let config: GatewayConfig = config::load(file)?;
    ask_for_files(config.limits.max_visitors);
    let mut signals = Signals::new()?;
    let gateway = Gateway::start(config).await?;
    tokio::select! {
        result = signals.next() => result?,
        result = reload_on_signal(file, &gateway) => result?,
    }
    gateway.shutdown().await;
    Ok(())
}

/// Reads the list of agents again at every SIGHUP. Returns only for an error.
async fn reload_on_signal(file: &Path, gateway: &Gateway) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let mut hangup = signal::unix::signal(signal::unix::SignalKind::hangup())?;
        while hangup.recv().await.is_some() {
            let file = file.to_owned();
            let config = reload::aside(move |_| config::load::<GatewayConfig>(&file)).await;
            let changed = match config {
                Ok(config) => gateway.allow(&config.agents).await,
                Err(error) => Err(error),
            };
            match changed {
                Ok(()) => info!("read the list of agents again; everything else needs a restart"),
                Err(error) => error!(
                    error = format!("{error:#}"),
                    "the configuration was not taken, so nothing has changed"
                ),
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (file, gateway);
    std::future::pending().await
}

/// `needed` is how many connections there can be at once.
fn ask_for_files(needed: usize) {
    if let Some(files) = raise_open_files(needed) {
        warn!(
            files,
            needed,
            "the system lets this program open too few files for all its connections, so visitors can be \
             refused earlier; raise the limit (ulimit -n, or LimitNOFILE in systemd)"
        );
    }
}

/// Runs the connector until a signal comes and what is under way is finished, or until it gives up. A second
/// signal is for somebody who does not want to wait.
async fn run(file: &Path, keep_trying: bool) -> anyhow::Result<()> {
    let mut config: AgentConfig = config::load(file)?;
    if keep_trying && let ConnectorConfig::Evapod(config) = &mut config.connector {
        config.keep_trying = Some(LONGEST_PAUSE);
    }
    let again = file.to_owned();
    let reload = Reload::new(move || Ok(config::load::<AgentConfig>(&again)?.connector));
    // A terminal that closes sends SIGHUP to end what runs in it.
    if !io::stdin().is_terminal() {
        ask_on_signal(&reload)?;
    }
    let stop = Stop::default();
    let mut signals = Signals::new()?;
    let asked = async {
        signals.next().await?;
        stop.gently();
        signals.next().await?;
        stop.at_once();
        anyhow::Ok(())
    };
    run_until(config, &stop, reload, asked).await
}

/// Asks for a reload at every SIGHUP.
fn ask_on_signal(reload: &Reload) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let mut hangup = signal::unix::signal(signal::unix::SignalKind::hangup())?;
        let reload = reload.clone();
        tokio::spawn(async move {
            while hangup.recv().await.is_some() {
                reload.ask();
            }
        });
    }
    #[cfg(not(unix))]
    let _ = reload;
    Ok(())
}

/// Runs the connector until it ends. `meanwhile` goes on next to it and can tell it to `stop`.
async fn run_until(
    config: AgentConfig,
    stop: &Stop,
    reload: Reload,
    meanwhile: impl Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<()> {
    // With `cloudflared`, each request also has a connection from there.
    ask_for_files(2 * MAX_REQUESTS);
    let (status, mut changes) = watch::channel(Status::Connecting);
    let connector = Connector::from(config.connector).run(status, stop.clone(), reload);
    tokio::spawn(async move {
        while changes.changed().await.is_ok() {
            info!(status = ?*changes.borrow_and_update(), "connector");
        }
    });
    tokio::pin!(connector);
    tokio::select! {
        result = &mut connector => return result,
        result = meanwhile => result?,
    }
    connector.await
}

/// The signals that ask to stop. As long as this is there, none is missed.
struct Signals {
    #[cfg(unix)]
    terminate: signal::unix::Signal,
    #[cfg(unix)]
    interrupt: signal::unix::Signal,
}

impl Signals {
    fn new() -> anyhow::Result<Self> {
        Ok(Self {
            #[cfg(unix)]
            terminate: signal::unix::signal(signal::unix::SignalKind::terminate())?,
            #[cfg(unix)]
            interrupt: signal::unix::signal(signal::unix::SignalKind::interrupt())?,
        })
    }

    async fn next(&mut self) -> anyhow::Result<()> {
        #[cfg(unix)]
        tokio::select! {
            _ = self.terminate.recv() => {}
            _ = self.interrupt.recv() => {}
        }
        #[cfg(not(unix))]
        signal::ctrl_c().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_program_ends_although_the_system_still_looks_for_a_name() {
        let (go_on, waits) = std::sync::mpsc::channel::<()>();
        let start = std::time::Instant::now();
        let ended = finish(async {
            tokio::task::spawn_blocking(move || waits.recv_timeout(Duration::from_secs(20)));
            // It has to run already, because one that waits is just dropped.
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok(())
        });
        ended.unwrap();
        assert!(start.elapsed() < Duration::from_secs(10));
        drop(go_on);
    }

    /// Nobody waits for the work itself, as when a gateway or an agent is stopped.
    #[test]
    fn the_program_does_not_end_before_a_file_is_written() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("right");
        let slow = file.clone();
        let (go_on, waits) = std::sync::mpsc::channel::<()>();
        let ended = finish(async move {
            let writing = files::Writing::begin();
            let work = files::aside(move |_| {
                let _writing = writing;
                waits.recv().unwrap();
                std::thread::sleep(Duration::from_millis(500));
                files::write_private(&slow, b"written").unwrap();
            });
            let nobody_waits = tokio::time::timeout(Duration::from_millis(100), work).await;
            assert!(nobody_waits.is_err());
            go_on.send(())?;
            Ok(())
        });
        ended.unwrap();
        assert!(file.exists());
    }
}
