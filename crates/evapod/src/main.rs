//! The `evapod` command.

mod status;

use std::path::{Path, PathBuf};

use anyhow::{Context, bail, ensure};
use evapod_core::{
    config::{self, AgentConfig, GatewayConfig},
    connector::{Connector, Status},
    gateway::Gateway,
    join, keys,
    state::State,
    transport::PeerKey,
};
use tokio::{signal, sync::watch};
use tokio_util::sync::CancellationToken;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

const USAGE: &str = "\
evapod: a tunnel with your own gateway (early development, not for use)

On the server:
  evapod gateway <config>                     forward visitors to the agents that serve their host
                                              names; SIGHUP makes it read its list of agents again
  evapod gateway invite <config> <host>...    print a code with which one agent can join; it works
                                              once and for ten minutes
  evapod gateway agents <config>              show who may serve what
  evapod gateway revoke <config> <host|key>   take the rights of an agent that joined

On your machine:
  evapod join <code> <origin> <folder>        set up an agent in a new folder; the origin is your web
                                              server, for example http://127.0.0.1:3000
  evapod run <config>                         serve the sites in the configuration

On both:
  evapod status [--json] <config>             show how the running gateway or agent is doing; ends
                                              with an error when the agent is not connected
  evapod keygen <file>                        create a secret key and print its public key
  evapod help                                 show this
  evapod version                              show the version

EVAPOD_LOG sets the log level, for example EVAPOD_LOG=debug.";

fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_env("EVAPOD_LOG")
        .unwrap_or_else(|_| EnvFilter::new("warn,evapod=info,evapod_core=info,cloudflared=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    // File names may be anything, all else must be text.
    let words: Vec<_> = arguments.iter().map(|word| word.to_str()).collect();
    let file = |index: usize| PathBuf::from(&arguments[index]);
    match words.as_slice() {
        [Some("help" | "--help" | "-h")] | [.., Some("--help" | "-h")] => println!("{USAGE}"),
        [Some("version" | "--version" | "-V")] => println!("evapod {}", env!("CARGO_PKG_VERSION")),
        [Some("keygen"), _] => println!("{}", keys::create(&file(1))?),
        [Some("gateway"), Some("invite"), _, hostnames @ ..] => {
            let hostnames = hostnames.iter().map(|name| name.map(Into::into));
            let hostnames = hostnames.collect::<Option<_>>().context(USAGE)?;
            println!("{}", join::invite(&config::load(&file(2))?, hostnames)?);
            eprintln!("The code works once and for ten minutes. Until then it is a secret.");
        }
        [Some("gateway"), Some("agents"), _] => agents(&config::load(&file(2))?)?,
        [Some("gateway"), Some("revoke"), _, Some(name_or_key)] => {
            revoke(&config::load(&file(2))?, name_or_key)?;
        }
        [Some("gateway"), _] => runtime()?.block_on(gateway(&file(1)))?,
        [Some("join"), Some(code), Some(origin), _] => {
            runtime()?.block_on(join(code, origin, &file(3)))?;
        }
        [Some("status"), _] => runtime()?.block_on(status::show(&file(1), false))?,
        [Some("status"), Some("--json"), _] => {
            runtime()?.block_on(status::show(&file(2), true))?;
        }
        [Some("run"), _] => runtime()?.block_on(run(&file(1)))?,
        _ => bail!("{USAGE}"),
    }
    Ok(())
}

fn state(config: &GatewayConfig) -> anyhow::Result<Option<State>> {
    let join = config.join.as_ref();
    join.map(|join| State::open(&join.state_dir)).transpose()
}

fn agents(config: &GatewayConfig) -> anyhow::Result<()> {
    let show = |key: &PeerKey, hostnames: &[String], how: &str| {
        println!("{key}  {how:<13}  {}", hostnames.join(" "));
    };
    for agent in &config.agents {
        show(&agent.key, &agent.hostnames, "configuration");
    }
    let Some(state) = state(config)? else {
        return Ok(());
    };
    let loaded = state.load()?;
    for agent in &loaded.agents {
        show(&agent.key, &agent.hostnames, "joined");
    }
    for (key, invitation) in state.invitations()? {
        show(&key, &invitation.hostnames, "invited");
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

fn runtime() -> anyhow::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("cannot start the runtime")
}

async fn gateway(file: &Path) -> anyhow::Result<()> {
    let config: GatewayConfig = config::load(file)?;
    let gateway = Gateway::start(config).await?;
    tokio::select! {
        result = stop_signal() => result?,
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
            let config = config::load::<GatewayConfig>(file);
            match config.and_then(|config| gateway.allow(&config.agents)) {
                Ok(()) => info!("read the list of agents again; everything else needs a restart"),
                Err(error) => error!(
                    error = format!("{error:#}"),
                    "the configuration is not valid, so nothing has changed"
                ),
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (file, gateway);
    std::future::pending().await
}

async fn run(file: &Path) -> anyhow::Result<()> {
    let config: AgentConfig = config::load(file)?;
    let (status, mut changes) = watch::channel(Status::Connecting);
    let stop = CancellationToken::new();
    let connector = Connector::from(config.connector).run(status, stop.clone());
    tokio::spawn(async move {
        while changes.changed().await.is_ok() {
            info!(status = ?*changes.borrow_and_update(), "connector");
        }
    });
    tokio::pin!(connector);
    tokio::select! {
        result = &mut connector => return result,
        result = stop_signal() => result?,
    }
    stop.cancel();
    connector.await
}

async fn stop_signal() -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = signal::ctrl_c() => result?,
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    signal::ctrl_c().await?;
    Ok(())
}
