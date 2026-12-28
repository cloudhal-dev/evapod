//! The `evapod` command.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use evapod_core::{
    config::{self, AgentConfig, GatewayConfig},
    connector::{Connector, Status},
    gateway::Gateway,
    keys,
};
use tokio::{signal, sync::watch};
use tokio_util::sync::CancellationToken;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

const USAGE: &str = "\
evapod: a tunnel with your own gateway (spike, not for use)

  evapod keygen <file>     create a secret key and print its public key
  evapod gateway <config>  forward visitors to the agents that serve their host names;
                           SIGHUP makes it read the list of agents again
  evapod run <config>      serve the sites in the configuration

EVAPOD_LOG sets the log level, for example EVAPOD_LOG=debug.";

fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_env("EVAPOD_LOG")
        .unwrap_or_else(|_| EnvFilter::new("warn,evapod=info,evapod_core=info,cloudflared=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let [command, file] = arguments.as_slice() else {
        bail!("{USAGE}");
    };
    let file = PathBuf::from(file);
    match command.to_str() {
        Some("keygen") => {
            println!("{}", keys::create(&file)?);
            Ok(())
        }
        Some("gateway") => runtime()?.block_on(gateway(&file)),
        Some("run") => runtime()?.block_on(run(&file)),
        _ => bail!("{USAGE}"),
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
