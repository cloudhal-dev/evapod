//! Runs `cloudflared` as a child process and keeps it running.
//!
//! Only the supervision is here. Creating the tunnel, its host names and its token is not.

use std::{process::Stdio, time::Duration};

use anyhow::Context;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, BufReader},
    process::{Child, Command},
    sync::watch,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::{config::CloudflareConfig, connector::Status, keys};

#[derive(Debug, Clone, Copy)]
pub struct Timing {
    pub first_retry: Duration,
    pub longest_retry: Duration,
    /// A run this long counts as good and resets the retry pause.
    pub stable: Duration,
    /// How long the child may take to stop before it is killed.
    pub grace: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            first_retry: Duration::from_secs(1),
            longest_retry: Duration::from_secs(60),
            stable: Duration::from_secs(60),
            // cloudflared itself waits up to 30 seconds for requests under way.
            grace: Duration::from_secs(35),
        }
    }
}

/// The child process. The token's path goes into the environment and the token itself nowhere:
/// arguments are visible to every user of the machine.
fn command(config: &CloudflareConfig) -> Command {
    let mut command = Command::new(&config.binary);
    command
        .args(["tunnel", "--no-autoupdate", "run"])
        .env_clear()
        .envs(std::env::vars_os().filter(|(name, _)| {
            ["PATH", "HOME", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR"]
                .iter()
                .any(|kept| name == kept)
        }))
        .env("TUNNEL_TOKEN_FILE", &config.token_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

/// Runs the child until `stop` and starts it again when it ends.
pub async fn run(
    config: CloudflareConfig,
    timing: Timing,
    status: watch::Sender<Status>,
    stop: CancellationToken,
) -> anyhow::Result<()> {
    let mut retry = timing.first_retry;
    loop {
        status.send_replace(Status::Connecting);
        keys::require_private(&config.token_file)?;
        // A binary that cannot start will not start later either.
        let mut child = command(&config)
            .spawn()
            .with_context(|| format!("cannot start {}", config.binary.display()))?;
        let started = Instant::now();
        info!(pid = child.id(), "started cloudflared");
        log_lines(child.stdout.take());
        log_lines(child.stderr.take());
        status.send_replace(Status::Connected);

        tokio::select! {
            ended = child.wait() => warn!(status = %ended?, "cloudflared ended"),
            () = stop.cancelled() => {
                terminate(&mut child, timing.grace).await?;
                return Ok(());
            }
        }

        if started.elapsed() >= timing.stable {
            retry = timing.first_retry;
        }
        status.send_replace(Status::Waiting);
        tokio::select! {
            () = tokio::time::sleep(retry) => {}
            () = stop.cancelled() => return Ok(()),
        }
        retry = (retry * 2).min(timing.longest_retry);
    }
}

fn log_lines(output: Option<impl AsyncRead + Unpin + Send + 'static>) {
    let Some(output) = output else { return };
    tokio::spawn(async move {
        let mut lines = BufReader::new(output).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            info!(target: "cloudflared", "{line}");
        }
    });
}

/// Asks the child to stop, then kills it.
async fn terminate(child: &mut Child, grace: Duration) -> anyhow::Result<()> {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        // The standard library has no way to send SIGTERM, and one signal is not worth unsafe code.
        let asked = Command::new("/bin/kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .await;
        if asked.is_ok_and(|status| status.success()) && timeout(grace, child.wait()).await.is_ok()
        {
            return Ok(());
        }
    }
    child.kill().await?;
    Ok(())
}
