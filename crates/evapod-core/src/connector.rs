//! The closed list of ways an agent reaches the internet.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::{sync::watch, time::timeout};
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::{
    agent, cloudflared,
    config::{CloudflareConfig, ConnectorConfig, EvapodConfig},
    reload::Reload,
};

/// What a connector is doing now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Connecting,
    Connected,
    /// Failed, and waiting before the next try.
    Waiting,
}

/// Asks a connector to stop. Clones are the same.
#[derive(Debug, Clone, Default)]
pub struct Stop {
    gently: CancellationToken,
    at_once: CancellationToken,
}

impl Stop {
    /// What is under way may be finished first.
    pub fn gently(&self) {
        self.gently.cancel();
    }

    /// Also after [`Stop::gently`]. The connector `cloudflare` has only one way to stop, which is the other one.
    pub fn at_once(&self) {
        self.at_once.cancel();
        self.gently.cancel();
    }

    /// Returns when it shall stop in one way or the other.
    pub async fn asked(&self) {
        self.gently.cancelled().await;
    }

    pub async fn asked_at_once(&self) {
        self.at_once.cancelled().await;
    }

    pub fn is_asked(&self) -> bool {
        self.gently.is_cancelled()
    }

    pub fn is_at_once(&self) -> bool {
        self.at_once.is_cancelled()
    }
}

/// A new way to connect is a new variant here, not a plug-in.
#[derive(Debug)]
pub enum Connector {
    Evapod(EvapodConfig),
    Cloudflare(CloudflareConfig),
}

impl From<ConnectorConfig> for Connector {
    fn from(config: ConnectorConfig) -> Self {
        match config {
            ConnectorConfig::Evapod(config) => Self::Evapod(config),
            ConnectorConfig::Cloudflare(config) => Self::Cloudflare(config),
        }
    }
}

/// Where the steps for a move from one connector to the other are.
pub const MOVING: &str = "https://github.com/cloudhal-dev/evapod/blob/main/docs/moving.md";
/// A connector that is away for this long may stay away.
pub const AWAY: Duration = Duration::from_secs(60);

/// Calls `say` once for each time that a connector has been away for a while.
async fn when_away(mut status: watch::Receiver<Status>, say: impl Fn()) {
    let is_connected = |status: &Status| *status == Status::Connected;
    let watch = async {
        loop {
            let is_back = match timeout(AWAY, status.wait_for(is_connected)).await {
                Ok(back) => back.map(|_| true)?,
                Err(_) => false,
            };
            if !is_back {
                say();
                status.wait_for(is_connected).await?;
            }
            status.wait_for(|status| !is_connected(status)).await?;
        }
    };
    // It fails when the connector has ended, and then nobody asks any more.
    let _: Result<(), watch::error::RecvError> = watch.await;
    std::future::pending().await
}

impl Connector {
    /// Runs until `stop`, reconnecting or restarting as needed.
    pub async fn run(
        self,
        status: watch::Sender<Status>,
        stop: Stop,
        reload: Reload,
    ) -> anyhow::Result<()> {
        // What to do then is up to the person: evapod never moves by itself.
        let away = when_away(status.subscribe(), || {
            warn!(
                "not connected for a minute; the reason is above and in `evapod status`. If it stays like \
                 this, you can move to the other connector: {MOVING}"
            );
        });
        let run = self.run_quietly(status, stop, reload);
        tokio::select! {
            result = run => result,
            () = away => unreachable!("it never ends"),
        }
    }

    async fn run_quietly(
        self,
        status: watch::Sender<Status>,
        stop: Stop,
        reload: Reload,
    ) -> anyhow::Result<()> {
        match self {
            Self::Evapod(config) => agent::run(config, status, stop, reload).await,
            Self::Cloudflare(config) => {
                let (guard, timing) = (cloudflared::this_program()?, Default::default());
                cloudflared::run(config, guard, timing, status, stop.gently, reload).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::time::sleep;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn it_says_once_that_the_connector_is_away() {
        let (status, changes) = watch::channel(Status::Connecting);
        let said = AtomicUsize::new(0);
        let steps = async {
            let after = async |seconds| {
                sleep(Duration::from_secs(seconds)).await;
                said.load(Ordering::Relaxed)
            };
            assert_eq!(after(59).await, 0);
            // Trying again is not being back.
            status.send(Status::Waiting).unwrap();
            assert_eq!(after(2).await, 1);
            assert_eq!(after(600).await, 1);
            status.send(Status::Connected).unwrap();
            assert_eq!(after(600).await, 1);
            status.send(Status::Waiting).unwrap();
            assert_eq!(after(30).await, 1);
            status.send(Status::Connected).unwrap();
            assert_eq!(after(600).await, 1);
            status.send(Status::Waiting).unwrap();
            assert_eq!(after(61).await, 2);
        };
        tokio::select! {
            () = steps => {}
            () = when_away(changes, || { said.fetch_add(1, Ordering::Relaxed); }) => unreachable!(),
        }
    }
}
