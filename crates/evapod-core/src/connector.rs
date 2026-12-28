//! The closed list of ways an agent reaches the internet.

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::{
    agent, cloudflared,
    config::{CloudflareConfig, ConnectorConfig, EvapodConfig},
};

/// What a connector is doing now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Connecting,
    /// Connected, or for a child process: running.
    Connected,
    /// Failed, and waiting before the next try.
    Waiting,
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

impl Connector {
    /// Runs until `stop`, reconnecting or restarting as needed.
    pub async fn run(
        self,
        status: watch::Sender<Status>,
        stop: CancellationToken,
    ) -> anyhow::Result<()> {
        match self {
            Self::Evapod(config) => agent::run(config, status, stop).await,
            Self::Cloudflare(config) => {
                cloudflared::run(config, cloudflared::Timing::default(), status, stop).await
            }
        }
    }
}
