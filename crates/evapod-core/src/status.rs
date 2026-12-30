//! What a running gateway or agent says about itself, over a Unix socket next to its secret key.
//!
//! Only the user it runs as can ask. The report names host names and addresses, and no secret.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Serialize};

use crate::{
    certs::CertificateState,
    cloudflared::reach::Reach,
    config::BandwidthConfig,
    connector::Status,
    origin::OriginDown,
    transport::{Connection, POST_QUANTUM, PeerKey},
};

/// Points in time are in seconds since 1970.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "lowercase")]
pub enum Report {
    Gateway(GatewayReport),
    Agent(AgentReport),
    Cloudflare(CloudflareReport),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayReport {
    pub key: PeerKey,
    pub since: u64,
    pub visitors: usize,
    pub relay: Option<RelayReport>,
    /// Everybody who may serve something, connected or not.
    pub agents: Vec<ServingAgent>,
}

/// The gateway's relay, for agents whose network blocks UDP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayReport {
    pub hostname: String,
    pub certificate: CertificateState,
    /// As in [`SiteReport::caa`].
    pub caa: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServingAgent {
    pub key: PeerKey,
    pub hostnames: Vec<String>,
    pub links: Vec<Link>,
    /// Without those that leave. More than one is what a restart looks like, and also what a stolen key
    /// looks like.
    pub runs: usize,
    /// They finish what is under way, and get new visitors only when there is no other.
    #[serde(default)]
    pub leaving_runs: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentReport {
    pub health: Health,
    pub gateway: PeerKey,
    pub links: Vec<Link>,
    pub sites: Vec<SiteReport>,
    pub visitors: VisitorCounts,
    pub bandwidth: BandwidthConfig,
    /// Set when the agent is leaving: how many requests it still has to finish.
    #[serde(default)]
    pub leaves_after: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudflareReport {
    pub health: Health,
    /// Which `cloudflared`.
    pub version: String,
    /// How often it was started.
    pub starts: usize,
    /// How many connections it has to Cloudflare now.
    pub connections: u32,
    /// What the tunnel's settings at Cloudflare must name for every site.
    pub service: String,
    pub sites: Vec<CloudflareSite>,
    /// How many came since the start.
    pub requests: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudflareSite {
    pub hostname: String,
    pub reach: Reach,
    pub origins_down: Vec<OriginDown>,
}

/// How a connector is doing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    pub state: Status,
    /// Since when it is connected, or since when it is not.
    pub since: u64,
    /// What went wrong last. It is forgotten when a connection works again.
    pub problem: Option<String>,
    /// Why the configuration was not taken when it was read again. The one from before is in force.
    #[serde(default)]
    pub refused_change: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteReport {
    pub hostname: String,
    /// The gateway sends its visitors here.
    pub served: bool,
    pub certificate: CertificateState,
    /// The DNS record that lets only this evapod's account at the certificate authority get
    /// certificates for the name. Nobody has looked whether it is there.
    pub caa: Option<String>,
    pub origins_down: Vec<OriginDown>,
}

/// Visitor connections of one agent. Those that never finished their TLS handshake are in `now` only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisitorCounts {
    pub now: u64,
    pub since_start: u64,
    /// Of those since the start.
    pub post_quantum: u64,
}

/// One connection between an agent and a gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    /// `None` when it is not known, see [`Connection::way`].
    pub way: Option<String>,
    /// What the two sides agreed on, read from the connection.
    pub key_exchange: Option<String>,
    pub post_quantum: bool,
}

impl From<&Connection> for Link {
    fn from(connection: &Connection) -> Self {
        let key_exchange = connection.key_exchange();
        Self {
            way: connection.way().map(|way| way.to_string()),
            key_exchange: key_exchange.map(|group| format!("{group:?}")),
            post_quantum: key_exchange == Some(POST_QUANTUM),
        }
    }
}

/// Where a process with this secret answers, unless the configuration names another place.
pub fn socket(configured: Option<&Path>, secret_file: &Path) -> PathBuf {
    configured.map_or_else(|| secret_file.with_extension("sock"), Into::into)
}

/// Text without characters that a terminal obeys. Some of what we show comes from the other side of a
/// connection, which could otherwise change what is seen on the screen.
pub fn plain(text: &str) -> String {
    // The others change the direction of what follows, and so what a person reads.
    let turns = |c| matches!(c, '\u{61c}' | '\u{200e}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    let is_fine = |c: &char| !c.is_control() && !turns(*c);
    text.chars().filter(is_fine).collect()
}

/// How long one question may take, so that somebody who does not read cannot block the others.
const ANSWER: Duration = Duration::from_secs(2);

#[cfg(unix)]
mod unix {
    use std::{
        fs, io,
        os::unix::fs::{FileTypeExt, PermissionsExt},
    };

    use anyhow::{Context, ensure};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{UnixListener, UnixStream},
        time::timeout,
    };
    use tracing::{debug, warn};

    use super::*;

    /// How long until the next try, when another process has the socket. After a restart that is the
    /// one before, and it will be gone.
    const RETRY: Duration = Duration::from_secs(2);

    /// Removes the socket when the process stops as it should.
    struct Socket(PathBuf);

    impl Drop for Socket {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    /// Answers everybody who asks. A tunnel without it still works, so it only warns about errors.
    pub async fn serve(path: PathBuf, report: impl Fn() -> Report) {
        let mut warned = false;
        let listener = loop {
            match listen(&path).await {
                Ok(listener) => break listener,
                Err(error) if !warned => {
                    let error = format!("{error:#}");
                    warn!(error, "`evapod status` cannot ask this process");
                    warned = true;
                }
                Err(_) => {}
            }
            tokio::time::sleep(RETRY).await;
        };
        let _socket = Socket(path);
        loop {
            let answered = async {
                let (mut stream, _) = listener.accept().await?;
                let text = serde_json::to_vec(&report())?;
                timeout(ANSWER, stream.write_all(&text)).await??;
                anyhow::Ok(())
            };
            if let Err(error) = answered.await {
                debug!(error = format!("{error:#}"), "could not tell the status");
                // Out of file descriptors, accepting again at once would spin.
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }

    async fn listen(path: &Path) -> anyhow::Result<UnixListener> {
        let context = || format!("cannot listen on {}", path.display());
        if let Ok(found) = fs::symlink_metadata(path) {
            ensure!(
                found.file_type().is_socket(),
                "{} is in the way",
                path.display()
            );
            match UnixStream::connect(path).await {
                // What a process leaves behind that was killed.
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(path).with_context(context)?;
                }
                _ => anyhow::bail!("another process answers at {}", path.display()),
            }
        }
        let listener = UnixListener::bind(path).with_context(context)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).with_context(context)?;
        Ok(listener)
    }

    /// Asks the process that answers at `path`.
    pub async fn ask(path: &Path) -> anyhow::Result<Report> {
        let asked = timeout(ANSWER, async {
            let mut stream = UnixStream::connect(path).await?;
            let mut text = Vec::new();
            stream.read_to_end(&mut text).await?;
            anyhow::Ok(serde_json::from_slice(&text)?)
        });
        let answer = asked.await.context("no answer in time").flatten();
        answer.with_context(|| format!("nothing answers at {}; is it running?", path.display()))
    }
}

#[cfg(unix)]
pub use unix::{ask, serve};

#[cfg(not(unix))]
pub async fn serve(_path: PathBuf, _report: impl Fn() -> Report) {
    std::future::pending().await
}

#[cfg(not(unix))]
pub async fn ask(_path: &Path) -> anyhow::Result<Report> {
    let _ = ANSWER;
    anyhow::bail!("`evapod status` needs a Unix system")
}

#[cfg(all(test, unix))]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt};

    use super::*;

    fn report(starts: usize) -> Report {
        Report::Cloudflare(CloudflareReport {
            health: Health {
                state: Status::Connected,
                since: 1,
                problem: None,
                refused_change: None,
            },
            version: "2026.5.0".into(),
            starts,
            connections: 4,
            service: "http://127.0.0.1:2001".into(),
            sites: vec![],
            requests: 0,
        })
    }

    async fn wait_for(path: &Path, wanted: Report) {
        let answered = async {
            while ask(path).await.ok() != Some(wanted.clone()) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), answered)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn only_the_owner_can_ask_and_nothing_stays() {
        let dir = tempfile::tempdir().unwrap();
        let path = socket(None, &dir.path().join("agent.key"));
        assert!(ask(&path).await.is_err());
        let task = tokio::spawn(serve(path.clone(), || report(1)));
        wait_for(&path, report(1)).await;
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn the_next_process_takes_over_and_never_earlier() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        // Left behind by a process that was killed.
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let first = tokio::spawn(serve(path.clone(), || report(1)));
        wait_for(&path, report(1)).await;
        let second = tokio::spawn(serve(path.clone(), || report(2)));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(ask(&path).await.unwrap(), report(1));
        first.abort();
        wait_for(&path, report(2)).await;
        second.abort();
    }

    #[tokio::test]
    async fn a_file_in_the_way_is_not_removed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notes");
        fs::write(&path, "important").unwrap();
        let task = tokio::spawn(serve(path.clone(), || report(1)));
        tokio::time::sleep(Duration::from_millis(100)).await;
        task.abort();
        assert_eq!(fs::read_to_string(&path).unwrap(), "important");
    }
}
