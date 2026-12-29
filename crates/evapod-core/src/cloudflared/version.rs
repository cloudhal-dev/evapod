//! Which `cloudflared` is good enough.

use std::{fmt, process::Stdio, time::Duration};

use anyhow::{Context, ensure};
use tokio::time::timeout;

use super::command;
use crate::config::CloudflareConfig;

const ANSWER: Duration = Duration::from_secs(30);

/// Year, month and patch, as Cloudflare counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(u16, u16, u16);

/// The first one with a post-quantum key exchange on both of its ways to Cloudflare.
pub const OLDEST: Version = Version(2026, 5, 0);

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

impl Version {
    /// Reads `cloudflared version 2026.5.0 (built ...)`.
    fn read(text: &str) -> Option<Self> {
        let number = text.split_once("version ")?.1.split_whitespace().next()?;
        // Some packages add something of their own, as in `2026.5.0-1`.
        let mut parts = number.split(['.', '-', '+']).map(str::parse);
        let mut next = || parts.next()?.ok();
        Some(Self(next()?, next()?, next()?))
    }
}

/// Asks the program, and refuses one that is too old.
pub async fn check(config: &CloudflareConfig) -> anyhow::Result<Version> {
    let binary = config.binary.display();
    let output = command(&config.binary)
        .arg("--version")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let output = timeout(ANSWER, output)
        .await
        .with_context(|| format!("{binary} does not say its version"))?
        .with_context(|| {
            format!(
                "cannot start {binary}. evapod does not install cloudflared; Cloudflare says how: \
                 https://developers.cloudflare.com/tunnel/downloads/"
            )
        })?;
    let said = String::from_utf8_lossy(&output.stdout);
    let version = Version::read(&said)
        .with_context(|| format!("{binary} does not say its version, but {:?}", said.trim()))?;
    ensure!(
        version >= OLDEST,
        "{binary} is version {version}, and evapod needs {OLDEST} or newer. Update it the way you \
         installed it"
    );
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_read_and_compared() {
        let read = |number: &str| {
            Version::read(&format!(
                "cloudflared version {number} (built 2026-05-08T10:00 UTC)\n"
            ))
        };
        assert_eq!(read("2026.5.0"), Some(OLDEST));
        assert_eq!(read("2026.12.2-1"), Some(Version(2026, 12, 2)));
        assert!(read("2026.12.2").unwrap() > OLDEST);
        assert!(read("2025.9.1").unwrap() < OLDEST);
        for strange in ["DEV", "2026.5", "", "a.b.c"] {
            assert_eq!(read(strange), None, "{strange}");
        }
        assert_eq!(Version::read("something else"), None);
    }
}
