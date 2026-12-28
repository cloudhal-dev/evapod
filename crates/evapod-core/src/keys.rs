//! The secret key that identifies a gateway or an agent.

use std::{fs, io::Write, path::Path};

use anyhow::{Context, ensure};
use iroh::{EndpointId, SecretKey};

/// Creates a key file that only its owner can read. Never overwrites one.
pub fn create(path: &Path) -> anyhow::Result<EndpointId> {
    let key = SecretKey::generate();
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    let text: String = key.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    writeln!(file, "{text}")?;
    Ok(key.public())
}

pub fn load(path: &Path) -> anyhow::Result<SecretKey> {
    require_private(path)?;
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    text.trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("{} holds no valid key", path.display()))
}

/// Refuses a secret that other users of the machine can read.
pub fn require_private(path: &Path) -> anyhow::Result<()> {
    let metadata = fs::metadata(path).with_context(|| format!("cannot read {}", path.display()))?;
    #[cfg(unix)]
    {
        let mode = std::os::unix::fs::PermissionsExt::mode(&metadata.permissions());
        ensure!(
            mode & 0o077 == 0,
            "{} can be read by others; run: chmod 600 {0}",
            path.display()
        );
    }
    #[cfg(not(unix))]
    let _ = metadata;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_private_and_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.key");
        let id = create(&path).unwrap();
        assert_eq!(load(&path).unwrap().public(), id);
        assert!(create(&path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_key_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.key");
        create(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(&path).is_err());
    }
}
