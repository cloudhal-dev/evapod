//! The secret key that identifies a gateway or an agent.

use std::{fs, path::Path};

use anyhow::{Context, ensure};

use crate::{
    files,
    transport::{PeerKey, SecretKey},
};

/// Creates a key file that only its owner can read. Never overwrites one.
pub fn create(path: &Path) -> anyhow::Result<PeerKey> {
    let key = SecretKey::generate();
    files::create_private(path, format!("{}\n", key.to_hex()).as_bytes())
        .with_context(|| format!("cannot create {}", path.display()))?;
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

/// Whether somebody has written the secret itself where the name of its file belongs. A key and a token are long and have
/// none of the signs that names have.
fn looks_like_a_secret(path: &Path) -> bool {
    let is_long = |part: &str| {
        part.len() >= 40
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+=".contains(c))
    };
    path.iter().any(|part| part.to_str().is_some_and(is_long))
}

/// Refuses a secret that other users of the machine can read.
pub fn require_private(path: &Path) -> anyhow::Result<()> {
    let metadata = fs::metadata(path).with_context(|| match looks_like_a_secret(path) {
        // The message goes into the log and the status.
        true => {
            "cannot read a file with a very long name; the configuration takes the name of a file \
                 there, and not the key or the token itself"
                .into()
        }
        false => format!("cannot read {}", path.display()),
    })?;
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
