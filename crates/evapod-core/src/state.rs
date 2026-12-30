//! What a gateway remembers besides its configuration: open invitations, and the agents that joined
//! with one. Each is a small file named after a public key, so the command can change them while the
//! gateway runs, and two of them never write to the same place. Nothing in them is secret, but who
//! can write here decides who may serve what.

use std::{
    fs, io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tracing::error;

use crate::{
    config::AllowedAgent,
    files::{can_be_folder, create_private_folders, remove, sync_folder, write_public},
    transport::PeerKey,
};

#[derive(Debug, Clone)]
pub struct State {
    agents: PathBuf,
    invitations: PathBuf,
    lock: PathBuf,
}

/// A right to join once, with the key the file is named after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invitation {
    pub hostnames: Vec<String>,
    /// In seconds since 1970.
    pub until: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Joined {
    hostnames: Vec<String>,
}

/// The agents that joined, and the files that could not be read. Those give nobody a right.
#[derive(Debug, Default, PartialEq)]
pub struct Loaded {
    pub agents: Vec<AllowedAgent>,
    pub problems: Vec<String>,
}

impl State {
    fn at(dir: &Path) -> Self {
        Self {
            agents: dir.join("agents"),
            invitations: dir.join("invitations"),
            lock: dir.join("lock"),
        }
    }

    /// What [`State::load`] would give, without a trace: whoever only looks can be another user than the gateway,
    /// and what that one creates would be in the gateway's way.
    pub fn look(dir: &Path) -> anyhow::Result<Loaded> {
        let state = Self::at(dir);
        for folder in [dir, &state.agents, &state.invitations] {
            can_be_folder(folder)?;
            if folder.exists() {
                require_only_ours(folder)?;
            }
        }
        match state.agents.exists() {
            true => state.load(),
            false => Ok(Loaded::default()),
        }
    }

    pub fn open(dir: &Path) -> anyhow::Result<Self> {
        let state = Self::at(dir);
        for folder in [&state.agents, &state.invitations] {
            create_private_folders(folder)?;
        }
        for folder in [dir, &state.agents, &state.invitations] {
            require_only_ours(folder)?;
        }
        Ok(state)
    }

    /// Between two processes, or two parts of one: an agent that joins while it is revoked must not slip
    /// through. It holds as long as the file is open.
    fn lock(&self) -> anyhow::Result<fs::File> {
        let context = || format!("cannot lock {}", self.lock.display());
        // Whoever makes it first may be root, so the others must not need the right to write.
        let file = match fs::File::open(&self.lock) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => fs::File::create(&self.lock),
            file => file,
        };
        let file = file.with_context(context)?;
        file.lock().with_context(context)?;
        Ok(file)
    }

    /// An error means that nobody knows who has rights now, for example because this process has too many
    /// open files. That must not look as if somebody had lost them.
    pub fn load(&self) -> anyhow::Result<Loaded> {
        let mut loaded = Loaded::default();
        for (key, file) in files(&self.agents)? {
            let text = match fs::read_to_string(&file) {
                Ok(text) => text,
                // Revoked since the folder was listed.
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                // Not text: damaged like a file that says something else.
                Err(error) if error.kind() == io::ErrorKind::InvalidData => String::from("?"),
                Err(error) => {
                    let context = format!("cannot read {}", file.display());
                    return Err(anyhow::Error::from(error).context(context));
                }
            };
            match toml::from_str(&text) {
                Ok(Joined { hostnames }) => loaded.agents.push(AllowedAgent { key, hostnames }),
                Err(error) => {
                    let problem = format!("{} is not valid: {error}", file.display());
                    loaded.problems.push(problem);
                }
            }
        }
        Ok(loaded)
    }

    pub fn invite(&self, key: PeerKey, invitation: &Invitation) -> anyhow::Result<()> {
        write(&self.invitations, key, invitation)
    }

    /// The invitations that can still be used. Removes the files of the others.
    pub fn invitations(&self) -> anyhow::Result<Vec<(PeerKey, Invitation)>> {
        let mut open = Vec::new();
        for (key, file) in files(&self.invitations)? {
            match read::<Invitation>(&file) {
                Ok(invitation) if invitation.until > now() => open.push((key, invitation)),
                Ok(_) => remove(&file).map(drop)?,
                Err(_) => {}
            }
        }
        Ok(open)
    }

    pub fn invitation(&self, key: &PeerKey) -> Option<Invitation> {
        let invitation: Invitation = read(&file(&self.invitations, key)).ok()?;
        (invitation.until > now()).then_some(invitation)
    }

    /// Uses up an invitation and gives its host names to `key`.
    pub fn join(&self, invited: &PeerKey, key: PeerKey) -> anyhow::Result<()> {
        self.join_with(invited, key, |key, joined| write(&self.agents, key, joined))
    }

    fn join_with(
        &self,
        invited: &PeerKey,
        key: PeerKey,
        write_agent: impl FnOnce(PeerKey, &Joined) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let _alone = self.lock()?;
        let invitation = self.invitation(invited).context("no such invitation")?;
        // Only one can remove it. If the gateway stops right after this, the invitation is lost, and
        // nobody has got a right twice.
        let first = remove(&file(&self.invitations, invited))?;
        ensure!(first, "the invitation has been used");
        let hostnames = invitation.hostnames;
        let written = write_agent(key, &Joined { hostnames });
        // It may be there although the disk has not confirmed it. The agent hears that it got no right, and throws its
        // key away.
        if written.is_err()
            && let Err(error) = remove(&file(&self.agents, &key))
        {
            error!(
                %key,
                error = format!("{error:#}"),
                "this agent could not join, but its right may be there; revoke it"
            );
        }
        written
    }

    /// Takes away the rights of the agent with this key or host name, and invitations for that name.
    /// Returns the keys that lost something.
    pub fn revoke(&self, name_or_key: &str) -> anyhow::Result<Vec<PeerKey>> {
        let _alone = self.lock()?;
        // An earlier attempt may have been killed before its change reached the disk.
        for folder in [&self.agents, &self.invitations] {
            sync_folder(folder).with_context(|| format!("cannot sync {}", folder.display()))?;
        }
        let mut revoked = Vec::new();
        let is_meant = |key: &PeerKey, hostnames: &[String]| {
            key.to_string() == name_or_key || hostnames.iter().any(|name| name == name_or_key)
        };
        for agent in self.load()?.agents {
            if is_meant(&agent.key, &agent.hostnames) {
                remove(&file(&self.agents, &agent.key))?;
                revoked.push(agent.key);
            }
        }
        for (key, invitation) in self.invitations()? {
            if is_meant(&key, &invitation.hostnames) {
                remove(&file(&self.invitations, &key))?;
                revoked.push(key);
            }
        }
        Ok(revoked)
    }
}

/// Refuses a folder that was there before and in which others can write: they could give themselves any
/// name.
fn require_only_ours(folder: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let metadata = fs::metadata(folder);
        let metadata = metadata.with_context(|| format!("cannot read {}", folder.display()))?;
        let mode = std::os::unix::fs::PermissionsExt::mode(&metadata.permissions());
        ensure!(
            mode & 0o022 == 0,
            "others can write in {}, and could give themselves any host name; run: chmod go-w {0}",
            folder.display()
        );
    }
    #[cfg(not(unix))]
    let _ = folder;
    Ok(())
}

pub fn now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |now| now.as_secs())
}

fn file(dir: &Path, key: &PeerKey) -> PathBuf {
    dir.join(format!("{key}.toml"))
}

/// The files that are named after a key, in a fixed order.
fn files(dir: &Path) -> anyhow::Result<Vec<(PeerKey, PathBuf)>> {
    let context = || format!("cannot read {}", dir.display());
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).with_context(context)? {
        let path = entry.with_context(context)?.path();
        let name = path.file_name().and_then(|name| name.to_str());
        let key = name.and_then(|name| name.strip_suffix(".toml"));
        if let Some(Ok(key)) = key.map(str::parse) {
            files.push((key, path));
        }
    }
    files.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(files)
}

fn read<T: DeserializeOwned>(file: &Path) -> anyhow::Result<T> {
    let context = || format!("cannot read {}", file.display());
    let text = fs::read_to_string(file).with_context(context)?;
    toml::from_str(&text).with_context(context)
}

fn write(dir: &Path, key: PeerKey, content: &impl Serialize) -> anyhow::Result<()> {
    write_public(&file(dir, &key), toml::to_string(content)?.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::SecretKey;

    fn key() -> PeerKey {
        SecretKey::generate().public()
    }

    fn invitation(until: u64) -> Invitation {
        Invitation {
            hostnames: vec!["app.example.com".into()],
            until,
        }
    }

    /// A disk can fail after the file is there and before that is certain.
    #[test]
    fn who_could_not_join_has_no_right() {
        let dir = tempfile::tempdir().unwrap();
        let state = State::open(dir.path()).unwrap();
        let (invited, agent) = (key(), key());
        state.invite(invited, &invitation(now() + 60)).unwrap();
        let joined = state.join_with(&invited, agent, |key, joined| {
            write(&state.agents, key, joined).unwrap();
            assert_eq!(state.load().unwrap().agents.len(), 1);
            anyhow::bail!("the disk has failed")
        });
        assert!(joined.is_err());
        assert_eq!(state.load().unwrap(), Loaded::default());
    }

    #[test]
    fn an_invitation_works_once() {
        let dir = tempfile::tempdir().unwrap();
        let state = State::open(dir.path()).unwrap();
        let (invited, a, b) = (key(), key(), key());
        state.invite(invited, &invitation(now() + 60)).unwrap();
        state.join(&invited, a).unwrap();
        assert!(state.join(&invited, b).is_err());
        let loaded = state.load().unwrap();
        assert_eq!(loaded.agents.len(), 1);
        assert_eq!(loaded.agents[0].key, a);
        assert_eq!(loaded.agents[0].hostnames, ["app.example.com"]);
    }

    #[test]
    fn an_invitation_ends_with_its_time() {
        let dir = tempfile::tempdir().unwrap();
        let state = State::open(dir.path()).unwrap();
        let invited = key();
        state.invite(invited, &invitation(now())).unwrap();
        assert!(state.invitation(&invited).is_none());
        assert!(state.join(&invited, key()).is_err());
        assert!(state.invitations().unwrap().is_empty());
        assert!(!file(&state.invitations, &invited).exists());
    }

    #[test]
    fn revoking_takes_agents_and_invitations() {
        let dir = tempfile::tempdir().unwrap();
        let state = State::open(dir.path()).unwrap();
        let (first, second, agent) = (key(), key(), key());
        state.invite(first, &invitation(now() + 60)).unwrap();
        state.join(&first, agent).unwrap();
        state.invite(second, &invitation(now() + 60)).unwrap();
        assert!(state.revoke("other.example.com").unwrap().is_empty());
        assert_eq!(state.revoke("app.example.com").unwrap(), [agent, second]);
        assert_eq!(state.load().unwrap(), Loaded::default());
        assert!(state.invitation(&second).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_others_can_change_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        State::open(dir.path()).unwrap();
        for folder in [dir.path().into(), dir.path().join("agents")] {
            fs::set_permissions(&folder, fs::Permissions::from_mode(0o770)).unwrap();
            assert!(State::open(dir.path()).is_err());
            fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
            State::open(dir.path()).unwrap();
        }
    }

    /// The one who revokes has seen everybody, or the one who joins finds no invitation.
    #[test]
    fn nobody_joins_past_somebody_who_revokes() {
        let dir = tempfile::tempdir().unwrap();
        let state = State::open(dir.path()).unwrap();
        for _ in 0..200 {
            let (invited, agent) = (key(), key());
            state.invite(invited, &invitation(now() + 60)).unwrap();
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let _ = state.join(&invited, agent);
                });
                scope.spawn(|| state.revoke("app.example.com").unwrap());
            });
            assert_eq!(state.load().unwrap(), Loaded::default());
            assert!(state.invitation(&invited).is_none());
        }
    }

    /// An agent whose key is told to be unknown stops for good.
    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_read_now_takes_no_right() {
        let dir = tempfile::tempdir().unwrap();
        let state = State::open(dir.path()).unwrap();
        // The system refuses to read a folder, whoever asks. Too many open files would look the same.
        fs::create_dir(file(&state.agents, &key())).unwrap();
        assert!(state.load().is_err());
    }

    #[test]
    fn a_broken_file_gives_no_right_and_takes_none() {
        let dir = tempfile::tempdir().unwrap();
        let state = State::open(dir.path()).unwrap();
        let (good, bad) = (key(), key());
        write(
            &state.agents,
            good,
            &Joined {
                hostnames: vec!["a.example".into()],
            },
        )
        .unwrap();
        fs::write(file(&state.agents, &bad), "hostnames = 1").unwrap();
        fs::write(state.agents.join("notes.toml"), "").unwrap();
        let loaded = state.load().unwrap();
        assert_eq!(loaded.agents.len(), 1);
        assert_eq!(loaded.problems.len(), 1);
    }
}
