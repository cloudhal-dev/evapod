//! Small files that must survive a power cut. The system keeps what was written in memory for up to half a
//! minute, so without waiting for the disk a key that was just made is gone afterwards, and an agent whose
//! rights were just taken away has them again.

use std::{
    fs,
    io::{self, Write},
    path::Path,
    sync::{Condvar, Mutex},
    thread,
    time::Duration,
};

use anyhow::{Context, ensure};
use tokio::sync::oneshot;

/// Does something that waits for the disk on a thread of its own. A disk can take seconds or never answer, and on a
/// thread of Tokio that would stop connections that have nothing to do with it. Whoever stops waiting does not stop
/// the work; `work` can ask whether anybody still waits.
pub async fn aside<T: Send + 'static>(
    work: impl FnOnce(&dyn Fn() -> bool) -> T + Send + 'static,
) -> anyhow::Result<T> {
    let (send, done) = oneshot::channel();
    // Tokio would wait at the end for a thread of its own.
    thread::Builder::new()
        .name("files".into())
        .spawn(move || {
            let result = work(&|| !send.is_closed());
            send.send(result).ok()
        })
        .context("cannot start a thread")?;
    done.await.context("the work with files has failed")
}

/// How many are being written, and who hears that one is done.
static WRITING: (Mutex<usize>, Condvar) = (Mutex::new(0), Condvar::new());

/// Something that must not be lost is being written as long as this lives. It goes with the work to its thread.
#[derive(Debug)]
pub struct Writing(());

impl Writing {
    pub fn begin() -> Self {
        *WRITING.0.lock().expect("no panic while counting") += 1;
        Self(())
    }
}

impl Drop for Writing {
    fn drop(&mut self) {
        *WRITING.0.lock().expect("no panic while counting") -= 1;
        WRITING.1.notify_all();
    }
}

/// For the end of the program, which waits for no thread by itself. Says whether everything was written in time.
pub fn wait_for_writes(limit: Duration) -> bool {
    let writing = WRITING.0.lock().expect("no panic while counting");
    let waited = WRITING
        .1
        .wait_timeout_while(writing, limit, |count| *count > 0);
    !waited.expect("no panic while counting").1.timed_out()
}

/// Creates a file that only its owner can read. Never overwrites one.
pub fn create_private(file: &Path, content: &[u8]) -> io::Result<()> {
    create(file, content, 0o600)?;
    sync_folder_of(file)
}

/// Creates or replaces a file that only its owner can read. Nobody ever sees half of it.
pub fn write_private(file: &Path, content: &[u8]) -> anyhow::Result<()> {
    write(file, content, 0o600)
}

/// As [`write_private`], but others can read it if they can get into its folder.
pub fn write_public(file: &Path, content: &[u8]) -> anyhow::Result<()> {
    write(file, content, 0o644)
}

fn write(file: &Path, content: &[u8], mode: u32) -> anyhow::Result<()> {
    let mut new = file.as_os_str().to_owned();
    new.push(".new");
    let new = Path::new(&new);
    let write = || {
        match fs::remove_file(new) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        create(new, content, mode)?;
        fs::rename(new, file)?;
        sync_folder_of(file)
    };
    write().with_context(|| format!("cannot write {}", file.display()))
}

fn create(file: &Path, content: &[u8], mode: u32) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    #[cfg(not(unix))]
    let _ = mode;
    let mut opened = options.open(file)?;
    opened.write_all(content)?;
    opened.sync_all()
}

/// Says whether there was a file.
pub fn remove(file: &Path) -> anyhow::Result<bool> {
    let removed = match fs::remove_file(file) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        removed => removed.and_then(|()| sync_folder_of(file)),
    };
    removed.with_context(|| format!("cannot remove {}", file.display()))?;
    Ok(true)
}

/// Whether something else is in the way of this folder. It creates nothing.
pub fn can_be_folder(folder: &Path) -> anyhow::Result<()> {
    if let Some(there) = folder.ancestors().find(|there| there.exists()) {
        ensure!(there.is_dir(), "{} is not a folder", there.display());
    }
    Ok(())
}

/// Creates a folder for its owner alone, and those above it that are missing.
pub fn create_private_folders(folder: &Path) -> anyhow::Result<()> {
    if folder.is_dir() || folder == Path::new("") {
        return Ok(());
    }
    if let Some(above) = folder.parent() {
        create_private_folders(above)?;
    }
    match create_private_folder(folder) {
        // Somebody else was faster.
        Err(_) if folder.is_dir() => Ok(()),
        created => created.with_context(|| format!("cannot create {}", folder.display())),
    }
}

/// Fails if there is one.
pub fn create_private_folder(folder: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(folder)?;
    sync_folder_of(folder)
}

fn sync_folder_of(file: &Path) -> io::Result<()> {
    let folder = file.parent().filter(|folder| *folder != Path::new(""));
    sync_folder(folder.unwrap_or(Path::new(".")))
}

/// Which files a folder has is stored in the folder, and that has to reach the disk as well. Some file
/// systems cannot do it. Then the change is made nevertheless, and only a power cut can undo it.
pub fn sync_folder(folder: &Path) -> io::Result<()> {
    use io::ErrorKind::{InvalidInput, PermissionDenied, Unsupported};
    if cfg!(not(unix)) {
        return Ok(());
    }
    match fs::File::open(folder).and_then(|folder| folder.sync_all()) {
        Err(error) if matches!(error.kind(), InvalidInput | PermissionDenied | Unsupported) => {
            Ok(())
        }
        synced => synced,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        let metadata = fs::metadata(path).unwrap();
        std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn a_private_file_stays_private() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a/b/file");
        create_private_folders(file.parent().unwrap()).unwrap();
        assert_eq!(mode(&dir.path().join("a")), 0o700);
        // Left by a process that was killed, and readable by all.
        fs::write(dir.path().join("a/b/file.new"), "half").unwrap();
        write_private(&file, b"one").unwrap();
        write_private(&file, b"two").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"two");
        assert_eq!(mode(&file), 0o600);
        assert!(create_private(&file, b"three").is_err());
        assert!(remove(&file).unwrap() && !remove(&file).unwrap());
    }

    /// The owner may write in such a folder but not open it.
    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_synced_is_no_error() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("folder");
        create_private_folder(&folder).unwrap();
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o300)).unwrap();
        write_private(&folder.join("file"), b"one").unwrap();
        assert!(remove(&folder.join("file")).unwrap());
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
    }
}
