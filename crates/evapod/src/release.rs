//! Checks that a downloaded file is a release of evapod.
//!
//! A release has a list of its files with their SHA-256 sums, and `ssh-keygen -Y sign` signs that list. So
//! everybody can check it with a program they already have, and this does the same. The format is in OpenSSH's
//! PROTOCOL.sshsig.

use std::{ffi::OsStr, fs::File, io, path::Path};

use anyhow::{Context, bail, ensure};
use data_encoding::{BASE64, HEXLOWER};
use ring::{
    digest::{self, SHA256, SHA512},
    signature::{ED25519, UnparsedPublicKey},
};

const SIGNERS: &str = include_str!("../signers");
/// What the signature is for. The same key may sign other things, and they are no release.
const NAMESPACE: &[u8] = b"evapod-release";
const MAGIC: &[u8] = b"SSHSIG";
const KEY_TYPE: &[u8] = b"ssh-ed25519";
const HASH: &[u8] = b"sha512";

pub fn verify(file: &Path) -> anyhow::Result<String> {
    verify_with(file, SIGNERS, env!("CARGO_PKG_VERSION"))
}

fn verify_with(file: &Path, signers: &str, ours: &str) -> anyhow::Result<String> {
    let signers = keys(signers)?;
    ensure!(
        !signers.is_empty(),
        "this evapod is from before the first release and knows no key for releases"
    );
    let name = file.file_name().and_then(OsStr::to_str);
    let name = name.context("this is not the name of a file from a release")?;
    let read = |name: &str| {
        let path = file.with_file_name(name);
        std::fs::read(&path).with_context(|| format!("cannot read {}", path.display()))
    };
    let sums = read("SHA256SUMS")?;
    let signature = String::from_utf8(read("SHA256SUMS.sig")?);
    check(
        &sums,
        &signature.context("SHA256SUMS.sig is no text")?,
        &signers,
    )?;

    let sums = String::from_utf8(sums).context("SHA256SUMS is no text")?;
    let mut lines = sums.lines().filter_map(|line| line.split_once("  "));
    let wanted = lines.find(|(_, listed)| *listed == name);
    let (wanted, _) =
        wanted.with_context(|| format!("the release has no file with the name {name}"))?;
    let actual = sha256(file).with_context(|| format!("cannot read {}", file.display()))?;
    ensure!(
        wanted == actual,
        "{name} is NOT the file of the release; do not run it"
    );

    // An old release is signed as well, and may have a defect that is known by now.
    let version = name
        .strip_prefix("evapod-")
        .and_then(|name| name.split('-').next());
    let version = version.unwrap_or_default();
    Ok(match (numbers(version), numbers(ours)) {
        (Some(this), Some(own)) if this < own => {
            format!("{name} is a release of evapod, but OLDER than this one, which is {ours}.")
        }
        _ => format!("{name} is a release of evapod."),
    })
}

fn numbers(version: &str) -> Option<[u64; 3]> {
    let numbers: Result<Vec<_>, _> = version.split('.').map(str::parse).collect();
    numbers.ok()?.try_into().ok()
}

fn sha256(file: &Path) -> io::Result<String> {
    struct Hash(digest::Context);
    impl io::Write for Hash {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut hash = Hash(digest::Context::new(&SHA256));
    io::copy(&mut File::open(file)?, &mut hash)?;
    Ok(HEXLOWER.encode(hash.0.finish().as_ref()))
}

/// The keys in ssh-keygen's list of allowed signers.
fn keys(signers: &str) -> anyhow::Result<Vec<Vec<u8>>> {
    let lines = signers.lines().map(str::trim);
    let lines = lines.filter(|line| !line.is_empty() && !line.starts_with('#'));
    lines
        .map(|line| {
            let mut words = line.split_whitespace();
            words.find(|word| word.as_bytes() == KEY_TYPE)?;
            BASE64.decode(words.next()?.as_bytes()).ok()
        })
        .collect::<Option<_>>()
        .context("the list of signers in this evapod is broken")
}

/// Whether one of `signers` has signed `message` as a list of a release.
fn check(message: &[u8], signature: &str, signers: &[Vec<u8>]) -> anyhow::Result<()> {
    let (signer, signature) = open(signature).context("SHA256SUMS.sig is no signature of ours")?;
    if !signers.contains(&signer) {
        bail!("SHA256SUMS is signed with a key that is not ours; do not run what is in it");
    }
    let mut signed = MAGIC.to_vec();
    let hash = digest::digest(&SHA512, message);
    for part in [NAMESPACE, b"", HASH, hash.as_ref()] {
        signed.extend((part.len() as u32).to_be_bytes());
        signed.extend(part);
    }
    let mut key = Fields(&signer);
    ensure!(key.next() == Some(KEY_TYPE), "the key is of another type");
    let key = key.next().context("the key is broken")?;
    let valid = UnparsedPublicKey::new(&ED25519, key).verify(&signed, &signature);
    valid.ok().context(
        "the signature does not belong to this SHA256SUMS, so somebody has changed it; do not run what is in it",
    )
}

/// The public key and the signature itself, out of what ssh-keygen wrote.
fn open(armored: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let text = armored
        .trim()
        .strip_prefix("-----BEGIN SSH SIGNATURE-----")?;
    let text = text.strip_suffix("-----END SSH SIGNATURE-----")?;
    let text: String = text.split_whitespace().collect();
    let bytes = BASE64.decode(text.as_bytes()).ok()?;
    let mut fields = Fields(
        bytes
            .strip_prefix(MAGIC)?
            .strip_prefix(&1u32.to_be_bytes())?,
    );
    let signer = fields.next()?;
    let is_ours = fields.next()? == NAMESPACE && fields.next()? == b"" && fields.next()? == HASH;
    let mut signature = Fields(fields.next()?);
    let is_ours = is_ours && fields.0.is_empty() && signature.next()? == KEY_TYPE;
    is_ours.then_some((signer.into(), signature.next()?.into()))
}

/// Fields that begin with their length, as everywhere in SSH.
struct Fields<'a>(&'a [u8]);

impl<'a> Iterator for Fields<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let (length, rest) = self.0.split_first_chunk()?;
        let (field, rest) = rest.split_at_checked(u32::from_be_bytes(*length) as usize)?;
        self.0 = rest;
        Some(field)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        process::{Command, Stdio},
    };

    use super::*;

    const NAME: &str = "evapod-0.2.0-x86_64-unknown-linux-gnu.tar.gz";

    /// A release in a folder, signed by the real ssh-keygen.
    struct Release {
        dir: tempfile::TempDir,
        signers: String,
    }

    fn ssh_keygen(arguments: &[&OsStr]) {
        let mut command = Command::new("ssh-keygen");
        command.args(arguments).stdout(Stdio::null());
        assert!(command.stderr(Stdio::null()).status().unwrap().success());
    }

    impl Release {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let mut release = Self {
                dir,
                signers: String::new(),
            };
            release.signers = release.key("ours");
            fs::write(release.path(NAME), "the program").unwrap();
            let sum = sha256(&release.path(NAME)).unwrap();
            let other = "0".repeat(64);
            let sums = format!("{other}  evapod-0.2.0-other.tar.gz\n{sum}  {NAME}\n");
            fs::write(release.path("SHA256SUMS"), sums).unwrap();
            release.sign("ours", "evapod-release");
            release
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        /// Makes a key, and the line that allows it.
        fn key(&self, name: &str) -> String {
            let path = self.path(name);
            let words = ["-q", "-t", "ed25519", "-N", "", "-C", "a comment", "-f"];
            let mut arguments: Vec<_> = words.iter().map(OsStr::new).collect();
            arguments.push(path.as_ref());
            ssh_keygen(&arguments);
            let public = fs::read_to_string(path.with_extension("pub")).unwrap();
            format!("# ours\nevapod namespaces=\"evapod-release\" {public}\n")
        }

        fn sign(&self, key: &str, namespace: &str) {
            let _ = fs::remove_file(self.path("SHA256SUMS.sig"));
            let (key, sums) = (self.path(key), self.path("SHA256SUMS"));
            let words = ["-Y", "sign", "-n", namespace, "-f"];
            let mut arguments: Vec<_> = words.iter().map(OsStr::new).collect();
            arguments.extend([key.as_os_str(), sums.as_os_str()]);
            ssh_keygen(&arguments);
        }

        fn verify(&self, name: &str, ours: &str) -> Result<String, String> {
            let verified = verify_with(&self.path(name), &self.signers, ours);
            verified.map_err(|error| format!("{error:#}"))
        }

        #[track_caller]
        fn refused(&self, name: &str, why: &str) {
            let error = self.verify(name, "0.1.0").unwrap_err();
            assert!(error.contains(why), "{error}");
        }
    }

    /// It would refuse every archive that we sign.
    #[test]
    fn cargo_binstall_gets_a_key_that_may_sign() {
        let manifest = include_str!("../Cargo.toml");
        let key = manifest.lines().find_map(|line| {
            let key = line.strip_prefix("pubkey = \"")?.strip_suffix('"')?;
            Some(keys(&format!("evapod {key}")).unwrap())
        });
        let [key] = &key.expect("a key for cargo-binstall")[..] else {
            panic!("more than one key");
        };
        assert!(keys(SIGNERS).unwrap().contains(key));
    }

    #[test]
    fn a_release_is_known_and_an_old_one_too() {
        let release = Release::new();
        let known = format!("{NAME} is a release of evapod.");
        for ours in ["0.1.9", "0.2.0"] {
            assert_eq!(release.verify(NAME, ours).unwrap(), known);
        }
        for ours in ["0.2.1", "0.10.0", "1.0.0"] {
            assert!(release.verify(NAME, ours).unwrap().contains("OLDER"));
        }
    }

    #[test]
    fn a_changed_file_is_refused() {
        let release = Release::new();
        fs::write(release.path(NAME), "the program?").unwrap();
        release.refused(NAME, "NOT the file of the release");
    }

    #[test]
    fn a_file_under_another_name_is_refused() {
        let release = Release::new();
        fs::copy(release.path(NAME), release.path("evapod-0.3.0.tar.gz")).unwrap();
        release.refused("evapod-0.3.0.tar.gz", "no file with the name");
        fs::copy(
            release.path(NAME),
            release.path("evapod-0.2.0-other.tar.gz"),
        )
        .unwrap();
        release.refused("evapod-0.2.0-other.tar.gz", "NOT the file");
    }

    #[test]
    fn a_changed_list_is_refused() {
        let release = Release::new();
        fs::write(release.path(NAME), "something else").unwrap();
        let sum = sha256(&release.path(NAME)).unwrap();
        fs::write(release.path("SHA256SUMS"), format!("{sum}  {NAME}\n")).unwrap();
        release.refused(NAME, "somebody has changed it");
    }

    #[test]
    fn another_key_is_refused() {
        let release = Release::new();
        release.key("theirs");
        release.sign("theirs", "evapod-release");
        release.refused(NAME, "a key that is not ours");
    }

    /// Such as a signed commit, which the same key may make.
    #[test]
    fn a_signature_for_something_else_is_refused() {
        let release = Release::new();
        release.sign("ours", "git");
        release.refused(NAME, "no signature of ours");
    }

    #[test]
    fn a_damaged_signature_is_refused_without_a_panic() {
        let release = Release::new();
        let path = release.path("SHA256SUMS.sig");
        let whole = fs::read_to_string(&path).unwrap();
        for length in 0..whole.trim_end().len() {
            fs::write(&path, &whole[..length]).unwrap();
            assert!(release.verify(NAME, "0.1.0").is_err(), "{length}");
        }
        // Every byte inside, also those that are lengths.
        let (begin, end) = (
            "-----BEGIN SSH SIGNATURE-----",
            "-----END SSH SIGNATURE-----",
        );
        let inside = whole.trim().strip_prefix(begin).unwrap();
        let inside: String = inside
            .strip_suffix(end)
            .unwrap()
            .split_whitespace()
            .collect();
        let bytes = BASE64.decode(inside.as_bytes()).unwrap();
        for place in 0..bytes.len() {
            for change in [1, 0x80, 0xff] {
                let mut bytes = bytes.clone();
                bytes[place] ^= change;
                let text = format!("{begin}\n{}\n{end}\n", BASE64.encode(&bytes));
                fs::write(&path, text).unwrap();
                assert!(release.verify(NAME, "0.1.0").is_err(), "{place}");
            }
        }
    }

    #[test]
    fn without_a_key_nothing_is_a_release() {
        let mut release = Release::new();
        release.signers = "# nobody yet\n".into();
        release.refused(NAME, "knows no key");
    }

    #[test]
    fn the_list_in_this_program_can_be_read() {
        for key in keys(SIGNERS).unwrap() {
            let mut fields = Fields(&key);
            assert_eq!(fields.next(), Some(KEY_TYPE));
            assert_eq!(fields.next().unwrap().len(), 32);
        }
    }
}
