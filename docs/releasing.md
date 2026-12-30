# Releasing

How a release of evapod comes about, and how anybody can check one. The
[roadmap](roadmap.md) says what has to happen before 0.1.

## Two proofs

| | What it says | Who can make it |
|---|---|---|
| **The signature** on `SHA256SUMS` | we released these files | whoever has the key and its passphrase; GitHub has neither |
| **GitHub's attestation** for each file | built by the workflow in this repository, from this commit | GitHub, for that workflow only |

Somebody who takes over the GitHub account can build something and attach it to a release. Without the key they
cannot sign it, and `evapod verify` and `install.sh` refuse it. Somebody who steals the key has no build
that comes from this repository.

What neither prevents: a harmful change that we merge ourselves without noticing, and a new visitor who gets a
false list of signers from a repository that was taken over.

## Installing with one line

`install.sh` is a file of each release. It fetches the archive for this machine, checks our signature with the key that is written in it,
compares the file, and puts `evapod` into `/usr/local/bin`. If anything does not fit, it installs nothing. It does nothing else: no
service, no change to your shell:

```bash
curl -fsSL https://github.com/cloudhal-dev/evapod/releases/latest/download/install.sh | sudo sh
```

Without `sudo`, into a folder of yours:

```bash
curl -fsSL https://github.com/cloudhal-dev/evapod/releases/latest/download/install.sh | sh -s -- --to "$HOME/.local/bin"
```

`--version 0.0.1` takes that version; without it, evapod never goes back to an older one. The same line is also the update. It needs
`curl` and `ssh-keygen` (the package `openssh-client` or `openssh-clients`), and on Linux 64 bits and glibc 2.31 or newer, so not Alpine.

With `sudo` it refuses a folder that others than root can change, because they could then change a program that root runs. It says which
folder that is. For `/usr/local/bin` it is so where Homebrew runs on a Mac with Intel's processor: leave out `sudo` there. It also refuses to replace a link, which is
how Homebrew puts its programs there.

**What it does not protect against:** somebody who has taken over our GitHub account.

- They can change the script itself. You run it without having read it, with `sudo` even as root.
- They can hand out an old release as the newest one. It has our signature, and perhaps a defect that is known by now. An evapod that is there
  already is not replaced by it, but a first installation cannot know.

To be safe from the first, fetch the archive and check it as below, with an evapod or a list of signers that you had before.

## Checking a release

Put the file next to `SHA256SUMS` and `SHA256SUMS.sig` from the same release. If you have an evapod already:

```bash
evapod verify evapod-0.0.1-x86_64-unknown-linux-gnu.tar.gz
```

It has the keys built in, and also says when the file is older than itself. Without one, OpenSSH does the same,
with [`release/signers`](../release/signers) from this repository:

```bash
ssh-keygen -Y verify -f signers -I evapod -n evapod-release -s SHA256SUMS.sig < SHA256SUMS
```

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

Both have to succeed: the first says that the list is ours, the second that your file is on it. On macOS the
second is `shasum -a 256 --check --ignore-missing SHA256SUMS`. For GitHub's attestation:

```bash
gh attestation verify evapod-0.0.1-x86_64-unknown-linux-gnu.tar.gz -R cloudhal-dev/evapod
```

**The files for Linux can be built again.** The same commit gives the same bytes in the image that
[`release.yml`](../.github/workflows/release.yml) names, with `release/build.sh x86_64-unknown-linux-gnu`. So
nobody has to believe GitHub about them. For macOS we do not promise that.

**The container image** is a file of the release too, `evapod-0.0.1-container.tar`, and it is checked in the same way. What has its digest on
`ghcr.io` is the same image; [container.md](container.md#checking-the-image) says how to compare.

## From crates.io

evapod goes there as well, so that nobody else can offer something under this name. 0.0.1 is the first there.

`cargo binstall evapod` (cargo-binstall 1.31 or newer) fetches the archive of the release and wants both proofs: our signature for that
archive, and GitHub's attestation that the file comes from our repository. If one of them is missing it fails: it builds nothing and takes nothing from
others, unless you say so with `--strategies` or `--skip-signatures`. 1.30 checks only our signature, 1.4 to 1.29 refuse to install it,
**and still older ones check nothing.** It warns about our key because it is of the kind Ed25519, as OpenSSH makes them; that is no sign of a false file.

`cargo install evapod --locked` builds it on your machine. **What it builds does not carry our signature.**

Both begin at crates.io, and the key that cargo-binstall uses is in the package there. So neither protects against somebody who has taken over the account
that publishes. crates.io knows people by their GitHub account. An archive that you check with a key you had before does protect you.

## Versions

`MAJOR.MINOR.PATCH`. Before 1.0:

- **0.0.x** is for trying evapod. Every one of these versions can change anything, the protocol too, and the changelog then says what to do,
  first of all. Update the gateway and its agents together. What is promised below begins with 0.1.
- **PATCH** (0.1.1) only repairs. Nobody has to change anything.
- **MINOR** (0.2.0) can bring something new, and something that needs a hand. The changelog then says what to do, first of all.

A command, an option or a field of a configuration file goes away in two steps: one release says that it will and still
accepts it, and a later one, a minor version, takes it out. The protocol has its own rule: a gateway speaks the version before
its own for at least six months (RFC 0001, section 11), so update the gateway first.

There is no calendar. 0.1 comes when nothing is left in its milestone but the release itself, a version 0.0.x when there is something to try and people who did not
write it have found no reason against it. For a high or critical security defect we aim at 72 hours, also before 0.1.
Only the newest one gets repairs.

[CHANGELOG.md](../CHANGELOG.md) is written by hand, in words for people who use evapod, with the change itself. The section of a
version becomes the text of its release, where only whole addresses work as links.

## Making a release

1. With one pull request, set the version in `Cargo.toml`, there also in the line of `evapod-core`, and in `Cargo.lock`, and turn "Unreleased" in `CHANGELOG.md` into
   `## 0.1.0 (2027-01-31)`. The checks fail when the changelog says nothing about the version, because a tag cannot be repaired.
2. Tag that commit on `main` and push the tag. A tag cannot be moved or deleted afterwards, so fetch first and look whether the version is there:

   ```bash
   git fetch origin && git show origin/main:Cargo.toml | grep '^version'
   ```

   ```bash
   git tag v0.1.0 origin/main
   ```

   ```bash
   git push origin v0.1.0
   ```

3. The workflow builds for Linux and macOS and makes a **draft** that only maintainers see. If a Mac was missing, run
   the failed jobs again.
4. Sign it. The script first checks that the tag is on `main`, that the draft has exactly the files it should have, and
   GitHub's attestation for each. Then it asks for the passphrase twice: for `SHA256SUMS`, and for a signature of each archive
   that `cargo binstall` looks at.

   ```bash
   release/sign.sh v0.1.0 ~/.ssh/evapod-release
   ```

5. Read the draft, and publish it with the command that the script printed. Afterwards nobody can exchange a file, we neither: "Immutable releases" is
   switched on. A mistake needs a new version.
6. That starts [`image.yml`](../.github/workflows/image.yml), which copies the container image from the release to `ghcr.io`. If it fails, run it
   again; it builds nothing, and an old version that comes again does not take the place of a newer one.
7. Make the formula for Homebrew, and open a pull request with it in [homebrew-tap](https://github.com/cloudhal-dev/homebrew-tap). The script
   looks at our signature first:

   ```bash
   gh release download v0.1.0 -R cloudhal-dev/evapod -D release-files
   ```

   ```bash
   release/formula.sh release-files > ../homebrew-tap/Formula/evapod.rb
   ```

8. Publish on crates.io, by hand, and only after step 5: the package points to the archives of the release. What is there stays there.
   First look, in a copy of the repository without changes of yours. This publishes nothing:

   ```bash
   git switch --detach v0.1.0
   ```

   ```bash
   cargo publish --workspace --locked --dry-run
   ```

   Then make a token on [crates.io](https://crates.io/settings/tokens/new) that ends tomorrow (one that ends today has ended already) and may only do `publish-update` for `evapod` and
   `evapod-core`; the first time it needs `publish-new`. The account needs an e-mail address that was confirmed. No workflow gets a token.

   ```bash
   cargo login
   ```

   ```bash
   cargo publish --workspace --locked --no-verify
   ```

   `--no-verify` leaves out only the build that `--dry-run` has done.

   ```bash
   cargo logout
   ```

   Take the token back on the same page at once. If it stops after `evapod-core`, go on with `cargo publish -p evapod --locked`. Then try
   `cargo binstall evapod` on a machine that has none.

## The key

A person makes it on their own machine, with a passphrase, and it never goes to GitHub:

```bash
ssh-keygen -t ed25519 -f ~/.ssh/evapod-release -C evapod-release
```

The public half goes into `release/signers` and into `SIGNERS` in `release/install.sh` with one pull request, as one line, without the comment at
its end. The checks compare the two:

```text
evapod namespaces="evapod-release" ssh-ed25519 AAAA...
```

`pubkey` in `crates/evapod/Cargo.toml` has room for one only: the key that signs the next release.

The list has one key now, with the fingerprint `SHA256:OpOzzw9BfkpOr9CiBP2xY3yB0lJ3et00n5L13NmsYNU`.

- **Make two,** and keep the second one somewhere else, such as on a USB stick in a drawer. An evapod trusts only the
  keys that were on the list when it was built. If the only key is lost, no installed evapod can check a new
  release any more.
- **To replace a key,** add the new one, make a release that is still signed with the old one, and take the old
  one out later.
- **If a key is stolen,** take it out at once, release with the other one, and say so in a security advisory:
  installed versions go on trusting it until they are updated.

## What the first releases have to show

0.0.1 went the whole way on 2026-12-30: the draft, the signature, publishing, the copy of the image, and the formula. Afterwards an AI agent installed it from
GitHub as anybody would: with `install.sh` as root in containers with Debian 12 and Ubuntu 24.04 and without `sudo` on a Mac with Apple's processor, with Homebrew on that Mac,
and as an image on a server with Intel's processor.

On 2026-12-31 it went to crates.io. The agent then installed it from there in containers with Debian 12 on Intel's processor: `cargo binstall evapod`
(1.31) found both proofs and installed the program of the release, and `cargo install evapod --locked` built one that starts.

Not tried yet:

- Installing on Linux with an ARM processor and, from GitHub, on a Mac with Intel's. The programs themselves were started there: the first in the job
  that built it, the second on a Mac with Apple's processor, which translates it.
- Both ways from crates.io on a Mac.

Left before 0.1: a second key in `release/signers`, for the day on which the first one is lost.

The programs for macOS are not notarized by Apple. A browser marks what it downloads, and macOS then refuses to
start it. [RFC 0002](rfcs/0002-installing.md) has ways to install that do not go through a browser.
