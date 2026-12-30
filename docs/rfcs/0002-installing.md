# RFC 0002: how people get evapod

- Status: **Accepted**, 2026-12-29, with a container image on ghcr.io as one of the ways for 0.1. It decides nothing about how a release is made; that is in [releasing](../releasing.md).
- Prices, rules and versions of others were read on that day.

## Summary

The signed archives on this repository's release page are evapod. Every other way leads to the same files and checks them, or
says clearly that it does not.

| Way | For whom | When |
|---|---|---|
| Archive from the release page, checked with `evapod verify` or OpenSSH | everybody; the way that all others go back to | 0.1 |
| `install.sh`, one line in a terminal | a server, and a Mac without Homebrew | 0.1 |
| Our own Homebrew tap | the Mac | 0.1 |
| crates.io | people with Rust; and so that nobody else has the name | with 0.1, never before |
| A container image on `ghcr.io` | servers on which everything runs in containers | 0.1 |
| Homebrew's own collection, packages of distributions | | when others want evapod there |

## What decides

evapod holds keys and sees what visitors send. So the first question is who can give somebody a false evapod, and only the
second one how short the command is.

- Our releases have **two proofs**: a signature with a key that GitHub does not have, and GitHub's attestation. A way that
  carries neither is weaker than the archive.
- evapod must work on a small server. Building it there does not: it takes 8 minutes and several GB of memory on a laptop.
- We are few. Each way has to be kept working for years.

## The ways

### Archives on GitHub

Four files, for Linux and macOS on both processors, about 10 MB unpacked. The Linux ones run on systems from 2020 on and can be
built again byte for byte. "Immutable releases" will be switched on, so that nobody can exchange a file afterwards. The text can still be
changed, and a release can be deleted.

A browser marks what it downloads, and macOS then refuses a program that Apple has not checked. `curl` and Homebrew's formulae do
not set that mark. So 0.1 goes without Apple's paid check, and the page says to use one of these two on a Mac.

### `install.sh`

It is one of the files of the release. It finds out the system, fetches the archive with `SHA256SUMS` and its signature, checks
both with `ssh-keygen` against the key that is **written in the script**, and puts the program into `/usr/local/bin` or a folder that
the person names. If anything does not fit, it installs nothing. It changes nothing else: no service, no `PATH`, no `sudo` by itself.
The script is on the signed list too, and `release/sign.sh` compares it with the one in the repository. It does not replace a newer evapod by an
older one unless somebody names the version.

Whoever has taken over our GitHub account can also change the script. It protects against a false archive, not against a false
script, and the page says so. Somebody who has evapod already is protected better: `evapod verify` has the key built in.

### Homebrew

`brew install cloudhal-dev/tap/evapod`, from a repository `homebrew-tap` of ours. The formula takes the archive of the release and
names its SHA-256, and after each release a person opens a pull request there. A workflow would need a token for a second
repository, and that is one more secret to lose. With the full name, Homebrew since version 6 trusts this one formula and nothing
else of ours. Homebrew does not look at our signature; the SHA-256 is as good as the pull request that brought it.

Homebrew's own collection builds everything from source. From somebody who brings their own project it wants 225 stars, or 90 forks or
watchers, and a repository that is older than 30 days. That is for later, and for somebody else to do.

### crates.io

Not as the main way: `cargo install` builds everything on the person's machine, and what is there does not carry our signature.
But a program with our name by somebody else would be the worst false evapod of all, and names go to whoever comes first.
crates.io does not allow a package that only holds a name. So the **real** program goes there, with 0.1:

- `evapod`, and `evapod-core` because `evapod` needs it. Its first line says that it is a part of evapod and promises nothing to others who
  build on it.
- A person publishes, by hand, after the release is signed, with a token that is taken back the same day. **This does not protect against somebody
  who takes over the GitHub account:** crates.io knows people only by their GitHub login. It only keeps a workflow that was changed
  unnoticed from publishing by itself. So `cargo install` stays weaker than the archive, and the page says that.
- `cargo binstall evapod` fetches our archive instead of building, and it can check an SSH signature and GitHub's attestation together. That
  protects against a false archive on GitHub, but not against a false package on crates.io, because the package says which key is ours. It wants a signature for each archive, in a form of its own, so `release/sign.sh` has to make those too.
- A version can be withdrawn, but stays there. A whole package can be deleted within 72 hours, and later only when hardly anybody uses
  it. Then the name is free again for anybody.

It needs an account in a person's name, and the packages have to be tried without publishing first: today `evapod` reads
`release/signers`, which lies outside of its folder and would be missing.

### A container image

`ghcr.io/cloudhal-dev/evapod:0.1.0`, for both processors. It holds the two programs for Linux from the archives, unchanged, on Debian's C
library, without a shell and without OpenSSL. [container.md](../container.md) says how to run it.

- The image is also a **file of the release**, and so it has the same two proofs. A workflow copies it to `ghcr.io` when a person has signed and
  published the release, after a look at our signature, and builds nothing. So no image can be seen before that, and no secret is needed.
- `ghcr.io` belongs to the GitHub account. Somebody who takes that over can put another image under the same name. **Docker does not look
  at our signature**, so the page shows how to get the digest out of the signed file, and to run exactly that one.
- There is no `latest`. `0.1` follows the repairs and never goes back, and a new minor version, which can need a hand, comes only when somebody asks for it.
- The engine `cloudflare` needs `cloudflared`, and that is not in the image.
- It is one more thing to repair within 72 hours: a defect in the C library that reaches evapod needs a new version of ours.

### Not now

- **`.deb` and `.rpm`.** Worth it only with a repository that brings updates, and that is a server of its own with a key of its own.
- **An evapod that updates itself.** RFC 0001, section 10 plans the command. It comes after 0.1, because the first release has nothing
  to update from.

## What speaks against it

- `install.sh` teaches people to run a script that they have not read, and protects somebody new no better than the archive does. It is there
  because the archive takes five commands, and people skip the checks when they are work.
- Both names on crates.io are free today, and this text says that we want them. An early version of the real program would be allowed there
  before 0.1. We wait all the same: whoever installs it would have something that is not for use yet.
- If two ways are enough for the beginning, they are the archive and the tap, and `install.sh` follows later.

## Decided with the acceptance

1. The table above, in this order. The first proposal had left the container image for later; the maintainer wanted it with 0.1.
2. crates.io with 0.1, by hand, by a person.
3. No paid check by Apple for 0.1.

## Changed since

On 2026-12-30 the maintainer decided to publish versions 0.0.x before 0.1, for trying evapod. They come as archives, with `install.sh`, in our
Homebrew tap and as a container image. People who did not write evapod, or agents that
did not, look for reasons against each of these versions first. "Immutable releases" was switched on before the first one, 0.0.1.

On 2026-12-31 the maintainer decided that crates.io does not wait for 0.1 either, against point 2 and the table: 0.0.1 is public, so its name
is known, and somebody else could take it. What spoke against it, that people would have something that is not for use yet, now holds for every way.
