---
name: release
description: Prepares a release of evapod up to the point where a person has to sign it. Use it only when a maintainer asks for a release.
---

# A release

[docs/releasing.md](../../../docs/releasing.md) is the full text. An agent prepares, a person decides, signs and publishes.

1. Is everything in the milestone closed that is not about the release itself? For a version 0.0.x the milestone may stay open; let agents who did not write evapod look for reasons against the release instead. Are the required checks green on `main`? Run `scripts/advisories.sh`: nothing may be open.
2. Choose the number by the rules under "Versions" in `docs/releasing.md`.
3. One pull request: the version in `Cargo.toml` (twice, the second is at `evapod-core`) and `Cargo.lock`, and in `CHANGELOG.md` the heading "Unreleased" becomes `## 0.1.0 (2027-01-31)`, with a new
   empty "Unreleased" above it. `release/notes.sh 0.1.0` prints what people will read; its links have to be whole addresses. Read it as
   somebody who only uses evapod: what do they have to do?
4. **Ask the maintainer for the tag.** It cannot be moved or deleted afterwards.
5. The workflow makes a draft. Check: four archives, the image, `install.sh` and `SHA256SUMS`, the text, and each archive starts on its system.
6. **The maintainer signs** with `release/sign.sh`, in their own terminal, and publishes. Never open the private key and never ask for the
   passphrase.
7. From 0.1 on, **the maintainer publishes on crates.io** too, by hand, with a token that they take back at once. Never ask for the token, and never publish there yourself.
8. Afterwards: install it as a new user would, `evapod verify` a file, and update what `docs/` says about versions.
