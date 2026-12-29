#!/bin/bash
# Installs the archives for macOS in dist/ with the real Homebrew, from a tap and with a key that exist only here. For a machine
# that is thrown away afterwards: it leaves nothing, but it does install evapod for a moment. Usage: release/try-formula.sh
set -euo pipefail
cd "$(dirname "$0")/.."
die() { echo "FAILED  $*" >&2; exit 1; }
! command -v evapod >/dev/null || die "there is an evapod on this machine already"
work=$(mktemp -d) tap=evapod-trial/tap
cleanup() {
  brew uninstall --formula $tap/evapod >/dev/null 2>&1 || true
  brew untap $tap >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1
mkdir "$work/release"
cp dist/*-apple-darwin.tar.gz "$work/release/"
(cd "$work/release" && shasum -a 256 *.tar.gz > SHA256SUMS)
ssh-keygen -q -t ed25519 -N '' -f "$work/key"
echo "evapod namespaces=\"evapod-release\" $(cut -d' ' -f1,2 "$work/key.pub")" > "$work/signers"
if release/formula.sh "$work/release" "$work/signers" > "$work/none" 2>/dev/null; then die "it takes a list without a signature"; fi
ssh-keygen -q -Y sign -n evapod-release -f "$work/key" "$work/release/SHA256SUMS"
if release/formula.sh "$work/release" > "$work/none" 2>/dev/null; then die "it takes the signature of a stranger"; fi
[ ! -s "$work/none" ] || die "it printed a formula all the same"

brew tap-new --no-git $tap >/dev/null
folder=$(brew --repository)/Library/Taps/evapod-trial/homebrew-tap/Formula
mkdir -p "$folder"
release/formula.sh "$work/release" "$work/signers" "file://$work/release" > "$folder/evapod.rb"
brew style $tap
# As people type it. The full name is also what makes Homebrew trust this one formula.
brew install $tap/evapod
[ -z "$(xattr "$(brew --prefix)/bin/evapod" | grep quarantine)" ] || die "macOS would ask before it starts"
evapod --version
brew test $tap/evapod
echo "ok      Homebrew installs it, and it starts"

rm -rf "$(brew --cache $tap/evapod)"
brew uninstall $tap/evapod >/dev/null
for archive in "$work"/release/*.tar.gz; do echo x >> "$archive"; done
if brew install $tap/evapod >"$work/refused" 2>&1; then die "it installs an archive that was changed"; fi
grep -iE "sha-?256|checksum" "$work/refused" || { cat "$work/refused"; die "it refused for another reason"; }
echo "ok      it refuses an archive that was changed"
