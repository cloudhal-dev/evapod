#!/bin/bash
# Prints the formula for Homebrew, from the signed list of files of a release. Without a good signature it prints nothing.
# Usage: release/formula.sh <folder with SHA256SUMS and SHA256SUMS.sig> [list of signers] [where the archives are]
# The last two are for trying it before there is a release.
set -euo pipefail
die() { echo "$*" >&2; exit 1; }
[ $# -ge 1 ] || die "usage: release/formula.sh <folder with SHA256SUMS and SHA256SUMS.sig>"
sums=$1/SHA256SUMS signers=${2:-$(dirname "$0")/signers}
ssh-keygen -Y verify -f "$signers" -I evapod -n evapod-release -s "$sums.sig" < "$sums" >&2 \
  || die "SHA256SUMS has no signature of ours"
line='^([0-9a-f]{64})  evapod-([0-9]+\.[0-9]+\.[0-9]+)-(aarch64|x86_64)-apple-darwin\.tar\.gz$'
version='' arm='' intel=''
while IFS= read -r entry; do
  [[ $entry =~ $line ]] || continue
  [ -z "$version" ] || [ "$version" = "${BASH_REMATCH[2]}" ] || die "SHA256SUMS names more than one version"
  version=${BASH_REMATCH[2]}
  if [ "${BASH_REMATCH[3]}" = aarch64 ]; then arm=${BASH_REMATCH[1]}; else intel=${BASH_REMATCH[1]}; fi
done < "$sums"
[ -n "$arm" ] && [ -n "$intel" ] || die "SHA256SUMS does not name both archives for macOS"
from=${3:-https://github.com/cloudhal-dev/evapod/releases/download/v$version}
cat <<END
# Made by release/formula.sh in https://github.com/cloudhal-dev/evapod. Do not change it by hand.
class Evapod < Formula
  desc "Puts your own web server on a public host name without opening a port"
  homepage "https://github.com/cloudhal-dev/evapod"
  version "$version"
  license "Apache-2.0"

  if Hardware::CPU.arm?
    url "$from/evapod-$version-aarch64-apple-darwin.tar.gz"
    sha256 "$arm"
  else
    url "$from/evapod-$version-x86_64-apple-darwin.tar.gz"
    sha256 "$intel"
  end

  depends_on :macos

  def install
    bin.install "evapod"
    pkgshare.install "service"
    prefix.install "THIRD-PARTY-LICENSES"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/evapod --version")
    system bin/"evapod", "keygen", testpath/"agent.key"
    assert_path_exists testpath/"agent.key"
  end
end
END
