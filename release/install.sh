#!/bin/sh
# Installs evapod on Linux or a Mac: fetches a release, checks our signature and the file, and puts one program in place.
# If anything does not fit, it installs nothing. It asks for no password, starts nothing and changes no other file.
#
#   sh install.sh [--to <folder>] [--version <0.1.0>]
#
# It protects against a false archive, and not against a false copy of itself: docs/releasing.md says how to check all by hand.
set -eu
umask 022

# The same keys as in release/signers. A trial compares them.
SIGNERS='evapod namespaces="evapod-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK1cfgjUDTGu2rMHneYGaRZls3x+wG4Rr7g5L9PSVeNe'
RELEASES=https://github.com/cloudhal-dev/evapod/releases
PROTOCOL='=https'

die() {
  echo "evapod was not installed: $*" >&2
  exit 1
}

need() { # <program> <where it comes from>
  command -v "$1" >/dev/null 2>&1 || die "it needs $1${2:+, from the package $2}"
}

fetch() { # <name>
  curl --proto "$PROTOCOL" --tlsv1.2 -fsSL --retry 2 --connect-timeout 20 -o "$work/$1" "$from/$1" ||
    die "cannot fetch $from/$1"
}

sha256() { # <file>
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d ' ' -f 1
}

# Whether version $1 is lower than $2, both like 0.1.0.
is_older() {
  echo "$1 $2" | awk '{ split($1, a, "."); split($2, b, "."); for (i = 1; i <= 3; i++) if (a[i] + 0 != b[i] + 0) exit !(a[i] + 0 < b[i] + 0); exit 1 }'
}

is_version() {
  echo "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'
}

find_target() {
  machine=$(uname -m)
  case $(uname -s) in
    Linux)
      # The programs need the C library of a system from 2020 or later.
      libc=$(getconf GNU_LIBC_VERSION 2>/dev/null) ||
        die "this system has no glibc, as Alpine has none, and there is no evapod for it yet"
      ! is_older "${libc#glibc }.0" 2.31.0 || die "this system is too old: it has $libc, and evapod needs 2.31"
      system=unknown-linux-gnu
      ;;
    Darwin)
      # A shell that was made for Intel says so on a Mac with Apple's processor too.
      if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null)" = 1 ]; then machine=arm64; fi
      system=apple-darwin
      ;;
    *) die "there is no evapod for $(uname -s)" ;;
  esac
  case $machine in
    x86_64 | amd64) target=x86_64-$system ;;
    aarch64 | arm64) target=aarch64-$system ;;
    *) die "there is no evapod for a processor of the kind $machine" ;;
  esac
}

main() {
  to=/usr/local/bin wanted=
  while [ $# -gt 0 ]; do
    case $1 in
      --to | --version) [ $# -ge 2 ] && [ -n "$2" ] || die "$1 needs a value" ;;
    esac
    case $1 in
      --to) to=$2; shift 2 ;;
      --version) wanted=${2#v}; is_version "$wanted" || die "a version looks like 0.1.0"; shift 2 ;;
      *) die "it does not know $1; there are --to <folder> and --version <0.1.0>" ;;
    esac
  done
  case $to in /*) ;; *) to=$PWD/$to ;; esac

  find_target
  need curl curl
  need tar tar
  need ssh-keygen openssh-client
  command -v sha256sum >/dev/null 2>&1 || need shasum
  mkdir -p "$to" 2>/dev/null && [ -w "$to" ] ||
    die "you may not write to $to. Use sudo, or another folder: --to \"\$HOME/.local/bin\""
  [ ! -d "$to/evapod" ] || die "$to/evapod is a folder"

  # In the same folder, so that the last step is one that cannot stop halfway.
  work=$(mktemp -d "$to/.evapod-install.XXXXXX")
  trap 'rm -rf "${work:?}"' EXIT
  trap 'exit 130' HUP INT TERM

  if [ -n "$wanted" ]; then from=$RELEASES/download/v$wanted; else from=$RELEASES/latest/download; fi
  fetch SHA256SUMS
  fetch SHA256SUMS.sig
  echo "$SIGNERS" > "$work/signers"
  ssh-keygen -Y verify -f "$work/signers" -I evapod -n evapod-release -s "$work/SHA256SUMS.sig" \
    < "$work/SHA256SUMS" > "$work/said" 2>&1 || {
    cat "$work/said" >&2
    die "the list of files has no signature of ours. If ssh-keygen does not know -Y, it is older than 8.2 and has to be updated first"
  }

  # The version comes out of the signed list, so nobody can hand us an old release under a new name.
  archive=$(cut -d ' ' -f 3 "$work/SHA256SUMS" | grep -E "^evapod-[0-9.]+-$target\.tar\.gz$") ||
    die "this release has no archive for $target"
  version=${archive#evapod-}
  version=${version%"-$target.tar.gz"}
  is_version "$version" || die "the list of files is not as it should be"
  [ -z "$wanted" ] || [ "$wanted" = "$version" ] || die "instead of $wanted there came $version"
  before=$("$to/evapod" --version 2>/dev/null | cut -d ' ' -f 2) || before=
  if [ -z "$wanted" ] && is_version "$before" && is_older "$version" "$before"; then
    die "there is evapod $before already, and the newest release is $version, which is older. If you want that: --version $version"
  fi

  fetch "$archive"
  listed=$(grep -F "  $archive" "$work/SHA256SUMS" | cut -d ' ' -f 1)
  [ "$(sha256 "$work/$archive")" = "$listed" ] || die "$archive is NOT the file that we signed"
  tar -xzf "$work/$archive" -C "$work" "evapod-$version-$target/evapod" || die "cannot unpack $archive"
  new=$work/evapod-$version-$target/evapod
  chmod 755 "$new"
  [ "$("$new" --version)" = "evapod $version" ] || die "the program does not run on this machine"
  mv -f "$new" "$to/evapod"

  echo "evapod $version is in $to${before:+, where $before was}. Its signature is ours."
  case :$PATH: in
    *:"$to":*) ;;
    *) echo "Your shell does not look into that folder yet: add it to PATH." ;;
  esac
  if [ -n "$before" ]; then echo "What runs already goes on with the old one until you restart it."; fi
  echo "What to do next: https://github.com/cloudhal-dev/evapod#setting-up-a-site"
}

# The last line, so that half a script does nothing.
main "$@"
