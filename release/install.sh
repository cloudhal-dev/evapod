#!/bin/sh
# Installs evapod on Linux or a Mac: fetches a release, checks our signature and the file, and puts one program in place.
# If anything does not fit, it installs nothing. It asks for no password, starts nothing and changes no other file.
#
#   sh install.sh [--to <folder>] [--version <0.1.0>]
#
# docs/releasing.md says what it does not protect against, and how to check all by hand.
set -eu
umask 022
unset GREP_OPTIONS
export LC_ALL=C

# The same keys as in release/signers. A trial compares them, and changes these lines in a copy of its own.
SIGNERS='evapod namespaces="evapod-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK1cfgjUDTGu2rMHneYGaRZls3x+wG4Rr7g5L9PSVeNe'
RELEASES=https://github.com/cloudhal-dev/evapod/releases
PROTOCOL='=https'
FOLDER=/usr/local/bin
PATIENCE=30

die() {
  echo "evapod was not installed: $*" >&2
  exit 1
}

need() { # <program> [its package]
  command -v "$1" >/dev/null 2>&1 || die "it needs $1. Install ${2:-$1} first"
}

# Whoever sends the files could send without an end, or so slowly that it never ends.
fetch() { # <name> <blocks, of 512 or 1024 bytes as the shell likes>
  (
    ulimit -f "$2" 2>/dev/null || :
    exec curl -q --proto "$PROTOCOL" --tlsv1.2 -fsSL --retry 2 --connect-timeout 20 \
      --speed-limit 1000 --speed-time "$PATIENCE" -o "$work/$1" "$from/$1"
  ) || die "cannot fetch $from/$1. Is this machine online, and is that release on $RELEASES?"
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

# Whether nobody but root can change what lies at this path. If not, `open` says where. A folder above it may be like /tmp,
# where others cannot touch what is root's. The path itself may not: others could put something into it after this.
only_root() { # <path without links>
  open=$1 sticky=0
  flags=-ldn
  if [ $system = apple-darwin ]; then flags=-lden; fi # shows the access lists as well
  while :; do
    # shellcheck disable=SC2012 # `find` is missing on small systems, and only the first ten letters count.
    ls $flags "${open:-/}" | awk -v sticky=$sticky '
      NR == 1 { fine = $3 == 0 && (substr($1, 6, 1) substr($1, 9, 1) !~ /w/ || (sticky && substr($1, 10, 1) ~ /[tT]/)) }
      NR > 1 && / allow / { fine = 0 }
      END { exit !fine }' || return 1
    [ -n "$open" ] || return 0
    open=${open%/*} sticky=1
  done
}

find_target() {
  machine=$(uname -m)
  case $(uname -s) in
    Linux)
      # The programs need the C library of a system from 2020 or later.
      libc=$(getconf GNU_LIBC_VERSION 2>/dev/null) ||
        die "this system has no glibc, as Alpine has none, and there is no evapod for it yet"
      ! is_older "${libc#glibc }.0" 2.31.0 || die "this system is too old: it has $libc, and evapod needs 2.31"
      [ "$(getconf LONG_BIT)" = 64 ] || die "this system has 32 bits, and there is no evapod for it"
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

# Sets `to` to a path without links, and `base` to the part of it that exists. Nothing is made before all is checked.
find_folder() {
  case $to in /*) ;; *) to=$PWD/$to ;; esac
  base=$to rest=
  while [ ! -e "$base" ] && [ ! -L "$base" ]; do
    rest=/${base##*/}$rest
    base=${base%/*}
    [ -n "$base" ] || base=/
  done
  case $rest/ in */../*) die "$to does not exist. Name it without .." ;; esac
  [ -d "$base" ] || die "$base is no folder"
  base=$(cd -P "$base" && pwd -P) || die "you may not look into $to"
  base=${base%/}
  to=$base$rest
  if [ ! -w "${base:-/}" ]; then
    [ "$me" != 0 ] || die "not even root can write to $to. Take another folder with --to"
    die "you may not write to $to. Use sudo, or another folder: --to \"\$HOME/.local/bin\""
  fi
  [ ! -L "$to/evapod" ] || die "$to/evapod is a link, so something else put it there, such as Homebrew. Update it with that, or take the link away"
  [ ! -d "$to/evapod" ] || die "$to/evapod is a folder"
  if [ "$me" = 0 ]; then
    # Otherwise somebody else could change a program that root runs.
    only_root "$base" || die "others than root can change ${open:-/}. Leave out sudo, or take another folder with --to"
    [ ! -e "$to/evapod" ] || only_root "$to/evapod" || die "others than root can change $to/evapod. Take it away first"
  fi
}

main() {
  to=$FOLDER wanted=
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

  # Root takes the programs of the system, and none from a folder of somebody else.
  search=$PATH system_path=/usr/bin:/bin:/usr/sbin:/sbin
  me=$(PATH=$system_path; id -u) || die "it cannot find out who you are"
  if [ "$me" = 0 ]; then PATH=$system_path; fi
  need awk
  need curl
  need tar
  need ssh-keygen "openssh-client, on some systems openssh-clients,"
  command -v sha256sum >/dev/null 2>&1 || need shasum
  find_target
  find_folder

  # On the same disk as the target, so that the last step is one that cannot stop halfway.
  work=$(mktemp -d "$base/.evapod-install.XXXXXX") || die "cannot write to ${base:-/}. Is the disk full?"
  trap 'rm -rf "${work:?}"' EXIT
  trap 'exit 130' HUP INT TERM

  if [ -n "$wanted" ]; then from=$RELEASES/download/v$wanted; else from=$RELEASES/latest/download; fi
  fetch SHA256SUMS 100
  fetch SHA256SUMS.sig 100
  echo "$SIGNERS" > "$work/signers"
  ssh-keygen -Y verify -f "$work/signers" -I evapod -n evapod-release -s "$work/SHA256SUMS.sig" \
    < "$work/SHA256SUMS" > "$work/said" 2>&1 || {
    cat "$work/said" >&2
    die "the list of files has no signature of ours. If a release came out this minute, try again in five. If ssh-keygen does not know -Y, it is older than 8.2 and has to be updated first"
  }

  # The version comes out of the signed list, so what we say about it is true. But an old list is signed too.
  archive=$(cut -d ' ' -f 3 "$work/SHA256SUMS" | grep -E "^evapod-[0-9.]+-$target\.tar\.gz$") ||
    die "this release has no archive for $target"
  version=${archive#evapod-}
  version=${version%"-$target.tar.gz"}
  is_version "$version" || die "the list of files is not as it should be"
  [ -z "$wanted" ] || [ "$wanted" = "$version" ] || die "instead of $wanted there came $version"
  before=
  if [ -e "$to/evapod" ]; then
    before=$("$to/evapod" --version 2>/dev/null) || before=
    before=${before#evapod }
    is_version "$before" || before=
    if [ -z "$wanted" ]; then
      [ -n "$before" ] || die "$to/evapod does not say which version it is, so this could be a step back. If you want it: --version $version"
      ! is_older "$version" "$before" ||
        die "there is evapod $before already, and the newest release is $version, which is older. If you want that: --version $version"
    fi
  fi

  # Not `latest` again, which may be another one by now.
  from=$RELEASES/download/v$version
  fetch "$archive" 40000
  listed=$(grep -F "  $archive" "$work/SHA256SUMS" | cut -d ' ' -f 1)
  [ "$(sha256 "$work/$archive")" = "$listed" ] ||
    die "$archive is NOT the file that we signed. Try again, and if it stays so, please tell us: https://github.com/cloudhal-dev/evapod/security"
  tar -xzf "$work/$archive" -C "$work" "evapod-$version-$target/evapod" || die "cannot unpack $archive. Is the disk full?"
  new=$work/evapod-$version-$target/evapod
  chmod 755 "$new"
  [ "$("$new" --version)" = "evapod $version" ] ||
    die "the program does not run here. If the disk of $to does not allow programs (noexec), take another folder with --to"
  mkdir -p "$to" || die "cannot make $to"
  mv -f "$new" "$to/evapod"
  rm -rf "${work:?}"

  echo "evapod $version is in $to${before:+, where $before was}. Its signature is ours."
  if [ -n "$before" ]; then echo "What runs already goes on with the old one until you restart it."; fi
  # With sudo, this is not the PATH of the person.
  if [ -z "${SUDO_USER:-}" ]; then
    found=$(PATH=$search; command -v evapod) || found=
    if [ -z "$found" ]; then
      echo "Your shell does not look into that folder yet: add it to PATH."
    elif ! [ "$found" -ef "$to/evapod" ]; then
      echo "But your shell takes $found. Put $to before it in PATH."
    fi
  fi
  echo "What to do next: https://github.com/cloudhal-dev/evapod#setting-up-a-site"
}

# In braces and at the end, so that a script that was cut off does nothing.
{ main "$@"; }
