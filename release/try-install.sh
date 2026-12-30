#!/bin/bash
# Tries release/install.sh against made-up releases on this machine, signed with keys that exist only here: what is right gets
# installed, and nothing else does. Usage: release/try-install.sh [folder with real archives for this system]
# SHELLS="dash bash" says which shells read the script; without it, `sh`. As root it tries what only matters there, and without
# root what needs false programs in PATH, because root does not look there. So a whole trial is one of each.
set -euo pipefail
unset SUDO_USER # with it, the script says less
cd "$(dirname "$0")/.."
real=${1:+$(cd "$1" && pwd)}
work=$(cd "$(mktemp -d)" && pwd -P)
server=
trap '[ -z "$server" ] || { kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true; }; chmod -R u+w "${work:?}"; rm -rf "${work:?}"' EXIT
failed=0
ok() { echo "ok      $1"; }
bad() { echo "FAILED  $1"; sed 's/^/        /' "$work/said"; failed=1; }

case $(uname -s) in Linux) target=$(uname -m)-unknown-linux-gnu ;; *) target=$(uname -m | sed s/arm64/aarch64/)-apple-darwin ;; esac
for key in ours second stranger; do ssh-keygen -q -t ed25519 -N '' -f "$work/$key"; done
sign() { # <folder> [key] [what for]
  (cd "$1" && if command -v sha256sum >/dev/null; then sha256sum -- *.tar.gz; else shasum -a 256 -- *.tar.gz; fi > "$work/sums")
  mv -f "$work/sums" "$1/SHA256SUMS"
  resign "$@"
}
resign() { ssh-keygen -q -Y sign -n "${3:-evapod-release}" -f "${2:-$work/ours}" - < "$1/SHA256SUMS" > "$1/SHA256SUMS.sig" 2>/dev/null; }
# <version> [real]: a release in $work/www/download/v<version>
release() {
  local folder=$work/www/download/v$1 name=evapod-$1-$target
  mkdir -p "$folder" "$work/$name"
  # Not executable, as if something had gone wrong with it.
  printf '#!/bin/sh\necho "evapod %s"\n' "$1" > "$work/$name/evapod"; chmod 600 "$work/$name/evapod"
  if [ "${2:-}" = real ]; then cp "$real/$name.tar.gz" "$folder/"; else tar -czf "$folder/$name.tar.gz" -C "$work" "$name"; fi
  echo other > "$folder/evapod-$1-other.tar.gz"
  sign "$folder"
}
release 0.1.0; release 0.2.0; release 0.10.0
cat > "$work/server.py" <<'P'
"""Serves a folder. `latest` has the version that is the latest. `how` has a file and what is wrong with it."""
import http.server, os, socketserver, sys, time
class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        self.path = self.path.replace("/latest/download/", f"/download/v{open('latest').read().strip()}/")
        file, how = (open("how").read().split() + ["", ""])[:2]
        if not how or not self.path.endswith("/" + file):
            return super().do_GET()
        body = open("." + self.path, "rb").read()
        open("asked", "w").close()
        self.send_response(200)
        try:
            if how == "huge":  # and it does not say so before
                self.end_headers()
                for _ in range(640): self.wfile.write(b"0" * 65536)
                return
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            if how == "half": self.wfile.write(body[: len(body) // 2])
            if how == "moves": self.wfile.write(body); open("latest", "w").write("0.10.0")
            if how == "late": time.sleep(1); self.wfile.write(body)
            if how == "drips":
                for byte in body: self.wfile.write(bytes([byte])); time.sleep(0.3)
        except OSError: pass
    def log_message(self, *_): pass
os.chdir(sys.argv[1])
# Not HTTPServer: it asks the DNS for its own name first, and some machines wait long for that.
class Server(socketserver.ThreadingTCPServer): daemon_threads = True
server = Server(("127.0.0.1", 0), Handler)
print(server.server_address[1], flush=True)
server.serve_forever()
P
www=$work/www; echo 0.2.0 > "$www/latest"; : > "$www/how"
python3 "$work/server.py" "$www" > "$work/port" & server=$!
for _ in $(seq 100); do [ -s "$work/port" ] && break; sleep 0.1; done
[ -s "$work/port" ] || { echo "FAILED  the server of the trial does not start"; exit 1; }

# The script has no switch for another address or key, so that nobody can be talked into using it. So the trial makes copies.
python3 - release "$work" "$(cat "$work/port")" <<'P'
import re, sys
release, work, port = sys.argv[1:]
text = open(release + "/install.sh").read()
key = lambda name: 'evapod namespaces="evapod-release" ' + " ".join(open(f"{work}/{name}.pub").read().split()[:2])
def change(text, name, value):
    text, n = re.subn(rf"(?ms)^{name}=('[^']*'|[^'\n]*)$", lambda _: f"{name}='{value}'", text)
    assert n == 1, name
    return text
listed = re.search(r"(?ms)^SIGNERS='([^']*)'$", text)[1].split("\n")
signers = [line for line in open(release + "/signers").read().splitlines() if line and not line.startswith("#")]
assert listed == signers, "install.sh and release/signers have different keys"
assert "\nPROTOCOL='=https'\n" in text and "\nRELEASES=https://github.com/cloudhal-dev/evapod/releases\n" in text
for name, value in [("SIGNERS", key("ours") + "\n" + key("second")), ("RELEASES", f"http://127.0.0.1:{port}"),
                    ("FOLDER", work + "/default"), ("PATIENCE", "2")]:
    text = change(text, name, value)
open(work + "/https.sh", "w").write(text)
open(work + "/install.sh", "w").write(change(text, "PROTOCOL", "=http"))
P
ok "the keys are those in release/signers"

top="$work/a folder" bin="$work/a folder/bin"
script=$work/install.sh
install() { "$shell" "$script" --to "$bin" "$@" > "$work/said" 2>&1; }
fresh() {
  if [ -d "$top" ]; then chmod -R u+w "$top"; fi
  rm -rf "${work:?}/a folder" "${work:?}/www/download"; mkdir "$top"
  cp -Rp "$work/good" "$www/download"; echo 0.2.0 > "$www/latest"; : > "$www/how"
}
# Without the times: a folder gets a new one from what was in it for a moment.
state() { ls -lnAR "$top" | awk '{ print $1, $3, $4, $5, $9, $10, $11 }'; cat "$bin/evapod" 2>/dev/null || true; }
installs() { # <what> <version> [arguments]...
  local what=$1 version=$2; shift 2
  if install "$@" && [ "$("$bin/evapod" --version)" = "evapod $version" ] && [ "$(ls -A "$top" "$bin")" = "$(printf '%s:\nbin\n\n%s:\nevapod' "$top" "$bin")" ] &&
    [[ $(ls -l "$bin/evapod") == -rwxr-xr-x* ]]; then ok "$what"; else bad "$what"; fi
}
refuses() { # <what> <words in its answer> [arguments]...: nothing is installed, and what was there stays
  local what=$1 words=$2 before; shift 2
  before=$(state)
  if install "$@"; then bad "$what: it was installed"; return; fi
  [ "$before" = "$(state)" ] || { bad "$what: it changed something"; return; }
  if grep -q "evapod was not installed" "$work/said" && grep -qi -- "$words" "$work/said"; then ok "$what"; else bad "$what: another answer"; fi
}
there() { mkdir -p "$bin"; printf '#!/bin/sh\necho "%s"\n' "$1" > "$bin/evapod"; chmod 755 "$bin/evapod"; } # an evapod that says this
fake() { printf '#!/bin/sh\n%s\n' "$2" > "$work/fake/$1"; chmod 755 "$work/fake/$1"; }
fakes() { rm -rf "${work:?}/fake"; mkdir "$work/fake"; }
refuses_with() { # <PATH for the script alone> <what> <words>
  local fake=$1; shift
  install() { PATH=$fake "$shell_path" "$script" --to "$bin" "$@" > "$work/said" 2>&1; }
  refuses "$@"
  install() { "$shell" "$script" --to "$bin" "$@" > "$work/said" 2>&1; }
}
cp -Rp "$www/download" "$work/good"
name=evapod-0.2.0-$target.tar.gz new=$www/download/v0.2.0

for shell in ${SHELLS:-sh}; do
  echo "== $shell"
  shell_path=$(command -v "$shell")
  fresh; installs "the newest" 0.2.0
  installs "once more" 0.2.0
  installs "an older one by its number" 0.1.0 --version v0.1.0
  ln "$bin/evapod" "$work/running"; installs "an update" 0.2.0
  if [ "$(sh "$work/running")" = "evapod 0.1.0" ]; then ok "an update leaves a program that runs alone"; else bad "it wrote into a program that may run"; fi
  rm -f "${work:?}/running"
  echo 0.10.0 > "$www/latest"; installs "0.10 is newer than 0.2" 0.10.0
  echo 0.2.0 > "$www/latest"; refuses "an older one as the newest" "is older"
  fresh; there "evapod 9.0.0-rc.1"; refuses "a version that it cannot read" "which version"
  installs "and with a number it replaces that" 0.2.0 --version 0.2.0
  fresh; sign "$new" "$work/second"; installs "the second of our keys" 0.2.0
  fresh; (umask 077; install) || true
  if [[ $(ls -ld "$bin") == drwxr-xr-x* ]]; then ok "with a strict umask, all may still look into the folder"; else bad "a strict umask"; fi
  fresh
  if (cd "$top" && "$shell_path" "$script" --to bin/ > "$work/said" 2>&1) && [ -x "$bin/evapod" ]; then ok "a relative folder that is not there yet"; else bad "a relative folder"; fi
  if PATH=$bin:$PATH install && ! grep -q PATH "$work/said"; then ok "it says nothing about PATH when that is right"; else bad "a wrong word about PATH"; fi
  mkdir "$top/first"; cp "$bin/evapod" "$top/first/"
  if PATH=$top/first:$PATH install && grep -q "takes .*/first/evapod" "$work/said"; then ok "it names another evapod that comes first"; else bad "another evapod comes first"; fi

  if SUDO_USER=x install && ! grep -q "Your shell\|PATH" "$work/said"; then ok "with sudo it says nothing about PATH"; else bad "sudo and PATH"; fi
  mkdir -p "$work/curl"; echo include > "$work/curl/.curlrc"
  fresh; export CURL_HOME=$work/curl GREP_OPTIONS=--color=always; installs "settings of the person for curl and grep" 0.2.0; unset CURL_HOME GREP_OPTIONS

  fresh; echo x >> "$new/$name"; refuses "a changed archive" "NOT the file"
  there "evapod 0.1.0"; refuses "a changed archive, and evapod is there already" "NOT the file"
  fresh; echo "$(printf '0%.0s' $(seq 64))  $name" > "$new/SHA256SUMS"; refuses "a changed list" "no signature of ours"
  fresh; sed '2s/^../AA/' "$work/good/v0.2.0/SHA256SUMS.sig" > "$new/SHA256SUMS.sig"; refuses "a changed signature" "no signature of ours"
  fresh; sign "$new" "$work/stranger"; refuses "the signature of a stranger" "no signature of ours"
  fresh; sign "$new" "$work/ours" git; refuses "our signature for something else" "no signature of ours"
  for file in SHA256SUMS SHA256SUMS.sig "$name"; do
    fresh; rm "${new:?}/${file:?}"; refuses "$file is missing" "cannot fetch"
    fresh; echo "$file half" > "$www/how"; refuses "$file stops halfway" "cannot fetch"
  done
  for file in SHA256SUMS SHA256SUMS.sig "$name"; do
    fresh; echo "$file huge" > "$www/how"; refuses "$file has 40 MB" "cannot fetch"
  done
  fresh; echo "SHA256SUMS.sig moves" > "$www/how"; installs "a release comes out in the middle" 0.2.0
  fresh; echo "SHA256SUMS drips" > "$www/how"; refuses "a list that comes too slowly" "cannot fetch"
  fresh; script=$work/https.sh; refuses "an address without https" "cannot fetch"; script=$work/install.sh
  fresh; rm "${new:?}/${name:?}"; sign "$new"; refuses "nothing for this system" "no archive for"
  fresh; sed "s/$name/evapod-0.2-$target.tar.gz/" "$new/SHA256SUMS" > "$work/sums"; mv "$work/sums" "$new/SHA256SUMS"; resign "$new"
  refuses "a signed list with a strange version" "not as it should be"
  fresh; mkdir -p "$work/broken/evapod-0.2.0-$target"; printf '#!/bin/sh\nexit 1\n' > "$work/broken/evapod-0.2.0-$target/evapod"
  tar -czf "$new/$name" -C "$work/broken" "evapod-0.2.0-$target"; sign "$new"
  refuses "a program that does not start" "does not run here"
  fresh; cp "$www/download/v0.1.0/"* "$new/"; refuses "an old release under a new number" "there came 0.1.0" --version 0.2.0
  fresh; refuses "a version that does not exist" "cannot fetch" --version 9.9.9
  refuses "a version that is a path" "looks like" --version ../../x
  refuses "an unknown option" "does not know" --force
  refuses "an option without a value" "needs a value" --version
  fresh; mkdir -p "$bin/evapod"; refuses "a folder in its place" "is a folder"
  fresh; mkdir "$bin"; echo x > "$top/other"; ln -s "$top/other" "$bin/evapod"; refuses "a link in its place" "is a link"
  fresh; echo x > "$bin"; refuses "a file instead of the folder" "is no folder"
  fresh; refuses "a path that goes back from a folder that is not there" "without \.\." --to "$top/x/../bin"

  fresh; echo "$name late" > "$www/how"; rm -f "$www/asked"
  "$shell_path" "$script" --to "$bin" > "$work/said" 2>&1 & pid=$!
  for _ in $(seq 100); do [ -e "$www/asked" ] && break; sleep 0.05; done
  kill -TERM $pid; if ! wait $pid && [ -z "$(ls -A "$top")" ]; then ok "stopped in the middle, it leaves nothing"; else bad "stopped in the middle"; ls -AR "$top"; fi

  if [ "$(id -u)" = 0 ]; then
    fresh; mkdir "$bin"; chown 1234 "$bin"; refuses "root, and the folder is somebody else's" "others than root"
    fresh; mkdir "$bin"; chmod 775 "$bin"; refuses "root, and a group can write to the folder" "others than root"
    fresh; mkdir "$bin"; chown 1234 "$top"; refuses "root, and the folder above is somebody else's" "others than root"
    fresh; chmod 777 "$top"; refuses "root, and all can write to the folder above" "others than root"
    fresh; mkdir "$bin"; chmod 1777 "$top"; installs "root, and the folder above is like /tmp" 0.2.0
    fresh; chmod 1777 "$top"; refuses "root, and the folder would be a new one in one like /tmp" "others than root"
    fresh; mkdir "$bin"; chmod 1777 "$bin"; refuses "root, and the folder is like /tmp" "others than root"
    fresh; ln -s "$top/later" "$bin"; refuses "root, and the folder is a link to nothing" "is no folder"
    if [ "$(uname -s)" = Darwin ]; then
      fresh; mkdir "$bin"; chmod +a "everyone allow add_file,delete_child" "$bin"; refuses "root, and an access list lets all write" "others than root"
      chmod -N "$bin"
    fi
    fresh; there "evapod 0.1.0"; chown 1234 "$bin/evapod"; refuses "root, and evapod is somebody else's" "others than root can change"
    fresh; fakes; for program in id curl; do fake $program "touch '$top/ran'; echo 501; exit 1"; done; PATH=$work/fake:$PATH install || true
    if [ -e "$top/ran" ]; then bad "root ran a program out of PATH"; else ok "root runs no program of others out of PATH"; fi
  else
    fresh; mkdir "$bin"; chmod 500 "$bin"; refuses "a folder that is not ours" "may not write"
    # Each of them is missed before anything else is used.
    for missing in awk curl tar ssh-keygen; do
      fresh; fakes
      for program in awk curl tar ssh-keygen; do [ $program = $missing ] || fake $program "exec $(command -v $program) \"\$@\""; done
      refuses_with "$work/fake" "without $missing" "needs $missing"
    done
    linux='case $1 in -m) echo x86_64 ;; *) echo Linux ;; esac'
    glibc='case $1 in LONG_BIT) echo %s ;; *) echo glibc %s ;; esac'
    fresh; fakes; fake uname "$linux"; fake getconf "exit 1"; refuses_with "$work/fake:$PATH" "Linux without glibc" "no glibc"
    # shellcheck disable=SC2059
    fake getconf "$(printf "$glibc" 64 2.30)"; refuses_with "$work/fake:$PATH" "an old Linux" "too old"
    # shellcheck disable=SC2059
    fake getconf "$(printf "$glibc" 32 2.31)"; refuses_with "$work/fake:$PATH" "a Linux with 32 bits" "32 bits"
    fakes; fake uname "echo FreeBSD"; refuses_with "$work/fake:$PATH" "another system" "no evapod for FreeBSD"
    fakes; fake uname 'case $1 in -m) echo riscv64 ;; *) echo Darwin ;; esac'; refuses_with "$work/fake:$PATH" "another processor" "of the kind riscv64"
    fakes; fake uname 'case $1 in -m) echo x86_64 ;; *) echo Darwin ;; esac'; fake sysctl "echo 1"
    rm "${new:?}/${name:?}"; sign "$new"; refuses_with "$work/fake:$PATH" "a shell for Intel on a Mac with Apple's processor" "no archive for aarch64-apple-darwin"
  fi

  # As when the connection breaks while `curl … | sh` reads it: after each line, and after each letter of the last one.
  fresh; lines=$(wc -l < "$script"); size=$(wc -c < "$script"); last=$(tail -n 1 "$script" | wc -c); early=
  : > "$work/said"
  for cut in $(seq 1 $((lines - 1)) | sed 's/^/-n /') $(seq $((size - last)) $((size - 2)) | sed 's/^/-c /'); do
    case $cut in -*) how=$cut; continue ;; esac
    head "$how" "$cut" "$script" > "$work/part.sh"
    "$shell" "$work/part.sh" --to "$bin" >/dev/null 2>&1 || true
    [ -z "$(ls -A "$top")" ] && [ ! -e "$work/default" ] || { early="$how $cut"; break; }
  done
  rm -rf "${work:?}/default"
  if [ -z "$early" ]; then ok "the script without its end does nothing, wherever it stops"; else bad "cut with head $early, it did something"; fi
  fresh; if "$shell" -s -- --to "$bin" < "$script" > "$work/said" 2>&1 && [ -x "$bin/evapod" ]; then ok "through a pipe"; else bad "through a pipe"; fi
  fresh; if "$shell" "$script" > "$work/said" 2>&1 && [ -x "$work/default/evapod" ]; then ok "without --to"; else bad "without --to"; fi
  rm -rf "${work:?}/default"
done

if [ -n "$real" ]; then
  version=$(cd "$real" && echo evapod-*-"$target".tar.gz); version=${version#evapod-}; version=${version%"-$target.tar.gz"}; shell="sh"
  release "$version" real; rm -rf "${work:?}/good"; cp -Rp "$www/download" "$work/good"
  fresh; installs "the real evapod $version" "$version" --version "$version"
fi
exit $failed
