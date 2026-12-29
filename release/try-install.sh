#!/bin/bash
# Tries release/install.sh against a made-up release on this machine, signed with a key that exists only here: what is right gets
# installed, and nothing else does. Usage: release/try-install.sh [folder with real archives for this system]
# SHELLS="dash bash" says which shells read the script; without it, `sh`.
set -euo pipefail
cd "$(dirname "$0")/.."
real=${1:+$(cd "$1" && pwd)}
work=$(mktemp -d)
server=
trap '[ -z "$server" ] || { kill "$server"; wait "$server" 2>/dev/null || true; }; chmod -R u+w "${work:?}"; rm -rf "${work:?}"' EXIT
failed=0
ok() { echo "ok      $1"; }
bad() { echo "FAILED  $1"; sed 's/^/        /' "$work/said"; failed=1; }

[ "$(grep -v '^#' release/signers)" = "$(sed -n "/^SIGNERS='/,/^RELEASES=/p" release/install.sh | sed "\$d; s/^SIGNERS='//; s/'\$//")" ] ||
  { echo "FAILED  install.sh and release/signers have different keys"; exit 1; }
ok "the keys are those in release/signers"

case $(uname -s) in Linux) target=$(uname -m)-unknown-linux-gnu ;; *) target=$(uname -m | sed s/arm64/aarch64/)-apple-darwin ;; esac
ssh-keygen -q -t ed25519 -N '' -f "$work/ours"
ssh-keygen -q -t ed25519 -N '' -f "$work/stranger"
sign() { # <folder> [key] [what for]
  (cd "$1" && if command -v sha256sum >/dev/null; then sha256sum -- *.tar.gz; else shasum -a 256 -- *.tar.gz; fi > "$work/sums")
  mv -f "$work/sums" "$1/SHA256SUMS"
  ssh-keygen -q -Y sign -n "${3:-evapod-release}" -f "${2:-$work/ours}" - < "$1/SHA256SUMS" > "$1/SHA256SUMS.sig" 2>/dev/null
}
# <version> [real]: a release in $work/www/download/v<version>
release() {
  local folder=$work/www/download/v$1 name=evapod-$1-$target
  mkdir -p "$folder" "$work/$name"
  printf '#!/bin/sh\necho "evapod %s"\n' "$1" > "$work/$name/evapod"; chmod 755 "$work/$name/evapod"
  if [ "${2:-}" = real ]; then cp "$real/$name.tar.gz" "$folder/"; else tar -czf "$folder/$name.tar.gz" -C "$work" "$name"; fi
  echo other > "$folder/evapod-$1-other.tar.gz"
  sign "$folder"
}
release 0.1.0; release 0.2.0; release 0.10.0
cat > "$work/server.py" <<'P'
"""Serves a folder. `latest` is the version in the file `latest`; what the file `half` names stops halfway."""
import http.server, os, sys
class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        latest = open("latest").read().strip()
        self.path = self.path.replace("/latest/download/", f"/download/v{latest}/")
        half = open("half").read().strip()
        if half and self.path.endswith("/" + half):
            body = open("." + self.path, "rb").read()
            self.send_response(200); self.send_header("content-length", str(len(body))); self.end_headers()
            self.wfile.write(body[: len(body) // 2]); return
        super().do_GET()
    def log_message(self, *_): pass
os.chdir(sys.argv[1])
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
print(server.server_port, flush=True)
server.serve_forever()
P
www=$work/www; echo 0.2.0 > "$www/latest"; : > "$www/half"
python3 "$work/server.py" "$www" > "$work/port" & server=$!
for _ in $(seq 100); do [ -s "$work/port" ] && break; sleep 0.1; done
# The script itself has no switch for this, so that nobody can be talked into using it.
key="evapod namespaces=\"evapod-release\" $(cut -d' ' -f1,2 "$work/ours.pub")"
sed -e "s|^SIGNERS=.*|SIGNERS='$key'|" -e "s|^RELEASES=.*|RELEASES=http://127.0.0.1:$(cat "$work/port")|" \
  -e "s/^PROTOCOL=.*/PROTOCOL='=http'/" release/install.sh > "$work/install.sh"
[ "$(diff release/install.sh "$work/install.sh" | grep -c '^>')" = 3 ] || { echo "FAILED  the copy does not differ in three lines"; exit 1; }

bin="$work/a folder/bin"
install() { "$shell" "$work/install.sh" --to "$bin" "$@" > "$work/said" 2>&1; }
fresh() {
  rm -rf "${work:?}/a folder" "${work:?}/www/download"
  cp -Rp "$work/good" "$www/download"; echo 0.2.0 > "$www/latest"; : > "$www/half"
}
installs() { # <what> <version> [arguments]...
  local what=$1 version=$2; shift 2
  if install "$@" && [ "$("$bin/evapod" --version)" = "evapod $version" ] && [ "$(ls -A "$bin")" = evapod ]; then ok "$what"; else bad "$what"; fi
}
state() { if [ -d "$bin" ]; then ls -A "$bin"; cat "$bin/evapod" 2>/dev/null || true; fi; }
refuses() { # <what> <words in its answer> [arguments]...: nothing is installed, and what was there stays
  local what=$1 words=$2 before; shift 2
  before=$(state)
  if install "$@"; then bad "$what: it was installed"; return; fi
  [ "$before" = "$(state)" ] || { bad "$what: it changed something"; return; }
  if grep -q "evapod was not installed" "$work/said" && grep -qi -- "$words" "$work/said"; then ok "$what"; else bad "$what: another answer"; fi
}
cp -Rp "$www/download" "$work/good"
name=evapod-0.2.0-$target.tar.gz there=$www/download/v0.2.0

for shell in ${SHELLS:-sh}; do
  echo "== $shell"
  fresh; installs "the newest" 0.2.0
  installs "once more" 0.2.0
  installs "an older one by its number" 0.1.0 --version v0.1.0
  installs "an update" 0.2.0
  echo 0.10.0 > "$www/latest"; installs "0.10 is newer than 0.2" 0.10.0
  echo 0.2.0 > "$www/latest"; refuses "an older one as the newest" "is older"
  fresh; echo x >> "$there/$name"; refuses "a changed archive" "NOT the file"
  fresh; echo "$(printf '0%.0s' $(seq 64))  $name" > "$there/SHA256SUMS"; refuses "a changed list" "no signature of ours"
  fresh; sed '2s/^../AA/' "$work/good/v0.2.0/SHA256SUMS.sig" > "$there/SHA256SUMS.sig"; refuses "a changed signature" "no signature of ours"
  fresh; sign "$there" "$work/stranger"; refuses "the signature of a stranger" "no signature of ours"
  fresh; sign "$there" "$work/ours" git; refuses "our signature for something else" "no signature of ours"
  for file in SHA256SUMS SHA256SUMS.sig "$name"; do
    fresh; rm "${there:?}/${file:?}"; refuses "$file is missing" "cannot fetch"
    fresh; echo "$file" > "$www/half"; refuses "$file stops halfway" "cannot fetch"
  done
  fresh; rm "${there:?}/${name:?}"; sign "$there"; refuses "nothing for this system" "no archive for"
  fresh; cp "$www/download/v0.1.0/"* "$there/"; refuses "an old release under a new number" "there came 0.1.0" --version 0.2.0
  fresh; refuses "a version that does not exist" "cannot fetch" --version 9.9.9
  refuses "a version that is a path" "looks like" --version ../../x
  refuses "an unknown option" "does not know" --force
  refuses "an option without a value" "needs a value" --version
  install; echo x >> "$there/$name"; refuses "a changed archive, and evapod is there already" "NOT the file"
  if [ "$(id -u)" != 0 ]; then
    fresh; mkdir -p "$bin"; chmod 500 "$bin"; refuses "a folder that is not ours" "may not write"; chmod 700 "$bin"
  fi
  # As when the connection breaks while `curl … | sh` reads it.
  fresh; lines=$(wc -l < "$work/install.sh"); half=0
  for line in $(seq 1 $((lines - 1))); do
    head -n "$line" "$work/install.sh" > "$work/part.sh"
    "$shell" "$work/part.sh" --to "$bin" >/dev/null 2>&1 || true
    [ ! -e "$work/a folder" ] || { half=$line; break; }
  done
  : > "$work/said"; if [ "$half" = 0 ]; then ok "the script without its end does nothing, wherever it stops"; else bad "the first $half lines did something"; fi
  fresh; if "$shell" -s -- --to "$bin" < "$work/install.sh" > "$work/said" 2>&1 && [ -x "$bin/evapod" ]; then ok "through a pipe"; else bad "through a pipe"; fi
done

if [ -n "$real" ]; then
  version=$(cd "$real" && echo evapod-*-"$target".tar.gz); version=${version#evapod-}; version=${version%"-$target.tar.gz"}; shell="sh"
  release "$version" real; rm -rf "${work:?}/good"; cp -Rp "$www/download" "$work/good"
  fresh; installs "the real evapod $version" "$version" --version "$version"
fi
exit $failed
