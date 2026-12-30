#!/bin/bash
# Lets the real cargo-binstall install evapod from the package that would go to crates.io: what is right gets installed, and
# nothing else does. The releases are made up, and signed with keys that exist only here. It publishes nothing.
# Usage: release/try-binstall.sh <cargo-binstall 1.31 or newer>
set -euo pipefail
cd "$(dirname "$0")/.."
binstall=$(cd "$(dirname "${1:?which cargo-binstall?}")" && pwd)/$(basename "$1")
work=$(cd "$(mktemp -d)" && pwd -P)
server=
trap '[ -z "$server" ] || { kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true; }; rm -rf "${work:?}"' EXIT
failed=0

case $(uname -s) in Linux) target=$(uname -m)-unknown-linux-gnu ;; *) target=$(uname -m | sed s/arm64/aarch64/)-apple-darwin ;; esac
# The manifest as it is in the package, and not the one that lies here.
cargo package --workspace --locked --no-verify --allow-dirty --target-dir "$work/target" 2>/dev/null
version=$(cargo metadata --locked --no-deps --format-version 1 | sed -E 's/.*"name":"evapod","version":"([^"]*)".*/\1/')
tar -xzf "$work/target/package/evapod-$version.crate" -C "$work"
package=$work/evapod-$version name=evapod-$version-$target

for key in ours stranger; do ssh-keygen -q -t ed25519 -N '' -f "$work/$key"; done
sign() { ssh-keygen -q -Y sign -n "${3:-file}" -f "$work/$2" - < "$1" > "$1.sig" 2>/dev/null; }
pack() { # <folder in the archive>
  mkdir -p "$work/in/$1"
  printf '#!/bin/sh\necho "evapod made up"\n' > "$work/in/$1/evapod"; chmod 755 "$work/in/$1/evapod"
  tar -czf "$archive" -C "$work/in" "$1"
}
archive=$work/www/releases/download/v$version/$name.tar.gz
fresh() { mkdir -p "$(dirname "$archive")"; pack "$name"; sign "$archive" ours; }

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=evapod trial" \
  -addext "basicConstraints=critical,CA:TRUE" -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=localhost" -keyout "$work/tls.key" -out "$work/tls.csr" 2>/dev/null
printf 'subjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\n' > "$work/tls.ext"
openssl x509 -req -in "$work/tls.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial -days 2 -extfile "$work/tls.ext" \
  -out "$work/tls.pem" 2>/dev/null
cat > "$work/server.py" <<'P'
"""Serves the folder www over HTTPS and writes its port to the file `port`."""
import http.server, os, socketserver, ssl
os.chdir(os.path.dirname(os.path.abspath(__file__)))
class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("tls.pem", "tls.key")
os.chdir("www")
with Server(("127.0.0.1", 0), http.server.SimpleHTTPRequestHandler) as server:
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    with open("../port.new", "w") as file: file.write(str(server.server_address[1]))
    os.rename("../port.new", "../port")
    server.serve_forever()
P
fresh
python3 -I "$work/server.py" 2> "$work/asked" & server=$!
for _ in $(seq 100); do [ -f "$work/port" ] && break; sleep 0.1; done
port=$(cat "$work/port")

# Only our server and our key are exchanged. The rest is what people get.
mine=$(cut -d' ' -f1,2 "$work/ours.pub")
sed -E "s|^repository = .*|repository = \"https://localhost:$port\"|; s|^pubkey = .*|pubkey = \"$mine\"|" "$package/Cargo.toml" > "$work/both.toml"
[ "$(diff "$package/Cargo.toml" "$work/both.toml" | grep -c '^>')" = 2 ] || { echo "FAILED  the package names no repository or no key"; exit 1; }
# GitHub's proof exists only for files of a release on GitHub.
grep -vx 'github-attestations = true' "$work/both.toml" > "$work/key.toml" || true
! cmp -s "$work/both.toml" "$work/key.toml" || { echo "FAILED  the package does not ask for GitHub's proof"; exit 1; }

run() { # <manifest>
  rm -rf "${work:?}/home"; mkdir -p "$work/home/bin"; cp "$work/$1.toml" "$package/Cargo.toml"
  env -u GITHUB_TOKEN -u GH_TOKEN HOME="$work/home" CARGO_HOME="$work/home" BINSTALL_HTTPS_ROOT_CERTS="$work/ca.pem" BINSTALL_NO_CONFIRM=true \
    BINSTALL_DISABLE_TELEMETRY=true BINSTALL_NO_DISCOVER_GITHUB_TOKEN=true "$binstall" binstall --manifest-path "$package" evapod > "$work/said" 2>&1
}
installs() { # <what> <manifest>
  if run "$2" && [ "$("$work/home/bin/evapod")" = "evapod made up" ]; then echo "ok      $1"; else bad "$1"; fi
}
refuses() { # <what> <manifest> <why>
  if run "$2"; then bad "$1: it did not fail"
  elif [ -e "$work/home/bin/evapod" ]; then bad "$1: there is an evapod now"
  elif ! grep -qiE "$3" "$work/said"; then bad "$1: it gave another reason"
  else echo "ok      $1"; fi
}
bad() { echo "FAILED  $1"; sed 's/^/        /' "$work/said"; failed=1; }

installs "an archive with our signature" key
refuses "without GitHub's proof our signature is not enough" both "attestation"
echo x >> "$archive"; refuses "a changed archive" key "signature does not match"
fresh; sign "$archive" stranger; refuses "the signature of a stranger" key "different SSH key"
fresh; sign "$archive" ours evapod-release; refuses "our signature for another purpose" key "namespace"
fresh; rm "$archive.sig"; refuses "an archive without a signature" key "\.sig.*404"
pack "evapod-0.0.0-older-$target"; sign "$archive" ours; refuses "an old archive under a new name" key "bin file .* not found"
rm "$archive"; refuses "no archive for this machine, and it builds none" key "fallback to cargo-install is disabled"
exit $failed
