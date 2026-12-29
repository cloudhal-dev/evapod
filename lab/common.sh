# Sourced by the lab scripts: builds a throwaway setup on loopback and knows how to start its parts.
#
#   visitor -> gateway 127.0.0.1:7443 (TCP) -> agent (UDP 7443) -> origin 127.0.0.1:7080
#   visitor -> direct  127.0.0.1:7444 (the agent's proxy without the tunnel) -> the same origin
#
# The spike report was measured with CONNECTIONS=1; the default is now the program's own.
# Works on macOS and Linux; the network shims need macOS. Changes nothing outside $RUN.

# Other shells leave BASH_SOURCE empty, and then every path below would point somewhere else.
[ -n "${BASH_VERSION:-}" ] || { echo "the lab scripts need bash" >&2; exit 1; }
set -u
LAB=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[ -f "$LAB/common.sh" ] || { echo "cannot find the lab folder" >&2; exit 1; }
REPO=$(dirname "$LAB")
RUN=${RUN:-$REPO/run}
BIN=${BIN:-$REPO/target/release}
SITE=app.test
GATEWAY=127.0.0.1:7443
DIRECT=127.0.0.1:7444
ORIGIN=127.0.0.1:7080
CA=$RUN/certs/ca.pem
RELAY_URL=${RELAY_URL:-https://localhost:7443}
VIA_TUNNEL="$GATEWAY $SITE $CA"
VIA_DIRECT="$DIRECT $SITE $CA"
VIA_NOTHING="$ORIGIN $SITE plain"

lab() { "$BIN/evapod-lab" "$@"; }

# Other heavy work on the machine makes every number worthless. When several people or jobs share it,
# name a directory in MACHINE_LOCK: whoever creates it has the machine. A script waits for it, holds
# it to its end and removes it only if it created it.
HOLDS_LOCK=
take_machine() {
  [ -n "${MACHINE_LOCK:-}" ] || return 0
  until mkdir "$MACHINE_LOCK" 2>/dev/null; do sleep 5; done
  HOLDS_LOCK=yes
}

now_ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time * 1000'; }
# What macOS charges the process, in KB. The resident size would shrink when the system compresses
# memory, which it does all the time on a small machine. On Linux it is the resident size.
memory_kb() {
  if [ -r "/proc/$1/status" ]; then awk '/^VmRSS:/ { print $2 }' "/proc/$1/status"; return; fi
  footprint -f bytes -p "$1" 2>/dev/null |
    awk '/Footprint:/ { for (i = 1; i <= NF; i++) if ($i == "Footprint:") { print int($(i+1) / 1024); exit } }'
}

# Ends only children of this script that still run. A remembered number could belong to somebody
# else's process by now.
cleanup() {
  local pid
  for pid in $(jobs -pr); do kill "$pid"; done
  wait
  [ -n "$HOLDS_LOCK" ] && rmdir "$MACHINE_LOCK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
take_machine

# Deletes an earlier run, and only a folder that an earlier run marked as its own.
fresh_run_folder() {
  if [ -e "$RUN" ]; then
    [ -f "$RUN/.evapod-lab" ] || { echo "$RUN exists and is not a lab folder" >&2; exit 1; }
    rm -rf "$RUN"
  fi
  mkdir -p "$RUN" && touch "$RUN/.evapod-lab"
}

setup() {
  fresh_run_folder
  lab certs "$RUN/certs" $SITE localhost relay.test
  GATEWAY_ID=$("$BIN/evapod" keygen "$RUN/gateway.key")
  AGENT_ID=$("$BIN/evapod" keygen "$RUN/agent.key")
  cat > "$RUN/gateway.toml" <<EOF
listen = "$GATEWAY"
quic_listen = "$GATEWAY"
secret_key_file = "$RUN/gateway.key"

[relay]
url = "$RELAY_URL"
certificate = { from = "files", cert_file = "$RUN/certs/localhost.pem", key_file = "$RUN/certs/localhost.key" }
ca_file = "$CA"

[limits]
max_visitors_per_address = 1024
# All visitors come from one address here.
new_visitors_per_second = 100000
new_visitors_burst = 100000
${LIMITS:-}

${TRANSPORT:-}

[[agent]]
key = "$AGENT_ID"
hostnames = ["$SITE"]
EOF
  agent_config "$GATEWAY" "$RELAY_URL"
}

# agent_config <udp-address or empty> <relay-url or empty>
agent_config() {
  local addresses="" relay=""
  local from_files="{ from = \"files\", cert_file = \"$RUN/certs/$SITE.pem\", key_file = \"$RUN/certs/$SITE.key\" }"
  [ -n "$1" ] && addresses="\"$1\""
  [ -n "$2" ] && relay=", relay_url = \"$2\", relay_ca_file = \"$CA\""
  cat > "$RUN/agent.toml" <<EOF
[connector]
kind = "evapod"
secret_key_file = "$RUN/agent.key"
gateway = { id = "$GATEWAY_ID", addresses = [$addresses]$relay }
connections = ${CONNECTIONS:-4}
max_requests_per_address = 4096
${AGENT_LIMITS:-}

[[connector.site]]
hostname = "$SITE"
certificate = ${CERTIFICATE:-$from_files}
ingress = [{ path = "/", origin = "http://$ORIGIN" }]

${TRANSPORT:+[connector.transport]
$(tail -n +2 <<<"$TRANSPORT")}
EOF
}

# Cuts and watches the network of one process. On Linux it would cut nothing, and the result would look good.
build_netwatch() {
  [ "$(uname)" = Darwin ] || { echo "this part needs a Mac" >&2; exit 1; }
  cc -O2 -dynamiclib -o "$RUN/netwatch.dylib" "$LAB/netwatch.c" || exit 1
}

wait_for() { # <file> <text>
  for _ in $(seq 300); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done
  echo "no \"$2\" in $1:" >&2; tail -5 "$1" >&2; exit 1
}

start_origin() {
  "$BIN/evapod-lab" origin "$ORIGIN" & ORIGIN_PID=$!
  "$BIN/evapod-lab" direct "$DIRECT" "$RUN/certs/$SITE.pem" "$RUN/certs/$SITE.key" $SITE "http://$ORIGIN" &
  DIRECT_PID=$!
}
start_gateway() { # [variables or a wrapper before the binary]
  env NO_COLOR=1 "$@" "$BIN/evapod" gateway "$RUN/gateway.toml" 2>>"$RUN/gateway.log" &
  GATEWAY_PID=$!; wait_for "$RUN/gateway.log" "the gateway is running"
}
start_agent() {
  : > "$RUN/agent.log"
  env NO_COLOR=1 "$@" "$BIN/evapod" run "$RUN/agent.toml" 2>>"$RUN/agent.log" &
  AGENT_PID=$!; wait_for "$RUN/agent.log" "connected to the gateway"
}
