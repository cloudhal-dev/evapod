#!/bin/bash
# Which hosts do the two processes contact? Three independent looks:
#   1. netwatch.c logs every destination and every name lookup made through the C library;
#   2. lsof lists the open sockets, sampled once a second;
#   3. everything still works in a sandbox that forbids every address but this machine's.
source "$(dirname "$0")/common.sh"
SECONDS_TO_WATCH=${1:-60}
setup
cc -O2 -dynamiclib -o "$RUN/netwatch.dylib" "$LAB/netwatch.c"
watch_with() { echo "NETWATCH_LOG=$RUN/$1.net DYLD_INSERT_LIBRARIES=$RUN/netwatch.dylib"; }
start_origin
start_gateway $(watch_with gateway); start_agent $(watch_with agent)
for _ in $(seq "$SECONDS_TO_WATCH"); do
  lab latency $VIA_TUNNEL new 5 >/dev/null
  lsof -nP -a -i -p "$GATEWAY_PID,$AGENT_PID" 2>/dev/null | awk 'NR>1 {print $1, $8, $9}' >> "$RUN/sockets"
  sleep 1
done
own=$(ifconfig | awk '/inet6? / {print $2}' | sed 's/%.*//' | sort -u)
for who in gateway agent; do
  echo "== $who: destinations seen by netwatch (addresses of this machine are marked)"
  sort -u "$RUN/$who.net" | sed -E 's/:[0-9]{5}$/:<port>/' | sort -u | while read -r kind to; do
    host=$(sed -E 's/:[^:]*$//; s/[][]//g; s/^::ffff://' <<<"$to")
    grep -qxF -- "$host" <<<"$own" && echo "$kind ${to/$host/this-machine}" || echo "$kind $to"
  done | sort | uniq -c
done
echo "== sockets seen by lsof to anything but this machine"
awk '{print $3}' "$RUN/sockets" | grep -- '->' | sed -E 's/.*->//; s/:[0-9]+$//; s/[][]//g' | sort -u |
  grep -vxF -- "$own" || echo "none"
echo "== with every other address forbidden"
kill $AGENT_PID $GATEWAY_PID; wait $AGENT_PID $GATEWAY_PID 2>/dev/null
: > "$RUN/gateway.log"
start_gateway sandbox-exec -f "$LAB/this-machine-only.sb"
start_agent sandbox-exec -f "$LAB/this-machine-only.sb"
lab headers $VIA_TUNNEL h2 && echo "works"
echo "== whom does the agent ask when the system's name servers do not answer? (nothing leaves the machine)"
kill $AGENT_PID; wait $AGENT_PID 2>/dev/null
sed -i '' 's#relay_url = "[^"]*"#relay_url = "https://relay.invalid"#; s#addresses = \[.*\]#addresses = []#' "$RUN/agent.toml"
sandbox-exec -f "$LAB/this-machine-only.sb" env NETWATCH_LOG="$RUN/names.net" \
  DYLD_INSERT_LIBRARIES="$RUN/netwatch.dylib" "$BIN/evapod" run "$RUN/agent.toml" 2>/dev/null &
sleep 15; cat "$RUN/names.net"
