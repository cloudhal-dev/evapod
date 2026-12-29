#!/bin/bash
# Two agents with the same key, as on two machines: the newer one serves and the older one stands by. How long do
# new visitors wait when the newer one goes, in three ways? And does an update by starting a new one first lose any?
# A visitor opens a new connection every 20 ms. Usage: standby.sh [rounds]
source "$(dirname "$0")/common.sh"
ROUNDS=${1:-2}
setup
cc -O2 -dynamiclib -o "$RUN/netwatch.dylib" "$LAB/netwatch.c"
start_origin; start_gateway
agents=0
start_another() { # Starts the newest agent, in a folder of its own. [variables]
  agents=$((agents + 1)); local folder=$RUN/agent-$agents
  mkdir "$folder"; cp "$RUN/agent.key" "$folder/agent.key"
  sed "s|$RUN/agent.key|$folder/agent.key|" "$RUN/agent.toml" > "$folder/agent.toml"
  env NO_COLOR=1 "$@" "$BIN/evapod" run "$folder/agent.toml" 2>"$folder/log" & NEWEST=$!
  wait_for "$folder/log" "connected to the gateway"; sleep 1
}
cable() { start_another NETWATCH_CUT="$RUN/cut" NETWATCH_CUT_PORT=7443 DYLD_INSERT_LIBRARIES="$RUN/netwatch.dylib"; }
event() { # <name> <seconds to watch> <function>
  lab outage $VIA_TUNNEL "$2" > "$RUN/outage.json" & local watcher=$!
  sleep 1; "$3"; wait $watcher
  echo "$1 $(cat "$RUN/outage.json")"
}
stops() { kill -TERM $NEWEST; }
dies() { kill -KILL $NEWEST; }
silent() { touch "$RUN/cut"; }
update() { old=$NEWEST; start_another; kill -TERM $old; }

start_another
"$BIN/evapod" status "$RUN/gateway.toml" | sed 's/^/  | /'
for _ in $(seq "$ROUNDS"); do
  start_another; event "newest-SIGTERM" 4 stops
  start_another; event "newest-SIGKILL" 16 dies
  cable; event "newest-silent" 16 silent; kill -KILL $NEWEST; rm "$RUN/cut"
  start_another; event "new-one-first" 6 update; kill $NEWEST; sleep 1
done
