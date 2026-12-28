#!/bin/bash
# Question 3: how long until requests work again? A visitor opens a new connection every 20 ms.
# Usage: recovery.sh [rounds] [only events whose name contains this]
source "$(dirname "$0")/common.sh"
ROUNDS=${1:-5}; ONLY=${2:-}
setup
cc -O2 -dynamiclib -o "$RUN/netwatch.dylib" "$LAB/netwatch.c"
SHIM="NETWATCH_CUT=$RUN/cut NETWATCH_CUT_PORT=7443 DYLD_INSERT_LIBRARIES=$RUN/netwatch.dylib"
start_origin; start_gateway; start_agent $SHIM
sleep 1

event() { # <name> <seconds to watch> <function>
  [[ $1 == *"$ONLY"* ]] || return 0
  local round
  for round in $(seq "$ROUNDS"); do
    lab outage $VIA_TUNNEL "$2" > "$RUN/outage.json" & local watcher=$!
    sleep 1
    local at; at=$(now_ms)
    "$3"
    wait $watcher
    echo "$1 round=$round at=$at $(cat "$RUN/outage.json")"
    sleep 1
  done
}
gateway_stops()  { kill -TERM $GATEWAY_PID; wait $GATEWAY_PID 2>/dev/null; start_gateway; }
gateway_dies()   { kill -KILL $GATEWAY_PID; wait $GATEWAY_PID 2>/dev/null; start_gateway; }
agent_stops()    { kill -TERM $AGENT_PID; wait $AGENT_PID 2>/dev/null; start_agent $SHIM; }
agent_dies()     { kill -KILL $AGENT_PID; wait $AGENT_PID 2>/dev/null; start_agent $SHIM; }
# UDP and TCP between agent and gateway go silent for a while, without a reset.
cable_3s()       { touch "$RUN/cut"; sleep 3; rm "$RUN/cut"; }
cable_30s()      { touch "$RUN/cut"; sleep 30; rm "$RUN/cut"; }

event "gateway-SIGTERM-restart" 8 gateway_stops
event "gateway-SIGKILL-restart" 20 gateway_dies
event "agent-SIGTERM-restart" 6 agent_stops
event "agent-SIGKILL-restart" 6 agent_dies
event "cable-out-3s" 10 cable_3s
ROUNDS=$(( ROUNDS < 3 ? ROUNDS : 3 )) event "cable-out-30s" 45 cable_30s
