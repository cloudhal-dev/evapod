#!/bin/bash
# Question 4: latency, throughput and memory against the same proxy without the tunnel.
# Usage: measure.sh [rounds] [udp|relay]
# Rounds alternate between the ways, so a slow minute hits all of them.
source "$(dirname "$0")/common.sh"
ROUNDS=${1:-5}; WAY=${2:-udp}
SIZE=${SIZE:-2000000000}
setup; start_origin; start_gateway
if [ "$WAY" = relay ]; then start_agent sandbox-exec -f "$LAB/no-udp.sb"; else start_agent; fi
sleep 20
echo "idle after 20 s, no request yet: gateway $(memory_kb $GATEWAY_PID) KB, agent $(memory_kb $AGENT_PID) KB"
for round in $(seq "$ROUNDS"); do
  for way in tunnel direct nothing; do
    case $way in tunnel) to=$VIA_TUNNEL ;; direct) to=$VIA_DIRECT ;; nothing) to=$VIA_NOTHING ;; esac
    echo "$round $way $(lab latency $to keep 5000)"
    echo "$round $way $(lab latency $to new 500)"
    echo "$round $way $(lab download $to h1 "$SIZE" fast)"
    echo "$round $way $(lab upload $to h1 "$SIZE" fast)"
  done
done
sleep 20
echo "idle after the load: gateway $(memory_kb $GATEWAY_PID) KB, agent $(memory_kb $AGENT_PID) KB"
grep -o 'the way to the gateway.*' "$RUN/agent.log" | sort | uniq -c
