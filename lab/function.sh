#!/bin/bash
# Question 1: does it work end to end? Usage: function.sh [direct|refused|dropped]
#   direct   UDP works
#   refused  the agent's UDP is refused by the kernel (macOS sandbox profile, no root)
#   dropped  the agent's UDP vanishes without an error (netwatch.c, no root)
source "$(dirname "$0")/common.sh"
MODE=${1:-direct}
SIZE=${SIZE:-1000000000}
setup; start_origin; start_gateway
case $MODE in
  direct) start_agent ;;
  refused) start_agent sandbox-exec -f "$LAB/no-udp.sb" ;;
  dropped)
    build_netwatch
    touch "$RUN/block"
    start_agent NETWATCH_BLOCK="$RUN/block" DYLD_INSERT_LIBRARIES="$RUN/netwatch.dylib" ;;
esac
sleep 2
echo "mode: $MODE"; grep -o 'the way to the gateway.*' "$RUN/agent.log"
failed=0
try() { lab "$@" || { echo "FAILED  $*"; failed=1; }; }
for version in h1 h2; do
  try headers $VIA_TUNNEL $version
  try download $VIA_TUNNEL $version "$SIZE" check
  try upload $VIA_TUNNEL $version "$SIZE" check
  try sse $VIA_TUNNEL $version 100 50
  try parallel $VIA_TUNNEL $version 200 2000
done
try websocket $VIA_TUNNEL 100
for stalled in 1 50; do
  echo "memory before: gateway $(memory_kb $GATEWAY_PID) KB, agent $(memory_kb $AGENT_PID) KB"
  lab stall $VIA_TUNNEL $stalled 10 & client=$!
  peak_gateway=0; peak_agent=0
  while kill -0 $client 2>/dev/null; do
    g=$(memory_kb $GATEWAY_PID); a=$(memory_kb $AGENT_PID)
    [ "$g" -gt $peak_gateway ] && peak_gateway=$g; [ "$a" -gt $peak_agent ] && peak_agent=$a
    sleep 0.5
  done
  wait $client || { echo "FAILED  stall $stalled"; failed=1; }
  echo "memory at most with $stalled stalled visitors: gateway $peak_gateway KB, agent $peak_agent KB"
done
grep -o 'the way to the gateway.*' "$RUN/agent.log" | sort | uniq -c
exit $failed
