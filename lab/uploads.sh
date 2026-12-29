#!/bin/bash
# RFC 0001, section 8: does the agent's total for waiting uploads hold? 100 visitors upload 1 GB
# each to an origin that reads nothing. A normal visitor must not notice them.
# Usage: uploads.sh <h1|h2> [total-bytes]
VERSION=$1
TOTAL=${2:-64000000}
AGENT_LIMITS=${AGENT_LIMITS-"waiting_bytes = $TOTAL"}
source "$(dirname "$0")/common.sh"
setup; start_origin; start_gateway; start_agent EVAPOD_LOG=info,evapod_core=debug
echo "agent before: $(memory_kb $AGENT_PID) KB"
lab stuck $VIA_TUNNEL "$VERSION" 100 10 & client=$!
peak=0
while kill -0 $client 2>/dev/null; do
  now=$(memory_kb $AGENT_PID); [ "$now" -gt $peak ] && peak=$now; sleep 0.5
done
echo "agent at most: $peak KB with a total of $((TOTAL / 1000)) KB"
echo "visitors cut for room: $(grep -c 'the memory for waiting data is full' "$RUN/agent.log")"
grep -o 'the memory for data that waits.*' "$RUN/agent.log"
# The rest is for the program itself, and for those that are cut and not gone yet.
[ $peak -lt $((TOTAL / 1000 * 3 / 2 + 10000)) ] || { echo "FAILED: the total does not hold" >&2; exit 1; }
