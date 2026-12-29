#!/bin/bash
# RFC 0001, section 8: does the total for waiting data hold? 100 visitors ask for 1 GB and read
# nothing. Without a total they would cost the gateway about 3 MB each. A normal visitor must not
# notice them. Usage: waiting.sh [total-bytes]
TOTAL=${1:-64000000}
LIMITS="waiting_bytes = $TOTAL"
source "$(dirname "$0")/common.sh"
setup; start_origin; start_gateway EVAPOD_LOG=info,evapod_core=debug; start_agent
echo "gateway before: $(memory_kb $GATEWAY_PID) KB"
lab stall $VIA_TUNNEL 100 10 & client=$!
peak=0
while kill -0 $client 2>/dev/null; do
  now=$(memory_kb $GATEWAY_PID); [ "$now" -gt $peak ] && peak=$now; sleep 0.5
done
echo "gateway at most: $peak KB with a total of $((TOTAL / 1000)) KB"
echo "visitors cut for room: $(grep -c 'the memory for waiting data is full' "$RUN/gateway.log")"
grep -o 'the memory for data that waits.*' "$RUN/gateway.log"
# The rest is for the program itself, and for those that are cut and not gone yet.
[ $peak -lt $((TOTAL / 1000 * 3 / 2 + 10000)) ] || { echo "FAILED: the total does not hold" >&2; exit 1; }
