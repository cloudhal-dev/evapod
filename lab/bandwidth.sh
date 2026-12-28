#!/bin/bash
# RFC 0001, section 8: does the agent's limit on bandwidth hold, and does a normal visitor still get an
# answer while others use all of it? Prints what the client measured; 1 MB/s is 8 Mbit/s.
# Usage: bandwidth.sh [megabits-per-second]
MBIT=${1:-40}
AGENT_LIMITS="bandwidth = { to_visitors_mbit = $MBIT, from_visitors_mbit = $MBIT }"
source "$(dirname "$0")/common.sh"
setup; start_origin; start_gateway; start_agent
bytes=$((MBIT * 1000000 / 8 * 4)) # four seconds
wanted() { # <result> <visitors at once>
  local rate; rate=$(sed 's/.*"MB_per_s":\([0-9.]*\).*/\1/' <<<"$1")
  awk -v r="$rate" -v n="$2" -v m="$MBIT" 'BEGIN { exit !(r * n > m / 8 * 0.85 && r * n < m / 8 * 1.05) }' ||
    { echo "FAILED: $2 x $rate MB/s is not $MBIT Mbit/s"; failed=1; }
}
failed=0
echo "a normal visitor alone:"; lab latency $VIA_TUNNEL new 50
for version in h1 h2; do
  result=$(lab download $VIA_TUNNEL $version $bytes check); echo "$result"; wanted "$result" 1
  result=$(lab upload $VIA_TUNNEL $version $bytes check); echo "$result"; wanted "$result" 1
done
echo "ten downloads at once, and a normal visitor next to them:"
for _ in $(seq 10); do lab download $VIA_TUNNEL h1 $((bytes / 5)) check >> "$RUN/ten" & pids="${pids:-} $!"; done
sleep 1; lab latency $VIA_TUNNEL new 50
wait $pids; cat "$RUN/ten"
wanted "$(awk -F'"MB_per_s":' '{ split($2, a, ","); sum += a[1] } END { print "\"MB_per_s\":" sum / NR "," }' "$RUN/ten")" 10
exit $failed
