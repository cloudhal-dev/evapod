#!/bin/bash
# What a real distance does to one visitor's speed. Loopback has no distance, so forwarders in user
# space deliver every packet late, and a sandbox profile keeps the agent from finding the short way.
# Usage: distance.sh <one-way-ms> <loss-percent> [udp|relay]
source "$(dirname "$0")/common.sh"
DELAY=${1:-25}; LOSS=${2:-0}; WAY=${3:-udp}
FAR=127.0.0.1:7553
# A relay client proves itself for one URL, so gateway and agent both use the late one. Every packet
# then passes the forwarder twice, which is why it gets half the delay.
[ "$WAY" = relay ] && RELAY_URL=https://localhost:7553
setup; start_origin
if [ "$WAY" = udp ]; then
  "$BIN/evapod-lab" udp-delay $FAR $GATEWAY "$DELAY" "$LOSS" &
  agent_config $FAR ""
else
  "$BIN/evapod-lab" tcp-delay $FAR $GATEWAY $((DELAY / 2)) &
  agent_config "" "$RELAY_URL"
fi
start_gateway
cat > "$RUN/far.sb" <<EOF
(version 1)
(allow default)
(deny network-outbound (remote udp "*:*"))
$([ "$WAY" = udp ] && echo "(allow network-outbound (remote udp \"localhost:7553\"))")
EOF
sleep 0.5
start_agent sandbox-exec -f "$RUN/far.sb"
sleep 2
lab latency $VIA_TUNNEL keep 100
lab latency $VIA_TUNNEL new 30
for _ in 1 2 3; do lab download $VIA_TUNNEL h1 "${SIZE:-200000000}" fast; done
for _ in 1 2 3; do lab upload $VIA_TUNNEL h1 "${SIZE:-200000000}" fast; done
grep -o 'the way to the gateway.*' "$RUN/agent.log" | sort | uniq -c
