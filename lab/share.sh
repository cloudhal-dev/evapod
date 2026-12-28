#!/bin/bash
# All visitors of an agent share its one connection. With packet loss, do four of them together get
# more than one alone? They take turns without a pause, because after a quiet time the sender starts
# much faster than it can keep up, as the last two lines show.
# Usage: [CONNECTIONS=4] [BYTES=..] [ROUNDS=..] [PAUSES=..] share.sh   (25 ms each way, 1% loss)
source "$(dirname "$0")/common.sh"
FAR=127.0.0.1:7553; setup; start_origin
"$BIN/evapod-lab" udp-delay $FAR $GATEWAY 25 1 & agent_config $FAR ""
start_gateway
printf '(version 1)\n(allow default)\n(deny network-outbound (remote udp "*:*"))\n(allow network-outbound (remote udp "localhost:7553"))\n' > "$RUN/far.sb"
sleep 0.5; start_agent sandbox-exec -f "$RUN/far.sb"
many() { # <visitors> <bytes each>
  local v=() start=$(now_ms) bad=0
  for _ in $(seq $1); do lab download $VIA_TUNNEL h1 $2 fast >/dev/null & v+=($!); done
  for p in "${v[@]}"; do wait $p || bad=$((bad+1)); done
  local t=$(( $(now_ms) - start )); echo "$1 visitors, $2 bytes each: $t ms, $(( $1 * $2 / t )) KB/s together, failed $bad"
}
lab latency $VIA_TUNNEL keep 40
B=${BYTES:-4000000}
many 1 $B
for _ in $(seq ${ROUNDS:-3}); do many 4 $((B / 4)); many 1 $B; done
for _ in $(seq ${PAUSES:-1}); do echo "after 35 s without traffic:"; sleep 35; many 1 $B; many 4 $((B / 4)); done
lab latency $VIA_TUNNEL keep 40
echo "ways taken:"; grep -o 'the way to the gateway.*' "$RUN/agent.log" | sort | uniq -c
