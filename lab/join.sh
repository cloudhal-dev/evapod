#!/bin/bash
# The commands a person types to set up a site, on loopback: invite, join, run, status, agents, revoke.
# It asks no certificate authority: the certificate in the written file is replaced by one of ours.
source "$(dirname "$0")/common.sh"
setup; start_origin
sed '/^\[relay\]/,/^$/d; /^\[\[agent\]\]/,$d' "$RUN/gateway.toml" > "$RUN/joined.toml"
cat >> "$RUN/joined.toml" <<END
[join]
state_dir = "$RUN/state"
addresses = ["$GATEWAY"]
END
mv "$RUN/joined.toml" "$RUN/gateway.toml"
start_gateway
failed=0
expect() { # <what> <wanted> <got>
  if [ "$2" = "$3" ]; then echo "ok      $1"; else echo "FAILED  $1: wanted $2, got $3"; failed=1; fi
}
visit() {
  curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" --resolve "$SITE:7443:127.0.0.1" "https://$SITE:7443/hello"
}
evapod() { "$BIN/evapod" "$@"; }

code=$(evapod gateway invite "$RUN/gateway.toml" $SITE 2>/dev/null)
echo "the code has ${#code} characters"
evapod gateway agents "$RUN/gateway.toml"
evapod join "$code" "http://$ORIGIN" "$RUN/my-agent"; expect "join" 0 $?
evapod join "$code" "http://$ORIGIN" "$RUN/second"; expect "the same code again" 1 $?
evapod gateway agents "$RUN/gateway.toml"
expect "the key is private" "-rw-------" "$(ls -l "$RUN/my-agent/agent.key" | cut -c1-10)"

own="certificate = { from = \"files\", cert_file = \"$RUN/certs/$SITE.pem\", key_file = \"$RUN/certs/$SITE.key\" }"
sed "s|^certificate = .*|$own|" "$RUN/my-agent/agent.toml" > "$RUN/agent.toml"
# Paths start at the folder of the file, so the key comes along.
mv "$RUN/my-agent/agent.key" "$RUN/agent.key"
start_agent
expect "a visitor" 200 "$(visit)"
# The name is in no DNS here.
evapod status "$RUN/agent.toml"; expect "the status of an agent whose name leads nowhere" 1 $?
evapod status --no-dns "$RUN/agent.toml"; expect "the agent's status" 0 $?
evapod status "$RUN/gateway.toml"; expect "the gateway's status" 0 $?
kill -9 $AGENT_PID; wait $AGENT_PID 2>/dev/null
evapod status "$RUN/agent.toml"; expect "the status of a killed agent" 1 $?
start_agent
for _ in $(seq 50); do evapod status --no-dns "$RUN/agent.toml" >/dev/null 2>&1 && break; sleep 0.1; done
expect "every connection is post-quantum" "4 0" \
  "$(evapod status --json "$RUN/agent.toml" | awk '/"post_quantum": true/ { yes++ } /"post_quantum": false/ { no++ } END { print yes+0, no+0 }')"
kill $ORIGIN_PID; wait $ORIGIN_PID 2>/dev/null
expect "a visitor while the web server is down" 502 "$(visit)"
sleep 1
evapod status --no-dns "$RUN/agent.toml" >/dev/null; expect "the status then" 1 $?
"$BIN/evapod-lab" origin "$ORIGIN" &
for _ in $(seq 150); do evapod status --no-dns "$RUN/agent.toml" >/dev/null 2>&1 && break; sleep 0.1; done
evapod status --no-dns "$RUN/agent.toml" >/dev/null; expect "the status after it is back" 0 $?
grep "web server" "$RUN/agent.log" | sed 's/^/  | /'
evapod gateway revoke "$RUN/gateway.toml" $SITE; expect "revoke" 0 $?
start=$(now_ms); wait $AGENT_PID; expect "the agent ends" 1 $?
echo "the agent ended $(($(now_ms) - start)) ms after the command"
expect "a visitor after that" 000 "$(visit)"
"$BIN/evapod" run --keep-trying "$RUN/agent.toml" 2>"$RUN/agent.log" &
AGENT_PID=$!; wait_for "$RUN/agent.log" "asks again"
sleep 1; kill -0 $AGENT_PID; expect "a service stays and asks again later" 0 $?
expect "it says so once" 1 "$(grep -c "asks again" "$RUN/agent.log")"
evapod status --no-dns "$RUN/agent.toml" 2>&1 | grep -q "a new code"; expect "the status says what helps" 0 $?
evapod gateway revoke "$RUN/gateway.toml" $SITE; expect "nobody left to revoke" 1 $?
exit $failed
