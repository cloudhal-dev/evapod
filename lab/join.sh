#!/bin/bash
# The commands a person types to set up a site, on loopback: invite, join, run, agents, revoke.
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
start_agent
expect "a visitor" 200 "$(visit)"
evapod gateway revoke "$RUN/gateway.toml" $SITE; expect "revoke" 0 $?
start=$(now_ms); wait $AGENT_PID; expect "the agent ends" 1 $?
echo "the agent ended $(($(now_ms) - start)) ms after the command"
expect "a visitor after that" 000 "$(visit)"
evapod gateway revoke "$RUN/gateway.toml" $SITE; expect "nobody left to revoke" 1 $?
exit $failed
