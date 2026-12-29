#!/bin/bash
# Certificates from an authority, through the gateway: ordered only when the name leads here, renewed in time,
# kept over a restart, and what a person sees of it. The gateway's relay too. Uses Pebble, the test server of Let's Encrypt (MPL-2.0),
# built without Docker or root:
#   GOBIN=$PWD/bin go install github.com/letsencrypt/pebble/v2/cmd/...@v2.10.3
# Usage: PEBBLE=<bin directory> acme.sh
source "$(dirname "$0")/common.sh"
: "${PEBBLE:?set PEBBLE to the directory with pebble and pebble-challtestsrv}"
CERTIFICATE="{ from = \"acme\", directory_url = \"https://localhost:14000/dir\", cache_dir = \"$RUN/acme\", ca_file = \"$CA\", check_address = \"$GATEWAY\" }"
setup
sed -i "" "s/^hostnames = .*/hostnames = [\"$SITE\", \"blocked.test\"]/" "$RUN/gateway.toml"
# Certificates live 60 seconds, so a renewal happens while we watch. The authority checks port 7443,
# the gateway's, and is told that every name resolves to 127.0.0.1.
cat > "$RUN/pebble.json" <<END
{ "pebble": {
  "listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
  "certificate": "$RUN/certs/localhost.pem", "privateKey": "$RUN/certs/localhost.key",
  "httpPort": 5002, "tlsPort": 7443, "ocspResponderURL": "",
  "externalAccountBindingRequired": false, "domainBlocklist": ["blocked.test"],
  "retryAfter": { "authz": 1, "order": 1 },
  "profiles": { "default": { "description": "short", "validityPeriod": 60 } } } }
END
"$PEBBLE/pebble-challtestsrv" -dnsserver 127.0.0.1:8053 -management 127.0.0.1:8055 \
  -http01 "" -https01 "" -tlsalpn01 "" -doh "" -defaultIPv4 127.0.0.1 -defaultIPv6 "" \
  > "$RUN/dns.log" 2>&1 &
PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=20 "$PEBBLE/pebble" -config "$RUN/pebble.json" \
  -dnsserver 127.0.0.1:8053 > "$RUN/pebble.log" 2>&1 &
wait_for "$RUN/pebble.log" "Listening on"
failed=0
expect() { # <what> <wanted> <got>
  if [ "$2" = "$3" ]; then echo "ok      $1"; else echo "FAILED  $1: wanted $2, got $3"; failed=1; fi
}
serial() {
  echo | openssl s_client -connect $GATEWAY -servername $SITE 2>/dev/null |
    openssl x509 -noout -serial 2>/dev/null
}
# Pebble refuses some requests on purpose, so counting requests would count too many.
orders() { grep -c 'is fully authorized' "$RUN/pebble.log"; }
status() { "$BIN/evapod" status "$RUN/agent.toml"; }

start_origin 2>/dev/null
# Without a gateway the authority would fail, so it must not be asked.
"$BIN/evapod" run "$RUN/agent.toml" 2>"$RUN/early.log" & early=$!
wait_for "$RUN/early.log" "not ordering a certificate yet"
expect "nothing is ordered while the name leads nowhere" 0 "$(orders)"
expect "status says why" 1 "$(status 2>/dev/null | grep -c "none yet.*nothing answers at $GATEWAY")"
kill $early; wait $early

start_gateway; start=$(now_ms); start_agent
for _ in $(seq 300); do first=$(serial); [ -n "$first" ] && break; sleep 0.1; done
[ -n "$first" ] || { tail -20 "$RUN/agent.log" "$RUN/pebble.log"; exit 1; }
echo "        the first certificate came after $(( $(now_ms) - start )) ms"
curl -s --cacert "$CA" https://localhost:15000/roots/0 > "$RUN/pebble-root.pem"
lab headers $GATEWAY $SITE "$RUN/pebble-root.pem" h2 >/dev/null; expect "a visitor accepts it" 0 $?
expect "one order" 1 "$(orders)"
expect "others cannot read the account and the key" "-rw------- -rw-------" \
  "$(ls -l "$RUN"/acme/*/* | cut -c1-10 | tr '\n' ' ' | sed 's/ $//')"

kill $AGENT_PID; wait $AGENT_PID; start_agent; sleep 1
expect "the same certificate after a restart" "$first" "$(serial)"
expect "still one order" 1 "$(orders)"

for _ in $(seq 60); do next=$(serial); [ -n "$next" ] && [ "$next" != "$first" ] && break; sleep 1; done
echo "        renewed after $(( ($(now_ms) - start) / 1000 )) s of 60"
expect "it is renewed in time" yes "$([ -n "$next" ] && [ "$next" != "$first" ] && echo yes)"
lab headers $GATEWAY $SITE "$RUN/pebble-root.pem" h2 >/dev/null; expect "a visitor accepts the new one" 0 $?
expect "two orders" 2 "$(orders)"
expect "status shows the CAA record" 1 \
  "$(status | grep -c "$SITE. CAA 0 issue \"pebble.letsencrypt.org; accounturi=https://localhost:14000/my-account/.*; validationmethods=tls-alpn-01\"")"
expect "one account" 1 "$(grep -c 'accounts in memory' "$RUN/pebble.log")"
status | sed 's/^/  | /'

# A name that the authority refuses. It must hear about it once and not again and again.
kill $AGENT_PID; wait $AGENT_PID
sed -i "" "s/^hostname = .*/hostname = \"blocked.test\"/" "$RUN/agent.toml"
start_agent; wait_for "$RUN/agent.log" "trouble with the certificate"
sleep 5
expect "status repeats the authority's reason" 1 "$(status | grep -c 'none yet.*the certificate authority says: .*policy')"
expect "it does not ask again at once" 1 "$(grep -c 'ordering a certificate' "$RUN/agent.log")"
status | grep 'certificate:' | sed 's/^/  | /'

# The gateway orders the certificate of its relay by itself. The agent has no UDP and knows only the relay,
# so it connects when that certificate is there and right.
kill $AGENT_PID $GATEWAY_PID; wait $AGENT_PID $GATEWAY_PID
relay_serial() {
  echo | openssl s_client -connect $GATEWAY -servername localhost 2>/dev/null |
    openssl x509 -noout -serial 2>/dev/null
}
ACME="{ from = \"acme\", directory_url = \"https://localhost:14000/dir\", cache_dir = \"$RUN/relay-acme\", ca_file = \"$CA\", check_address = \"$GATEWAY\" }"
sed -i "" "s|^certificate = .*|certificate = $ACME|; s|^ca_file = .*|ca_file = \"$RUN/pebble-root.pem\"|" "$RUN/gateway.toml"
CERTIFICATE= CA="$RUN/pebble-root.pem" agent_config "" "$RELAY_URL"
before=$(orders); : > "$RUN/gateway.log"
start_gateway; start=$(now_ms); start_agent sandbox-exec -f "$LAB/no-udp.sb"
echo "        an agent came over the relay after $(( $(now_ms) - start )) ms"
first=$(relay_serial)
lab headers $GATEWAY $SITE "$RUN/certs/ca.pem" h2 >/dev/null; expect "a visitor gets through over the relay" 0 $?
expect "one order for the relay" 1 $(( $(orders) - before ))
for _ in $(seq 60); do next=$(relay_serial); [ -n "$next" ] && [ "$next" != "$first" ] && break; sleep 1; done
echo "        renewed after $(( ($(now_ms) - start) / 1000 )) s of 60"
expect "the relay's certificate is renewed in time" yes "$([ -n "$next" ] && [ "$next" != "$first" ] && echo yes)"
lab headers $GATEWAY $SITE "$RUN/certs/ca.pem" h2 >/dev/null; expect "visitors still get through" 0 $?
expect "the agent lost no connection" 0 "$(grep -c 'lost a connection' "$RUN/agent.log")"
"$BIN/evapod" status "$RUN/gateway.toml" | sed 's/^/  | /'
"$BIN/evapod" status "$RUN/agent.toml" | grep 'connection' | sed 's/^/  | /'
exit $failed
