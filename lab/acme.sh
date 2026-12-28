#!/bin/bash
# Question 6: can the agent get and renew a certificate by TLS-ALPN-01 through the gateway?
# Uses Pebble, the ACME test server of Let's Encrypt (MPL-2.0), built without Docker or root:
#   GOBIN=$PWD/bin go install github.com/letsencrypt/pebble/v2/cmd/...@v2.10.3
# Usage: PEBBLE=<bin directory> acme.sh
source "$(dirname "$0")/common.sh"
: "${PEBBLE:?set PEBBLE to the directory with pebble and pebble-challtestsrv}"
CERTIFICATE="{ from = \"acme\", directory_url = \"https://localhost:14000/dir\", cache_dir = \"$RUN/acme\", ca_file = \"$CA\" }"
setup
# Certificates live 60 seconds, so a renewal happens while we watch. The server checks port 7443,
# the gateway's, and is told that every name resolves to 127.0.0.1.
cat > "$RUN/pebble.json" <<EOF
{ "pebble": {
  "listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
  "certificate": "$RUN/certs/localhost.pem", "privateKey": "$RUN/certs/localhost.key",
  "httpPort": 5002, "tlsPort": 7443, "ocspResponderURL": "",
  "externalAccountBindingRequired": false, "domainBlocklist": [],
  "retryAfter": { "authz": 1, "order": 1 },
  "profiles": { "default": { "description": "short", "validityPeriod": 60 } } } }
EOF
"$PEBBLE/pebble-challtestsrv" -dnsserver 127.0.0.1:8053 -management 127.0.0.1:8055 \
  -http01 "" -https01 "" -tlsalpn01 "" -doh "" -defaultIPv4 127.0.0.1 -defaultIPv6 "" \
  > "$RUN/dns.log" 2>&1 &
PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 "$PEBBLE/pebble" -config "$RUN/pebble.json" \
  -dnsserver 127.0.0.1:8053 > "$RUN/pebble.log" 2>&1 &
wait_for "$RUN/pebble.log" "Listening on"
start_origin 2>/dev/null; start_gateway
start=$(now_ms); start_agent
serial() {
  echo | openssl s_client -connect $GATEWAY -servername $SITE 2>/dev/null |
    openssl x509 -noout -serial 2>/dev/null
}
for _ in $(seq 300); do first=$(serial); [ -n "$first" ] && break; sleep 0.1; done
[ -n "$first" ] || { tail -20 "$RUN/agent.log" "$RUN/pebble.log"; exit 1; }
echo "first certificate after $(( $(now_ms) - start )) ms: $first"
curl -s --cacert "$CA" https://localhost:15000/roots/0 > "$RUN/pebble-root.pem"
lab headers $GATEWAY $SITE "$RUN/pebble-root.pem" h2 >/dev/null && echo "a visitor accepts it"
for _ in $(seq 90); do next=$(serial); [ "$next" != "$first" ] && break; sleep 1; done
echo "after $(( ($(now_ms) - start) / 1000 )) s: $next"
grep -E 'tls-alpn-01|TLSALPN|valid' "$RUN/pebble.log" | tail -8
grep -E 'certificate' "$RUN/agent.log" | tail -12
