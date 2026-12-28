#!/bin/bash
# What a person types to show a local port for an hour, on loopback: invite --share, share, Ctrl-C, share
# again. And the redirect from port 80. It asks no certificate authority: the names below are not in any DNS,
# so the first run has no way out of this machine, and then the certificate in the written file is replaced by
# one of ours.
source "$(dirname "$0")/common.sh"
setup; start_origin
sed '/^\[relay\]/,/^$/d; /^\[\[agent\]\]/,$d' "$RUN/gateway.toml" > "$RUN/shared.toml"
{ echo 'redirect_listen = "127.0.0.1:7081"'; cat "$RUN/shared.toml"; cat <<END
[join]
state_dir = "$RUN/state"
addresses = ["$GATEWAY"]
share_domain = "share.test"
END
} > "$RUN/gateway.toml"
start_gateway
failed=0
expect() { # <what> <wanted> <got>
  if [ "$2" = "$3" ]; then echo "ok      $1"; else echo "FAILED  $1: wanted $2, got $3"; failed=1; fi
}
evapod() { "$BIN/evapod" "$@"; }
port=${ORIGIN##*:}
home=$RUN/home; mkdir "$home"
share() { HOME=$home ${WRAPPER:-} "$BIN/evapod" share "$@" > "$RUN/share.out" 2>"$RUN/share.err" & SHARE_PID=$!; }

HOME=$home evapod share $port 2>/dev/null; expect "without a code the first time" 1 $?
code=$(evapod gateway invite "$RUN/gateway.toml" --share 2>/dev/null)
printf '(version 1)\n(allow default)\n(deny network-outbound (remote ip "*:*"))\n(allow network-outbound (remote ip "localhost:*"))\n' > "$RUN/here.sb"
WRAPPER="sandbox-exec -f $RUN/here.sb" share $port --code "$code"
wait_for "$RUN/share.err" "No certificate yet"
file=$home/.evapod/share/agent.toml
name=$(sed -n 's/^hostname = "\(.*\)"/\1/p' "$file"); echo "the name is $name"
kill -INT $SHARE_PID; wait $SHARE_PID; expect "Ctrl-C ends it without an error" 0 $?
expect "the folder is private" "drwx------" "$(ls -ld "$home/.evapod" | cut -c1-10)"
sed 's/^/  | /' "$RUN/share.err"

lab certs "$RUN/more" "$name"
own="certificate = { from = \"files\", cert_file = \"$RUN/more/$name.pem\", key_file = \"$RUN/more/$name.key\" }"
sed -i '' "s|^certificate = .*|$own|" "$file"
visit() { curl -s -o /dev/null -w '%{http_code}' --cacert "$RUN/more/ca.pem" --resolve "$name:7443:127.0.0.1" "https://$name:7443/hello"; }
share $port
wait_for "$RUN/share.err" "Ctrl-C"
expect "it prints the address and nothing else" "https://$name/" "$(cat "$RUN/share.out")"
expect "a visitor" 200 "$(visit)"
HOME=$home evapod share $port 2>/dev/null; expect "a second one at the same time" 1 $?
HOME=$home evapod share $port --code "$code" 2>/dev/null; expect "a code for a folder with an address" 1 $?
expect "port 80 sends browsers to https" "308 https://$name/x?y=1" \
  "$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -H "Host: $name" 'http://127.0.0.1:7081/x?y=1')"
expect "port 80 knows no other name" 404 "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:7081/)"

kill $GATEWAY_PID; wait $GATEWAY_PID; start_gateway
wait_for "$RUN/share.err" "Shared again"; expect "a visitor after the gateway restarted" 200 "$(visit)"
evapod gateway revoke "$RUN/gateway.toml" "$name" >/dev/null
wait $SHARE_PID; expect "taking the address back ends it" 1 $?
expect "a visitor after that" 000 "$(visit)"
sed 's/^/  | /' "$RUN/share.err"
exit $failed
