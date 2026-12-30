#!/bin/bash
# What a person types to show a local port for an hour, on loopback: invite --share, share, Ctrl-C, share
# again. And the redirect from port 80. It asks no certificate authority: the names below are not in any DNS,
# so the first run has no way out of this machine, and then the certificate in the written file is replaced by
# one of ours. On Linux run it where there is no network, as lab/commands.sh says.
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
share() {
  # Emptied here, because the shell in the background may do it only after `wait_for` has read the text of the run before.
  : > "$RUN/share.out"; : > "$RUN/share.err"
  HOME=$home ${WRAPPER:-} "$BIN/evapod" share "$@" > "$RUN/share.out" 2>"$RUN/share.err" & SHARE_PID=$!
}

HOME=$home evapod share $port 2>/dev/null; expect "without a code the first time" 1 $?
code=$(evapod gateway invite "$RUN/gateway.toml" --share 2>/dev/null)
if [ "$(uname)" = Darwin ]; then
  printf '(version 1)\n(allow default)\n(deny network-outbound (remote ip "*:*"))\n(allow network-outbound (remote ip "localhost:*"))\n' > "$RUN/here.sb"
  WRAPPER="sandbox-exec -f $RUN/here.sb"
# Opening it sends nothing. It only works when there is a way.
elif (exec 3<>/dev/udp/192.0.2.1/9) 2>/dev/null; then
  echo "this machine has a network, so a real authority would be asked; see lab/commands.sh" >&2; exit 1
fi
share $port --code "$code"; WRAPPER=
wait_for "$RUN/share.err" "No certificate yet"
file=$home/.evapod/share/agent.toml
name=$(sed -n 's/^hostname = "\(.*\)"/\1/p' "$file"); echo "the name is $name"
kill -INT $SHARE_PID; wait $SHARE_PID; expect "Ctrl-C ends it without an error" 0 $?
expect "the folder is private" "drwx------" "$(ls -ld "$home/.evapod" | cut -c1-10)"
sed 's/^/  | /' "$RUN/share.err"

lab certs "$RUN/more" "$name"
own="certificate = { from = \"files\", cert_file = \"$RUN/more/$name.pem\", key_file = \"$RUN/more/$name.key\" }"
sed -i.old "s|^certificate = .*|$own|" "$file"
browser() { curl -s --cacert "$RUN/more/ca.pem" --resolve "$name:7443:127.0.0.1" "$@"; }
visit() { browser -o /dev/null -w '%{http_code}' "$@" "https://$name:7443/hello"; }
with_cookie() { visit -b "$RUN/cookies"; }
# Opens the link that `share` has printed, and keeps the cookie.
open_link() { local path; path=$(sed "s|^https://$name||" "$RUN/share.out"); browser -L -c "$RUN/cookies" -b "" -o /dev/null -w '%{num_redirects} %{url_effective}' "https://$name:7443$path"; }
share $port
wait_for "$RUN/share.err" "Ctrl-C"
first=$(cat "$RUN/share.out")
expect "it prints the link and nothing else" "https://$name/.evapod/ and 26 letters" \
  "$(sed -E 's/[a-z2-7]{26}$/ and 26 letters/' "$RUN/share.out")"
expect "a visitor without the link" 403 "$(visit)"
expect "the link leads to the start page" "1 https://$name:7443/" "$(open_link)"
expect "a visitor who has opened the link" 200 "$(with_cookie)"
HOME=$home evapod share $port 2>/dev/null; expect "a second one at the same time" 1 $?
HOME=$home evapod share $port --code "$code" 2>/dev/null; expect "a code for a folder with an address" 1 $?
expect "port 80 sends browsers to https" "308 https://$name/x?y=1" \
  "$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -H "Host: $name" 'http://127.0.0.1:7081/x?y=1')"
expect "port 80 knows no other name" 404 "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:7081/)"

kill $GATEWAY_PID; wait $GATEWAY_PID; start_gateway
wait_for "$RUN/share.err" "Shared again"; expect "a visitor after the gateway restarted" 200 "$(with_cookie)"
kill -INT $SHARE_PID; wait $SHARE_PID; share $port
wait_for "$RUN/share.err" "Ctrl-C"
expect "the next time the link is another one" different "$([ "$first" = "$(cat "$RUN/share.out")" ] && echo the same || echo different)"
expect "a visitor with the old cookie" 403 "$(with_cookie)"
expect "the new link leads to the start page" "1 https://$name:7443/" "$(open_link)"
expect "a visitor with the new cookie" 200 "$(with_cookie)"
kill -INT $SHARE_PID; wait $SHARE_PID; share $port --public
wait_for "$RUN/share.err" "Ctrl-C"
expect "with --public it prints the address" "https://$name/" "$(cat "$RUN/share.out")"
expect "and everybody can come" 200 "$(visit)"
evapod gateway revoke "$RUN/gateway.toml" "$name" >/dev/null
wait $SHARE_PID; expect "taking the address back ends it" 1 $?
expect "a visitor after that" 000 "$(with_cookie)"
sed 's/^/  | /' "$RUN/share.err"
exit $failed
