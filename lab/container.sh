#!/bin/bash
# Does the container image do what docs/container.md says? A gateway, a web server and an agent get a container each, as an
# ordinary user, without any rights and with a file system that nobody can write, and a visitor asks for a page.
# It uses `docker run` with the settings that the guide writes for compose. Needs Docker with IPv6 for networks (27 or newer), openssl and curl, and asks no certificate authority. Usage: container.sh <image>
set -u
IMAGE=${1:?which image?}
SITE=app.test NAME=evapod-try-$$ PORT=${PORT:-7443}
RUN=$(mktemp -d)
cleanup() {
  docker rm -f "$NAME-gateway" "$NAME-agent" "$NAME-web" >/dev/null 2>&1
  docker network rm "$NAME" >/dev/null 2>&1
  rm -rf "$RUN"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
failed=0
expect() { # <what> <wanted> <got>
  if [ "$2" = "$3" ]; then echo "ok      $1"; else echo "FAILED  $1: wanted $2, got $3"; failed=1; fi
}
# What the guide tells people to write.
evapod() { # <folder> [option of docker run]... -- <arguments of evapod>...
  local folder=$1 options=(); shift
  while [ "$1" != -- ]; do options+=("$1"); shift; done; shift
  docker run --user "$(id -u):$(id -g)" --read-only --cap-drop ALL --security-opt no-new-privileges --memory 512m \
    -v "$folder:/var/lib/evapod" --network "$NAME" ${options[@]+"${options[@]}"} "$IMAGE" "$@"
}
visit() {
  curl -s -m 10 -o "$RUN/page" -w '%{http_code}' --cacert "$RUN/ca.pem" --resolve "$SITE:$PORT:${1:-127.0.0.1}" "https://$SITE:$PORT/"
}
until_ok() { for _ in $(seq 100); do "$@" >/dev/null 2>&1 && return; sleep 0.1; done; return 1; }

docker network create --ipv6 "$NAME" >/dev/null || exit 1
mkdir -m 700 "$RUN/gateway"
cat > "$RUN/gateway/gateway.toml" <<END
listen = "[::]:443"
quic_listen = "0.0.0.0:443"
redirect_listen = "[::]:80"
secret_key_file = "gateway.key"

[join]
state_dir = "state"
addresses = ["$NAME-gateway:443"]
END
evapod "$RUN/gateway" --rm -- keygen gateway.key >/dev/null; expect "a key" 0 $?
evapod "$RUN/gateway" -d --name "$NAME-gateway" -p "127.0.0.1:$PORT:443" -p "[::1]:$PORT:443" -- gateway gateway.toml >/dev/null
until_ok docker exec "$NAME-gateway" evapod status gateway.toml; expect "the gateway on port 443 without root" 0 $?
code=$(docker exec "$NAME-gateway" evapod gateway invite gateway.toml $SITE 2>/dev/null)

mkdir "$RUN/web"; echo "hello from a container" > "$RUN/web/index.html"
docker run -d --name "$NAME-web" --network "$NAME" --memory 64m -v "$RUN/web:/www:ro" busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028 httpd -f -p 8080 -h /www >/dev/null
mkdir -m 700 "$RUN/agent"
echo "$code" | evapod "$RUN/agent" --rm -i -- join - "http://$NAME-web:8080" my-agent >/dev/null; expect "join" 0 $?
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=$SITE" \
  -addext "subjectAltName=DNS:$SITE" -keyout "$RUN/agent/my-agent/site.key" -out "$RUN/ca.pem" 2>/dev/null
cp "$RUN/ca.pem" "$RUN/agent/my-agent/site.pem"; chmod 600 "$RUN/agent/my-agent/site.key"
own='certificate = { from = "files", cert_file = "site.pem", key_file = "site.key" }'
sed "s|^certificate = .*|$own|" "$RUN/agent/my-agent/agent.toml" > "$RUN/agent.toml"
cat "$RUN/agent.toml" > "$RUN/agent/my-agent/agent.toml"
start_agent() { evapod "$RUN/agent" -d --name "$NAME-agent" -- run my-agent/agent.toml >/dev/null; }
status() { docker exec "$NAME-agent" evapod status --no-dns my-agent/agent.toml; }
start_agent
until_ok status; expect "the agent's status" 0 $?
expect "a visitor" "200 hello from a container" "$(visit) $(cat "$RUN/page")"
expect "a visitor over IPv6" 200 "$(visit "[::1]")"
expect "it has no shell" 127 "$(docker run --rm --entrypoint /bin/sh "$IMAGE" -c true >/dev/null 2>&1; echo $?)"
expect "without --user it is not root" 65532 "$(docker image inspect --format '{{.Config.User}}' "$IMAGE" | cut -d: -f1)"
start=$SECONDS
docker stop -t 45 "$NAME-agent" >/dev/null
expect "it ends when it is told to" 0 "$(docker inspect --format '{{.State.ExitCode}}' "$NAME-agent")"
[ $((SECONDS - start)) -lt 10 ]; expect "and soon" 0 $?
docker rm "$NAME-agent" >/dev/null; start_agent; until_ok status
expect "a visitor after a new container took over the folder" 200 "$(visit)"
[ $failed = 0 ] || docker logs "$NAME-gateway" 2>&1 | tail -20
[ $failed = 0 ] || docker logs "$NAME-agent" 2>&1 | tail -20
exit $failed
