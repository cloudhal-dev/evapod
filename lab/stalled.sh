#!/bin/bash
# What visitors that stop reading, or uploads that nobody takes, cost each machine on Linux. Every part
# has a container of its own, because the kernel's socket buffers belong to a machine and not to a
# program: `ps` does not show them, and they are what fills a small server first.
# Usage: stalled.sh <visitors> [memory of the gateway, 1g]
set -eu
COUNT=${1:-50}; MEMORY=${2:-1g}
LAB=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-$(dirname "$LAB")/target/release}
NAME=evapod-stalled-$$; NET=${NET:-10.213.78}
RUN=$(mktemp -d)
cleanup() {
  docker rm -f $NAME-gateway $NAME-agent $NAME-origin $NAME-visitor >/dev/null 2>&1 || true
  docker network rm $NAME >/dev/null 2>&1 || true
  rm -rf "$RUN"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

"$BIN/evapod-lab" certs "$RUN/certs" app.test
gateway_id=$("$BIN/evapod" keygen "$RUN/gateway.key"); agent_id=$("$BIN/evapod" keygen "$RUN/agent.key")
cat > "$RUN/gateway.toml" <<END
listen = "0.0.0.0:7443"
quic_listen = "0.0.0.0:7443"
secret_key_file = "/run/lab/gateway.key"
# All visitors come from one address here.
[limits]
max_visitors_per_address = 4096
new_visitors_per_second = 10000
new_visitors_burst = 10000
[[agent]]
key = "$agent_id"
hostnames = ["app.test"]
END
cat > "$RUN/agent.toml" <<END
[connector]
kind = "evapod"
secret_key_file = "/run/lab/agent.key"
gateway = { id = "$gateway_id", addresses = ["$NET.2:7443"] }
max_requests_per_address = 4096
[[connector.site]]
hostname = "app.test"
certificate = { from = "files", cert_file = "/run/lab/certs/app.test.pem", key_file = "/run/lab/certs/app.test.key" }
ingress = [{ path = "/", origin = "http://$NET.4:7080" }]
END

docker build -q -t evapod-lab - < "$LAB/linux.dockerfile" >/dev/null
docker network create --subnet $NET.0/24 $NAME >/dev/null
container() { # <part> <last number of the address> <memory> <command>...
  docker run -d --name "$NAME-$1" --network $NAME --ip "$NET.$2" --cpus 2 --memory "$3" --memory-swap "$3" \
    -e NO_COLOR=1 -v "$BIN:/bin/evapod:ro" -v "$RUN:/run/lab:ro" evapod-lab "${@:4}" >/dev/null
}
show() {
  local part
  for part in gateway agent origin; do
    docker exec $NAME-$part sh -c 'awk -v part="$1" "/^anon /{a=\$2} /^sock /{s=\$2} END{printf \"  %-8s program %4d MB, socket buffers %4d MB\n\", part, a/1048576, s/1048576}" \
      /sys/fs/cgroup/memory.stat' sh $part 2>/dev/null || echo "  $part is gone, out of memory: $(docker inspect -f '{{.State.OOMKilled}}' $NAME-$part)"
  done
}
# Few HTTP/2 connections with many requests each cost an agent as much as many visitors.
for scenario in "stall $COUNT 12" "stuck h1 $COUNT 12" "streams GET $((COUNT / 50 + 1)) 200 12" \
  "streams POST $((COUNT / 50 + 1)) 200 12"; do
  container origin 4 2g /bin/evapod/evapod-lab origin 0.0.0.0:7080
  container gateway 2 "$MEMORY" /bin/evapod/evapod gateway /run/lab/gateway.toml
  container agent 3 2g /bin/evapod/evapod run /run/lab/agent.toml
  for _ in $(seq 50); do docker logs $NAME-agent 2>&1 | grep -q "connected to the gateway" && break; sleep 0.2; done
  set -- $scenario
  container visitor 5 4g /bin/evapod/evapod-lab "$1" $NET.2:7443 app.test /run/lab/certs/ca.pem "${@:2}"
  sleep 10; echo "$scenario:"; show
  docker wait $NAME-visitor >/dev/null; docker logs $NAME-visitor 2>&1 | tail -3
  docker rm -f $NAME-gateway $NAME-agent $NAME-origin $NAME-visitor >/dev/null
done
