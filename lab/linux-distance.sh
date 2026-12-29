#!/bin/bash
# What distance and lost packets do to one visitor's speed, with Linux's own network emulation (netem).
# Gateway and agent get a container each, and a third one between them forwards every packet late or not
# at all. Nothing else on the machine is slowed down. The delay must not sit with the sender: there Linux
# still handles UDP packets in bundles, so that far too few get lost.
# The visitor sits with the gateway: only the way between gateway and agent is long. For comparison the
# same visitor also asks the agent's proxy directly, over TCP and the same way.
# CONGESTION=cubic|bbr sets both ends, ROUNDS the transfers in each direction, WAYS="tunnel" leaves out
# the comparison, NET=10.1.2 allows a run next to another.
# Usage: linux-distance.sh <one-way-ms> <loss-percent> [megabytes]
set -eu
DELAY=${1:-25}; LOSS=${2:-0}; SIZE=$((${3:-50} * 1000000))
LAB=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-$(dirname "$LAB")/target/release}
NAME=evapod-far-$$; NET=${NET:-10.213.77}
RUN=$(mktemp -d)
cleanup() {
  docker rm -f $NAME-gateway $NAME-agent $NAME-between >/dev/null 2>&1 || true
  docker network rm $NAME-a $NAME-b >/dev/null 2>&1 || true
  rm -rf "$RUN"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

"$BIN/evapod-lab" certs "$RUN/certs" app.test
gateway_id=$("$BIN/evapod" keygen "$RUN/gateway.key"); agent_id=$("$BIN/evapod" keygen "$RUN/agent.key")
transport=${CONGESTION:+congestion = \"$CONGESTION\"}
cat > "$RUN/gateway.toml" <<END
listen = "0.0.0.0:7443"
quic_listen = "0.0.0.0:7443"
secret_key_file = "/run/lab/gateway.key"
[transport]
$transport
[[agent]]
key = "$agent_id"
hostnames = ["app.test"]
END
cat > "$RUN/agent.toml" <<END
[connector]
kind = "evapod"
secret_key_file = "/run/lab/agent.key"
gateway = { id = "$gateway_id", addresses = ["$NET.2:7443"] }
[[connector.site]]
hostname = "app.test"
certificate = { from = "files", cert_file = "/run/lab/certs/app.test.pem", key_file = "/run/lab/certs/app.test.key" }
ingress = [{ path = "/", origin = "http://127.0.0.1:7080" }]
[connector.transport]
$transport
END

docker build -q -t evapod-lab - < "$LAB/linux.dockerfile" >/dev/null
docker network create --subnet $NET.0/25 --gateway $NET.1 $NAME-a >/dev/null
docker network create --subnet $NET.128/25 --gateway $NET.129 $NAME-b >/dev/null
single="for i in \$(ls /sys/class/net | grep eth); do ethtool -K \$i gso off tso off gro off tx-udp-segmentation off >/dev/null 2>&1; done"
container() { # <part> <network> <address> <command>
  docker create --name "$NAME-$1" --network "$2" --ip "$3" --cap-add NET_ADMIN --cpus 2 --memory 1g \
    --sysctl net.ipv4.ip_forward=1 -e NO_COLOR=1 -v "$BIN:/bin/evapod:ro" -v "$RUN:/run/lab" \
    evapod-lab sh -c "$single; $4" >/dev/null
}
container between $NAME-a $NET.4 "for i in eth0 eth1; do \
  tc qdisc add dev \$i root netem limit 100000 delay ${DELAY}ms loss ${LOSS}%; done; exec sleep infinity"
docker network connect --ip $NET.132 $NAME-b $NAME-between
container gateway $NAME-a $NET.2 "ip route add $NET.128/25 via $NET.4; exec /bin/evapod/evapod gateway /run/lab/gateway.toml"
container agent $NAME-b $NET.131 "ip route add $NET.0/25 via $NET.132; /bin/evapod/evapod-lab origin 127.0.0.1:7080 & \
/bin/evapod/evapod-lab direct 0.0.0.0:7444 /run/lab/certs/app.test.pem /run/lab/certs/app.test.key app.test http://127.0.0.1:7080 & \
exec /bin/evapod/evapod run /run/lab/agent.toml"
docker start $NAME-between $NAME-gateway $NAME-agent >/dev/null
for _ in $(seq 100); do
  docker logs $NAME-agent 2>&1 | grep -q "connected to the gateway" && break; sleep 0.2
done
docker logs $NAME-agent 2>&1 | grep -q "connected to the gateway" || { docker logs $NAME-agent; exit 1; }
visitor() { docker exec $NAME-gateway timeout 60 /bin/evapod/evapod-lab "$@" || echo "$1 failed"; }
packets() { docker exec $NAME-between tc -s qdisc show | awk '/Sent/ { sent += $4; lost += $7 } END { print sent, lost + 0 }'; }
for way in ${WAYS:-tunnel direct}; do
  [ $way = tunnel ] && to=127.0.0.1:7443 || to=$NET.131:7444
  before=$(packets)
  echo "$way $(visitor latency $to app.test /run/lab/certs/ca.pem keep 50)"
  for _ in $(seq "${ROUNDS:-3}"); do
    echo "$way $(visitor download $to app.test /run/lab/certs/ca.pem h1 "$SIZE" fast)"
    echo "$way $(visitor upload $to app.test /run/lab/certs/ca.pem h1 "$SIZE" fast)"
  done
  echo "$before $(packets)" | awk -v way=$way '{ printf "%s lost %.2f%% of %d packets\n", way, 100 * ($4 - $2) / ($3 - $1 + $4 - $2), $3 - $1 }'
done
