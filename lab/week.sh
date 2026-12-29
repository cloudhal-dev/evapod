#!/bin/bash
# Does memory stay level over a week? Gateway and agent run in one container without a network, with the
# memory of a small server, while visitors come and go. A second agent leaves and comes back every ten
# minutes. Every minute adds a line to memory.csv. The container ends by itself.
# Usage: week.sh <folder for the results> [hours]     stop: docker rm -f evapod-week
set -eu
if [ "${1:-}" != inside ]; then
  OUT=${1:?a folder for the results}; HOURS=${2:-168}
  LAB=$(cd "$(dirname "$0")" && pwd); BIN=${BIN:-$(dirname "$LAB")/target/release}
  mkdir "$OUT" "$OUT/bin"; OUT=$(cd "$OUT" && pwd)
  # Copies, because a new build must not change what is being measured.
  cp "$BIN/evapod" "$BIN/evapod-lab" "$LAB/week.sh" "$OUT/bin/"
  docker build -q -t evapod-lab - < "$LAB/linux.dockerfile" >/dev/null
  docker run -d --init --name evapod-week --network none --cpus 1 --memory 1g --memory-swap 1g \
    --log-opt max-size=5m -u "$(id -u):$(id -g)" -e NO_COLOR=1 -v "$OUT:/week" evapod-lab \
    bash /week/bin/week.sh inside "$HOURS"
  exit
fi

cd /week; PATH=/week/bin:$PATH; END=$(($(date +%s) + $2 * 3600))
evapod-lab certs certs one.test two.test
gateway_id=$(evapod keygen gateway.key)
{
  printf 'listen = "127.0.0.1:7443"\nquic_listen = "127.0.0.1:7443"\nsecret_key_file = "/week/gateway.key"\n'
  # All visitors come from one address here.
  printf '[limits]\nmax_visitors_per_address = 1024\nnew_visitors_per_second = 1000\nnew_visitors_burst = 1000\n'
  for name in one two; do
    printf '[[agent]]\nkey = "%s"\nhostnames = ["%s.test"]\n' "$(evapod keygen $name.key)" $name
    cat > $name.toml <<END
[connector]
kind = "evapod"
secret_key_file = "/week/$name.key"
gateway = { id = "$gateway_id", addresses = ["127.0.0.1:7443"] }
[[connector.site]]
hostname = "$name.test"
certificate = { from = "files", cert_file = "/week/certs/$name.test.pem", key_file = "/week/certs/$name.test.key" }
ingress = [{ path = "/", origin = "http://127.0.0.1:7080" }]
END
  done
} > gateway.toml
evapod-lab origin 127.0.0.1:7080 &
evapod gateway gateway.toml 2>gateway.log & gateway=$!
evapod run one.toml 2>one.log & one=$!
evapod run two.toml 2>two.log & two=$!
sleep 5

of() { awk -v key="$2:" '$1 == key { print $2 }' "/proc/$1/status"; }
visit() { timeout 50 evapod-lab "$1" 127.0.0.1:7443 one.test certs/ca.pem "${@:2}" >/dev/null 2>>failures.log || failed=$((failed + 1)); }
echo "time,gateway_kb,agent_kb,gateway_threads,gateway_files,agent_files,failed" > memory.csv
minute=0; failed=0
while [ "$(date +%s)" -lt $END ]; do
  next=$(($(date +%s) + 60))
  visit latency new 100
  visit download h1 20000000 check
  visit upload h2 20000000 check
  visit parallel h2 100 200
  [ $((minute % 10)) = 5 ] && visit stall 50 10
  if [ $((minute % 10)) = 9 ]; then
    kill $two; wait $two || true
    evapod run two.toml 2>two.log & two=$!
  fi
  for part in "gateway $gateway" "agent $one"; do
    set -- $part
    kill -0 $2 2>/dev/null || { echo "$(date -u +%FT%TZ) the $1 ended" | tee -a memory.csv; exit 1; }
  done
  echo "$(date -u +%FT%TZ),$(of $gateway VmRSS),$(of $one VmRSS),$(of $gateway Threads),$(ls /proc/$gateway/fd | wc -l),$(ls /proc/$one/fd | wc -l),$failed" >> memory.csv
  minute=$((minute + 1)); now=$(date +%s); [ $now -lt $next ] && sleep $((next - now))
done
echo "$(date -u +%FT%TZ) done" >> memory.csv
