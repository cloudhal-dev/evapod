#!/bin/bash
# Do the commands do what a person expects? Runs the scripts that need nothing but one machine, one after the other, and shows
# the logs of both sides when one fails. They hold no keys: those are in files of their own. CI runs this for each pull request.
# Usage: commands.sh [function] [join] [page], and on Linux where there is no network, so that no authority is asked for a certificate:
#   sudo unshare --net sh -c "ip link set lo up && exec sudo -u $USER BIN=$PWD/target/debug lab/commands.sh"
LAB=$(cd "$(dirname "$0")" && pwd)
export RUN=${RUN:-$(dirname "$LAB")/run} SIZE=${SIZE:-20000000}
broken= limit=
command -v timeout >/dev/null && limit="timeout ${LIMIT:-240}"
for script in ${@:-function join page}; do
  echo "== $script.sh"
  # One that waits for ever would show nothing. A Mac has no `timeout`, but there somebody is watching.
  $limit bash "$LAB/$script.sh" && continue
  broken="$broken $script.sh"
  for log in "$RUN"/*.log; do echo "-- $script.sh: the end of ${log##*/}"; tail -n 100 "$log"; done
done
[ -z "$broken" ] || { echo "FAILED:$broken" >&2; exit 1; }
