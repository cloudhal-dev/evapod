#!/bin/sh
# Stands in for cloudflared in tests/cloudflare.rs. Each test has a link to this one file in a folder of
# its own: macOS looks at every new program before it runs, one after another, and that takes long.
here=$(dirname "$0")
if [ "$1" = --version ]; then
    echo "cloudflared version $(cat "$here/version") (built today)"
    exit
fi
echo "$@" >"$here/arguments"
env >"$here/environment"
echo $$ >>"$here/pids"
# What this test wants it to do.
. "$here/behaviour"
