#!/bin/bash
# Prints what CHANGELOG.md says about one version. Usage: release/notes.sh 0.1.0
# An error when it says nothing: nobody should have to guess what a release changes.
set -euo pipefail
cd "$(dirname "$0")/.."
notes=$(awk -v version="$1" '/^## / { here = ($2 == version); next } here' CHANGELOG.md)
[[ $notes == *[![:space:]]* ]] || { echo "CHANGELOG.md has nothing about $1" >&2; exit 1; }
printf '%s\n' "$notes"
