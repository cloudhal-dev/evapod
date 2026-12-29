#!/bin/bash
# Prints the digest of the one image in a file from release/container.sh. Usage: release/image-digest.sh <file>
set -euo pipefail
tar -xOf "$1" index.json | jq -er '.manifests | if length == 1 then .[0].digest else error("not one image") end'
