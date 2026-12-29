#!/bin/bash
# Copies the image in a file to a registry, under its version and under its minor version, and looks whether it is the same there.
# There is no `latest`: a new minor version can need a hand (docs/releasing.md).
# Usage: release/push-image.sh <file> <registry/name> [option for skopeo copy]...
set -euo pipefail
file=$1 to=$2; shift 2
version=$(basename "$file"); version=${version#evapod-}; version=${version%-container.tar}
[[ $version =~ ^([0-9]+\.[0-9]+)\.[0-9]+$ ]] || { echo "$file has no version in its name" >&2; exit 1; }
digest=$("$(dirname "$0")/image-digest.sh" "$file")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for tag in "$version" "${BASH_REMATCH[1]}"; do
  skopeo copy --all --preserve-digests --digestfile "$work/digest" "$@" "oci-archive:$file" "docker://$to:$tag"
  [ "$(cat "$work/digest")" = "$digest" ] || { echo "$to:$tag has another digest than $file" >&2; exit 1; }
done
echo "$to:$version is $digest"
