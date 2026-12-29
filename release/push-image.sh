#!/bin/bash
# Copies the image in a file to a registry, under its version and under its minor version, and looks whether it is the same there.
# A version never changes, and the minor version never goes back, also when an old release is published again.
# There is no `latest`: a new minor version can need a hand (docs/releasing.md).
# Usage: release/push-image.sh <file> <registry/name> [--insecure], the last one for a registry on this machine
set -euo pipefail
die() { echo "$*" >&2; exit 1; }
file=$1 to=$2
from=() into=()
[ "${3:-}" != --insecure ] || { from=(--tls-verify=false); into=(--dest-tls-verify=false); }
version=$(basename "$file"); version=${version#evapod-}; version=${version%-container.tar}
[[ $version =~ ^([0-9]+\.[0-9]+)\.[0-9]+$ ]] || die "$file has no version in its name"
minor=${BASH_REMATCH[1]}
digest=$("$(dirname "$0")/image-digest.sh" "$file")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

push() { # <tag>
  skopeo copy --all --preserve-digests --digestfile "$work/digest" ${into[@]+"${into[@]}"} "oci-archive:$file" "docker://$to:$1"
  [ "$(cat "$work/digest")" = "$digest" ] || die "$to:$1 has another digest than $file"
}

if skopeo inspect --raw ${from[@]+"${from[@]}"} "docker://$to:$version" > "$work/there" 2>/dev/null; then
  [ "sha256:$(sha256sum "$work/there" | cut -d' ' -f1)" = "$digest" ] || die "$to:$version is another image already"
fi
push "$version"
skopeo list-tags ${from[@]+"${from[@]}"} "docker://$to" > "$work/tags"
newest=$(jq -r '.Tags[]' "$work/tags" | { grep -E "^${minor/./\\.}\.[0-9]+$" || true; } | sort -t. -k3,3n | tail -n 1)
[ -n "$newest" ] || die "$to does not list $version"
if [ "$newest" = "$version" ]; then push "$minor"; else echo "$minor stays at the newer $newest"; fi
echo "$to:$version is $digest"
