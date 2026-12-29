#!/bin/bash
# Tries release/push-image.sh with a registry that nobody else uses: an old release that comes again must not take a repair away.
# Usage: release/try-push.sh <file> <registry/name>
set -euo pipefail
file=$1 to=$2 push=$(dirname "$0")/push-image.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
die() { echo "FAILED  $*" >&2; exit 1; }
digest() { skopeo inspect --raw --tls-verify=false "docker://$to:$1" | sha256sum | cut -d' ' -f1; }
cp "$file" "$work/evapod-7.1.9-container.tar"
# Another image: only one of the two processors.
skopeo copy -q --override-arch arm64 --override-os linux "oci-archive:$file" "oci-archive:$work/evapod-7.1.10-container.tar"
"$push" "$work/evapod-7.1.9-container.tar" "$to" --insecure
old=$(digest 7.1.9)
[ "$(digest 7.1)" = "$old" ] || die "7.1 is not 7.1.9"
"$push" "$work/evapod-7.1.10-container.tar" "$to" --insecure
new=$(digest 7.1.10)
[ "$new" != "$old" ] || die "the two images are the same, so this shows nothing"
[ "$(digest 7.1)" = "$new" ] || die "7.1 did not follow the repair"
"$push" "$work/evapod-7.1.9-container.tar" "$to" --insecure
[ "$(digest 7.1)" = "$new" ] || die "7.1 went back"
mv "$work/evapod-7.1.10-container.tar" "$work/evapod-7.1.9-container.tar"
if "$push" "$work/evapod-7.1.9-container.tar" "$to" --insecure; then die "a version was replaced"; fi
[ "$(digest 7.1.9)" = "$old" ] || die "7.1.9 has changed"
echo "ok      versions stay, and 7.1 only goes forward"
