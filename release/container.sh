#!/bin/bash
# Packs the archives for Linux in dist/ into one container image for both processors: dist/evapod-<version>-container.tar,
# in the format of the Open Container Initiative. Prints the digest under which a registry will know the image.
# Usage: release/container.sh [builder of docker buildx]
set -euo pipefail
cd "$(dirname "$0")/.."
die() { echo "$*" >&2; exit 1; }
found=(dist/evapod-*-x86_64-unknown-linux-gnu.tar.gz)
[ ${#found[@]} = 1 ] && [ -f "${found[0]}" ] || die "dist/ needs the archives of one version for Linux"
version=${found[0]#dist/evapod-}; version=${version%-x86_64-unknown-linux-gnu.tar.gz}
commit=$(git rev-parse HEAD)
# tar follows it, and it would be in the image.
umask 022
context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT
cp release/IMAGE-SOURCES "$context/"
mkdir "$context/data" "$context/amd64" "$context/arm64"
tar -xzf "dist/evapod-$version-x86_64-unknown-linux-gnu.tar.gz" -C "$context/amd64" --strip-components 1
tar -xzf "dist/evapod-$version-aarch64-unknown-linux-gnu.tar.gz" -C "$context/arm64" --strip-components 1
image=dist/evapod-$version-container.tar
# Times come from the commit, so that the same commit gives the same digest. We attest the file ourselves.
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) docker buildx build --builder "${1:-default}" --platform linux/amd64,linux/arm64 \
  --no-cache --provenance=false --sbom=false --build-arg VERSION="$version" --build-arg COMMIT="$commit" \
  --output "type=oci,dest=$image,rewrite-timestamp=true" -f release/Dockerfile "$context" >&2
release/image-digest.sh "$image"
