#!/bin/bash
# Signs the draft of a release, after a look at where its files come from. It publishes nothing.
# Usage: release/sign.sh <tag> <private key>
set -euo pipefail
die() { echo "$*" >&2; exit 1; }
[ $# = 2 ] || die "usage: release/sign.sh <tag> <private key>"
[ -f "$2" ] || die "there is no key at $2"
tag=$1 key=$(cd "$(dirname "$2")" && pwd)/$(basename "$2") repo=cloudhal-dev/evapod
cd "$(dirname "$0")/.."
repository=$PWD
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "a tag looks like v0.1.0"

git fetch -q origin main "refs/tags/$tag:refs/tags/$tag"
commit=$(git rev-parse "$tag^{commit}")
git merge-base --is-ancestor "$commit" origin/main || die "$tag is not on main"
[ "$(gh release view "$tag" -R $repo --json isDraft --jq .isDraft)" = true ] || die "$tag is published already"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# What the commit says and not what lies here.
git show "$commit:release/signers" > "$work/signers"
git show "$commit:crates/evapod/Cargo.toml" | sed -n 's/^pubkey = "\(.*\)"$/evapod namespaces="file" \1/p' > "$work/binstall"
mkdir "$work/files"
gh release download "$tag" -R $repo -D "$work/files"
cd "$work/files"
expected=(SHA256SUMS) archives=()
# In the order of `ls`, which is also the order in SHA256SUMS.
for part in aarch64-apple-darwin.tar.gz aarch64-unknown-linux-gnu.tar.gz container.tar \
  x86_64-apple-darwin.tar.gz x86_64-unknown-linux-gnu.tar.gz; do
  expected+=("evapod-${tag#v}-$part")
  [ "$part" = container.tar ] || archives+=("evapod-${tag#v}-$part")
done
expected+=(install.sh)
# What an earlier try may have left.
rm -f SHA256SUMS.sig "${archives[@]/%/.sig}"
[ "$(LC_ALL=C ls -A)" = "$(printf '%s\n' "${expected[@]}")" ] || die "the draft has other files than expected: $(ls -A)"
[ "$(awk '{print $2}' SHA256SUMS)" = "$(printf '%s\n' "${expected[@]:1}")" ] || die "SHA256SUMS names other files"
shasum -a 256 -c SHA256SUMS
git -C "$repository" show "$commit:release/install.sh" | cmp - install.sh || die "install.sh is not the one in $tag"
for file in "${expected[@]:1}"; do
  # Built by GitHub, by the workflow in this repository, from this tag at this commit.
  gh attestation verify "$file" -R $repo --signer-workflow $repo/.github/workflows/release.yml \
    --source-ref "refs/tags/$tag" --source-digest "$commit" --deny-self-hosted-runners >/dev/null \
    || die "nothing proves where $file comes from"
  echo "$file: built from $commit"
done

ssh-keygen -Y sign -n evapod-release -f "$key" SHA256SUMS
ssh-keygen -Y verify -f "$work/signers" -I evapod -n evapod-release -s SHA256SUMS.sig < SHA256SUMS \
  || die "the key is not in release/signers of $tag, so nobody could check this signature"
# cargo-binstall knows no list of files. It wants a signature for each archive, for the purpose `file`.
echo "Once more, for cargo-binstall:"
ssh-keygen -Y sign -n file -f "$key" "${archives[@]}"
for file in "${archives[@]}"; do
  ssh-keygen -Y verify -f "$work/binstall" -I evapod -n file -s "$file.sig" < "$file" \
    || die "the key is not the pubkey in crates/evapod/Cargo.toml of $tag, so cargo binstall would refuse $file"
done
gh release upload "$tag" -R $repo --clobber SHA256SUMS.sig "${archives[@]/%/.sig}"
echo "Signed. Look at the draft, and publish it with:"
echo "  gh release edit $tag -R $repo --draft=false"
