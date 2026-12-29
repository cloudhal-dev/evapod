#!/bin/bash
# Builds what a release contains for one target, into dist/. Usage: release/build.sh <target>
#
# The same commit gives the same bytes on Linux, wherever the folder is, when the image is the same as in
# .github/workflows/release.yml.
set -euo pipefail
cd "$(dirname "$0")/.."
target=$1
home=${CARGO_HOME:-$HOME/.cargo}
# Otherwise the folders of this machine are in the program.
export RUSTFLAGS="--remap-path-prefix=$home=/cargo --remap-path-prefix=$PWD=/evapod"
export CFLAGS="-ffile-prefix-map=$home=/cargo -ffile-prefix-map=$PWD=/evapod"
export CARGO_INCREMENTAL=0
cargo build --release --locked -p evapod --target "$target"
python3 -I release/package.py "$target"
