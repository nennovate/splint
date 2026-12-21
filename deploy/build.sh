#!/bin/sh
# Builds the programs for one kind of computer the way a release does, into dist/. Anyone who builds a
# release's commit with the same tools gets the same bytes:
#
#   deploy/build.sh macos-arm64     (or macos-amd64, linux-arm64, linux-amd64)
#
# A Mac builds the macos ones with Apple's own tools. The Linux ones need zig and cargo-zigbuild, and
# run on any Linux.
set -eu
platform=${1:?usage: deploy/build.sh PLATFORM}
repo=$(cd "$(dirname "$0")/.." && pwd)
case $platform in
macos-arm64) target=aarch64-apple-darwin ;;
macos-amd64) target=x86_64-apple-darwin ;;
linux-arm64) target=aarch64-unknown-linux-musl ;;
linux-amd64) target=x86_64-unknown-linux-musl ;;
*) echo "build.sh: there's no $platform" >&2 && exit 1 ;;
esac

# Where this folder and cargo's own are would otherwise end up in the programs.
RUSTFLAGS="--remap-path-prefix=$repo=/splint --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
export CARGO_INCREMENTAL=0
mkdir -p "$repo/dist"
cd "$repo/packages"
case $platform in
macos-*)
    # Apple's linker marks each program with a hash of where its parts were, unless told not to.
    export RUSTFLAGS="$RUSTFLAGS -C link-arg=-Wl,-S"
    cargo build --locked --release --target "$target" -p splint
    ;;
linux-*)
    export RUSTFLAGS
    cargo zigbuild --locked --release --target "$target" -p splint -p host
    cp "target/$target/release/splint-host" "$repo/dist/splint-host-$platform"
    ;;
esac
# Only a test's build can be told where a host is, in place of its own address over HTTPS.
if grep -q SPLINT_LOCAL_HOSTS "target/$target/release/splint"; then
    echo "build.sh: this is a test's build, so it can't be released" >&2
    exit 1
fi
cp "target/$target/release/splint" "$repo/dist/splint-$platform"
