#!/bin/sh
# Builds the programs for one kind of computer the way a release does, into dist/. Anyone who builds a
# release's commit with the same tools gets the same bytes:
#
#   deploy/build.sh macos     (or linux-arm64, linux-amd64)
#
# A Mac builds the macos one, which runs on both kinds of Mac, with Apple's own tools. The Linux ones
# need zig and cargo-zigbuild, and run on any Linux. A released Mac program is signed as well, and
# deploy/same.sh compares it with one built here.
set -eu
platform=${1:?usage: deploy/build.sh PLATFORM}
repo=$(cd "$(dirname "$0")/.." && pwd)
dist=$repo/dist
case $platform in
macos) targets="aarch64-apple-darwin x86_64-apple-darwin" ;;
linux-arm64) targets=aarch64-unknown-linux-musl ;;
linux-amd64) targets=x86_64-unknown-linux-musl ;;
*) echo "build.sh: there's no $platform" >&2 && exit 1 ;;
esac

# Where this folder and cargo's own are would otherwise end up in the programs.
RUSTFLAGS="--remap-path-prefix=$repo=/splint --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
export CARGO_INCREMENTAL=0
mkdir -p "$dist"
cd "$repo/packages"
case $platform in
macos)
    # Apple's linker marks each program with a hash of where its parts were, unless told not to.
    export RUSTFLAGS="$RUSTFLAGS -C link-arg=-Wl,-S"
    # shellcheck disable=SC2086 # one argument for each
    cargo build --locked --release $(printf -- '--target %s ' $targets) -p splint
    lipo -create -output "$dist/splint-macos" $(printf 'target/%s/release/splint ' $targets)
    ;;
linux-*)
    export RUSTFLAGS
    cargo zigbuild --locked --release --target "$targets" -p splint -p host
    cp "target/$targets/release/splint" "$dist/splint-$platform"
    cp "target/$targets/release/splint-host" "$dist/splint-host-$platform"
    ;;
esac
# Only a test's build can be told where a host is, in place of its own address over HTTPS.
if grep -q SPLINT_LOCAL_HOSTS "$dist/splint-$platform"; then
    rm "$dist/splint-$platform"
    echo "build.sh: this is a test's build, so it can't be released" >&2
    exit 1
fi
