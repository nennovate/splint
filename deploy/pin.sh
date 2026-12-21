#!/bin/sh
# Has the plugin fetch a release, by writing its version and hashes in adapters/claude-code/release:
#
#   deploy/pin.sh v1.0.0
#
# It downloads each program and checks GitHub's signed record that this repository's release workflow
# built it. Everyone who updates the plugin gets that release once the change is on main.
set -eu
version=${1:?usage: deploy/pin.sh VERSION}
repo=nennovate/splint
pinned=$(cd "$(dirname "$0")/.." && pwd)/adapters/claude-code/release
got=$(mktemp -d)
said="version $version"
for platform in macos-arm64 macos-amd64 linux-arm64 linux-amd64; do
    gh release download "$version" --repo "$repo" --dir "$got" --pattern "splint-$platform"
    gh attestation verify "$got/splint-$platform" --repo "$repo" \
        --signer-workflow "$repo/.github/workflows/release.yml" --source-ref "refs/tags/$version"
    hash=$(shasum -a 256 "$got/splint-$platform")
    said="$said
$platform ${hash%% *}"
done
printf '%s\n' "$said" >"$pinned"
cat "$pinned"
