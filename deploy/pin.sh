#!/bin/sh
# Has the plugin bring a release, by putting that release's own installer in it:
#
#   deploy/pin.sh v1.0.0
#
# It checks GitHub's signed record that this repository's release workflow made it. Everyone who updates
# the plugin gets that release once the change is on main.
set -eu
version=${1:?usage: deploy/pin.sh VERSION}
repo=nennovate/splint
got=$(mktemp -d)
trap 'rm -rf "$got"' EXIT
gh release download "$version" --repo "$repo" --dir "$got" --pattern install.sh
gh attestation verify "$got/install.sh" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" --source-ref "refs/tags/$version"
cp "$got/install.sh" "$(dirname "$0")/../adapters/claude-code/install.sh"
git -C "$(dirname "$0")/.." diff adapters/claude-code/install.sh
