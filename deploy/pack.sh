#!/bin/sh
# Adds to dist/ what a release has besides its programs: the page an agent follows, the installer with
# this release's hashes in it, and the bundle for Claude Desktop.
#
#   deploy/pack.sh v1.0.0
set -eu
version=${1:?usage: deploy/pack.sh VERSION}
cd "$(dirname "$0")/.."
hash() { shasum -a 256 "dist/splint-$1" | cut -d ' ' -f 1; }
sed -e "s/^version=.*/version=$version/" -e "s/^macos=.*/macos=$(hash macos)/" \
    -e "s/^linux_arm64=.*/linux_arm64=$(hash linux-arm64)/" \
    -e "s/^linux_amd64=.*/linux_amd64=$(hash linux-amd64)/" \
    adapters/claude-code/install.sh >dist/install.sh
cp adapters/agents.md dist/agents.md
bundle=$(mktemp -d)
trap 'rm -rf "$bundle"' EXIT
sed "s/VERSION/${version#v}/" adapters/claude-desktop/manifest.json >"$bundle/manifest.json"
install -m 755 dist/splint-macos "$bundle/splint"
rm -f dist/splint.mcpb
(cd "$bundle" && zip -q -X - manifest.json splint) >dist/splint.mcpb
