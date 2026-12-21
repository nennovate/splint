#!/bin/sh
# Whether two Mac programs are the same apart from who signed them, as a release's is signed and one
# built from its commit isn't:
#
#   deploy/build.sh macos && deploy/same.sh dist/splint-macos ~/.splint/bin/splint
set -eu
[ $# = 2 ] || { echo "usage: deploy/same.sh ONE OTHER" >&2 && exit 2; }
copies=$(mktemp -d)
trap 'rm -rf "$copies"' EXIT
cp "$1" "$copies/one"
cp "$2" "$copies/other"
for copy in "$copies/one" "$copies/other"; do
    # Taking a signature off leaves a mark of how big it was. Signing both alike, as nobody, clears it.
    codesign --remove-signature "$copy"
    codesign --sign - --identifier splint "$copy"
done
cmp "$copies/one" "$copies/other"
echo "They're the same program: $(shasum -a 256 <"$copies/one" | cut -d ' ' -f 1)"
