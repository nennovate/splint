#!/bin/sh
# Signs a Mac program as Nennovate's, and has Apple look it over, so a Mac runs it without asking and
# remembers what its person allows it. Only a release does this, with what deploy/apple.md sets up:
#
#   deploy/sign.sh dist/splint-macos
set -eu
program=${1:?usage: deploy/sign.sh PROGRAM}
: "${CI:?this changes which keychains are in use, so only the release workflow runs it}"
: "${APPLE_CERTIFICATE_BASE64:?deploy/apple.md says how to set this}" "${APPLE_CERTIFICATE_PASSWORD:?}"
: "${APPLE_KEY_BASE64:?}" "${APPLE_KEY_ID:?}" "${APPLE_ISSUER_ID:?}"
umask 077
box=$(mktemp -d)
keychain=$box/release.keychain-db
password=$(uuidgen)
trap 'security delete-keychain "$keychain" || true; rm -rf "$box"' EXIT
printf %s "$APPLE_CERTIFICATE_BASE64" | base64 -d >"$box/certificate.p12"
printf %s "$APPLE_KEY_BASE64" | base64 -d >"$box/key.p8"

# A keychain of its own, gone at the end.
security create-keychain -p "$password" "$keychain"
security import "$box/certificate.p12" -k "$keychain" -P "$APPLE_CERTIFICATE_PASSWORD" -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple: -s -k "$password" "$keychain" >/dev/null
security list-keychains -d user -s "$keychain"
cp "$program" "$box/unsigned"
# A Mac shows this name as the maker's, so a certificate in a person's name won't do.
codesign --force --sign "Developer ID Application: Nennovate" --keychain "$keychain" \
    --identifier com.nennovate.splint --options runtime --timestamp "$program"
"$(dirname "$0")/same.sh" "$box/unsigned" "$program"

# Apple keeps its answer, and a Mac asks for it, as a program on its own has nowhere to carry it.
ditto -c -k "$program" "$box/program.zip"
xcrun notarytool submit "$box/program.zip" --key "$box/key.p8" --key-id "$APPLE_KEY_ID" \
    --issuer "$APPLE_ISSUER_ID" --wait
codesign --verify --strict --verbose --check-notarization -R=notarized "$program"
