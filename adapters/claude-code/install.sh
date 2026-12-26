#!/bin/sh
# Puts Splint's program at ~/.splint/bin/splint, for every agent app on this computer.
#
# A release fills in the version, and the SHA-256 of its program for each kind of computer. The plugin
# carries a release's own copy of this file, so someone who can change a download still can't change what
# the plugin runs.
set -eu
version=v1.0.0
macos=c1719700519c1246210ec2f07d7ecfda64bc69369b37b2b829c4501f03f5b7be
linux_arm64=797ff44cbba91c2edf24db6f7c9f5cebdcfc2a92a66a19c2c6fa66845576976a
linux_amd64=e3804d1e7e8c90db4f6bae68762ac3e5dc9bc1b3ff823247331c2cfc23d19c64

stop() {
    printf 'splint: %s\n' "$*" >&2
    exit 1
}

# All in one piece, so that half of this file does nothing.
main() {
    program=$HOME/.splint/bin/splint
    # Another app may have brought a newer one, and it never goes back.
    here=$("$program" version 2>/dev/null) || here=
    # The Splint before 1.0 was another program, whose address and contacts this one can't use.
    case $here in
    "splint v0."*) stop "$here is at $program. This one takes its place for good, and starts with a new" \
        "address and no contacts. If your person agrees, run '$program stop', delete that file, and run" \
        "this again" ;;
    esac
    if [ "$(printf '%s\n' "$version" "$here" | sort -V | tail -n 1)" = "$here" ]; then
        echo "Splint $here is here already, at $program"
        return
    fi
    case "$(uname -s) $(uname -m)" in
    Darwin*) platform=macos want=$macos ;;
    "Linux aarch64" | "Linux arm64") platform=linux-arm64 want=$linux_arm64 ;;
    "Linux x86_64") platform=linux-amd64 want=$linux_amd64 ;;
    *) stop "there's no program for $(uname -s) on $(uname -m) yet" ;;
    esac
    [ -n "$want" ] || stop "this copy of the installer is from no release, so build one with 'make install'"
    umask 077
    mkdir -p "${program%/*}"
    # Named for this run, as two can start at once. It can't run until it has checked.
    new=$program.$$
    trap 'rm -f "$new"' EXIT
    curl -fsSL --proto '=https' --tlsv1.2 --retry 2 --max-time 300 -o "$new" \
        "https://github.com/nennovate/splint/releases/download/$version/splint-$platform" ||
        stop "couldn't download $version from github.com/nennovate/splint"
    if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$new"); else got=$(shasum -a 256 "$new"); fi
    [ "${got%% *}" = "$want" ] || stop "what came isn't the program $version was released with, so it wasn't used"
    chmod 700 "$new"
    mv -f "$new" "$program"
    echo "Splint $version is at $program"
}
main
