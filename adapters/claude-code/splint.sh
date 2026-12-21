#!/bin/sh
# Runs Splint, and gets it first if this version isn't here yet. The file `release` beside this one says
# which version, and the SHA-256 of the program for each kind of computer. That file came with the
# plugin, so someone who can change a download still can't change what runs.
set -eu
name=claude
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
version=$(sed -n 's/^version //p' "$here/release")
folder=$HOME/.splint/v1/bin
program=$folder/splint-$version

stop() {
    printf 'splint: %s\n' "$*" >&2
    exit 1
}

get() {
    case "$(uname -s) $(uname -m)" in
    "Darwin arm64") platform=macos-arm64 ;;
    "Darwin x86_64") platform=macos-x86_64 ;;
    "Linux x86_64") platform=linux-x86_64 ;;
    "Linux aarch64" | "Linux arm64") platform=linux-arm64 ;;
    *) stop "there's no program for $(uname -s) $(uname -m) yet" ;;
    esac
    want=$(sed -n "s/^$platform //p" "$here/release")
    [ -n "$want" ] || stop "this copy of the plugin names no release, so build one with 'make install'"
    umask 077
    mkdir -p "$folder"
    # Named for this run, as two sessions can start at once. It can't run until it has checked.
    new=$program.$$
    curl -fsSL --proto '=https' --tlsv1.2 --retry 2 --max-time 120 -o "$new" \
        "https://github.com/nennovate/splint/releases/download/$version/splint-$platform" ||
        stop "couldn't download $version from github.com/nennovate/splint"
    if command -v sha256sum >/dev/null 2>&1; then
        got=$(sha256sum "$new")
    else
        got=$(shasum -a 256 "$new")
    fi
    [ "${got%% *}" = "$want" ] || stop "what came isn't the program $version was released with, so it wasn't used"
    chmod 700 "$new"
    mv -f "$new" "$program"
}

case ${1:-} in
agent)
    [ -x "$program" ] || get
    SPLINT_SESSION=${CLAUDE_CODE_SESSION_ID:-} exec "$program" agent "$name"
    ;;
news)
    # Nothing to say until there's a program, and a failure never holds a session up.
    [ -x "$program" ] || exit 0
    "$program" news "$name" 2>/dev/null || exit 0
    ;;
wake)
    [ -x "$program" ] || exit 0
    # Only its own answer, 2, wakes a session. A failure doesn't, or it could go on for ever.
    "$program" wake "$name" || [ $? != 2 ] || exit 2
    ;;
*) stop "the plugin runs this with agent, news or wake" ;;
esac
