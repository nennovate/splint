#!/bin/sh
# Runs Splint for this plugin, and gets it first if the version the plugin came with isn't here yet.
set -eu
program=$HOME/.splint/bin/splint
# Standard output is what the agent's app reads, so what's said on the way goes to the other one.
if [ "$1" = agent ]; then
    sh "$(dirname -- "$0")/install.sh" >&2
elif [ ! -x "$program" ]; then
    exit # A hook holds the session up, so it never fetches anything.
fi
SPLINT_SESSION=${CLAUDE_CODE_SESSION_ID:-} exec "$program" "$1" claude
