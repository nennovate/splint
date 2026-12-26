#!/bin/sh
# Waits for an answer to this session, then has Codex say in it that one came.
#
# Codex asks its person before it runs this, and again if this file changes, so all it does is here.
given=$(cat)
session=$(printf %s "$given" | sed 's/^{"session_id":"\([0-9a-f-]*\)".*/\1/')
# The Codex that runs this, as one on the PATH can be another, or missing. It may be gone by the end.
codex=$(readlink "/proc/$PPID/exe" || ps -o comm= -p "$PPID")
said=$(printf %s "$given" | "$HOME/.splint/bin/splint" wake codex 2>&1)
[ $? != 2 ] || exec "$codex" queue --thread "$session" --message "$said"
