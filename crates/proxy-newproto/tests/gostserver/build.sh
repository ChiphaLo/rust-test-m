#!/usr/bin/env bash
# Build the reference gost relay server used by tests/interop_gost.rs:
#   tests/gostserver/build.sh [/home/claude/bin/gostserver]
set -euo pipefail
OUT=$(realpath -m "${1:-/home/claude/bin/gostserver}")
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cp "$HERE/main.go" "$HERE/go.mod" "$HERE/go.sum" "$WORK/"
(cd "$WORK" && go build -trimpath -o "$OUT" .)
