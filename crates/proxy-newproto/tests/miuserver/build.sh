#!/usr/bin/env bash
# Build the Miu reference server for tests/interop_miu.rs around the
# transport/miu package of the mihomo fork (standard library only):
#   tests/miuserver/build.sh [/home/claude/bin/miuserver] [MIHOMO_SRC]
set -euo pipefail
OUT=$(realpath -m "${1:-/home/claude/bin/miuserver}")
SRC=${2:-${MIHOMO_SRC:-/home/claude/airportr/mihomo}}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/miu"
cp "$HERE/main.go" "$HERE/go.mod" "$WORK/"
find "$SRC/transport/miu" -maxdepth 1 -name '*.go' ! -name '*_test.go' -exec cp {} "$WORK/miu/" \;
(cd "$WORK" && go build -trimpath -buildvcs=false -o "$OUT" .)
