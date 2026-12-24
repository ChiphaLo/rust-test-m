#!/usr/bin/env bash
# Build the Miu REALITY reference server for tests/interop_miu.rs around the
# fork's transport/miu package and metacubex/utls (REALITY server):
#   tests/miurealityserver/build.sh [/home/claude/bin/miurealityserver] [MIHOMO_SRC]
set -euo pipefail
OUT=$(realpath -m "${1:-/home/claude/bin/miurealityserver}")
SRC=${2:-${MIHOMO_SRC:-/home/claude/airportr/mihomo}}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/miu"
cp "$HERE/main.go" "$HERE/go.mod" "$WORK/"
find "$SRC/transport/miu" -maxdepth 1 -name '*.go' ! -name '*_test.go' -exec cp {} "$WORK/miu/" \;
(cd "$WORK" && go mod tidy && go build -trimpath -buildvcs=false -o "$OUT" .)
