#!/usr/bin/env bash
# Builds the MASQUE reference server (tests/masqueserver/main.go) inside a
# copy of the mihomo fork so it uses mihomo's quic-go, connect-ip-go and
# mipstack versions. Usage: build_masqueserver.sh [output] (default
# /home/claude/bin/masqueserver); MIHOMO_SRC defaults to /home/claude/airportr/mihomo.
set -euo pipefail
OUT=$(realpath -m "${1:-/home/claude/bin/masqueserver}")
HERE=$(cd "$(dirname "$0")/masqueserver" && pwd)
SRC=${MIHOMO_SRC:-/home/claude/airportr/mihomo}
WORK=$(mktemp -d /tmp/proxy-quicx-masque-XXXXXX)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/mihomo"
(cd "$SRC" && tar --exclude=.git -cf - .) | (cd "$WORK/mihomo" && tar -xf -)
mkdir -p "$WORK/mihomo/masqueserver"
cp "$HERE/main.go" "$WORK/mihomo/masqueserver/"
(cd "$WORK/mihomo" && go build -trimpath -buildvcs=false -o "$OUT" ./masqueserver)
echo "built $OUT"
