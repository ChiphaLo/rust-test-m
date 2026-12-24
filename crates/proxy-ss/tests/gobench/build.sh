#!/usr/bin/env bash
# Build the mihomo-as-library bench client: /home/claude/bin/proxy-ss-gobench
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cp "$HERE/main.go" "$HERE/go.mod" "$HERE/go.sum" "$WORK/"
(cd "$WORK" && GOFLAGS=-mod=mod go build -trimpath -o /home/claude/bin/proxy-ss-gobench .)
