#!/usr/bin/env bash
# Build the EIH reference server used by tests/interop_ss.rs::ss_2022_eih
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cp "$HERE/main.go" "$HERE/go.mod" "$WORK/"
(cd "$WORK" && GOFLAGS=-mod=mod go mod tidy && GOFLAGS=-mod=mod go build -trimpath -o /home/claude/bin/ss2022eih .)
