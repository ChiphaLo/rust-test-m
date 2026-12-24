#!/usr/bin/env bash
# Build the reference servers used by tests/interop_plugins.rs:
#   tests/gostwsserver/build.sh  ->  /home/claude/bin/gostwsserver, /home/claude/bin/v2ray-plugin
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
export GOFLAGS=-mod=mod
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cp "$HERE/main.go" "$HERE/go.mod" "$WORK/"
(cd "$WORK" && go mod tidy && go build -trimpath -o /home/claude/bin/gostwsserver .)
# shadowsocks/v2ray-plugin v1.3.2 without its QUIC mode (qtls does not build on new Go)
go mod download github.com/shadowsocks/v2ray-plugin@v1.3.2
SRC=$(go env GOMODCACHE)/github.com/shadowsocks/v2ray-plugin@v1.3.2
V=$(mktemp -d)
cp -r "$SRC"/. "$V/" && chmod -R u+w "$V" && rm -f "$V"/*_android.go
python3 - "$V/main.go" <<'PY'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace('\t"github.com/v2fly/v2ray-core/v4/transport/internet/quic"\n','')
a=s.index('\tcase "quic":'); b=s.index('\tdefault:\n\t\treturn nil, newError("unsupported mode:"')
open(p,'w').write(s[:a]+s[b:])
PY
(cd "$V" && go build -trimpath -o /home/claude/bin/v2ray-plugin .)
rm -rf "$V"
