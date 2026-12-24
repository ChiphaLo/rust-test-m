# End-to-end comparison against the Go original

These scripts run the upstream Go binary and this Rust binary side by side with
the same flags and compare what a client sees.

Both binaries must be built with the same BUILDTOKEN and the same embedded TLS
pair:

```sh
# Go (upstream checkout with utils/embeded/BUILDTOKEN.key and preconfigs/embeded/tls/*)
CGO_ENABLED=0 go build -o /home/claude/bin/miaospeed-go .
# Rust
MIAOSPEED_VERSION=4.6.X MIAOSPEED_COMMIT=e2e MIAOSPEED_COMPILATIONTIME=e2e \
MIAOSPEED_MIHOMO_VERSION=v1.19.23 MIAOSPEED_BUILD_TOKEN='MIAOKO4|580JxAo049R|GEnERAl|1X571R930|T0kEN' \
MIAOSPEED_TLS_DIR=/path/to/tls cargo build -p miaospeed --release
```

Fixtures:

- `fixtures/mihomo.yaml`: a mihomo instance with socks5/http inbounds on
  127.0.0.1:17890 (user `u1`, password `p1`): `mihomo -d <dir-with-config>`.
- `fixtures/origin`: a small Go HTTP origin used by `bench.py`
  (`go build -o origin . && ./origin 127.0.0.1:18081`).
- `harness.py` starts its own Python HTTP origin and an RFC 5780 STUN server on
  127.0.0.1/127.0.0.2.

Run:

```sh
GO_BIN=... RS_BIN=... python3 harness.py   # protocol / HTTP / matrices / scripts / TLS / udp / speed
python3 reverse.py                          # -connect msr-v1 handshake, control link, pool scaling
python3 bench.py                            # idle RSS, 200-node ping, 4-thread download (median of 3)
```

`harness.py` normalises only what is legitimately random (task UUIDs, timings,
measured RTT/throughput values) and compares everything else verbatim.
