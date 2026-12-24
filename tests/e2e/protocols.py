#!/usr/bin/env python3
"""Real-protocol end-to-end comparison of the Go and Rust backends.

A mihomo instance (MIHOMO_BIN) serves inbounds for the most used protocols.
Both miaospeed binaries test the same nodes with the same signed requests:

* connectivity (RTT / request ping, HTTP code, packet loss, NAT type over UDP)
  — responses are normalised (UUIDs, timings, measured values) and compared;
* download speed (4 threads x DURATION s against a Go net/http origin) —
  throughput and the backend's CPU time per GB are reported side by side.

Run: GO_BIN=... RS_BIN=... MIHOMO_BIN=... python3 protocols.py
"""

import json
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(__file__))
import harness as h  # noqa: E402
from bench import proc_stats  # noqa: E402

MIHOMO = os.environ.get("MIHOMO_BIN", "/home/claude/bin/mihomo")
ORIGIN_BIN = os.environ.get("ORIGIN_BIN", "/home/claude/bin/origin")
ORIGIN = int(os.environ.get("ORIGIN_PORT", "18081"))
DURATION = int(os.environ.get("DURATION", "5"))
THREADS = int(os.environ.get("THREADS", "4"))
ROUNDS = int(os.environ.get("ROUNDS", "2"))
ONLY = [x for x in os.environ.get("ONLY", "").split(",") if x]
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
PW = "e2e-password"
SS22 = "ABEiM0RVZneImaq7zN3u/w=="  # 16-byte key for 2022-blake3-aes-128-gcm

BASE = 21000
P = {k: BASE + i for i, k in enumerate([
    "ss", "ss22", "ssc", "vmess", "vmessws", "vless", "trojan", "hy2", "tuic", "anytls", "snell", "trojangrpc"])}


def mihomo_config(d):
    cert, key = f"{d}/cert.pem", f"{d}/key.pem"
    tls = f"    certificate: {cert}\n    private-key: {key}\n"
    return f"""mode: direct
log-level: warning
ipv6: false
dns:
  enable: false
listeners:
  - name: ss
    type: shadowsocks
    listen: 127.0.0.1
    port: {P['ss']}
    cipher: aes-128-gcm
    password: {PW}
    udp: true
  - name: ss22
    type: shadowsocks
    listen: 127.0.0.1
    port: {P['ss22']}
    cipher: 2022-blake3-aes-128-gcm
    password: "{SS22}"
    udp: true
  - name: ssc
    type: shadowsocks
    listen: 127.0.0.1
    port: {P['ssc']}
    cipher: chacha20-ietf-poly1305
    password: {PW}
    udp: true
  - name: vmess
    type: vmess
    listen: 127.0.0.1
    port: {P['vmess']}
    users:
      - username: u
        uuid: {UUID}
        alterId: 0
  - name: vmessws
    type: vmess
    listen: 127.0.0.1
    port: {P['vmessws']}
    ws-path: /ws
{tls}    users:
      - username: u
        uuid: {UUID}
        alterId: 0
  - name: vless
    type: vless
    listen: 127.0.0.1
    port: {P['vless']}
{tls}    users:
      - username: u
        uuid: {UUID}
  - name: trojan
    type: trojan
    listen: 127.0.0.1
    port: {P['trojan']}
{tls}    users:
      - username: u
        password: {PW}
  - name: trojangrpc
    type: trojan
    listen: 127.0.0.1
    port: {P['trojangrpc']}
    grpc-service-name: gun
{tls}    users:
      - username: u
        password: {PW}
  - name: hy2
    type: hysteria2
    listen: 127.0.0.1
    port: {P['hy2']}
{tls}    users:
      u: {PW}
  - name: tuic
    type: tuic
    listen: 127.0.0.1
    port: {P['tuic']}
{tls}    users:
      {UUID}: {PW}
  - name: anytls
    type: anytls
    listen: 127.0.0.1
    port: {P['anytls']}
{tls}    users:
      u: {PW}
  - name: snell
    type: snell
    listen: 127.0.0.1
    port: {P['snell']}
    psk: {PW}
    version: 3
    udp: true
"""


def nodes():
    s = "server: 127.0.0.1\n"
    sk = "skip-cert-verify: true\n"
    return [
        ("ss-aes128gcm", f"name: ss-aes128gcm\ntype: ss\n{s}port: {P['ss']}\ncipher: aes-128-gcm\npassword: {PW}\nudp: true\n"),
        ("ss-2022", f"name: ss-2022\ntype: ss\n{s}port: {P['ss22']}\ncipher: 2022-blake3-aes-128-gcm\npassword: \"{SS22}\"\nudp: true\n"),
        ("ss-chacha", f"name: ss-chacha\ntype: ss\n{s}port: {P['ssc']}\ncipher: chacha20-ietf-poly1305\npassword: {PW}\nudp: true\n"),
        ("vmess-tcp", f"name: vmess-tcp\ntype: vmess\n{s}port: {P['vmess']}\nuuid: {UUID}\nalterId: 0\ncipher: aes-128-gcm\nudp: true\n"),
        ("vmess-ws-tls", f"name: vmess-ws-tls\ntype: vmess\n{s}port: {P['vmessws']}\nuuid: {UUID}\nalterId: 0\ncipher: auto\nudp: true\ntls: true\n{sk}servername: example.com\nnetwork: ws\nws-opts:\n  path: /ws\n"),
        ("vless-tls", f"name: vless-tls\ntype: vless\n{s}port: {P['vless']}\nuuid: {UUID}\nudp: true\ntls: true\n{sk}servername: example.com\n"),
        ("trojan-tls", f"name: trojan-tls\ntype: trojan\n{s}port: {P['trojan']}\npassword: {PW}\nudp: true\n{sk}sni: example.com\n"),
        ("trojan-grpc", f"name: trojan-grpc\ntype: trojan\n{s}port: {P['trojangrpc']}\npassword: {PW}\nudp: true\n{sk}sni: example.com\nnetwork: grpc\ngrpc-opts:\n  grpc-service-name: gun\n"),
        ("hysteria2", f"name: hysteria2\ntype: hysteria2\n{s}port: {P['hy2']}\npassword: {PW}\n{sk}sni: example.com\n"),
        ("tuic-v5", f"name: tuic-v5\ntype: tuic\n{s}port: {P['tuic']}\nuuid: {UUID}\npassword: {PW}\n{sk}sni: example.com\nalpn: [h3]\nudp-relay-mode: native\n"),
        ("anytls", f"name: anytls\ntype: anytls\n{s}port: {P['anytls']}\npassword: {PW}\nudp: true\n{sk}sni: example.com\n"),
        ("snell-v3", f"name: snell-v3\ntype: snell\n{s}port: {P['snell']}\npsk: {PW}\nversion: 3\nudp: true\n"),
    ] + mux_nodes() + [
        ("hy2-bbr-aggressive", f"name: hy2-bbr-aggressive\ntype: hysteria2\n{s}port: {P['hy2']}\npassword: {PW}\n{sk}sni: example.com\nbbr-profile: aggressive\n"),
        ("tuic-bbr-conservative", f"name: tuic-bbr-conservative\ntype: tuic\n{s}port: {P['tuic']}\nuuid: {UUID}\npassword: {PW}\n{sk}sni: example.com\nalpn: [h3]\ncongestion-controller: bbr\nbbr-profile: conservative\n"),
    ]


def mux_nodes():
    """Nodes with `smux:`. mihomo applies it only when
    `mapping["smux"].(map[string]any)` holds, but miaospeed decodes the node
    with gopkg.in/yaml.v2, whose nested maps are map[interface{}]interface{},
    so the original never multiplexes and even accepts an unknown protocol.
    These nodes check that the Rust port matches that."""
    base = f"type: ss\nserver: 127.0.0.1\nport: {P['ss']}\ncipher: aes-128-gcm\npassword: {PW}\nudp: true\n"
    v = [
        ("mux-h2mux", "smux:\n  enabled: true\n"),
        ("mux-smux", "smux:\n  enabled: true\n  protocol: smux\n"),
        ("mux-yamux", "smux:\n  enabled: true\n  protocol: yamux\n"),
        ("mux-padding", "smux:\n  enabled: true\n  protocol: smux\n  padding: true\n"),
        ("mux-streams", "smux:\n  enabled: true\n  protocol: yamux\n  max-streams: 4\n"),
        ("mux-onlytcp", "smux:\n  enabled: true\n  only-tcp: true\n"),
        ("mux-brutal", "smux:\n  enabled: true\n  brutal-opts:\n    enabled: true\n    up: 50 Mbps\n    down: 100 Mbps\n"),
        ("mux-bad", "smux:\n  enabled: true\n  protocol: nope\n"),
    ]
    return [(n, f"name: {n}\n{base}{x}") for n, x in v]


def start_mihomo():
    d = tempfile.mkdtemp(prefix="e2e-proto-")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", f"{d}/key.pem", "-out", f"{d}/cert.pem", "-days", "30", "-subj", "/CN=example.com",
                    "-addext", "subjectAltName=DNS:example.com"], check=True, capture_output=True)
    open(f"{d}/config.yaml", "w").write(mihomo_config(d))
    log = open(f"{d}/mihomo.log", "w")
    p = subprocess.Popen([MIHOMO, "-d", d, "-f", f"{d}/config.yaml"], stdout=log, stderr=subprocess.STDOUT)
    time.sleep(2)
    return p


def connectivity(port, ns):
    mats = [("TEST_PING_RTT", ""), ("TEST_PING_CONN", ""), ("TEST_HTTP_CODE", ""), ("TEST_PING_PACKET_LOSS", ""),
            ("UDP_TYPE", "")]
    req = h.make_request(mats, ns, ping_over=3, ping=f"http://127.0.0.1:{ORIGIN}/generate_204")
    return h.run_task(port, req, limit=180)


def summarize(msgs):
    """Per-node facts that must agree between the backends."""
    res = [m for k, m in msgs if k == "msg" and m.get("Result")]
    if not res:
        return {"error": [m for k, m in msgs][:2]}
    out = {}
    for s in res[0]["Result"]["Results"]:
        mats = {m["Type"]: m["Payload"] for m in s["Matrices"]}
        rtt = json.loads(mats["TEST_PING_RTT"])["Value"]
        conn = json.loads(mats["TEST_PING_CONN"])["Value"]
        out[s["ProxyInfo"]["Name"]] = {
            "ProxyInfo": s["ProxyInfo"],
            "ok": rtt > 0 and conn > 0,
            "rtt_ms": rtt,
            "codes": json.loads(mats["TEST_HTTP_CODE"])["Values"],
            "loss": json.loads(mats["TEST_PING_PACKET_LOSS"])["Value"],
            "nat": json.loads(mats["UDP_TYPE"])["Value"],
        }
    return out


def speed(srv, port, node):
    req = h.make_request([("SPEED_AVERAGE", ""), ("SPEED_MAX", ""), ("SPEED_PER_SECOND", "")], [node],
                         duration=DURATION, threads=THREADS, download=f"http://127.0.0.1:{ORIGIN}/big")
    c0, _, _ = proc_stats(srv.p.pid)
    msgs = h.run_task(port, req, limit=120)
    c1, _, hwm = proc_stats(srv.p.pid)
    res = [m for k, m in msgs if k == "msg" and m.get("Result")]
    mats = {m["Type"]: json.loads(m["Payload"]) for m in res[0]["Result"]["Results"][0]["Matrices"]}
    avg = mats["SPEED_AVERAGE"]["Value"]
    gb = avg * DURATION / 1e9
    return {"MBps": round(avg / 1e6, 1), "cpu_s_per_GB": round((c1 - c0) / gb, 3) if gb > 0 else None, "peak_rss_mb": round(hwm / 1024, 1)}


def main():
    h.start_fixtures()
    origin = subprocess.Popen([ORIGIN_BIN, f"127.0.0.1:{ORIGIN}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mh = start_mihomo()
    ns = [n for n in nodes() if not ONLY or n[0] in ONLY]
    ok = True
    report = {"connectivity": {}, "speed": {}}
    try:
        go = h.Server("proto-go", h.GO_BIN, 19500, ["-connthread", "16"])
        rs = h.Server("proto-rust", h.RS_BIN, 19501, ["-connthread", "16"])
        try:
            sa = summarize(connectivity(19500, ns))
            sb = summarize(connectivity(19501, ns))
            for name, _ in ns:
                a, b = sa.get(name), sb.get(name)
                same = a is not None and b is not None and all(a[k] == b[k] for k in ("ProxyInfo", "ok", "codes", "loss", "nat"))
                ok &= same and bool(a and a["ok"])
                report["connectivity"][name] = {"go": a, "rust": b, "match": same}
                print(f"[{'PASS' if same else 'DIFF'}] {name}: go={a and (a['ok'], a['codes'], a['nat'], a['rtt_ms'])} rust={b and (b['ok'], b['codes'], b['nat'], b['rtt_ms'])}")
            for name, payload in ns:
                rows = {"go": [], "rust": []}
                for _ in range(ROUNDS):
                    rows["go"].append(speed(go, 19500, (name, payload)))
                    rows["rust"].append(speed(rs, 19501, (name, payload)))
                best = {k: max(v, key=lambda r: r["MBps"]) for k, v in rows.items()}
                report["speed"][name] = best
                print(f"[SPEED] {name:14} go {best['go']['MBps']:>8} MB/s {best['go']['cpu_s_per_GB']} cpu-s/GB | "
                      f"rust {best['rust']['MBps']:>8} MB/s {best['rust']['cpu_s_per_GB']} cpu-s/GB")
        finally:
            go.stop()
            rs.stop()
    finally:
        mh.terminate()
        origin.terminate()
    json.dump(report, open("/tmp/e2e-protocols.json", "w"), indent=1)
    print("ALL MATCH" if ok else "SOME DIFFERENCES")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
