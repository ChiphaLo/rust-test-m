#!/usr/bin/env python3
"""Resource use over repeated tests against real mihomo servers.

Two cases from the PR #1 review:

* UDP_TYPE (NAT type over STUN) on UDP-capable nodes, repeated ROUNDS times;
* AnyTLS: NODES AnyTLS nodes tested for RTT, repeated ROUNDS times.

After each round (and a short settle) it prints the open file descriptors
and resident memory of every backend. A backend that keeps sockets or
sessions after a task shows a count that grows with the rounds.

Run: GO_BIN=... RS_BIN=... RS_OLD_BIN=... MIHOMO_BIN=... python3 leak.py
"""

import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
import harness as h  # noqa: E402
import protocols as pr  # noqa: E402

ROUNDS = int(os.environ.get("ROUNDS", "6"))
NODES = int(os.environ.get("NODES", "120"))
SETTLE = float(os.environ.get("SETTLE", "3"))
RS_OLD = os.environ.get("RS_OLD_BIN", "")
UDP_NODES = ["ss-aes128gcm", "ss-2022", "ss-chacha", "vmess-tcp", "vless-tls", "trojan-tls", "hysteria2", "tuic-v5", "anytls", "snell-v3"]


def fds(pid):
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return -1


def rss_mb(pid):
    for line in open(f"/proc/{pid}/status"):
        if line.startswith("VmRSS:"):
            return round(int(line.split()[1]) / 1024, 1)
    return -1


def main():
    h.start_fixtures()
    origin = subprocess.Popen([pr.ORIGIN_BIN, f"127.0.0.1:{pr.ORIGIN}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mh = pr.start_mihomo()
    all_nodes = dict(pr.nodes())
    udp = [(n, all_nodes[n]) for n in UDP_NODES]
    anytls = [(f"any-{i}", all_nodes["anytls"].replace("name: anytls", f"name: any-{i}")) for i in range(NODES)]
    bins = [("go", h.GO_BIN, 19600), ("rust", h.RS_BIN, 19601)]
    if RS_OLD:
        bins.append(("rust-old", RS_OLD, 19602))
    servers = [(n, h.Server(f"leak-{n}", b, p, ["-connthread", "16"]), p) for n, b, p in bins]
    try:
        for case, ns, mats in (("UDP_TYPE", udp, [("UDP_TYPE", "")]), ("AnyTLS RTT", anytls, [("TEST_PING_RTT", "")])):
            print(f"== {case}: {len(ns)} nodes x {ROUNDS} rounds")
            print("round " + " ".join(f"{n:>22}" for n, _, _ in servers))
            print("start " + " ".join(f"{fds(s.p.pid):>8} fd {rss_mb(s.p.pid):>7} MB" for _, s, _ in servers))
            for r in range(1, ROUNDS + 1):
                for _, s, port in servers:
                    req = h.make_request(mats, ns, ping=f"http://127.0.0.1:{pr.ORIGIN}/generate_204")
                    msgs = h.run_task(port, req, limit=240)
                    if not any(k == "msg" and m.get("Result") for k, m in msgs):
                        print(f"  {s.name}: no result {msgs[:1]}")
                time.sleep(SETTLE)
                print(f"{r:>5} " + " ".join(f"{fds(s.p.pid):>8} fd {rss_mb(s.p.pid):>7} MB" for _, s, _ in servers))
    finally:
        for _, s, _ in servers:
            s.stop()
        mh.terminate()
        origin.terminate()


if __name__ == "__main__":
    main()
