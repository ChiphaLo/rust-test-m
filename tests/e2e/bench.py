#!/usr/bin/env python3
"""Same-machine resource comparison of the Go and Rust backends:
idle RSS, a 200-node connectivity task and a 4-thread download speed test
through a socks5 node (mihomo inbound)."""

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
import harness as h  # noqa: E402

TICK = os.sysconf("SC_CLK_TCK")
ORIGIN = int(os.environ.get("ORIGIN_PORT", "18081"))  # /home/claude/bin/origin (Go net/http)


def proc_stats(pid):
    with open(f"/proc/{pid}/stat") as f:
        parts = f.read().rsplit(")", 1)[1].split()
    cpu = (int(parts[11]) + int(parts[12])) / TICK
    hwm = rss = 0
    with open(f"/proc/{pid}/status") as f:
        for l in f:
            if l.startswith("VmHWM:"):
                hwm = int(l.split()[1])
            if l.startswith("VmRSS:"):
                rss = int(l.split()[1])
    return cpu, rss, hwm


def bench(label, binary, port):
    srv = h.Server(f"bench-{label}", binary, port, ["-connthread", "64"])
    time.sleep(1)
    out = {}
    try:
        _, idle_rss, _ = proc_stats(srv.p.pid)
        out["idle_rss_kb"] = idle_rss
        # connectivity: 200 nodes x 3 pings
        nodes = [(f"n{i}", h.SOCKS_NODE.replace("name: s5", f"name: n{i}")) for i in range(200)]
        req = h.make_request([("TEST_PING_RTT", ""), ("TEST_HTTP_CODE", "")], nodes, ping_over=3, ping=f"http://127.0.0.1:{ORIGIN}/generate_204")
        c0, _, _ = proc_stats(srv.p.pid)
        t0 = time.time()
        msgs = h.run_task(port, req, limit=300)
        out["ping200_wall_s"] = round(time.time() - t0, 3)
        c1, rss1, hwm1 = proc_stats(srv.p.pid)
        out["ping200_cpu_s"] = round(c1 - c0, 3)
        res = [m for k, m in msgs if k == "msg" and m.get("Result")]
        ok = sum(1 for s in res[0]["Result"]["Results"] for m in s["Matrices"] if m["Type"] == "TEST_HTTP_CODE" and "204" in m["Payload"])
        out["ping200_ok_nodes"] = ok
        # speed: 4 threads x 5 s
        req = h.make_request([("SPEED_AVERAGE", ""), ("SPEED_MAX", "")], [("s5", h.SOCKS_NODE)], duration=5, threads=4, download=f"http://127.0.0.1:{ORIGIN}/big")
        c0, _, _ = proc_stats(srv.p.pid)
        msgs = h.run_task(port, req, limit=120)
        c1, rss2, hwm2 = proc_stats(srv.p.pid)
        res = [m for k, m in msgs if k == "msg" and m.get("Result")]
        mats = {m["Type"]: json.loads(m["Payload"])["Value"] for m in res[0]["Result"]["Results"][0]["Matrices"]}
        out["speed_avg_MBps"] = round(mats["SPEED_AVERAGE"] / 1e6, 1)
        out["speed_cpu_s"] = round(c1 - c0, 3)
        out["speed_cpu_s_per_GB"] = round((c1 - c0) / max(1e-9, mats["SPEED_AVERAGE"] * 5 / 1e9), 3)
        out["peak_rss_kb"] = hwm2
    finally:
        srv.stop()
    return out


def main():
    h.start_fixtures()
    rounds = int(os.environ.get("ROUNDS", "3"))
    rows = {"go": [], "rust": []}
    for r in range(rounds):
        rows["go"].append(bench("go", h.GO_BIN, 19400 + 2 * r))
        rows["rust"].append(bench("rust", h.RS_BIN, 19401 + 2 * r))
    med = lambda l: sorted(l)[len(l) // 2]
    rows = {k: {m: med([x[m] for x in v]) for m in v[0]} for k, v in rows.items()}
    keys = list(rows["go"].keys())
    print(f"{'metric':24} {'go':>14} {'rust':>14}")
    for k in keys:
        print(f"{k:24} {rows['go'][k]:>14} {rows['rust'][k]:>14}")
    json.dump(rows, open("/tmp/e2e-bench.json", "w"), indent=1)


if __name__ == "__main__":
    main()
