#!/usr/bin/env python3
"""Reverse mode (msr-v1) comparison: a fake panel accepts the backend's
outbound websocket connections, checks the hello, answers the ack, drives a
control link (ReverseScale) and runs a task over a session link."""

import base64
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(__file__))
import harness as h  # noqa: E402


def accept_ws(c):
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = c.recv(4096)
        if not d:
            raise EOFError
        buf += d
    head = buf.split(b"\r\n\r\n", 1)[0].decode()
    key = [l.split(":", 1)[1].strip() for l in head.split("\r\n") if l.lower().startswith("sec-websocket-key")][0]
    acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    c.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n".encode())
    return head.split("\r\n")[0]


class SConn:
    def __init__(self, c):
        self.c = c
        self.buf = b""
        self.pings = 0

    def need(self, n):
        while len(self.buf) < n:
            d = self.c.recv(65536)
            if not d:
                raise EOFError
            self.buf += d
        r, self.buf = self.buf[:n], self.buf[n:]
        return r

    def recv(self):
        acc = b""
        while True:
            b0, b1 = self.need(2)
            op = b0 & 0x0F
            n = b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self.need(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self.need(8))[0]
            mask = self.need(4) if b1 & 0x80 else b"\0\0\0\0"
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(self.need(n)))
            if op == 9:
                self.pings += 1
                self.frame(10, data)
                continue
            if op == 10:
                continue
            if op == 8:
                return None
            acc += data
            if b0 & 0x80:
                return acc.decode()

    def frame(self, op, data):
        hdr = bytearray([0x80 | op])
        n = len(data)
        if n < 126:
            hdr.append(n)
        elif n < 65536:
            hdr.append(126)
            hdr += struct.pack(">H", n)
        else:
            hdr.append(127)
            hdr += struct.pack(">Q", n)
        self.c.sendall(bytes(hdr) + data)

    def send(self, obj):
        self.frame(1, json.dumps(obj).encode())


def run_panel(port, binary, label):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", port))
    ls.listen(16)
    ls.settimeout(30)
    log = open(f"/tmp/e2e-rev-{label}.log", "w")
    p = subprocess.Popen([binary, "server", "-connect", f"ws://127.0.0.1:{port}/reverse", "-token", h.TOKEN], stdout=log, stderr=subprocess.STDOUT)
    events = []
    try:
        # 1st connection: session, ask for control support
        c, _ = ls.accept()
        line = accept_ws(c)
        s = SConn(c)
        hello = json.loads(s.recv())
        events.append(("request-line", line))
        events.append(("hello-keys", sorted(hello.keys())))
        ok = hello["Sign"] == h.hash_miaospeed(h.TOKEN, f"reverse-hello|{hello['Nonce']}|{hello['Timestamp']}")
        events.append(("hello", {k: hello[k] for k in ("Type", "Protocol", "Version")}, "role" in {k.lower() for k in hello}, ok))
        s.send({"Type": "ack", "Protocol": "msr-v1", "Sign": h.hash_miaospeed(h.TOKEN, hello["Sign"]), "Version": "1", "Name": "panel",
                "SessionID": "s1", "Heartbeat": 10, "Pool": 1, "Control": True})
        # 2nd connection: the control link
        c2, _ = ls.accept()
        accept_ws(c2)
        s2 = SConn(c2)
        hello2 = json.loads(s2.recv())
        events.append(("control-hello", hello2.get("Role"), sorted(hello2.keys())))
        s2.send({"Type": "ack", "Protocol": "msr-v1", "Sign": h.hash_miaospeed(h.TOKEN, hello2["Sign"]), "Name": "panel", "Heartbeat": 10})
        s2.send({"Type": "other"})
        s2.send({"Type": "scale", "Pool": 2, "Seq": 7})
        events.append(("scale-ack", json.loads(s2.recv())))
        # 3rd connection: pool grew to 2
        c3, _ = ls.accept()
        accept_ws(c3)
        s3 = SConn(c3)
        hello3 = json.loads(s3.recv())
        events.append(("grown-hello-role", hello3.get("Role")))
        s3.send({"Type": "error", "Error": "go away"})
        # run a task on the first session
        req = h.make_request([("TEST_HTTP_CODE", "")], [("socks", h.SOCKS_NODE)])
        s.send(req)
        msgs = []
        while True:
            m = json.loads(s.recv())
            msgs.append(("msg", m))
            if m.get("Result"):
                break
        events.append(("task", h.normalise(msgs)))
        # shrink back to 1
        s2.send({"Type": "scale", "Pool": 0, "Seq": 8})
        events.append(("scale-ack2", json.loads(s2.recv())))
        # a bad ack signature on the next redial
        c4, _ = ls.accept()
        accept_ws(c4)
        s4 = SConn(c4)
        json.loads(s4.recv())
        s4.send({"Type": "ack", "Protocol": "msr-v1", "Sign": "nope"})
        time.sleep(1)
    finally:
        p.terminate()
        p.wait(5)
        ls.close()
    return events


def main():
    h.start_fixtures()
    a = run_panel(19300, h.GO_BIN, "go")
    b = run_panel(19301, h.RS_BIN, "rust")
    ok = True
    for x, y in zip(a, b):
        same = x == y
        ok &= same
        print("[PASS]" if same else "[DIFF]", x[0])
        if not same:
            print("   go  :", json.dumps(x)[:800])
            print("   rust:", json.dumps(y)[:800])
    if len(a) != len(b):
        ok = False
        print("[DIFF] event count", len(a), len(b))
    # log lines that matter
    for lab in ("go", "rust"):
        lines = [l.split(" | ", 2)[-1].strip() for l in open(f"/tmp/e2e-rev-{lab}.log") if "Reverse" in l]
        print(f"--- {lab} reverse log ---")
        for l in lines:
            print("  ", l[:160])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
