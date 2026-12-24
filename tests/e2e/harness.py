#!/usr/bin/env python3
"""End-to-end comparison of the Go and Rust miaospeed binaries.

Both binaries are started with the same flags (and the same BUILDTOKEN and
embedded TLS pair at build time), every scenario is sent to each of them over
a hand-written websocket client, and the normalised responses are compared.

Local fixtures: an HTTP origin (ping / script / speed targets), an RFC 5780
STUN server on 127.0.0.1 + 127.0.0.2, and a mihomo instance providing socks5
and http proxy inbounds (with authentication).
"""

import base64
import hashlib
import json
import os
import random
import re
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BUILDTOKEN = "MIAOKO4|580JxAo049R|GEnERAl|1X571R930|T0kEN"
TOKEN = "e2e-token"
GO_BIN = os.environ.get("GO_BIN", "/home/claude/bin/miaospeed-go")
RS_BIN = os.environ.get("RS_BIN", "/home/claude/targets/miaospeed/release/miaospeed")
HTTP_PORT = 18080
STUN_PORT = 13478
MIHOMO_MIXED = 17890


# ---------------------------------------------------------------- signing

def hash_miaospeed(token, request):
    tokens = [token] + BUILDTOKEN.strip().split("|")
    h = hashlib.sha512()
    h.update(request.encode())
    for t in tokens:
        if t == "":
            t = "SOME_TOKEN"
        h.update(t.encode() + h.copy().digest())
    return base64.urlsafe_b64encode(h.digest()).decode()


def go_json(v):
    s = json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    return s.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def make_request(matrices, nodes, vendor="Clash", api=3, scripts=None, token=TOKEN, **cfg):
    conf = {
        "STUNURL": cfg.get("stun", f"udp://127.0.0.1:{STUN_PORT}"),
        "DownloadURL": cfg.get("download", f"http://127.0.0.1:{HTTP_PORT}/big"),
        "DownloadDuration": cfg.get("duration", 2),
        "DownloadThreading": cfg.get("threads", 2),
        "PingAverageOver": cfg.get("ping_over", 3),
        "PingAddress": cfg.get("ping", f"http://127.0.0.1:{HTTP_PORT}/generate_204"),
        "TaskRetry": 1,
        "DNSServers": cfg.get("dns", []),
        "TaskTimeout": cfg.get("timeout", 3000),
        "Scripts": scripts or [],
        "ApiVersion": api,
        "UploadURL": cfg.get("upload", f"http://127.0.0.1:{HTTP_PORT}/up"),
        "UploadDuration": cfg.get("uduration", 2),
        "UploadThreading": 1,
    }
    req = {
        "Basics": {"ID": cfg.get("id", "task-1"), "Slave": "s", "SlaveName": "e2e", "Invoker": cfg.get("invoker", "1000"), "Version": "1"},
        "Options": {"Filter": "", "Matrices": [{"Type": t, "Params": p} for t, p in matrices]},
        "Configs": conf,
        "Vendor": "",
        "Nodes": [{"Name": n, "Payload": p} for n, p in nodes],
        "RandomSequence": "seq",
        "Challenge": "",
    }
    payload = go_json(req)
    req["Challenge"] = hash_miaospeed(token, payload)
    req["Vendor"] = vendor
    return req


# ---------------------------------------------------------------- websocket client

class WS:
    def __init__(self, port, path="/", tls=False, host="127.0.0.1"):
        s = socket.create_connection((host, port), timeout=60)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname="localhost")
        self.s = s
        key = base64.b64encode(os.urandom(16)).decode()
        req = (f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
        s.sendall(req.encode())
        self.buf = b""
        while b"\r\n\r\n" not in self.buf:
            d = s.recv(4096)
            if not d:
                raise IOError("closed during handshake: %r" % self.buf)
            self.buf += d
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        self.status = int(head.split(b" ")[1])
        self.head = head.decode()

    def send(self, text):
        data = text.encode()
        hdr = bytearray([0x81])
        n = len(data)
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126)
            hdr += struct.pack(">H", n)
        else:
            hdr.append(0x80 | 127)
            hdr += struct.pack(">Q", n)
        mask = os.urandom(4)
        hdr += mask
        self.s.sendall(bytes(hdr) + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _need(self, n):
        while len(self.buf) < n:
            d = self.s.recv(65536)
            if not d:
                raise EOFError()
            self.buf += d
        r, self.buf = self.buf[:n], self.buf[n:]
        return r

    def recv(self, timeout=60):
        self.s.settimeout(timeout)
        acc = b""
        first_op = None
        while True:
            b0, b1 = self._need(2)
            fin = b0 & 0x80
            op = b0 & 0x0F
            n = b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._need(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._need(8))[0]
            data = self._need(n)
            if op == 8:
                return ("close", data)
            if op in (9, 10):
                continue
            if op in (1, 2):
                first_op = op
                acc = data
            elif op == 0:
                acc += data
            if fin:
                return ("text", acc.decode(errors="replace"))

    def close(self):
        try:
            self.s.close()
        except Exception:
            pass


# ---------------------------------------------------------------- fixtures

class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/generate_204"):
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path.startswith("/big"):
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(1 << 34))
            self.end_headers()
            chunk = b"\0" * 65536
            try:
                while True:
                    self.wfile.write(chunk)
            except Exception:
                pass
        elif self.path.startswith("/cookie"):
            body = b"ok"
            self.send_response(200)
            self.send_header("Set-Cookie", "a=1; Path=/; HttpOnly")
            self.send_header("X-Test", "yes")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/redir"):
            self.send_response(302)
            self.send_header("Location", "/text?x=1")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            body = ("hello " + self.path).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def do_POST(self):
        te = self.headers.get("Transfer-Encoding", "")
        total = 0
        if self.path.startswith("/up403"):
            # answer before reading the body, then keep draining it
            self.send_response(403)
            self.send_header("Content-Length", "9")
            self.end_headers()
            self.wfile.write(b"forbidden")
            self.wfile.flush()
            try:
                while self.rfile.read(65536):
                    pass
            except Exception:
                pass
            self.close_connection = True
            return
        try:
            if "chunked" in te:
                while True:
                    line = self.rfile.readline()
                    size = int(line.strip() or b"0", 16)
                    if size == 0:
                        self.rfile.readline()
                        break
                    total += len(self.rfile.read(size))
                    self.rfile.readline()
            else:
                n = int(self.headers.get("Content-Length", "0"))
                total = len(self.rfile.read(n))
        except Exception:
            return
        body = str(total).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


MAGIC = 0x2112A442


def stun_server(ip, port, other_ip, other_port, socks):
    """A tiny RFC 5780 server. `socks` maps (ip,port) -> socket so CHANGE-REQUEST
    can answer from the alternate address."""
    s = socks[(ip, port)]
    while True:
        try:
            data, addr = s.recvfrom(2048)
        except OSError:
            return
        if len(data) < 20:
            continue
        mtype, mlen, cookie = struct.unpack(">HHI", data[:8])
        tx = data[8:20]
        if mtype != 1 or cookie != MAGIC:
            continue
        change = 0
        off = 20
        while off + 4 <= 20 + mlen:
            t, l = struct.unpack(">HH", data[off:off + 4])
            if t == 3 and l >= 4:
                change = struct.unpack(">I", data[off + 4:off + 8])[0]
            off += 4 + ((l + 3) & ~3)
        cip, cport = addr
        xport = cport ^ (MAGIC >> 16)
        xip = struct.unpack(">I", socket.inet_aton(cip))[0] ^ MAGIC
        attrs = struct.pack(">HHBBHI", 0x0020, 8, 0, 1, xport, xip)
        attrs += struct.pack(">HHBBH4s", 0x802C, 8, 0, 1, other_port, socket.inet_aton(other_ip))
        msg = struct.pack(">HHI", 0x0101, len(attrs), MAGIC) + tx + attrs
        rip, rport = ip, port
        if change & 4:
            rip = other_ip
        if change & 2:
            rport = other_port if rport == port else port
        socks[(rip, rport)].sendto(msg, addr)


def start_fixtures():
    srv = ThreadingHTTPServer(("127.0.0.1", HTTP_PORT), Origin)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    socks = {}
    for ip in ("127.0.0.1", "127.0.0.2"):
        for p in (STUN_PORT, STUN_PORT + 1):
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.bind((ip, p))
            socks[(ip, p)] = u
    for (ip, p) in list(socks):
        oip = "127.0.0.2" if ip == "127.0.0.1" else "127.0.0.1"
        op = STUN_PORT + 1 if p == STUN_PORT else STUN_PORT
        threading.Thread(target=stun_server, args=(ip, p, oip, op, socks), daemon=True).start()


# ---------------------------------------------------------------- running both

class Server:
    def __init__(self, name, binary, port, extra):
        self.name = name
        self.port = port
        self.log = open(f"/tmp/e2e-{name}.log", "w")
        args = [binary, "server", "-bind", f"127.0.0.1:{port}", "-token", TOKEN, "-connthread", "8"] + extra
        self.p = subprocess.Popen(args, stdout=self.log, stderr=subprocess.STDOUT)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError(f"{name} did not start")

    def stop(self):
        self.p.terminate()
        try:
            self.p.wait(5)
        except Exception:
            self.p.kill()


def run_task(port, req, path="/", tls=False, raw=None, limit=120):
    try:
        ws = WS(port, path, tls)
    except Exception as e:
        return [("connect-error", str(e)[:60])]
    if ws.status != 101:
        st = ws.status
        ws.close()
        return [("http", st)]
    out = []
    try:
        ws.send(raw if raw is not None else json.dumps(req, ensure_ascii=False))
        deadline = time.time() + limit
        while time.time() < deadline:
            try:
                kind, m = ws.recv(timeout=max(1, deadline - time.time()))
            except (EOFError, ConnectionResetError, socket.timeout, OSError):
                out.append(("eof", None))
                break
            if kind == "close":
                out.append(("close", None))
                break
            msg = json.loads(m)
            out.append(("msg", msg))
            if msg.get("Result") is not None or msg.get("Error"):
                # Error messages are followed by a close; keep reading for it
                if msg.get("Result") is not None:
                    break
    finally:
        ws.close()
    return out


UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

VOLATILE_PAYLOAD_KEYS = {"Value", "Values", "Max", "Average", "Speeds", "TimeElapsed"}


def coarse(o):
    """Throughput reduced to whether it is above 1 MB/s."""
    if isinstance(o, dict):
        return {k: (("fast" if o[k] >= 1e6 else "slow") if k in VOLATILE_PAYLOAD_KEYS and isinstance(o[k], (int, float)) else coarse(o[k])) for k in o}
    if isinstance(o, list):
        return [coarse(x) for x in o]
    if isinstance(o, (int, float)) and not isinstance(o, bool):
        return "fast" if o >= 1e6 else "slow"
    return o


def norm_payload(typ, payload, loose):
    if payload == "":
        return ""
    try:
        v = json.loads(payload)
    except Exception:
        return payload
    if ("coarse:" + typ) in loose:
        return coarse(v)
    if typ in loose:
        def strip(o):
            if isinstance(o, dict):
                return {k: ("<v>" if k in VOLATILE_PAYLOAD_KEYS and not isinstance(o[k], str) else strip(o[k])) for k in o}
            if isinstance(o, list):
                return [strip(x) for x in o]
            return o
        v = strip(v)
    elif isinstance(v, dict) and "TimeElapsed" in v:
        v["TimeElapsed"] = "<t>"
    return v


def normalise(msgs, loose=()):
    out = []
    for kind, m in msgs:
        if kind != "msg":
            out.append(kind)
            continue
        m = json.loads(json.dumps(m))
        if UUID_RE.match(m.get("ID", "")):
            m["ID"] = "<uuid>"
        prog = m.get("Progress")
        slots = []
        if prog:
            if prog.get("Record"):
                slots.append(prog["Record"])
        res = m.get("Result")
        if res:
            slots.extend(res.get("Results") or [])
            res["Results"] = sorted(res.get("Results") or [], key=lambda s: json.dumps(s.get("ProxyInfo"), sort_keys=True))
        for s in slots:
            if s.get("Matrices") is not None and s.get("InvokeDuration", 0) >= 0:
                s["InvokeDuration"] = "<d>"
            for mm in s.get("Matrices") or []:
                mm["Payload"] = norm_payload(mm["Type"], mm["Payload"], loose)
        out.append(m)
    # progress records may come in any order across nodes
    progress = sorted(json.dumps(x, sort_keys=True) for x in out if isinstance(x, dict) and x.get("Progress"))
    others = [json.dumps(x, sort_keys=True) if isinstance(x, dict) else x for x in out if not (isinstance(x, dict) and x.get("Progress"))]
    return {"progress": progress, "others": others}


def compare(name, a, b):
    if a == b:
        print(f"[PASS] {name}")
        return True
    print(f"[DIFF] {name}")
    for key in ("progress", "others"):
        xa, xb = a.get(key, []), b.get(key, [])
        if len(xa) != len(xb):
            print(f"  {key}: count go={len(xa)} rust={len(xb)}")
        for i, (u, v) in enumerate(zip(xa, xb)):
            if u != v:
                j = next((k for k in range(min(len(u), len(v))) if u[k] != v[k]), min(len(u), len(v)))
                print(f"  {key}[{i}] at {j}:")
                print("    go  :", u[max(0, j - 300):j + 300])
                print("    rust:", v[max(0, j - 300):j + 300])
                break
    return False


def http_raw(port, req_bytes):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(req_bytes)
    data = b""
    s.settimeout(2)
    try:
        while True:
            d = s.recv(4096)
            if not d:
                break
            data += d
            if b"\r\n\r\n" in data:
                head, body = data.split(b"\r\n\r\n", 1)
                m = re.search(rb"Content-Length: (\d+)", head)
                if m and len(body) >= int(m.group(1)):
                    break
    except socket.timeout:
        pass
    s.close()
    return re.sub(rb"Date: [^\r]+", b"Date: <date>", data).decode(errors="replace")


SOCKS_NODE = "name: s5\ntype: socks5\nserver: 127.0.0.1\nport: %d\nusername: u1\npassword: p1\nudp: true\n" % MIHOMO_MIXED
HTTP_NODE = "name: h1\ntype: http\nserver: 127.0.0.1\nport: %d\nusername: u1\npassword: p1\n" % MIHOMO_MIXED
BAD_AUTH_NODE = "name: bad\ntype: socks5\nserver: 127.0.0.1\nport: %d\nusername: u1\npassword: nope\n" % MIHOMO_MIXED
DEAD_NODE = "name: dead\ntype: socks5\nserver: 127.0.0.1\nport: 1\n"
UNKNOWN_NODE = "name: x\ntype: nonexistent\nserver: 1.2.3.4\nport: 1\n"
SMUX_NODE = "name: sm\ntype: socks5\nserver: 127.0.0.1\nport: %d\nusername: u1\npassword: p1\nsmux:\n  enabled: true\n" % MIHOMO_MIXED

MEDIA_SCRIPT = """
function handler() {
  const r = fetch("http://127.0.0.1:%d/cookie", {headers: {"X-A": "1"}, timeout: 2000});
  const n = netcat("127.0.0.1:%d", "GET /generate_204 HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n", {timeout: 2000});
  const rd = fetch("http://127.0.0.1:%d/redir", {});
  print("media", 1, {a: 1}, [1,2]);
  return {text: [r.status, r.statusCode, r.body, r.headers.Get("x-test"), Object.keys(r.headers).join(","), JSON.stringify(r.headers.Values("X-Test")), JSON.stringify(r.cookies[0].Unparsed), r.cookies[0].Name, r.cookies[0].HttpOnly, n.data.split("\\r\\n")[0], rd.body, rd.redirects.join("|"), proxy.Name, proxy.Type, typeof safeStringify].join(";"), color: "#fff", background: "red"};
}
""" % (HTTP_PORT, HTTP_PORT, HTTP_PORT)

THROW_SCRIPT = "function handler() { throw new Error('boom'); }"
STR_SCRIPT = "function handler() { return 'plain-' + (1 + 2); }"
LOOP_SCRIPT = "function handler() { while (true) {} }"
IP_SCRIPT = "function ip_resolve() { return ['1.2.3.4', 'bad', '2001:db8::1']; }"
GEO_SCRIPT = """function handler(ip) { return {ip: ip, asn: 13335, asn_organization: 'Org-' + ip, country: 'XX', latitude: 1.5, longitude: -2.25, country_code: 'XX', isp: 'isp', organization: 'org', timezone: 'UTC', continent_code: 'EU'}; }"""
EXTRA_SCRIPT = """const MS_MATRIX_ENTRY = {name: 'TEST_PING_RTT', params: ''};
function matrice_formatter(m) { return {text: 'rtt=' + (m.Value > 0) + ' type=' + m.Type(), color: 'c'}; }"""


def scenarios():
    S = []
    # verification / routing errors
    S.append(("bad-token", dict(req=make_request([("TEST_PING_RTT", "")], [("n", SOCKS_NODE)], token="wrong"))))
    S.append(("whitelist", dict(req=make_request([("TEST_PING_RTT", "")], [("n", SOCKS_NODE)], invoker="999"), server="wl")))
    S.append(("nospeed", dict(req=make_request([("SPEED_AVERAGE", "")], [("n", SOCKS_NODE)]), server="nospeed")))
    S.append(("wrong-path", dict(req=make_request([("TEST_PING_RTT", "")], [("n", SOCKS_NODE)]), path="/nope")))
    S.append(("garbage-json", dict(raw="{not json")))
    S.append(("unknown-api", dict(req=make_request([("TEST_PING_RTT", "")], [("n", SOCKS_NODE)], api=9))))
    # connectivity
    S.append(("ping-socks5", dict(req=make_request([("TEST_PING_RTT", ""), ("TEST_PING_CONN", ""), ("TEST_HTTP_CODE", ""), ("TEST_PING_PACKET_LOSS", ""), ("TEST_PING_MAX_RTT", ""), ("TEST_PING_TOTAL_RTT", ""), ("TEST_PING_TOTAL_CONN", ""), ("TEST_PING_SD_RTT", ""), ("TEST_PING_SD_CONN", ""), ("NOT_A_MATRIX", "")],
                                                [("socks", SOCKS_NODE), ("http", HTTP_NODE), ("badauth", BAD_AUTH_NODE), ("dead", DEAD_NODE), ("unknown", UNKNOWN_NODE), ("smux", SMUX_NODE)]),
                                  loose={"TEST_PING_RTT", "TEST_PING_CONN", "TEST_PING_MAX_RTT", "TEST_PING_TOTAL_RTT", "TEST_PING_TOTAL_CONN", "TEST_PING_SD_RTT", "TEST_PING_SD_CONN"})))
    # dialer-proxy names a proxy of mihomo's tunnel; miaospeed has none, so the
    # node is unusable rather than dialed directly
    S.append(("dialer-proxy", dict(req=make_request([("TEST_PING_RTT", ""), ("TEST_HTTP_CODE", ""), ("UDP_TYPE", "")],
                                                    [("dp", SOCKS_NODE.replace("name: s5", "name: dp") + "dialer-proxy: s5\n")]))))
    S.append(("ping-zero-avg", dict(req=make_request([("TEST_PING_PACKET_LOSS", ""), ("TEST_HTTP_CODE", "")], [("socks", SOCKS_NODE)], ping_over=0))))
    S.append(("local-vendor", dict(req=make_request([("TEST_HTTP_CODE", ""), ("UDP_TYPE", "")], [("local", "")], vendor="Local"))))
    S.append(("api-v1", dict(req=make_request([("TEST_HTTP_CODE", "")], [("socks", SOCKS_NODE)], api=1))))
    S.append(("zero-nodes", dict(req=make_request([("TEST_PING_RTT", "")], []))))
    S.append(("udp-socks5", dict(req=make_request([("UDP_TYPE", "")], [("socks", SOCKS_NODE), ("http", HTTP_NODE)]))))
    scripts = [
        {"ID": "m1", "Type": "media", "Content": MEDIA_SCRIPT, "TimeoutMillis": 5000},
        {"ID": "m2", "Type": "media", "Content": THROW_SCRIPT, "TimeoutMillis": 1000},
        {"ID": "m3", "Type": "media", "Content": STR_SCRIPT, "TimeoutMillis": 1000},
        {"ID": "m4", "Type": "media", "Content": LOOP_SCRIPT, "TimeoutMillis": 1000},
    ]
    S.append(("scripts", dict(req=make_request([("TEST_SCRIPT", "m1"), ("TEST_SCRIPT", "m2"), ("TEST_SCRIPT", "m3"), ("TEST_SCRIPT", "m4"), ("TEST_SCRIPT", "missing")], [("socks", SOCKS_NODE)], scripts=scripts))))
    S.append(("script-extra", dict(req=make_request([("TEST_SCRIPT", "x1")], [("socks", SOCKS_NODE)], scripts=[{"ID": "x1", "Type": "media", "Content": EXTRA_SCRIPT, "TimeoutMillis": 1000}]))))
    geo_scripts = [{"ID": "ip", "Type": "ip", "Content": IP_SCRIPT, "TimeoutMillis": 1000}, {"ID": "g", "Type": "media", "Content": GEO_SCRIPT, "TimeoutMillis": 1000}]
    S.append(("geo", dict(req=make_request([("GEOIP_INBOUND", ""), ("GEOIP_OUTBOUND", "")], [("socks", SOCKS_NODE)], scripts=geo_scripts), loose=set())))
    S.append(("speed", dict(req=make_request([("SPEED_AVERAGE", ""), ("SPEED_MAX", ""), ("SPEED_PER_SECOND", "")], [("socks", SOCKS_NODE)]),
                            loose={"SPEED_AVERAGE", "SPEED_MAX", "SPEED_PER_SECOND"})))
    S.append(("upload-disabled", dict(req=make_request([("USPEED_AVERAGE", ""), ("USPEED_PER_SECOND", "")], [("socks", SOCKS_NODE)]))))
    S.append(("upload-enabled", dict(req=make_request([("USPEED_AVERAGE", ""), ("USPEED_MAX", ""), ("USPEED_PER_SECOND", ""), ("TEST_PING_RTT", "")], [("socks", SOCKS_NODE)], uduration=3),
                                     server="upload", loose={"USPEED_AVERAGE", "USPEED_MAX", "USPEED_PER_SECOND", "TEST_PING_RTT"})))
    # an upload URL that refuses at once: Go stops counting when the response
    # arrives, so the speed is near 0
    S.append(("upload-403", dict(req=make_request([("USPEED_AVERAGE", ""), ("USPEED_MAX", "")], [("socks", SOCKS_NODE)], uduration=3,
                                                  upload=f"http://127.0.0.1:{HTTP_PORT}/up403"),
                                 server="upload", loose={"coarse:USPEED_AVERAGE", "coarse:USPEED_MAX"})))
    S.append(("upload-api2", dict(req=make_request([("USPEED_AVERAGE", "")], [("socks", SOCKS_NODE)], api=2), server="upload")))
    S.append(("tls-server", dict(req=make_request([("TEST_HTTP_CODE", "")], [("socks", SOCKS_NODE)]), server="mtls", tls=True)))
    S.append(("custom-path-ok", dict(req=make_request([("TEST_HTTP_CODE", "")], [("socks", SOCKS_NODE)]), server="path", path="/custom")))
    S.append(("custom-path-bad", dict(req=make_request([("TEST_HTTP_CODE", "")], [("socks", SOCKS_NODE)]), server="path", path="/")))
    S.append(("ip-denied", dict(req=make_request([("TEST_HTTP_CODE", "")], [("socks", SOCKS_NODE)]), server="deny")))
    S.append(("api-v2", dict(req=make_request([("TEST_HTTP_CODE", ""), ("TEST_PING_PACKET_LOSS", "")], [("a", SOCKS_NODE), ("b", HTTP_NODE)], api=2))))
    S.append(("debug-sleep", dict(req=make_request([("DEBUG_SLEEP", "")], [("local", "")], vendor="Local"), limit=40)))
    return S


def main():
    start_fixtures()
    common = []
    servers = {}
    port = 19100
    variants = {"default": [], "wl": ["-whitelist", "1000,1001"], "nospeed": ["-nospeed"], "upload": ["-upload"],
                "mtls": ["-mtls"], "path": ["-path", "custom"], "deny": ["-allowip", "10.0.0.0/8"]}
    for v, extra in variants.items():
        for name, binp in (("go", GO_BIN), ("rust", RS_BIN)):
            servers[(v, name)] = Server(f"{v}-{name}", binp, port, common + extra)
            port += 1
    ok = 0
    total = 0
    try:
        # plain HTTP behaviour of the upgrade endpoint
        for label, raw in [
            ("http-get-no-upgrade", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
            ("http-post-upgrade", b"POST / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 0\r\n\r\n"),
            ("http-bad-version", b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 8\r\n\r\n"),
            ("http-bad-key", b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: abc\r\n\r\n"),
        ]:
            total += 1
            a = http_raw(servers[("default", "go")].port, raw)
            b = http_raw(servers[("default", "rust")].port, raw)
            ok += compare(label, a, b)
        for name, sc in scenarios():
            if os.environ.get("ONLY") and os.environ["ONLY"] not in name:
                continue
            v = sc.get("server", "default")
            res = []
            for impl in ("go", "rust"):
                srv = servers[(v, impl)]
                msgs = run_task(srv.port, sc.get("req"), path=sc.get("path", "/"), tls=sc.get("tls", False), raw=sc.get("raw"), limit=sc.get("limit", 120))
                res.append(normalise(msgs, sc.get("loose", set())))
            total += 1
            ok += compare(name, res[0], res[1])
    finally:
        for s in servers.values():
            s.stop()
    print(f"\n{ok}/{total} scenarios identical")
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main())
