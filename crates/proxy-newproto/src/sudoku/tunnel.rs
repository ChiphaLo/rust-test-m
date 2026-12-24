//! Sudoku HTTPMask tunnels (`transport/sudoku/obfs/httpmask`, client side):
//! `stream` (split session: GET /session, long-poll GET /stream, ordered
//! POST /api/v1/upload?seq=N), `poll` (the same with base64 lines), `ws`
//! (WebSocket on /ws with an HMAC bearer token) and `auto` (stream, then
//! poll). The Sudoku handshake may ride in the session authorization as
//! "early data" (`ed` query / `ed=` body line / `X-Sudoku-Early` header).
//!
//! The HTTP layer is a small HTTP/1.1 client that writes requests the way Go's
//! net/http does for these requests (Host, User-Agent, Content-Length, then
//! the other headers sorted). The tunnel server answers `Connection: close`,
//! so each request uses a connection of its own. Over TLS (`http-mask-tls`)
//! only `http/1.1` is offered (Go's transport would also offer h2).

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use bytes::{Buf, Bytes, BytesMut};
use hmac::{Hmac, Mac};
use proxy_core::dialer::{connect_tcp, DialOpts};
use proxy_core::tls::{TlsClient, TlsOptions};
use proxy_core::transport::ws::{header_get, WsStream};
use proxy_core::BoxStream;
use rand::Rng;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Notify};
use tokio_util::sync::PollSender;

use super::{normalize_path_root, ACCEPTS, ENCODINGS, LANGS, USER_AGENTS};

const B64URL: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;
const B64STD: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Stream,
    Poll,
    Auto,
    Ws,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s.trim().to_ascii_lowercase().as_str() {
            "stream" => Some(Mode::Stream),
            "poll" => Some(Mode::Poll),
            "auto" => Some(Mode::Auto),
            "ws" => Some(Mode::Ws),
            _ => None,
        }
    }
    fn header(self) -> &'static str {
        match self {
            Mode::Stream => "stream",
            Mode::Poll => "poll",
            Mode::Auto => "auto",
            Mode::Ws => "ws",
        }
    }
}

/// Where and how to reach the tunnel server (`normalizeHTTPDialTarget`).
pub struct Target {
    pub https: bool,
    /// `urlHost` (host override with the server port).
    pub url_host: String,
    /// The Host header (`canonicalHeaderHost`).
    pub header_host: String,
    dial_host: String,
    dial_port: u16,
    dial: DialOpts,
    tls: Option<TlsClient>,
    path_root: String,
}

fn trim_port_for_host(h: &str) -> String {
    match proxy_core::addr::split_host_port(h) {
        Ok((host, _)) if !host.is_empty() => host,
        _ => h.trim_start_matches('[').trim_end_matches(']').to_string(),
    }
}

fn canonical_header_host(url_host: &str, https: bool) -> String {
    let Ok((host, port)) = proxy_core::addr::split_host_port(url_host) else { return url_host.to_string() };
    let default = if https { "443" } else { "80" };
    if port.to_string() != default {
        return url_host.to_string();
    }
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    }
}

impl Target {
    pub fn new(
        server: &str,
        port: u16,
        tls_enabled: bool,
        host_override: &str,
        path_root: &str,
        dial: DialOpts,
        ws: bool,
    ) -> io::Result<Target> {
        let mut port_s = port.to_string();
        let (server_name, url_host) = if !host_override.is_empty() {
            let mut h = host_override.to_string();
            if let Ok((hh, pp)) = proxy_core::addr::split_host_port(host_override) {
                if !hh.is_empty() {
                    h = hh;
                }
                port_s = pp.to_string();
            }
            (h.clone(), proxy_core::addr::join_host_port(&h, port_s.parse().unwrap_or(port)))
        } else {
            (server.to_string(), proxy_core::addr::join_host_port(server, port))
        };
        let dial_port: u16 = port_s.parse().unwrap_or(port);
        let sni = trim_port_for_host(&server_name);
        let tls = if tls_enabled {
            let alpn = if ws { Vec::new() } else { vec!["http/1.1".to_string()] };
            let o = TlsOptions { server_name: sni, alpn, ..Default::default() };
            Some(o.build().map_err(io::Error::from)?)
        } else {
            None
        };
        Ok(Target {
            https: tls_enabled,
            header_host: canonical_header_host(&url_host, tls_enabled),
            url_host,
            dial_host: server.to_string(),
            dial_port,
            dial,
            tls,
            path_root: normalize_path_root(path_root),
        })
    }

    fn path(&self, p: &str) -> String {
        format!("{}{p}", self.path_root)
    }

    async fn connect(&self) -> io::Result<BoxStream> {
        let tcp = connect_tcp(&self.dial_host, self.dial_port, &self.dial).await?;
        let _ = tcp.set_nodelay(true);
        match &self.tls {
            None => Ok(Box::new(tcp)),
            Some(t) => Ok(Box::new(
                tokio::time::timeout(Duration::from_secs(10), t.connect(&self.dial_host, tcp))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tls handshake timeout"))??,
            )),
        }
    }
}

fn pick<'a>(l: &[&'a str]) -> &'a str {
    l[rand::thread_rng().gen_range(0..l.len())]
}

// ------------------------------------------------------------------ HTTP/1.1

struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Body,
}

enum BodyKind {
    Length(u64),
    Chunked { left: u64, done: bool },
    Close,
}

/// A response body (Content-Length, chunked with trailers, or until EOF).
struct Body {
    io: BoxStream,
    buf: BytesMut,
    kind: BodyKind,
    trailers: Vec<(String, String)>,
}

impl Body {
    async fn fill(&mut self) -> io::Result<bool> {
        if self.buf.capacity() - self.buf.len() < 16 * 1024 {
            self.buf.reserve(128 * 1024);
        }
        Ok(self.io.read_buf(&mut self.buf).await? > 0)
    }

    async fn line(&mut self) -> io::Result<String> {
        loop {
            if let Some(p) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let l = String::from_utf8_lossy(&self.buf[..p]).into_owned();
                self.buf.advance(p + 2);
                return Ok(l);
            }
            if self.buf.len() > 16 * 1024 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk line too long"));
            }
            if !self.fill().await? {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }

    /// Read body bytes into `out`; 0 at the end of the body.
    async fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let b = self.read_bytes(out.len()).await?;
        out[..b.len()].copy_from_slice(&b);
        Ok(b.len())
    }

    /// Read up to `max` body bytes without copying; empty at the end of the body.
    async fn read_bytes(&mut self, max: usize) -> io::Result<Bytes> {
        loop {
            let want = match &mut self.kind {
                BodyKind::Length(0) => return Ok(Bytes::new()),
                BodyKind::Length(n) => *n,
                BodyKind::Chunked { done: true, .. } => return Ok(Bytes::new()),
                BodyKind::Chunked { left: 0, .. } => {
                    let l = self.line().await?;
                    let sz = l.split(';').next().unwrap_or("").trim();
                    let n = u64::from_str_radix(sz, 16)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
                    if n == 0 {
                        loop {
                            let t = self.line().await?;
                            if t.is_empty() {
                                break;
                            }
                            if let Some((k, v)) = t.split_once(':') {
                                self.trailers.push((k.trim().to_string(), v.trim().to_string()));
                            }
                        }
                        self.kind = BodyKind::Chunked { left: 0, done: true };
                        return Ok(Bytes::new());
                    }
                    self.kind = BodyKind::Chunked { left: n, done: false };
                    continue;
                }
                BodyKind::Chunked { left, .. } => *left,
                BodyKind::Close => u64::MAX,
            };
            if self.buf.is_empty() && !self.fill().await? {
                return match self.kind {
                    BodyKind::Close => Ok(Bytes::new()),
                    _ => Err(io::ErrorKind::UnexpectedEof.into()),
                };
            }
            let n = (self.buf.len() as u64).min(want).min(max as u64) as usize;
            let out = self.buf.split_to(n).freeze();
            match &mut self.kind {
                BodyKind::Length(l) => *l -= n as u64,
                BodyKind::Chunked { left, .. } => {
                    *left -= n as u64;
                    if *left == 0 {
                        // CRLF after the chunk data
                        let l = self.line().await?;
                        if !l.is_empty() {
                            return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed chunk"));
                        }
                    }
                }
                BodyKind::Close => {}
            }
            return Ok(out);
        }
    }

    async fn read_limited(&mut self, max: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut b = vec![0u8; 4096];
        while out.len() < max {
            let n = self.read(&mut b).await?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&b[..n.min(max - out.len())]);
        }
        Ok(out)
    }

    fn trailer(&self, k: &str) -> Option<&str> {
        header_get(&self.trailers, k)
    }
}

/// One request on a fresh connection, Go net/http style header order.
async fn http_do(
    t: &Target,
    mode: Mode,
    method: &str,
    path_query: &str,
    ctype: Option<&str>,
    body: Option<&[u8]>,
) -> io::Result<Response> {
    let mut io = t.connect().await?;
    let mut req = String::with_capacity(512);
    req.push_str(&format!("{method} {path_query} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\n", t.header_host, pick(USER_AGENTS)));
    if method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.map(|b| b.len()).unwrap_or(0)));
    }
    req.push_str(&format!("Accept: {}\r\nAccept-Language: {}\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n", pick(ACCEPTS), pick(LANGS)));
    if let Some(c) = ctype {
        req.push_str(&format!("Content-Type: {c}\r\n"));
    }
    req.push_str(&format!("Pragma: no-cache\r\nX-Sudoku-Tunnel: {}\r\n\r\n", mode.header()));
    let mut out = Vec::with_capacity(req.len() + body.map(|b| b.len()).unwrap_or(0));
    out.extend_from_slice(req.as_bytes());
    if let Some(b) = body {
        out.extend_from_slice(b);
    }
    io.write_all(&out).await?;
    io.flush().await?;
    let (status, headers, left) = tokio::time::timeout(Duration::from_secs(20), proxy_core::transport::ws::read_http_head(&mut io))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timeout awaiting response headers"))??;
    let kind = if header_get(&headers, "Transfer-Encoding").map(|v| v.to_ascii_lowercase().contains("chunked")).unwrap_or(false) {
        BodyKind::Chunked { left: 0, done: false }
    } else if let Some(n) = header_get(&headers, "Content-Length").and_then(|v| v.trim().parse::<u64>().ok()) {
        BodyKind::Length(n)
    } else {
        BodyKind::Close
    };
    Ok(Response { status, headers, body: Body { io, buf: left, kind, trailers: Vec::new() } })
}

fn retryable_status(code: u16) -> bool {
    code == 408 || code == 429 || code >= 500
}

fn status_err(code: u16) -> io::Error {
    io::Error::new(io::ErrorKind::Other, format!("bad status: {code}"))
}

fn retryable_err(e: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(
        e.kind(),
        UnexpectedEof | BrokenPipe | ConnectionReset | ConnectionAborted | ConnectionRefused | TimedOut | Interrupted
    )
}

fn next_backoff(cur: Duration, min: Duration, max: Duration) -> Duration {
    let cur = cur.max(min);
    if cur >= max / 2 {
        max
    } else {
        cur * 2
    }
}

// ------------------------------------------------------------------ early handshake

/// The client side of the early handshake: `RequestPayload` and the
/// response handler (decoded by the caller, see `super::early_*`).
pub struct Early {
    pub request: Vec<u8>,
    pub response: Option<Vec<u8>>,
}

fn set_early_query(q: &mut Vec<(String, String)>, early: &Option<&mut Early>) {
    if let Some(e) = early {
        if !e.request.is_empty() {
            q.push(("ed".into(), B64URL.encode(&e.request)));
        }
    }
}

fn encode_query(mut q: Vec<(String, String)>) -> String {
    // url.Values.Encode: sorted by key; our values need no escaping
    // (base64url, digits), keys are fixed.
    q.sort_by(|a, b| a.0.cmp(&b.0));
    q.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&")
}

fn find_field<'a>(body: &'a str, prefix: &str) -> Option<&'a str> {
    body.trim().split('\n').map(|l| l.trim()).find_map(|l| l.strip_prefix(prefix).map(|v| v.trim()))
}

/// `parseAuthorizeResponse`: (token, early payload).
fn parse_authorize(body: &[u8]) -> Result<(String, Option<Vec<u8>>), String> {
    let s = String::from_utf8_lossy(body);
    let st = s.trim();
    let idx = st.find("token=").ok_or("missing token")?;
    let tok: String = st[idx + 6..].bytes().take_while(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_').map(|c| c as char).collect();
    if tok.is_empty() {
        return Err("empty token".into());
    }
    let ed = match find_field(&s, "ed=") {
        Some(v) if !v.is_empty() => {
            Some(B64URL.decode(v).map_err(|e| format!("decode early authorize payload failed: {e}"))?)
        }
        _ => None,
    };
    if find_field(&s, "cap=") != Some("upload-seq") {
        return Err("server does not support HTTPMask v0.5 upload sequencing".into());
    }
    Ok((tok, ed))
}

// ------------------------------------------------------------------ readiness

#[derive(Default)]
pub struct Ready {
    pull: AtomicBool,
    push: AtomicBool,
    closed: AtomicBool,
    n: Notify,
}

impl Ready {
    fn mark_pull(&self) {
        if !self.pull.swap(true, Ordering::AcqRel) {
            self.n.notify_waiters();
        }
    }
    fn mark_push(&self) {
        if !self.push.swap(true, Ordering::AcqRel) {
            self.n.notify_waiters();
        }
    }
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.n.notify_waiters();
    }
    /// `WaitTunnelReady`: one pull response and one upload have succeeded.
    pub async fn wait(&self) -> io::Result<()> {
        loop {
            let f = self.n.notified();
            if self.closed.load(Ordering::Acquire) {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if self.pull.load(Ordering::Acquire) && self.push.load(Ordering::Acquire) {
                return Ok(());
            }
            f.await;
        }
    }
}

// ------------------------------------------------------------------ stream / poll conn

struct Session {
    target: Arc<Target>,
    mode: Mode,
    poll: bool,
    token: String,
    seq: AtomicU64,
    ready: Arc<Ready>,
    closed: AtomicBool,
    close_n: Notify,
}

impl Session {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.ready.close();
            self.close_n.notify_waiters();
        }
    }
    async fn sleep_or_closed(&self, d: Duration) -> bool {
        let f = self.close_n.notified();
        if self.is_closed() {
            return false;
        }
        tokio::select! {
            _ = tokio::time::sleep(d) => !self.is_closed(),
            _ = f => false,
        }
    }
    fn upload_path(&self, extra: &str) -> String {
        format!("{}?token={}{extra}", self.target.path("/api/v1/upload"), self.token)
    }
    /// `sendSessionControl` (fin=1 / close=1).
    async fn control(&self, flag: &str) -> io::Result<()> {
        let p = self.upload_path(&format!("&{flag}=1"));
        let mut backoff = Duration::from_millis(50);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut last = io::Error::new(io::ErrorKind::Other, "session control failed");
        for attempt in 0..3 {
            let r = tokio::time::timeout_at(deadline, async {
                let mut r = http_do(&self.target, self.mode, "POST", &p, None, None).await?;
                let _ = r.body.read_limited(4096).await;
                Ok::<u16, io::Error>(r.status)
            })
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
            match r {
                Ok(200) | Ok(403) | Ok(404) | Ok(410) => return Ok(()),
                Ok(c) => {
                    last = status_err(c);
                    if !retryable_status(c) || attempt == 2 {
                        return Err(last);
                    }
                }
                Err(e) => {
                    if !retryable_err(&e) || attempt == 2 {
                        return Err(e);
                    }
                    last = e;
                }
            }
            tokio::time::sleep(backoff).await;
            backoff *= 2;
        }
        Err(last)
    }
}

async fn pull_loop(s: Arc<Session>, tx: mpsc::Sender<Bytes>, eof: Arc<AtomicBool>) {
    let (min, max) = (Duration::from_millis(10), Duration::from_millis(250));
    let mut backoff = min;
    let pull = format!("{}?token={}", s.target.path("/stream"), s.token);
    let mut line = BytesMut::new();
    'outer: while !s.is_closed() {
        let resp = tokio::select! {
            r = http_do(&s.target, s.mode, "GET", &pull, None, None) => r,
            _ = s.close_n.notified() => return,
        };
        let mut resp = match resp {
            Ok(r) => r,
            Err(e) if retryable_err(&e) => {
                if !s.sleep_or_closed(backoff).await {
                    return;
                }
                backoff = next_backoff(backoff, min, max);
                continue;
            }
            Err(_) => break,
        };
        backoff = min;
        if resp.status != 200 {
            if retryable_status(resp.status) {
                if !s.sleep_or_closed(backoff).await {
                    return;
                }
                backoff = next_backoff(backoff, min, max);
                continue;
            }
            break;
        }
        s.ready.mark_pull();
        let mut read_any = false;
        loop {
            let r = tokio::select! {
                r = resp.body.read_bytes(128 * 1024) => r,
                _ = s.close_n.notified() => return,
            };
            match r {
                Ok(b) if b.is_empty() => {
                    if resp.body.trailer("X-Sudoku-Stream-EOF") == Some("1") {
                        eof.store(true, Ordering::Release);
                        return;
                    }
                    break;
                }
                Ok(b) => {
                    read_any = true;
                    if s.poll {
                        line.extend_from_slice(&b);
                        while let Some(p) = line.iter().position(|&c| c == b'\n') {
                            let l = line.split_to(p + 1);
                            let l = &l[..p];
                            let l = l.strip_suffix(b"\r").unwrap_or(l);
                            if l.is_empty() {
                                continue;
                            }
                            match B64STD.decode(l) {
                                Ok(d) => {
                                    if !d.is_empty() && tx.send(Bytes::from(d)).await.is_err() {
                                        return;
                                    }
                                }
                                Err(_) => break 'outer,
                            }
                        }
                    } else if tx.send(b).await.is_err() {
                        return;
                    }
                }
                Err(e) if retryable_err(&e) => {
                    line.clear();
                    if !s.sleep_or_closed(backoff).await {
                        return;
                    }
                    backoff = next_backoff(backoff, min, max);
                    continue 'outer;
                }
                Err(_) => break 'outer,
            }
        }
        line.clear();
        if !read_any && !s.poll && !s.sleep_or_closed(Duration::from_millis(25)).await {
            return;
        }
    }
    s.close();
}

enum PushMsg {
    Data(Bytes),
    Fin,
}

async fn push_loop(s: Arc<Session>, mut rx: mpsc::Receiver<PushMsg>, done: Arc<Notify>, werr: Arc<parking_lot::Mutex<Option<String>>>) {
    let max_batch = if s.poll { 64 * 1024 } else { 256 * 1024 };
    let flush_every = Duration::from_millis(5);
    let mut buf: Vec<u8> = Vec::with_capacity(max_batch + 64 * 1024);
    let mut pending_raw = 0usize;
    let mut fin = false;

    async fn flush(s: &Session, buf: &mut Vec<u8>, pending_raw: &mut usize) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let seq = s.seq.fetch_add(1, Ordering::AcqRel) + 1;
        let p = format!("{}?{}", s.target.path("/api/v1/upload"), encode_query(vec![("seq".into(), seq.to_string()), ("token".into(), s.token.clone())]));
        let ctype = if s.poll { "text/plain" } else { "application/octet-stream" };
        let (min, max) = (Duration::from_millis(10), Duration::from_millis(250));
        let mut backoff = min;
        loop {
            let r = tokio::time::timeout(Duration::from_secs(20), async {
                let mut r = http_do(&s.target, s.mode, "POST", &p, Some(ctype), Some(buf)).await?;
                let _ = r.body.read_limited(4096).await;
                Ok::<u16, io::Error>(r.status)
            })
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
            let err = match r {
                Ok(200) => break,
                Ok(c) if retryable_status(c) => status_err(c),
                Ok(c) => return Err(status_err(c)),
                Err(e) if retryable_err(&e) => e,
                Err(e) => return Err(e),
            };
            let _ = err;
            if !s.sleep_or_closed(backoff).await {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            backoff = (backoff * 2).min(max);
        }
        buf.clear();
        *pending_raw = 0;
        s.ready.mark_push();
        Ok(())
    }

    let res: io::Result<()> = async {
        let mut tick = tokio::time::interval(flush_every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                m = rx.recv(), if !fin => match m {
                    Some(PushMsg::Data(b)) => {
                        if s.poll {
                            for chunk in b.chunks(16 * 1024) {
                                let enc = chunk.len().div_ceil(3) * 4;
                                if pending_raw + chunk.len() > max_batch || buf.len() + enc + 1 > max_batch * 2 {
                                    flush(&s, &mut buf, &mut pending_raw).await?;
                                }
                                let start = buf.len();
                                buf.resize(start + enc, 0);
                                B64STD.encode_slice(chunk, &mut buf[start..]).expect("len");
                                buf.push(b'\n');
                                pending_raw += chunk.len();
                            }
                            if pending_raw >= max_batch {
                                flush(&s, &mut buf, &mut pending_raw).await?;
                                tick.reset();
                            }
                        } else {
                            if buf.len() + b.len() > max_batch {
                                flush(&s, &mut buf, &mut pending_raw).await?;
                                tick.reset();
                            }
                            buf.extend_from_slice(&b);
                            if buf.len() >= max_batch {
                                flush(&s, &mut buf, &mut pending_raw).await?;
                                tick.reset();
                            }
                        }
                    }
                    Some(PushMsg::Fin) => {
                        fin = true;
                        flush(&s, &mut buf, &mut pending_raw).await?;
                        s.control("fin").await?;
                        return Ok(());
                    }
                    None => {
                        // the conn was dropped: flush what was written
                        flush(&s, &mut buf, &mut pending_raw).await?;
                        return Ok(());
                    }
                },
                _ = tick.tick() => {
                    flush(&s, &mut buf, &mut pending_raw).await?;
                }
                _ = s.close_n.notified() => return Ok(()),
            }
        }
    }
    .await;
    if let Err(e) = res {
        *werr.lock() = Some(e.to_string());
        s.close();
    }
    done.notify_waiters();
}

/// `streamSplitConn` / `pollConn`: a byte stream over the split session.
pub struct SplitConn {
    sess: Arc<Session>,
    rx: mpsc::Receiver<Bytes>,
    cur: Bytes,
    eof: Arc<AtomicBool>,
    tx: PollSender<PushMsg>,
    fin_sent: bool,
    werr: Arc<parking_lot::Mutex<Option<String>>>,
}

impl AsyncRead for SplitConn {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if !self.cur.is_empty() {
                let n = self.cur.len().min(buf.remaining());
                buf.put_slice(&self.cur[..n]);
                self.cur.advance(n);
                return Poll::Ready(Ok(()));
            }
            match ready!(self.rx.poll_recv(cx)) {
                Some(b) => self.cur = b,
                None => {
                    if self.eof.load(Ordering::Acquire) {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "io: read/write on closed pipe")));
                }
            }
        }
    }
}

impl AsyncWrite for SplitConn {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let werr = self.werr.clone();
        let dead = move || {
            let e = werr.lock().clone().unwrap_or_else(|| "io: read/write on closed pipe".into());
            io::Error::new(io::ErrorKind::BrokenPipe, e)
        };
        if self.fin_sent || self.sess.is_closed() {
            return Poll::Ready(Err(dead()));
        }
        if ready!(self.tx.poll_reserve(cx)).is_err() {
            return Poll::Ready(Err(dead()));
        }
        let b = Bytes::copy_from_slice(data);
        if self.tx.send_item(PushMsg::Data(b)).is_err() {
            return Poll::Ready(Err(dead()));
        }
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.fin_sent || self.sess.is_closed() {
            return Poll::Ready(Ok(()));
        }
        if ready!(self.tx.poll_reserve(cx)).is_err() {
            return Poll::Ready(Ok(()));
        }
        let _ = self.tx.send_item(PushMsg::Fin);
        self.fin_sent = true;
        Poll::Ready(Ok(()))
    }
}

impl Drop for SplitConn {
    fn drop(&mut self) {
        // Close: best-effort close=1, after the push loop is done with what was written
        let s = self.sess.clone();
        self.tx.close();
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::spawn(async move {
                // give the push loop a moment to flush queued data
                tokio::time::sleep(Duration::from_millis(20)).await;
                s.close();
                let _ = s.control("close").await;
            });
        } else {
            s.close();
        }
    }
}

/// `dialSession` + `newStreamSplitConn` / `newPollConn`.
async fn dial_split(target: Arc<Target>, mode: Mode, poll: bool, early: &mut Option<&mut Early>) -> io::Result<(SplitConn, Arc<Ready>)> {
    let mut q = Vec::new();
    set_early_query(&mut q, early);
    let mut path = target.path("/session");
    if !q.is_empty() {
        path = format!("{path}?{}", encode_query(q));
    }
    let mut backoff = Duration::from_millis(50);
    let mut attempt = 0;
    let mut resp = loop {
        match http_do(&target, mode, "GET", &path, None, None).await {
            Ok(r) => break r,
            Err(e) => {
                if attempt == 2 || !retryable_err(&e) {
                    return Err(e);
                }
                attempt += 1;
                tokio::time::sleep(backoff).await;
                backoff = next_backoff(backoff, Duration::from_millis(50), Duration::from_millis(500));
            }
        }
    };
    let body = resp.body.read_limited(4096).await?;
    let name = mode.header();
    if resp.status != 200 {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("{name} authorize bad status: {} ({})", resp.status, String::from_utf8_lossy(&body).trim()),
        ));
    }
    let _ = &resp.headers;
    let (token, ed) = parse_authorize(&body).map_err(|e| io::Error::new(io::ErrorKind::Other, format!("{name} authorize failed: {e}")))?;
    if let (Some(e), Some(ed)) = (early.as_mut(), ed) {
        e.response = Some(ed);
    }
    let ready = Arc::new(Ready::default());
    let sess = Arc::new(Session {
        target,
        mode,
        poll,
        token,
        seq: AtomicU64::new(0),
        ready: ready.clone(),
        closed: AtomicBool::new(false),
        close_n: Notify::new(),
    });
    let (rtx, rrx) = mpsc::channel(64);
    let (wtx, wrx) = mpsc::channel(64);
    let eof = Arc::new(AtomicBool::new(false));
    let werr = Arc::new(parking_lot::Mutex::new(None));
    tokio::spawn(pull_loop(sess.clone(), rtx, eof.clone()));
    tokio::spawn(push_loop(sess.clone(), wrx, Arc::new(Notify::new()), werr.clone()));
    Ok((SplitConn { sess, rx: rrx, cur: Bytes::new(), eof, tx: PollSender::new(wtx), fin_sent: false, werr }, ready))
}

// ------------------------------------------------------------------ ws

fn ws_auth_token(auth_key: &str, now: u64) -> Option<String> {
    let key = auth_key.trim();
    if key.is_empty() {
        return None;
    }
    let mut h = Sha256::new();
    h.update(b"sudoku-httpmask-auth-v1:");
    h.update(key.as_bytes());
    let k = h.finalize();
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&k).expect("hmac");
    mac.update(b"ws\0GET\0/ws\0");
    mac.update(&now.to_be_bytes());
    let sig = mac.finalize().into_bytes();
    let mut b = [0u8; 24];
    b[..8].copy_from_slice(&now.to_be_bytes());
    b[8..].copy_from_slice(&sig[..16]);
    Some(B64URL.encode(b))
}

async fn dial_ws(target: &Target, auth_key: &str, early: &mut Option<&mut Early>) -> io::Result<BoxStream> {
    let mut q = Vec::new();
    set_early_query(&mut q, early);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let token = ws_auth_token(auth_key, now);
    if let Some(t) = &token {
        q.push(("auth".into(), t.clone()));
    }
    let mut path = target.path("/ws");
    if !q.is_empty() {
        path = format!("{path}?{}", encode_query(q));
    }
    let mut io = target.connect().await?;
    let key: [u8; 16] = rand::random();
    let key = B64STD.encode(key);
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n",
        target.header_host
    );
    req.push_str(&format!("Accept: {}\r\nAccept-Encoding: {}\r\nAccept-Language: {}\r\n", pick(ACCEPTS), pick(ENCODINGS), pick(LANGS)));
    if let Some(t) = &token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str(&format!(
        "Cache-Control: no-cache\r\nPragma: no-cache\r\nUser-Agent: {}\r\nX-Sudoku-Tunnel: ws\r\nX-Sudoku-Version: 1\r\n\r\n",
        pick(USER_AGENTS)
    ));
    io.write_all(req.as_bytes()).await?;
    io.flush().await?;
    let (code, headers, left) = proxy_core::transport::ws::read_http_head(&mut io).await?;
    if code != 101 {
        return Err(io::Error::new(io::ErrorKind::Other, format!("unexpected HTTP response status: {code}")));
    }
    let accept = B64STD.encode(sha1_smol_like(&format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
    if header_get(&headers, "Sec-WebSocket-Accept") != Some(accept.as_str()) {
        return Err(io::Error::new(io::ErrorKind::Other, "unexpected HTTP response sec-websocket-accept header"));
    }
    if let Some(e) = early.as_mut() {
        if let Some(v) = header_get(&headers, "X-Sudoku-Early") {
            e.response = Some(B64URL.decode(v.trim()).map_err(|er| io::Error::new(io::ErrorKind::InvalidData, er.to_string()))?);
        }
    }
    let s: BoxStream = if left.is_empty() { io } else { Box::new(proxy_core::stream::PrefixedStream::new(left.freeze(), io)) };
    Ok(Box::new(WsStream::client(s)))
}

/// SHA-1 for the WebSocket accept check.
fn sha1_smol_like(s: &str) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = s.as_bytes().to_vec();
    let bit_len = (msg.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// `DialTunnel`: a raw byte stream over the HTTP tunnel (plus its
/// readiness for stream/poll). `early` carries the early handshake.
pub async fn dial(target: Arc<Target>, mode: Mode, auth_key: &str, mut early: Option<&mut Early>) -> io::Result<(BoxStream, Option<Arc<Ready>>)> {
    match mode {
        Mode::Stream => {
            let (c, r) = dial_split(target, Mode::Stream, false, &mut early).await?;
            Ok((Box::new(c), Some(r)))
        }
        Mode::Poll => {
            let (c, r) = dial_split(target, Mode::Poll, true, &mut early).await?;
            Ok((Box::new(c), Some(r)))
        }
        Mode::Ws => Ok((dial_ws(&target, auth_key, &mut early).await?, None)),
        Mode::Auto => {
            let se = match tokio::time::timeout(Duration::from_secs(20), dial_split(target.clone(), Mode::Stream, false, &mut early)).await {
                Ok(Ok((c, r))) => return Ok((Box::new(c), Some(r))),
                Ok(Err(e)) => e,
                Err(_) => io::Error::new(io::ErrorKind::TimedOut, "context deadline exceeded"),
            };
            match dial_split(target, Mode::Poll, true, &mut early).await {
                Ok((c, r)) => Ok((Box::new(c), Some(r))),
                Err(pe) => Err(io::Error::new(pe.kind(), format!("auto tunnel failed: stream: {se}; poll: {pe}"))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(hex::encode(sha1_smol_like("abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(canonical_header_host("example.com:443", true), "example.com");
        assert_eq!(canonical_header_host("example.com:8443", true), "example.com:8443");
        assert_eq!(canonical_header_host("[::1]:80", false), "[::1]");
        let (t, ed) = parse_authorize(b"token=abc-_9\ned=AAEC\ncap=upload-seq").unwrap();
        assert_eq!(t, "abc-_9");
        assert_eq!(ed, Some(vec![0, 1, 2]));
        assert!(parse_authorize(b"token=abc").unwrap_err().contains("v0.5"));
        assert_eq!(encode_query(vec![("token".into(), "t".into()), ("seq".into(), "3".into())]), "seq=3&token=t");
        let tok = ws_auth_token("k", 1).unwrap();
        assert_eq!(B64URL.decode(tok).unwrap().len(), 24);
    }
}
