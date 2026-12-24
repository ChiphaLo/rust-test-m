//! xhttp transport client (mihomo transport/xhttp: client.go, reuse.go,
//! conn.go) and the vless / x365 option glue (adapter/outbound/vless.go).

pub mod config;
pub mod http;

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use proxy_core::{BoxStream, OptError, OptResult, Opts};

use self::config::{parse_range, Config, Range, Req, ReuseConfig, SessionGen};
use self::http::{Body, BoxPipe, DialFn, HttpTransport, HttpVersion};
use crate::stack::StackOptions;
use crate::transport::h2conn::StatusCheck;
use crate::transport::{Network, ServerDialer, TlsLayer, Transport};

/// What one Go `http.Transport` built by `xhttp.NewTransport` is.
#[derive(Clone)]
pub struct Maker {
    /// `None`: `alpn: [h3]` (HTTP/3 over QUIC), not available in this build
    version: Option<HttpVersion>,
    dial: DialFn,
}

impl Maker {
    /// `NewTransport(dialRaw, wrapTLS, dialQUIC, alpn, keepAlive)`.
    fn new(dialer: Arc<ServerDialer>, tls_h2: Option<TlsLayer>, tls_h1: Option<TlsLayer>, alpn: &[String]) -> Maker {
        let version = if alpn.len() == 1 && alpn[0] == "h3" {
            None
        } else if alpn.len() == 1 && alpn[0] == "http/1.1" {
            Some(HttpVersion::H1)
        } else {
            Some(HttpVersion::H2)
        };
        let dial: DialFn = Arc::new(move |h2: bool| {
            let dialer = dialer.clone();
            let tls = if h2 { tls_h2.clone() } else { tls_h1.clone() };
            Box::pin(async move {
                let raw = dialer.tcp().await?;
                match tls {
                    Some(t) => Ok(t.handshake(raw).await?.0),
                    None => Ok(raw),
                }
            })
        });
        Maker { version, dial }
    }

    fn make(&self) -> io::Result<Arc<HttpTransport>> {
        match self.version {
            Some(v) => Ok(HttpTransport::new(v, self.dial.clone())),
            None => Err(io::Error::new(io::ErrorKind::Unsupported, "xhttp HTTP/3 is not supported by this build")),
        }
    }
}

/// `reuseEntry`
struct Entry {
    transport: Arc<HttpTransport>,
    open_usage: AtomicI32,
    left_requests: AtomicI32,
    reuse_count: AtomicI32,
    max_reuse_times: i32,
    unreusable_at: Option<Instant>,
    closed: AtomicBool,
}

impl Entry {
    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.transport.close();
        }
    }
    fn release(&self) {
        let mut remaining = self.open_usage.fetch_sub(1, Ordering::AcqRel) - 1;
        if remaining < 0 {
            self.open_usage.store(0, Ordering::Release);
            remaining = 0;
        }
        if remaining == 0 {
            let now = Instant::now();
            if self.left_requests.load(Ordering::Acquire) <= 0
                || (self.max_reuse_times > 0 && self.reuse_count.load(Ordering::Acquire) >= self.max_reuse_times)
                || self.unreusable_at.is_some_and(|t| now > t)
            {
                self.close();
            }
        }
    }
}

/// `ReuseManager` (XMUX)
pub struct ReuseManager {
    max_concurrency: i64,
    max_connections: i64,
    c_max_reuse_times: Range,
    h_max_request_times: Range,
    h_max_reusable_secs: Range,
    maker: Maker,
    entries: Mutex<Vec<Arc<Entry>>>,
}

impl ReuseManager {
    fn new(cfg: &ReuseConfig, maker: Maker) -> Result<ReuseManager, String> {
        let conc = parse_range(&cfg.max_concurrency, "0").map_err(|e| format!("invalid max-concurrency: {e}"))?;
        let conns = parse_range(&cfg.max_connections, "0").map_err(|e| format!("invalid max-connections: {e}"))?;
        let c = parse_range(&cfg.c_max_reuse_times, "0").map_err(|e| format!("invalid c-max-reuse-times: {e}"))?;
        let h = parse_range(&cfg.h_max_request_times, "0").map_err(|e| format!("invalid h-max-request-times: {e}"))?;
        let s = parse_range(&cfg.h_max_reusable_secs, "0").map_err(|e| format!("invalid h-max-reusable-secs: {e}"))?;
        Ok(ReuseManager {
            max_concurrency: conc.rand(),
            max_connections: conns.rand(),
            c_max_reuse_times: c,
            h_max_request_times: h,
            h_max_reusable_secs: s,
            maker,
            entries: Mutex::new(Vec::new()),
        })
    }

    /// `GetTransport`
    fn get(&self) -> io::Result<Handle> {
        let now = Instant::now();
        let mut entries = self.entries.lock();
        entries.retain(|e| {
            if e.closed.load(Ordering::Acquire) {
                return false;
            }
            let idle = e.open_usage.load(Ordering::Acquire) == 0;
            if (e.left_requests.load(Ordering::Acquire) <= 0 && idle) || (e.unreusable_at.is_some_and(|t| now > t) && idle) {
                e.close();
                return false;
            }
            true
        });
        let should_create = entries.is_empty() || (self.max_connections > 0 && (entries.len() as i64) < self.max_connections);
        let mut picked: Option<Arc<Entry>> = None;
        if !should_create {
            for e in entries.iter() {
                if e.closed.load(Ordering::Acquire) || e.left_requests.load(Ordering::Acquire) <= 0 {
                    continue;
                }
                if e.max_reuse_times > 0 && e.reuse_count.load(Ordering::Acquire) >= e.max_reuse_times {
                    continue;
                }
                let u = e.open_usage.load(Ordering::Acquire);
                if self.max_concurrency > 0 && u as i64 >= self.max_concurrency {
                    continue;
                }
                let better = match &picked {
                    None => true,
                    Some(b) => u < b.open_usage.load(Ordering::Acquire),
                };
                if better {
                    picked = Some(e.clone());
                }
            }
        }
        let reused = picked.is_some();
        let entry = match picked {
            Some(e) => e,
            None => {
                let e = Arc::new(Entry {
                    transport: self.maker.make()?,
                    open_usage: AtomicI32::new(0),
                    left_requests: AtomicI32::new(if self.h_max_request_times.max > 0 { self.h_max_request_times.rand() as i32 } else { (1 << 30) - 1 }),
                    reuse_count: AtomicI32::new(0),
                    max_reuse_times: if self.c_max_reuse_times.max > 0 { self.c_max_reuse_times.rand() as i32 } else { 0 },
                    unreusable_at: if self.h_max_reusable_secs.max > 0 {
                        Some(now + Duration::from_secs(self.h_max_reusable_secs.rand() as u64))
                    } else {
                        None
                    },
                    closed: AtomicBool::new(false),
                });
                entries.push(e.clone());
                e
            }
        };
        if reused {
            entry.reuse_count.fetch_add(1, Ordering::AcqRel);
        }
        entry.open_usage.fetch_add(1, Ordering::AcqRel);
        if entry.left_requests.load(Ordering::Acquire) > 0 {
            entry.left_requests.fetch_sub(1, Ordering::AcqRel);
        }
        Ok(Handle { t: entry.transport.clone(), entry: Some(entry), only: false })
    }
}

/// A transport in use by one connection; dropping it closes a dedicated
/// transport (`httputils.CloseTransport`) or releases a reused one.
pub struct Handle {
    t: Arc<HttpTransport>,
    entry: Option<Arc<Entry>>,
    /// `onlyRoundTripper`: the download side sharing the upload transport
    only: bool,
}

impl Drop for Handle {
    fn drop(&mut self) {
        if self.only {
            return;
        }
        match &self.entry {
            Some(e) => e.release(),
            None => self.t.close(),
        }
    }
}

enum Source {
    Fresh(Maker),
    Reuse(ReuseManager),
}

impl Source {
    fn get(&self) -> io::Result<Handle> {
        match self {
            Source::Fresh(m) => Ok(Handle { t: m.make()?, entry: None, only: false }),
            Source::Reuse(r) => r.get(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    StreamOne,
    StreamUp,
    PacketUp,
}

pub struct XhttpClient {
    mode: Mode,
    cfg: Arc<Config>,
    dl_cfg: Arc<Config>,
    max_each_post: Range,
    min_interval: Range,
    session: SessionGen,
    up: Source,
    down: Option<Source>,
}

impl XhttpClient {
    /// `xhttp.NewClient`
    fn new(cfg: Config, dl_cfg: Option<Config>, up: Maker, down: Option<Maker>, has_reality: bool) -> Result<XhttpClient, String> {
        let mode = match cfg.effective_mode(has_reality).as_str() {
            "stream-one" => Mode::StreamOne,
            "stream-up" => Mode::StreamUp,
            "packet-up" => Mode::PacketUp,
            m => return Err(format!("xhttp mode {m} is not implemented yet")),
        };
        let max_each_post = cfg.sc_max_each_post_bytes()?;
        let min_interval = cfg.sc_min_posts_interval_ms()?;
        let session = cfg.session_generator()?;
        let (up, down) = match &cfg.reuse {
            Some(r) => {
                let up = Source::Reuse(ReuseManager::new(r, up)?);
                let down = match (&dl_cfg, down) {
                    (Some(dc), Some(dm)) => match &dc.reuse {
                        Some(dr) => Some(Source::Reuse(ReuseManager::new(dr, dm)?)),
                        None => Some(Source::Fresh(dm)),
                    },
                    (_, d) => d.map(Source::Fresh),
                };
                (up, down)
            }
            None => (Source::Fresh(up), down.map(Source::Fresh)),
        };
        let cfg = Arc::new(cfg);
        let dl_cfg = dl_cfg.map(Arc::new).unwrap_or_else(|| cfg.clone());
        Ok(XhttpClient { mode, cfg, dl_cfg, max_each_post, min_interval, session, up, down })
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    fn transports(&self) -> io::Result<(Handle, Handle)> {
        let up = self.up.get()?;
        let down = match &self.down {
            Some(d) => d.get()?,
            None => Handle { t: up.t.clone(), entry: None, only: true },
        };
        Ok((up, down))
    }

    pub async fn dial(&self) -> io::Result<BoxStream> {
        match self.mode {
            Mode::StreamOne => self.stream_one().await,
            Mode::StreamUp => self.stream_up().await,
            Mode::PacketUp => self.packet_up().await,
        }
    }

    async fn stream_one(&self) -> io::Result<BoxStream> {
        let (up, _) = self.transports()?;
        let mut req = Req::new(self.cfg.uplink_method(), &self.cfg.host, &self.cfg.normalized_path());
        self.cfg.fill_stream_request(&mut req, "", true).map_err(other)?;
        let pipe = up.t.round_trip(&req, Body::Stream, StatusCheck::Success("xhttp stream-one bad status")).await?;
        Ok(Box::new(XConn { read: pipe, write: Writer::Same, _guards: vec![up] }))
    }

    async fn download(&self, down: &Handle, session: &str, check: &'static str) -> io::Result<BoxPipe> {
        let mut req = Req::new("GET", &self.dl_cfg.host, &self.dl_cfg.normalized_path());
        self.dl_cfg.fill_stream_request(&mut req, session, false).map_err(other)?;
        down.t.round_trip(&req, Body::None, StatusCheck::Ok(check)).await
    }

    async fn stream_up(&self) -> io::Result<BoxStream> {
        let (up, down) = self.transports()?;
        let session = self.session.generate();
        let dl = self.download(&down, &session, "xhttp stream-up download bad status").await?;
        let mut req = Req::new(self.cfg.uplink_method(), &self.cfg.host, &self.cfg.normalized_path());
        self.cfg.fill_stream_request(&mut req, &session, true).map_err(other)?;
        let upload = up.t.round_trip(&req, Body::Stream, StatusCheck::Success("xhttp stream-up upload bad status")).await?;
        Ok(Box::new(XConn { read: dl, write: Writer::Pipe(upload), _guards: vec![down, up] }))
    }

    async fn packet_up(&self) -> io::Result<BoxStream> {
        let (up, down) = self.transports()?;
        let session = self.session.generate();
        let dl = self.download(&down, &session, "xhttp packet-up download bad status").await?;
        let w = PacketUp::start(self.cfg.clone(), up, session, self.max_each_post.rand().max(1) as usize, self.min_interval);
        Ok(Box::new(XConn { read: dl, write: Writer::Packet(w), _guards: vec![down] }))
    }
}

fn other(e: String) -> io::Error {
    io::Error::other(e)
}

enum Writer {
    /// stream-one: the request pipe carries both directions
    Same,
    Pipe(BoxPipe),
    Packet(PacketUp),
}

/// `xhttp.Conn`
struct XConn {
    read: BoxPipe,
    write: Writer,
    _guards: Vec<Handle>,
}

impl AsyncRead for XConn {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl AsyncWrite for XConn {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match &mut this.write {
            Writer::Same => Pin::new(&mut this.read).poll_write(cx, buf),
            Writer::Pipe(p) => Pin::new(p).poll_write(cx, buf),
            Writer::Packet(w) => w.poll_write(cx, buf),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match &mut this.write {
            Writer::Same => Pin::new(&mut this.read).poll_flush(cx),
            Writer::Pipe(p) => Pin::new(p).poll_flush(cx),
            Writer::Packet(_) => Poll::Ready(Ok(())),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match &mut this.write {
            Writer::Same => Pin::new(&mut this.read).poll_shutdown(cx),
            Writer::Pipe(p) => Pin::new(p).poll_shutdown(cx),
            Writer::Packet(w) => {
                w.close();
                Poll::Ready(Ok(()))
            }
        }
    }
}

struct PState {
    buf: BytesMut,
    /// a POST of the buffered bytes is in flight (`flush` holds writeMu)
    flushing: bool,
    err: Option<String>,
    closed: bool,
    writer: Option<Waker>,
}

/// `PacketUpWriter`: writes are buffered up to `sc-max-each-post-bytes`
/// and sent as one POST per `sc-min-posts-interval-ms`, in order.
struct PacketUp {
    st: Arc<Mutex<PState>>,
    notify: Arc<tokio::sync::Notify>,
    max: usize,
}

impl PacketUp {
    fn start(cfg: Arc<Config>, up: Handle, session: String, max: usize, interval: Range) -> PacketUp {
        let st = Arc::new(Mutex::new(PState { buf: BytesMut::new(), flushing: false, err: None, closed: false, writer: None }));
        let notify = Arc::new(tokio::sync::Notify::new());
        let (st2, n2) = (st.clone(), notify.clone());
        tokio::spawn(async move {
            let mut seq: u64 = 0;
            loop {
                // wait for data (the first write starts the timer)
                loop {
                    let n = n2.notified();
                    {
                        let s = st2.lock();
                        if !s.buf.is_empty() || s.closed {
                            break;
                        }
                    }
                    n.await;
                }
                let mut closing = st2.lock().closed;
                if !closing {
                    let d = Duration::from_millis(interval.rand().max(0) as u64);
                    let sleep = tokio::time::sleep(d);
                    tokio::pin!(sleep);
                    loop {
                        tokio::select! {
                            _ = &mut sleep => break,
                            _ = n2.notified() => {
                                if st2.lock().closed {
                                    closing = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                let data = {
                    let mut s = st2.lock();
                    if s.buf.is_empty() {
                        if s.closed {
                            break;
                        }
                        continue;
                    }
                    s.flushing = true;
                    s.buf.split().freeze()
                };
                let r = if closing {
                    match tokio::time::timeout(Duration::from_secs(1), post(&cfg, &up, &session, seq, data)).await {
                        Ok(r) => r,
                        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "flush timeout")),
                    }
                } else {
                    post(&cfg, &up, &session, seq, data).await
                };
                seq += 1;
                let mut s = st2.lock();
                s.flushing = false;
                if let Err(e) = r {
                    s.err = Some(e.to_string());
                }
                if let Some(w) = s.writer.take() {
                    w.wake();
                }
                if s.err.is_some() || (s.closed && s.buf.is_empty()) {
                    break;
                }
            }
            drop(up);
        });
        PacketUp { st, notify, max }
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let mut s = self.st.lock();
        if let Some(e) = &s.err {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e.clone())));
        }
        if s.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if s.flushing || s.buf.len() >= self.max {
            s.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let was_empty = s.buf.is_empty();
        let n = buf.len().min(self.max - s.buf.len());
        s.buf.extend_from_slice(&buf[..n]);
        drop(s);
        if was_empty {
            self.notify.notify_one();
        }
        Poll::Ready(Ok(n))
    }

    fn close(&self) {
        let mut s = self.st.lock();
        if !s.closed {
            s.closed = true;
            drop(s);
            self.notify.notify_one();
        }
    }
}

impl Drop for PacketUp {
    fn drop(&mut self) {
        self.close();
    }
}

/// One packet-up POST (`PacketUpWriter.write`).
async fn post(cfg: &Config, up: &Handle, session: &str, seq: u64, data: Bytes) -> io::Result<()> {
    let mut req = Req::new(cfg.uplink_method(), &cfg.host, &cfg.normalized_path());
    let body = cfg.fill_packet_request(&mut req, session, &seq.to_string(), &data).map_err(other)?;
    let body = match body {
        Some(b) => Body::Full(Bytes::from(b)),
        None => Body::Full(Bytes::new()),
    };
    let mut resp = up.t.round_trip(&req, body, StatusCheck::Ok("xhttp packet-up bad status")).await?;
    let mut sink = [0u8; 4096];
    loop {
        if resp.read(&mut sink).await? == 0 {
            break;
        }
    }
    Ok(())
}

/// `XHTTPOptions` (+ `reuse-settings`) read into a `Config`.
fn read_config(x: &Opts<'_>) -> OptResult<Config> {
    let reuse = match x.map("reuse-settings")? {
        Some(r) => Some(read_reuse(&r)?),
        None => None,
    };
    Ok(Config {
        host: x.string("host")?,
        path: x.string("path")?,
        mode: x.string("mode")?,
        headers: x.string_map("headers")?,
        no_grpc_header: x.flag("no-grpc-header")?,
        x_padding_bytes: x.string("x-padding-bytes")?,
        x_padding_obfs_mode: x.flag("x-padding-obfs-mode")?,
        x_padding_key: x.string("x-padding-key")?,
        x_padding_header: x.string("x-padding-header")?,
        x_padding_placement: x.string("x-padding-placement")?,
        x_padding_method: x.string("x-padding-method")?,
        uplink_http_method: x.string("uplink-http-method")?,
        session_placement: x.string("session-placement")?,
        session_key: x.string("session-key")?,
        session_table: x.string("session-table")?,
        session_length: x.string("session-length")?,
        seq_placement: x.string("seq-placement")?,
        seq_key: x.string("seq-key")?,
        uplink_data_placement: x.string("uplink-data-placement")?,
        uplink_data_key: x.string("uplink-data-key")?,
        uplink_chunk_size: x.string("uplink-chunk-size")?,
        sc_max_each_post_bytes: x.string("sc-max-each-post-bytes")?,
        sc_min_posts_interval_ms: x.string("sc-min-posts-interval-ms")?,
        reuse,
        has_download: false,
    })
}

fn read_reuse(r: &Opts<'_>) -> OptResult<ReuseConfig> {
    // h-keep-alive-period (an int) only tunes HTTP/2 pings
    let _ = r.int_or("h-keep-alive-period", 0)?;
    Ok(ReuseConfig {
        max_concurrency: r.string("max-concurrency")?,
        max_connections: r.string("max-connections")?,
        c_max_reuse_times: r.string("c-max-reuse-times")?,
        h_max_request_times: r.string("h-max-request-times")?,
        h_max_reusable_secs: r.string("h-max-reusable-secs")?,
    })
}

/// `[` IPv6 `]` for a request host.
fn bracket_v6(h: String) -> String {
    if h.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{h}]")
    } else {
        h
    }
}

/// The vless `network: xhttp` transport (`NewVless`, case "xhttp"); with
/// `x365` the X365 adjustments of `NewX365` (mode, User-Agent).
pub fn build_vless_transport(o: &Opts<'_>, st: &StackOptions, x365: bool) -> OptResult<Transport> {
    let x = o.map_or_empty("xhttp-opts")?;
    let mut cfg = read_config(&x)?;
    if x365 {
        match cfg.mode.as_str() {
            "" | "auto" => cfg.mode = "stream-one".into(),
            "stream-one" => {}
            m => return Err(OptError(format!("x365 only supports xhttp mode stream-one, not {m}"))),
        }
        if !cfg.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("User-Agent")) {
            cfg.headers.push(("User-Agent".into(), crate::x365::USER_AGENT.into()));
        }
    }
    let xhost = cfg.host.clone();
    if cfg.host.is_empty() {
        cfg.host = bracket_v6(if st.sni.is_empty() { st.server.clone() } else { st.sni.clone() });
    }
    let has_reality = matches!(&*st.security, proxy_xtls::Security::Reality(_));
    // `streamTLSConn(isH2)` on the node's TLS settings
    let host = if st.sni.is_empty() { st.server.clone() } else { st.sni.clone() };
    let node_alpn = st.alpn.clone().unwrap_or_default();
    let (h2, h1) = if st.tls { (Some(st.full(&host, vec!["h2".into()])), Some(st.full(&host, node_alpn.clone()))) } else { (None, None) };
    let up = Maker::new(st.dialer.clone(), h2, h1, &node_alpn);

    let mut dl_cfg = None;
    let mut down = None;
    if let Some(ds) = x.map("download-settings")? {
        if cfg.mode == "stream-one" {
            return Err(OptError(r#"xhttp mode "stream-one" cannot be used with download-settings"#.into()));
        }
        let server = ds.str("server")?.unwrap_or_else(|| st.server.clone());
        let port = match ds.get("port") {
            Some(_) => ds.req_port("port")?,
            None => st.port,
        };
        let tls = ds.bool("tls")?.unwrap_or(st.tls);
        let alpn = if ds.get("alpn").is_some() { ds.str_list("alpn")? } else { node_alpn.clone() };
        // the download TLS options: each set field overrides the node's
        let mut base = st.base.clone();
        if let Some(v) = ds.bool("skip-cert-verify")? {
            base.skip_cert_verify = v;
        }
        if let Some(v) = ds.str("name-cert-verify")? {
            base.name_cert_verify = v;
        }
        if let Some(v) = ds.str("fingerprint")? {
            base.fingerprint = v;
        }
        if let Some(v) = ds.str("certificate")? {
            base.certificate = v;
        }
        if let Some(v) = ds.str("private-key")? {
            base.private_key = v;
        }
        if let Some(v) = ds.str("client-fingerprint")? {
            base.client_fingerprint = v;
        }
        let sni = ds.str("servername")?.unwrap_or_else(|| st.sni.clone());
        if ds.get("ech-opts").is_some() {
            base.ech = crate::ech::parse(&ds)?;
        }
        let sec = download_security(&ds, &st.security)?;
        if let Some(m) = sec.mode_name() {
            if !tls {
                return Err(OptError(format!("xhttp download-settings: {m} requires TLS")));
            }
        }
        let mut dc = cfg.clone();
        let dhost = ds.str("host")?.unwrap_or(xhost);
        dc.host = if dhost.is_empty() { bracket_v6(if sni.is_empty() { server.clone() } else { sni.clone() }) } else { dhost };
        if let Some(p) = ds.str("path")? {
            dc.path = p;
        }
        if ds.get("headers").is_some() {
            dc.headers = ds.string_map("headers")?;
        }
        dc.reuse = match ds.map("reuse-settings")? {
            Some(r) => Some(read_reuse(&r)?),
            None => None,
        };
        let dialer = Arc::new(ServerDialer { server: server.clone(), port, opts: st.dialer.opts.clone() });
        let thost = if sni.is_empty() { server.clone() } else { sni.clone() };
        let (h2, h1) = if tls {
            let mk = |a: Vec<String>| TlsLayer::with_security(&base, &thost, a, sec.clone());
            (Some(mk(vec!["h2".into()])), Some(mk(alpn.clone())))
        } else {
            (None, None)
        };
        down = Some(Maker::new(dialer, h2, h1, &alpn));
        cfg.has_download = true;
        dl_cfg = Some(dc);
    }
    let client = XhttpClient::new(cfg, dl_cfg, up, down, has_reality).map_err(OptError)?;
    Ok(Transport { dialer: st.dialer.clone(), network: Network::Xhttp(Arc::new(client)), tls: None })
}

/// The download side's security: its own `*-opts` where set, the node's
/// otherwise.
fn download_security(ds: &Opts<'_>, main: &Arc<proxy_xtls::Security>) -> OptResult<Arc<proxy_xtls::Security>> {
    let keys = ["shadow-tls-opts", "restls-opts", "jls-opts", "reality-opts"];
    if !keys.iter().any(|k| ds.get(k).is_some()) {
        return Ok(main.clone());
    }
    let own = proxy_xtls::Security::from_opts(ds).map_err(|e| OptError(format!("xhttp download-settings {}", e.0)))?;
    let main_key = match &**main {
        proxy_xtls::Security::None => None,
        proxy_xtls::Security::ShadowTls(_) => Some(0),
        proxy_xtls::Security::Restls(_) => Some(1),
        proxy_xtls::Security::Jls(_) => Some(2),
        proxy_xtls::Security::Reality(_) => Some(3),
    };
    if let Some(i) = main_key {
        if ds.get(keys[i]).is_none() {
            if let Some(m) = own.mode_name() {
                let order = ["ShadowTLS", "Restls", "JLS", "REALITY"];
                let mut v = [main.mode_name().unwrap_or(""), m];
                v.sort_by_key(|x| order.iter().position(|o| o == x));
                return Err(OptError(format!("xhttp download-settings security modes are mutually exclusive: {}", v.join(", "))));
            }
            return Ok(main.clone());
        }
    }
    Ok(Arc::new(own))
}
