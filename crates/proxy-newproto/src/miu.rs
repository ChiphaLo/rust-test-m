//! Miu (mihomo fork `adapter/outbound/miu.go`, `transport/miu`).
//!
//! A lane is TCP + outer TLS, authenticated by `sha256(psk)` and a padded
//! header followed by a Settings frame. One stream at a time runs on a lane
//! as frames `type(1) | len(u16) | payload`: OPEN (SOCKS address), DATA, END
//! (half close), RESET (abort). The first packets of a stream are cut into
//! records by the padding scheme. Lanes return to a pool when a stream ends
//! or is aborted (RESET, downlink drained to END). UDP is UoT v2 on a stream
//! of its own. This client declares `raw=0`, so the server never sends raw
//! segments (mihomo's `DisableRaw` mode).

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use parking_lot::Mutex;
use proxy_core::dialer::{connect_tcp, DialOpts};
use proxy_core::opts::{OptResult, Opts};
use proxy_core::tls::{TlsClient, TlsOptions};
use proxy_core::{Address, ArcOutbound, BoxDatagram, BoxStream, Datagram, Outbound, OutboundInfo};
use rand::Rng;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep};
use tokio_rustls::client::TlsStream;

use crate::common::{info, opt_err};

const FR_PAD: u8 = 0;
const FR_SETTINGS: u8 = 1;
const FR_SERVER_SETTINGS: u8 = 2;
const FR_UPDATE_PADDING: u8 = 3;
const FR_OPEN: u8 = 4;
const FR_DATA: u8 = 5;
const FR_RAW: u8 = 6;
const FR_END: u8 = 7;
const FR_RESET: u8 = 8;
const MAX_DATA: usize = 16000;
const MAX_BATCH: usize = 2 * MAX_DATA;

const DEFAULT_LANE_IDLE: Duration = Duration::from_secs(30);
const WARM_LANE_IDLE: Duration = Duration::from_secs(120);
const WARM_LANES: usize = 4;
const ABORT_DRAIN: Duration = Duration::from_secs(3);
const LANE_BURST_WINDOW: Duration = Duration::from_secs(10);
const DEFAULT_MIN_IDLE: usize = 2;
const MAX_IDLE_LANES: usize = 32;
const FIRST_PAYLOAD_WAIT: Duration = Duration::from_millis(10);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

pub const DEFAULT_PADDING_SCHEME: &str = "stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000";

fn parse_kv(text: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for line in text.split('\n') {
        if let Some((k, v)) = line.trim().split_once('=') {
            m.insert(k.to_string(), v.to_string());
        }
    }
    m
}

pub struct PaddingScheme {
    scheme: HashMap<String, String>,
    stop: u32,
    pub md5: String,
}

impl PaddingScheme {
    pub fn parse(text: &str) -> Option<PaddingScheme> {
        let scheme = parse_kv(text);
        if scheme.is_empty() {
            return None;
        }
        let stop: u32 = scheme.get("stop").map(|s| s.trim()).unwrap_or("").parse().ok()?;
        Some(PaddingScheme { scheme, stop, md5: hex::encode(md5::Md5::digest(text.as_bytes())) })
    }

    pub fn sizes_for(&self, pkt: u32) -> Vec<i64> {
        let mut v = Vec::new();
        let Some(s) = self.scheme.get(&pkt.to_string()) else { return v };
        for r in s.split(',') {
            let r = r.trim();
            if r == "c" {
                v.push(-1);
                continue;
            }
            let Some((a, b)) = r.split_once('-') else { continue };
            let (Some(mut lo), Some(mut hi)) = (crate::common::go_atoi(a), crate::common::go_atoi(b)) else { continue };
            if lo > hi {
                std::mem::swap(&mut lo, &mut hi);
            }
            if lo <= 0 {
                continue;
            }
            if lo == hi {
                v.push(lo);
            } else {
                v.push(lo + rand::thread_rng().gen_range(0..hi - lo));
            }
        }
        v
    }

    fn padding0(&self) -> u16 {
        match self.sizes_for(0).first() {
            Some(&s) if s != -1 && s <= 0xffff => s as u16,
            _ => 30,
        }
    }
}

fn default_scheme() -> Arc<PaddingScheme> {
    static S: std::sync::OnceLock<Arc<PaddingScheme>> = std::sync::OnceLock::new();
    S.get_or_init(|| Arc::new(PaddingScheme::parse(DEFAULT_PADDING_SCHEME).unwrap())).clone()
}

fn append_frame(b: &mut Vec<u8>, typ: u8, payload: &[u8]) {
    b.push(typ);
    b.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    b.extend_from_slice(payload);
}

fn append_data(b: &mut Vec<u8>, mut p: &[u8]) {
    while !p.is_empty() {
        let k = p.len().min(MAX_DATA);
        append_frame(b, FR_DATA, &p[..k]);
        p = &p[k..];
    }
}

/// socksAddr / uotAddr codec (IPv4-mapped IPv6 is unmapped).
fn append_addr(b: &mut Vec<u8>, a: &Address, v4: u8, v6: u8, fqdn: u8) -> io::Result<()> {
    match a {
        Address::Ip(sa) => {
            let ip = match sa.ip() {
                std::net::IpAddr::V6(x) => x.to_ipv4_mapped().map(std::net::IpAddr::V4).unwrap_or(std::net::IpAddr::V6(x)),
                x => x,
            };
            match ip {
                std::net::IpAddr::V4(x) => {
                    b.push(v4);
                    b.extend_from_slice(&x.octets());
                }
                std::net::IpAddr::V6(x) => {
                    b.push(v6);
                    b.extend_from_slice(&x.octets());
                }
            }
        }
        Address::Domain(d, _) => {
            if d.is_empty() || d.len() > 255 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "miu: bad domain length"));
            }
            b.push(fqdn);
            b.push(d.len() as u8);
            b.extend_from_slice(d.as_bytes());
        }
    }
    b.extend_from_slice(&a.port().to_be_bytes());
    Ok(())
}

/// Parse a uotAddr address; Ok(None) when more bytes are needed.
fn parse_uot_addr(b: &[u8]) -> io::Result<Option<(Address, usize)>> {
    if b.is_empty() {
        return Ok(None);
    }
    let n = match b[0] {
        0 => 1 + 4,
        1 => 1 + 16,
        2 => {
            if b.len() < 2 {
                return Ok(None);
            }
            if b[1] == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "miu: empty domain"));
            }
            2 + b[1] as usize
        }
        x => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("miu: unknown address family {x}"))),
    };
    if b.len() < n + 2 {
        return Ok(None);
    }
    let port = u16::from_be_bytes([b[n], b[n + 1]]);
    let a = match b[0] {
        0 => Address::Ip(SocketAddr::from(([b[1], b[2], b[3], b[4]], port))),
        1 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[1..17]);
            Address::Ip(SocketAddr::from((o, port)))
        }
        _ => Address::from_host_port(&String::from_utf8_lossy(&b[2..n]), port),
    };
    Ok(Some((a, n + 2)))
}

// ------------------------------------------------------------------ lane

/// The outer connection of a lane: rustls TLS, or a REALITY stream of
/// proxy-xtls (`fd` is the TCP socket, for the liveness peek).
enum LaneIo {
    Tls(TlsStream<TcpStream>),
    Boxed(BoxStream, i32),
}

impl LaneIo {
    #[cfg(unix)]
    fn raw_fd(&self) -> i32 {
        use std::os::fd::AsRawFd;
        match self {
            LaneIo::Tls(t) => t.get_ref().0.as_raw_fd(),
            LaneIo::Boxed(_, fd) => *fd,
        }
    }
}

impl AsyncRead for LaneIo {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            LaneIo::Tls(t) => Pin::new(t).poll_read(cx, buf),
            LaneIo::Boxed(b, _) => Pin::new(b).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for LaneIo {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            LaneIo::Tls(t) => Pin::new(t).poll_write(cx, buf),
            LaneIo::Boxed(b, _) => Pin::new(b).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            LaneIo::Tls(t) => Pin::new(t).poll_flush(cx),
            LaneIo::Boxed(b, _) => Pin::new(b).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            LaneIo::Tls(t) => Pin::new(t).poll_shutdown(cx),
            LaneIo::Boxed(b, _) => Pin::new(b).poll_shutdown(cx),
        }
    }
}

struct Lane {
    tls: LaneIo,
    rbuf: BytesMut,
    scheme: Arc<PaddingScheme>,
    peer_idle: i64,
}

impl Lane {
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        if self.rbuf.capacity() - self.rbuf.len() < 8 * 1024 {
            self.rbuf.reserve(64 * 1024);
        }
        let mut rb = ReadBuf::uninit(self.rbuf.spare_capacity_mut());
        ready!(Pin::new(&mut self.tls).poll_read(cx, &mut rb))?;
        let n = rb.filled().len();
        unsafe { self.rbuf.set_len(self.rbuf.len() + n) };
        Poll::Ready(Ok(n))
    }

    fn control(&mut self, typ: u8, payload: &[u8]) -> io::Result<()> {
        match typ {
            FR_SERVER_SETTINGS => {
                let kv = parse_kv(&String::from_utf8_lossy(payload));
                if let Some(v) = kv.get("idle").and_then(|v| v.trim().parse::<i64>().ok()) {
                    if v > 0 {
                        self.peer_idle = v;
                    }
                }
                Ok(())
            }
            FR_UPDATE_PADDING => {
                if let Some(s) = PaddingScheme::parse(&String::from_utf8_lossy(payload)) {
                    self.scheme = Arc::new(s);
                }
                Ok(())
            }
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, format!("miu: unexpected frame type {typ}"))),
        }
    }

    /// Socket liveness without consuming data: (alive, pending).
    fn alive(&self) -> (bool, bool) {
        #[cfg(unix)]
        {
            let fd = self.tls.raw_fd();
            let mut b = [0u8; 1];
            let n = unsafe { libc::recv(fd, b.as_mut_ptr() as *mut libc::c_void, 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) };
            if n < 0 {
                let e = io::Error::last_os_error();
                return match e.kind() {
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => (true, !self.rbuf.is_empty()),
                    _ => (false, false),
                };
            }
            if n == 0 {
                return (false, false);
            }
            (true, true)
        }
        #[cfg(not(unix))]
        {
            (true, false)
        }
    }

    /// discardToEnd (async, used after an abort).
    async fn discard_to_end(&mut self, mut data_left: usize) -> io::Result<()> {
        futures::future::poll_fn(|cx| loop {
            if data_left > 0 {
                if !self.rbuf.is_empty() {
                    let n = data_left.min(self.rbuf.len());
                    self.rbuf.advance(n);
                    data_left -= n;
                    continue;
                }
            } else if self.rbuf.len() >= 3 {
                let typ = self.rbuf[0];
                let n = u16::from_be_bytes([self.rbuf[1], self.rbuf[2]]) as usize;
                if typ == FR_DATA {
                    self.rbuf.advance(3);
                    data_left = n;
                    continue;
                }
                if self.rbuf.len() >= 3 + n {
                    let payload = self.rbuf[3..3 + n].to_vec();
                    self.rbuf.advance(3 + n);
                    match typ {
                        FR_PAD => {}
                        FR_END => return Poll::Ready(Ok(())),
                        _ => {
                            if let Err(e) = self.control(typ, &payload) {
                                return Poll::Ready(Err(e));
                            }
                        }
                    }
                    continue;
                }
            }
            match ready!(self.poll_fill(cx)) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                Ok(_) => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
        })
        .await
    }
}

struct IdleLane {
    l: Lane,
    since: Instant,
    used: bool,
}

struct MiuCfg {
    dial: DialOpts,
    server: String,
    port: u16,
    tls: TlsClient,
    tlso: TlsOptions,
    /// `Security::Reality` when `reality-opts` has a public key.
    reality: Option<proxy_xtls::Security>,
    token: [u8; 32],
    lane_idle: Duration,
    min_idle: usize,
}

struct ClientInner {
    cfg: MiuCfg,
    idle: Mutex<Vec<IdleLane>>,
    pending: Mutex<usize>,
    last_open: Mutex<Option<Instant>>,
}

impl ClientInner {
    async fn dial(&self) -> io::Result<Lane> {
        let cfg = &self.cfg;
        let fut = async {
            let tcp = connect_tcp(&cfg.server, cfg.port, &cfg.dial).await?;
            io::Result::<LaneIo>::Ok(match &cfg.reality {
                None => LaneIo::Tls(cfg.tls.connect(&cfg.server, tcp).await?),
                Some(r) => {
                    #[cfg(unix)]
                    let fd = {
                        use std::os::fd::AsRawFd;
                        tcp.as_raw_fd()
                    };
                    #[cfg(not(unix))]
                    let fd = -1;
                    let alpn: Vec<&str> = cfg.tlso.alpn.iter().map(|s| s.as_str()).collect();
                    let s = proxy_xtls::connect(Box::new(tcp), &cfg.tlso.server_name, &alpn, &cfg.tlso, r).await?;
                    LaneIo::Boxed(s, fd)
                }
            })
        };
        let mut tls = tokio::time::timeout(DIAL_TIMEOUT, fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "miu: dial timeout"))??;
        let scheme = default_scheme();
        let padlen = scheme.padding0() as usize;
        let mut hello = Vec::with_capacity(34 + padlen + 64);
        hello.extend_from_slice(&cfg.token);
        hello.extend_from_slice(&(padlen as u16).to_be_bytes());
        hello.resize(hello.len() + padlen, 0);
        let settings = format!("v=2\nraw=0\npadding-md5={}", scheme.md5);
        append_frame(&mut hello, FR_SETTINGS, settings.as_bytes());
        tls.write_all(&hello).await?;
        tls.flush().await?;
        Ok(Lane { tls, rbuf: BytesMut::with_capacity(64 * 1024), scheme, peer_idle: 0 })
    }

    fn ttl(&self, l: &Lane, rank: usize) -> Duration {
        let mut d = self.cfg.lane_idle;
        if rank < WARM_LANES && d < WARM_LANE_IDLE {
            d = WARM_LANE_IDLE;
        }
        let peer = Duration::from_secs(l.peer_idle.max(0) as u64);
        if peer > Duration::from_secs(10) && peer - Duration::from_secs(5) < d {
            d = peer - Duration::from_secs(5);
        }
        d
    }

    fn take_idle(&self, now: Instant) -> Option<(Lane, bool)> {
        loop {
            let it = self.idle.lock().pop()?;
            let (alive, pending) = it.l.alive();
            if now.saturating_duration_since(it.since) < self.ttl(&it.l, 0) && alive && !(pending && it.used) {
                return Some((it.l, it.used));
            }
        }
    }

    fn put(self: &Arc<Self>, l: Lane, used: bool) {
        {
            let mut idle = self.idle.lock();
            if idle.len() >= MAX_IDLE_LANES {
                idle.remove(0);
            }
            idle.push(IdleLane { l, since: Instant::now(), used });
        }
        for after in [self.cfg.lane_idle + Duration::from_secs(1), WARM_LANE_IDLE + Duration::from_secs(1)] {
            let w = Arc::downgrade(self);
            tokio::spawn(async move {
                tokio::time::sleep(after).await;
                if let Some(c) = w.upgrade() {
                    c.sweep();
                }
            });
        }
    }

    fn sweep(&self) {
        let now = Instant::now();
        let mut idle = self.idle.lock();
        let n = idle.len();
        let old = std::mem::take(&mut *idle);
        for (i, it) in old.into_iter().enumerate() {
            if now.saturating_duration_since(it.since) < self.ttl(&it.l, n - 1 - i) {
                idle.push(it);
            }
        }
    }

    async fn get(self: &Arc<Self>) -> io::Result<(Lane, bool, bool)> {
        let now = Instant::now();
        let taken = self.take_idle(now);
        let warm = {
            let mut last = self.last_open.lock();
            let burst = last.map(|t| now.saturating_duration_since(t) <= LANE_BURST_WINDOW).unwrap_or(false);
            *last = Some(now);
            let mut warm = 0;
            if burst {
                let idle = self.idle.lock().len();
                let mut pending = self.pending.lock();
                warm = self.cfg.min_idle.saturating_sub(idle + *pending);
                *pending += warm;
            }
            warm
        };
        for _ in 0..warm {
            let c = self.clone();
            tokio::spawn(async move {
                let r = c.dial().await;
                *c.pending.lock() -= 1;
                if let Ok(l) = r {
                    c.put(l, false);
                }
            });
        }
        if let Some((l, used)) = taken {
            return Ok((l, true, used));
        }
        Ok((self.dial().await?, false, false))
    }

    async fn open(self: &Arc<Self>, open: Vec<u8>, udp: bool) -> io::Result<MiuStream> {
        let (l, _pooled, used) = self.get().await?;
        let _ = udp;
        Ok(MiuStream {
            client: Arc::downgrade(self),
            lane: Some(l),
            open,
            opened: false,
            pkt: 1,
            up_ended: false,
            down_ended: false,
            lane_used: used,
            data_left: 0,
            out: VecDeque::new(),
            accepted: 0,
            open_timer: Box::pin(tokio::time::sleep(FIRST_PAYLOAD_WAIT)),
            err: None,
        })
    }
}

// ---------------------------------------------------------------- stream

/// The client side of one stream.
pub struct MiuStream {
    client: Weak<ClientInner>,
    lane: Option<Lane>,
    open: Vec<u8>,
    opened: bool,
    pkt: u32,
    up_ended: bool,
    down_ended: bool,
    lane_used: bool,
    data_left: usize,
    /// records to write, in order
    out: VecDeque<Vec<u8>>,
    accepted: usize,
    open_timer: Pin<Box<Sleep>>,
    err: Option<String>,
}

impl MiuStream {
    fn err(&self) -> io::Error {
        io::Error::new(io::ErrorKind::BrokenPipe, self.err.clone().unwrap_or_else(|| "use of closed network connection".into()))
    }

    fn fail(&mut self, e: &io::Error) -> io::Error {
        self.err = Some(e.to_string());
        self.lane = None;
        io::Error::new(e.kind(), e.to_string())
    }

    /// writePacket: cut `p` into records as the scheme prescribes for `pkt`.
    fn queue_packet(&mut self, mut p: Vec<u8>) {
        let l = self.lane.as_ref().unwrap();
        let sizes = if self.pkt < l.scheme.stop { l.scheme.sizes_for(self.pkt) } else { Vec::new() };
        self.pkt += 1;
        let mut off = 0;
        for size in sizes {
            if size == -1 {
                if off >= p.len() {
                    break;
                }
                continue;
            }
            if size <= 3 || size >= 8192 {
                break;
            }
            let size = size as usize;
            let left = p.len() - off;
            if left > size {
                self.out.push_back(p[off..off + size].to_vec());
                off += size;
            } else if left > 0 {
                let mut rec = p[off..].to_vec();
                let pad = size as i64 - left as i64 - 3;
                if pad > 0 {
                    rec.push(FR_PAD);
                    rec.extend_from_slice(&(pad as u16).to_be_bytes());
                    rec.resize(rec.len() + pad as usize, 0);
                }
                self.out.push_back(rec);
                off = p.len();
            } else {
                let mut rec = vec![FR_PAD];
                rec.extend_from_slice(&(size as u16).to_be_bytes());
                rec.resize(3 + size, 0);
                self.out.push_back(rec);
            }
        }
        if off < p.len() {
            if off == 0 {
                self.out.push_back(std::mem::take(&mut p));
            } else {
                self.out.push_back(p[off..].to_vec());
            }
        }
    }

    fn queue_data_packet(&mut self, b: &[u8]) {
        let mut frames = Vec::with_capacity(b.len() + 16 + self.open.len());
        if !self.opened {
            frames.extend_from_slice(&self.open);
            self.opened = true;
        }
        append_data(&mut frames, b);
        self.queue_packet(frames);
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(front) = self.out.front() {
            let l = self.lane.as_mut().ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "miu: lane closed"))?;
            let n = ready!(Pin::new(&mut l.tls).poll_write(cx, &front[self.accepted..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.accepted += n;
            if self.accepted >= front.len() {
                self.out.pop_front();
                self.accepted = 0;
            }
        }
        let l = self.lane.as_mut().ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "miu: lane closed"))?;
        Pin::new(&mut l.tls).poll_flush(cx)
    }

    /// Both directions ended: the lane goes back to the pool.
    fn maybe_release(&mut self) {
        if self.up_ended && self.down_ended && self.out.is_empty() {
            if let (Some(l), Some(c)) = (self.lane.take(), self.client.upgrade()) {
                c.put(l, true);
            }
        }
    }
}

impl AsyncRead for MiuStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.down_ended {
            return Poll::Ready(Ok(()));
        }
        if this.err.is_some() || this.lane.is_none() {
            return Poll::Ready(Err(this.err()));
        }
        // flushOpen: OPEN leaves alone when nothing was written within 10 ms
        if !this.opened && this.open_timer.as_mut().poll(cx).is_ready() {
            let open = std::mem::take(&mut this.open);
            this.opened = true;
            this.queue_packet(open);
        }
        if !this.out.is_empty() {
            if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
                return Poll::Ready(Err(this.fail(&e)));
            }
        }
        loop {
            let l = this.lane.as_mut().unwrap();
            if this.data_left > 0 && !l.rbuf.is_empty() {
                let n = this.data_left.min(l.rbuf.len()).min(buf.remaining());
                buf.put_slice(&l.rbuf[..n]);
                l.rbuf.advance(n);
                this.data_left -= n;
                return Poll::Ready(Ok(()));
            }
            if this.data_left == 0 && l.rbuf.len() >= 3 {
                let typ = l.rbuf[0];
                let n = u16::from_be_bytes([l.rbuf[1], l.rbuf[2]]) as usize;
                if typ == FR_DATA {
                    l.rbuf.advance(3);
                    this.data_left = n;
                    continue;
                }
                if typ == FR_RAW {
                    let e = io::Error::new(io::ErrorKind::InvalidData, "miu: unexpected RAW frame");
                    return Poll::Ready(Err(this.fail(&e)));
                }
                if l.rbuf.len() >= 3 + n {
                    let payload = l.rbuf[3..3 + n].to_vec();
                    l.rbuf.advance(3 + n);
                    match typ {
                        FR_PAD => continue,
                        FR_END => {
                            if n != 0 {
                                let e = io::Error::new(io::ErrorKind::InvalidData, "miu: bad END frame");
                                return Poll::Ready(Err(this.fail(&e)));
                            }
                            this.down_ended = true;
                            this.maybe_release();
                            return Poll::Ready(Ok(()));
                        }
                        _ => {
                            if let Err(e) = l.control(typ, &payload) {
                                return Poll::Ready(Err(this.fail(&e)));
                            }
                            continue;
                        }
                    }
                }
            }
            match l.poll_fill(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    let e = io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF");
                    return Poll::Ready(Err(this.fail(&e)));
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(this.fail(&e))),
            }
        }
    }
}

impl AsyncWrite for MiuStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.up_ended {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if this.err.is_some() || this.lane.is_none() {
            return Poll::Ready(Err(this.err()));
        }
        if !this.out.is_empty() {
            if let Err(e) = ready!(this.poll_drain(cx)) {
                return Poll::Ready(Err(this.fail(&e)));
            }
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut n = 0;
        while n < data.len() && n < 4 * MAX_BATCH {
            let k = (data.len() - n).min(MAX_BATCH);
            this.queue_data_packet(&data[n..n + k]);
            n += k;
        }
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(this.fail(&e)));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.lane.is_none() {
            return Poll::Ready(if this.err.is_some() { Err(this.err()) } else { Ok(()) });
        }
        if let Err(e) = ready!(this.poll_drain(cx)) {
            return Poll::Ready(Err(this.fail(&e)));
        }
        Poll::Ready(Ok(()))
    }
    /// CloseWrite: END (unshaped), preceded by OPEN if still due.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.lane.is_none() {
            return Poll::Ready(if this.err.is_some() { Err(this.err()) } else { Ok(()) });
        }
        if !this.up_ended {
            this.up_ended = true;
            let mut b = Vec::new();
            if !this.opened {
                b.extend_from_slice(&this.open);
                this.opened = true;
            }
            append_frame(&mut b, FR_END, &[]);
            this.out.push_back(b);
        }
        if let Err(e) = ready!(this.poll_drain(cx)) {
            return Poll::Ready(Err(this.fail(&e)));
        }
        this.maybe_release();
        Poll::Ready(Ok(()))
    }
}

impl Drop for MiuStream {
    fn drop(&mut self) {
        let Some(mut l) = self.lane.take() else { return };
        let Some(c) = self.client.upgrade() else { return };
        let opened = self.opened;
        let used = opened || self.lane_used;
        let need_frame = opened && !(self.up_ended && self.down_ended);
        let typ = if !self.down_ended { FR_RESET } else { FR_END };
        let drain = opened && !self.down_ended;
        let data_left = self.data_left;
        let mut pending: Vec<Vec<u8>> = self.out.drain(..).collect();
        if let Some(f) = pending.first_mut() {
            f.drain(..self.accepted);
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        rt.spawn(async move {
            let res = tokio::time::timeout(ABORT_DRAIN, async {
                for p in pending {
                    l.tls.write_all(&p).await?;
                }
                if need_frame {
                    let mut b = Vec::new();
                    append_frame(&mut b, typ, &[]);
                    l.tls.write_all(&b).await?;
                }
                l.tls.flush().await?;
                if drain {
                    l.discard_to_end(data_left).await?;
                }
                Ok::<_, io::Error>(l)
            })
            .await;
            if let Ok(Ok(l)) = res {
                c.put(l, used);
            }
        });
    }
}

// ------------------------------------------------------------------- UDP

struct MiuPacket {
    client: Arc<ClientInner>,
    w: tokio::sync::Mutex<Option<tokio::io::WriteHalf<MiuStream>>>,
    r: tokio::sync::Mutex<(Option<tokio::io::ReadHalf<MiuStream>>, Vec<u8>)>,
    ready: tokio::sync::Notify,
    slot: Mutex<Option<tokio::io::ReadHalf<MiuStream>>>,
}

#[async_trait]
impl Datagram for MiuPacket {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        if buf.len() > 0xffff {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "miu: UDP payload too large"));
        }
        let mut pkt = Vec::with_capacity(buf.len() + 24);
        append_addr(&mut pkt, dst, 0, 1, 2)?;
        pkt.extend_from_slice(&(buf.len() as u16).to_be_bytes());
        pkt.extend_from_slice(buf);
        let mut w = self.w.lock().await;
        if w.is_none() {
            let mut open = Vec::new();
            let mut a = Vec::new();
            append_addr(&mut a, &Address::Domain("sp.v2.udp-over-tcp.arpa".into(), 0), 1, 4, 3)?;
            append_frame(&mut open, FR_OPEN, &a);
            let mut req = vec![0u8];
            append_addr(&mut req, dst, 1, 4, 3)?;
            append_frame(&mut open, FR_DATA, &req);
            let s = self.client.open(open, true).await?;
            let (r, wh) = tokio::io::split(s);
            *self.slot.lock() = Some(r);
            self.ready.notify_waiters();
            *w = Some(wh);
        }
        let wh = w.as_mut().unwrap();
        wh.write_all(&pkt).await?;
        wh.flush().await?;
        Ok(buf.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        use tokio::io::AsyncReadExt;
        let mut g = self.r.lock().await;
        if g.0.is_none() {
            loop {
                let notified = self.ready.notified();
                if let Some(r) = self.slot.lock().take() {
                    g.0 = Some(r);
                    break;
                }
                notified.await;
            }
        }
        let (r, acc) = &mut *g;
        let r = r.as_mut().unwrap();
        loop {
            if let Some((a, n)) = parse_uot_addr(acc)? {
                if acc.len() >= n + 2 {
                    let size = u16::from_be_bytes([acc[n], acc[n + 1]]) as usize;
                    if acc.len() >= n + 2 + size {
                        let k = size.min(buf.len());
                        buf[..k].copy_from_slice(&acc[n + 2..n + 2 + k]);
                        acc.drain(..n + 2 + size);
                        return Ok((k, a));
                    }
                }
            }
            let mut tmp = [0u8; 16 * 1024];
            let k = r.read(&mut tmp).await?;
            if k == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            acc.extend_from_slice(&tmp[..k]);
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from(([0, 0, 0, 0], 0)))
    }
    async fn close(&self) -> io::Result<()> {
        // dropping the halves aborts the stream
        self.w.lock().await.take();
        self.r.lock().await.0.take();
        self.slot.lock().take();
        Ok(())
    }
}

// --------------------------------------------------------------- outbound

pub struct Miu {
    info: OutboundInfo,
    client: Arc<ClientInner>,
}

#[async_trait]
impl Outbound for Miu {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }
    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        let mut a = Vec::new();
        append_addr(&mut a, dst, 1, 4, 3)?;
        let mut open = Vec::new();
        append_frame(&mut open, FR_OPEN, &a);
        Ok(Box::new(self.client.open(open, false).await?))
    }
    async fn dial_udp(&self, dst: &Address) -> io::Result<BoxDatagram> {
        proxy_core::dialer::resolve_udp(dst, &self.client.cfg.dial).await?;
        Ok(Box::new(MiuPacket {
            client: self.client.clone(),
            w: tokio::sync::Mutex::new(None),
            r: tokio::sync::Mutex::new((None, Vec::new())),
            ready: tokio::sync::Notify::new(),
            slot: Mutex::new(None),
        }))
    }
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    o.req_str("name")?;
    let server = o.req_str("server")?;
    let port = o.req_port("port")?;
    let psk = o.req_str("psk")?;
    let reality = match o.map("reality-opts")? {
        Some(r) => proxy_xtls::reality::RealityConfig::from_opts(&r)?,
        None => None,
    };
    if reality.is_some() && o.string("client-fingerprint")?.is_empty() {
        return Err(opt_err("miu: reality-opts needs client-fingerprint"));
    }
    let mut sni = o.string("sni")?;
    if sni.is_empty() {
        sni = o.string("servername")?;
    }
    if sni.is_empty() {
        sni = server.clone();
    }
    let tlso = TlsOptions {
        server_name: sni,
        skip_cert_verify: o.flag("skip-cert-verify")?,
        fingerprint: o.string("fingerprint")?,
        alpn: o.str_list("alpn")?,
        client_fingerprint: o.string("client-fingerprint")?,
        ..Default::default()
    };
    let tls = tlso.build()?;
    let reality = reality.map(proxy_xtls::Security::Reality);
    let psk_t = psk.trim();
    if psk_t.len() < 16 {
        return Err(opt_err("miu: psk too short (need at least 16 characters)"));
    }
    let token: [u8; 32] = Sha256::digest(psk_t.as_bytes()).into();
    let idle = o.int_or("idle-session-timeout", 0)?;
    let min_idle = o.int_or("min-idle-session", 0)?;
    let cfg = MiuCfg {
        dial: DialOpts::from_opts(o)?,
        server: server.clone(),
        port,
        tls,
        tlso,
        reality,
        token,
        lane_idle: if idle <= 0 { DEFAULT_LANE_IDLE } else { Duration::from_secs(idle as u64) },
        min_idle: if min_idle <= 0 { DEFAULT_MIN_IDLE } else { min_idle as usize },
    };
    let client = Arc::new(ClientInner { cfg, idle: Mutex::new(Vec::new()), pending: Mutex::new(0), last_open: Mutex::new(None) });
    Ok(Arc::new(Miu { info: info(o, "Miu", &server, port)?, client }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheme_and_frames() {
        let s = PaddingScheme::parse(DEFAULT_PADDING_SCHEME).unwrap();
        assert_eq!(s.stop, 8);
        assert_eq!(s.padding0(), 30);
        let mut b = Vec::new();
        append_data(&mut b, &vec![1u8; 20000]);
        assert_eq!(b.len(), 20000 + 6);
        assert_eq!(&b[..3], &[FR_DATA, 0x3e, 0x80]);
        let mut a = Vec::new();
        append_addr(&mut a, &Address::Domain("ab".into(), 80), 1, 4, 3).unwrap();
        assert_eq!(a, vec![3, 2, b'a', b'b', 0, 80]);
        let mut a = Vec::new();
        append_addr(&mut a, &Address::Ip("[::ffff:1.2.3.4]:53".parse().unwrap()), 0, 1, 2).unwrap();
        assert_eq!(a, vec![0, 1, 2, 3, 4, 0, 53]);
        assert!(matches!(parse_uot_addr(&a), Ok(Some((_, 7)))));
    }
}
