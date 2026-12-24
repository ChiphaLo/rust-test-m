//! Mieru (mihomo `adapter/outbound/mieru.go`, enfein/mieru v3.38 client).
//!
//! Each proxy connection is a mieru session on an underlay (a TCP
//! connection, or a UDP socket with mieru's own reliable transport).
//! Underlays are shared according to the multiplexing level exactly like
//! `protocol.Mux`. Inside a session the client sends a SOCKS5-style request
//! (CONNECT / UDP ASSOCIATE without method negotiation) and reads the reply,
//! either before returning (HANDSHAKE_STANDARD) or with the first write
//! (HANDSHAKE_NO_WAIT).

pub mod proto;
mod tcp;
mod udp;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll, Waker};
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use proxy_core::dialer::{resolve_udp, DialOpts};
use proxy_core::opts::{OptResult, Opts};
use proxy_core::{Address, ArcOutbound, BoxDatagram, BoxStream, Datagram, Outbound, OutboundInfo};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::time::Instant;

use crate::common::{info, opt_err};
use proto::*;

pub(crate) struct Cfg {
    pub username: String,
    pub hashed: [u8; 32],
    pub tp: TrafficPattern,
    pub mtu: usize,
    pub factor: usize,
    pub dial: DialOpts,
    pub server: String,
    pub port_lo: u16,
    pub port_hi: u16,
    pub packet: bool,
    pub no_wait: bool,
}

impl Cfg {
    pub fn pick_port(&self) -> u16 {
        if self.port_hi <= self.port_lo {
            return self.port_lo;
        }
        self.port_lo + intn((self.port_hi - self.port_lo) as usize + 1) as u16
    }
}

/// protocol.ScheduleController
#[derive(Default)]
pub(crate) struct Sched {
    pending: i64,
    last: Option<Instant>,
    disable: Option<Instant>,
}

impl Sched {
    fn inc_pending(&mut self) -> bool {
        if let Some(d) = self.disable {
            if Instant::now() > d {
                return false;
            }
        }
        self.pending += 1;
        self.last = Some(Instant::now());
        true
    }
    fn dec_pending(&mut self) {
        self.pending -= 1;
        self.last = Some(Instant::now());
    }
    fn is_disabled(&self) -> bool {
        self.disable.map(|d| Instant::now() > d).unwrap_or(false)
    }
    fn idle(&self) -> bool {
        let t = schedule_idle_time();
        match self.disable {
            None => false,
            Some(d) => self.last.map(|l| l.elapsed() > t).unwrap_or(true) && Instant::now().saturating_duration_since(d) > t,
        }
    }
    fn try_disable_idle(&mut self) -> bool {
        if self.disable.is_some() || self.pending > 0 {
            return false;
        }
        if let Some(l) = self.last {
            if l.elapsed() < schedule_idle_time() {
                return false;
            }
        }
        self.disable = Some(Instant::now());
        true
    }
    fn set_remaining(&mut self, d: Duration) {
        if self.disable.is_none() {
            self.disable = Some(Instant::now() + d);
        }
    }
}

pub(crate) trait Underlay: Send + Sync + 'static {
    fn sched(&self) -> &Mutex<Sched>;
    fn done(&self) -> bool;
    fn sessions(&self) -> usize;
    fn volume(&self) -> (u64, u64);
    fn shut(&self);
    /// extra reuse restriction (UDP key material age)
    fn reusable(&self) -> bool {
        true
    }
}

impl Underlay for tcp::TcpUnderlay {
    fn sched(&self) -> &Mutex<Sched> {
        &self.sched
    }
    fn done(&self) -> bool {
        self.is_done()
    }
    fn sessions(&self) -> usize {
        self.session_count()
    }
    fn volume(&self) -> (u64, u64) {
        (self.in_bytes.load(std::sync::atomic::Ordering::Relaxed), self.out_bytes.load(std::sync::atomic::Ordering::Relaxed))
    }
    fn shut(&self) {
        self.close()
    }
}

/// protocol.Mux client side: underlay pool with cleanUnderlay /
/// maybePickExistingUnderlay.
struct Pool<U: Underlay> {
    list: Mutex<Vec<Arc<U>>>,
}

impl<U: Underlay> Pool<U> {
    fn new() -> Self {
        Pool { list: Mutex::new(Vec::new()) }
    }

    fn pick(&self, factor: usize) -> Option<Arc<U>> {
        let mut list = self.list.lock();
        // cleanUnderlay(true)
        let limit: u64 = (512u64 * 1024 * 1024) << factor;
        list.retain(|u| {
            if u.done() {
                return false;
            }
            if u.sessions() == 0 && u.sched().lock().idle() {
                u.shut();
                return false;
            }
            true
        });
        for u in list.iter() {
            let mut s = u.sched().lock();
            if u.sessions() == 0 {
                s.try_disable_idle();
            }
            let (i, o) = u.volume();
            if s.disable.is_none() && (i > limit || o > limit) {
                s.set_remaining(Duration::ZERO);
            }
        }
        // maybePickExistingUnderlay
        let active: Vec<Arc<U>> =
            list.iter().filter(|u| !u.done() && !u.sched().lock().is_disabled() && u.reusable()).cloned().collect();
        if factor > 0 {
            let reuse = active.len() * factor;
            let n = intn(reuse + 1);
            if n < reuse {
                return Some(active[n / factor].clone());
            }
        }
        None
    }

    fn push(&self, u: Arc<U>) {
        self.list.lock().push(u);
    }
}

impl<U: Underlay> Drop for Pool<U> {
    fn drop(&mut self) {
        for u in self.list.lock().drain(..) {
            u.shut();
        }
    }
}

pub struct Mieru {
    info: OutboundInfo,
    cfg: Arc<Cfg>,
    tcp: Pool<tcp::TcpUnderlay>,
    udp: Pool<udp::PacketUnderlay>,
}

impl Mieru {
    async fn open_session(&self, exclusive: bool) -> io::Result<BoxStream> {
        let cfg = &self.cfg;
        if cfg.packet {
            let ul = match if exclusive { None } else { self.udp.pick(cfg.factor) } {
                Some(u) => u,
                None => {
                    let u = udp::PacketUnderlay::dial(cfg.clone(), exclusive || cfg.factor == 0).await?;
                    if !exclusive {
                        self.udp.push(u.clone());
                    }
                    u
                }
            };
            let ul = if ul.sched.lock().inc_pending() {
                ul
            } else {
                let u = udp::PacketUnderlay::dial(cfg.clone(), exclusive || cfg.factor == 0).await?;
                if !exclusive {
                    self.udp.push(u.clone());
                }
                u.sched.lock().inc_pending();
                u
            };
            let s = ul.open_session();
            ul.sched.lock().dec_pending();
            return Ok(Box::new(s?));
        }
        let ul = match if exclusive { None } else { self.tcp.pick(cfg.factor) } {
            Some(u) => u,
            None => {
                let u = tcp::TcpUnderlay::dial(cfg.clone(), exclusive).await?;
                if !exclusive {
                    self.tcp.push(u.clone());
                }
                u
            }
        };
        let ul = if ul.sched.lock().inc_pending() {
            ul
        } else {
            let u = tcp::TcpUnderlay::dial(cfg.clone(), exclusive).await?;
            if !exclusive {
                self.tcp.push(u.clone());
            }
            u.sched.lock().inc_pending();
            u
        };
        let s = ul.open_session();
        ul.sched.lock().dec_pending();
        Ok(Box::new(s?))
    }

    async fn connect(&self, cmd: u8, dst: &Address, exclusive: bool) -> io::Result<BoxStream> {
        let mut s = self.open_session(exclusive).await?;
        let mut req = vec![5, cmd, 0];
        dst.write_socks(&mut req);
        if self.cfg.no_wait {
            return Ok(Box::new(EarlyStream::new(s, req)));
        }
        s.write_all(&req).await.map_err(|e| io_ctx("failed to write socks5 connection request to the server", e))?;
        match tokio::time::timeout(Duration::from_secs(10), read_reply(&mut s)).await {
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "failed to read socks5 connection response from the server: timeout",
                ))
            }
            Ok(Err(e)) => return Err(io_ctx("failed to read socks5 connection response from the server", e)),
            Ok(Ok(Err(e))) => return Err(e),
            Ok(Ok(Ok(()))) => {}
        }
        Ok(s)
    }
}

fn io_ctx(ctx: &str, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{ctx}: {e}"))
}

/// model.Response.ReadFromSocks5 + reply check. Outer error: I/O; inner: reply.
async fn read_reply<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<io::Result<()>> {
    let mut h = [0u8; 3];
    s.read_exact(&mut h).await?;
    if h[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("invalid version: {}", h[0])));
    }
    Address::read_socks_from(s).await?;
    if h[1] != 0 {
        return Ok(Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("server returned socks5 error code {}", h[1]))));
    }
    Ok(Ok(()))
}

#[async_trait]
impl Outbound for Mieru {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }
    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        self.connect(1, dst, false).await.map_err(|e| io::Error::new(e.kind(), format!("dial to {dst} failed: {e}")))
    }
    async fn dial_udp(&self, dst: &Address) -> io::Result<BoxDatagram> {
        let target = resolve_udp(dst, &self.cfg.dial).await?;
        // mihomo's mieru listener keys UDP associations by the underlay peer,
        // so every association gets an underlay of its own.
        let s = self
            .connect(3, &Address::Ip(target), true)
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("dial to {target} failed: {e}")))?;
        let (r, w) = tokio::io::split(s);
        Ok(Box::new(AssocDatagram {
            r: tokio::sync::Mutex::new((r, Vec::new())),
            w: tokio::sync::Mutex::new(w),
            dial: self.cfg.dial.clone(),
        }))
    }
}

// ------------------------------------------------------- HANDSHAKE_NO_WAIT

enum Early {
    Init,
    Writing { buf: Vec<u8>, pos: usize, n: usize },
    Reply { buf: Vec<u8>, n: usize, deadline: Pin<Box<tokio::time::Sleep>> },
    Done,
    Failed(String),
}

/// apis/internal.EarlyConn: the request leaves with the first write, which
/// returns once the reply has been read; reads wait for that handshake.
struct EarlyStream {
    inner: BoxStream,
    req: Vec<u8>,
    state: Early,
    leftover: Vec<u8>,
    read_waker: Option<Waker>,
}

impl EarlyStream {
    fn new(inner: BoxStream, req: Vec<u8>) -> Self {
        EarlyStream { inner, req, state: Early::Init, leftover: Vec::new(), read_waker: None }
    }

    fn reply_len(b: &[u8]) -> Option<usize> {
        if b.len() < 4 {
            return None;
        }
        Some(match b[3] {
            1 => 3 + 1 + 4 + 2,
            4 => 3 + 1 + 16 + 2,
            3 => {
                if b.len() < 5 {
                    return None;
                }
                3 + 2 + b[4] as usize + 2
            }
            _ => 3 + 1,
        })
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        loop {
            match &mut self.state {
                Early::Init | Early::Done => unreachable!(),
                Early::Failed(e) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.clone()))),
                Early::Writing { buf, pos, n } => {
                    let mut fail = None;
                    while *pos < buf.len() {
                        match ready!(Pin::new(&mut self.inner).poll_write(cx, &buf[*pos..])) {
                            Ok(0) => {
                                fail = Some("failed to write socks5 object to the connection: write zero".to_string());
                                break;
                            }
                            Ok(k) => *pos += k,
                            Err(e) => {
                                fail = Some(format!("failed to write socks5 object to the connection: {e}"));
                                break;
                            }
                        }
                    }
                    let n = *n;
                    self.state = match fail {
                        Some(f) => Early::Failed(f),
                        None => Early::Reply { buf: Vec::new(), n, deadline: Box::pin(tokio::time::sleep(Duration::from_secs(10))) },
                    };
                }
                Early::Reply { buf, n, deadline } => {
                    let need = Self::reply_len(buf);
                    if let Some(l) = need {
                        if buf.len() >= l {
                            let ok = buf[0] == 5;
                            let rep = buf[1];
                            let n = *n;
                            self.leftover = buf[l..].to_vec();
                            if !ok {
                                self.state = Early::Failed(format!("failed to read socks5 response from the server: invalid version: {}", buf[0]));
                            } else if rep != 0 {
                                self.state = Early::Failed(format!("server returned socks5 error code {rep}"));
                            } else {
                                self.state = Early::Done;
                                if let Some(w) = self.read_waker.take() {
                                    w.wake();
                                }
                                return Poll::Ready(Ok(n));
                            }
                            if let Some(w) = self.read_waker.take() {
                                w.wake();
                            }
                            continue;
                        }
                    }
                    if deadline.as_mut().poll(cx).is_ready() {
                        self.state = Early::Failed("failed to read socks5 response from the server: timeout".into());
                        continue;
                    }
                    let mut tmp = [0u8; 512];
                    let mut rb = ReadBuf::new(&mut tmp);
                    match ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb)) {
                        Ok(()) if rb.filled().is_empty() => {
                            self.state = Early::Failed("failed to read socks5 response from the server: EOF".into());
                        }
                        Ok(()) => buf.extend_from_slice(rb.filled()),
                        Err(e) => self.state = Early::Failed(format!("failed to read socks5 response from the server: {e}")),
                    }
                }
            }
        }
    }
}

impl AsyncWrite for EarlyStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match &this.state {
            Early::Done => return Pin::new(&mut this.inner).poll_write(cx, data),
            Early::Init => {
                let mut buf = std::mem::take(&mut this.req);
                buf.extend_from_slice(data);
                this.state = Early::Writing { buf, pos: 0, n: data.len() };
            }
            _ => {}
        }
        this.poll_handshake(cx)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncRead for EarlyStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match &this.state {
            Early::Done => {}
            Early::Failed(e) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.clone()))),
            _ => {
                this.read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
        }
        if !this.leftover.is_empty() {
            let n = this.leftover.len().min(buf.remaining());
            buf.put_slice(&this.leftover[..n]);
            this.leftover.drain(..n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

// --------------------------------------------------------- UDP associate

/// PacketOverStreamTunnel + UDPAssociateWrapper
struct AssocDatagram {
    r: tokio::sync::Mutex<(ReadHalf<BoxStream>, Vec<u8>)>,
    w: tokio::sync::Mutex<WriteHalf<BoxStream>>,
    dial: DialOpts,
}

#[async_trait]
impl Datagram for AssocDatagram {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        let to = resolve_udp(dst, &self.dial).await?;
        let mut body = Vec::with_capacity(buf.len() + 32);
        body.extend_from_slice(&[0, 0, 0]);
        Address::Ip(to).write_socks(&mut body);
        body.extend_from_slice(buf);
        if body.len() > 65535 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("packet length {} is larger than maximum length 65535", body.len())));
        }
        let mut f = Vec::with_capacity(body.len() + 4);
        f.push(0);
        f.extend_from_slice(&(body.len() as u16).to_be_bytes());
        f.extend_from_slice(&body);
        f.push(0xff);
        let mut w = self.w.lock().await;
        w.write_all(&f).await?;
        Ok(buf.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut g = self.r.lock().await;
        let (r, tmp) = &mut *g;
        let d = r.read_u8().await?;
        if d != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("packet prefix 0x{d:x} is not 0x00")));
        }
        let len = r.read_u16().await? as usize;
        if len > buf.len() + 256 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "short buffer"));
        }
        tmp.resize(len, 0);
        r.read_exact(&mut tmp[..]).await?;
        let s = r.read_u8().await?;
        if s != 0xff {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("packet suffix 0x{s:x} is not 0xff")));
        }
        if len <= 6 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("packet size {len} is too short to hold UDP associate header")));
        }
        if tmp[0] != 0 || tmp[1] != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid UDP header"));
        }
        if tmp[2] != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "UDP fragment is not supported"));
        }
        let (addr, used) = Address::read_socks(&tmp[3..])?;
        if let Address::Domain(..) = addr {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "peer used FQDN in UDP associate header, which is unsupported"));
        }
        let data = &tmp[3 + used..];
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok((n, addr))
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from(([0, 0, 0, 0], 0)))
    }
    async fn close(&self) -> io::Result<()> {
        let _ = self.w.lock().await.shutdown().await;
        Ok(())
    }
}

// ----------------------------------------------------------------- parse

fn sscanf_range(s: &str) -> Option<(i64, i64)> {
    fn num(s: &str) -> Option<(i64, &str)> {
        let s = s.trim_start_matches([' ', '\t', '\n', '\r']);
        let b = s.as_bytes();
        let mut i = 0;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let st = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == st {
            return None;
        }
        Some((s[..i].parse().ok()?, &s[i..]))
    }
    let (a, rest) = num(s)?;
    let rest = rest.strip_prefix('-')?;
    let (b, _) = num(rest)?;
    Some((a, b))
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let name = o.req_str("name")?;
    let server = o.req_str("server")?;
    let port = o.int_or("port", 0)?;
    let range = o.string("port-range")?;
    let transport = o.req_str("transport")?;
    let username = o.req_str("username")?;
    let password = o.req_str("password")?;
    let multiplexing = o.string("multiplexing")?;
    let handshake = o.string("handshake-mode")?;
    let pattern = o.string("traffic-pattern")?;
    let v = |m: String| opt_err(format!("failed to build mieru client config: failed to validate mieru option: {m}"));
    if name.is_empty() {
        return Err(v("name is empty".into()));
    }
    if server.is_empty() {
        return Err(v("server is empty".into()));
    }
    if port == 0 && range.is_empty() {
        return Err(v("either port or port-range must be set".into()));
    }
    if port != 0 && !range.is_empty() {
        return Err(v("port and port-range cannot be set at the same time".into()));
    }
    if port != 0 && !(1..=65535).contains(&port) {
        return Err(v("port must be between 1 and 65535".into()));
    }
    let (mut lo, mut hi) = (port, port);
    if !range.is_empty() {
        let Some((b, e)) = sscanf_range(&range) else { return Err(v("invalid port-range format".into())) };
        if !(1..=65535).contains(&b) {
            return Err(v("begin port must be between 1 and 65535".into()));
        }
        if !(1..=65535).contains(&e) {
            return Err(v("end port must be between 1 and 65535".into()));
        }
        if b > e {
            return Err(v("begin port must be less than or equal to end port".into()));
        }
        lo = b;
        hi = e;
    }
    if transport != "TCP" && transport != "UDP" {
        return Err(v("transport must be TCP or UDP".into()));
    }
    if username.is_empty() {
        return Err(v("username is empty".into()));
    }
    if password.is_empty() {
        return Err(v("password is empty".into()));
    }
    let factor = match multiplexing.as_str() {
        "" | "MULTIPLEXING_DEFAULT" | "MULTIPLEXING_LOW" => 1,
        "MULTIPLEXING_OFF" => 0,
        "MULTIPLEXING_MIDDLE" => 2,
        "MULTIPLEXING_HIGH" => 3,
        m => return Err(v(format!("invalid multiplexing level: {m}"))),
    };
    let no_wait = match handshake.as_str() {
        "" | "HANDSHAKE_DEFAULT" | "HANDSHAKE_STANDARD" => false,
        "HANDSHAKE_NO_WAIT" => true,
        h => return Err(v(format!("invalid handshake mode: {h}"))),
    };
    let tp = match parse_traffic_pattern(&pattern) {
        Ok(t) => t,
        Err(PatternError::Decode(e)) => return Err(v(format!("failed to decode traffic pattern {pattern:?}: {e}"))),
        Err(PatternError::Invalid(e)) => return Err(v(format!("invalid traffic pattern {pattern:?}: {e}"))),
    };
    // client.Store -> ValidateClientConfigSingleProfile
    let st = |m: String| opt_err(format!("failed to store mieru client config: invalid client config: {m}"));
    if username.len() > 64 {
        return Err(st("user name exceeds 64 bytes".into()));
    }
    if password.len() > 64 {
        return Err(st("user password exceeds 64 bytes".into()));
    }
    if !range.is_empty() {
        let strict = range.split_once('-').map(|(a, b)| {
            !a.is_empty() && !b.is_empty() && a.bytes().all(|c| c.is_ascii_digit()) && b.bytes().all(|c| c.is_ascii_digit())
        });
        if strict != Some(true) {
            return Err(st(format!("unable to parse port range {range:?}")));
        }
    }
    let cfg = Arc::new(Cfg {
        hashed: hash_password(&password, &username),
        username,
        tp,
        mtu: DEFAULT_MTU,
        factor,
        dial: DialOpts::from_opts(o)?,
        server: server.clone(),
        port_lo: lo as u16,
        port_hi: hi as u16,
        packet: transport == "UDP",
        no_wait,
    });
    Ok(Arc::new(Mieru { info: info(o, "Mieru", &server, lo)?, cfg, tcp: Pool::new(), udp: Pool::new() }))
}
