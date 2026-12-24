//! mihomo `adapter/outbound/snell.go` + `transport/snell`.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::Mutex;
use proxy_core::addr::join_host_port;
use proxy_core::dialer::{self, DialOpts};
use proxy_core::outbound::{io_err, ArcOutbound, BoxDatagram, BoxStream, Datagram, Outbound, OutboundInfo};
use proxy_core::{Address, OptError, OptResult, Opts};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::aead_stream::{AeadConfig, AeadStream, Kdf, LEGACY_MAX_PAYLOAD};
use crate::crypto::AeadKind;
use crate::obfs::{HttpObfs, TlsObfs};
use crate::plugin::{parse_jls_opts, parse_restls_opts, parse_shadow_tls_opts};
use crate::snell_v4::V4Stream;

const CMD_CONNECT: u8 = 1;
const CMD_CONNECT_V2: u8 = 5;
const CMD_UDP: u8 = 6;
const POOL_SIZE: usize = 10;
const POOL_AGE: Duration = Duration::from_millis(15000);

#[derive(Clone)]
enum Obfs {
    None,
    Http { host: String, port: String },
    Tls { host: String },
}

/// The framed (encrypted) layer: v1-v3 AEAD chunks or v4 frames.
enum Framed {
    Aead(AeadStream<BoxStream>),
    V4(V4Stream<BoxStream>),
}

macro_rules! each {
    ($s:expr, $x:ident => $e:expr) => {
        match $s {
            Framed::Aead($x) => $e,
            Framed::V4($x) => $e,
        }
    };
}

impl Framed {
    fn set_header(&mut self, h: Vec<u8>) {
        each!(self, s => s.set_header(h))
    }
    fn peer_zero(&self) -> bool {
        each!(self, s => s.peer_zero_chunk)
    }
    fn reset_peer_zero(&mut self) {
        each!(self, s => s.reset_peer_zero())
    }
    fn poll_zero(&mut self, cx: &mut Context<'_>, q: &mut bool) -> Poll<io::Result<()>> {
        each!(self, s => s.poll_write_zero_chunk(cx, q))
    }
    fn poll_write_packet(&mut self, cx: &mut Context<'_>, p: &[u8], q: &mut bool) -> Poll<io::Result<()>> {
        each!(self, s => s.poll_write_packet(cx, p, q))
    }
    fn poll_read_packet(&mut self, cx: &mut Context<'_>, b: &mut [u8]) -> Poll<io::Result<usize>> {
        each!(self, s => s.poll_read_packet(cx, b))
    }
}

impl AsyncRead for Framed {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        each!(self.get_mut(), s => Pin::new(s).poll_read(cx, buf))
    }
}
impl AsyncWrite for Framed {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        each!(self.get_mut(), s => Pin::new(s).poll_write(cx, buf))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self.get_mut(), s => Pin::new(s).poll_flush(cx))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self.get_mut(), s => Pin::new(s).poll_shutdown(cx))
    }
}

struct Pool {
    idle: Mutex<VecDeque<(Instant, Framed)>>,
}

/// Number of requests served from a pooled (reused) Snell connection.
pub static POOL_HITS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl Pool {
    fn get(&self) -> Option<Framed> {
        let mut g = self.idle.lock();
        while let Some((t, f)) = g.pop_front() {
            if t.elapsed() < POOL_AGE {
                POOL_HITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Some(f);
            }
        }
        None
    }
    fn put(&self, f: Framed) {
        let mut g = self.idle.lock();
        g.retain(|(t, _)| t.elapsed() < POOL_AGE);
        if g.len() < POOL_SIZE {
            g.push_back((Instant::now(), f));
        }
    }
}

/// `snell.Snell` (+ `PoolConn` when `pool` is set).
struct SnellConn {
    inner: Option<Framed>,
    reply: bool,
    rbuf: [u8; 258],
    rgot: usize,
    pool: Option<Arc<Pool>>,
    zero_queued: bool,
    zero_sent: bool,
    peer_closed: bool,
}

impl SnellConn {
    fn new(inner: Framed, pool: Option<Arc<Pool>>) -> Self {
        SnellConn { inner: Some(inner), reply: false, rbuf: [0; 258], rgot: 0, pool, zero_queued: false, zero_sent: false, peer_closed: false }
    }
    fn framed(&mut self) -> &mut Framed {
        self.inner.as_mut().expect("snell conn")
    }

    /// `ReadReply`: 0 = tunnel, 2 = error(code, len, msg).
    fn poll_reply(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.reply {
            return Poll::Ready(Ok(()));
        }
        loop {
            let need = if self.rgot == 0 {
                1
            } else if self.rbuf[0] != 2 {
                1
            } else if self.rgot < 3 {
                3
            } else {
                3 + self.rbuf[2] as usize
            };
            if self.rgot >= need {
                break;
            }
            let mut tmp = [0u8; 258];
            let mut rb = ReadBuf::new(&mut tmp[..need - self.rgot]);
            let inner = self.inner.as_mut().unwrap();
            ready!(Pin::new(inner).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.rbuf[self.rgot..self.rgot + n].copy_from_slice(rb.filled());
            self.rgot += n;
            if self.rbuf[0] == 0 {
                break;
            }
            if self.rbuf[0] != 2 {
                break;
            }
        }
        self.reply = true;
        match self.rbuf[0] {
            0 => Poll::Ready(Ok(())),
            2 => {
                let code = self.rbuf[1];
                let l = self.rbuf[2] as usize;
                let msg = String::from_utf8_lossy(&self.rbuf[3..3 + l]).into_owned();
                Poll::Ready(Err(io_err(format!("server reported code: {code}, message: {msg}"))))
            }
            _ => Poll::Ready(Err(io_err("command not support"))),
        }
    }
}

impl AsyncRead for SnellConn {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_reply(cx))?;
        let before = buf.filled().len();
        ready!(Pin::new(this.framed()).poll_read(cx, buf))?;
        if buf.filled().len() == before && this.framed().peer_zero() {
            this.peer_closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for SnellConn {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(self.framed()).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.framed()).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.pool.is_some() {
            // CloseWrite of a reusable request: a zero chunk, not a TCP FIN
            let mut q = this.zero_queued;
            let r = this.inner.as_mut().unwrap().poll_zero(cx, &mut q);
            this.zero_queued = q;
            ready!(r)?;
            this.zero_sent = true;
            return Poll::Ready(Ok(()));
        }
        Pin::new(this.framed()).poll_shutdown(cx)
    }
}

impl Drop for SnellConn {
    fn drop(&mut self) {
        if let (Some(pool), Some(mut f)) = (self.pool.take(), self.inner.take()) {
            if self.zero_sent && self.peer_closed && self.reply {
                f.reset_peer_zero();
                pool.put(f);
            }
        }
    }
}

pub struct Snell {
    info: OutboundInfo,
    server: String,
    port: u16,
    dial: DialOpts,
    psk: Vec<u8>,
    version: i64,
    reuse: bool,
    obfs: Obfs,
    aead: Option<Arc<AeadConfig>>,
    pool: Option<Arc<Pool>>,
}

pub fn parse_snell(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let name = o.req_str("name")?;
    let server = o.req_str("server")?;
    let port = o.req_port("port")?;
    let psk = o.req_str("psk")?;
    let udp = o.flag("udp")?;
    let mut version = o.int_or("version", 0)?;
    let reuse_opt = o.flag("reuse")?;
    let client_fingerprint = o.string("client-fingerprint")?;
    let dial = DialOpts::from_opts(o)?;
    let addr = join_host_port(&server, port);

    let present = o.get("obfs-opts").is_some();
    let oo = o.map("obfs-opts").map_err(|e| OptError(format!("snell {addr} initialize obfs error: {e}")))?.unwrap_or(Opts::empty());
    let mode = oo.string("mode").map_err(|e| OptError(format!("snell {addr} initialize obfs error: {e}")))?;
    let host = oo.str_or("host", "bing.com").map_err(|e| OptError(format!("snell {addr} initialize obfs error: {e}")))?;
    let obfs = match mode.as_str() {
        "tls" => Obfs::Tls { host },
        "http" => Obfs::Http { host, port: port.to_string() },
        "" => Obfs::None,
        "shadow-tls" => {
            parse_shadow_tls_opts(oo, present, &client_fingerprint)
                .map_err(|e| OptError(format!("snell {addr} initialize shadow-tls-plugin error: {e}")))?;
            return Err(OptError("shadow-tls plugin: pending proxy-xtls integration".into()));
        }
        "restls" => {
            parse_restls_opts(oo, present, &client_fingerprint)
                .map_err(|e| OptError(format!("snell {addr} initialize restls-plugin error: {e}")))?;
            return Err(OptError("restls plugin: pending proxy-xtls integration".into()));
        }
        "jls" => {
            parse_jls_opts(oo, present, &client_fingerprint)
                .map_err(|e| OptError(format!("snell {addr} initialize jls-plugin error: {e}")))?;
            return Err(OptError("jls plugin: pending proxy-xtls integration".into()));
        }
        m => return Err(OptError(format!("snell {addr} obfs mode error: {m}"))),
    };

    if version == 0 {
        version = 1;
    }
    if version == 5 {
        version = 4; // v5 servers accept v4 clients
    }
    let reuse = version == 2 || (version == 4 && reuse_opt);
    match version {
        1 | 2 => {
            if udp {
                return Err(OptError(format!("snell version {version} not support UDP")));
            }
        }
        3 | 4 => {}
        v => return Err(OptError(format!("snell version error: {v}"))),
    }
    let psk_b = psk.into_bytes();
    let aead = if version < 4 {
        let kind = if version == 1 { AeadKind::ChaCha20Poly1305 } else { AeadKind::Aes128Gcm };
        Some(Arc::new(AeadConfig {
            kind,
            salt_len: 16,
            kdf: Kdf::Argon2(psk_b.clone()),
            ss2022: false,
            eih: None,
            max_payload: LEGACY_MAX_PAYLOAD,
            snell: true,
        }))
    } else {
        None
    };
    Ok(Arc::new(Snell {
        info: OutboundInfo { name, addr, kind: "Snell", udp },
        server,
        port,
        dial,
        psk: psk_b,
        version,
        reuse,
        obfs,
        aead,
        pool: if reuse { Some(Arc::new(Pool { idle: Mutex::new(VecDeque::new()) })) } else { None },
    }))
}

fn tcp_header(dst: &Address, version: i64, reuse: bool) -> Vec<u8> {
    let host = dst.host();
    let mut h = Vec::with_capacity(6 + host.len());
    h.push(1);
    h.push(if version == 2 || reuse { CMD_CONNECT_V2 } else { CMD_CONNECT });
    h.push(0);
    h.push(host.len() as u8);
    h.extend_from_slice(host.as_bytes());
    h.extend_from_slice(&dst.port().to_be_bytes());
    h
}

impl Snell {
    async fn framed(&self, header: Vec<u8>) -> io::Result<Framed> {
        let tcp = dialer::connect_tcp(&self.server, self.port, &self.dial)
            .await
            .map_err(|e| io_err(format!("{} connect error: {e}", self.info.addr)))?;
        let s: BoxStream = Box::new(tcp);
        let s: BoxStream = match &self.obfs {
            Obfs::None => s,
            Obfs::Http { host, port } => Box::new(HttpObfs::new(s, host, port)),
            Obfs::Tls { host } => Box::new(TlsObfs::new(s, host)),
        };
        Ok(match &self.aead {
            Some(cfg) => Framed::Aead(AeadStream::new(s, cfg.clone(), header)),
            None => Framed::V4(V4Stream::new(s, self.psk.clone(), header)),
        })
    }
}

#[async_trait]
impl Outbound for Snell {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        let header = tcp_header(dst, self.version, self.reuse);
        if let Some(pool) = &self.pool {
            let f = match pool.get() {
                Some(mut f) => {
                    f.set_header(header);
                    f
                }
                None => self.framed(header).await?,
            };
            return Ok(Box::new(SnellConn::new(f, Some(pool.clone()))));
        }
        let f = self.framed(header).await?;
        Ok(Box::new(SnellConn::new(f, None)))
    }

    async fn dial_udp(&self, dst: &Address) -> io::Result<BoxDatagram> {
        let _ = dialer::resolve_udp(dst, &self.dial).await?;
        if self.version < 3 {
            // the TCP connection is made before WriteUDPHeader fails
            let _ = self.framed(Vec::new()).await?;
            return Err(io_err("unsupport UDP version"));
        }
        let f = self.framed(vec![1, CMD_UDP, 0]).await?;
        let mut c = SnellConn::new(f, None);
        // the UDP header goes out right away as its own chunk/frame
        futures::future::poll_fn(|cx| Pin::new(c.framed()).poll_flush(cx)).await?;
        if self.version >= 4 {
            futures::future::poll_fn(|cx| c.poll_reply(cx)).await?;
        }
        Ok(Box::new(SnellUdp { r: tokio::sync::Mutex::new(()), conn: Mutex::new(c), w: tokio::sync::Mutex::new(()) }))
    }
}

/// snell `packetConn`.
struct SnellUdp {
    /// locked only inside synchronous polls, so a pending receive never
    /// blocks a send
    conn: Mutex<SnellConn>,
    r: tokio::sync::Mutex<()>,
    w: tokio::sync::Mutex<()>,
}

fn snell_udp_request(dst: &Address, payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut v = Vec::with_capacity(payload.len() + 24);
    v.push(1);
    match dst {
        Address::Domain(d, p) => {
            v.push(d.len() as u8);
            v.extend_from_slice(d.as_bytes());
            v.extend_from_slice(&p.to_be_bytes());
        }
        Address::Ip(sa) => {
            let ip = match sa.ip() {
                std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map(std::net::IpAddr::V4).unwrap_or(std::net::IpAddr::V6(v6)),
                v4 => v4,
            };
            match ip {
                std::net::IpAddr::V4(a) => {
                    v.extend_from_slice(&[0, 4]);
                    v.extend_from_slice(&a.octets());
                }
                std::net::IpAddr::V6(a) => {
                    v.extend_from_slice(&[0, 6]);
                    v.extend_from_slice(&a.octets());
                }
            }
            v.extend_from_slice(&sa.port().to_be_bytes());
        }
    }
    if payload.len() > 0x3FFF - v.len() {
        return Err(io_err("snell UDP payload too large"));
    }
    v.extend_from_slice(payload);
    Ok(v)
}

#[async_trait]
impl Datagram for SnellUdp {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        let _w = self.w.lock().await;
        let pkt = snell_udp_request(dst, buf)?;
        let mut q = false;
        futures::future::poll_fn(|cx| self.conn.lock().framed().poll_write_packet(cx, &pkt, &mut q)).await?;
        Ok(buf.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let _r = self.r.lock().await;
        let tmp = buf;
        let n = futures::future::poll_fn(|cx| {
            let mut c = self.conn.lock();
            ready!(c.poll_reply(cx))?;
            c.framed().poll_read_packet(cx, tmp)
        })
        .await?;
        if n < 1 {
            return Err(io_err("insufficient UDP length"));
        }
        let (addr, hl) = match tmp[0] {
            4 if n >= 7 => (
                Address::Ip(std::net::SocketAddr::new(
                    std::net::Ipv4Addr::new(tmp[1], tmp[2], tmp[3], tmp[4]).into(),
                    u16::from_be_bytes([tmp[5], tmp[6]]),
                )),
                7,
            ),
            6 if n >= 19 => {
                let mut o = [0u8; 16];
                o.copy_from_slice(&tmp[1..17]);
                (
                    Address::Ip(std::net::SocketAddr::new(std::net::Ipv6Addr::from(o).into(), u16::from_be_bytes([tmp[17], tmp[18]]))),
                    19,
                )
            }
            4 | 6 => return Err(io_err("insufficient UDP length")),
            _ => return Err(io_err("ip version invalid")),
        };
        let l = n - hl;
        tmp.copy_within(hl..n, 0);
        Ok((l, addr))
    }
}
