//! `type: tuic` (mihomo `adapter/outbound/tuic.go`, `transport/tuic` v4 and
//! v5 clients with the TCP / UDP client pool).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use parking_lot::Mutex;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{Connection, Endpoint, SendDatagramError};
use tokio::sync::mpsc;

use proxy_core::addr::{join_host_port, Address};
use proxy_core::dialer::{resolve_udp, DialOpts};
use proxy_core::opts::{OptError, OptResult, Opts};
use proxy_core::outbound::{io_err, ArcOutbound, BoxDatagram, BoxStream, Datagram, Outbound, OutboundInfo};
use proxy_core::tls::TlsOptions;

use crate::cc::{named_controller, FnFactory};
use crate::quic::{self, alive, QStream, QuicParams, SocketKind};
use crate::uot;
use crate::util;

const PACKET_OVERHEAD: usize = 27; // v4 and v5 `PacketOverHead` (as mihomo counts it)
const MAX_FRAG_SIZE_V5: usize = 1200 - PACKET_OVERHEAD - 3;
const DEFAULT_STREAM_WINDOW: u64 = 15728640;
const DEFAULT_CONN_WINDOW: u64 = 67108864;
const TCP_TIMEOUT: Duration = Duration::from_secs(5); // C.DefaultTCPTimeout
const UDP_TIMEOUT: Duration = Duration::from_secs(5); // C.DefaultUDPTimeout

const CMD_AUTH: u8 = 0;
const CMD_CONNECT: u8 = 1;
const CMD_PACKET: u8 = 2;
const CMD_DISSOCIATE: u8 = 3;
const CMD_HEARTBEAT: u8 = 4;
const CMD_RESPONSE_V4: u8 = 0xff;
const ATYP_DOMAIN: u8 = 0;
const ATYP_V4: u8 = 1;
const ATYP_V6: u8 = 2;
const ATYP_NONE: u8 = 255;

#[derive(Clone)]
enum Auth {
    V4([u8; 32]),
    V5([u8; 16], String),
}

struct Cfg {
    host: String,
    port: u16,
    dial: DialOpts,
    crypto: Arc<QuicClientConfig>,
    params: QuicParams,
    server_name: String,
    auth: Auth,
    quic_relay: bool,
    request_timeout: Duration,
    max_udp: usize,
    fast_open: bool,
    max_open: i64,
    cc: String,
    cwnd: u64,
    bbr_profile: String,
    reduce_rtt: bool,
    uot: Option<u8>,
}

pub struct Tuic {
    info: OutboundInfo,
    cfg: Arc<Cfg>,
    tcp: Mutex<Vec<Arc<Client>>>,
    udp: Mutex<Vec<Arc<Client>>>,
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let name = o.req_str("name")?;
    let server = o.req_str("server")?;
    let port = o.req_port("port")?;
    let mut addr = join_host_port(&server, port);
    let dial = DialOpts::from_opts(o)?;
    let token = o.string("token")?;

    util::check_ech(o, &name)?;
    let sni = o.string("sni")?;
    let mut tls = TlsOptions::from_opts(o, "sni")?;
    tls.server_name = if sni.is_empty() { server.clone() } else { sni };
    let alpn = if o.get("alpn").is_some() { tls.alpn.clone() } else { vec!["h3".to_string()] };

    let mut request_timeout = o.int_or("request-timeout", 0)?;
    if request_timeout == 0 {
        request_timeout = 8000;
    }
    let mut heartbeat = o.int_or("heartbeat-interval", 0)?;
    if heartbeat <= 0 {
        heartbeat = 10000;
    }
    let quic_relay = o.string("udp-relay-mode")? == "quic";
    let mut max_udp = o.int_or("max-udp-relay-packet-size", 0)?;
    if max_udp == 0 {
        max_udp = 1252;
    }
    let mut max_open = o.int_or("max-open-streams", 0)?;
    if max_open == 0 {
        max_open = 100;
    }
    let mut cwnd = o.int_or("cwnd", 0)?;
    if cwnd == 0 {
        cwnd = 32;
    }
    let overhead = PACKET_OVERHEAD as i64;
    let mut mdfs = o.int_or("max-datagram-frame-size", 0)?;
    if mdfs == 0 {
        mdfs = max_udp + overhead;
    }
    if mdfs > 1400 {
        mdfs = 1400;
    }
    max_udp = mdfs - overhead;
    let quic_max_open = max_open + (max_open as f64 / 10.0).ceil() as i64;

    let rwc = o.int_or("recv-window-conn", 0)?;
    let rw = o.int_or("recv-window", 0)?;
    let params = QuicParams {
        stream_window: if rwc == 0 { DEFAULT_STREAM_WINDOW } else { rwc as u64 },
        conn_window: if rw == 0 { DEFAULT_CONN_WINDOW } else { rw as u64 },
        idle: Duration::from_secs(30),
        keepalive: Some(Duration::from_millis(heartbeat as u64)),
        max_bidi: quic_max_open.max(0) as u64,
        max_uni: quic_max_open.max(0) as u64,
        datagrams: true,
        mtu_discovery: !o.flag("disable-mtu-discovery")?,
        max_datagram_frame: Some(mdfs.max(0) as u64),
    };

    let ip = o.string("ip")?;
    let host = if !ip.is_empty() {
        addr = join_host_port(&ip, port);
        ip
    } else {
        server.clone()
    };
    let disable_sni = o.flag("disable-sni")?;
    if disable_sni {
        tls.skip_cert_verify = true;
    }
    let reduce_rtt = o.flag("reduce-rtt")?;
    let crypto = quic::tls_config(&tls, &alpn, reduce_rtt, !disable_sni)?;

    let uos = o.flag("udp-over-stream")?;
    let mut uos_ver = o.int_or("udp-over-stream-version", 0)?;
    match uos_ver {
        1 | 2 => {}
        0 => uos_ver = 1,
        v => return Err(OptError(format!("tuic {addr} unknown udp over stream protocol version: {v}"))),
    }

    let mut client_max_open = max_open;
    if client_max_open == 100 {
        client_max_open -= (client_max_open as f64 / 10.0).ceil() as i64;
    }
    if client_max_open < 1 {
        client_max_open = 1;
    }

    let auth = if !token.is_empty() {
        Auth::V4(*blake3::hash(token.as_bytes()).as_bytes())
    } else {
        if max_udp > MAX_FRAG_SIZE_V5 as i64 {
            max_udp = MAX_FRAG_SIZE_V5 as i64;
        }
        let uuid = uuid::Uuid::parse_str(&o.string("uuid")?).map(|u| *u.as_bytes()).unwrap_or([0u8; 16]);
        Auth::V5(uuid, o.string("password")?)
    };
    let _ = o.flag("udp")?;
    let cfg = Cfg {
        host,
        port,
        dial,
        crypto,
        params,
        server_name: tls.server_name.clone(),
        auth,
        quic_relay,
        request_timeout: Duration::from_millis(request_timeout.max(0) as u64),
        max_udp: max_udp.max(1) as usize,
        fast_open: o.flag("fast-open")?,
        max_open: client_max_open,
        cc: o.string("congestion-controller")?,
        cwnd: cwnd.max(1) as u64,
        bbr_profile: o.string("bbr-profile")?,
        reduce_rtt,
        uot: if uos { Some(uos_ver as u8) } else { None },
    };
    Ok(Arc::new(Tuic {
        info: OutboundInfo { name, addr, kind: "Tuic", udp: true },
        cfg: Arc::new(cfg),
        tcp: Mutex::new(Vec::new()),
        udp: Mutex::new(Vec::new()),
    }))
}

// ------------------------------------------------------------ wire format

fn put_addr(out: &mut Vec<u8>, a: &Address) {
    match a {
        Address::Ip(sa) => {
            let ip = match sa.ip() {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
                v4 => v4,
            };
            match ip {
                IpAddr::V4(v4) => {
                    out.push(ATYP_V4);
                    out.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    out.push(ATYP_V6);
                    out.extend_from_slice(&v6.octets());
                }
            }
            out.extend_from_slice(&sa.port().to_be_bytes());
        }
        Address::Domain(d, p) => {
            out.push(ATYP_DOMAIN);
            out.push(d.len().min(255) as u8);
            out.extend_from_slice(&d.as_bytes()[..d.len().min(255)]);
            out.extend_from_slice(&p.to_be_bytes());
        }
    }
}

/// Parse an address; returns (address or None for ATYP_NONE, consumed).
fn get_addr(b: &[u8]) -> Option<(Option<Address>, usize)> {
    let t = *b.first()?;
    match t {
        ATYP_V4 => {
            let x = b.get(1..7)?;
            Some((Some(Address::Ip(SocketAddr::new(IpAddr::from([x[0], x[1], x[2], x[3]]), u16::from_be_bytes([x[4], x[5]])))), 7))
        }
        ATYP_V6 => {
            let x = b.get(1..19)?;
            let mut o = [0u8; 16];
            o.copy_from_slice(&x[..16]);
            Some((Some(Address::Ip(SocketAddr::new(IpAddr::from(o), u16::from_be_bytes([x[16], x[17]])))), 19))
        }
        ATYP_DOMAIN => {
            let l = *b.get(1)? as usize;
            let x = b.get(2..2 + l + 2)?;
            let d = String::from_utf8_lossy(&x[..l]).into_owned();
            Some((Some(Address::Domain(d, u16::from_be_bytes([x[l], x[l + 1]]))), 4 + l))
        }
        ATYP_NONE => Some((None, 1)),
        _ => None,
    }
}

fn ver(a: &Auth) -> u8 {
    match a {
        Auth::V4(_) => 4,
        Auth::V5(..) => 5,
    }
}

struct Pkt {
    pkt_id: u16,
    frag_total: u8,
    frag_id: u8,
    addr: Option<Address>,
    data: Bytes,
}

/// Parse a Packet command; returns (assoc id, packet).
fn parse_packet(v: u8, b: &Bytes) -> Option<(u32, Pkt)> {
    if b.len() < 2 || b[0] != v || b[1] != CMD_PACKET {
        return None;
    }
    let mut pos = 2;
    let (assoc, pkt_id, ft, fi, size) = if v == 5 {
        let h = b.get(2..10)?;
        pos += 8;
        (u16::from_be_bytes([h[0], h[1]]) as u32, u16::from_be_bytes([h[2], h[3]]), h[4], h[5], u16::from_be_bytes([h[6], h[7]]))
    } else {
        let h = b.get(2..8)?;
        pos += 6;
        (u32::from_be_bytes([h[0], h[1], h[2], h[3]]), 0, 1, 0, u16::from_be_bytes([h[4], h[5]]))
    };
    let (addr, n) = get_addr(&b[pos..])?;
    if v == 4 && addr.is_none() {
        return None;
    }
    pos += n;
    let end = pos + size as usize;
    if end > b.len() {
        return None;
    }
    Some((assoc, Pkt { pkt_id, frag_total: ft, frag_id: fi, addr, data: b.slice(pos..end) }))
}

// ------------------------------------------------------------ client

struct TConn {
    conn: Connection,
    _endpoint: Endpoint,
    sessions: Mutex<HashMap<u32, mpsc::Sender<Pkt>>>,
}

impl Drop for TConn {
    fn drop(&mut self) {
        self.conn.close(0xfffffff0u32.into(), b"");
    }
}

struct Client {
    cfg: Arc<Cfg>,
    udp: bool,
    conn: tokio::sync::Mutex<Option<Arc<TConn>>>,
    open: AtomicI64,
    last: Mutex<Instant>,
}

#[derive(Debug)]
struct TooManyStreams;

impl Client {
    async fn quic_conn(&self) -> io::Result<Arc<TConn>> {
        let mut g = self.conn.lock().await;
        if let Some(c) = g.as_ref() {
            if alive(&c.conn) {
                return Ok(c.clone());
            }
        }
        *g = None;
        let cfg = &self.cfg;
        let (cc, cwnd, profile) = (cfg.cc.clone(), cfg.cwnd, cfg.bbr_profile.clone());
        let factory = Arc::new(FnFactory(move |now, mtu| named_controller(&cc, cwnd, &profile, now, mtu)));
        let transport = cfg.params.transport(factory);
        let d = quic::dial(&cfg.host, cfg.port, &cfg.dial, SocketKind::Plain, cfg.crypto.clone(), transport, &cfg.server_name, cfg.reduce_rtt).await?;
        let tc = Arc::new(TConn { conn: d.conn.clone(), _endpoint: d.endpoint, sessions: Mutex::new(HashMap::new()) });
        // authentication on a uni stream
        {
            let conn = d.conn.clone();
            let auth = cfg.auth.clone();
            let zr = d.zero_rtt;
            tokio::spawn(async move {
                let mut cmd = Vec::with_capacity(50);
                match &auth {
                    Auth::V4(tkn) => {
                        cmd.extend_from_slice(&[4, CMD_AUTH]);
                        cmd.extend_from_slice(tkn);
                    }
                    Auth::V5(uuid, pw) => {
                        if let Some(z) = zr {
                            // the exporter is only available once the handshake completes
                            let _ = z.await;
                        }
                        let mut tok = [0u8; 32];
                        if conn.export_keying_material(&mut tok, uuid, pw.as_bytes()).is_err() {
                            return;
                        }
                        cmd.extend_from_slice(&[5, CMD_AUTH]);
                        cmd.extend_from_slice(uuid);
                        cmd.extend_from_slice(&tok);
                    }
                }
                if let Ok(mut s) = conn.open_uni().await {
                    let _ = s.write_all(&cmd).await;
                    let _ = s.finish();
                }
            });
        }
        let v = ver(&cfg.auth);
        let want_datagrams = v == 5 || (self.udp && !cfg.quic_relay);
        if want_datagrams {
            let conn = d.conn.clone();
            let weak = Arc::downgrade(&tc);
            let deliver = self.udp && !cfg.quic_relay;
            tokio::spawn(async move {
                while let Ok(m) = conn.read_datagram().await {
                    if !deliver {
                        continue; // v5 heartbeats and stray packets
                    }
                    let Some(t) = weak.upgrade() else { break };
                    dispatch(&t, v, &m);
                }
            });
        }
        if self.udp && cfg.quic_relay {
            let conn = d.conn.clone();
            let weak = Arc::downgrade(&tc);
            tokio::spawn(async move {
                while let Ok(mut r) = conn.accept_uni().await {
                    let weak = weak.clone();
                    tokio::spawn(async move {
                        if let Ok(b) = r.read_to_end(70_000).await {
                            if let Some(t) = weak.upgrade() {
                                dispatch(&t, v, &Bytes::from(b));
                            }
                        }
                    });
                }
            });
        }
        self.open.store(0, Ordering::Relaxed);
        *g = Some(tc.clone());
        Ok(tc)
    }

    fn acquire(&self) -> Result<(), TooManyStreams> {
        let n = self.open.fetch_add(1, Ordering::Relaxed) + 1;
        if n >= self.cfg.max_open {
            self.open.fetch_sub(1, Ordering::Relaxed);
            return Err(TooManyStreams);
        }
        Ok(())
    }

    fn release_later(self: &Arc<Self>, after: Duration) {
        let me = self.clone();
        match tokio::runtime::Handle::try_current() {
            Ok(h) => {
                h.spawn(async move {
                    tokio::time::sleep(after).await;
                    me.open.fetch_sub(1, Ordering::Relaxed);
                });
            }
            Err(_) => {
                me.open.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

fn dispatch(t: &TConn, v: u8, m: &Bytes) {
    if m.len() >= 2 && m[1] == CMD_HEARTBEAT {
        return;
    }
    let Some((assoc, p)) = parse_packet(v, m) else { return };
    let s = t.sessions.lock();
    if let Some(tx) = s.get(&assoc) {
        let _ = tx.try_send(p);
    }
}

impl Tuic {
    fn pick(&self, udp: bool, fresh: bool) -> Arc<Client> {
        let pool = if udp { &self.udp } else { &self.tcp };
        let mut p = pool.lock();
        if !fresh {
            let now = Instant::now();
            let best = p.iter().min_by_key(|c| c.open.load(Ordering::Relaxed)).cloned();
            if let Some(b) = &best {
                p.retain(|c| {
                    Arc::ptr_eq(c, b)
                        || c.open.load(Ordering::Relaxed) != 0
                        || now.duration_since(*c.last.lock()) <= Duration::from_secs(30 * 60)
                });
                *b.last.lock() = now;
                return b.clone();
            }
        }
        let c = Arc::new(Client {
            cfg: self.cfg.clone(),
            udp,
            conn: tokio::sync::Mutex::new(None),
            open: AtomicI64::new(0),
            last: Mutex::new(Instant::now()),
        });
        p.insert(0, c.clone());
        c
    }

    async fn dial_stream(&self, dst: &Address) -> io::Result<BoxStream> {
        let mut client = self.pick(false, false);
        let mut tc = client.quic_conn().await?;
        if client.acquire().is_err() {
            client = self.pick(false, true);
            tc = client.quic_conn().await?;
            client.acquire().map_err(|_| io_err("tuic: too many open streams"))?;
        }
        let res = self.open_connect(&client, &tc, dst).await;
        if res.is_err() {
            client.open.fetch_sub(1, Ordering::Relaxed);
        }
        res
    }

    async fn open_connect(&self, client: &Arc<Client>, tc: &Arc<TConn>, dst: &Address) -> io::Result<BoxStream> {
        let v = ver(&self.cfg.auth);
        let (mut send, mut recv) = tc.conn.open_bi().await.map_err(quic::conn_err)?;
        let mut cmd = Vec::with_capacity(64);
        cmd.extend_from_slice(&[v, CMD_CONNECT]);
        put_addr(&mut cmd, dst);
        send.write_all(&cmd).await.map_err(quic::write_err)?;
        let stream = if v == 4 {
            if self.cfg.fast_open {
                QStream::new(send, recv).with_response(v4_response)
            } else {
                let to = self.cfg.request_timeout;
                let left = if to > Duration::ZERO {
                    tokio::time::timeout(to, quic::read_response(&mut recv, v4_response))
                        .await
                        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"))??
                } else {
                    quic::read_response(&mut recv, v4_response).await?
                };
                QStream::new(send, recv).with_leftover(left)
            }
        } else {
            QStream::new(send, recv)
        };
        Ok(Box::new(TuicStream { inner: stream, client: client.clone(), _conn: tc.clone() }))
    }
}

fn v4_response(b: &[u8]) -> io::Result<Option<usize>> {
    if b.len() < 3 {
        return Ok(None);
    }
    if b[1] != CMD_RESPONSE_V4 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("error command type: {:#x}", b[1])));
    }
    if b[2] == 0xff {
        return Err(io_err("connect failed"));
    }
    Ok(Some(3))
}

struct TuicStream {
    inner: QStream,
    client: Arc<Client>,
    _conn: Arc<TConn>,
}

impl Drop for TuicStream {
    fn drop(&mut self) {
        self.client.release_later(TCP_TIMEOUT);
    }
}

impl tokio::io::AsyncRead for TuicStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for TuicStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ------------------------------------------------------------ UDP

/// v5 `deFragger` (per packet conn, keyed by packet id, 10s age).
#[derive(Default)]
struct Defrag {
    bags: HashMap<u16, (Vec<Option<Pkt>>, u8, Instant)>,
}

impl Defrag {
    fn feed(&mut self, p: Pkt) -> Option<(Bytes, Option<Address>)> {
        if p.frag_total <= 1 {
            return Some((p.data, p.addr));
        }
        if p.frag_id >= p.frag_total {
            return None;
        }
        let now = Instant::now();
        self.bags.retain(|_, b| now.duration_since(b.2) < Duration::from_secs(10));
        let id = p.pkt_id;
        let bag = self.bags.entry(id).or_insert_with(|| (Vec::new(), 0, now));
        bag.2 = now;
        let (ft, fi) = (p.frag_total as usize, p.frag_id as usize);
        if ft != bag.0.len() {
            bag.0 = (0..ft).map(|_| None).collect();
            bag.1 = 1;
            bag.0[fi] = Some(p);
            return None;
        }
        if bag.0[fi].is_some() {
            return None;
        }
        bag.0[fi] = Some(p);
        bag.1 += 1;
        if bag.1 as usize != bag.0.len() {
            return None;
        }
        let (frags, _, _) = self.bags.remove(&id).unwrap();
        let mut data = Vec::new();
        let mut addr = None;
        for (i, f) in frags.into_iter().enumerate() {
            let f = f.unwrap();
            if i == 0 {
                addr = f.addr;
            }
            data.extend_from_slice(&f.data);
        }
        Some((Bytes::from(data), addr))
    }
}

struct TuicUdp {
    cfg: Arc<Cfg>,
    client: Arc<Client>,
    conn: Arc<TConn>,
    assoc: u32,
    rx: tokio::sync::Mutex<(mpsc::Receiver<Pkt>, Defrag)>,
    closed: AtomicBool,
}

impl TuicUdp {
    fn v(&self) -> u8 {
        ver(&self.cfg.auth)
    }

    fn packet(&self, pkt_id: u16, total: u8, id: u8, addr: Option<&Address>, data: &[u8]) -> Vec<u8> {
        let v = self.v();
        let mut b = Vec::with_capacity(data.len() + 32);
        b.extend_from_slice(&[v, CMD_PACKET]);
        if v == 5 {
            b.extend_from_slice(&(self.assoc as u16).to_be_bytes());
            b.extend_from_slice(&pkt_id.to_be_bytes());
            b.push(total);
            b.push(id);
        } else {
            b.extend_from_slice(&self.assoc.to_be_bytes());
        }
        b.extend_from_slice(&(data.len() as u16).to_be_bytes());
        match addr {
            Some(a) => put_addr(&mut b, a),
            None => b.push(ATYP_NONE),
        }
        b.extend_from_slice(data);
        b
    }

    fn frag_native(&self, pkt_id: u16, addr: &Address, p: &[u8], frag: usize) -> Result<(), SendDatagramError> {
        let frag = frag.max(1);
        let count = p.len().div_ceil(frag) as u8;
        for (i, c) in p.chunks(frag).enumerate() {
            let a = if i == 0 { Some(addr) } else { None };
            self.conn.conn.send_datagram(Bytes::from(self.packet(pkt_id, count, i as u8, a, c)))?;
        }
        Ok(())
    }

    async fn dissociate(&self) {
        let v = self.v();
        let mut b = vec![v, CMD_DISSOCIATE];
        if v == 5 {
            b.extend_from_slice(&(self.assoc as u16).to_be_bytes());
        } else {
            b.extend_from_slice(&self.assoc.to_be_bytes());
        }
        if let Ok(mut s) = self.conn.conn.open_uni().await {
            let _ = s.write_all(&b).await;
            let _ = s.finish();
        }
    }
}

impl Drop for TuicUdp {
    fn drop(&mut self) {
        self.conn.sessions.lock().remove(&self.assoc);
        if !self.closed.swap(true, Ordering::Relaxed) {
            let conn = self.conn.conn.clone();
            let v = self.v();
            let assoc = self.assoc;
            if let Ok(h) = tokio::runtime::Handle::try_current() {
                h.spawn(async move {
                    let mut b = vec![v, CMD_DISSOCIATE];
                    if v == 5 {
                        b.extend_from_slice(&(assoc as u16).to_be_bytes());
                    } else {
                        b.extend_from_slice(&assoc.to_be_bytes());
                    }
                    if let Ok(mut s) = conn.open_uni().await {
                        let _ = s.write_all(&b).await;
                        let _ = s.finish();
                    }
                });
            }
        }
        self.client.release_later(UDP_TIMEOUT);
    }
}

#[async_trait]
impl Datagram for TuicUdp {
    async fn send_to(&self, p: &[u8], dst: &Address) -> io::Result<usize> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection"));
        }
        let v = self.v();
        if v == 5 && p.len() > 0xffff {
            return Err(io_err("DATAGRAM frame too large"));
        }
        if v == 4 && !self.cfg.quic_relay && p.len() > self.cfg.max_udp {
            return Err(io_err(format!("DATAGRAM frame too large (max {} bytes)", self.cfg.max_udp)));
        }
        let pkt_id = util::fast_rand() as u16;
        if self.cfg.quic_relay {
            let b = self.packet(pkt_id, 1, 0, Some(dst), p);
            let mut s = self.conn.conn.open_uni().await.map_err(quic::conn_err)?;
            s.write_all(&b).await.map_err(quic::write_err)?;
            let _ = s.finish();
            return Ok(p.len());
        }
        let res = if v == 5 && p.len() > self.cfg.max_udp {
            self.frag_native(pkt_id, dst, p, self.cfg.max_udp)
        } else {
            self.conn.conn.send_datagram(Bytes::from(self.packet(pkt_id, 1, 0, Some(dst), p)))
        };
        match res {
            Ok(()) => Ok(p.len()),
            Err(SendDatagramError::TooLarge) if v == 5 => {
                let max = self.conn.conn.max_datagram_size().unwrap_or(1200);
                self.frag_native(pkt_id, dst, p, max.saturating_sub(PACKET_OVERHEAD)).map_err(|e| io_err(e.to_string()))?;
                Ok(p.len())
            }
            Err(e) => Err(io_err(e.to_string())),
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut g = self.rx.lock().await;
        let (rx, defrag) = &mut *g;
        loop {
            let Some(p) = rx.recv().await else {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "use of closed network connection"));
            };
            if let Some((data, addr)) = defrag.feed(p) {
                let Some(addr) = addr else { continue };
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                return Ok((n, addr));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.conn._endpoint.local_addr()
    }

    async fn close(&self) -> io::Result<()> {
        if !self.closed.swap(true, Ordering::Relaxed) {
            self.conn.sessions.lock().remove(&self.assoc);
            self.dissociate().await;
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for Tuic {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        self.dial_stream(dst).await
    }

    async fn dial_udp(&self, dst: &Address) -> io::Result<BoxDatagram> {
        let resolved = match dst {
            Address::Domain(..) => Address::Ip(resolve_udp(dst, &self.cfg.dial).await?),
            a => a.clone(),
        };
        if let Some(ver) = self.cfg.uot {
            let s = self.dial_stream(&uot::request_destination(ver)).await?;
            // net.Conn.LocalAddr of the stream = the QUIC socket's address
            let local = {
                let pool = self.tcp.lock().clone();
                pool.iter().find_map(|c| c.conn.try_lock().ok().and_then(|g| g.as_ref().and_then(|t| t._endpoint.local_addr().ok())))
            };
            return Ok(Box::new(if ver == uot::LEGACY_VERSION {
                uot::UotConn::new(s, None, local)
            } else {
                uot::UotConn::new(s, Some(&resolved), local)
            }));
        }
        let mut client = self.pick(true, false);
        let mut tc = client.quic_conn().await?;
        if client.acquire().is_err() {
            client = self.pick(true, true);
            tc = client.quic_conn().await?;
            client.acquire().map_err(|_| io_err("tuic: too many open streams"))?;
        }
        let v = ver(&self.cfg.auth);
        let (tx, rx) = mpsc::channel(256);
        let assoc = {
            let mut s = tc.sessions.lock();
            loop {
                let id = if v == 5 { util::rand_below(0xffff) as u32 } else { util::fast_rand() as u32 };
                if let std::collections::hash_map::Entry::Vacant(e) = s.entry(id) {
                    e.insert(tx);
                    break id;
                }
            }
        };
        Ok(Box::new(TuicUdp {
            cfg: self.cfg.clone(),
            client,
            conn: tc,
            assoc,
            rx: tokio::sync::Mutex::new((rx, Defrag::default())),
            closed: AtomicBool::new(false),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_core::value::parse_yaml;

    fn mk(y: &str) -> OptResult<ArcOutbound> {
        let v = parse_yaml(y).unwrap();
        parse(&Opts::new(&v))
    }

    #[test]
    fn options() {
        let ob = mk("name: a\nserver: h\nport: 443\nuuid: 2b0c2e3a-8c4e-4c1d-9d3e-001111111111\npassword: p\nip: 1.2.3.4\n").unwrap();
        assert_eq!(ob.info().addr, "1.2.3.4:443");
        assert_eq!(ob.info().kind, "Tuic");
        assert!(mk("name: a\nserver: h\nuuid: x\n").is_err()); // port is required
        assert!(mk("name: a\nserver: h\nport: 1\ntoken: t\nudp-over-stream-version: 3\n").is_err());
    }

    #[test]
    fn packets() {
        let a = Address::Ip("1.2.3.4:53".parse().unwrap());
        let mut b = vec![5, CMD_PACKET, 0, 7, 0, 9, 1, 0, 0, 3];
        put_addr(&mut b, &a);
        b.extend_from_slice(b"abc");
        let (assoc, p) = parse_packet(5, &Bytes::from(b)).unwrap();
        assert_eq!(assoc, 7);
        assert_eq!(p.pkt_id, 9);
        assert_eq!(p.addr, Some(a.clone()));
        assert_eq!(&p.data[..], b"abc");
        let mut b = vec![4, CMD_PACKET, 0, 0, 0, 7, 0, 2];
        put_addr(&mut b, &Address::Domain("x.y".into(), 80));
        b.extend_from_slice(b"hi");
        let (assoc, p) = parse_packet(4, &Bytes::from(b)).unwrap();
        assert_eq!(assoc, 7);
        assert_eq!(p.addr, Some(Address::Domain("x.y".into(), 80)));
        assert_eq!(&p.data[..], b"hi");
        // v5 defrag with ATYP_NONE in later fragments
        let mut d = Defrag::default();
        let f1 = Pkt { pkt_id: 1, frag_total: 2, frag_id: 1, addr: None, data: Bytes::from_static(b"cd") };
        let f0 = Pkt { pkt_id: 1, frag_total: 2, frag_id: 0, addr: Some(a.clone()), data: Bytes::from_static(b"ab") };
        assert!(d.feed(f1).is_none());
        let (data, addr) = d.feed(f0).unwrap();
        assert_eq!(&data[..], b"abcd");
        assert_eq!(addr, Some(a));
    }

    #[test]
    fn v4_token() {
        let h = blake3::hash(b"tuic-token");
        assert_eq!(h.as_bytes().len(), 32);
        assert_eq!(v4_response(&[4, 0xff, 0]).unwrap(), Some(3));
        assert!(v4_response(&[4, 0xff, 0xff]).is_err());
    }
}
