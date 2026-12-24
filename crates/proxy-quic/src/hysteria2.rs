//! `type: hysteria2` (mihomo `adapter/outbound/hysteria2.go`, sing-quic
//! `hysteria2` client).

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use parking_lot::Mutex;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{Connection, Endpoint, SendDatagramError, SendStream};
use tokio::sync::mpsc;

use proxy_core::addr::{join_host_port, Address};
use proxy_core::dialer::{resolve_udp, DialOpts};
use proxy_core::opts::{OptError, OptResult, Opts};
use proxy_core::outbound::{io_err, ArcOutbound, BoxDatagram, BoxStream, Datagram, Outbound, OutboundInfo};
use proxy_core::tls::TlsOptions;

use crate::cc::{Brutal, BrutalKind, CcSwitch, SwitchableFactory};
use crate::h3;
use crate::quic::{self, alive, QStream, QuicParams, SocketKind};
use crate::socket::{Gecko, Obfs, Salamander, GECKO_DEFAULT_MAX, GECKO_DEFAULT_MIN, GECKO_MAX_ON_WIRE};
use crate::util::{self, put_varint, varint_len};

const MIN_HOP_INTERVAL: u64 = 5;
const DEFAULT_HOP_INTERVAL: u64 = 30;
const MAX_UDP_SIZE: usize = 4096;
const FRAME_TCP_REQUEST: u64 = 0x401;
const STATUS_AUTH_OK: &str = "233";
const PADDING_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

#[derive(Clone)]
enum ObfsCfg {
    None,
    Salamander(Vec<u8>),
    Gecko(Vec<u8>, usize, usize),
}

struct Config {
    server: String,
    port: u16,
    ports: Vec<u16>,
    hop: Option<(u64, u64)>,
    dial: DialOpts,
    crypto: Arc<QuicClientConfig>,
    params: QuicParams,
    server_name: String,
    password: String,
    send_bps: u64,
    recv_bps: u64,
    obfs: ObfsCfg,
    udp_mtu: usize,
    cwnd: u64,
    bbr_profile: String,
    handshake_timeout: Duration,
    realm: Option<Arc<crate::realm::RealmCfg>>,
}

pub struct Hysteria2 {
    info: OutboundInfo,
    cfg: Arc<Config>,
    conn: tokio::sync::Mutex<Option<Arc<Hy2Conn>>>,
}

fn padding(min: usize, max: usize) -> Vec<u8> {
    let n = min + util::rand_below((max - min) as u64) as usize;
    (0..n).map(|_| PADDING_CHARS[util::rand_below(PADDING_CHARS.len() as u64) as usize]).collect()
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let name = o.req_str("name")?;
    let server = o.req_str("server")?;
    let port_i = o.int_or("port", 0)?;
    let port = u16::try_from(port_i).map_err(|_| OptError(format!("invalid port {port_i}")))?;
    let addr = join_host_port(&server, port);
    let dial = DialOpts::from_opts(o)?;

    let obfs_s = o.string("obfs")?;
    let obfs_pw = o.string("obfs-password")?;
    let obfs = if !obfs_s.is_empty() {
        if obfs_pw.is_empty() {
            return Err(OptError("missing obfs password".into()));
        }
        match obfs_s.as_str() {
            "salamander" => ObfsCfg::Salamander(obfs_pw.into_bytes()),
            "gecko" => {
                let mut min = o.int_or("obfs-min-packet-size", 0)?;
                let mut max = o.int_or("obfs-max-packet-size", 0)?;
                if min == 0 {
                    min = GECKO_DEFAULT_MIN as i64;
                }
                if max == 0 {
                    max = GECKO_DEFAULT_MAX as i64;
                }
                if min <= 0 || min > max || max > GECKO_MAX_ON_WIRE as i64 {
                    return Err(OptError("gecko: invalid packet size range".into()));
                }
                ObfsCfg::Gecko(obfs_pw.into_bytes(), min as usize, max as usize)
            }
            other => return Err(OptError(format!("unknown obfs type: {other}"))),
        }
    } else {
        ObfsCfg::None
    };

    util::check_ech(o, &name)?;
    let sni = o.string("sni")?;
    let server_name = if sni.is_empty() { server.clone() } else { sni };
    let mut tls = TlsOptions::from_opts(o, "sni")?;
    tls.server_name = server_name.clone();
    // structure decode keeps a given empty list; sing-quic then falls back to h3
    let mut alpn = tls.alpn.clone();
    if alpn.is_empty() {
        alpn = vec!["h3".into()];
    }
    let crypto = quic::tls_config(&tls, &alpn, true, true)?;

    let mut udp_mtu = o.int_or("udp-mtu", 0)?;
    if udp_mtu == 0 {
        udp_mtu = 1200 - 3;
    }

    let u = |k: &str| -> OptResult<u64> { Ok(o.uint(k)?.unwrap_or(0)) };
    let isw = u("initial-stream-receive-window")?;
    let msw = u("max-stream-receive-window")?;
    let icw = u("initial-connection-receive-window")?;
    let mcw = u("max-connection-receive-window")?;
    let sw = if msw != 0 { msw } else if isw != 0 { isw.max(8 << 20) } else { 8 << 20 };
    let cw = if mcw != 0 { mcw } else if icw != 0 { icw.max(20 << 20) } else { 20 << 20 };
    let params = QuicParams {
        stream_window: sw,
        conn_window: cw,
        idle: Duration::from_secs(30),
        keepalive: Some(Duration::from_secs(10)),
        max_bidi: 100,
        max_uni: 100,
        datagrams: true,
        mtu_discovery: true,
        max_datagram_frame: None,
    };

    let mut ports = Vec::new();
    let mut hop = None;
    let ports_s = o.string("ports")?;
    if !ports_s.is_empty() {
        ports = util::port_ranges(&ports_s)?;
        if !ports.is_empty() {
            let (mut start, mut end) = util::unsigned_range(&o.string("hop-interval")?)?;
            if start == 0 {
                start = DEFAULT_HOP_INTERVAL;
            } else if start < MIN_HOP_INTERVAL {
                start = MIN_HOP_INTERVAL;
            }
            if end < start {
                end = start;
            }
            hop = Some((start, end));
        }
    }
    if port == 0 && ports.is_empty() {
        return Err(OptError("invalid port".into()));
    }

    let realm = o.map_or_empty("realm-opts")?;
    if realm.flag("enable")? && !ports.is_empty() {
        return Err(OptError("realm and port hopping are mutually exclusive".into()));
    }
    let realm_cfg = if realm.flag("enable")? { Some(Arc::new(crate::realm::RealmCfg::parse(&realm)?)) } else { None };

    let ht = o.int_or("handshake-timeout", 0)?;
    let cfg = Config {
        server: server.clone(),
        port,
        ports,
        hop,
        dial,
        crypto,
        params,
        server_name,
        password: o.string("password")?,
        send_bps: util::string_to_bps(&o.string("up")?),
        recv_bps: util::string_to_bps(&o.string("down")?),
        obfs,
        udp_mtu: udp_mtu.max(16) as usize,
        cwnd: o.int_or("cwnd", 0)?.max(0) as u64,
        bbr_profile: o.string("bbr-profile")?,
        handshake_timeout: Duration::from_secs(ht.max(0) as u64),
        realm: realm_cfg,
    };
    let _ = o.flag("udp")?;
    Ok(Arc::new(Hysteria2 {
        info: OutboundInfo { name, addr, kind: "Hysteria2", udp: true },
        cfg: Arc::new(cfg),
        conn: tokio::sync::Mutex::new(None),
    }))
}

// ------------------------------------------------------------ connection

struct Session {
    tx: mpsc::Sender<(Bytes, Address)>,
    defrag: Defrag,
}

pub(crate) struct Hy2Conn {
    conn: Connection,
    _endpoint: Endpoint,
    _control: SendStream,
    udp_enabled: bool,
    sessions: Mutex<HashMap<u32, Session>>,
    next_session: AtomicU32,
    done: AtomicBool,
}

impl Drop for Hy2Conn {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
    }
}

impl Hy2Conn {
    fn active(&self) -> bool {
        !self.done.load(Ordering::Relaxed) && alive(&self.conn)
    }
}

impl Hysteria2 {
    async fn offer(&self) -> io::Result<Arc<Hy2Conn>> {
        let mut g = self.conn.lock().await;
        if let Some(c) = g.as_ref() {
            if c.active() {
                return Ok(c.clone());
            }
        }
        *g = None;
        let fut = connect(self.cfg.clone());
        let c = if self.cfg.handshake_timeout > Duration::ZERO {
            tokio::time::timeout(self.cfg.handshake_timeout, fut)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hysteria2 handshake timeout"))??
        } else {
            fut.await?
        };
        *g = Some(c.clone());
        Ok(c)
    }
}

fn parse_bool(s: &str) -> bool {
    matches!(s, "1" | "t" | "T" | "TRUE" | "true" | "True")
}

async fn connect(cfg: Arc<Config>) -> io::Result<Arc<Hy2Conn>> {
    let mut port = cfg.port;
    if !cfg.ports.is_empty() {
        port = cfg.ports[util::rand_below(cfg.ports.len() as u64) as usize];
    }
    let switch = CcSwitch::new();
    let transport = cfg.params.transport(Arc::new(SwitchableFactory { switch: switch.clone() }));
    let kind = match &cfg.obfs {
        ObfsCfg::None if cfg.ports.is_empty() => SocketKind::Plain,
        ObfsCfg::None => SocketKind::Wrapped { obfs: Obfs::None, hop_ports: cfg.ports.clone() },
        ObfsCfg::Salamander(p) => SocketKind::Wrapped { obfs: Obfs::Salamander(Salamander::new(p)), hop_ports: cfg.ports.clone() },
        ObfsCfg::Gecko(p, a, b) => SocketKind::Wrapped { obfs: Obfs::Gecko(Gecko::new(p, *a, *b)), hop_ports: cfg.ports.clone() },
    };
    let d = match &cfg.realm {
        Some(r) => {
            let (sock, peer) = crate::realm::establish(r, &cfg.dial).await?;
            let kind = match kind {
                SocketKind::Plain => SocketKind::Wrapped { obfs: Obfs::None, hop_ports: Vec::new() },
                k => k,
            };
            quic::dial_socket(sock, peer, &cfg.server, kind, cfg.crypto.clone(), transport, &cfg.server_name, true).await?
        }
        None => quic::dial(&cfg.server, port, &cfg.dial, kind, cfg.crypto.clone(), transport, &cfg.server_name, true).await?,
    };
    let conn = d.conn.clone();

    let res = async {
        // HTTP/3 control stream (kept open for the connection's lifetime)
        let mut control = conn.open_uni().await.map_err(quic::conn_err)?;
        control.write_all(&h3::control_stream_preamble()).await.map_err(quic::write_err)?;

        let mut attempt = 0;
        let headers = loop {
            attempt += 1;
            match auth_round_trip(&conn, &cfg).await {
                Ok(h) => break h,
                Err(e) if attempt == 1 && d.zero_rtt.is_some() && alive(&conn) => {
                    // 0-RTT rejected: the request is lost, retry in 1-RTT
                    log::debug!("hysteria2 0-rtt auth failed, retrying: {e}");
                    continue;
                }
                Err(e) => return Err(e),
            }
        };
        Ok::<_, io::Error>((control, headers))
    }
    .await;
    let (control, headers) = match res {
        Ok(x) => x,
        Err(e) => {
            conn.close(0u32.into(), b"");
            return Err(e);
        }
    };
    let get = |n: &str| headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
    let status = get(":status").unwrap_or("");
    if status != STATUS_AUTH_OK {
        conn.close(0u32.into(), b"");
        return Err(io_err(format!("authentication failed, status code: {status}")));
    }
    let udp_enabled = parse_bool(get("hysteria-udp").unwrap_or(""));
    let rx_s = get("hysteria-cc-rx").unwrap_or("");
    let rx_auto = rx_s == "auto";
    let rx: u64 = if rx_auto { 0 } else { rx_s.parse().unwrap_or(0) };
    let mut actual_tx = rx;
    if actual_tx == 0 || actual_tx > cfg.send_bps {
        actual_tx = cfg.send_bps;
    }
    if !rx_auto && actual_tx > 0 {
        switch.set(Box::new(Brutal::new(actual_tx, BrutalKind::Hy2)));
    } else {
        let cwnd = if cfg.cwnd == 0 { 32 } else { cfg.cwnd };
        switch.set(crate::cc::named_controller("bbr", cwnd, &cfg.bbr_profile, Instant::now(), 1200));
    }

    let hc = Arc::new(Hy2Conn {
        conn: conn.clone(),
        _endpoint: d.endpoint,
        _control: control,
        udp_enabled,
        sessions: Mutex::new(HashMap::new()),
        next_session: AtomicU32::new(0),
        done: AtomicBool::new(false),
    });
    // UDP message loop
    {
        let weak = Arc::downgrade(&hc);
        let conn = conn.clone();
        tokio::spawn(async move { message_loop(conn, weak).await });
    }
    // port hopping
    if let (Some((a, b)), Some(sock)) = (cfg.hop, d.socket.clone()) {
        let weak = Arc::downgrade(&hc);
        tokio::spawn(async move {
            loop {
                let secs = if a >= b { a } else { a + util::rand_below(b - a + 1) };
                tokio::time::sleep(Duration::from_secs(secs)).await;
                match weak.upgrade() {
                    Some(c) if c.active() => {
                        if let Some(h) = sock.hop() {
                            h.pick();
                        }
                    }
                    _ => return,
                }
            }
        });
    }
    Ok(hc)
}

async fn auth_round_trip(conn: &Connection, cfg: &Config) -> io::Result<Vec<(String, String)>> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(quic::conn_err)?;
    let rx = cfg.recv_bps.to_string();
    let pad = String::from_utf8(padding(256, 2048)).unwrap();
    let block = h3::encode_fields(&[
        (":authority", "hysteria"),
        (":method", "POST"),
        (":path", "/auth"),
        (":scheme", "https"),
        ("hysteria-auth", &cfg.password),
        ("hysteria-cc-rx", &rx),
        ("hysteria-padding", &pad),
        ("content-length", "0"),
        ("accept-encoding", "gzip"),
        ("user-agent", "quic-go HTTP/3"),
    ]);
    send.write_all(&h3::headers_frame(&block)).await.map_err(quic::write_err)?;
    let _ = send.finish();
    let h = h3::read_response_headers(&mut recv).await?;
    let _ = recv.stop(0x10cu32.into());
    Ok(h)
}

async fn message_loop(conn: Connection, weak: Weak<Hy2Conn>) {
    while let Ok(d) = conn.read_datagram().await {
        let Some(hc) = weak.upgrade() else { break };
        let Some(m) = decode_udp(&d) else {
            // sing-quic closes the whole connection on a malformed message
            hc.done.store(true, Ordering::Relaxed);
            conn.close(0u32.into(), b"");
            break;
        };
        let mut sessions = hc.sessions.lock();
        let Some(s) = sessions.get_mut(&m.session) else { continue };
        let data = if m.frag_count <= 1 {
            Some(d.slice(m.data_off..))
        } else {
            s.defrag.feed(m.packet_id, m.frag_id, m.frag_count, d.slice(m.data_off..), m.addr.clone())
        };
        if let Some(data) = data {
            let addr = if m.frag_count <= 1 { m.addr } else { s.defrag.take_addr() };
            if let Ok(a) = Address::parse(&addr) {
                let _ = s.tx.try_send((data, a));
            }
        }
    }
    if let Some(hc) = weak.upgrade() {
        hc.done.store(true, Ordering::Relaxed);
        hc.sessions.lock().clear();
    }
}

struct UdpMsg {
    session: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    addr: String,
    data_off: usize,
}

fn decode_udp(b: &[u8]) -> Option<UdpMsg> {
    if b.len() < 8 {
        return None;
    }
    let session = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    let packet_id = u16::from_be_bytes([b[4], b[5]]);
    let (frag_id, frag_count) = (b[6], b[7]);
    let (l, n) = util::get_varint(&b[8..])?;
    if l > 2048 {
        return None;
    }
    let start = 8 + n;
    let end = start + l as usize;
    if end > b.len() {
        return None;
    }
    let addr = String::from_utf8_lossy(&b[start..end]).into_owned();
    Some(UdpMsg { session, packet_id, frag_id, frag_count, addr, data_off: end })
}

/// sing-quic `udpDefragger` (per session, keyed by packet id, 10s LRU age).
/// (fragments, received count, last update, address of fragment 0)
type FragItem = (Vec<Option<Bytes>>, u8, Instant, String);

#[derive(Default)]
struct Defrag {
    items: HashMap<u16, FragItem>,
    last_addr: String,
}

impl Defrag {
    fn feed(&mut self, pid: u16, fid: u8, total: u8, data: Bytes, addr: String) -> Option<Bytes> {
        if fid >= total {
            return None;
        }
        let now = Instant::now();
        self.items.retain(|_, v| now.duration_since(v.2) < Duration::from_secs(10));
        let e = self.items.entry(pid).or_insert_with(|| (Vec::new(), 0, now, String::new()));
        e.2 = now;
        if e.0.len() != total as usize {
            e.0 = vec![None; total as usize];
            e.1 = 1;
            if fid == 0 {
                e.3 = addr;
            }
            e.0[fid as usize] = Some(data);
            return None;
        }
        if e.0[fid as usize].is_some() {
            return None;
        }
        if fid == 0 {
            e.3 = addr;
        }
        e.0[fid as usize] = Some(data);
        e.1 += 1;
        if e.1 as usize != e.0.len() {
            return None;
        }
        let (parts, _, _, addr) = self.items.remove(&pid).unwrap();
        let total_len: usize = parts.iter().map(|p| p.as_ref().map(|b| b.len()).unwrap_or(0)).sum();
        if total_len == 0 {
            return None;
        }
        let mut out = Vec::with_capacity(total_len);
        for p in parts.iter().flatten() {
            out.extend_from_slice(p);
        }
        self.last_addr = addr;
        Some(Bytes::from(out))
    }
    fn take_addr(&mut self) -> String {
        std::mem::take(&mut self.last_addr)
    }
}

// ------------------------------------------------------------ TCP

fn tcp_request(addr: &str) -> Vec<u8> {
    let pad = padding(64, 512);
    let mut b = Vec::with_capacity(16 + addr.len() + pad.len());
    put_varint(&mut b, FRAME_TCP_REQUEST);
    put_varint(&mut b, addr.len() as u64);
    b.extend_from_slice(addr.as_bytes());
    put_varint(&mut b, pad.len() as u64);
    b.extend_from_slice(&pad);
    b
}

fn tcp_response(b: &[u8]) -> io::Result<Option<usize>> {
    if b.is_empty() {
        return Ok(None);
    }
    let ok = b[0] == 0;
    let mut pos = 1;
    let Some((ml, n)) = util::get_varint(&b[pos..]) else { return Ok(None) };
    if ml > 2048 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid message length"));
    }
    pos += n;
    if b.len() < pos + ml as usize {
        return Ok(None);
    }
    let msg = String::from_utf8_lossy(&b[pos..pos + ml as usize]).into_owned();
    pos += ml as usize;
    let Some((pl, n)) = util::get_varint(&b[pos..]) else { return Ok(None) };
    if pl > 4096 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid padding length"));
    }
    pos += n;
    if b.len() < pos + pl as usize {
        return Ok(None);
    }
    pos += pl as usize;
    if !ok {
        return Err(io_err(format!("remote error: {msg}")));
    }
    Ok(Some(pos))
}

struct Hy2Stream {
    inner: QStream,
    _conn: Arc<Hy2Conn>,
}

impl tokio::io::AsyncRead for Hy2Stream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Hy2Stream {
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

struct Hy2Udp {
    conn: Arc<Hy2Conn>,
    id: u32,
    rx: tokio::sync::Mutex<mpsc::Receiver<(Bytes, Address)>>,
    packet_id: AtomicU32,
    mtu: usize,
    closed: AtomicBool,
}

impl Hy2Udp {
    fn header(&self, pid: u16, fid: u8, count: u8, addr: &str, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&pid.to_be_bytes());
        out.push(fid);
        out.push(count);
        put_varint(out, addr.len() as u64);
        out.extend_from_slice(addr.as_bytes());
    }

    fn send_frags(&self, pid: u16, addr: &str, p: &[u8], max_packet: usize) -> Result<(), SendDatagramError> {
        let hs = 8 + varint_len(addr.len() as u64) + addr.len();
        let mtu = max_packet.saturating_sub(hs).max(1);
        let count = p.len().div_ceil(mtu);
        for (i, chunk) in p.chunks(mtu).enumerate() {
            let mut b = Vec::with_capacity(hs + chunk.len());
            self.header(pid, i as u8, count as u8, addr, &mut b);
            b.extend_from_slice(chunk);
            self.conn.conn.send_datagram(Bytes::from(b))?;
        }
        Ok(())
    }
}

impl Drop for Hy2Udp {
    fn drop(&mut self) {
        self.conn.sessions.lock().remove(&self.id);
    }
}

#[async_trait]
impl Datagram for Hy2Udp {
    async fn send_to(&self, p: &[u8], dst: &Address) -> io::Result<usize> {
        if self.closed.load(Ordering::Relaxed) || !self.conn.active() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection"));
        }
        if p.len() > MAX_UDP_SIZE {
            return Err(io_err(format!("DATAGRAM frame too large (max {MAX_UDP_SIZE} bytes)")));
        }
        let pid = ((self.packet_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1)) % 65535) as u16;
        let addr = dst.to_string();
        let hs = 8 + varint_len(addr.len() as u64) + addr.len();
        let res = if p.len() > self.mtu.saturating_sub(hs) {
            self.send_frags(pid, &addr, p, self.mtu)
        } else {
            let mut b = Vec::with_capacity(hs + p.len());
            self.header(pid, 0, 1, &addr, &mut b);
            b.extend_from_slice(p);
            self.conn.conn.send_datagram(Bytes::from(b))
        };
        match res {
            Ok(()) => Ok(p.len()),
            Err(SendDatagramError::TooLarge) => {
                let max = self.conn.conn.max_datagram_size().unwrap_or(1100);
                self.send_frags(pid, &addr, p, max).map_err(|e| io_err(e.to_string()))?;
                Ok(p.len())
            }
            Err(e) => Err(io_err(e.to_string())),
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut rx = self.rx.lock().await;
        match rx.recv().await {
            Some((d, a)) => {
                let n = d.len().min(buf.len());
                buf[..n].copy_from_slice(&d[..n]);
                Ok((n, a))
            }
            None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "io: read/write on closed pipe")),
        }
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.conn._endpoint.local_addr()
    }

    async fn close(&self) -> io::Result<()> {
        self.closed.store(true, Ordering::Relaxed);
        self.conn.sessions.lock().remove(&self.id);
        Ok(())
    }
}

#[async_trait]
impl Outbound for Hysteria2 {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        let c = self.offer().await?;
        let (send, recv) = c.conn.open_bi().await.map_err(quic::conn_err)?;
        let addr = dst.to_string();
        let inner = QStream::new(send, recv).with_prefix(tcp_request(&addr)).with_response(tcp_response);
        Ok(Box::new(Hy2Stream { inner, _conn: c }))
    }

    async fn dial_udp(&self, dst: &Address) -> io::Result<BoxDatagram> {
        // mihomo ResolveUDP
        if let Address::Domain(..) = dst {
            resolve_udp(dst, &self.cfg.dial).await?;
        }
        let c = self.offer().await?;
        if !c.udp_enabled {
            return Err(io_err("UDP disabled by server"));
        }
        let (tx, rx) = mpsc::channel(256);
        let id = {
            let mut s = c.sessions.lock();
            if !c.active() {
                return Err(io_err("use of closed network connection"));
            }
            let id = c.next_session.fetch_add(1, Ordering::Relaxed);
            s.insert(id, Session { tx, defrag: Defrag::default() });
            id
        };
        Ok(Box::new(Hy2Udp {
            conn: c,
            id,
            rx: tokio::sync::Mutex::new(rx),
            packet_id: AtomicU32::new(0),
            mtu: self.cfg.udp_mtu,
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
    fn parse_options() {
        let ob = mk("name: a\nserver: 1.2.3.4\nport: 443\npassword: p\n").unwrap();
        assert_eq!(ob.info().kind, "Hysteria2");
        assert_eq!(ob.info().addr, "1.2.3.4:443");
        assert!(mk("name: a\nserver: 1.2.3.4\npassword: p\n").is_err()); // invalid port
        let ob = mk("name: a\nserver: h\nports: 1000-1002\npassword: p\n").unwrap();
        assert_eq!(ob.info().addr, "h:0");
        assert!(mk("name: a\nserver: h\nport: 1\nobfs: salamander\n").is_err());
        assert!(mk("name: a\nserver: h\nport: 1\nobfs: foo\nobfs-password: x\n").is_err());
        assert!(mk("name: a\nserver: h\nport: 1\nobfs: gecko\nobfs-password: x\nobfs-min-packet-size: 3000\n").is_err());
        assert!(mk("name: a\nserver: h\nport: 1\nports: 'x'\n").is_err());
        assert!(mk("name: a\nserver: h\nports: 1-2\nrealm-opts: {enable: true}\n").is_err());
    }

    #[test]
    fn tcp_frames() {
        let r = tcp_request("example.com:443");
        assert_eq!(&r[..2], &[0x44, 0x01]);
        assert_eq!(r[2] as usize, "example.com:443".len());
        assert_eq!(&r[3..18], b"example.com:443");
        let (pl, n) = util::get_varint(&r[18..]).unwrap();
        assert!((64..512).contains(&(pl as usize)));
        assert_eq!(r.len(), 18 + n + pl as usize);
        // response: ok, msg "", padding 3, then payload
        let resp = [0u8, 0, 3, b'x', b'x', b'x', b'D'];
        assert_eq!(tcp_response(&resp[..3]).unwrap(), None);
        assert_eq!(tcp_response(&resp).unwrap(), Some(6));
        let bad = [1u8, 2, b'n', b'o', 0];
        assert!(tcp_response(&bad).is_err());
    }

    #[test]
    fn udp_decode_and_defrag() {
        let mut b = vec![0, 0, 0, 7, 0, 9, 0, 2];
        put_varint(&mut b, 9);
        b.extend_from_slice(b"1.2.3.4:5");
        b.extend_from_slice(b"abc");
        let m = decode_udp(&b).unwrap();
        assert_eq!((m.session, m.packet_id, m.frag_id, m.frag_count), (7, 9, 0, 2));
        assert_eq!(&b[m.data_off..], b"abc");
        let mut d = Defrag::default();
        assert!(d.feed(9, 1, 2, Bytes::from_static(b"def"), "1.2.3.4:5".into()).is_none());
        let out = d.feed(9, 0, 2, Bytes::from_static(b"abc"), "1.2.3.4:5".into()).unwrap();
        assert_eq!(&out[..], b"abcdef");
        assert_eq!(d.take_addr(), "1.2.3.4:5");
    }
}
