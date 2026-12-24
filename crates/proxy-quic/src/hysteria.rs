//! `type: hysteria` (v1; mihomo `adapter/outbound/hysteria.go`,
//! `transport/hysteria/{core,transport,conns,obfs,congestion}`).

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use bytes::Bytes;
use parking_lot::Mutex;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{Connection, Endpoint, RecvStream, SendDatagramError, SendStream};
use tokio::sync::mpsc;

use proxy_core::addr::{join_host_port, Address};
use proxy_core::dialer::{bind_udp_for, resolve_udp, DialOpts};
use proxy_core::opts::{OptError, OptResult, Opts};
use proxy_core::outbound::{io_err, ArcOutbound, BoxDatagram, BoxStream, Datagram, Outbound, OutboundInfo};
use proxy_core::tls::TlsOptions;

use crate::cc::{Brutal, BrutalKind, CcSwitch, SwitchableFactory};
use crate::quic::{self, alive, QStream, QuicParams, SocketKind};
use crate::socket::{Obfs, XPlus};
use crate::util;

const MBPS_TO_BPS: i64 = 125000;
const DEFAULT_STREAM_WINDOW: u64 = 15728640;
const DEFAULT_CONN_WINDOW: u64 = 67108864;
const PROTOCOL_VERSION: u8 = 3;
const PROTOCOL_TIMEOUT: Duration = Duration::from_secs(10);
const CLOSE_PROTOCOL: u32 = 1;
const CLOSE_AUTH: u32 = 2;

struct Cfg {
    server: String,
    port: u16,
    ports: String,
    protocol: String,
    dial: DialOpts,
    crypto: Arc<QuicClientConfig>,
    params: QuicParams,
    server_name: String,
    auth: Vec<u8>,
    up: u64,
    down: u64,
    obfs: Option<Vec<u8>>,
    hop_interval: Duration,
    fast_open: bool,
}

pub struct Hysteria {
    info: OutboundInfo,
    cfg: Arc<Cfg>,
    conn: tokio::sync::Mutex<Option<Arc<HyConn>>>,
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let name = o.req_str("name")?;
    let server = o.req_str("server")?;
    let port_i = o.int_or("port", 0)?;
    let port = u16::try_from(port_i).map_err(|_| OptError(format!("invalid port {port_i}")))?;
    let addr = join_host_port(&server, port);
    let up_s = o.req_str("up")?;
    let down_s = o.req_str("down")?;
    let dial = DialOpts::from_opts(o)?;

    util::check_ech(o, &name)?;
    let sni = o.string("sni")?;
    let mut tls = TlsOptions::from_opts(o, "sni")?;
    tls.server_name = if sni.is_empty() { server.clone() } else { sni };
    let alpn = if o.get("alpn").is_some() { tls.alpn.clone() } else { vec!["hysteria".to_string()] };
    let crypto = quic::tls_config(&tls, &alpn, false, true)?;

    let rwc = o.int_or("recv-window-conn", 0)?.max(0) as u64;
    let rw = o.int_or("recv-window", 0)?.max(0) as u64;
    // upstream checks ReceiveWindow (not ReceiveWindowConn) for the stream
    // defaults too; a zero quic-go window means quic-go's own default (6 MiB max)
    let stream_window = if rw == 0 { DEFAULT_STREAM_WINDOW } else if rwc == 0 { 6 << 20 } else { rwc };
    let conn_window = if rw == 0 { DEFAULT_CONN_WINDOW } else { rw };
    let params = QuicParams {
        stream_window,
        conn_window,
        idle: Duration::from_secs(30),
        keepalive: Some(Duration::from_secs(10)),
        max_bidi: 100,
        max_uni: 100,
        datagrams: true,
        mtu_discovery: !o.flag("disable-mtu-discovery")?,
        max_datagram_frame: None,
    };

    let mut protocol = o.string("protocol")?;
    let op = o.string("obfs-protocol")?;
    if !op.is_empty() {
        protocol = op;
    }
    if protocol.is_empty() {
        protocol = "udp".into();
    }
    let mut hop = o.int_or("hop-interval", 0)?;
    if hop == 0 {
        hop = 10;
    }

    let auth = match o.string("auth")? {
        a if !a.is_empty() => base64::engine::general_purpose::STANDARD
            .decode(a.as_bytes())
            .map_err(|e| OptError(format!("illegal base64 data: {e}")))?,
        _ => o.string("auth-str")?.into_bytes(),
    };
    let obfs = o.string("obfs")?;

    let mut up = util::string_to_bps(&up_s);
    if up == 0 {
        return Err(OptError(format!("invaild upload speed: {up_s}")));
    }
    let mut down = util::string_to_bps(&down_s);
    if down == 0 {
        return Err(OptError(format!("invaild download speed: {down_s}")));
    }
    let us = o.int_or("up-speed", 0)?;
    if us != 0 {
        up = (us * MBPS_TO_BPS) as u64;
    }
    let ds = o.int_or("down-speed", 0)?;
    if ds != 0 {
        down = (ds * MBPS_TO_BPS) as u64;
    }
    let _ = o.flag("udp")?;
    let cfg = Cfg {
        server,
        port,
        ports: o.string("ports")?,
        protocol,
        dial,
        crypto,
        params,
        server_name: tls.server_name.clone(),
        auth,
        up,
        down,
        obfs: if obfs.is_empty() { None } else { Some(obfs.into_bytes()) },
        hop_interval: Duration::from_secs(hop.max(1) as u64),
        fast_open: o.flag("fast-open")?,
    };
    Ok(Arc::new(Hysteria {
        info: OutboundInfo { name, addr, kind: "Hysteria", udp: true },
        cfg: Arc::new(cfg),
        conn: tokio::sync::Mutex::new(None),
    }))
}

// ------------------------------------------------------------ connection

struct UdpMsg {
    session: u32,
    host: String,
    port: u16,
    msg_id: u16,
    frag_id: u8,
    frag_count: u8,
    data: Bytes,
}

impl UdpMsg {
    fn header_size(host: &str) -> usize {
        4 + 2 + host.len() + 2 + 2 + 1 + 1 + 2
    }
    fn pack(session: u32, host: &str, port: u16, msg_id: u16, fid: u8, count: u8, data: &[u8]) -> Bytes {
        let mut b = Vec::with_capacity(Self::header_size(host) + data.len());
        b.extend_from_slice(&session.to_be_bytes());
        b.extend_from_slice(&(host.len() as u16).to_be_bytes());
        b.extend_from_slice(host.as_bytes());
        b.extend_from_slice(&port.to_be_bytes());
        b.extend_from_slice(&msg_id.to_be_bytes());
        b.push(fid);
        b.push(count);
        b.extend_from_slice(&(data.len() as u16).to_be_bytes());
        b.extend_from_slice(data);
        Bytes::from(b)
    }
    fn unpack(d: &Bytes) -> Option<UdpMsg> {
        let b = &d[..];
        if b.len() < 6 {
            return None;
        }
        let session = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        let hl = u16::from_be_bytes([b[4], b[5]]) as usize;
        let mut p = 6 + hl;
        if b.len() < p + 8 {
            return None;
        }
        let host = String::from_utf8_lossy(&b[6..6 + hl]).into_owned();
        let port = u16::from_be_bytes([b[p], b[p + 1]]);
        let msg_id = u16::from_be_bytes([b[p + 2], b[p + 3]]);
        let (frag_id, frag_count) = (b[p + 4], b[p + 5]);
        let dl = u16::from_be_bytes([b[p + 6], b[p + 7]]) as usize;
        p += 8;
        if b.len() - p != dl {
            return None;
        }
        Some(UdpMsg { session, host, port, msg_id, frag_id, frag_count, data: d.slice(p..) })
    }
}

/// hysteria v1 `defragger` (one per client, last message id only).
#[derive(Default)]
struct Defrag {
    msg_id: u16,
    frags: Vec<Option<UdpMsg>>,
    count: u8,
}

impl Defrag {
    fn feed(&mut self, m: UdpMsg) -> Option<UdpMsg> {
        if m.frag_count <= 1 {
            return Some(m);
        }
        if m.frag_id >= m.frag_count {
            return None;
        }
        let fid = m.frag_id as usize;
        if m.msg_id != self.msg_id {
            self.msg_id = m.msg_id;
            self.frags = (0..m.frag_count).map(|_| None).collect();
            self.count = 1;
            self.frags[fid] = Some(m);
        } else if fid < self.frags.len() && self.frags[fid].is_none() {
            let tmpl = (m.session, m.host.clone(), m.port, m.msg_id);
            self.frags[fid] = Some(m);
            self.count += 1;
            if self.count as usize == self.frags.len() {
                let mut data = Vec::new();
                for f in self.frags.iter().flatten() {
                    data.extend_from_slice(&f.data);
                }
                // the returned message keeps the last fragment's header (Go: `m`)
                return Some(UdpMsg {
                    session: tmpl.0,
                    host: tmpl.1,
                    port: tmpl.2,
                    msg_id: tmpl.3,
                    frag_id: 0,
                    frag_count: 1,
                    data: Bytes::from(data),
                });
            }
        }
        None
    }
}

pub(crate) struct HyConn {
    conn: Connection,
    _endpoint: Endpoint,
    _control: Mutex<Option<(SendStream, RecvStream)>>,
    sessions: Mutex<HashMap<u32, mpsc::Sender<(Bytes, Address)>>>,
    done: AtomicBool,
}

impl Drop for HyConn {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
    }
}

impl HyConn {
    fn active(&self) -> bool {
        !self.done.load(Ordering::Relaxed) && alive(&self.conn)
    }
}

async fn connect(cfg: Arc<Cfg>) -> io::Result<Arc<HyConn>> {
    let switch = CcSwitch::new();
    let transport = cfg.params.transport(Arc::new(SwitchableFactory { switch: switch.clone() }));
    let xplus = cfg.obfs.as_ref().map(|k| XPlus::new(k));
    let mut hop_ports = Vec::new();
    let kind = match cfg.protocol.as_str() {
        "udp" => {
            if !cfg.ports.is_empty() {
                hop_ports = util::hy1_parse_ports(&cfg.ports)?;
            }
            match xplus {
                Some(x) => SocketKind::Wrapped { obfs: Obfs::XPlus(x), hop_ports: hop_ports.clone() },
                None if !hop_ports.is_empty() => SocketKind::Wrapped { obfs: Obfs::None, hop_ports: hop_ports.clone() },
                None => SocketKind::Plain,
            }
        }
        "wechat-video" => SocketKind::Wrapped {
            obfs: Obfs::WeChat(xplus, AtomicU32::new(util::fast_rand() as u32 & 0xffff)),
            hop_ports: Vec::new(),
        },
        "faketcp" => return Err(io_err("hysteria: faketcp protocol is not supported (needs raw sockets)")),
        p => return Err(io_err(format!("unsupported protocol: {p}"))),
    };
    let d = quic::dial(&cfg.server, cfg.port, &cfg.dial, kind, cfg.crypto.clone(), transport, &cfg.server_name, false).await?;
    let conn = d.conn.clone();
    let hello = async {
        let (mut send, mut recv) = conn.open_bi().await.map_err(quic::conn_err)?;
        let mut req = Vec::with_capacity(19 + cfg.auth.len());
        req.push(PROTOCOL_VERSION);
        req.extend_from_slice(&cfg.up.to_be_bytes());
        req.extend_from_slice(&cfg.down.to_be_bytes());
        req.extend_from_slice(&(cfg.auth.len() as u16).to_be_bytes());
        req.extend_from_slice(&cfg.auth);
        send.write_all(&req).await.map_err(quic::write_err)?;
        let mut h = [0u8; 19];
        recv.read_exact(&mut h).await.map_err(|e| io_err(e.to_string()))?;
        let ok = h[0] == 1;
        let recv_bps = u64::from_be_bytes(h[9..17].try_into().unwrap());
        let ml = u16::from_be_bytes([h[17], h[18]]) as usize;
        let mut msg = vec![0u8; ml];
        if ml > 0 {
            recv.read_exact(&mut msg).await.map_err(|e| io_err(e.to_string()))?;
        }
        Ok::<_, io::Error>((ok, recv_bps, String::from_utf8_lossy(&msg).into_owned(), send, recv))
    };
    let (ok, recv_bps, msg, send, recv) = match tokio::time::timeout(PROTOCOL_TIMEOUT, hello).await {
        Ok(Ok(x)) => x,
        Ok(Err(e)) => {
            // the server closes with closeErrorCodeAuth right after a failed
            // hello; quinn drops the unread hello, so report it from the code
            if let Some(quinn::ConnectionError::ApplicationClosed(ac)) = conn.close_reason() {
                if ac.error_code == quinn::VarInt::from_u32(CLOSE_AUTH) {
                    return Err(io_err(format!("auth error: {}", String::from_utf8_lossy(&ac.reason))));
                }
            }
            conn.close(CLOSE_PROTOCOL.into(), b"protocol error");
            return Err(e);
        }
        Err(_) => {
            conn.close(CLOSE_PROTOCOL.into(), b"protocol error");
            return Err(io::Error::new(io::ErrorKind::TimedOut, "context deadline exceeded"));
        }
    };
    if !ok {
        conn.close(CLOSE_AUTH.into(), b"auth error");
        return Err(io_err(format!("auth error: {msg}")));
    }
    switch.set(Box::new(Brutal::new(recv_bps, BrutalKind::Hy1)));
    let hc = Arc::new(HyConn {
        conn: conn.clone(),
        _endpoint: d.endpoint,
        _control: Mutex::new(Some((send, recv))),
        sessions: Mutex::new(HashMap::new()),
        done: AtomicBool::new(false),
    });
    {
        let weak = Arc::downgrade(&hc);
        let conn = conn.clone();
        tokio::spawn(async move {
            let mut defrag = Defrag::default();
            while let Ok(d) = conn.read_datagram().await {
                let Some(m) = UdpMsg::unpack(&d) else { continue };
                let Some(m) = defrag.feed(m) else { continue };
                let Some(hc) = weak.upgrade() else { break };
                let s = hc.sessions.lock();
                if let Some(tx) = s.get(&m.session) {
                    let a = Address::from_host_port(&m.host, m.port);
                    let _ = tx.try_send((m.data, a));
                }
            }
            if let Some(hc) = weak.upgrade() {
                hc.done.store(true, Ordering::Relaxed);
                hc.sessions.lock().clear();
            }
        });
    }
    // hysteria v1 hopping: new local socket + random port every interval
    if let (Some(sock), false) = (d.socket.clone(), hop_ports.is_empty()) {
        if let Some(h) = sock.hop() {
            h.pick();
        }
        let weak = Arc::downgrade(&hc);
        let (dial, ip, every) = (cfg.dial.clone(), d.server.ip(), cfg.hop_interval);
        tokio::spawn(async move {
            let mut t = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
            loop {
                t.tick().await;
                match weak.upgrade() {
                    Some(c) if c.active() => {}
                    _ => return,
                }
                if let Ok(s) = bind_udp_for(ip, &dial).await {
                    let _ = sock.rotate(s);
                }
            }
        });
    }
    Ok(hc)
}

impl Hysteria {
    async fn open(&self) -> io::Result<(Arc<HyConn>, SendStream, RecvStream)> {
        let mut g = self.conn.lock().await;
        if let Some(c) = g.as_ref() {
            if c.active() {
                if let Ok((s, r)) = c.conn.open_bi().await {
                    return Ok((c.clone(), s, r));
                }
            }
        }
        *g = None;
        let c = connect(self.cfg.clone()).await?;
        *g = Some(c.clone());
        let (s, r) = c.conn.open_bi().await.map_err(quic::conn_err)?;
        Ok((c, s, r))
    }
}

fn server_response(b: &[u8]) -> io::Result<Option<usize>> {
    if b.len() < 7 {
        return Ok(None);
    }
    let ml = u16::from_be_bytes([b[5], b[6]]) as usize;
    if b.len() < 7 + ml {
        return Ok(None);
    }
    if b[0] != 1 {
        return Err(io_err(format!("connection rejected: {}", String::from_utf8_lossy(&b[7..7 + ml]))));
    }
    Ok(Some(7 + ml))
}

fn client_request(udp: bool, host: &str, port: u16) -> Vec<u8> {
    let mut b = Vec::with_capacity(5 + host.len());
    b.push(udp as u8);
    b.extend_from_slice(&(host.len() as u16).to_be_bytes());
    b.extend_from_slice(host.as_bytes());
    b.extend_from_slice(&port.to_be_bytes());
    b
}

struct HyStream {
    inner: QStream,
    _conn: Arc<HyConn>,
}

impl tokio::io::AsyncRead for HyStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for HyStream {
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

struct HyUdp {
    conn: Arc<HyConn>,
    session: u32,
    rx: tokio::sync::Mutex<mpsc::Receiver<(Bytes, Address)>>,
    closed: Arc<AtomicBool>,
    _send: Mutex<Option<SendStream>>,
}

impl Drop for HyUdp {
    fn drop(&mut self) {
        self.conn.sessions.lock().remove(&self.session);
    }
}

#[async_trait]
impl Datagram for HyUdp {
    async fn send_to(&self, p: &[u8], dst: &Address) -> io::Result<usize> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "closed"));
        }
        let host = dst.host();
        let port = dst.port();
        let d = UdpMsg::pack(self.session, &host, port, 0, 0, 1, p);
        match self.conn.conn.send_datagram(d) {
            Ok(()) => Ok(p.len()),
            Err(SendDatagramError::TooLarge) => {
                let max = self.conn.conn.max_datagram_size().unwrap_or(1100);
                let msg_id = util::rand_below(0xffff) as u16 + 1;
                let mp = max.saturating_sub(UdpMsg::header_size(&host)).max(1);
                let count = p.len().div_ceil(mp) as u8;
                for (i, c) in p.chunks(mp).enumerate() {
                    self.conn
                        .conn
                        .send_datagram(UdpMsg::pack(self.session, &host, port, msg_id, i as u8, count, c))
                        .map_err(|e| io_err(e.to_string()))?;
                }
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
            None => Err(io_err("closed")),
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.conn._endpoint.local_addr()
    }

    async fn close(&self) -> io::Result<()> {
        self.closed.store(true, Ordering::Relaxed);
        self.conn.sessions.lock().remove(&self.session);
        if let Some(mut s) = self._send.lock().take() {
            let _ = s.finish();
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for Hysteria {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        let (c, mut send, mut recv) = self.open().await?;
        let host = dst.host();
        send.write_all(&client_request(false, &host, dst.port())).await.map_err(quic::write_err)?;
        let inner = if self.cfg.fast_open {
            QStream::new(send, recv).with_response(server_response)
        } else {
            let left = quic::read_response(&mut recv, server_response).await?;
            QStream::new(send, recv).with_leftover(left)
        };
        Ok(Box::new(HyStream { inner, _conn: c }))
    }

    async fn dial_udp(&self, dst: &Address) -> io::Result<BoxDatagram> {
        if let Address::Domain(..) = dst {
            resolve_udp(dst, &self.cfg.dial).await?;
        }
        let (c, mut send, mut recv) = self.open().await?;
        send.write_all(&client_request(true, "", 0)).await.map_err(quic::write_err)?;
        let mut h = [0u8; 7];
        recv.read_exact(&mut h).await.map_err(|e| io_err(e.to_string()))?;
        let ml = u16::from_be_bytes([h[5], h[6]]) as usize;
        let mut msg = vec![0u8; ml];
        if ml > 0 {
            recv.read_exact(&mut msg).await.map_err(|e| io_err(e.to_string()))?;
        }
        if h[0] != 1 {
            return Err(io_err(format!("connection rejected: {}", String::from_utf8_lossy(&msg))));
        }
        let session = u32::from_be_bytes([h[1], h[2], h[3], h[4]]);
        let (tx, rx) = mpsc::channel(1024);
        c.sessions.lock().insert(session, tx);
        let closed = Arc::new(AtomicBool::new(false));
        // Hold(): the session ends when the stream does
        {
            let weak = Arc::downgrade(&c);
            let closed = closed.clone();
            tokio::spawn(async move {
                let mut b = [0u8; 1024];
                while let Ok(Some(_)) = recv.read(&mut b).await {}
                closed.store(true, Ordering::Relaxed);
                if let Some(c) = weak.upgrade() {
                    c.sessions.lock().remove(&session);
                }
            });
        }
        Ok(Box::new(HyUdp { conn: c, session, rx: tokio::sync::Mutex::new(rx), closed, _send: Mutex::new(Some(send)) }))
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
        let ob = mk("name: a\nserver: h\nport: 443\nup: 10\ndown: 100\nauth-str: x\n").unwrap();
        assert_eq!(ob.info().kind, "Hysteria");
        assert!(mk("name: a\nserver: h\nport: 443\ndown: 100\n").is_err()); // up required
        assert!(mk("name: a\nserver: h\nport: 443\nup: x\ndown: 100\n").is_err());
        assert!(mk("name: a\nserver: h\nport: 443\nup: 1\ndown: 1\nauth: '%%'\n").is_err());
    }

    #[test]
    fn udp_message() {
        let b = UdpMsg::pack(5, "1.1.1.1", 53, 0, 0, 1, b"q");
        let m = UdpMsg::unpack(&b).unwrap();
        assert_eq!((m.session, m.host.as_str(), m.port, &m.data[..]), (5, "1.1.1.1", 53, &b"q"[..]));
        let mut d = Defrag::default();
        let f = |i: u8, s: &'static [u8]| UdpMsg {
            session: 1,
            host: "h".into(),
            port: 1,
            msg_id: 7,
            frag_id: i,
            frag_count: 2,
            data: Bytes::from_static(s),
        };
        assert!(d.feed(f(1, b"b")).is_none());
        let m = d.feed(f(0, b"a")).unwrap();
        assert_eq!(&m.data[..], b"ab");
        assert_eq!(server_response(&[1, 0, 0, 0, 9, 0, 0]).unwrap(), Some(7));
        assert!(server_response(&[0, 0, 0, 0, 0, 0, 2, b'n', b'o']).is_err());
    }
}
