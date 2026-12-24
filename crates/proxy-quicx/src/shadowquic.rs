//! ShadowQUIC (mihomo adapter/outbound/shadowquic.go, transport/shadowquic):
//! QUIC authenticated by JLS (jls.rs). TCP: a bidirectional stream per
//! connection starting with `0x01 | SOCKS address`. UDP: an associate
//! request on a control stream that carries `SOCKS address | u16 id`
//! bindings in both directions; packets travel as QUIC datagrams
//! (`u16 id | payload`) or, with `udp-over-stream`, on one unidirectional
//! stream per destination (`u16 id`, then `u16 length | payload`).

use std::collections::{HashMap, HashSet};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use parking_lot::Mutex;
use proxy_core::dialer::DialOpts;
use proxy_core::outbound::io_err;
use proxy_core::{Address, ArcOutbound, BoxDatagram, BoxStream, Datagram, OptError, OptResult, Opts, Outbound, OutboundInfo};
use quinn::{Connection, RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Notify};

use crate::jls::JlsConfig;
use crate::quic::{self, conn_err, write_err, CcSwitch, QuicConn, QuicParams, SwitchFactory, SwitchSlot};

const CMD_CONNECT: u8 = 0x01;
const CMD_ASSOCIATE_DATAGRAM: u8 = 0x03;
const CMD_ASSOCIATE_STREAM: u8 = 0x04;
const CMD_EXTENSION: u8 = 0xff;
const MAX_UDP: usize = 0xffff;
const MAX_PENDING_PER_ID: usize = 32;
const PACKET_QUEUE: usize = 128;
const BRUTAL_OPCODE: u64 = 0x6d69686f6d6f0001;
const BRUTAL_TIMEOUT: Duration = Duration::from_secs(10);

/// utils.StringToBps.
pub fn string_to_bps(s: &str) -> u64 {
    if s.is_empty() {
        return 0;
    }
    if let Ok(v) = s.parse::<i64>() {
        return string_to_bps(&format!("{v} Mbps"));
    }
    // ^(\d+)\s*([KMGT]?)([Bb])ps$
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return 0;
    }
    let num: u64 = s[..i].parse().unwrap_or(0);
    let mut j = i;
    while j < b.len() && (b[j] == b' ' || b[j] == b'\t' || b[j] == b'\n' || b[j] == b'\r' || b[j] == 0x0c || b[j] == 0x0b) {
        j += 1;
    }
    let rest = &s[j..];
    let (unit, rest) = match rest.chars().next() {
        Some(c @ ('K' | 'M' | 'G' | 'T')) => (c, &rest[1..]),
        _ => (' ', rest),
    };
    let bits = match rest {
        "bps" => true,
        "Bps" => false,
        _ => return 0,
    };
    let mut n: u64 = match unit {
        'T' => 1_000_000_000_000,
        'G' => 1_000_000_000,
        'M' => 1_000_000,
        'K' => 1_000,
        _ => 1,
    };
    n = n.wrapping_mul(num);
    if bits {
        n /= 8;
    }
    n
}

/// shadowquic.ParseQUICVersion: true for v2.
fn parse_version(v: &str) -> OptResult<bool> {
    let n = v.trim().to_ascii_lowercase().replace('_', "-");
    match n.as_str() {
        "v1" | "1" | "rfc9000" | "rfc-9000" => Ok(false),
        "v2" | "2" | "rfc9369" | "rfc-9369" => Ok(true),
        _ => Err(OptError(format!("unsupported QUIC version {v:?} (supported: v1, v2)"))),
    }
}

struct Cfg {
    server: String,
    port: u16,
    sni: String,
    dial: DialOpts,
    jls: Arc<JlsConfig>,
    params: QuicParams,
    udp_over_stream: bool,
    cc: String,
    cwnd: i64,
    bbr_profile: String,
    send_bps: u64,
    recv_bps: u64,
}

pub struct ShadowQuic {
    info: OutboundInfo,
    cfg: Arc<Cfg>,
    state: tokio::sync::Mutex<Option<Arc<ConnState>>>,
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let name = o.req_str("name")?;
    let server = o.req_str("server")?;
    let port = o.req_port("port")?;
    let mut sni = o.string("sni")?;
    if sni.is_empty() {
        sni = server.clone();
    }
    let alpn = match o.get("alpn") {
        Some(_) => o.str_list("alpn")?,
        None => vec!["h3".to_string()],
    };
    let mut versions = Vec::new();
    for v in o.str_list("quic-versions")? {
        let v2 = parse_version(&v)?;
        if !versions.contains(&v2) {
            versions.push(v2);
        }
    }
    // quic-go starts with the first configured version
    let v2 = versions.first().copied().unwrap_or(false);
    let rwc = o.int_or("recv-window-conn", 0)?;
    let rw = o.int_or("recv-window", 0)?;
    let mut max_streams = o.int_or("max-open-streams", 0)?;
    if max_streams == 0 {
        max_streams = 1024;
    }
    let mut cwnd = o.int_or("cwnd", 0)?;
    if cwnd == 0 {
        cwnd = 32;
    }
    let keep_alive = o.int_or("keep-alive-interval", 0)?;
    let cc = o.string("congestion-controller")?;
    let params = QuicParams {
        stream_window: if rwc == 0 { 15728640 } else { rwc as u64 },
        conn_window: if rw == 0 { 67108864 } else { rw as u64 },
        keep_alive: if keep_alive > 0 { Some(Duration::from_millis(keep_alive as u64)) } else { None },
        datagrams: true,
        mtu_discovery: !o.flag("disable-mtu-discovery")?,
        max_incoming_bidi: max_streams.max(0) as u64,
        max_incoming_uni: max_streams.max(0) as u64,
        ..Default::default()
    };
    let _ = o.int_or("max-datagram-frame-size", 0)?;
    let _ = o.flag("zero-rtt")?;
    let cfg = Arc::new(Cfg {
        server: server.clone(),
        port,
        sni,
        dial: DialOpts::from_opts(o)?,
        jls: Arc::new(JlsConfig { username: o.string("username")?, password: o.string("password")?, alpn, v2 }),
        params,
        udp_over_stream: o.flag("udp-over-stream")?,
        cc,
        cwnd,
        bbr_profile: o.string("bbr-profile")?,
        send_bps: string_to_bps(&o.string("up")?),
        recv_bps: string_to_bps(&o.string("down")?),
    });
    Ok(Arc::new(ShadowQuic {
        info: OutboundInfo { name, addr: proxy_core::addr::join_host_port(&server, port), kind: "ShadowQuic", udp: true },
        cfg,
        state: tokio::sync::Mutex::new(None),
    }))
}

// ------------------------------------------------------------- connection

struct RecvSlot {
    target: Option<(Weak<AssocInner>, Address)>,
    pending: Vec<Bytes>,
    ready: Arc<Notify>,
}

impl RecvSlot {
    fn new() -> RecvSlot {
        RecvSlot { target: None, pending: Vec::new(), ready: Arc::new(Notify::new()) }
    }
}

struct ConnState {
    q: QuicConn,
    next_id: Mutex<u16>,
    active_send: Mutex<HashSet<u16>>,
    recv: Mutex<HashMap<u16, RecvSlot>>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Drop for ConnState {
    fn drop(&mut self) {
        for t in self.tasks.lock().drain(..) {
            t.abort();
        }
    }
}

impl ConnState {
    fn conn(&self) -> &Connection {
        &self.q.conn
    }
    fn closed(&self) -> bool {
        self.q.conn.close_reason().is_some()
    }

    fn feed(&self, id: u16, payload: Bytes) {
        let mut recv = self.recv.lock();
        let slot = recv.entry(id).or_insert_with(RecvSlot::new);
        if let Some((assoc, addr)) = &slot.target {
            if let Some(a) = assoc.upgrade() {
                let addr = addr.clone();
                drop(recv);
                a.deliver(payload, addr);
            }
            return;
        }
        if slot.pending.len() < MAX_PENDING_PER_ID {
            slot.pending.push(payload);
        }
    }

    async fn wait_target(&self, id: u16) -> Option<(Weak<AssocInner>, Address)> {
        loop {
            let ready = {
                let mut recv = self.recv.lock();
                let slot = recv.entry(id).or_insert_with(RecvSlot::new);
                if let Some(t) = &slot.target {
                    return Some(t.clone());
                }
                slot.ready.clone()
            };
            let notified = ready.notified();
            // re-check under the lock before sleeping
            if let Some(t) = self.recv.lock().get(&id).and_then(|s| s.target.clone()) {
                return Some(t);
            }
            tokio::select! {
                _ = notified => {}
                _ = self.q.conn.closed() => return None,
            }
        }
    }

    fn store_recv(&self, id: u16, assoc: &Arc<AssocInner>, addr: Address) {
        let pending = {
            let mut recv = self.recv.lock();
            let slot = recv.entry(id).or_insert_with(RecvSlot::new);
            slot.target = Some((Arc::downgrade(assoc), addr.clone()));
            slot.ready.notify_waiters();
            std::mem::take(&mut slot.pending)
        };
        for p in pending {
            assoc.deliver(p, addr.clone());
        }
    }

    fn alloc_send_id(&self) -> io::Result<u16> {
        let mut active = self.active_send.lock();
        let mut next = self.next_id.lock();
        let start = *next;
        loop {
            let id = *next;
            *next = next.wrapping_add(1);
            if active.insert(id) {
                return Ok(id);
            }
            if *next == start {
                return Err(io_err("shadowquic: too many udp contexts"));
            }
        }
    }
}

async fn read_u16(r: &mut RecvStream) -> io::Result<u16> {
    let mut b = [0u8; 2];
    AsyncReadExt::read_exact(r, &mut b).await?;
    Ok(u16::from_be_bytes(b))
}

async fn handle_uni(state: Weak<ConnState>, mut s: RecvStream) {
    let Ok(id) = read_u16(&mut s).await else { return };
    let target = match state.upgrade() {
        Some(st) => st.wait_target(id).await,
        None => None,
    };
    let Some((assoc, addr)) = target else { return };
    loop {
        let Ok(len) = read_u16(&mut s).await else { break };
        let mut payload = vec![0u8; len as usize];
        if AsyncReadExt::read_exact(&mut s, &mut payload).await.is_err() {
            break;
        }
        match assoc.upgrade() {
            Some(a) => a.deliver(Bytes::from(payload), addr.clone()),
            None => break,
        }
    }
    let _ = s.stop(0u32.into());
}

impl ShadowQuic {
    async fn get_conn(&self) -> io::Result<Arc<ConnState>> {
        let mut g = self.state.lock().await;
        if let Some(s) = g.as_ref() {
            if !s.closed() {
                return Ok(s.clone());
            }
        }
        let cfg = &self.cfg;
        let slot = Arc::new(SwitchSlot::default());
        let mut params = cfg.params.clone();
        params.cc = Some(Arc::new(SwitchFactory { base: quic::cc_factory(&cfg.cc, cfg.cwnd, &cfg.bbr_profile), slot: slot.clone() }));
        let mut client = quinn::ClientConfig::new(cfg.jls.clone());
        client.transport_config(Arc::new(params.transport()));
        let q = quic::connect(quic::DialSpec {
            server: &cfg.server,
            port: cfg.port,
            dial: &cfg.dial,
            server_name: &cfg.sni,
            client,
            cid_len: 4,
            v2: cfg.jls.v2,
        })
        .await?;
        let st = Arc::new(ConnState {
            q,
            next_id: Mutex::new(0),
            active_send: Mutex::new(HashSet::new()),
            recv: Mutex::new(HashMap::new()),
            tasks: Mutex::new(Vec::new()),
        });
        let conn = st.conn().clone();
        let weak = Arc::downgrade(&st);
        let t1 = tokio::spawn(async move {
            while let Ok(d) = conn.read_datagram().await {
                if d.len() < 2 {
                    continue;
                }
                let id = u16::from_be_bytes([d[0], d[1]]);
                match weak.upgrade() {
                    Some(s) => s.feed(id, d.slice(2..)),
                    None => return,
                }
            }
        });
        let conn = st.conn().clone();
        let weak = Arc::downgrade(&st);
        let t2 = tokio::spawn(async move {
            while let Ok(s) = conn.accept_uni().await {
                tokio::spawn(handle_uni(weak.clone(), s));
            }
        });
        st.tasks.lock().extend([t1, t2]);
        if cfg.send_bps > 0 || cfg.recv_bps > 0 {
            let conn = st.conn().clone();
            let (send_bps, recv_bps, cwnd, profile) = (cfg.send_bps, cfg.recv_bps, cfg.cwnd, cfg.bbr_profile.clone());
            tokio::spawn(async move {
                let _ = tokio::time::timeout(BRUTAL_TIMEOUT, negotiate_brutal(conn, slot, send_bps, recv_bps, cwnd, profile)).await;
            });
        }
        *g = Some(st.clone());
        Ok(st)
    }
}

/// Client.negotiateBrutal: mihomo's private extension.
async fn negotiate_brutal(conn: Connection, slot: Arc<SwitchSlot>, send_bps: u64, recv_bps: u64, cwnd: i64, bbr_profile: String) -> io::Result<()> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(conn_err)?;
    let mut req = Vec::with_capacity(21);
    req.push(CMD_EXTENSION);
    req.extend_from_slice(&BRUTAL_OPCODE.to_be_bytes());
    req.extend_from_slice(&[1, 0, 0, 8]);
    req.extend_from_slice(&recv_bps.to_be_bytes());
    send.write_all(&req).await.map_err(write_err)?;
    let mut h = [0u8; 4];
    AsyncReadExt::read_exact(&mut recv, &mut h).await?;
    if h[0] != 1 {
        return Err(io_err("shadowquic: unsupported brutal negotiation version"));
    }
    let plen = u16::from_be_bytes([h[2], h[3]]) as usize;
    if !(8..=64).contains(&plen) {
        return Err(io_err("shadowquic: invalid brutal negotiation"));
    }
    let mut p = vec![0u8; plen];
    AsyncReadExt::read_exact(&mut recv, &mut p).await?;
    let rx = u64::from_be_bytes(p[..8].try_into().unwrap());
    let rx_auto = h[1] & 1 != 0;
    let mut tx = rx;
    if tx == 0 || tx > send_bps {
        tx = send_bps;
    }
    if !rx_auto && tx > 0 {
        slot.request(CcSwitch::Brutal(tx));
    } else {
        slot.request(CcSwitch::Bbr(cwnd, proxy_quic::bbr::Profile::named(&bbr_profile)));
    }
    let _ = send.finish();
    Ok(())
}

// ------------------------------------------------------------- TCP

struct QStream {
    send: SendStream,
    recv: RecvStream,
    _state: Arc<ConnState>,
}

impl AsyncRead for QStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.finish();
        Poll::Ready(Ok(()))
    }
}

impl Drop for QStream {
    fn drop(&mut self) {
        let _ = self.recv.stop(0u32.into());
        let _ = self.send.finish();
    }
}

// ------------------------------------------------------------- UDP

struct AssocInner {
    state: Arc<ConnState>,
    stream_mode: bool,
    control: tokio::sync::Mutex<SendStream>,
    tx: mpsc::Sender<(Bytes, Address)>,
    rx: tokio::sync::Mutex<mpsc::Receiver<(Bytes, Address)>>,
    send_ids: Mutex<HashMap<Vec<u8>, u16>>,
    uni: tokio::sync::Mutex<HashMap<Vec<u8>, SendStream>>,
    recv_ids: Mutex<HashSet<u16>>,
    closed: std::sync::atomic::AtomicBool,
    close_notify: Notify,
    control_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl AssocInner {
    fn deliver(&self, data: Bytes, addr: Address) {
        let _ = self.tx.try_send((data, addr));
    }

    fn shutdown(&self) {
        if self.closed.swap(true, std::sync::atomic::Ordering::AcqRel) {
            return;
        }
        self.close_notify.notify_waiters();
        if let Some(t) = self.control_task.lock().take() {
            t.abort();
        }
        let ids: Vec<u16> = self.send_ids.lock().values().copied().collect();
        {
            let mut active = self.state.active_send.lock();
            for id in ids {
                active.remove(&id);
            }
        }
        let rids: Vec<u16> = self.recv_ids.lock().drain().collect();
        let me = self as *const AssocInner;
        let mut recv = self.state.recv.lock();
        for id in rids {
            let mine = recv
                .get(&id)
                .and_then(|s| s.target.as_ref())
                .map(|(w, _)| w.as_ptr() == me)
                .unwrap_or(false);
            if mine {
                recv.remove(&id);
            }
        }
    }
}

struct Assoc {
    inner: Arc<AssocInner>,
}

impl Drop for Assoc {
    fn drop(&mut self) {
        self.inner.shutdown();
        let inner = self.inner.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let mut c = inner.control.lock().await;
                let _ = c.finish();
                for (_, mut s) in inner.uni.lock().await.drain() {
                    let _ = s.finish();
                }
            });
        }
    }
}

async fn read_control(inner: Weak<AssocInner>, mut r: RecvStream) {
    loop {
        let addr = match Address::read_socks_from(&mut r).await {
            Ok(a) => a,
            Err(_) => break,
        };
        let Ok(id) = read_u16(&mut r).await else { break };
        let Some(a) = inner.upgrade() else { break };
        a.recv_ids.lock().insert(id);
        a.state.store_recv(id, &a, addr);
    }
    if let Some(a) = inner.upgrade() {
        a.shutdown();
    }
    let _ = r.stop(0u32.into());
}

#[async_trait]
impl Datagram for Assoc {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        if buf.len() > MAX_UDP {
            return Err(io_err("shadowquic: packet too large"));
        }
        let a = &self.inner;
        if a.closed.load(std::sync::atomic::Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection"));
        }
        let key = dst.socks_bytes();
        let existing = a.send_ids.lock().get(&key).copied();
        let id = match existing {
            Some(id) => id,
            None => {
                let mut c = a.control.lock().await;
                // re-check after taking the control lock
                let again = a.send_ids.lock().get(&key).copied();
                if let Some(id) = again {
                    id
                } else {
                    let id = a.state.alloc_send_id()?;
                    let mut m = key.clone();
                    m.extend_from_slice(&id.to_be_bytes());
                    if let Err(e) = c.write_all(&m).await {
                        a.state.active_send.lock().remove(&id);
                        return Err(write_err(e));
                    }
                    a.send_ids.lock().insert(key.clone(), id);
                    id
                }
            }
        };
        if a.stream_mode {
            let mut uni = a.uni.lock().await;
            if !uni.contains_key(&key) {
                let mut s = a.state.conn().open_uni().await.map_err(conn_err)?;
                s.write_all(&id.to_be_bytes()).await.map_err(write_err)?;
                uni.insert(key.clone(), s);
            }
            let s = uni.get_mut(&key).unwrap();
            let mut m = Vec::with_capacity(2 + buf.len());
            m.extend_from_slice(&(buf.len() as u16).to_be_bytes());
            m.extend_from_slice(buf);
            s.write_all(&m).await.map_err(write_err)?;
        } else {
            let mut m = Vec::with_capacity(2 + buf.len());
            m.extend_from_slice(&id.to_be_bytes());
            m.extend_from_slice(buf);
            a.state.conn().send_datagram(Bytes::from(m)).map_err(|e| io_err(e.to_string()))?;
        }
        Ok(buf.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let a = &self.inner;
        let mut rx = a.rx.lock().await;
        let closed = a.close_notify.notified();
        if a.closed.load(std::sync::atomic::Ordering::Acquire) {
            if let Ok((d, addr)) = rx.try_recv() {
                let n = d.len().min(buf.len());
                buf[..n].copy_from_slice(&d[..n]);
                return Ok((n, addr));
            }
            return Err(io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection"));
        }
        tokio::select! {
            r = rx.recv() => match r {
                Some((d, addr)) => {
                    let n = d.len().min(buf.len());
                    buf[..n].copy_from_slice(&d[..n]);
                    Ok((n, addr))
                }
                None => Err(io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection")),
            },
            _ = closed => Err(io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection")),
        }
    }

    async fn close(&self) -> io::Result<()> {
        self.inner.shutdown();
        let _ = self.inner.control.lock().await.finish();
        Ok(())
    }
}

#[async_trait]
impl Outbound for ShadowQuic {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        let st = self.get_conn().await?;
        let (mut send, recv) = st.conn().open_bi().await.map_err(conn_err)?;
        let mut req = Vec::with_capacity(1 + dst.socks_len());
        req.push(CMD_CONNECT);
        dst.write_socks(&mut req);
        send.write_all(&req).await.map_err(write_err)?;
        Ok(Box::new(QStream { send, recv, _state: st }))
    }

    async fn dial_udp(&self, _dst: &Address) -> io::Result<BoxDatagram> {
        let st = self.get_conn().await?;
        let (mut send, recv) = st.conn().open_bi().await.map_err(conn_err)?;
        let cmd = if self.cfg.udp_over_stream { CMD_ASSOCIATE_STREAM } else { CMD_ASSOCIATE_DATAGRAM };
        send.write_all(&[cmd, 1, 0, 0, 0, 0, 0, 0]).await.map_err(write_err)?;
        let (tx, rx) = mpsc::channel(PACKET_QUEUE);
        let inner = Arc::new(AssocInner {
            state: st.clone(),
            stream_mode: self.cfg.udp_over_stream,
            control: tokio::sync::Mutex::new(send),
            tx,
            rx: tokio::sync::Mutex::new(rx),
            send_ids: Mutex::new(HashMap::new()),
            uni: tokio::sync::Mutex::new(HashMap::new()),
            recv_ids: Mutex::new(HashSet::new()),
            closed: std::sync::atomic::AtomicBool::new(false),
            close_notify: Notify::new(),
            control_task: Mutex::new(None),
        });
        let t = tokio::spawn(read_control(Arc::downgrade(&inner), recv));
        *inner.control_task.lock() = Some(t);
        // the association also ends with the QUIC connection
        let weak = Arc::downgrade(&inner);
        let conn = st.conn().clone();
        tokio::spawn(async move {
            conn.closed().await;
            if let Some(a) = weak.upgrade() {
                a.shutdown();
            }
        });
        Ok(Box::new(Assoc { inner }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bps() {
        assert_eq!(string_to_bps("100"), 100_000_000 / 8);
        assert_eq!(string_to_bps("100 Mbps"), 12_500_000);
        assert_eq!(string_to_bps("10MBps"), 10_000_000);
        assert_eq!(string_to_bps("1 Kbps"), 125);
        assert_eq!(string_to_bps("x"), 0);
        assert_eq!(string_to_bps(""), 0);
    }

    #[test]
    fn options() {
        let v = proxy_core::value::parse_yaml("{name: s, server: 1.2.3.4, port: 443, quic-versions: [v1, draft-29]}").unwrap();
        assert!(parse(&Opts::new(&v)).is_err());
        let v = proxy_core::value::parse_yaml("{name: s, server: 1.2.3.4, port: 443, udp: false}").unwrap();
        let o = parse(&Opts::new(&v)).unwrap();
        assert_eq!(o.info().kind, "ShadowQuic");
        assert!(o.info().udp);
        assert_eq!(o.info().addr, "1.2.3.4:443");
    }
}
