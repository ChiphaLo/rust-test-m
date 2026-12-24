//! QUIC plumbing shared by the outbounds: endpoint creation through the
//! proxy-core dialer, transport parameters, and the congestion controllers
//! mihomo can select (`cubic`, `new_reno`, `bbr`, brutal).

use std::any::Any;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use proxy_core::dialer::{udp_for_server, DialOpts};
use quinn::congestion::{Controller, ControllerFactory, CubicConfig, NewRenoConfig};
use quinn::{ClientConfig, Connection, Endpoint, EndpointConfig, TransportConfig};
use quinn_proto::RttEstimator;

pub fn quic_err(e: impl std::fmt::Display) -> io::Error {
    let msg = e.to_string();
    io::Error::new(io::ErrorKind::Other, proxy_core::ech::go_error_text(&msg).unwrap_or(msg))
}

/// mihomo `SetCongestionController` names. Unknown names keep the default
/// (quic-go's default is CUBIC; so is quinn's).
pub fn cc_factory(name: &str, cwnd: i64, bbr_profile: &str) -> Option<Arc<dyn ControllerFactory + Send + Sync>> {
    let cwnd = if cwnd == 0 { 32 } else { cwnd.max(1) } as u64;
    match name {
        "cubic" => Some(Arc::new(CubicConfig::default())),
        "new_reno" => Some(Arc::new(NewRenoConfig::default())),
        "bbr_meta_v1" | "bbr_meta_v2" | "bbr" => {
            let mut c = proxy_quic::bbr::BbrConfig::default();
            c.initial_window(cwnd * 1252);
            c.profile(proxy_quic::bbr::Profile::named(if name == "bbr_meta_v1" { "" } else { bbr_profile }));
            Some(Arc::new(c))
        }
        _ => None,
    }
}

// ------------------------------------------------------------- brutal

const BRUTAL_SLOTS: usize = 5;
const BRUTAL_MIN_SAMPLES: u64 = 50;
const BRUTAL_MIN_ACK_RATE: f64 = 0.8;
const BRUTAL_INITIAL_WINDOW: u64 = 10240;

/// Hysteria-style fixed-rate controller (mihomo congestion_v2 BrutalSender).
/// quinn paces at roughly window/RTT, so the window is the rate times one
/// RTT (corrected by the ACK rate) rather than Go's 2x with a separate pacer.
#[derive(Clone)]
pub struct Brutal {
    bps: u64,
    mtu: u64,
    rtt: Duration,
    epoch: Instant,
    slots: [(i64, u64, u64); BRUTAL_SLOTS],
    ack_rate: f64,
}

impl Brutal {
    pub fn new(bps: u64, mtu: u16) -> Brutal {
        Brutal {
            bps,
            mtu: mtu as u64,
            rtt: Duration::ZERO,
            epoch: Instant::now(),
            slots: [(-100, 0, 0); BRUTAL_SLOTS],
            ack_rate: 1.0,
        }
    }
    fn slot(&mut self, now: Instant) -> &mut (i64, u64, u64) {
        let ts = now.saturating_duration_since(self.epoch).as_secs() as i64;
        let s = &mut self.slots[(ts as usize) % BRUTAL_SLOTS];
        if s.0 != ts {
            *s = (ts, 0, 0);
        }
        s
    }
    fn update_rate(&mut self, now: Instant) {
        let ts = now.saturating_duration_since(self.epoch).as_secs() as i64;
        let min = ts - BRUTAL_SLOTS as i64;
        let (mut a, mut l) = (0u64, 0u64);
        for s in &self.slots {
            if s.0 >= min {
                a += s.1;
                l += s.2;
            }
        }
        self.ack_rate = if a + l < BRUTAL_MIN_SAMPLES { 1.0 } else { (a as f64 / (a + l) as f64).max(BRUTAL_MIN_ACK_RATE) };
    }
}

impl Controller for Brutal {
    fn on_ack(&mut self, now: Instant, _sent: Instant, _bytes: u64, _app_limited: bool, rtt: &RttEstimator) {
        self.rtt = rtt.get();
        self.slot(now).1 += 1;
        self.update_rate(now);
    }
    fn on_congestion_event(&mut self, now: Instant, _sent: Instant, _persistent: bool, lost_bytes: u64) {
        let n = (lost_bytes / self.mtu.max(1)).max(1);
        self.slot(now).2 += n;
        self.update_rate(now);
    }
    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu as u64;
    }
    fn window(&self) -> u64 {
        if self.rtt.is_zero() {
            return BRUTAL_INITIAL_WINDOW;
        }
        // Go floors the window at one datagram; with less than two packets
        // in flight the peer delays its ACK (quic-go: max_ack_delay 25 ms)
        // and a sub-millisecond RTT would cap the rate far below `bps`.
        ((self.bps as f64 * self.rtt.as_secs_f64() / self.ack_rate) as u64).max(4 * self.mtu)
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }
    fn initial_window(&self) -> u64 {
        BRUTAL_INITIAL_WINDOW
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

// --------------------------------------------------- switchable controller

/// A controller that can be replaced after the connection is up (quinn has
/// no `SetCongestionControl`): shadowquic switches to brutal or BBR once
/// its bandwidth negotiation finishes.
#[derive(Clone, Copy, Debug)]
pub enum CcSwitch {
    Brutal(u64),
    Bbr(i64, proxy_quic::bbr::Profile),
}

#[derive(Default)]
pub struct SwitchSlot {
    flag: AtomicBool,
    req: Mutex<Option<CcSwitch>>,
}

impl SwitchSlot {
    pub fn request(&self, s: CcSwitch) {
        *self.req.lock() = Some(s);
        self.flag.store(true, Ordering::Release);
    }
}

pub struct SwitchFactory {
    pub base: Option<Arc<dyn ControllerFactory + Send + Sync>>,
    pub slot: Arc<SwitchSlot>,
}

impl ControllerFactory for SwitchFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let base = self.base.clone().unwrap_or_else(|| Arc::new(CubicConfig::default()));
        Box::new(Switchable { inner: base.build(now, current_mtu), slot: self.slot.clone(), mtu: current_mtu })
    }
}

struct Switchable {
    inner: Box<dyn Controller>,
    slot: Arc<SwitchSlot>,
    mtu: u16,
}

impl Switchable {
    #[inline]
    fn check(&mut self, now: Instant) {
        if self.slot.flag.load(Ordering::Acquire) {
            self.slot.flag.store(false, Ordering::Release);
            if let Some(r) = self.slot.req.lock().take() {
                self.inner = match r {
                    CcSwitch::Brutal(bps) => Box::new(Brutal::new(bps, self.mtu)),
                    CcSwitch::Bbr(cwnd, profile) => {
                        let mut c = proxy_quic::bbr::BbrConfig::default();
                        c.initial_window((if cwnd == 0 { 32 } else { cwnd.max(1) }) as u64 * 1252);
                        c.profile(profile);
                        Arc::new(c).build(now, self.mtu)
                    }
                };
            }
        }
    }
}

impl Controller for Switchable {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.check(now);
        self.inner.on_sent(now, bytes, last_packet_number)
    }
    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, app_limited: bool, rtt: &RttEstimator) {
        self.inner.on_ack(now, sent, bytes, app_limited, rtt)
    }
    fn on_end_acks(&mut self, now: Instant, in_flight: u64, app_limited: bool, largest: Option<u64>) {
        self.inner.on_end_acks(now, in_flight, app_limited, largest)
    }
    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost_bytes: u64) {
        self.inner.on_congestion_event(now, sent, persistent, lost_bytes)
    }
    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
        self.inner.on_mtu_update(new_mtu)
    }
    fn window(&self) -> u64 {
        self.inner.window()
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Switchable { inner: self.inner.clone_box(), slot: self.slot.clone(), mtu: self.mtu })
    }
    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

// ------------------------------------------------------------- endpoints

/// Transport settings in mihomo's quic.Config vocabulary.
#[derive(Clone)]
pub struct QuicParams {
    pub stream_window: u64,
    pub conn_window: u64,
    pub max_idle: Duration,
    pub keep_alive: Option<Duration>,
    pub datagrams: bool,
    pub initial_mtu: u16,
    pub mtu_discovery: bool,
    pub max_incoming_bidi: u64,
    pub max_incoming_uni: u64,
    pub cc: Option<Arc<dyn ControllerFactory + Send + Sync>>,
}

impl Default for QuicParams {
    fn default() -> Self {
        // quic-go defaults, except that quinn does not auto-tune flow
        // control windows, so start at quic-go's maximums.
        QuicParams {
            stream_window: 6 << 20,
            conn_window: 15 << 20,
            max_idle: Duration::from_secs(30),
            keep_alive: None,
            datagrams: false,
            initial_mtu: 1280, // quic-go protocol.InitialPacketSize
            mtu_discovery: true,
            max_incoming_bidi: 100,
            max_incoming_uni: 100,
            cc: None,
        }
    }
}

impl QuicParams {
    pub fn transport(&self) -> TransportConfig {
        let mut t = TransportConfig::default();
        let sw = self.stream_window.clamp(16 << 10, (1 << 62) - 1);
        let cw = self.conn_window.max(sw).min((1 << 62) - 1);
        t.stream_receive_window(quinn::VarInt::from_u64(sw).unwrap());
        t.receive_window(quinn::VarInt::from_u64(cw).unwrap());
        t.send_window(cw.max(16 << 20));
        t.max_idle_timeout(quinn::IdleTimeout::try_from(self.max_idle).ok());
        t.keep_alive_interval(self.keep_alive);
        // quic-go pads Initials to InitialPacketSize and never goes below
        // it, so it is quinn's floor too (black-hole fallback included)
        t.initial_mtu(self.initial_mtu.max(1200));
        t.min_mtu(self.initial_mtu.max(1200));
        if !self.mtu_discovery {
            t.mtu_discovery_config(None);
        }
        t.max_concurrent_bidi_streams(quinn::VarInt::from_u64(self.max_incoming_bidi.min(1 << 60)).unwrap());
        t.max_concurrent_uni_streams(quinn::VarInt::from_u64(self.max_incoming_uni.min(1 << 60)).unwrap());
        if self.datagrams {
            t.datagram_receive_buffer_size(Some(4 << 20));
            t.datagram_send_buffer_size(4 << 20);
        } else {
            t.datagram_receive_buffer_size(None);
        }
        if let Some(cc) = &self.cc {
            t.congestion_controller_factory(cc.clone());
        }
        t
    }
}

/// One QUIC connection on its own UDP socket (mihomo's single-use
/// `quic.Transport`). The endpoint must outlive the connection.
pub struct QuicConn {
    pub endpoint: Endpoint,
    pub conn: Connection,
}

impl Drop for QuicConn {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
    }
}

pub struct DialSpec<'a> {
    pub server: &'a str,
    pub port: u16,
    pub dial: &'a DialOpts,
    pub server_name: &'a str,
    pub client: ClientConfig,
    pub cid_len: usize,
    /// rewrite QUIC v1 long headers to v2 on the wire (see quicv2.rs)
    pub v2: bool,
}

pub async fn connect(spec: DialSpec<'_>) -> io::Result<QuicConn> {
    let (sock, addr): (_, SocketAddr) = udp_for_server(spec.server, spec.port, spec.dial).await?;
    let std = sock.into_std()?;
    // quic-go asks for 7 MiB socket buffers (setReceiveBuffer /
    // setSendBuffer); without them bursts overflow the default 208 KiB
    {
        let s2 = socket2::SockRef::from(&std);
        for size in [7usize << 20, 4 << 20, 2 << 20] {
            if s2.set_recv_buffer_size(size).is_ok() && s2.recv_buffer_size().map(|r| r >= size).unwrap_or(false) {
                break;
            }
        }
        for size in [7usize << 20, 4 << 20, 2 << 20] {
            if s2.set_send_buffer_size(size).is_ok() && s2.send_buffer_size().map(|r| r >= size).unwrap_or(false) {
                break;
            }
        }
    }
    let mut ec = EndpointConfig::default();
    let cid_len = spec.cid_len;
    ec.cid_generator(move || Box::new(quinn_proto::RandomConnectionIdGenerator::new(cid_len)));
    let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
    let endpoint = if spec.v2 {
        let inner = runtime.wrap_udp_socket(std)?;
        Endpoint::new_with_abstract_socket(ec, None, Arc::new(crate::quicv2::V2Socket::new(inner)), runtime)?
    } else {
        Endpoint::new(ec, None, std, runtime)?
    };
    let connecting = endpoint.connect_with(spec.client, addr, spec.server_name).map_err(quic_err)?;
    let conn = connecting.await.map_err(conn_err)?;
    Ok(QuicConn { endpoint, conn })
}

pub fn conn_err(e: quinn::ConnectionError) -> io::Error {
    match e {
        quinn::ConnectionError::TimedOut => io::Error::new(io::ErrorKind::TimedOut, "timeout: no recent network activity"),
        quinn::ConnectionError::LocallyClosed => io::Error::new(io::ErrorKind::NotConnected, "connection closed"),
        other => {
            let msg = other.to_string();
            io::Error::new(io::ErrorKind::ConnectionAborted, proxy_core::ech::go_error_text(&msg).unwrap_or(msg))
        }
    }
}

pub fn write_err(e: quinn::WriteError) -> io::Error {
    match e {
        quinn::WriteError::ConnectionLost(c) => conn_err(c),
        other => io::Error::new(io::ErrorKind::BrokenPipe, other.to_string()),
    }
}

pub fn read_err(e: quinn::ReadError) -> io::Error {
    match e {
        quinn::ReadError::ConnectionLost(c) => conn_err(c),
        other => io::Error::new(io::ErrorKind::ConnectionReset, other.to_string()),
    }
}

/// A rustls client config for QUIC from a proxy-core TLS client with the
/// given ALPN list.
pub fn rustls_quic_config(tls: &rustls::ClientConfig, alpn: &[String]) -> io::Result<ClientConfig> {
    let mut cfg = tls.clone();
    cfg.alpn_protocols = alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    cfg.enable_early_data = false;
    let qc = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(cfg)).map_err(quic_err)?;
    Ok(ClientConfig::new(Arc::new(qc)))
}
