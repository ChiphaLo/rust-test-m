//! A userspace TCP/IP endpoint for layer-3 tunnels (MASQUE CONNECT-IP).
//!
//! The tunnel carries raw IP packets as unreliable datagrams, and the far
//! end (quic-go) drops datagrams whenever its 128-entry receive queue is
//! full, so loss recovery decides the throughput. This stack is therefore a
//! client-only TCP built for that: SACK scoreboard with RACK and DupThresh
//! loss detection (RFC 8985 / RFC 6675), tail loss probes, CUBIC or NewReno
//! (RFC 9438 / RFC 6582), window scaling, delayed / stretch ACKs and
//! out-of-order reassembly; plus UDP with IPv4/IPv6 fragmentation and
//! reassembly. Packets leave through `next_output` (batched) and enter
//! through `input`; one task drives the timers.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::Mutex;
use proxy_core::{Address, Datagram};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

/// Packets queued towards the tunnel before TCP output pauses.
const TX_QUEUE: usize = 512;
const SND_BUF: usize = 4 << 20;
const RCV_BUF: usize = 4 << 20;
const RCV_WSCALE: u8 = 7;
const INIT_CWND_SEGS: usize = 10;
const MIN_RTO: Duration = Duration::from_millis(200);
const MAX_RTO: Duration = Duration::from_secs(60);
const INIT_RTO: Duration = Duration::from_secs(1);
const DELACK: Duration = Duration::from_millis(2);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const LINGER: Duration = Duration::from_secs(10);
const TIME_WAIT: Duration = Duration::from_secs(1);
const UDP_RX_QUEUE: usize = 1024;
const FRAG_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_FRAG_SETS: usize = 64;

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

#[inline]
fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
#[inline]
fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Cc {
    Cubic,
    Reno,
}

// ------------------------------------------------------------- checksums

fn sum16(data: &[u8], mut acc: u64) -> u64 {
    let mut chunks = data.chunks_exact(8);
    for c in &mut chunks {
        let v = u64::from_be_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        acc += (v >> 48) + ((v >> 32) & 0xffff) + ((v >> 16) & 0xffff) + (v & 0xffff);
    }
    let r = chunks.remainder();
    let mut i = 0;
    while i + 1 < r.len() {
        acc += u16::from_be_bytes([r[i], r[i + 1]]) as u64;
        i += 2;
    }
    if i < r.len() {
        acc += (r[i] as u64) << 8;
    }
    acc
}

fn fold(mut acc: u64) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

fn pseudo(src: IpAddr, dst: IpAddr, proto: u8, len: usize) -> u64 {
    let mut acc = 0u64;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            acc = sum16(&s.octets(), acc);
            acc = sum16(&d.octets(), acc);
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            acc = sum16(&s.octets(), acc);
            acc = sum16(&d.octets(), acc);
        }
        _ => {}
    }
    acc + proto as u64 + len as u64
}

pub fn ipv4_checksum(h: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for i in (0..20).step_by(2) {
        if i == 10 {
            continue;
        }
        sum += u16::from_be_bytes([h[i], h[i + 1]]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Write an IP header for `payload_len` bytes of `proto`.
fn put_ip(out: &mut Vec<u8>, src: IpAddr, dst: IpAddr, proto: u8, payload_len: usize, id: u16, df: bool) {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total = (20 + payload_len) as u16;
            let start = out.len();
            out.extend_from_slice(&[0x45, 0]);
            out.extend_from_slice(&total.to_be_bytes());
            out.extend_from_slice(&id.to_be_bytes());
            out.extend_from_slice(&[if df { 0x40 } else { 0 }, 0, 64, proto, 0, 0]);
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
            let c = ipv4_checksum(&out[start..start + 20]);
            out[start + 10..start + 12].copy_from_slice(&c.to_be_bytes());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            out.extend_from_slice(&[0x60, 0, 0, 0]);
            out.extend_from_slice(&(payload_len as u16).to_be_bytes());
            out.extend_from_slice(&[proto, 64]);
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
        }
        _ => {}
    }
}

fn ip_hdr_len(a: IpAddr) -> usize {
    if a.is_ipv4() {
        20
    } else {
        40
    }
}

// ------------------------------------------------------------- packets in

struct TcpSeg<'a> {
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    wnd: u16,
    mss: Option<u16>,
    wscale: Option<u8>,
    sack_ok: bool,
    sacks: [(u32, u32); 4],
    nsacks: usize,
    payload: &'a [u8],
}

fn parse_tcp(src: IpAddr, dst: IpAddr, t: &[u8]) -> Option<TcpSeg<'_>> {
    if t.len() < 20 {
        return None;
    }
    let off = ((t[12] >> 4) as usize) * 4;
    if off < 20 || off > t.len() {
        return None;
    }
    let mut s = TcpSeg {
        src: SocketAddr::new(src, u16::from_be_bytes([t[0], t[1]])),
        dst: SocketAddr::new(dst, u16::from_be_bytes([t[2], t[3]])),
        seq: u32::from_be_bytes([t[4], t[5], t[6], t[7]]),
        ack: u32::from_be_bytes([t[8], t[9], t[10], t[11]]),
        flags: t[13],
        wnd: u16::from_be_bytes([t[14], t[15]]),
        mss: None,
        wscale: None,
        sack_ok: false,
        sacks: [(0, 0); 4],
        nsacks: 0,
        payload: &t[off..],
    };
    let o = &t[20..off];
    let mut i = 0;
    while i < o.len() {
        match o[i] {
            0 => break,
            1 => i += 1,
            k => {
                let l = *o.get(i + 1)? as usize;
                if l < 2 || i + l > o.len() {
                    break;
                }
                let v = &o[i + 2..i + l];
                match (k, l) {
                    (2, 4) => s.mss = Some(u16::from_be_bytes([v[0], v[1]])),
                    (3, 3) => s.wscale = Some(v[0].min(14)),
                    (4, 2) => s.sack_ok = true,
                    (5, _) => {
                        for b in v.chunks_exact(8) {
                            if s.nsacks < 4 {
                                s.sacks[s.nsacks] = (u32::from_be_bytes([b[0], b[1], b[2], b[3]]), u32::from_be_bytes([b[4], b[5], b[6], b[7]]));
                                s.nsacks += 1;
                            }
                        }
                    }
                    _ => {}
                }
                i += l;
            }
        }
    }
    Some(s)
}

// ------------------------------------------------------------- TCP

#[derive(Clone, Copy)]
struct SentSeg {
    seq: u32,
    len: u32,
    fin: bool,
    sent: Instant,
    retrans: bool,
    sacked: bool,
    lost: bool,
}

impl SentSeg {
    fn seq_len(&self) -> u32 {
        self.len + self.fin as u32
    }
    fn end(&self) -> u32 {
        self.seq.wrapping_add(self.seq_len())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TState {
    SynSent,
    Established,
    TimeWait,
    Closed,
}

struct Tcb {
    local: SocketAddr,
    remote: SocketAddr,
    state: TState,
    err: Option<io::ErrorKind>,
    // send side
    iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    snd_wnd: u32,
    snd_wl1: u32,
    snd_wl2: u32,
    snd_shift: u8,
    sbuf: VecDeque<u8>,
    segs: VecDeque<SentSeg>,
    fin_queued: bool,
    fin_sent: bool,
    fin_acked: bool,
    mss: usize,
    sack_ok: bool,
    cc: Cc,
    cwnd: usize,
    ssthresh: usize,
    pipe: usize,
    lost_pending: usize,
    recovery: Option<u32>,
    recovery_start: Instant,
    w_max: f64,
    epoch: Option<Instant>,
    k: f64,
    w_est: f64,
    dupacks: u32,
    highest_sacked: u32,
    rack_time: Option<Instant>,
    srtt: Option<Duration>,
    rttvar: Duration,
    min_rtt: Duration,
    rto: Duration,
    rto_at: Option<Instant>,
    reo_at: Option<Instant>,
    tlp_at: Option<Instant>,
    tlp_out: bool,
    persist: bool,
    syn_tries: u32,
    // receive side
    rcv_nxt: u32,
    rcv_abs: u64,
    rcv_shift: u8,
    rbuf: VecDeque<u8>,
    ooo: BTreeMap<u64, Vec<u8>>,
    last_ooo: Option<u64>,
    fin_abs: Option<u64>,
    fin_rcvd: bool,
    unacked_segs: u32,
    ack_now: bool,
    delack_at: Option<Instant>,
    adv_edge: u64,
    // lifecycle
    dropped: bool,
    linger_at: Option<Instant>,
    tw_at: Option<Instant>,
    rd_waker: Option<Waker>,
    wr_waker: Option<Waker>,
}

impl Tcb {
    fn rcv_space(&self) -> usize {
        RCV_BUF.saturating_sub(self.rbuf.len())
    }

    fn adv_window(&self) -> u16 {
        let w = self.rcv_space().min(65535usize << self.rcv_shift);
        (w >> self.rcv_shift) as u16
    }

    fn wake_all(&mut self) {
        if let Some(w) = self.rd_waker.take() {
            w.wake();
        }
        if let Some(w) = self.wr_waker.take() {
            w.wake();
        }
    }

    fn deadline(&self) -> Option<Instant> {
        [self.rto_at, self.reo_at, self.tlp_at, self.delack_at, self.linger_at, self.tw_at].into_iter().flatten().min()
    }

    fn set_rto(&mut self, now: Instant) {
        self.rto_at = Some(now + self.rto);
    }

    fn rtt_sample(&mut self, r: Duration) {
        self.min_rtt = self.min_rtt.min(r);
        match self.srtt {
            None => {
                self.srtt = Some(r);
                self.rttvar = r / 2;
            }
            Some(s) => {
                let d = s.abs_diff(r);
                self.rttvar = (self.rttvar * 3 + d) / 4;
                self.srtt = Some((s * 7 + r) / 8);
            }
        }
        self.rto = self.base_rto();
    }

    fn base_rto(&self) -> Duration {
        match self.srtt {
            Some(s) => (s + (self.rttvar * 4).max(Duration::from_millis(1))).clamp(MIN_RTO, MAX_RTO),
            None => INIT_RTO,
        }
    }

    fn srtt(&self) -> Duration {
        self.srtt.unwrap_or(Duration::from_millis(100))
    }

    // ---------------- congestion control

    fn on_congestion(&mut self, now: Instant) {
        let mss = self.mss as f64;
        let cw = self.cwnd as f64;
        match self.cc {
            Cc::Cubic => {
                // fast convergence
                self.w_max = if cw < self.w_max { cw * (1.0 + 0.7) / 2.0 } else { cw };
                self.ssthresh = ((cw * 0.7) as usize).max(2 * self.mss);
                self.k = ((self.w_max - self.ssthresh as f64) / mss / 0.4).max(0.0).cbrt();
                self.w_est = self.ssthresh as f64;
                self.epoch = None;
            }
            Cc::Reno => {
                self.ssthresh = (self.cwnd / 2).max(2 * self.mss);
            }
        }
        self.cwnd = self.ssthresh;
        self.recovery = Some(self.snd_nxt);
        self.recovery_start = now;
    }

    fn on_ack_cc(&mut self, now: Instant, acked: usize) {
        if self.recovery.is_some() || acked == 0 {
            return;
        }
        // do not grow while the application is not filling the window
        if self.pipe + acked < self.cwnd / 2 && self.cwnd >= INIT_CWND_SEGS * self.mss {
            return;
        }
        if self.cwnd < self.ssthresh {
            self.cwnd += acked.min(2 * self.mss);
        } else {
            let mss = self.mss as f64;
            match self.cc {
                Cc::Reno => {
                    self.cwnd += (self.mss * acked / self.cwnd).max(1);
                }
                Cc::Cubic => {
                    let cwnd = self.cwnd as f64;
                    let epoch = match self.epoch {
                        Some(e) => e,
                        None => {
                            if self.w_max < cwnd {
                                self.w_max = cwnd;
                            }
                            self.k = ((self.w_max - cwnd) / mss / 0.4).max(0.0).cbrt();
                            self.w_est = cwnd;
                            self.epoch = Some(now);
                            now
                        }
                    };
                    let t = (now - epoch + self.srtt()).as_secs_f64();
                    let target = self.w_max + 0.4 * (t - self.k).powi(3) * mss;
                    // Reno-friendly region (alpha = 3*(1-b)/(1+b) for b = 0.7)
                    self.w_est += 0.529 * mss * acked as f64 / cwnd;
                    let goal = target.max(self.w_est).min(cwnd * 1.5);
                    if goal > cwnd {
                        self.cwnd += (((goal - cwnd) * acked as f64 / cwnd) as usize).max(1);
                    }
                }
            }
        }
        self.cwnd = self.cwnd.min(2 * SND_BUF);
    }

    // ---------------- scoreboard

    fn mark_lost(&mut self, i: usize, now: Instant) {
        let s = &mut self.segs[i];
        if s.sacked || s.lost {
            return;
        }
        s.lost = true;
        let sent = s.sent;
        let sl = s.seq_len() as usize;
        self.pipe = self.pipe.saturating_sub(sl);
        self.lost_pending += 1;
        let new_event = match self.recovery {
            None => true,
            Some(_) => sent > self.recovery_start,
        };
        if new_event {
            self.on_congestion(now);
        }
    }

    /// RACK + DupThresh over the segments below the highest SACKed one.
    fn detect_losses(&mut self, now: Instant) {
        self.reo_at = None;
        let hs_off = self.highest_sacked.wrapping_sub(self.snd_una);
        if hs_off == 0 && self.rack_time.is_none() {
            return;
        }
        let srtt = self.srtt();
        let reo = (self.min_rtt / 4).max(Duration::from_micros(200)).min(srtt);
        let thresh = (3 * self.mss) as u32;
        let rack = self.rack_time;
        let mut i = 0;
        while i < self.segs.len() {
            let s = self.segs[i];
            let off = s.seq.wrapping_sub(self.snd_una);
            if off >= hs_off && !s.retrans && rack.map(|r| s.sent > r).unwrap_or(true) {
                break;
            }
            if !s.sacked && !s.lost {
                let end_off = s.end().wrapping_sub(self.snd_una);
                let mut lost = hs_off >= end_off.saturating_add(thresh);
                if !lost {
                    if let Some(r) = rack {
                        if s.sent < r {
                            let due = s.sent + srtt + reo;
                            if now >= due {
                                lost = true;
                            } else {
                                self.reo_at = Some(self.reo_at.map_or(due, |x| x.min(due)));
                            }
                        }
                    }
                }
                if lost {
                    self.mark_lost(i, now);
                }
            }
            i += 1;
        }
    }

    fn on_sack(&mut self, l: u32, r: u32, now: Instant) {
        if !seq_lt(self.snd_una, r) || !seq_lt(l, r) || seq_lt(self.snd_nxt, r) {
            return;
        }
        let una = self.snd_una;
        let l_off = l.wrapping_sub(una).min(r.wrapping_sub(una));
        let start = self.segs.partition_point(|s| s.seq.wrapping_sub(una) < l_off);
        let mut i = start;
        while i < self.segs.len() {
            let s = self.segs[i];
            if !seq_le(s.end(), r) {
                break;
            }
            if !s.sacked {
                if s.lost {
                    self.lost_pending -= 1;
                } else {
                    self.pipe = self.pipe.saturating_sub(s.seq_len() as usize);
                }
                let seg = &mut self.segs[i];
                seg.sacked = true;
                seg.lost = false;
                if !s.retrans {
                    if self.rack_time.map(|t| s.sent > t).unwrap_or(true) {
                        self.rack_time = Some(s.sent);
                    }
                    if s.end() == r {
                        self.rtt_sample(now - s.sent);
                    }
                }
                if seq_lt(self.highest_sacked, s.end()) {
                    self.highest_sacked = s.end();
                }
            }
            i += 1;
        }
    }
}

// ------------------------------------------------------------- UDP

struct UdpSock {
    rx: VecDeque<(Vec<u8>, SocketAddr)>,
    waker: Option<Waker>,
}

struct FragSet {
    created: Instant,
    parts: BTreeMap<usize, Vec<u8>>,
    total: Option<usize>,
    first_hdr: Vec<u8>,
}

// ------------------------------------------------------------- stack

struct State {
    mtu: usize,
    seg_ip_max: usize,
    tx: VecDeque<Vec<u8>>,
    tx_paused: bool,
    tcp: HashMap<u16, Tcb>,
    udp: HashMap<u16, UdpSock>,
    frags: HashMap<(IpAddr, IpAddr, u32), FragSet>,
    ip_id: u16,
    closed: bool,
    next_wake: Option<Instant>,
}

impl State {
    fn new(mtu: usize) -> State {
        State {
            mtu,
            seg_ip_max: mtu,
            tx: VecDeque::new(),
            tx_paused: false,
            tcp: HashMap::new(),
            udp: HashMap::new(),
            frags: HashMap::new(),
            ip_id: rand::random(),
            closed: false,
            next_wake: None,
        }
    }
}

struct Inner {
    st: Mutex<State>,
    out: Notify,
    timer: Notify,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    cc: Cc,
    started: std::sync::Once,
}

/// The stack. Cloning shares it.
#[derive(Clone)]
pub struct NetStack {
    inner: Arc<Inner>,
}

impl NetStack {
    /// `cc`: mihomo ip-stack congestion-controller ("" / cubic / reno / bbr / bbr3).
    pub fn new(addrs: &[(IpAddr, u8)], mtu: usize, cc: &str) -> NetStack {
        let v4 = addrs.iter().find_map(|(a, _)| match a {
            IpAddr::V4(v) => Some(*v),
            _ => None,
        });
        let v6 = addrs.iter().find_map(|(a, _)| match a {
            IpAddr::V6(v) => Some(*v),
            _ => None,
        });
        let mtu = mtu.clamp(576, 65535);
        NetStack {
            inner: Arc::new(Inner {
                st: Mutex::new(State::new(mtu)),
                out: Notify::new(),
                timer: Notify::new(),
                v4,
                v6,
                cc: if cc == "reno" { Cc::Reno } else { Cc::Cubic },
                started: std::sync::Once::new(),
            }),
        }
    }

    pub fn has_v4(&self) -> bool {
        self.inner.v4.is_some()
    }
    pub fn has_v6(&self) -> bool {
        self.inner.v6.is_some()
    }

    /// Largest IP packet the tunnel can always carry (TCP segments of new
    /// connections are sized to it); `None` for the device MTU.
    pub fn set_tunnel_limit(&self, max_ip: Option<usize>) {
        let mut st = self.inner.st.lock();
        st.seg_ip_max = max_ip.map(|m| m.clamp(576, st.mtu)).unwrap_or(st.mtu);
    }

    fn ensure(&self) {
        let inner = self.inner.clone();
        self.inner.started.call_once(move || {
            tokio::spawn(async move {
                loop {
                    let next = {
                        let mut st = inner.st.lock();
                        if st.closed {
                            return;
                        }
                        let now = Instant::now();
                        run_timers(&inner, &mut st, now);
                        let n = st.tcp.values().filter_map(|t| t.deadline()).min();
                        let n = match (n, st.frags.is_empty()) {
                            (Some(n), _) => Some(n),
                            (None, false) => Some(now + Duration::from_secs(5)),
                            (None, true) => None,
                        };
                        st.next_wake = n;
                        n
                    };
                    let notified = inner.timer.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    match next {
                        Some(t) => {
                            tokio::select! {
                                _ = notified => {}
                                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(t)) => {}
                            }
                        }
                        None => notified.await,
                    }
                }
            });
        });
    }

    /// Feed IP packets received from the tunnel.
    pub fn input(&self, pkts: impl IntoIterator<Item = Vec<u8>>) {
        self.ensure();
        let inner = &self.inner;
        let mut st = inner.st.lock();
        if st.closed {
            return;
        }
        let now = Instant::now();
        for p in pkts {
            input_packet(&mut st, now, &p);
        }
        finish(inner, &mut st);
    }

    /// Wait for packets to send into the tunnel and append them to `out`;
    /// false once the stack is closed.
    pub async fn next_output(&self, out: &mut Vec<Vec<u8>>) -> bool {
        self.ensure();
        loop {
            let notified = self.inner.out.notified();
            {
                let mut st = self.inner.st.lock();
                if !st.tx.is_empty() {
                    out.extend(st.tx.drain(..));
                    if st.tx_paused {
                        st.tx_paused = false;
                        let now = Instant::now();
                        let ports: Vec<u16> = st.tcp.keys().copied().collect();
                        for p in ports {
                            output(&mut st, p, now);
                        }
                        finish(&self.inner, &mut st);
                    }
                    return true;
                }
                if st.closed {
                    return false;
                }
            }
            notified.await;
        }
    }

    fn local_for(&self, dst: IpAddr) -> io::Result<IpAddr> {
        match dst {
            IpAddr::V4(_) => self.inner.v4.map(IpAddr::V4),
            IpAddr::V6(_) => self.inner.v6.map(IpAddr::V6),
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, format!("no local address for {dst}")))
    }

    fn alloc_port(st: &State) -> u16 {
        loop {
            let p = 49152 + (rand::random::<u16>() % 16384);
            if !st.tcp.contains_key(&p) && !st.udp.contains_key(&p) {
                return p;
            }
        }
    }

    pub async fn connect_tcp(&self, dst: SocketAddr) -> io::Result<TcpConn> {
        self.ensure();
        let dst = SocketAddr::new(unmap(dst.ip()), dst.port());
        let src_ip = self.local_for(dst.ip())?;
        let port = {
            let mut st = self.inner.st.lock();
            if st.closed {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection"));
            }
            let port = Self::alloc_port(&st);
            let hdr = ip_hdr_len(dst.ip()) + 20;
            let mss = st.seg_ip_max.saturating_sub(hdr).max(536);
            let now = Instant::now();
            let iss: u32 = rand::random();
            let tcb = Tcb {
                local: SocketAddr::new(src_ip, port),
                remote: dst,
                state: TState::SynSent,
                err: None,
                iss,
                snd_una: iss,
                snd_nxt: iss.wrapping_add(1),
                snd_wnd: 0,
                snd_wl1: 0,
                snd_wl2: 0,
                snd_shift: 0,
                sbuf: VecDeque::new(),
                segs: VecDeque::new(),
                fin_queued: false,
                fin_sent: false,
                fin_acked: false,
                mss,
                sack_ok: false,
                cc: self.inner.cc,
                cwnd: INIT_CWND_SEGS * mss,
                ssthresh: usize::MAX,
                pipe: 0,
                lost_pending: 0,
                recovery: None,
                recovery_start: now,
                w_max: 0.0,
                epoch: None,
                k: 0.0,
                w_est: 0.0,
                dupacks: 0,
                highest_sacked: iss,
                rack_time: None,
                srtt: None,
                rttvar: Duration::ZERO,
                min_rtt: Duration::from_secs(3600),
                rto: INIT_RTO,
                rto_at: Some(now + INIT_RTO),
                reo_at: None,
                tlp_at: None,
                tlp_out: false,
                persist: false,
                syn_tries: 1,
                rcv_nxt: 0,
                rcv_abs: 0,
                rcv_shift: 0,
                rbuf: VecDeque::new(),
                ooo: BTreeMap::new(),
                last_ooo: None,
                fin_abs: None,
                fin_rcvd: false,
                unacked_segs: 0,
                ack_now: false,
                delack_at: None,
                adv_edge: 0,
                dropped: false,
                linger_at: None,
                tw_at: None,
                rd_waker: None,
                wr_waker: None,
            };
            let mtu = st.mtu;
            let syn = build_syn(&tcb, mtu, &mut st.ip_id);
            st.tcp.insert(port, tcb);
            st.tx.push_back(syn);
            finish(&self.inner, &mut st);
            port
        };
        let conn = TcpConn { stack: self.clone(), port };
        let fut = std::future::poll_fn(|cx| {
            let mut st = self.inner.st.lock();
            let Some(t) = st.tcp.get_mut(&port) else {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionRefused, "connect: connection refused")));
            };
            match t.state {
                TState::Established => Poll::Ready(Ok(())),
                TState::SynSent => {
                    t.wr_waker = Some(cx.waker().clone());
                    Poll::Pending
                }
                _ => Poll::Ready(Err(match t.err {
                    Some(io::ErrorKind::TimedOut) => io::Error::new(io::ErrorKind::TimedOut, "connect: i/o timeout"),
                    Some(k) if k != io::ErrorKind::ConnectionRefused => io::Error::new(k, "connect: connection aborted"),
                    _ => io::Error::new(io::ErrorKind::ConnectionRefused, "connect: connection refused"),
                })),
            }
        });
        match tokio::time::timeout(CONNECT_TIMEOUT, fut).await {
            Ok(Ok(())) => Ok(conn),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "connect: i/o timeout")),
        }
    }

    pub fn bind_udp(&self) -> io::Result<UdpConn> {
        self.ensure();
        let mut st = self.inner.st.lock();
        if st.closed {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection"));
        }
        let port = Self::alloc_port(&st);
        st.udp.insert(port, UdpSock { rx: VecDeque::new(), waker: None });
        Ok(UdpConn { stack: self.clone(), port, closed: AtomicBool::new(false) })
    }

    pub fn close(&self) {
        let mut st = self.inner.st.lock();
        st.closed = true;
        for t in st.tcp.values_mut() {
            if t.err.is_none() {
                t.err = Some(io::ErrorKind::ConnectionAborted);
            }
            t.state = TState::Closed;
            t.wake_all();
        }
        for u in st.udp.values_mut() {
            if let Some(w) = u.waker.take() {
                w.wake();
            }
        }
        drop(st);
        self.inner.timer.notify_one();
        self.inner.out.notify_waiters();
    }
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Wake the output and timer tasks after a batch of work.
fn finish(inner: &Inner, st: &mut State) {
    if !st.tx.is_empty() {
        inner.out.notify_one();
    }
    let n = st.tcp.values().filter_map(|t| t.deadline()).min();
    if let Some(n) = n {
        if st.next_wake.map(|w| n < w).unwrap_or(true) {
            st.next_wake = Some(n);
            inner.timer.notify_one();
        }
    }
}

fn build_syn(t: &Tcb, mtu: usize, ip_id: &mut u16) -> Vec<u8> {
    let mss = (mtu - ip_hdr_len(t.remote.ip()) - 20) as u16;
    let mut opts = [0u8; 12];
    opts[0..4].copy_from_slice(&[2, 4, (mss >> 8) as u8, mss as u8]);
    opts[4..8].copy_from_slice(&[1, 3, 3, RCV_WSCALE]);
    opts[8..12].copy_from_slice(&[1, 1, 4, 2]);
    build_tcp(t.local, t.remote, t.iss, 0, SYN, 65535, &opts, &[], &[], ip_id)
}

#[allow(clippy::too_many_arguments)]
fn build_tcp(src: SocketAddr, dst: SocketAddr, seq: u32, ack: u32, flags: u8, wnd: u16, opts: &[u8], d1: &[u8], d2: &[u8], ip_id: &mut u16) -> Vec<u8> {
    let tlen = 20 + opts.len() + d1.len() + d2.len();
    let hl = ip_hdr_len(dst.ip());
    let mut p = Vec::with_capacity(hl + tlen);
    *ip_id = ip_id.wrapping_add(1);
    put_ip(&mut p, src.ip(), dst.ip(), 6, tlen, *ip_id, true);
    let t0 = p.len();
    p.extend_from_slice(&src.port().to_be_bytes());
    p.extend_from_slice(&dst.port().to_be_bytes());
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&ack.to_be_bytes());
    p.push((((20 + opts.len()) / 4) as u8) << 4);
    p.push(flags);
    p.extend_from_slice(&wnd.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0]);
    p.extend_from_slice(opts);
    p.extend_from_slice(d1);
    p.extend_from_slice(d2);
    let c = fold(sum16(&p[t0..], pseudo(src.ip(), dst.ip(), 6, tlen)));
    p[t0 + 16..t0 + 18].copy_from_slice(&c.to_be_bytes());
    p
}

fn sack_opts(t: &Tcb, buf: &mut [u8; 40]) -> usize {
    if !t.sack_ok || t.ooo.is_empty() {
        return 0;
    }
    // merged out-of-order ranges, the most recent one first
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for (&s, v) in &t.ooo {
        let e = s + v.len() as u64;
        match ranges.last_mut() {
            Some(last) if last.1 >= s => last.1 = last.1.max(e),
            _ => ranges.push((s, e)),
        }
    }
    if let Some(lo) = t.last_ooo {
        if let Some(i) = ranges.iter().position(|r| r.0 <= lo && lo < r.1) {
            let r = ranges.remove(i);
            ranges.insert(0, r);
        }
    }
    let n = ranges.len().min(4);
    buf[0] = 1;
    buf[1] = 1;
    buf[2] = 5;
    buf[3] = (2 + 8 * n) as u8;
    for (i, r) in ranges.iter().take(n).enumerate() {
        let l = t.rcv_nxt.wrapping_add((r.0 - t.rcv_abs) as u32);
        let rr = t.rcv_nxt.wrapping_add((r.1 - t.rcv_abs) as u32);
        buf[4 + i * 8..8 + i * 8].copy_from_slice(&l.to_be_bytes());
        buf[8 + i * 8..12 + i * 8].copy_from_slice(&rr.to_be_bytes());
    }
    4 + 8 * n
}

fn send_ack(st: &mut State, port: u16) {
    let Some(t) = st.tcp.get_mut(&port) else { return };
    let mut ob = [0u8; 40];
    let n = sack_opts(t, &mut ob);
    let wnd = t.adv_window();
    t.adv_edge = t.rcv_abs + ((wnd as u64) << t.rcv_shift);
    t.unacked_segs = 0;
    t.ack_now = false;
    t.delack_at = None;
    let p = build_tcp(t.local, t.remote, t.snd_nxt, t.rcv_nxt, ACK, wnd, &ob[..n], &[], &[], &mut st.ip_id);
    st.tx.push_back(p);
}

fn send_rst(st: &mut State, src: SocketAddr, dst: SocketAddr, seq: u32, ack: Option<u32>) {
    let p = match ack {
        Some(a) => build_tcp(src, dst, seq, a, RST | ACK, 0, &[], &[], &[], &mut st.ip_id),
        None => build_tcp(src, dst, seq, 0, RST, 0, &[], &[], &[], &mut st.ip_id),
    };
    st.tx.push_back(p);
}

/// Transmit one segment `[seq, seq+len)` (+FIN) of the send buffer.
fn transmit(st: &mut State, port: u16, seq: u32, len: usize, fin: bool) {
    let Some(t) = st.tcp.get_mut(&port) else { return };
    let off = seq.wrapping_sub(t.snd_una) as usize;
    let (a, b) = t.sbuf.as_slices();
    let (d1, d2): (&[u8], &[u8]) = if off >= a.len() {
        (&b[off - a.len()..off - a.len() + len], &[])
    } else if off + len <= a.len() {
        (&a[off..off + len], &[])
    } else {
        (&a[off..], &b[..off + len - a.len()])
    };
    let mut flags = ACK;
    if fin {
        flags |= FIN;
    }
    if len > 0 && off + len == t.sbuf.len() {
        flags |= PSH;
    }
    let mut ob = [0u8; 40];
    let n = sack_opts(t, &mut ob);
    let wnd = t.adv_window();
    t.adv_edge = t.rcv_abs + ((wnd as u64) << t.rcv_shift);
    t.unacked_segs = 0;
    t.ack_now = false;
    t.delack_at = None;
    let p = build_tcp(t.local, t.remote, seq, t.rcv_nxt, flags, wnd, &ob[..n], d1, d2, &mut st.ip_id);
    st.tx.push_back(p);
}

/// Send what the windows allow: retransmissions first, then new data, FIN,
/// and a pure ACK if one is owed and nothing carried it.
fn output(st: &mut State, port: u16, now: Instant) {
    loop {
        if st.tx.len() >= TX_QUEUE {
            st.tx_paused = true;
            break;
        }
        let Some(t) = st.tcp.get_mut(&port) else { return };
        if t.state != TState::Established {
            break;
        }
        // retransmissions
        if t.lost_pending > 0 && t.pipe < t.cwnd {
            if let Some(i) = t.segs.iter().position(|s| s.lost && !s.sacked) {
                let s = &mut t.segs[i];
                s.lost = false;
                s.retrans = true;
                s.sent = now;
                let (seq, len, fin) = (s.seq, s.len as usize, s.fin);
                t.lost_pending -= 1;
                t.pipe += len + fin as usize;
                if t.rto_at.is_none() {
                    t.set_rto(now);
                }
                transmit(st, port, seq, len, fin);
                continue;
            }
            t.lost_pending = 0;
        }
        let sent_off = (t.snd_nxt.wrapping_sub(t.snd_una) as usize).saturating_sub((t.fin_sent && !t.fin_acked) as usize);
        let unsent = t.sbuf.len().saturating_sub(sent_off);
        let wnd_left = (t.snd_wnd as usize).saturating_sub(sent_off);
        let can_cwnd = t.cwnd.saturating_sub(t.pipe);
        if unsent > 0 && !t.fin_sent && (wnd_left > 0 || (t.persist && t.segs.is_empty())) {
            let mut len = unsent.min(t.mss);
            if wnd_left == 0 {
                len = 1; // zero-window probe
                t.persist = false;
            } else {
                len = len.min(wnd_left);
            }
            if can_cwnd < len && !t.segs.is_empty() {
                break;
            }
            // no runts at a window edge while data is in flight
            if len < t.mss && len < unsent && !t.segs.is_empty() {
                break;
            }
            let seq = t.snd_nxt;
            let fin = t.fin_queued && len == unsent && wnd_left > len;
            t.segs.push_back(SentSeg { seq, len: len as u32, fin, sent: now, retrans: false, sacked: false, lost: false });
            t.snd_nxt = t.snd_nxt.wrapping_add(len as u32 + fin as u32);
            if fin {
                t.fin_sent = true;
            }
            t.pipe += len + fin as usize;
            if t.rto_at.is_none() {
                t.set_rto(now);
            }
            if !t.tlp_out {
                let pto = (t.srtt() * 2).max(Duration::from_millis(2));
                t.tlp_at = Some(now + pto);
            }
            transmit(st, port, seq, len, fin);
            continue;
        }
        if unsent == 0 && t.fin_queued && !t.fin_sent {
            let seq = t.snd_nxt;
            t.segs.push_back(SentSeg { seq, len: 0, fin: true, sent: now, retrans: false, sacked: false, lost: false });
            t.snd_nxt = t.snd_nxt.wrapping_add(1);
            t.fin_sent = true;
            t.pipe += 1;
            if t.rto_at.is_none() {
                t.set_rto(now);
            }
            transmit(st, port, seq, 0, true);
            continue;
        }
        if unsent > 0 && wnd_left == 0 && t.segs.is_empty() && t.rto_at.is_none() {
            // persist timer
            t.rto_at = Some(now + t.rto);
        }
        break;
    }
    if let Some(t) = st.tcp.get(&port) {
        if t.ack_now && st.tx.len() < TX_QUEUE * 2 {
            send_ack(st, port);
        }
    }
}

fn input_packet(st: &mut State, now: Instant, p: &[u8]) {
    let (src, dst, proto, hl, total) = match p.first().map(|v| v >> 4) {
        Some(4) if p.len() >= 20 => {
            let ihl = ((p[0] & 15) as usize) * 4;
            let total = (u16::from_be_bytes([p[2], p[3]]) as usize).min(p.len());
            if ihl < 20 || total < ihl {
                return;
            }
            let frag = u16::from_be_bytes([p[6], p[7]]);
            if frag & 0x3fff != 0 {
                // a fragment: MF set or a non-zero offset
                if let Some(whole) = reassemble_v4(st, now, &p[..total]) {
                    input_packet(st, now, &whole);
                }
                return;
            }
            let s = IpAddr::from([p[12], p[13], p[14], p[15]]);
            let d = IpAddr::from([p[16], p[17], p[18], p[19]]);
            (s, d, p[9], ihl, total)
        }
        Some(6) if p.len() >= 40 => {
            let total = (40 + u16::from_be_bytes([p[4], p[5]]) as usize).min(p.len());
            let mut s = [0u8; 16];
            s.copy_from_slice(&p[8..24]);
            let mut d = [0u8; 16];
            d.copy_from_slice(&p[24..40]);
            let (s, d) = (IpAddr::from(s), IpAddr::from(d));
            // walk extension headers
            let mut nh = p[6];
            let mut off = 40;
            loop {
                match nh {
                    0 | 43 | 60 => {
                        if off + 8 > total {
                            return;
                        }
                        nh = p[off];
                        off += (p[off + 1] as usize + 1) * 8;
                    }
                    44 => {
                        if let Some(whole) = reassemble_v6(st, now, &p[..total], off) {
                            input_packet(st, now, &whole);
                        }
                        return;
                    }
                    _ => break,
                }
            }
            if off > total {
                return;
            }
            (s, d, nh, off, total)
        }
        _ => return,
    };
    let body = &p[hl..total];
    match proto {
        6 => {
            if let Some(seg) = parse_tcp(src, dst, body) {
                tcp_input(st, now, seg);
            }
        }
        17 => {
            if body.len() < 8 {
                return;
            }
            let sport = u16::from_be_bytes([body[0], body[1]]);
            let dport = u16::from_be_bytes([body[2], body[3]]);
            let ulen = (u16::from_be_bytes([body[4], body[5]]) as usize).clamp(8, body.len());
            if let Some(u) = st.udp.get_mut(&dport) {
                if u.rx.len() < UDP_RX_QUEUE {
                    u.rx.push_back((body[8..ulen].to_vec(), SocketAddr::new(src, sport)));
                }
                if let Some(w) = u.waker.take() {
                    w.wake();
                }
            }
        }
        _ => {}
    }
}

fn reassemble_v4(st: &mut State, now: Instant, p: &[u8]) -> Option<Vec<u8>> {
    let ihl = ((p[0] & 15) as usize) * 4;
    let id = u16::from_be_bytes([p[4], p[5]]) as u32 | ((p[9] as u32) << 16);
    let frag = u16::from_be_bytes([p[6], p[7]]);
    let off = ((frag & 0x1fff) as usize) * 8;
    let more = frag & 0x2000 != 0;
    let s = IpAddr::from([p[12], p[13], p[14], p[15]]);
    let d = IpAddr::from([p[16], p[17], p[18], p[19]]);
    let (mut out, data) = frag_add(st, now, (s, d, id), off, more, &p[ihl..], || {
        let mut h = p[..ihl].to_vec();
        h[6] = 0;
        h[7] = 0;
        h
    })?;
    let total = (out.len() + data.len()) as u16;
    out[2..4].copy_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&data);
    Some(out)
}

fn reassemble_v6(st: &mut State, now: Instant, p: &[u8], fh: usize) -> Option<Vec<u8>> {
    if fh + 8 > p.len() || fh != 40 {
        // fragment headers after other extension headers are not reassembled
        return None;
    }
    let nh = p[fh];
    let fo = u16::from_be_bytes([p[fh + 2], p[fh + 3]]);
    let off = ((fo >> 3) as usize) * 8;
    let more = fo & 1 != 0;
    let id = u32::from_be_bytes([p[fh + 4], p[fh + 5], p[fh + 6], p[fh + 7]]);
    let mut s = [0u8; 16];
    s.copy_from_slice(&p[8..24]);
    let mut d = [0u8; 16];
    d.copy_from_slice(&p[24..40]);
    let (mut out, data) = frag_add(st, now, (IpAddr::from(s), IpAddr::from(d), id), off, more, &p[fh + 8..], || {
        let mut h = p[..40].to_vec();
        h[6] = nh;
        h
    })?;
    out[4..6].copy_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(&data);
    Some(out)
}

fn frag_add(
    st: &mut State,
    now: Instant,
    key: (IpAddr, IpAddr, u32),
    off: usize,
    more: bool,
    data: &[u8],
    hdr: impl FnOnce() -> Vec<u8>,
) -> Option<(Vec<u8>, Vec<u8>)> {
    st.frags.retain(|_, f| now.duration_since(f.created) < FRAG_TIMEOUT);
    if !st.frags.contains_key(&key) && st.frags.len() >= MAX_FRAG_SETS {
        return None;
    }
    if off + data.len() > 65535 {
        st.frags.remove(&key);
        return None;
    }
    let f = st.frags.entry(key).or_insert_with(|| FragSet { created: now, parts: BTreeMap::new(), total: None, first_hdr: Vec::new() });
    if off == 0 {
        f.first_hdr = hdr();
    }
    if !more {
        f.total = Some(off + data.len());
    }
    f.parts.insert(off, data.to_vec());
    let total = f.total?;
    if f.first_hdr.is_empty() {
        return None;
    }
    let mut have = 0usize;
    for (&o, v) in &f.parts {
        if o > have {
            return None;
        }
        have = have.max(o + v.len());
    }
    if have < total {
        return None;
    }
    let f = st.frags.remove(&key)?;
    let mut out = vec![0u8; total];
    for (o, v) in f.parts {
        if o >= total {
            continue;
        }
        let e = (o + v.len()).min(total);
        out[o..e].copy_from_slice(&v[..e - o]);
    }
    Some((f.first_hdr, out))
}

fn tcp_input(st: &mut State, now: Instant, seg: TcpSeg<'_>) {
    let port = seg.dst.port();
    let known = st.tcp.get(&port).map(|t| t.remote == seg.src && t.local.ip() == seg.dst.ip()).unwrap_or(false);
    if !known {
        if seg.flags & RST == 0 {
            let seq_len = seg.payload.len() as u32 + (seg.flags & SYN != 0) as u32 + (seg.flags & FIN != 0) as u32;
            if seg.flags & ACK != 0 {
                send_rst(st, seg.dst, seg.src, seg.ack, None);
            } else {
                send_rst(st, seg.dst, seg.src, 0, Some(seg.seq.wrapping_add(seq_len)));
            }
        }
        return;
    }
    let t = st.tcp.get_mut(&port).unwrap();
    match t.state {
        TState::Closed => return,
        TState::SynSent => {
            if seg.flags & ACK != 0 && seg.ack != t.iss.wrapping_add(1) {
                if seg.flags & RST == 0 {
                    send_rst(st, seg.dst, seg.src, seg.ack, None);
                }
                return;
            }
            if seg.flags & RST != 0 {
                if seg.flags & ACK != 0 {
                    t.err = Some(io::ErrorKind::ConnectionRefused);
                    t.state = TState::Closed;
                    t.rto_at = None;
                    t.wake_all();
                    if t.dropped {
                        st.tcp.remove(&port);
                    }
                }
                return;
            }
            if seg.flags & SYN == 0 || seg.flags & ACK == 0 {
                return;
            }
            t.rcv_nxt = seg.seq.wrapping_add(1);
            t.rcv_abs = 0;
            t.snd_una = seg.ack;
            t.highest_sacked = seg.ack;
            t.snd_wnd = seg.wnd as u32;
            t.snd_wl1 = seg.seq;
            t.snd_wl2 = seg.ack;
            match seg.mss {
                Some(m) => t.mss = t.mss.min(m as usize).max(64),
                None => t.mss = t.mss.min(536),
            }
            match seg.wscale {
                Some(s) => {
                    t.snd_shift = s;
                    t.rcv_shift = RCV_WSCALE;
                }
                None => {
                    t.snd_shift = 0;
                    t.rcv_shift = 0;
                }
            }
            t.sack_ok = seg.sack_ok;
            t.cwnd = INIT_CWND_SEGS * t.mss;
            if t.syn_tries == 1 {
                if let Some(d) = t.rto_at {
                    let left = d.saturating_duration_since(now);
                    t.rtt_sample(INIT_RTO.saturating_sub(left));
                }
            }
            t.rto = t.base_rto();
            t.rto_at = None;
            t.state = TState::Established;
            t.ack_now = true;
            t.wake_all();
            output(st, port, now);
            return;
        }
        _ => {}
    }
    // synchronized states
    let rcv_wnd = t.rcv_space() as u32;
    let seq_len = seg.payload.len() as u32 + (seg.flags & FIN != 0) as u32;
    if seg.flags & RST != 0 {
        let off = seg.seq.wrapping_sub(t.rcv_nxt);
        if off < rcv_wnd.max(1) {
            t.err = Some(io::ErrorKind::ConnectionReset);
            t.state = TState::Closed;
            t.segs.clear();
            t.rto_at = None;
            t.tlp_at = None;
            t.reo_at = None;
            t.delack_at = None;
            t.wake_all();
            if t.dropped {
                st.tcp.remove(&port);
            }
        }
        return;
    }
    if seg.flags & SYN != 0 {
        // a retransmitted SYN-ACK: our ACK was lost
        t.ack_now = true;
        output(st, port, now);
        return;
    }
    if seg.flags & ACK == 0 {
        return;
    }
    // ---- ACK processing
    let ack = seg.ack;
    if seq_lt(t.snd_nxt, ack) {
        t.ack_now = true;
        output(st, port, now);
        return;
    }
    let mut acked_bytes = 0usize;
    let mut advanced = false;
    if seq_lt(t.snd_una, ack) {
        advanced = true;
        let mut newest: Option<SentSeg> = None;
        while let Some(s) = t.segs.front().copied() {
            if !seq_le(s.end(), ack) {
                break;
            }
            t.segs.pop_front();
            if !s.sacked {
                if s.lost {
                    t.lost_pending -= 1;
                } else {
                    t.pipe = t.pipe.saturating_sub(s.seq_len() as usize);
                }
                acked_bytes += s.seq_len() as usize;
                if !s.retrans {
                    newest = Some(s);
                }
            }
            if s.fin {
                t.fin_acked = true;
            }
        }
        if let Some(s) = newest {
            t.rtt_sample(now - s.sent);
            if t.rack_time.map(|r| s.sent > r).unwrap_or(true) {
                t.rack_time = Some(s.sent);
            }
        }
        let data_acked = (ack.wrapping_sub(t.snd_una) as usize).min(t.sbuf.len());
        t.sbuf.drain(..data_acked);
        t.snd_una = ack;
        if seq_lt(t.highest_sacked, ack) {
            t.highest_sacked = ack;
        }
        t.dupacks = 0;
        t.tlp_out = false;
        if let Some(rp) = t.recovery {
            if seq_le(rp, ack) {
                t.recovery = None;
            } else if !t.sack_ok && !t.segs.is_empty() {
                // NewReno partial ACK: the next hole is lost too
                t.mark_lost(0, now);
            }
        }
        t.rto = t.base_rto();
        t.rto_at = if t.segs.is_empty() { None } else { Some(now + t.rto) };
        if t.segs.is_empty() {
            t.tlp_at = None;
            t.rack_time = None;
        }
        if let Some(w) = t.wr_waker.take() {
            w.wake();
        }
    }
    // window update (RFC 9293 3.10.7.4)
    if seq_lt(t.snd_wl1, seg.seq) || (t.snd_wl1 == seg.seq && seq_le(t.snd_wl2, ack)) || advanced {
        t.snd_wnd = (seg.wnd as u32) << t.snd_shift;
        t.snd_wl1 = seg.seq;
        t.snd_wl2 = ack;
        if t.snd_wnd > 0 {
            t.persist = false;
        }
    }
    // SACK / duplicate ACKs
    if t.sack_ok && seg.nsacks > 0 {
        for i in 0..seg.nsacks {
            let (l, r) = seg.sacks[i];
            t.on_sack(l, r, now);
        }
    } else if !advanced && seg.payload.is_empty() && seg.flags & FIN == 0 && !t.segs.is_empty() && !t.sack_ok {
        t.dupacks += 1;
        if t.dupacks == 3 && t.recovery.is_none() {
            t.mark_lost(0, now);
        }
    }
    if !t.segs.is_empty() && (seq_lt(t.snd_una, t.highest_sacked) || t.rack_time.is_some()) {
        t.detect_losses(now);
    }
    t.on_ack_cc(now, acked_bytes);

    // ---- data
    let mut deliver = false;
    if !seg.payload.is_empty() || seg.flags & FIN != 0 {
        let rel = seg.seq.wrapping_sub(t.rcv_nxt) as i32 as i64;
        let abs = t.rcv_abs as i64 + rel;
        let mut data = seg.payload;
        let mut sabs = abs;
        if sabs < t.rcv_abs as i64 {
            let cut = (t.rcv_abs as i64 - sabs) as usize;
            data = if cut >= data.len() { &[] } else { &data[cut..] };
            sabs = t.rcv_abs as i64;
        }
        let limit = t.rcv_abs + rcv_wnd as u64;
        if seg.flags & FIN != 0 && !t.fin_rcvd {
            let fin_at = (abs + seg.payload.len() as i64).max(0) as u64;
            if fin_at <= limit {
                t.fin_abs = Some(fin_at);
            }
        }
        let sabs = sabs as u64;
        if !data.is_empty() && sabs < limit {
            let keep = ((limit - sabs) as usize).min(data.len());
            let data = &data[..keep];
            if sabs == t.rcv_abs {
                t.rbuf.extend(data);
                t.rcv_abs += data.len() as u64;
                t.rcv_nxt = t.rcv_nxt.wrapping_add(data.len() as u32);
                deliver = true;
                if !t.ooo.is_empty() {
                    t.ack_now = true;
                    // pull now-contiguous segments
                    while let Some((&s, _)) = t.ooo.iter().next() {
                        if s > t.rcv_abs {
                            break;
                        }
                        let v = t.ooo.remove(&s).unwrap();
                        let skip = (t.rcv_abs - s) as usize;
                        if skip < v.len() {
                            t.rbuf.extend(&v[skip..]);
                            t.rcv_abs += (v.len() - skip) as u64;
                            t.rcv_nxt = t.rcv_nxt.wrapping_add((v.len() - skip) as u32);
                        }
                    }
                    if t.ooo.is_empty() {
                        t.last_ooo = None;
                    }
                }
                t.unacked_segs += 1;
            } else {
                ooo_insert(&mut t.ooo, sabs, data);
                t.last_ooo = Some(sabs);
                t.ack_now = true;
            }
        } else if seq_len > 0 {
            // duplicate or out of window: re-ACK
            t.ack_now = true;
        }
        if let Some(f) = t.fin_abs {
            if f == t.rcv_abs && !t.fin_rcvd {
                t.fin_rcvd = true;
                t.rcv_nxt = t.rcv_nxt.wrapping_add(1);
                t.rcv_abs += 1;
                t.ack_now = true;
                deliver = true;
            }
        }
        if t.unacked_segs >= 2 {
            t.ack_now = true;
        } else if !t.ack_now && t.unacked_segs > 0 && t.delack_at.is_none() {
            t.delack_at = Some(now + DELACK);
        }
    }
    if deliver {
        if let Some(w) = t.rd_waker.take() {
            w.wake();
        }
    }
    if t.fin_rcvd && t.fin_acked && t.tw_at.is_none() {
        t.tw_at = Some(now + TIME_WAIT);
        t.state = TState::TimeWait;
        t.rto_at = None;
        t.tlp_at = None;
        t.wake_all();
        // the final ACK of the peer's FIN
        if t.ack_now {
            send_ack(st, port);
        }
        return;
    }
    output(st, port, now);
}

/// Insert `[s, s+len)` into the out-of-order store, keeping it free of
/// overlaps (the parts already held win).
fn ooo_insert(ooo: &mut BTreeMap<u64, Vec<u8>>, mut s: u64, data: &[u8]) {
    let mut data = data;
    if let Some((&ps, pv)) = ooo.range(..=s).next_back() {
        let pe = ps + pv.len() as u64;
        if pe >= s + data.len() as u64 {
            return;
        }
        if pe > s {
            data = &data[(pe - s) as usize..];
            s = pe;
        }
    }
    loop {
        let e = s + data.len() as u64;
        let next = ooo.range(s..).next().map(|(&k, v)| (k, k + v.len() as u64));
        match next {
            Some((ns, ne)) if ns < e => {
                if ne <= e {
                    ooo.remove(&ns);
                } else {
                    data = &data[..(ns - s) as usize];
                    break;
                }
            }
            _ => break,
        }
    }
    if !data.is_empty() {
        ooo.insert(s, data.to_vec());
    }
}

fn run_timers(inner: &Inner, st: &mut State, now: Instant) {
    let ports: Vec<u16> = st.tcp.iter().filter(|(_, t)| t.deadline().map(|d| d <= now).unwrap_or(false)).map(|(p, _)| *p).collect();
    for port in ports {
        let mut remove = false;
        {
            let t = st.tcp.get_mut(&port).unwrap();
            if t.tw_at.map(|d| d <= now).unwrap_or(false) {
                t.tw_at = None;
                if t.dropped {
                    remove = true;
                } else {
                    t.state = TState::Closed;
                }
            }
            if !remove && t.linger_at.map(|d| d <= now).unwrap_or(false) {
                t.linger_at = None;
                if t.state == TState::Established {
                    let (l, r, seq, ack) = (t.local, t.remote, t.snd_nxt, t.rcv_nxt);
                    send_rst(st, l, r, seq, Some(ack));
                }
                remove = true;
            }
        }
        if remove {
            st.tcp.remove(&port);
            continue;
        }
        let t = st.tcp.get_mut(&port).unwrap();
        if t.delack_at.map(|d| d <= now).unwrap_or(false) {
            t.delack_at = None;
            t.ack_now = true;
        }
        if t.reo_at.map(|d| d <= now).unwrap_or(false) {
            t.reo_at = None;
            t.detect_losses(now);
        }
        if t.tlp_at.map(|d| d <= now).unwrap_or(false) {
            t.tlp_at = None;
            if !t.segs.is_empty() && !t.tlp_out && t.state == TState::Established {
                t.tlp_out = true;
                let sent_off = (t.snd_nxt.wrapping_sub(t.snd_una) as usize).saturating_sub((t.fin_sent && !t.fin_acked) as usize);
                let unsent = t.sbuf.len().saturating_sub(sent_off);
                if unsent == 0 || (t.snd_wnd as usize) <= sent_off {
                    // probe with the last segment
                    let mut probe = None;
                    if let Some(s) = t.segs.back_mut() {
                        if !s.sacked && !s.lost {
                            s.retrans = true;
                            s.sent = now;
                            probe = Some((s.seq, s.len as usize, s.fin));
                        }
                    }
                    if let Some((seq, len, fin)) = probe {
                        transmit(st, port, seq, len, fin);
                    }
                } else {
                    // allow one new segment beyond cwnd
                    t.cwnd += t.mss;
                }
            }
        }
        let t = st.tcp.get_mut(&port).unwrap();
        if t.rto_at.map(|d| d <= now).unwrap_or(false) {
            t.rto_at = None;
            match t.state {
                TState::SynSent => {
                    if t.syn_tries >= 6 {
                        t.err = Some(io::ErrorKind::TimedOut);
                        t.state = TState::Closed;
                        t.wake_all();
                    } else {
                        t.syn_tries += 1;
                        t.rto = (t.rto * 2).min(MAX_RTO);
                        t.rto_at = Some(now + t.rto);
                        let mtu = st.mtu;
                        let syn = build_syn(st.tcp.get(&port).unwrap(), mtu, &mut st.ip_id);
                        st.tx.push_back(syn);
                    }
                }
                TState::Established => {
                    if t.segs.is_empty() {
                        // persist: probe a zero window
                        t.persist = true;
                        t.rto = (t.rto * 2).min(MAX_RTO);
                    } else {
                        // RTO: everything outstanding is lost
                        let flight = t.pipe;
                        for s in t.segs.iter_mut() {
                            if !s.sacked && !s.lost {
                                s.lost = true;
                                t.lost_pending += 1;
                            }
                        }
                        t.pipe = 0;
                        t.ssthresh = (flight.max(t.cwnd) / 2).max(2 * t.mss);
                        if t.cc == Cc::Cubic {
                            t.w_max = t.cwnd as f64;
                            t.epoch = None;
                        }
                        t.cwnd = t.mss;
                        t.recovery = Some(t.snd_nxt);
                        t.recovery_start = now;
                        t.rto = (t.rto * 2).min(MAX_RTO);
                        t.rto_at = Some(now + t.rto);
                        t.tlp_out = true;
                        t.rack_time = None;
                    }
                }
                _ => {}
            }
        }
        output(st, port, now);
    }
    finish(inner, st);
}

/// A TCP connection in the stack.
pub struct TcpConn {
    stack: NetStack,
    port: u16,
}

fn conn_error(e: io::ErrorKind, write: bool) -> io::Error {
    match e {
        io::ErrorKind::ConnectionReset => io::Error::new(e, "connection reset by peer"),
        _ if write => io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"),
        _ => io::Error::new(e, "connection aborted"),
    }
}

impl AsyncRead for TcpConn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let inner = &self.stack.inner;
        let mut st = inner.st.lock();
        let port = self.port;
        let Some(t) = st.tcp.get_mut(&port) else {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection")));
        };
        if !t.rbuf.is_empty() {
            let n = buf.remaining().min(t.rbuf.len());
            let (a, b) = t.rbuf.as_slices();
            if n <= a.len() {
                buf.put_slice(&a[..n]);
            } else {
                buf.put_slice(a);
                buf.put_slice(&b[..n - a.len()]);
            }
            t.rbuf.drain(..n);
            // window update once a useful amount opened up
            if t.state == TState::Established && !t.fin_rcvd {
                let new_edge = t.rcv_abs + t.rcv_space().min(65535usize << t.rcv_shift) as u64;
                let grow = new_edge.saturating_sub(t.adv_edge);
                let small = t.adv_edge <= t.rcv_abs + 4 * t.mss as u64;
                if grow >= (RCV_BUF / 4) as u64 || (small && grow >= 2 * t.mss as u64) {
                    send_ack(&mut st, port);
                    finish(inner, &mut st);
                }
            }
            return Poll::Ready(Ok(()));
        }
        if t.fin_rcvd {
            return Poll::Ready(Ok(()));
        }
        if let Some(e) = t.err {
            return Poll::Ready(Err(conn_error(e, false)));
        }
        if t.state == TState::Closed {
            return Poll::Ready(Ok(()));
        }
        t.rd_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for TcpConn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let inner = &self.stack.inner;
        let mut st = inner.st.lock();
        let port = self.port;
        let Some(t) = st.tcp.get_mut(&port) else {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe")));
        };
        if let Some(e) = t.err {
            return Poll::Ready(Err(conn_error(e, true)));
        }
        if t.fin_queued || t.state != TState::Established {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe")));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let space = SND_BUF.saturating_sub(t.sbuf.len());
        if space == 0 {
            t.wr_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = space.min(buf.len());
        t.sbuf.extend(&buf[..n]);
        output(&mut st, port, Instant::now());
        finish(inner, &mut st);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let inner = &self.stack.inner;
        let mut st = inner.st.lock();
        let port = self.port;
        if let Some(t) = st.tcp.get_mut(&port) {
            if t.state == TState::Established && !t.fin_queued {
                t.fin_queued = true;
                output(&mut st, port, Instant::now());
                finish(inner, &mut st);
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for TcpConn {
    fn drop(&mut self) {
        let inner = &self.stack.inner;
        let mut st = inner.st.lock();
        let port = self.port;
        let now = Instant::now();
        let Some(t) = st.tcp.get_mut(&port) else { return };
        t.dropped = true;
        t.rd_waker = None;
        t.wr_waker = None;
        match t.state {
            TState::Established => {
                if !t.rbuf.is_empty() {
                    // unread data: abort like a kernel close()
                    let (l, r, seq, ack) = (t.local, t.remote, t.snd_nxt, t.rcv_nxt);
                    st.tcp.remove(&port);
                    send_rst(&mut st, l, r, seq, Some(ack));
                } else {
                    t.fin_queued = true;
                    t.linger_at = Some(now + LINGER);
                    output(&mut st, port, now);
                }
            }
            TState::SynSent => {
                let (l, r, seq) = (t.local, t.remote, t.snd_nxt);
                st.tcp.remove(&port);
                send_rst(&mut st, l, r, seq, None);
            }
            TState::TimeWait => {}
            TState::Closed => {
                st.tcp.remove(&port);
            }
        }
        finish(inner, &mut st);
    }
}

/// A UDP socket in the stack (wildcard address, both families).
pub struct UdpConn {
    stack: NetStack,
    port: u16,
    closed: AtomicBool,
}

impl Drop for UdpConn {
    fn drop(&mut self) {
        self.stack.inner.st.lock().udp.remove(&self.port);
    }
}

fn udp_packets(st: &mut State, src: SocketAddr, dst: SocketAddr, data: &[u8]) -> Vec<Vec<u8>> {
    let ulen = 8 + data.len();
    let mut u = Vec::with_capacity(ulen);
    u.extend_from_slice(&src.port().to_be_bytes());
    u.extend_from_slice(&dst.port().to_be_bytes());
    u.extend_from_slice(&(ulen as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(data);
    let mut c = fold(sum16(&u, pseudo(src.ip(), dst.ip(), 17, ulen)));
    if c == 0 {
        c = 0xffff;
    }
    u[6..8].copy_from_slice(&c.to_be_bytes());
    st.ip_id = st.ip_id.wrapping_add(1);
    let id = st.ip_id;
    let hl = ip_hdr_len(dst.ip());
    if hl + ulen <= st.mtu {
        let mut p = Vec::with_capacity(hl + ulen);
        put_ip(&mut p, src.ip(), dst.ip(), 17, ulen, id, false);
        p.extend_from_slice(&u);
        return vec![p];
    }
    let mut out = Vec::new();
    if dst.is_ipv4() {
        let chunk = (st.mtu - 20) & !7;
        let mut off = 0;
        while off < u.len() {
            let end = (off + chunk).min(u.len());
            let mut p = Vec::with_capacity(20 + end - off);
            put_ip(&mut p, src.ip(), dst.ip(), 17, end - off, id, false);
            let mut fo = (off / 8) as u16;
            if end < u.len() {
                fo |= 0x2000;
            }
            p[6..8].copy_from_slice(&fo.to_be_bytes());
            p[10] = 0;
            p[11] = 0;
            let c = ipv4_checksum(&p[..20]);
            p[10..12].copy_from_slice(&c.to_be_bytes());
            p.extend_from_slice(&u[off..end]);
            out.push(p);
            off = end;
        }
    } else {
        let chunk = (st.mtu - 48) & !7;
        let id32 = (id as u32) | ((rand::random::<u16>() as u32) << 16);
        let mut off = 0;
        while off < u.len() {
            let end = (off + chunk).min(u.len());
            let mut p = Vec::with_capacity(48 + end - off);
            put_ip(&mut p, src.ip(), dst.ip(), 44, 8 + end - off, id, false);
            let mut fo = ((off / 8) as u16) << 3;
            if end < u.len() {
                fo |= 1;
            }
            p.extend_from_slice(&[17, 0]);
            p.extend_from_slice(&fo.to_be_bytes());
            p.extend_from_slice(&id32.to_be_bytes());
            p.extend_from_slice(&u[off..end]);
            out.push(p);
            off = end;
        }
    }
    out
}

#[async_trait]
impl Datagram for UdpConn {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        let sa = match dst {
            Address::Ip(sa) => SocketAddr::new(unmap(sa.ip()), sa.port()),
            Address::Domain(..) => return Err(io::Error::new(io::ErrorKind::InvalidInput, "udp: destination must be an IP address")),
        };
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection"));
        }
        if buf.len() > 65507 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "message too long"));
        }
        let src = SocketAddr::new(self.stack.local_for(sa.ip())?, self.port);
        let inner = &self.stack.inner;
        let mut st = inner.st.lock();
        if st.closed {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection"));
        }
        if st.tx.len() < TX_QUEUE * 4 {
            for p in udp_packets(&mut st, src, sa, buf) {
                st.tx.push_back(p);
            }
        }
        drop(st);
        inner.out.notify_one();
        Ok(buf.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        std::future::poll_fn(|cx| {
            if self.closed.load(Ordering::Acquire) {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection")));
            }
            let mut st = self.stack.inner.st.lock();
            let closed = st.closed;
            let Some(u) = st.udp.get_mut(&self.port) else {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection")));
            };
            if let Some((d, from)) = u.rx.pop_front() {
                let n = d.len().min(buf.len());
                buf[..n].copy_from_slice(&d[..n]);
                return Poll::Ready(Ok((n, Address::Ip(from))));
            }
            if closed {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection")));
            }
            u.waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    async fn close(&self) -> io::Result<()> {
        self.closed.store(true, Ordering::Release);
        let mut st = self.stack.inner.st.lock();
        if let Some(u) = st.udp.get_mut(&self.port) {
            u.rx.clear();
            if let Some(w) = u.waker.take() {
                w.wake();
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------- IP helpers

/// connect-ip composeDatagram: decrement TTL / hop limit; None to drop.
pub fn prepare_outgoing(b: &mut [u8]) -> Option<()> {
    if b.is_empty() {
        return None;
    }
    match b[0] >> 4 {
        4 => {
            if b.len() < 20 || b[8] <= 1 {
                return None;
            }
            b[8] -= 1;
            let c = ipv4_checksum(&b[..20]);
            b[10..12].copy_from_slice(&c.to_be_bytes());
        }
        6 => {
            if b.len() < 40 || b[7] <= 1 {
                return None;
            }
            b[7] -= 1;
        }
        _ => return None,
    }
    Some(())
}

/// connect-ip handleIncomingProxiedPacket for a client that advertised
/// routes to everything: only the version and length are checked.
pub fn valid_incoming(b: &[u8]) -> bool {
    match b.first().map(|v| v >> 4) {
        Some(4) => b.len() >= 20,
        Some(6) => b.len() >= 40,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn checksums() {
        // RFC 1071 example words
        let d = [0x00u8, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(fold(sum16(&d, 0)), !0xddf2u16);
        let mut h = vec![0x45, 0, 0, 0x54, 0x12, 0x34, 0x40, 0, 0x40, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
        let c = ipv4_checksum(&h);
        h[10..12].copy_from_slice(&c.to_be_bytes());
        assert_eq!(fold(sum16(&h, 0)), 0);
        let mut p = h.clone();
        prepare_outgoing(&mut p).unwrap();
        assert_eq!(p[8], 0x3f);
        assert_eq!(u16::from_be_bytes([p[10], p[11]]), ipv4_checksum(&p));
    }

    #[test]
    fn ooo_store() {
        let mut m = BTreeMap::new();
        ooo_insert(&mut m, 10, b"abcd");
        ooo_insert(&mut m, 12, b"cdef");
        ooo_insert(&mut m, 8, b"xyab");
        ooo_insert(&mut m, 20, b"zz");
        ooo_insert(&mut m, 6, b"0123456789abcdefghijklmnop");
        let mut flat = Vec::new();
        let mut pos = 6u64;
        for (k, v) in &m {
            assert_eq!(*k, pos, "contiguous, no overlaps");
            flat.extend_from_slice(v);
            pos += v.len() as u64;
        }
        assert_eq!(&flat[..], b"0123456789abcdefghijklmnop");
        let mut m = BTreeMap::new();
        ooo_insert(&mut m, 10, b"abcd");
        ooo_insert(&mut m, 12, b"cdef");
        ooo_insert(&mut m, 8, b"xyab");
        let v: Vec<(u64, &[u8])> = m.iter().map(|(k, v)| (*k, v.as_slice())).collect();
        assert_eq!(v, vec![(8, &b"xy"[..]), (10, &b"abcd"[..]), (14, &b"ef"[..])]);
    }

    #[test]
    fn udp_fragments_roundtrip() {
        let mut st = State::new(1280);
        let src: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        let dst: SocketAddr = "10.0.0.2:53".parse().unwrap();
        let data: Vec<u8> = (0..4000u32).map(|i| i as u8).collect();
        let pkts = udp_packets(&mut st, src, dst, &data);
        assert_eq!(pkts.len(), 4);
        assert!(pkts.iter().all(|p| p.len() <= 1280));
        let now = Instant::now();
        let mut whole = None;
        for p in pkts.iter().rev() {
            if let Some(w) = reassemble_v4(&mut st, now, p) {
                whole = Some(w);
            }
        }
        let w = whole.unwrap();
        assert_eq!(&w[28..], &data[..]);
        let s6: SocketAddr = "[fd00::1]:5000".parse().unwrap();
        let d6: SocketAddr = "[fd00::2]:53".parse().unwrap();
        let pkts = udp_packets(&mut st, s6, d6, &data);
        assert!(pkts.len() >= 4 && pkts.iter().all(|p| p.len() <= 1280));
        let mut whole = None;
        for p in &pkts {
            if let Some(w) = reassemble_v6(&mut st, now, p, 40) {
                whole = Some(w);
            }
        }
        let w = whole.unwrap();
        assert_eq!(w[6], 17);
        assert_eq!(&w[48..], &data[..]);
    }

    /// A minimal peer: answers a SYN and echoes data, dropping some of
    /// what it receives to exercise SACK recovery.
    struct Peer {
        local: SocketAddr,
        remote: Option<SocketAddr>,
        nxt: u32,
        snd: u32,
        got: Vec<u8>,
        ooo: BTreeMap<u32, Vec<u8>>,
        id: u16,
        n: u64,
        drop_every: u64,
    }

    impl Peer {
        fn handle(&mut self, p: &[u8], out: &mut Vec<Vec<u8>>) {
            let src = IpAddr::from([p[12], p[13], p[14], p[15]]);
            let dst = IpAddr::from([p[16], p[17], p[18], p[19]]);
            if p[9] == 17 || u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
                let mut st = State::new(1280);
                let whole = if u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
                    static FR: std::sync::OnceLock<Mutex<State>> = std::sync::OnceLock::new();
                    let mut fs = FR.get_or_init(|| Mutex::new(State::new(1280))).lock();
                    match reassemble_v4(&mut fs, Instant::now(), p) {
                        Some(w) => w,
                        None => return,
                    }
                } else {
                    p.to_vec()
                };
                let u = &whole[20..];
                let s = SocketAddr::new(src, u16::from_be_bytes([u[0], u[1]]));
                let d = SocketAddr::new(dst, u16::from_be_bytes([u[2], u[3]]));
                let len = u16::from_be_bytes([u[4], u[5]]) as usize;
                out.extend(udp_packets(&mut st, d, s, &u[8..len]));
                return;
            }
            let seg = parse_tcp(src, dst, &p[20..]).unwrap();
            self.n += 1;
            if seg.flags & SYN != 0 {
                self.remote = Some(seg.src);
                self.local = seg.dst;
                self.nxt = seg.seq.wrapping_add(1);
                self.snd = 1001;
                let opts = [2, 4, 5, 0xb4, 1, 3, 3, 7, 1, 1, 4, 2];
                out.push(build_tcp(self.local, seg.src, 1000, self.nxt, SYN | ACK, 65535, &opts, &[], &[], &mut self.id));
                return;
            }
            if seg.payload.is_empty() {
                return;
            }
            if self.drop_every > 0 && self.n.is_multiple_of(self.drop_every) {
                return;
            }
            if seg.seq == self.nxt {
                self.got.extend_from_slice(seg.payload);
                self.nxt = self.nxt.wrapping_add(seg.payload.len() as u32);
                while let Some(v) = self.ooo.remove(&self.nxt) {
                    self.got.extend_from_slice(&v);
                    self.nxt = self.nxt.wrapping_add(v.len() as u32);
                }
            } else if seq_lt(self.nxt, seg.seq) {
                self.ooo.insert(seg.seq, seg.payload.to_vec());
            }
            let mut opts = Vec::new();
            if !self.ooo.is_empty() {
                let blocks: Vec<(u32, u32)> = self.ooo.iter().map(|(k, v)| (*k, k.wrapping_add(v.len() as u32))).take(3).collect();
                opts.extend_from_slice(&[1, 1, 5, (2 + 8 * blocks.len()) as u8]);
                for (l, r) in blocks {
                    opts.extend_from_slice(&l.to_be_bytes());
                    opts.extend_from_slice(&r.to_be_bytes());
                }
            }
            let r = self.remote.unwrap();
            out.push(build_tcp(self.local, r, self.snd, self.nxt, ACK, 8192, &opts, &[], &[], &mut self.id));
            // echo what became contiguous
            while !self.got.is_empty() {
                let n = self.got.len().min(1200);
                let d: Vec<u8> = self.got.drain(..n).collect();
                out.push(build_tcp(self.local, r, self.snd, self.nxt, ACK | PSH, 8192, &[], &d, &[], &mut self.id));
                self.snd = self.snd.wrapping_add(n as u32);
            }
        }
    }

    async fn run_echo(drop_every: u64) {
        run_echo_delay(drop_every, Duration::ZERO).await;
    }

    async fn run_echo_delay(drop_every: u64, one_way: Duration) {
        let a = NetStack::new(&[("10.0.0.1".parse().unwrap(), 32)], 1280, "");
        let peer = Arc::new(Mutex::new(Peer {
            local: "10.0.0.2:7".parse().unwrap(),
            remote: None,
            nxt: 0,
            snd: 0,
            got: Vec::new(),
            ooo: BTreeMap::new(),
            id: 0,
            n: 0,
            drop_every,
        }));
        {
            let a = a.clone();
            let peer = peer.clone();
            if one_way.is_zero() {
                tokio::spawn(async move {
                    let mut v = Vec::new();
                    while a.next_output(&mut v).await {
                        let mut back = Vec::new();
                        for p in v.drain(..) {
                            peer.lock().handle(&p, &mut back);
                        }
                        a.input(back);
                    }
                });
            } else {
                // a path with `one_way` latency in each direction
                let (to_peer, mut at_peer) = tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<Vec<u8>>)>();
                let (to_us, mut at_us) = tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<Vec<u8>>)>();
                let a2 = a.clone();
                tokio::spawn(async move {
                    let mut v = Vec::new();
                    while a2.next_output(&mut v).await {
                        let _ = to_peer.send((tokio::time::Instant::now() + one_way, std::mem::take(&mut v)));
                    }
                });
                tokio::spawn(async move {
                    while let Some((at, pkts)) = at_peer.recv().await {
                        tokio::time::sleep_until(at).await;
                        let mut back = Vec::new();
                        for p in pkts {
                            peer.lock().handle(&p, &mut back);
                        }
                        let _ = to_us.send((tokio::time::Instant::now() + one_way, back));
                    }
                });
                tokio::spawn(async move {
                    while let Some((at, pkts)) = at_us.recv().await {
                        tokio::time::sleep_until(at).await;
                        a.input(pkts);
                    }
                });
            }
        }
        let mut c = a.connect_tcp("10.0.0.2:7".parse().unwrap()).await.unwrap();
        let data: Vec<u8> = (0..2_000_000u32).map(|i| (i * 7 + i / 300) as u8).collect();
        let (mut r, mut w) = tokio::io::split(&mut c);
        let d2 = data.clone();
        let wr = async move { w.write_all(&d2).await.unwrap() };
        let rd = async move {
            let mut got = vec![0u8; 2_000_000];
            r.read_exact(&mut got).await.unwrap();
            got
        };
        let (_, got) = tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(wr, rd) }).await.expect("echo timeout");
        assert!(got == data);
        // UDP, fragmented on the way out and reassembled by the peer
        let u = a.bind_udp().unwrap();
        let dst = Address::Ip("10.0.0.2:53".parse().unwrap());
        for size in [1usize, 1000, 1200] {
            let msg: Vec<u8> = (0..size).map(|i| i as u8).collect();
            u.send_to(&msg, &dst).await.unwrap();
            let mut b = vec![0u8; 4096];
            let (n, from) = tokio::time::timeout(Duration::from_secs(5), u.recv_from(&mut b)).await.unwrap().unwrap();
            assert_eq!(&b[..n], &msg[..]);
            assert_eq!(from, dst);
        }
    }

    #[tokio::test]
    async fn echo_clean() {
        run_echo(0).await;
    }

    #[tokio::test]
    async fn echo_lossy() {
        run_echo(23).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn echo_lossy_20ms_rtt() {
        let t = Instant::now();
        run_echo_delay(50, Duration::from_millis(10)).await;
        // 2 MB each way over a 20 ms path with 2 % loss
        assert!(t.elapsed() < Duration::from_secs(10), "took {:?}", t.elapsed());
        eprintln!("lossy 20ms rtt echo: {:?}", t.elapsed());
        let t = Instant::now();
        run_echo_delay(0, Duration::from_millis(10)).await;
        eprintln!("clean 20ms rtt echo: {:?}", t.elapsed());
        assert!(t.elapsed() < Duration::from_secs(3), "took {:?}", t.elapsed());
    }
}
