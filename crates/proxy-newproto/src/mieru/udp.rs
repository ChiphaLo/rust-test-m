//! Mieru packet (UDP) underlay: one datagram per segment with its own nonce,
//! and per session the reliable transport of `protocol.Session` (sequence
//! numbers, cumulative ACKs, retransmission with back-off, early
//! retransmission, CUBIC congestion window, heartbeats).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use parking_lot::Mutex;
use proxy_core::dialer::udp_for_server;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{Instant, Sleep};
use tokio_util::sync::{CancellationToken, PollSender};

use super::proto::*;
use super::{Cfg, Sched, Underlay};

const SEND_QUEUE_CAP: usize = 1024;
const TREE_CAP: usize = 4096;
const MIN_WINDOW: u32 = 16;
const MAX_WINDOW: u32 = 4096;
const TX_LIMIT: u32 = 20;
const HEARTBEAT_US: i64 = 5_000_000;
const ACK_DELAY_US: i64 = 1_000;
const RTX_CHECK_US: i64 = 10_000;
const MAX_BACKOFF_US: i64 = 10_000_000;
const IDLE_SESSION_US: i64 = 60_000_000;

fn now_us() -> i64 {
    static T0: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    T0.get_or_init(std::time::Instant::now).elapsed().as_micros() as i64 + 1
}

struct Pkt {
    data: Vec<u8>,
    meta: [u8; META],
}

pub(crate) struct PacketUnderlay {
    cfg: Arc<Cfg>,
    sock: UdpSocket,
    aead: Aead,
    nonce: Mutex<NonceGen>,
    sessions: Mutex<HashMap<u32, mpsc::Sender<Pkt>>>,
    pub sched: Mutex<Sched>,
    in_bytes: AtomicU64,
    out_bytes: AtomicU64,
    cancel: CancellationToken,
    created: Instant,
    single: bool,
    failed: AtomicBool,
}

impl Underlay for PacketUnderlay {
    fn sched(&self) -> &Mutex<Sched> {
        &self.sched
    }
    fn done(&self) -> bool {
        self.cancel.is_cancelled()
    }
    fn sessions(&self) -> usize {
        self.sessions.lock().len()
    }
    fn volume(&self) -> (u64, u64) {
        (self.in_bytes.load(Ordering::Relaxed), self.out_bytes.load(Ordering::Relaxed))
    }
    fn shut(&self) {
        self.cancel.cancel();
    }
    fn reusable(&self) -> bool {
        // never put a new session on aging key material
        self.created.elapsed() < Duration::from_secs(60)
    }
}

impl PacketUnderlay {
    pub async fn dial(cfg: Arc<Cfg>, single: bool) -> io::Result<Arc<PacketUnderlay>> {
        let port = cfg.pick_port();
        let (sock, server) = udp_for_server(&cfg.server, port, &cfg.dial).await?;
        sock.connect(server).await?;
        let key = derive_key(&cfg.hashed, now_ns());
        let ul = Arc::new(PacketUnderlay {
            cfg: cfg.clone(),
            sock,
            aead: Aead::new(&key),
            nonce: Mutex::new(NonceGen::new(&cfg.tp.nonce, false, &cfg.username)),
            sessions: Mutex::new(HashMap::new()),
            sched: Mutex::new(Sched::default()),
            in_bytes: AtomicU64::new(0),
            out_bytes: AtomicU64::new(0),
            cancel: CancellationToken::new(),
            created: Instant::now(),
            single,
            failed: AtomicBool::new(false),
        });
        let w = Arc::downgrade(&ul);
        let cancel = ul.cancel.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = recv_loop(w.clone()) => {}
                _ = cancel.cancelled() => {}
            }
            if let Some(u) = w.upgrade() {
                u.cancel.cancel();
                u.sessions.lock().clear();
            }
        });
        Ok(ul)
    }

    pub fn open_session(self: &Arc<Self>) -> io::Result<PacketSession> {
        if self.cancel.is_cancelled() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "mieru: UDP underlay is closed"));
        }
        let (ptx, prx) = mpsc::channel::<Pkt>(1024);
        let sid = {
            let mut m = self.sessions.lock();
            let mut sid;
            loop {
                sid = rand::random::<u32>();
                if !m.contains_key(&sid) {
                    break;
                }
            }
            m.insert(sid, ptx);
            sid
        };
        let (utx, urx) = mpsc::channel::<UCmd>(4);
        let (dtx, drx) = mpsc::channel::<Bytes>(TREE_CAP);
        let err = Arc::new(Mutex::new(None));
        let eof = Arc::new(AtomicBool::new(false));
        let st = PState::new(sid, self.clone(), dtx, err.clone(), eof.clone());
        tokio::spawn(st.run(prx, urx));
        Ok(PacketSession {
            tx: PollSender::new(utx),
            rx: drx,
            cur: Bytes::new(),
            opened: false,
            le: self.cfg.tp.low_entropy_mode != 0,
            err,
            eof,
            deadline: None,
            deadline_armed: false,
        })
    }

    fn detach(&self, sid: u32) {
        let empty = {
            let mut m = self.sessions.lock();
            m.remove(&sid);
            m.is_empty()
        };
        if empty && (self.single || self.cfg.factor == 0) {
            self.cancel.cancel();
        }
    }

    fn next_nonce(&self) -> [u8; NONCE] {
        self.nonce.lock().next()
    }

    async fn send_raw(&self, b: &[u8]) {
        if let Ok(n) = self.sock.send(b).await {
            self.out_bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
    }

    async fn send_session(&self, proto: u8, sid: u32, seq: u32, payload: &[u8]) {
        let nonce = self.next_nonce();
        let mut out = Vec::with_capacity(PACKET_OVERHEAD + payload.len() + 256);
        out.extend_from_slice(&nonce);
        let cfg = &self.cfg;
        encode_session_segment(&mut out, &cfg.tp, cfg.mtu, true, &cfg.username, proto, sid, seq, 0, payload, |o, s| {
            self.aead.seal_tail(&nonce, o, s)
        });
        self.send_raw(&out).await;
    }

    async fn send_data(&self, d: DataAck, payload: &[u8], out: &mut Vec<u8>) {
        let nonce = self.next_nonce();
        out.clear();
        out.extend_from_slice(&nonce);
        let cfg = &self.cfg;
        encode_data_segment(out, &cfg.tp, cfg.mtu, true, d, payload, |o, s| self.aead.seal_tail(&nonce, o, s));
        self.send_raw(out).await;
    }
}

async fn recv_loop(w: std::sync::Weak<PacketUnderlay>) {
    let mut buf = vec![0u8; 2048];
    loop {
        let Some(u) = w.upgrade() else { return };
        let n = match u.sock.recv(&mut buf).await {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => continue,
            Err(_) => {
                u.failed.store(true, Ordering::Release);
                return;
            }
        };
        u.in_bytes.fetch_add(n as u64, Ordering::Relaxed);
        if n < NONCE + META + TAG {
            continue;
        }
        let nonce: [u8; NONCE] = buf[..NONCE].try_into().unwrap();
        let mut meta = [0u8; META + TAG];
        meta.copy_from_slice(&buf[NONCE..NONCE + META + TAG]);
        if !u.aead.open(&nonce, &mut meta) {
            continue;
        }
        let mut m = [0u8; META];
        m.copy_from_slice(&meta[..META]);
        let sid = u32::from_be_bytes([m[6], m[7], m[8], m[9]]);
        let tx = u.sessions.lock().get(&sid).cloned();
        match tx {
            Some(tx) => {
                let _ = tx.try_send(Pkt { data: buf[..n].to_vec(), meta: m });
            }
            None => {
                if is_data_ack_proto(m[0]) && timestamp_ok(&m) {
                    let unack = u32::from_be_bytes([m[14], m[15], m[16], m[17]]);
                    u.send_session(CLOSE_SESSION_REQUEST, sid, unack, &[]).await;
                }
            }
        }
    }
}

enum UCmd {
    Open(Vec<u8>),
    Data(Vec<u8>),
}

struct Seg {
    proto: u8,
    seq: u32,
    frag: u8,
    payload: Bytes,
    tx_count: u32,
    tx_time: i64,
    tx_timeout: i64,
    ack_count: u32,
}

/// congestion.CubicSendAlgorithm, plus a slow-start threshold: after a
/// timeout the window grows exponentially only up to half of the window at
/// the loss, then by the cubic curve (mieru's own algorithm restarts slow
/// start without bound and overruns the peer's socket buffer again and
/// again). The window is the sender's own business; the wire is unchanged.
struct Cubic {
    slow_start: bool,
    cwnd: u32,
    before: u32,
    last_reduction: f64,
    acks: u32,
    ssthresh: u32,
}

impl Cubic {
    fn on_ack(&mut self) {
        if self.slow_start {
            self.cwnd += 1;
            if self.cwnd >= self.ssthresh {
                self.slow_start = false;
                self.before = self.cwnd;
                self.last_reduction = now_us() as f64 / 1e6;
                self.acks = 0;
            }
        } else {
            self.acks += 1;
            let k = (self.before as f64 * (1.0 - 0.7) / 0.4).cbrt();
            let t = now_us() as f64 / 1e6 - self.last_reduction;
            self.cwnd = (0.4 * (t - k).powi(3) + self.before as f64).max(0.0) as u32 + self.acks / 16;
        }
        self.cwnd = self.cwnd.clamp(MIN_WINDOW, MAX_WINDOW);
    }
    fn on_loss(&mut self) {
        self.slow_start = false;
        self.last_reduction = now_us() as f64 / 1e6;
        self.before = self.cwnd;
        self.acks = 0;
        self.cwnd = ((self.cwnd as f64 * 0.7) as u32).clamp(MIN_WINDOW, MAX_WINDOW);
        self.ssthresh = self.cwnd;
    }
    fn on_timeout(&mut self) {
        self.ssthresh = (self.cwnd / 2).max(MIN_WINDOW);
        self.slow_start = true;
        self.cwnd = MIN_WINDOW;
        self.before = 0;
        self.last_reduction = 0.0;
        self.acks = 0;
    }
}

/// congestion.RTTStats with maxAckDelay 1 ms and RTO multiplier 1.5
#[derive(Default)]
struct Rtt {
    has: bool,
    srtt: i64,
    dev: i64,
}

impl Rtt {
    fn update(&mut self, sample: i64) {
        if sample <= 0 {
            return;
        }
        if !self.has {
            self.has = true;
            self.srtt = sample;
            self.dev = sample / 2;
        } else {
            self.dev = (0.75 * self.dev as f32 + 0.25 * (self.srtt - sample).abs() as f32) as i64;
            self.srtt = (self.srtt as f32 * 0.875 + sample as f32 * 0.125) as i64;
        }
    }
    fn rto(&self) -> i64 {
        if !self.has {
            return 2_000_000;
        }
        (((self.srtt + (4 * self.dev).max(10_000)) + ACK_DELAY_US) as f64 * 1.5) as i64
    }
}

struct PState {
    sid: u32,
    ul: Arc<PacketUnderlay>,
    cfg: Arc<Cfg>,
    established: bool,
    open_sent: bool,
    send_queue: VecDeque<Seg>,
    send_buf: BTreeMap<u32, Seg>,
    recv_buf: BTreeMap<u32, (u8, Bytes, u16)>,
    next_send: u32,
    next_recv: u32,
    remote_window: u32,
    cubic: Cubic,
    rtt: Rtt,
    next_rtx: i64,
    ack_pending: bool,
    ack_deadline: i64,
    last_tx: i64,
    last_rx: i64,
    jitter: i64,
    out: mpsc::Sender<Bytes>,
    err: Arc<Mutex<Option<String>>>,
    eof: Arc<AtomicBool>,
    scratch: Vec<u8>,
    closed: bool,
    stat_tx: u64,
    stat_rtx: u64,
    stat_timeouts: u64,
}

fn jitter_us() -> i64 {
    (intn(2001) as i64 - 1000) * 1000
}

impl PState {
    fn new(sid: u32, ul: Arc<PacketUnderlay>, out: mpsc::Sender<Bytes>, err: Arc<Mutex<Option<String>>>, eof: Arc<AtomicBool>) -> PState {
        let now = now_us();
        PState {
            sid,
            cfg: ul.cfg.clone(),
            ul,
            established: false,
            open_sent: false,
            send_queue: VecDeque::new(),
            send_buf: BTreeMap::new(),
            recv_buf: BTreeMap::new(),
            next_send: 0,
            next_recv: 0,
            remote_window: MIN_WINDOW,
            cubic: Cubic { slow_start: true, cwnd: MIN_WINDOW, before: 0, last_reduction: 0.0, acks: 0, ssthresh: MAX_WINDOW },
            rtt: Rtt::default(),
            next_rtx: 0,
            ack_pending: false,
            ack_deadline: 0,
            last_tx: now,
            last_rx: now,
            jitter: jitter_us(),
            out,
            err,
            eof,
            scratch: Vec::with_capacity(2048),
            closed: false,
            stat_tx: 0,
            stat_rtx: 0,
            stat_timeouts: 0,
        }
    }

    fn fail(&mut self, e: impl Into<String>) {
        let mut g = self.err.lock();
        if g.is_none() {
            *g = Some(e.into());
        }
        self.closed = true;
    }

    fn opening(&self) -> bool {
        !self.established
    }

    fn recv_queue_len(&self) -> usize {
        self.out.max_capacity() - self.out.capacity()
    }

    fn receive_window(&self) -> u32 {
        TREE_CAP.saturating_sub(self.recv_buf.len() + self.recv_queue_len()) as u32
    }

    fn send_window(&self) -> u32 {
        (self.cubic.cwnd as i64 - self.send_buf.len() as i64).min(self.remote_window as i64).max(0) as u32
    }

    fn tx_timeout(&self, count: u32) -> i64 {
        ((self.rtt.rto() as f64 * 1.5f64.powi(count as i32)) as i64).min(MAX_BACKOFF_US)
    }

    fn request_ack(&mut self) {
        if !self.ack_pending {
            self.ack_deadline = now_us() + ACK_DELAY_US;
            self.ack_pending = true;
        }
    }

    fn user_cmd(&mut self, c: UCmd) {
        let le = self.cfg.tp.low_entropy_mode != 0;
        let (open_payload, data) = match c {
            UCmd::Open(p) => (Some(p), None),
            UCmd::Data(d) => (None, Some(d)),
        };
        if let Some(p) = open_payload {
            self.open_sent = true;
            let seq = self.next_send;
            self.next_send += 1;
            self.send_queue.push_back(Seg {
                proto: OPEN_SESSION_REQUEST,
                seq,
                frag: 0,
                payload: Bytes::from(p),
                tx_count: 0,
                tx_time: 0,
                tx_timeout: 0,
                ack_count: 0,
            });
        }
        if let Some(d) = data {
            let frag = max_fragment(self.cfg.mtu, true, self.cfg.tp.low_entropy_mode).max(1);
            let d = Bytes::from(d);
            let nfrag = d.len().div_ceil(frag);
            for i in 0..nfrag {
                let part = d.slice(i * frag..((i + 1) * frag).min(d.len()));
                let seq = self.next_send;
                self.next_send += 1;
                self.send_queue.push_back(Seg {
                    proto: if le { DATA_C2S_LE } else { DATA_C2S },
                    seq,
                    frag: (nfrag - 1 - i) as u8,
                    payload: part,
                    tx_count: 0,
                    tx_time: 0,
                    tx_timeout: 0,
                    ack_count: 0,
                });
            }
        }
    }

    async fn output_seg(&mut self, i: SegRef) {
        let seg = match i {
            SegRef::Buf(seq) => self.send_buf.get(&seq).unwrap(),
        };
        let (proto, seq, frag, payload) = (seg.proto, seg.seq, seg.frag, seg.payload.clone());
        if is_session_proto(proto) {
            self.ul.send_session(proto, self.sid, seq, &payload).await;
        } else {
            let d = DataAck {
                proto,
                sid: self.sid,
                seq,
                unack: self.next_recv,
                window: self.receive_window() as u16,
                fragment: frag,
                ..Default::default()
            };
            let mut out = std::mem::take(&mut self.scratch);
            self.ul.send_data(d, &payload, &mut out).await;
            self.scratch = out;
        }
        self.last_tx = now_us();
    }

    fn ack_until(&mut self, unack: u32) {
        let now = now_us();
        while let Some((&seq, _)) = self.send_buf.iter().next() {
            if seq >= unack {
                break;
            }
            let s = self.send_buf.remove(&seq).unwrap();
            self.rtt.update(now - s.tx_time);
            self.cubic.on_ack();
        }
    }

    fn deliver(&mut self) {
        loop {
            if self.recv_queue_len() >= TREE_CAP {
                return;
            }
            let Some((&seq, _)) = self.recv_buf.iter().next() else { return };
            if seq > self.next_recv {
                return;
            }
            let (_, payload, window) = self.recv_buf.remove(&seq).unwrap();
            if seq < self.next_recv {
                continue;
            }
            if !payload.is_empty() && self.out.try_send(payload.clone()).is_err() {
                self.recv_buf.insert(seq, (0, payload, window));
                return;
            }
            self.next_recv = self.next_recv.wrapping_add(1);
            if window != u16::MAX {
                self.remote_window = window as u32;
            }
        }
    }

    /// Parses one datagram for this session; returns false on malformed input.
    async fn input(&mut self, pkt: Pkt) {
        let m = pkt.meta;
        if !timestamp_ok(&m) {
            return;
        }
        let nonce: [u8; NONCE] = pkt.data[..NONCE].try_into().unwrap();
        let rest = &pkt.data[NONCE + META + TAG..];
        let proto = m[0];
        self.last_rx = now_us();
        if is_session_proto(proto) {
            let plen = u16::from_be_bytes([m[15], m[16]]) as usize;
            let suffix = m[17] as usize;
            if plen > MAX_SESSION_OPEN_PAYLOAD {
                return;
            }
            let mut payload = Vec::new();
            if plen > 0 {
                if rest.len() != plen + TAG + suffix {
                    return;
                }
                let mut p = rest[..plen + TAG].to_vec();
                if !self.ul.aead.open(&nonce, &mut p) {
                    return;
                }
                p.truncate(plen);
                payload = p;
            } else if rest.len() != suffix {
                return;
            }
            let seq = u32::from_be_bytes([m[10], m[11], m[12], m[13]]);
            match proto {
                OPEN_SESSION_RESPONSE => {
                    self.request_ack();
                    if self.receive_window() > 0 && !self.recv_buf.contains_key(&seq) && seq >= self.next_recv {
                        self.recv_buf.insert(seq, (proto, Bytes::from(payload), u16::MAX));
                    }
                    self.deliver();
                    self.request_ack();
                    if self.opening() {
                        self.established = true;
                    }
                }
                CLOSE_SESSION_REQUEST => {
                    let s = self.next_send;
                    self.next_send += 1;
                    self.ul.send_session(CLOSE_SESSION_RESPONSE, self.sid, s, &[]).await;
                    self.eof.store(true, Ordering::Release);
                    self.closed = true;
                }
                CLOSE_SESSION_RESPONSE => {
                    self.eof.store(true, Ordering::Release);
                    self.closed = true;
                }
                _ => self.fail("mieru: invalid argument"),
            }
            return;
        }
        if !is_data_ack_proto(proto) {
            return;
        }
        let d = DataAck::parse(&m);
        if is_low_entropy_proto(proto) && !d.le_valid() {
            return;
        }
        if (d.prefix as usize) > rest.len() {
            return;
        }
        let rest = &rest[d.prefix as usize..];
        let mut payload = Bytes::new();
        if d.payload_len > 0 {
            let wl = d.payload_len as usize + TAG;
            if rest.len() != wl + d.suffix as usize {
                return;
            }
            let mut p = if is_low_entropy_proto(proto) {
                let Some(mut body) = le_decode(&rest[..d.payload_len as usize], d.extracted_len as usize, d.le_mode as i32, d.le_mask, d.le_rotation as i32)
                else {
                    return;
                };
                body.extend_from_slice(&rest[d.payload_len as usize..wl]);
                body
            } else {
                rest[..wl].to_vec()
            };
            if !self.ul.aead.open(&nonce, &mut p) {
                return;
            }
            let l = p.len() - TAG;
            p.truncate(l);
            payload = Bytes::from(p);
        } else if rest.len() != d.suffix as usize {
            return;
        }
        match proto {
            DATA_S2C | DATA_S2C_LE => {
                self.ack_until(d.unack);
                self.remote_window = d.window as u32;
                self.request_ack();
                if self.receive_window() == 0 {
                    return;
                }
                if !self.recv_buf.contains_key(&d.seq) && self.recv_buf.len() < TREE_CAP {
                    self.recv_buf.insert(d.seq, (proto, payload, d.window));
                }
                self.deliver();
                self.request_ack();
            }
            ACK_S2C => {
                self.ack_until(d.unack);
                self.remote_window = d.window as u32;
                for (seq, s) in self.send_buf.iter_mut() {
                    if *seq > d.unack {
                        break;
                    }
                    if *seq == d.unack {
                        s.ack_count += 1;
                    }
                }
            }
            _ => self.fail("mieru: invalid argument"),
        }
    }

    /// runOutputOncePacket
    async fn output(&mut self) {
        let mut has_loss = false;
        let mut has_timeout = false;
        let mut total = 0u32;
        let now = now_us();
        if !self.send_buf.is_empty() && now >= self.next_rtx {
            let mut next = i64::MAX;
            let seqs: Vec<u32> = self.send_buf.keys().copied().collect();
            for seq in seqs {
                let (early, due, count) = {
                    let s = self.send_buf.get(&seq).unwrap();
                    if s.tx_count >= TX_LIMIT {
                        self.fail(format!("mieru: too many retransmission of segment {seq}"));
                        return;
                    }
                    (s.ack_count >= 3 && s.tx_count <= 1, now_us() - s.tx_time >= s.tx_timeout, s.tx_count)
                };
                if early || due {
                    if early {
                        has_loss = true;
                    } else {
                        has_timeout = true;
                    }
                    let to = self.tx_timeout(count + 1);
                    {
                        let s = self.send_buf.get_mut(&seq).unwrap();
                        s.ack_count = 0;
                        s.tx_count += 1;
                        s.tx_time = now_us();
                        s.tx_timeout = to;
                    }
                    self.output_seg(SegRef::Buf(seq)).await;
                    self.stat_rtx += 1;
                    total += 1;
                }
                let s = self.send_buf.get(&seq).unwrap();
                next = next.min(s.tx_time + s.tx_timeout);
            }
            if next != i64::MAX {
                self.next_rtx = next;
            }
            if has_timeout {
                self.stat_timeouts += 1;
                self.cubic.on_timeout();
            } else if has_loss {
                self.cubic.on_loss();
            }
        }
        if !self.send_queue.is_empty() && self.send_window() > 0 {
            loop {
                if TREE_CAP - self.send_buf.len() <= 1 {
                    break;
                }
                // shouldDeferNextPacketData
                match self.send_queue.front() {
                    None => break,
                    Some(f) if self.opening() && !is_session_proto(f.proto) => break,
                    _ => {}
                }
                if total >= self.send_window() {
                    break;
                }
                let mut seg = self.send_queue.pop_front().unwrap();
                seg.tx_count += 1;
                seg.tx_time = now_us();
                seg.tx_timeout = self.tx_timeout(seg.tx_count);
                let deadline = seg.tx_time + seg.tx_timeout;
                if self.send_buf.is_empty() {
                    self.next_rtx = deadline.min(seg.tx_time + RTX_CHECK_US);
                } else if self.next_rtx > deadline {
                    self.next_rtx = deadline;
                }
                let seq = seg.seq;
                self.send_buf.insert(seq, seg);
                self.output_seg(SegRef::Buf(seq)).await;
                self.stat_tx += 1;
                total += 1;
            }
        }
        let now = now_us();
        let ack_due = self.ack_pending && now >= self.ack_deadline;
        let hb = now - self.last_tx > HEARTBEAT_US + self.jitter;
        if !self.opening() && (ack_due || hb) {
            self.ack_pending = false;
            let d = DataAck {
                proto: ACK_C2S,
                sid: self.sid,
                seq: self.next_send.saturating_sub(1),
                unack: self.next_recv,
                window: self.receive_window() as u16,
                ..Default::default()
            };
            let mut out = std::mem::take(&mut self.scratch);
            self.ul.send_data(d, &[], &mut out).await;
            self.scratch = out;
            self.last_tx = now_us();
            self.jitter = jitter_us();
        }
    }

    fn next_delay(&self) -> Duration {
        let now = now_us();
        let mut next = i64::MAX;
        if !self.send_buf.is_empty() {
            next = next.min(self.next_rtx);
        }
        if !self.opening() {
            if self.ack_pending {
                next = next.min(self.ack_deadline);
            }
            next = next.min(self.last_tx + HEARTBEAT_US + self.jitter);
        }
        if next == i64::MAX {
            return Duration::from_micros(HEARTBEAT_US as u64);
        }
        let d = next - now;
        if d <= 0 {
            Duration::from_millis(1)
        } else {
            Duration::from_micros(d as u64)
        }
    }

    async fn run(mut self, mut prx: mpsc::Receiver<Pkt>, mut urx: mpsc::Receiver<UCmd>) {
        let mut user_open = true;
        let mut closing_since: Option<i64> = None;
        let sleep = tokio::time::sleep(Duration::from_millis(1));
        tokio::pin!(sleep);
        loop {
            if self.closed || self.ul.cancel.is_cancelled() || self.ul.failed.load(Ordering::Acquire) {
                if !self.closed {
                    self.fail("mieru: UDP underlay closed");
                }
                break;
            }
            if now_us() - self.last_rx > IDLE_SESSION_US {
                self.fail("mieru: session idle timeout");
                break;
            }
            let room = self.send_queue.len() + 64 < SEND_QUEUE_CAP;
            sleep.as_mut().reset(Instant::now() + self.next_delay());
            tokio::select! {
                p = prx.recv() => match p {
                    Some(p) => {
                        self.input(p).await;
                        // drain what is already queued
                        let mut k = 0;
                        while k < 256 {
                            match prx.try_recv() {
                                Ok(p) => self.input(p).await,
                                Err(_) => break,
                            }
                            k += 1;
                        }
                    }
                    None => { self.fail("mieru: UDP underlay closed"); break; }
                },
                c = urx.recv(), if user_open && room => match c {
                    Some(c) => self.user_cmd(c),
                    None => { user_open = false; closing_since = Some(now_us()); }
                },
                _ = &mut sleep => {}
                _ = self.ul.cancel.cancelled() => {}
            }
            if self.closed {
                break;
            }
            self.output().await;
            if let Some(t) = closing_since {
                // graceful close: let queued data leave (up to 1 s), then
                // send closeSessionRequest without waiting for the response
                if (self.send_queue.is_empty() && self.send_buf.is_empty()) || now_us() - t > 1_000_000 {
                    let s = self.next_send;
                    self.next_send += 1;
                    self.ul.send_session(CLOSE_SESSION_REQUEST, self.sid, s, &[]).await;
                    break;
                }
            }
        }
        if std::env::var_os("MIERU_DEBUG").is_some() {
            eprintln!("mieru session {}: tx {} rtx {} timeouts {} cwnd {} rto {} srtt {}", self.sid, self.stat_tx, self.stat_rtx, self.stat_timeouts, self.cubic.cwnd, self.rtt.rto(), self.rtt.srtt);
        }
        // remaining in-order data stays readable; the reader sees EOF/err
        self.ul.detach(self.sid);
    }
}

enum SegRef {
    Buf(u32),
}

/// The user side of a packet-underlay session.
pub(crate) struct PacketSession {
    tx: PollSender<UCmd>,
    rx: mpsc::Receiver<Bytes>,
    cur: Bytes,
    opened: bool,
    le: bool,
    err: Arc<Mutex<Option<String>>>,
    eof: Arc<AtomicBool>,
    deadline: Option<Pin<Box<Sleep>>>,
    deadline_armed: bool,
}

impl PacketSession {
    fn dead(&self) -> io::Error {
        match self.err.lock().clone() {
            Some(e) => io::Error::new(io::ErrorKind::BrokenPipe, e),
            None => io::Error::new(io::ErrorKind::BrokenPipe, "io: read/write on closed pipe"),
        }
    }
}

impl AsyncRead for PacketSession {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if !self.cur.is_empty() {
                let n = self.cur.len().min(buf.remaining());
                buf.put_slice(&self.cur[..n]);
                self.cur.advance(n);
                self.deadline_armed = false;
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(b)) => self.cur = b,
                Poll::Ready(None) => {
                    self.deadline_armed = false;
                    if self.err.lock().is_none() {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(self.dead()));
                }
                Poll::Pending => {
                    if self.deadline_armed {
                        if let Some(d) = self.deadline.as_mut() {
                            ready!(d.as_mut().poll(cx));
                            self.deadline_armed = false;
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "mieru: timeout")));
                        }
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl AsyncWrite for PacketSession {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if self.err.lock().is_some() || self.eof.load(Ordering::Acquire) {
            return Poll::Ready(Err(self.dead()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if ready!(self.tx.poll_reserve(cx)).is_err() {
            return Poll::Ready(Err(self.dead()));
        }
        if !self.opened {
            self.opened = true;
            if !self.le && data.len() <= MAX_SESSION_OPEN_PAYLOAD {
                let _ = self.tx.send_item(UCmd::Open(data.to_vec()));
                return Poll::Ready(Ok(data.len()));
            }
            let _ = self.tx.send_item(UCmd::Open(Vec::new()));
            if ready!(self.tx.poll_reserve(cx)).is_err() {
                return Poll::Ready(Err(self.dead()));
            }
        }
        let n = data.len().min(MAX_PDU);
        if self.tx.send_item(UCmd::Data(data[..n].to_vec())).is_err() {
            return Poll::Ready(Err(self.dead()));
        }
        let at = Instant::now() + Duration::from_secs(10);
        match &mut self.deadline {
            Some(s) => s.as_mut().reset(at),
            None => self.deadline = Some(Box::pin(tokio::time::sleep_until(at))),
        }
        self.deadline_armed = true;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
