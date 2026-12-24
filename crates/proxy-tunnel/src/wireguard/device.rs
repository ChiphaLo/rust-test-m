//! The WireGuard device: peers, sessions, timers and the UDP transport,
//! modelled on wireguard-go (send.go / receive.go / timers.go) as mihomo
//! drives it through sing-wireguard's ClientBind (`reserved` bytes).

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use super::awg::{calc_padding, Awg, Kind, DEFAULT_UDP_WINDOW};
use super::noise::{self, PeerKeys, Pending, StaticKeys, COOKIE_REPLY_SIZE, KEEPALIVE_SIZE, RESPONSE_SIZE, TAG, TRANSPORT_HEADER};
use crate::netstack::{PacketSink, Stack, StackConfig};

const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const COOKIE_REFRESH_TIME: Duration = Duration::from_secs(120);
const MAX_TIMER_HANDSHAKES: u32 = 90 / 5;
const JITTER_MAX_MS: u32 = 334;
const MAX_STAGED: usize = 1024;
const SOCKET_BUFFER: usize = 7 << 20;
const MAX_DATAGRAM: usize = 65535;

/// A prefix of `allowed-ips`.
#[derive(Clone, Copy, Debug)]
pub struct Prefix {
    pub addr: IpAddr,
    pub bits: u8,
}

impl Prefix {
    pub fn parse(s: &str) -> Result<Prefix, String> {
        let (ip, bits) = match s.split_once('/') {
            Some((ip, b)) => (ip, Some(b)),
            None => (s, None),
        };
        let addr: IpAddr = ip.trim().parse().map_err(|_| format!("invalid allowed-ips entry: {s}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            Some(b) => b.trim().parse::<u8>().ok().filter(|b| *b <= max).ok_or_else(|| format!("invalid allowed-ips entry: {s}"))?,
            None => max,
        };
        Ok(Prefix { addr, bits })
    }

    fn contains(&self, ip: &IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let m = if self.bits == 0 { 0 } else { u32::MAX << (32 - self.bits as u32) };
                u32::from(a) & m == u32::from(*b) & m
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let m = if self.bits == 0 { 0 } else { u128::MAX << (128 - self.bits as u32) };
                u128::from(a) & m == u128::from(*b) & m
            }
            _ => false,
        }
    }
}

pub struct PeerConfig {
    pub endpoint: SocketAddr,
    pub public_key: [u8; 32],
    pub psk: [u8; 32],
    /// Reserved bytes for this peer's endpoint (falls back to the device's).
    pub reserved: Option<[u8; 3]>,
    pub allowed: Vec<Prefix>,
}

pub struct DeviceConfig {
    pub private_key: [u8; 32],
    pub peers: Vec<PeerConfig>,
    pub mtu: usize,
    pub persistent_keepalive: u16,
    pub reserved: [u8; 3],
    /// sing-wireguard `parseReserved` (off with amnezia-wg-option).
    pub parse_reserved: bool,
    pub awg: Option<Awg>,
    pub stack: StackConfig,
    /// Connect the UDP socket to the single peer (mihomo's `isConnect`).
    pub connect: bool,
    pub dial: proxy_core::DialOpts,
}

struct Replay {
    last: u64,
    ring: [u64; 128],
}

impl Replay {
    fn new() -> Replay {
        Replay { last: 0, ring: [0; 128] }
    }
    /// wireguard-go replay.Filter.ValidateCounter.
    fn check(&mut self, counter: u64) -> bool {
        if counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        let mut block = counter >> 6;
        if counter > self.last {
            let current = self.last >> 6;
            let diff = (block - current).min(128);
            for i in current + 1..=current + diff {
                self.ring[(i & 127) as usize] = 0;
            }
            self.last = counter;
        } else if self.last - counter > 127 * 64 {
            return false;
        }
        block &= 127;
        let bit = 1u64 << (counter & 63);
        let old = self.ring[block as usize];
        self.ring[block as usize] = old | bit;
        old != old | bit
    }
}

struct Keypair {
    send: LessSafeKey,
    recv: LessSafeKey,
    send_nonce: AtomicU64,
    replay: Mutex<Replay>,
    local_index: u32,
    remote_index: u32,
    created: Instant,
}

#[derive(Default)]
struct PeerState {
    pending: Option<Pending>,
    last_sent_handshake: Option<Instant>,
    attempts: u32,
    max_attempts: u32,
    retransmit_at: Option<Instant>,
    current: Option<Arc<Keypair>>,
    previous: Option<Arc<Keypair>>,
    staged: VecDeque<Vec<u8>>,
    cookie: Option<([u8; 16], Instant)>,
    last_mac1: Option<[u8; 16]>,
    keepalive_at: Option<Instant>,
    need_another_keepalive: bool,
    new_handshake_at: Option<Instant>,
    zero_at: Option<Instant>,
    persistent_at: Option<Instant>,
    sent_last_minute: bool,
    handshake_failed: bool,
}

struct Peer {
    keys: PeerKeys,
    endpoint: Mutex<SocketAddr>,
    reserved: [u8; 3],
    allowed: Vec<Prefix>,
    sock: Arc<UdpSocket>,
    batch: Mutex<crate::udpbatch::UdpBatch>,
    st: Mutex<PeerState>,
    udp_window: AtomicU32,
    /// Notified when a session is established or the handshake gives up.
    event: tokio::sync::Notify,
}

/// Shared state used by the stack's sink, the receive tasks and the timer.
pub struct Core {
    me: std::sync::Weak<Core>,
    ours: StaticKeys,
    peers: Vec<Peer>,
    mtu: usize,
    keepalive: Duration,
    awg: Option<Awg>,
    parse_reserved: bool,
    connected: bool,
    prefix: usize,
    closed: AtomicBool,
    timings: super::awg::Timings,
}

fn now() -> Instant {
    Instant::now()
}

fn jitter() -> Duration {
    Duration::from_millis((rand::random::<u32>() % JITTER_MAX_MS) as u64)
}

fn pick(r: Option<(u32, u32)>) -> Option<u32> {
    r.map(|(lo, hi)| {
        let span = hi.wrapping_sub(lo).wrapping_add(1);
        lo + ((rand::random::<u32>() as u64 * span as u64) >> 32) as u32
    })
}

impl Core {
    // ------------------------------------------------------- timings
    fn t(&self) -> TimingRanges {
        TimingRanges::from(self.timings)
    }
    fn rekey_min_timeout(&self) -> Duration {
        self.t().rekey_timeout.map(|r| Duration::from_secs(r.0 as u64)).unwrap_or(REKEY_TIMEOUT)
    }
    fn retransmit_timeout(&self) -> Duration {
        pick(self.t().rekey_timeout).map(|s| Duration::from_secs(s as u64)).unwrap_or(REKEY_TIMEOUT)
    }
    fn keepalive_timeout(&self) -> Duration {
        pick(self.t().keepalive).map(|s| Duration::from_secs(s as u64)).unwrap_or(KEEPALIVE_TIMEOUT)
    }
    fn new_handshake_timeout(&self) -> Duration {
        let t = self.t();
        let k = t.keepalive.map(|r| Duration::from_secs(r.1 as u64)).unwrap_or(KEEPALIVE_TIMEOUT);
        let r = pick(t.rekey_timeout).map(|s| Duration::from_secs(s as u64)).unwrap_or(REKEY_TIMEOUT);
        k + r
    }
    fn rekey_after_time(&self) -> Duration {
        pick(self.t().rekey_after).map(|s| Duration::from_secs(s as u64)).unwrap_or(REKEY_AFTER_TIME)
    }
    fn expire_time(&self) -> Duration {
        self.t().reject_after.map(|r| Duration::from_secs(r.1 as u64)).unwrap_or(REJECT_AFTER_TIME)
    }
    fn refresh_receiving(&self) -> Duration {
        let t = self.t();
        let reject = pick(t.reject_after).map(|s| Duration::from_secs(s as u64)).unwrap_or(REJECT_AFTER_TIME);
        let k = t.keepalive.map(|r| Duration::from_secs(r.0 as u64)).unwrap_or(KEEPALIVE_TIMEOUT);
        let r = t.rekey_timeout.map(|r| Duration::from_secs(r.0 as u64)).unwrap_or(REKEY_TIMEOUT);
        reject.saturating_sub(k + r)
    }
    fn max_attempts(&self) -> u32 {
        pick(self.t().max_attempts).unwrap_or(MAX_TIMER_HANDSHAKES)
    }

    fn route(&self, dst: &IpAddr) -> Option<&Peer> {
        let mut best: Option<(&Peer, u8)> = None;
        for p in &self.peers {
            for a in &p.allowed {
                if a.contains(dst) && best.map(|(_, b)| a.bits > b).unwrap_or(true) {
                    best = Some((p, a.bits));
                }
            }
        }
        best.map(|b| b.0)
    }

    fn valid(kp: &Option<Arc<Keypair>>, expire: Duration) -> Option<Arc<Keypair>> {
        let kp = kp.as_ref()?;
        if kp.send_nonce.load(Ordering::Relaxed) >= REJECT_AFTER_MESSAGES || kp.created.elapsed() >= expire {
            return None;
        }
        Some(kp.clone())
    }

    // ----------------------------------------------------------- send
    fn prep(&self, peer: &Peer, data: &mut [u8]) -> Option<SocketAddr> {
        if self.parse_reserved && data.len() > 3 {
            data[1..4].copy_from_slice(&peer.reserved);
        }
        if self.connected {
            None
        } else {
            Some(*peer.endpoint.lock())
        }
    }

    /// Queues a datagram of the stack's pass (sent by [`Core::flush`]).
    fn queue_raw(&self, peer: &Peer, data: &mut [u8]) {
        let ep = self.prep(peer, data);
        peer.batch.lock().push(&peer.sock, data, ep);
    }

    fn flush(&self) {
        for p in &self.peers {
            let mut b = p.batch.lock();
            if !b.is_empty() {
                b.flush(&p.sock);
            }
        }
    }

    fn send_raw(&self, peer: &Peer, data: &mut [u8]) {
        let ep = self.prep(peer, data);
        // Send with the socket's fd directly: tokio's try_send consults cached
        // readiness and fails spuriously on a fresh socket.
        let mut tries = 0;
        loop {
            match sys_send(&peer.sock, data, ep) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && tries < 50 => {
                    // The kernel buffer is full: wait briefly instead of
                    // dropping, which TCP inside the tunnel would take for loss.
                    tries += 1;
                    wait_writable(&peer.sock, Duration::from_millis(2));
                }
                Err(e) => {
                    log::debug!("wireguard: send: {e}");
                    return;
                }
                Ok(_) => return,
            }
        }
    }

    /// Headroom the stack must leave before each IP packet.
    fn headroom(&self) -> usize {
        self.prefix + TRANSPORT_HEADER
    }

    fn tailroom(&self) -> usize {
        match &self.awg {
            Some(a) if a.is_v3() => TAG + MAX_DATAGRAM,
            _ => TAG + 16,
        }
    }

    /// Encrypts the IP packet at `buf[head..head+len]` (with head/tail room)
    /// for `peer` with `kp` and sends it.
    fn seal_send(&self, peer: &Peer, kp: &Keypair, nonce: u64, buf: &mut [u8], head: usize, len: usize, batched: bool) {
        let pad = match &self.awg {
            Some(a) => a.content_padding(len, self.mtu, peer.udp_window.load(Ordering::Relaxed)),
            None => calc_padding(len, self.mtu),
        };
        let pad = pad.min(buf.len() - head - len - TAG);
        if self.awg.as_ref().map(|a| a.is_v3()).unwrap_or(false) {
            let w = (self.prefix + KEEPALIVE_SIZE + len) as u32;
            if peer.udp_window.load(Ordering::Relaxed) < w {
                peer.udp_window.store(w, Ordering::Relaxed);
            }
        }
        buf[head + len..head + len + pad].fill(0);
        let plen = len + pad;
        let hdr = head - TRANSPORT_HEADER;
        let ty = match &self.awg {
            Some(a) => a.msg_type(Kind::Transport),
            None => noise::MSG_TRANSPORT,
        };
        buf[hdr..hdr + 4].copy_from_slice(&ty.to_le_bytes());
        buf[hdr + 4..hdr + 8].copy_from_slice(&kp.remote_index.to_le_bytes());
        buf[hdr + 8..hdr + 16].copy_from_slice(&nonce.to_le_bytes());
        let tag = kp
            .send
            .seal_in_place_separate_tag(nonce_for(nonce), Aad::empty(), &mut buf[head..head + plen])
            .expect("seal");
        buf[head + plen..head + plen + TAG].copy_from_slice(tag.as_ref());
        let start = hdr - self.prefix;
        let end = head + plen + TAG;
        if let Some(a) = &self.awg {
            a.finish_transport(&mut buf[start..end]);
            a.count_sent(1);
        }
        if batched {
            self.queue_raw(peer, &mut buf[start..end]);
        } else {
            self.send_raw(peer, &mut buf[start..end]);
        }
    }

    /// Sends an IP packet produced by the stack (`buf` has head/tail room).
    fn send_ip(&self, buf: &mut [u8], head: usize, len: usize) {
        let pkt = &buf[head..head + len];
        let Some(dst) = dst_ip(pkt) else { return };
        let Some(peer) = self.route(&dst) else { return };
        self.send_packet(peer, buf, head, len);
    }

    fn send_packet(&self, peer: &Peer, buf: &mut [u8], head: usize, len: usize) {
        let expire = self.expire_time();
        let kp = {
            let mut st = peer.st.lock();
            match Self::valid(&st.current, expire) {
                Some(kp) if st.staged.is_empty() => {
                    self.on_auth_sent(&mut st, len > 0);
                    kp
                }
                _ => {
                    if st.staged.len() >= MAX_STAGED {
                        st.staged.pop_front();
                    }
                    st.staged.push_back(buf[head..head + len].to_vec());
                    drop(st);
                    self.send_staged(peer);
                    return;
                }
            }
        };
        let nonce = kp.send_nonce.fetch_add(1, Ordering::Relaxed);
        if nonce >= REJECT_AFTER_MESSAGES {
            kp.send_nonce.store(REJECT_AFTER_MESSAGES, Ordering::Relaxed);
            let mut st = peer.st.lock();
            st.staged.push_back(buf[head..head + len].to_vec());
            drop(st);
            self.send_staged(peer);
            return;
        }
        self.seal_send(peer, &kp, nonce, buf, head, len, true);
        self.keep_key_fresh_sending(peer, &kp, nonce);
    }

    /// Timer bookkeeping for an authenticated packet about to be sent.
    fn on_auth_sent(&self, st: &mut PeerState, data: bool) {
        let t = now();
        if self.keepalive > Duration::ZERO {
            st.persistent_at = Some(t + self.keepalive);
        }
        st.keepalive_at = None;
        if data && st.new_handshake_at.is_none() {
            st.new_handshake_at = Some(t + self.new_handshake_timeout() + jitter());
        }
    }

    fn keep_key_fresh_sending(&self, peer: &Peer, kp: &Keypair, nonce: u64) {
        if nonce > REKEY_AFTER_MESSAGES || kp.created.elapsed() > self.rekey_after_time() {
            self.send_initiation(peer, false);
        }
    }

    /// wireguard-go SendStagedPackets.
    fn send_staged(&self, peer: &Peer) {
        let expire = self.expire_time();
        let (kp, pkts) = {
            let mut st = peer.st.lock();
            if st.staged.is_empty() {
                return;
            }
            match Self::valid(&st.current, expire) {
                None => {
                    drop(st);
                    self.send_initiation(peer, false);
                    return;
                }
                Some(kp) => {
                    let pkts: Vec<Vec<u8>> = st.staged.drain(..).collect();
                    let data = pkts.iter().any(|p| !p.is_empty());
                    self.on_auth_sent(&mut st, data);
                    (kp, pkts)
                }
            }
        };
        let head = self.headroom();
        let tail = self.tailroom().min(TAG + 16 + self.mtu);
        let mut buf = Vec::new();
        let mut last = 0;
        for p in pkts {
            let nonce = kp.send_nonce.fetch_add(1, Ordering::Relaxed);
            if nonce >= REJECT_AFTER_MESSAGES {
                kp.send_nonce.store(REJECT_AFTER_MESSAGES, Ordering::Relaxed);
                peer.st.lock().staged.push_back(p);
                continue;
            }
            buf.clear();
            buf.resize(head + p.len() + tail, 0);
            buf[head..head + p.len()].copy_from_slice(&p);
            self.seal_send(peer, &kp, nonce, &mut buf, head, p.len(), false);
            last = nonce;
        }
        self.keep_key_fresh_sending(peer, &kp, last);
    }

    fn send_keepalive(&self, peer: &Peer) {
        {
            let mut st = peer.st.lock();
            if st.staged.is_empty() {
                st.staged.push_back(Vec::new());
            }
        }
        self.send_staged(peer);
    }

    fn new_index(&self) -> u32 {
        loop {
            let i: u32 = rand::random();
            let used = self.peers.iter().any(|p| {
                let st = p.st.lock();
                st.pending.as_ref().map(|h| h.local_index == i).unwrap_or(false)
                    || st.current.as_ref().map(|k| k.local_index == i).unwrap_or(false)
                    || st.previous.as_ref().map(|k| k.local_index == i).unwrap_or(false)
            });
            if !used {
                return i;
            }
        }
    }

    /// wireguard-go SendHandshakeInitiation.
    fn send_initiation(&self, peer: &Peer, is_retry: bool) {
        if self.closed.load(Ordering::Relaxed) {
            return;
        }
        let index = self.new_index();
        let (wire, prelude, wait) = {
            let mut st = peer.st.lock();
            if !is_retry {
                st.attempts = 0;
                st.max_attempts = self.max_attempts();
            }
            let t = now();
            if let Some(last) = st.last_sent_handshake {
                if t.duration_since(last) < self.rekey_min_timeout() {
                    return;
                }
            }
            st.last_sent_handshake = Some(t);
            if !is_retry {
                st.handshake_failed = false;
            }
            let ty = match &self.awg {
                Some(a) => a.msg_type(Kind::Init),
                None => noise::MSG_INITIATION,
            };
            let Some((mut msg, pending)) = noise::create_initiation(&self.ours, &peer.keys, ty, index) else {
                st.handshake_failed = true;
                peer.event.notify_waiters();
                return;
            };
            let cookie = st.cookie.filter(|(_, at)| at.elapsed() < COOKIE_REFRESH_TIME).map(|c| c.0);
            let mac1 = noise::add_macs(&mut msg, &peer.keys.mac1_key, cookie.as_ref());
            st.last_mac1 = Some(mac1);
            st.pending = Some(pending);
            if self.keepalive > Duration::ZERO {
                st.persistent_at = Some(t + self.keepalive);
            }
            st.keepalive_at = None;
            st.retransmit_at = Some(t + self.retransmit_timeout() + jitter());
            match &self.awg {
                None => (msg.to_vec(), Vec::new(), Duration::ZERO),
                Some(a) => {
                    let (pre, wait) = a.prelude();
                    (a.frame_handshake(Kind::Init, &msg, peer.udp_window.load(Ordering::Relaxed)), pre, wait)
                }
            }
        };
        let send_all = move |core: &Core, peer: &Peer, mut prelude: Vec<Vec<u8>>, mut wire: Vec<u8>| {
            for p in prelude.iter_mut() {
                core.send_raw(peer, p);
            }
            core.send_raw(peer, &mut wire);
            if let Some(a) = &core.awg {
                a.count_sent(1);
            }
        };
        log::debug!("wireguard: sending handshake initiation (index {index}, retry {is_retry})");
        if wait.is_zero() {
            send_all(self, peer, prelude, wire);
        } else if let Some(core) = self.me.upgrade() {
            // amneziawg-go sleeps for the <wt> tags while building the
            // packets, then sends them all.
            let idx = self.peers.iter().position(|p| std::ptr::eq(p, peer)).unwrap_or(0);
            tokio::spawn(async move {
                tokio::time::sleep(wait).await;
                send_all(&core, &core.peers[idx], prelude, wire);
            });
        }
    }

    // -------------------------------------------------------- receive
    /// Handles one datagram. Returns the range of an IP packet to deliver.
    fn on_datagram(&self, pkt: &mut [u8]) -> Option<(usize, usize)> {
        if pkt.len() < KEEPALIVE_SIZE {
            return None;
        }
        if self.parse_reserved && pkt.len() > 3 {
            pkt[1..4].fill(0);
        }
        let (kind, off, n) = match &self.awg {
            None => {
                let ty = u32::from_le_bytes(pkt[0..4].try_into().unwrap());
                let kind = match ty {
                    noise::MSG_INITIATION => Kind::Init,
                    noise::MSG_RESPONSE => Kind::Response,
                    noise::MSG_COOKIE_REPLY => Kind::Cookie,
                    noise::MSG_TRANSPORT => Kind::Transport,
                    _ => return None,
                };
                (kind, 0, pkt.len())
            }
            Some(a) => a.classify(pkt)?,
        };
        match kind {
            Kind::Transport => self.on_transport(pkt, off, n),
            Kind::Response => {
                if n != RESPONSE_SIZE {
                    return None;
                }
                self.on_response(&pkt[off..off + n]);
                None
            }
            Kind::Cookie => {
                if n != COOKIE_REPLY_SIZE {
                    return None;
                }
                self.on_cookie(&pkt[off..off + n]);
                None
            }
            Kind::Init => None, // we never act as responder
        }
    }

    fn on_transport(&self, pkt: &mut [u8], off: usize, n: usize) -> Option<(usize, usize)> {
        if n < KEEPALIVE_SIZE {
            return None;
        }
        let msg = &mut pkt[off..off + n];
        let receiver = u32::from_le_bytes(msg[4..8].try_into().unwrap());
        let counter = u64::from_le_bytes(msg[8..16].try_into().unwrap());
        let expire = self.expire_time();
        let (peer, kp) = self.peers.iter().find_map(|p| {
            let st = p.st.lock();
            let kp = [&st.current, &st.previous].into_iter().flatten().find(|k| k.local_index == receiver)?.clone();
            Some((p, kp))
        })?;
        if kp.created.elapsed() >= expire {
            return None;
        }
        let plain_len = {
            let plain = kp.recv.open_in_place(nonce_for(counter), Aad::empty(), &mut msg[TRANSPORT_HEADER..]).ok()?;
            plain.len()
        };
        if !kp.replay.lock().check(counter) {
            return None;
        }
        if self.awg.as_ref().map(|a| a.is_v3()).unwrap_or(false) {
            let w = (off + TRANSPORT_HEADER + plain_len) as u32;
            if peer.udp_window.load(Ordering::Relaxed) < w {
                peer.udp_window.store(w, Ordering::Relaxed);
            }
        }
        let start = off + TRANSPORT_HEADER;
        let plain = &pkt[start..start + plain_len];
        let keepalive = plain_len == 0 || (self.awg.as_ref().map(|a| a.is_v3()).unwrap_or(false) && plain[0] == 0);
        let mut fresh = false;
        {
            let mut st = peer.st.lock();
            let t = now();
            if self.keepalive > Duration::ZERO {
                st.persistent_at = Some(t + self.keepalive);
            }
            st.new_handshake_at = None;
            if !keepalive {
                if st.keepalive_at.is_none() {
                    st.keepalive_at = Some(t + self.keepalive_timeout());
                } else {
                    st.need_another_keepalive = true;
                }
            }
            if !st.sent_last_minute {
                if let Some(cur) = &st.current {
                    if cur.created.elapsed() > self.refresh_receiving() {
                        st.sent_last_minute = true;
                        fresh = true;
                    }
                }
            }
        }
        if fresh {
            self.send_initiation(peer, false);
        }
        if keepalive {
            return None;
        }
        // trim the padding using the IP header's length
        let plain = &pkt[start..start + plain_len];
        let len = match plain[0] >> 4 {
            4 if plain_len >= 20 => u16::from_be_bytes([plain[2], plain[3]]) as usize,
            6 if plain_len >= 40 => 40 + u16::from_be_bytes([plain[4], plain[5]]) as usize,
            _ => return None,
        };
        if len > plain_len || len == 0 {
            return None;
        }
        Some((start, len))
    }

    fn on_response(&self, msg: &[u8]) {
        if !noise::check_mac1(msg, &self.ours.mac1_key) {
            log::debug!("wireguard: handshake response with invalid mac1");
            return;
        }
        let ty = u32::from_le_bytes(msg[0..4].try_into().unwrap());
        let ok_type = match &self.awg {
            None => ty == noise::MSG_RESPONSE,
            Some(_) => true, // classify() matched the response type (range)
        };
        if !ok_type {
            return;
        }
        let receiver = u32::from_le_bytes(msg[8..12].try_into().unwrap());
        for peer in &self.peers {
            let mut st = peer.st.lock();
            let Some(pending) = st.pending.as_ref() else { continue };
            if pending.local_index != receiver {
                continue;
            }
            let Some(sess) = noise::consume_response(&self.ours, &peer.keys, pending, msg) else {
                log::debug!("wireguard: invalid handshake response");
                return;
            };
            log::debug!("wireguard: handshake complete (index {receiver})");
            let local_index = pending.local_index;
            st.pending = None;
            let kp = Arc::new(Keypair {
                send: LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &sess.send).unwrap()),
                recv: LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &sess.recv).unwrap()),
                send_nonce: AtomicU64::new(0),
                replay: Mutex::new(Replay::new()),
                local_index,
                remote_index: sess.remote_index,
                created: now(),
            });
            st.previous = st.current.take();
            st.current = Some(kp);
            let t = now();
            if self.keepalive > Duration::ZERO {
                st.persistent_at = Some(t + self.keepalive);
            }
            st.new_handshake_at = None;
            st.zero_at = Some(t + self.expire_time() * 3);
            st.retransmit_at = None;
            st.attempts = 0;
            st.max_attempts = self.max_attempts();
            st.sent_last_minute = false;
            st.handshake_failed = false;
            drop(st);
            peer.udp_window.store(peer.udp_window.load(Ordering::Relaxed).max(DEFAULT_UDP_WINDOW), Ordering::Relaxed);
            peer.event.notify_waiters();
            self.send_keepalive(peer);
            return;
        }
    }

    fn on_cookie(&self, msg: &[u8]) {
        let receiver = u32::from_le_bytes(msg[4..8].try_into().unwrap());
        for peer in &self.peers {
            let mut st = peer.st.lock();
            let matches = st.pending.as_ref().map(|p| p.local_index == receiver).unwrap_or(false);
            if !matches {
                continue;
            }
            let Some(mac1) = st.last_mac1 else { return };
            if let Some(c) = noise::consume_cookie_reply(msg, &peer.keys.cookie_key, &mac1) {
                st.cookie = Some((c, now()));
            }
            return;
        }
    }

    // ---------------------------------------------------------- timers
    fn tick(&self) -> Duration {
        let mut next = Duration::from_millis(500);
        for peer in &self.peers {
            let t = now();
            let mut retransmit = false;
            let mut keepalive = false;
            let mut new_hs = false;
            let mut persistent = false;
            {
                let mut st = peer.st.lock();
                if let Some(at) = st.retransmit_at {
                    if t >= at {
                        st.retransmit_at = None;
                        if st.attempts > st.max_attempts {
                            st.keepalive_at = None;
                            st.staged.clear();
                            st.handshake_failed = true;
                            if st.zero_at.is_none() {
                                st.zero_at = Some(t + self.expire_time() * 3);
                            }
                            peer.event.notify_waiters();
                        } else {
                            st.attempts += 1;
                            retransmit = true;
                        }
                    }
                }
                if let Some(at) = st.keepalive_at {
                    if t >= at {
                        st.keepalive_at = None;
                        keepalive = true;
                    }
                }
                if let Some(at) = st.new_handshake_at {
                    if t >= at {
                        st.new_handshake_at = None;
                        new_hs = true;
                    }
                }
                if let Some(at) = st.zero_at {
                    if t >= at {
                        st.zero_at = None;
                        st.current = None;
                        st.previous = None;
                        st.pending = None;
                        st.staged.clear();
                    }
                }
                if let Some(at) = st.persistent_at {
                    if t >= at {
                        st.persistent_at = None;
                        persistent = true;
                    }
                }
                for at in [st.retransmit_at, st.keepalive_at, st.new_handshake_at, st.zero_at, st.persistent_at].into_iter().flatten() {
                    next = next.min(at.saturating_duration_since(t));
                }
            }
            if retransmit {
                self.send_initiation(peer, true);
            }
            if keepalive {
                self.send_keepalive(peer);
                let mut st = peer.st.lock();
                if st.need_another_keepalive {
                    st.need_another_keepalive = false;
                    st.keepalive_at = Some(now() + self.keepalive_timeout());
                }
            }
            if new_hs {
                self.send_initiation(peer, false);
            }
            if persistent && self.keepalive > Duration::ZERO {
                self.send_keepalive(peer);
            }
        }
        next.max(Duration::from_millis(5))
    }
}

#[derive(Clone, Copy, Default)]
struct TimingRanges {
    rekey_after: Option<(u32, u32)>,
    rekey_timeout: Option<(u32, u32)>,
    reject_after: Option<(u32, u32)>,
    keepalive: Option<(u32, u32)>,
    max_attempts: Option<(u32, u32)>,
}

impl From<super::awg::Timings> for TimingRanges {
    fn from(t: super::awg::Timings) -> Self {
        let r = t.ranges();
        TimingRanges { rekey_after: r[0], rekey_timeout: r[1], reject_after: r[2], keepalive: r[3], max_attempts: r[4] }
    }
}

fn nonce_for(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    Nonce::assume_unique_for_key(n)
}

fn dst_ip(pkt: &[u8]) -> Option<IpAddr> {
    match pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => Some(IpAddr::from(<[u8; 4]>::try_from(&pkt[16..20]).ok()?)),
        6 if pkt.len() >= 40 => Some(IpAddr::from(<[u8; 16]>::try_from(&pkt[24..40]).ok()?)),
        _ => None,
    }
}

#[cfg(unix)]
pub(crate) fn sys_send(sock: &UdpSocket, data: &[u8], to: Option<SocketAddr>) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    let fd = sock.as_raw_fd();
    let r = unsafe {
        match to {
            None => libc::send(fd, data.as_ptr() as *const libc::c_void, data.len(), libc::MSG_DONTWAIT),
            Some(sa) => {
                let addr = socket2::SockAddr::from(sa);
                libc::sendto(fd, data.as_ptr() as *const libc::c_void, data.len(), libc::MSG_DONTWAIT, addr.as_ptr() as *const libc::sockaddr, addr.len())
            }
        }
    };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r as usize)
    }
}

#[cfg(not(unix))]
pub(crate) fn sys_send(sock: &UdpSocket, data: &[u8], to: Option<SocketAddr>) -> io::Result<usize> {
    match to {
        None => sock.try_send(data),
        Some(sa) => sock.try_send_to(data, sa),
    }
}

pub(crate) fn wait_writable(sock: &UdpSocket, d: Duration) {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let mut p = libc::pollfd { fd: sock.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
        unsafe {
            libc::poll(&mut p, 1, d.as_millis() as i32);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = sock;
        std::thread::sleep(d);
    }
}

struct Sink(Arc<Core>);

impl PacketSink for Sink {
    fn headroom(&self) -> usize {
        self.0.headroom()
    }
    fn tailroom(&self) -> usize {
        self.0.tailroom()
    }
    fn send(&self, buf: &mut [u8], pkt_len: usize) {
        let head = self.0.headroom();
        self.0.send_ip(buf, head, pkt_len);
    }
    fn flush(&self) {
        self.0.flush();
    }
}

/// A running WireGuard device with its network stack.
pub struct Device {
    pub core: Arc<Core>,
    pub stack: Arc<Stack>,
    tasks: Vec<JoinHandle<()>>,
}

impl Device {
    pub async fn new(cfg: DeviceConfig) -> io::Result<Device> {
        let ours = StaticKeys::new(cfg.private_key);
        let mut socks: Vec<(bool, Arc<UdpSocket>)> = Vec::new();
        let mut peers = Vec::new();
        for pc in cfg.peers {
            let v6 = pc.endpoint.is_ipv6();
            let sock = if cfg.connect {
                let s = proxy_core::dialer::bind_udp_for(pc.endpoint.ip(), &cfg.dial).await?;
                s.connect(pc.endpoint).await?;
                Arc::new(s)
            } else if let Some((_, s)) = socks.iter().find(|(f, _)| *f == v6) {
                s.clone()
            } else {
                let s = Arc::new(proxy_core::dialer::bind_udp_for(pc.endpoint.ip(), &cfg.dial).await?);
                socks.push((v6, s.clone()));
                s
            };
            set_buffers(&sock);
            if cfg.connect {
                socks.push((v6, sock.clone()));
            }
            peers.push(Peer {
                keys: PeerKeys::new(&ours, pc.public_key, pc.psk),
                endpoint: Mutex::new(pc.endpoint),
                reserved: pc.reserved.unwrap_or(cfg.reserved),
                allowed: pc.allowed,
                sock,
                batch: Mutex::new(crate::udpbatch::UdpBatch::new()),
                st: Mutex::new(PeerState { max_attempts: MAX_TIMER_HANDSHAKES, ..Default::default() }),
                udp_window: AtomicU32::new(DEFAULT_UDP_WINDOW),
                event: tokio::sync::Notify::new(),
            });
        }
        let prefix = cfg.awg.as_ref().map(|a| a.transport_prefix()).unwrap_or(0);
        let timings = cfg.awg.as_ref().map(|a| a.timings()).unwrap_or_default();
        let core = Arc::new_cyclic(|me| Core {
            me: me.clone(),
            ours,
            peers,
            mtu: cfg.mtu,
            keepalive: Duration::from_secs(cfg.persistent_keepalive as u64),
            awg: cfg.awg,
            parse_reserved: cfg.parse_reserved,
            connected: cfg.connect,
            prefix,
            closed: AtomicBool::new(false),
            timings,
        });
        let mut scfg = cfg.stack;
        scfg.mtu = cfg.mtu;
        let stack = Stack::new(scfg, Arc::new(Sink(core.clone())));
        let mut tasks = Vec::new();
        for (_, s) in socks {
            tasks.push(tokio::spawn(recv_task(core.clone(), stack.clone(), s)));
        }
        {
            let core = core.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    if core.closed.load(Ordering::Relaxed) {
                        return;
                    }
                    let d = core.tick();
                    tokio::time::sleep(d).await;
                }
            }));
        }
        // wireguard-go sends a keepalive (and so a handshake) as soon as a
        // persistent keepalive is configured on a running device.
        if core.keepalive > Duration::ZERO {
            for p in &core.peers {
                core.send_keepalive(p);
            }
        }
        Ok(Device { core, stack, tasks })
    }

    /// Waits until the peer routing `ip` has a session (or the handshake
    /// gives up).
    pub async fn wait_session(&self, ip: IpAddr, timeout: Duration) -> io::Result<()> {
        let Some(peer) = self.core.route(&ip) else {
            return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, format!("wireguard: no peer allows {ip}")));
        };
        let deadline = tokio::time::Instant::now() + timeout;
        let mut first = true;
        loop {
            let notified = peer.event.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let valid = Core::valid(&peer.st.lock().current, self.core.expire_time()).is_some();
            if valid {
                return Ok(());
            }
            if first {
                // like a packet with no session: stage a keepalive, which
                // starts a handshake
                self.core.send_keepalive(peer);
                first = false;
                continue;
            }
            if peer.st.lock().handshake_failed {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "wireguard: handshake did not complete"));
            }
            if tokio::time::timeout_at(deadline, &mut notified).await.is_err() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "wireguard: handshake timeout"));
            }
        }
    }

    pub fn route_ok(&self, ip: &IpAddr) -> bool {
        self.core.route(ip).is_some()
    }

    pub async fn set_endpoint(&self, idx: usize, ep: SocketAddr) {
        if let Some(p) = self.core.peers.get(idx) {
            *p.endpoint.lock() = ep;
            if self.core.connected {
                let _ = p.sock.connect(ep).await;
            }
        }
    }

    pub fn shutdown(&self) {
        self.core.closed.store(true, Ordering::Relaxed);
        self.stack.close();
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn set_buffers(sock: &UdpSocket) {
    let s = socket2::SockRef::from(sock);
    let _ = s.set_recv_buffer_size(SOCKET_BUFFER);
    let _ = s.set_send_buffer_size(SOCKET_BUFFER);
}

async fn recv_task(core: Arc<Core>, stack: Arc<Stack>, sock: Arc<UdpSocket>) {
    let mut rb = crate::udpbatch::RecvBatch::new(&sock, 16);
    let mut ranges: Vec<(usize, usize, usize)> = Vec::with_capacity(256);
    loop {
        if core.closed.load(Ordering::Relaxed) {
            return;
        }
        let filled = match rb.recv(&sock).await {
            Ok(n) => n,
            Err(e) => {
                if core.closed.load(Ordering::Relaxed) {
                    return;
                }
                log::debug!("wireguard: read packet: {e}");
                tokio::time::sleep(Duration::from_millis(300)).await;
                continue;
            }
        };
        ranges.clear();
        for (i, r) in rb.datagrams(filled) {
            let o = r.start;
            if let Some((s, l)) = core.on_datagram(&mut rb.bufs[i][r]) {
                ranges.push((i, o + s, l));
            }
        }
        if !ranges.is_empty() {
            let bufs = &rb.bufs;
            stack.input_batch(ranges.iter().map(|&(i, s, l)| &bufs[i][s..s + l]));
        }
    }
}
