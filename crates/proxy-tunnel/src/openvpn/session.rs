//! One OpenVPN connection, following mihomo's transport/openvpn Client: the
//! reliable control channel of the current key epoch (TLS through rustls,
//! key method 2, PUSH_REQUEST / PUSH_REPLY, soft resets started by the
//! server), the data channel keys (current, retiring and the one used for
//! sending until the peer has activated the new key), keepalive pings and
//! ping-restart, and the userspace stack the tunnel's traffic runs on.
//!
//! The control state is driven run-to-completion by the receive task (and
//! a small timer task for retransmissions and timeouts); data packets are
//! encrypted in place in the stack's output buffer.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::task::AbortHandle;

use super::config::Config;
use super::proto::*;
use crate::netstack::{PacketSink, Stack, StackConfig};

const RETRANSMIT: Duration = Duration::from_secs(1);
const REKEY_TIMEOUT: Duration = Duration::from_secs(30);
const AUTH_DEFERRED_EXPIRE: Duration = Duration::from_secs(60);
const DEFAULT_HANDSHAKE: Duration = Duration::from_secs(30);
const MAX_TLS_BUFFER: usize = 1 << 20;
const TCP_BACKLOG: usize = 8 << 20;

fn ms_since(t0: Instant) -> u64 {
    t0.elapsed().as_millis() as u64
}

// --------------------------------------------------------------------- link

enum Link {
    Udp(Arc<UdpSocket>, Mutex<crate::udpbatch::UdpBatch>),
    Tcp { out: Mutex<Vec<u8>>, ev: Notify },
}

impl Link {
    /// Queues a data packet of the stack's pass (UDP; TCP sends at once).
    fn queue(&self, pkt: &[u8]) {
        match self {
            Link::Udp(s, b) => b.lock().push(s, pkt, None),
            Link::Tcp { .. } => self.send(pkt, false),
        }
    }

    fn flush(&self) {
        if let Link::Udp(s, b) = self {
            let mut b = b.lock();
            if !b.is_empty() {
                b.flush(s);
            }
        }
    }

    /// Sends one OpenVPN packet. `control` packets are never dropped.
    fn send(&self, pkt: &[u8], control: bool) {
        match self {
            Link::Udp(s, _) => {
                let mut tries = 0;
                loop {
                    match crate::wireguard::device::sys_send(s, pkt, None) {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock && tries < 50 => {
                            tries += 1;
                            crate::wireguard::device::wait_writable(s, Duration::from_millis(2));
                        }
                        Err(e) => {
                            log::debug!("openvpn: send: {e}");
                            return;
                        }
                        Ok(_) => return,
                    }
                }
            }
            Link::Tcp { out, ev } => {
                if pkt.len() > 0xffff {
                    return;
                }
                {
                    let mut o = out.lock();
                    if !control && o.len() > TCP_BACKLOG {
                        return;
                    }
                    o.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
                    o.extend_from_slice(pkt);
                }
                ev.notify_one();
            }
        }
    }
}

// ------------------------------------------------------------------ control

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    WaitReset,
    Tls,
    Km2,
    Push,
    Established,
}

struct Control {
    wrap: Wrap,
    v3_wrapped: Option<Vec<u8>>,
    tls_cfg: Arc<rustls::ClientConfig>,
    local: [u8; 8],
    remote: Option<[u8; 8]>,
    key_id: u8,
    send_pid: u32,
    send_time: u32,
    replay: ControlReplay,
    send_msg: u32,
    recv_msg: u32,
    pending: BTreeMap<u32, (u8, Vec<u8>)>,
    recv_pending: BTreeMap<u32, (u8, Vec<u8>)>,
    acks: Vec<u32>,
    lru: Vec<u32>,
    phase: Phase,
    tls: Option<rustls::ClientConnection>,
    src: Option<KeySource>,
    app: Vec<u8>,
    established_at: Option<Instant>,
    push: Option<PushReply>,
    push_pending: Option<PushReply>,
    auth_user: String,
    auth_pass: String,
    deadline: Instant,
    auth_pending_until: Option<Instant>,
    next_retransmit: Instant,
    pending_soft_reset: Option<(u8, Instant)>,
    rekey_accepted_at: Option<Instant>,
    rekeying: bool,
}

/// Receive-side check of a reliable message id (unsigned, wrap-safe).
fn before(id: u32, recv: u32) -> bool {
    id.wrapping_sub(recv) >= 1 << 31
}

impl Control {
    fn dedicated_ack_max(&self) -> usize {
        if self.wrap.is_none() {
            CONTROL_SEND_ACK_MAX
        } else {
            RELIABLE_ACK_SIZE
        }
    }

    /// mihomo takeAcksLocked: pending acks move to the front of the MRU,
    /// which is what goes on the packet (up to `max`).
    fn take_acks(&mut self, max: usize) -> Vec<u32> {
        let n = self.acks.len().min(max);
        for i in (0..n).rev() {
            let id = self.acks[i];
            let mut mv = id;
            let mut found = false;
            for j in 0..self.lru.len() {
                std::mem::swap(&mut self.lru[j], &mut mv);
                if mv == id {
                    found = true;
                    break;
                }
            }
            if !found && self.lru.len() < RELIABLE_ACK_SIZE {
                self.lru.push(mv);
            }
        }
        self.acks.drain(..n);
        self.lru.truncate(RELIABLE_ACK_SIZE);
        self.lru[..self.lru.len().min(max)].to_vec()
    }

    fn queue_ack(&mut self, id: u32) {
        if !self.acks.contains(&id) {
            self.acks.push(id);
        }
    }

    fn encode(&mut self, op: u8, acks: &[u32], msg_id: u32, payload: &[u8]) -> Vec<u8> {
        let mut header = [0u8; HEADER_SIZE];
        header[0] = (op << 3) | (self.key_id & KEY_ID_MASK);
        header[1..].copy_from_slice(&self.local);
        let remote = self.remote.unwrap_or([0; 8]);
        let plain = encode_control_plain(op, acks, &remote, msg_id, payload);
        if !self.wrap.is_none() && self.send_time == 0 {
            self.send_time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as u32).unwrap_or(1);
        }
        self.send_pid = self.send_pid.wrapping_add(1);
        let mut out = self.wrap.wrap(&header, self.send_pid, self.send_time, &plain);
        if op == P_CONTROL_HARD_RESET_CLIENT_V3 && msg_id == 0 {
            if let Some(w) = &self.v3_wrapped {
                out.extend_from_slice(w);
            }
        }
        out
    }

    fn send_reliable(&mut self, link: &Link, op: u8, payload: Vec<u8>) {
        let id = self.send_msg;
        self.send_msg = self.send_msg.wrapping_add(1);
        let acks = self.take_acks(CONTROL_SEND_ACK_MAX);
        let pkt = self.encode(op, &acks, id, &payload);
        self.pending.insert(id, (op, payload));
        link.send(&pkt, true);
    }

    fn send_acks(&mut self, link: &Link) {
        while !self.acks.is_empty() {
            let acks = self.take_acks(self.dedicated_ack_max());
            let pkt = self.encode(P_ACK_V1, &acks, 0, &[]);
            link.send(&pkt, true);
        }
    }

    fn retransmit(&mut self, link: &Link) {
        if self.pending.is_empty() {
            return;
        }
        let acks = self.take_acks(CONTROL_SEND_ACK_MAX);
        let msgs: Vec<(u32, u8, Vec<u8>)> = self.pending.iter().map(|(k, (op, p))| (*k, *op, p.clone())).collect();
        for (id, op, p) in msgs {
            let pkt = self.encode(op, &acks, id, &p);
            link.send(&pkt, true);
        }
    }

    /// Resets the reliable layer for a new key epoch.
    fn adopt_key_id(&mut self, kid: u8) {
        self.key_id = kid & KEY_ID_MASK;
        self.send_msg = 0;
        self.recv_msg = 0;
        self.acks.clear();
        self.lru.clear();
        self.pending.clear();
        self.recv_pending.clear();
    }

    fn start_tls(&mut self) -> Result<(), String> {
        let name = rustls::pki_types::ServerName::try_from("openvpn").unwrap();
        let c = rustls::ClientConnection::new(self.tls_cfg.clone(), name).map_err(|e| format!("openvpn tls handshake: {e}"))?;
        self.tls = Some(c);
        self.phase = Phase::Tls;
        self.app.clear();
        self.src = None;
        self.established_at = None;
        Ok(())
    }

    /// TLS output into reliable P_CONTROL_V1 messages.
    fn flush_tls(&mut self, link: &Link) {
        let mut out = Vec::new();
        if let Some(t) = self.tls.as_mut() {
            while t.wants_write() {
                if t.write_tls(&mut out).is_err() {
                    break;
                }
            }
        }
        for chunk in out.chunks(MAX_TLS_CONTROL_PAYLOAD) {
            self.send_reliable(link, P_CONTROL_V1, chunk.to_vec());
        }
    }

    fn tls_write(&mut self, data: &[u8]) -> Result<(), String> {
        let t = self.tls.as_mut().ok_or("openvpn tls: no session")?;
        t.writer().write_all(data).map_err(|e| format!("openvpn tls: {e}"))
    }
}

// --------------------------------------------------------------- data keys

struct DataState {
    current: Option<Arc<DataKey>>,
    outbound: Option<Arc<DataKey>>,
    retiring: Option<Arc<DataKey>>,
    retiring_expiry: Option<Instant>,
    outbound_start: Instant,
}

impl DataState {
    fn by_key(&self, kid: u8) -> Option<&Arc<DataKey>> {
        [&self.current, &self.retiring].into_iter().flatten().find(|k| k.key_id == kid)
    }

    fn retiring_expired(&self, now: Instant) -> bool {
        self.retiring.is_some() && self.retiring_expiry.map(|e| now > e).unwrap_or(false)
    }

    /// Whether the send key should move to the current key.
    fn promote_due(&self, now: Instant) -> bool {
        match (&self.outbound, &self.current) {
            (Some(o), Some(c)) if !Arc::ptr_eq(o, c) => {
                c.peer_active.load(Ordering::Relaxed)
                    || now > self.outbound_start + AUTH_DEFERRED_EXPIRE
                    || (self.retiring.as_ref().map(|r| Arc::ptr_eq(r, o)).unwrap_or(false) && self.retiring_expired(now))
            }
            _ => false,
        }
    }
}

// ------------------------------------------------------------------ session

#[derive(Clone, Debug)]
enum Status {
    Connecting,
    Ready,
    Failed(String),
}

pub struct Shared {
    cfg: Arc<Config>,
    link: Link,
    lzo: bool,
    ctl: Mutex<Control>,
    data: RwLock<DataState>,
    stack: RwLock<Option<Arc<Stack>>>,
    status: Mutex<Status>,
    status_ev: Notify,
    closed: AtomicBool,
    t0: Instant,
    last_send: AtomicU64,
    last_recv: AtomicU64,
    tasks: Mutex<Vec<AbortHandle>>,
    /// The data key ran out of packet ids.
    exhausted: AtomicBool,
    /// Key material waiting for the PUSH_REPLY of the first epoch.
    push_material: Mutex<Option<KeyMaterial>>,
    me: std::sync::Weak<Shared>,
}

struct Sink(Arc<Shared>);

/// Room in front of each IP packet: TCP framing, the data header and the
/// comp-lzo byte.
const HEADROOM: usize = 2 + DATA_HEADROOM + 1;

impl PacketSink for Sink {
    fn headroom(&self) -> usize {
        HEADROOM
    }
    fn tailroom(&self) -> usize {
        DATA_TAILROOM
    }
    fn send(&self, buf: &mut [u8], pkt_len: usize) {
        self.0.send_data(buf, HEADROOM, pkt_len, true);
    }
    fn flush(&self) {
        self.0.link.flush();
    }
}

impl Shared {
    fn mark_send(&self) {
        self.last_send.store(ms_since(self.t0), Ordering::Relaxed);
    }
    fn mark_recv(&self) {
        self.last_recv.store(ms_since(self.t0), Ordering::Relaxed);
    }
    fn since_send(&self) -> Duration {
        Duration::from_millis(ms_since(self.t0).saturating_sub(self.last_send.load(Ordering::Relaxed)))
    }
    fn since_recv(&self) -> Duration {
        Duration::from_millis(ms_since(self.t0).saturating_sub(self.last_recv.load(Ordering::Relaxed)))
    }

    pub fn stack(&self) -> Option<Arc<Stack>> {
        self.stack.read().clone()
    }

    pub fn is_ready(&self) -> bool {
        !self.closed.load(Ordering::Relaxed) && matches!(*self.status.lock(), Status::Ready)
    }

    /// Stops the session: sockets through it fail from now on.
    pub fn fail(&self, why: String) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        log::debug!("openvpn({}): session ends: {why}", self.cfg.name);
        {
            let mut s = self.status.lock();
            *s = Status::Failed(why);
        }
        self.status_ev.notify_waiters();
        if let Some(st) = self.stack.write().take() {
            st.close();
        }
        for t in self.tasks.lock().drain(..) {
            t.abort();
        }
    }

    /// Encrypts and sends the payload at `buf[start..start+len]` (with the
    /// head- and tailroom of [`Sink`]).
    fn send_data(&self, buf: &mut [u8], start: usize, len: usize, compress: bool) {
        let (start, len) = if compress && self.lzo {
            buf[start - 1] = 0xfa;
            (start - 1, len + 1)
        } else {
            (start, len)
        };
        let now = Instant::now();
        let key = {
            let d = self.data.read();
            if d.promote_due(now) {
                drop(d);
                let mut d = self.data.write();
                if d.promote_due(now) {
                    d.outbound = d.current.clone();
                    d.outbound_start = now;
                }
                d.outbound.clone()
            } else {
                d.outbound.clone().or_else(|| d.current.clone())
            }
        };
        let Some(key) = key else { return };
        match key.encrypt(buf, start, len) {
            Some((s, e)) => {
                if compress {
                    self.link.queue(&buf[s..e]);
                } else {
                    self.link.send(&buf[s..e], false);
                }
                self.mark_send();
            }
            // called under the stack's lock: the timer task ends the session
            None => self.exhausted.store(true, Ordering::Relaxed),
        }
    }

    fn send_ping(&self) {
        let mut buf = vec![0u8; HEADROOM + PING.len() + DATA_TAILROOM];
        buf[HEADROOM..HEADROOM + PING.len()].copy_from_slice(&PING);
        self.send_data(&mut buf, HEADROOM, PING.len(), false);
    }

    /// Decrypts a data packet in place; returns the IP packet's range, or
    /// an owned packet when it was LZO-compressed.
    fn open_data(&self, pkt: &mut [u8]) -> Result<Option<Opened>, String> {
        let kid = pkt[0] & KEY_ID_MASK;
        let now = Instant::now();
        let (key, newest) = {
            let d = self.data.read();
            let Some(k) = d.by_key(kid) else { return Ok(None) };
            if d.retiring.as_ref().map(|r| Arc::ptr_eq(r, k)).unwrap_or(false) && d.retiring_expired(now) {
                return Ok(None);
            }
            let newest = d.current.as_ref().map(|c| Arc::ptr_eq(c, k)).unwrap_or(false);
            (k.clone(), newest)
        };
        let Some(r) = key.decrypt(pkt) else { return Ok(None) };
        if newest {
            key.peer_active.store(true, Ordering::Relaxed);
        }
        self.mark_recv();
        let plain = &pkt[r.clone()];
        if plain == PING {
            return Ok(None);
        }
        if self.lzo && !plain.is_empty() {
            return match plain[0] {
                0xfa if plain.len() > 1 => Ok(Some(Opened::Range(r.start + 1..r.end))),
                0xfa => Ok(None),
                0x66 if plain.len() > 1 => match lzo1x_decompress(&plain[1..], 64 * 1024) {
                    Some(v) => Ok(Some(Opened::Owned(v))),
                    None => Err("lzo decompression failed".into()),
                },
                0x66 => Ok(None),
                _ => Err("lzo decompression failed".into()),
            };
        }
        if plain.is_empty() {
            return Ok(None);
        }
        Ok(Some(Opened::Range(r)))
    }

    // --------------------------------------------------------- control

    fn on_control(&self, c: &mut Control, pkt: &[u8]) -> Result<(), String> {
        let Some((header, pid, t, plain)) = c.wrap.unwrap(pkt) else { return Ok(()) };
        let Some(p) = decode_control(&header, &plain) else { return Ok(()) };
        if p.session == [0; 8] {
            return Ok(());
        }
        if !p.acks.is_empty() && p.ack_remote != c.local {
            return Ok(());
        }
        let mut replay_checked = false;
        if c.remote.is_none() {
            let initial = (p.opcode == P_CONTROL_HARD_RESET_SERVER_V2 || p.opcode == P_CONTROL_HARD_RESET_SERVER_V1) && p.key_id == c.key_id && p.message_id == 0;
            if initial && !c.wrap.is_none() {
                if !c.replay.check(pid, t) {
                    return Ok(());
                }
                replay_checked = true;
            }
            if initial {
                c.remote = Some(p.session);
            }
        }
        let Some(remote) = c.remote else { return Ok(()) };
        if p.session != remote {
            return Ok(());
        }
        if p.opcode == P_CONTROL_SOFT_RESET_V1 {
            if p.key_id == next_key_id(c.key_id) && p.message_id == 0 {
                if !c.wrap.is_none() && !c.replay.check(pid, t) {
                    return Ok(());
                }
                for a in &p.acks {
                    c.pending.remove(a);
                }
                let now = Instant::now();
                if c.phase == Phase::Established {
                    self.begin_rekey(c, p.key_id, now)?;
                } else if c.pending_soft_reset.is_none() {
                    c.pending_soft_reset = Some((p.key_id, now));
                }
            }
            return Ok(());
        }
        if p.key_id != c.key_id {
            return Ok(());
        }
        if !c.wrap.is_none() && !replay_checked && !c.replay.check(pid, t) {
            return Ok(());
        }
        for a in &p.acks {
            c.pending.remove(a);
        }
        if p.opcode != P_ACK_V1 {
            let id = p.message_id;
            if before(id, c.recv_msg) {
                c.queue_ack(id);
            } else if id == c.recv_msg {
                c.queue_ack(id);
                c.recv_msg = c.recv_msg.wrapping_add(1);
                self.on_message(c, p.opcode, p.payload)?;
                while let Some((op, payload)) = c.recv_pending.remove(&c.recv_msg) {
                    c.recv_msg = c.recv_msg.wrapping_add(1);
                    self.on_message(c, op, payload)?;
                }
            } else if c.recv_pending.contains_key(&id) {
                c.queue_ack(id);
            } else if id.wrapping_sub(c.recv_msg) < RELIABLE_CAPACITY && (c.recv_pending.len() as u32) < RELIABLE_CAPACITY {
                c.recv_pending.insert(id, (p.opcode, p.payload));
                c.queue_ack(id);
            }
        }
        c.flush_tls(&self.link);
        c.send_acks(&self.link);
        Ok(())
    }

    fn on_message(&self, c: &mut Control, op: u8, payload: Vec<u8>) -> Result<(), String> {
        match op {
            P_CONTROL_HARD_RESET_SERVER_V2 if c.phase == Phase::WaitReset => {
                c.start_tls()?;
                c.flush_tls(&self.link);
                Ok(())
            }
            P_CONTROL_HARD_RESET_SERVER_V1 if c.phase == Phase::WaitReset => Err("openvpn server replied with unsupported key method 1 reset".into()),
            P_CONTROL_V1 if c.tls.is_some() && !payload.is_empty() => {
                {
                    let t = c.tls.as_mut().unwrap();
                    let mut rd = &payload[..];
                    while !rd.is_empty() {
                        if t.read_tls(&mut rd).map_err(|e| format!("openvpn tls: {e}"))? == 0 {
                            break;
                        }
                    }
                    if let Err(e) = t.process_new_packets() {
                        // let the alert go out
                        c.flush_tls(&self.link);
                        let what = if c.phase == Phase::Tls { "openvpn tls handshake" } else { "openvpn tls" };
                        return Err(format!("{what}: {e}"));
                    }
                }
                self.drive(c)
            }
            _ => Ok(()),
        }
    }

    /// Moves the epoch forward with what TLS delivered.
    fn drive(&self, c: &mut Control) -> Result<(), String> {
        if c.phase == Phase::Tls && !c.tls.as_ref().map(|t| t.is_handshaking()).unwrap_or(true) {
            let cipher = self.cfg.primary_cipher();
            let src = KeySource::random();
            let rec = km2_client_record(&src, &self.cfg.options_string(&cipher), &c.auth_user, &c.auth_pass, &self.cfg.peer_info_string(&cipher));
            c.tls_write(&rec).map_err(|e| format!("write key method 2 client record: {e}"))?;
            c.src = Some(src);
            c.phase = Phase::Km2;
        }
        {
            let Some(t) = c.tls.as_mut() else { return Ok(()) };
            let mut buf = [0u8; 16384];
            loop {
                match t.reader().read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if c.app.len() + n > MAX_TLS_BUFFER {
                            return Err(format!("openvpn TLS control buffer exceeds {MAX_TLS_BUFFER} bytes"));
                        }
                        c.app.extend_from_slice(&buf[..n]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(format!("openvpn tls: {e}")),
                }
            }
        }
        if c.phase == Phase::Km2 {
            match parse_server_km2(&c.app) {
                Err(Km2Error::Short) => {}
                Err(Km2Error::Fatal(e)) => return Err(e),
                Ok((rec, n)) => {
                    c.app.drain(..n);
                    let src = c.src.take().ok_or("key method 2: no client record")?;
                    let km = derive_keys(&src, &rec.random1, &rec.random2, &c.local, &c.remote.unwrap_or([0; 8]));
                    c.established_at = Some(Instant::now());
                    if c.push.is_some() {
                        // a renegotiated key keeps the pushed settings
                        self.install(c, &km)?;
                        c.phase = Phase::Established;
                        c.rekeying = false;
                        log::debug!("openvpn({}): rekey to key id {} done", self.cfg.name, c.key_id);
                    } else {
                        c.tls_write(b"PUSH_REQUEST\0").map_err(|e| format!("write push request: {e}"))?;
                        c.phase = Phase::Push;
                        c.src = None;
                        self.push_material.lock().replace(km);
                    }
                }
            }
        }
        if c.phase == Phase::Push {
            if let Some(e) = control_message_error(&c.app) {
                return Err(e);
            }
            let (reply, rest, done) = take_push_reply(&c.app);
            if done {
                c.app = rest;
                let mut reply = reply.unwrap_or_default();
                if let Some(p) = c.push_pending.take() {
                    reply = merge_push(Some(p), reply);
                }
                let push = merge_push(c.push.take(), reply);
                if push.prefixes.is_empty() {
                    return Err("openvpn push reply missing ifconfig address".into());
                }
                c.push = Some(push.clone());
                let km = self.push_material.lock().take().ok_or("openvpn: no key material")?;
                self.install(c, &km)?;
                if !push.auth_token_pass.is_empty() {
                    if !push.auth_token_user.is_empty() {
                        c.auth_user = push.auth_token_user.clone();
                    }
                    c.auth_pass = push.auth_token_pass.clone();
                }
                c.phase = Phase::Established;
                self.become_ready(&push)?;
            } else if let Some(r) = reply {
                c.app = rest;
                if let (Some(t), None) = (r.auth_pending, c.auth_pending_until) {
                    c.auth_pending_until = Some(c.established_at.unwrap_or_else(Instant::now) + Duration::from_secs(t));
                }
                c.push_pending = Some(merge_push(c.push_pending.take(), r));
            }
        }
        if c.phase == Phase::Established && !c.app.is_empty() {
            if let Some(e) = control_message_error(&c.app) {
                return Err(e);
            }
            let (reply, rest, _) = take_push_reply(&c.app);
            c.app = rest;
            if let Some(r) = reply.filter(|r| r.has_push_reply) {
                // a later auth-token renewal
                if !r.auth_token_pass.is_empty() {
                    if !r.auth_token_user.is_empty() {
                        c.auth_user = r.auth_token_user.clone();
                    }
                    c.auth_pass = r.auth_token_pass.clone();
                }
                let merged = merge_push(c.push.take(), r);
                c.push = Some(merged);
            }
        }
        c.flush_tls(&self.link);
        Ok(())
    }

    /// Installs the epoch's data key (mihomo installDataChannel).
    fn install(&self, c: &mut Control, km: &KeyMaterial) -> Result<(), String> {
        let push = c.push.as_ref().ok_or("openvpn: no push reply")?;
        let cipher = self.cfg.negotiate(&push.data_ciphers, &push.cipher).map_err(|e| format!("negotiate data cipher: {e}"))?;
        let key = Arc::new(DataKey::new(km, &cipher, self.cfg.digest(), push.peer_id(), c.key_id));
        let now = Instant::now();
        let mut d = self.data.write();
        let old = d.current.take();
        d.current = Some(key.clone());
        match old {
            Some(old) => {
                d.outbound = Some(old.clone());
                let accepted = c.rekey_accepted_at.take().unwrap_or(now);
                d.outbound_start = accepted;
                d.retiring_expiry = Some(accepted + self.cfg.transition_window());
                d.retiring = if old.key_id != key.key_id { Some(old) } else { None };
            }
            None => {
                d.outbound = Some(key);
                d.outbound_start = now;
                d.retiring = None;
                d.retiring_expiry = None;
            }
        }
        drop(d);
        log::debug!("openvpn({}): data channel {cipher} on key id {}", self.cfg.name, c.key_id);
        self.mark_send();
        self.mark_recv();
        Ok(())
    }

    /// The server's soft reset: a new key epoch (mihomo renegotiate).
    fn begin_rekey(&self, c: &mut Control, kid: u8, accepted: Instant) -> Result<(), String> {
        log::debug!("openvpn({}): soft reset to key id {kid}", self.cfg.name);
        c.rekey_accepted_at = Some(accepted);
        c.adopt_key_id(kid);
        // the server's soft reset was message 0 of the new epoch
        c.recv_msg = 1;
        c.queue_ack(0);
        c.send_reliable(&self.link, P_CONTROL_SOFT_RESET_V1, Vec::new());
        c.start_tls()?;
        c.rekeying = true;
        let now = Instant::now();
        c.deadline = now + REKEY_TIMEOUT;
        c.next_retransmit = now + RETRANSMIT;
        c.flush_tls(&self.link);
        c.send_acks(&self.link);
        Ok(())
    }

    fn become_ready(&self, push: &PushReply) -> Result<(), String> {
        log::debug!(
            "openvpn({}): handshake complete: prefixes={:?} routes={:?} peer-id={} dns={:?}",
            self.cfg.name,
            push.prefixes,
            push.routes,
            push.peer_id(),
            push.dns
        );
        let me = self.me.upgrade().ok_or("openvpn: session gone")?;
        let congestion = if self.cfg.congestion == "reno" { crate::netstack::Congestion::Reno } else { crate::netstack::Congestion::Cubic };
        let cfg = StackConfig { addrs: push.prefixes.clone(), mtu: self.cfg.mtu, congestion, ..Default::default() };
        let stack = Stack::new(cfg, Arc::new(Sink(me)));
        *self.stack.write() = Some(stack);
        *self.status.lock() = Status::Ready;
        self.status_ev.notify_waiters();
        Ok(())
    }

    /// One received OpenVPN packet; data goes to `out`.
    fn incoming(&self, pkt: &mut [u8], out: &mut Batch) {
        let Some(&b0) = pkt.first() else { return };
        let op = b0 >> 3;
        if op == P_DATA_V1 || op == P_DATA_V2 {
            match self.open_data(pkt) {
                Ok(Some(Opened::Range(r))) => out.ranges.push((out.cur, r)),
                Ok(Some(Opened::Owned(v))) => out.owned.push(v),
                Ok(None) => {}
                Err(e) => self.fail(e),
            }
            return;
        }
        if is_control(op) {
            let r = {
                let mut c = self.ctl.lock();
                self.on_control(&mut c, pkt)
            };
            if let Err(e) = r {
                self.fail(e);
            }
        }
    }

    fn timers(&self, udp: bool) {
        if self.exhausted.load(Ordering::Relaxed) {
            self.fail("openvpn data packet id reached rekey threshold".into());
            return;
        }
        let now = Instant::now();
        let r = {
            let mut c = self.ctl.lock();
            if c.phase != Phase::Established {
                if udp && now >= c.next_retransmit {
                    c.retransmit(&self.link);
                    c.next_retransmit = now + RETRANSMIT;
                }
                Self::check_deadlines(&c, now, self.cfg.handshake_timeout.is_zero())
            } else if let Some((kid, at)) = c.pending_soft_reset.take() {
                self.begin_rekey(&mut c, kid, at)
            } else {
                Ok(())
            }
        };
        if let Err(e) = r {
            self.fail(e);
        }
    }

    fn check_deadlines(c: &Control, now: Instant, no_handshake_timeout: bool) -> Result<(), String> {
        let mut deadline = c.deadline;
        if let Some(a) = c.auth_pending_until.filter(|_| c.phase == Phase::Push && !c.rekeying) {
            // AUTH_PENDING bounds the wait for the PUSH_REPLY
            if now >= a {
                return Err("read push reply: i/o timeout".into());
            }
            if no_handshake_timeout {
                deadline = deadline.max(a);
            }
        }
        if now >= deadline {
            return Err(if c.rekeying { "renegotiate: context deadline exceeded".into() } else { "context deadline exceeded".into() });
        }
        Ok(())
    }
}

enum Opened {
    Range(std::ops::Range<usize>),
    Owned(Vec<u8>),
}

struct Batch {
    cur: usize,
    ranges: Vec<(usize, std::ops::Range<usize>)>,
    owned: Vec<Vec<u8>>,
}

impl Batch {
    fn new() -> Batch {
        Batch { cur: 0, ranges: Vec::with_capacity(64), owned: Vec::new() }
    }
}

/// A running OpenVPN session.
pub struct Session {
    pub sh: Arc<Shared>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.sh.fail("closed".into());
    }
}

impl Session {
    /// Connects to the server and runs the handshake.
    pub async fn start(cfg: Arc<Config>, dial: &proxy_core::DialOpts, tls_cfg: Arc<rustls::ClientConfig>) -> io::Result<Session> {
        let udp = cfg.proto == "udp";
        let timeout = if cfg.handshake_timeout.is_zero() { DEFAULT_HANDSHAKE } else { cfg.handshake_timeout };
        let started = Instant::now();
        let conn_err = |e: io::Error| io::Error::new(e.kind(), format!("connect OpenVPN server: {e}"));
        let (link, tcp) = if udp {
            let fut = async {
                let (s, addr) = proxy_core::dialer::udp_for_server(&cfg.server, cfg.port, dial).await?;
                s.connect(addr).await?;
                Ok::<_, io::Error>(s)
            };
            let s = tokio::time::timeout(timeout, fut).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "i/o timeout")).and_then(|r| r).map_err(conn_err)?;
            let r = socket2::SockRef::from(&s);
            let _ = r.set_recv_buffer_size(4 << 20);
            let _ = r.set_send_buffer_size(4 << 20);
            let s = Arc::new(s);
            (Link::Udp(s.clone(), Mutex::new(crate::udpbatch::UdpBatch::new())), Err(s))
        } else {
            let fut = proxy_core::dialer::connect_tcp(&cfg.server, cfg.port, dial);
            let s = tokio::time::timeout(timeout, fut).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "i/o timeout")).and_then(|r| r).map_err(conn_err)?;
            let _ = s.set_nodelay(true);
            (Link::Tcp { out: Mutex::new(Vec::with_capacity(1 << 16)), ev: Notify::new() }, Ok(s))
        };
        let wrap = if !cfg.tls_crypt_v2_key.is_empty() {
            Wrap::Crypt(TlsCrypt::new(&cfg.tls_crypt_v2_key, true))
        } else if !cfg.tls_crypt_key.is_empty() {
            Wrap::Crypt(TlsCrypt::new(&cfg.tls_crypt_key, true))
        } else if !cfg.tls_auth_key.is_empty() {
            Wrap::Auth(TlsAuth::new(&cfg.tls_auth_key, &cfg.key_direction, cfg.digest()))
        } else {
            Wrap::None
        };
        let v3 = !cfg.tls_crypt_v2_key.is_empty();
        let now = Instant::now();
        let ctl = Control {
            wrap,
            v3_wrapped: if v3 { Some(cfg.tls_crypt_v2_wrapped.clone()) } else { None },
            tls_cfg,
            local: rand::random(),
            remote: None,
            key_id: 0,
            send_pid: 0,
            send_time: 0,
            replay: ControlReplay::default(),
            send_msg: 0,
            recv_msg: 0,
            pending: BTreeMap::new(),
            recv_pending: BTreeMap::new(),
            acks: Vec::new(),
            lru: Vec::new(),
            phase: Phase::WaitReset,
            tls: None,
            src: None,
            app: Vec::new(),
            established_at: None,
            push: None,
            push_pending: None,
            auth_user: cfg.username.trim().to_string(),
            auth_pass: cfg.password.clone(),
            deadline: started + timeout,
            auth_pending_until: None,
            next_retransmit: now + RETRANSMIT,
            pending_soft_reset: None,
            rekey_accepted_at: None,
            rekeying: false,
        };
        let sh = Arc::new_cyclic(|me| Shared {
            lzo: cfg.comp_lzo == "yes",
            cfg: cfg.clone(),
            link,
            ctl: Mutex::new(ctl),
            data: RwLock::new(DataState { current: None, outbound: None, retiring: None, retiring_expiry: None, outbound_start: now }),
            stack: RwLock::new(None),
            status: Mutex::new(Status::Connecting),
            status_ev: Notify::new(),
            closed: AtomicBool::new(false),
            t0: now,
            last_send: AtomicU64::new(0),
            last_recv: AtomicU64::new(0),
            tasks: Mutex::new(Vec::new()),
            exhausted: AtomicBool::new(false),
            push_material: Mutex::new(None),
            me: me.clone(),
        });
        let session = Session { sh: sh.clone() };
        // tasks
        match tcp {
            Err(udp_sock) => {
                let h = tokio::spawn(udp_recv(sh.clone(), udp_sock));
                sh.tasks.lock().push(h.abort_handle());
            }
            Ok(stream) => {
                let (rd, wr) = stream.into_split();
                let h = tokio::spawn(tcp_recv(sh.clone(), rd));
                sh.tasks.lock().push(h.abort_handle());
                let h = tokio::spawn(tcp_send(sh.clone(), wr));
                sh.tasks.lock().push(h.abort_handle());
            }
        }
        let h = tokio::spawn(timer_task(sh.clone(), udp));
        sh.tasks.lock().push(h.abort_handle());
        {
            let mut c = sh.ctl.lock();
            let op = if v3 { P_CONTROL_HARD_RESET_CLIENT_V3 } else { P_CONTROL_HARD_RESET_CLIENT_V2 };
            c.send_reliable(&sh.link, op, Vec::new());
        }
        loop {
            let notified = sh.status_ev.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match sh.status.lock().clone() {
                Status::Ready => return Ok(session),
                Status::Failed(e) => {
                    let kind = if e.contains("deadline exceeded") || e.contains("timeout") { io::ErrorKind::TimedOut } else { io::ErrorKind::ConnectionRefused };
                    return Err(io::Error::new(kind, format!("make OpenVPN handshake: {e}")));
                }
                Status::Connecting => {}
            }
            notified.await;
        }
    }
}

async fn udp_recv(sh: Arc<Shared>, sock: Arc<UdpSocket>) {
    let mut rb = crate::udpbatch::RecvBatch::new(&sock, 16);
    let mut got_any = false;
    loop {
        if sh.closed.load(Ordering::Relaxed) {
            return;
        }
        let filled = match rb.recv(&sock).await {
            Ok(n) => n,
            Err(e) => {
                // a connected UDP socket reports ICMP errors here
                if !got_any || matches!(e.kind(), io::ErrorKind::ConnectionRefused) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
                sh.fail(format!("read: {e}"));
                return;
            }
        };
        got_any = true;
        let mut batch = Batch::new();
        for (i, r) in rb.datagrams(filled) {
            batch.cur = i;
            let o = r.start;
            let before = batch.ranges.len();
            sh.incoming(&mut rb.bufs[i][r], &mut batch);
            for e in &mut batch.ranges[before..] {
                e.1 = e.1.start + o..e.1.end + o;
            }
        }
        deliver(&sh, &rb.bufs, &batch);
    }
}

fn deliver(sh: &Shared, bufs: &[Vec<u8>], batch: &Batch) {
    if batch.ranges.is_empty() && batch.owned.is_empty() {
        return;
    }
    let Some(st) = sh.stack() else { return };
    st.input_batch(batch.ranges.iter().map(|(i, r)| &bufs[*i][r.clone()]).chain(batch.owned.iter().map(|v| &v[..])));
}

async fn tcp_recv(sh: Arc<Shared>, mut rd: tokio::net::tcp::OwnedReadHalf) {
    let mut buf = vec![0u8; 1 << 20];
    let mut have = 0usize;
    let mut bufs: Vec<Vec<u8>> = Vec::new();
    loop {
        if have == buf.len() {
            buf.resize(buf.len() * 2, 0);
        }
        let n = match rd.read(&mut buf[have..]).await {
            Ok(0) => {
                sh.fail("read: EOF".into());
                return;
            }
            Ok(n) => n,
            Err(e) => {
                sh.fail(format!("read: {e}"));
                return;
            }
        };
        have += n;
        let mut off = 0;
        let mut batch = Batch::new();
        // packets are decrypted in place in `buf`; one stack input per read
        bufs.clear();
        while have - off >= 2 {
            let len = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
            if len == 0 {
                sh.fail("empty openvpn TCP packet".into());
                return;
            }
            if have - off - 2 < len {
                break;
            }
            let start = off + 2;
            batch.cur = 0;
            let before = batch.ranges.len();
            sh.incoming(&mut buf[start..start + len], &mut batch);
            for e in &mut batch.ranges[before..] {
                e.1 = e.1.start + start..e.1.end + start;
            }
            off = start + len;
        }
        if !batch.ranges.is_empty() || !batch.owned.is_empty() {
            if let Some(st) = sh.stack() {
                st.input_batch(batch.ranges.iter().map(|(_, r)| &buf[r.clone()]).chain(batch.owned.iter().map(|v| &v[..])));
            }
        }
        buf.copy_within(off..have, 0);
        have -= off;
    }
}

async fn tcp_send(sh: Arc<Shared>, mut wr: tokio::net::tcp::OwnedWriteHalf) {
    let mut cur: Vec<u8> = Vec::with_capacity(1 << 16);
    loop {
        let Link::Tcp { out, ev } = &sh.link else { return };
        let notified = ev.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        {
            let mut o = out.lock();
            std::mem::swap(&mut *o, &mut cur);
        }
        if cur.is_empty() {
            notified.await;
            continue;
        }
        if let Err(e) = wr.write_all(&cur).await {
            sh.fail(format!("write: {e}"));
            return;
        }
        cur.clear();
    }
}

async fn timer_task(sh: Arc<Shared>, udp: bool) {
    let mut next_ping: Option<Instant> = None;
    let mut next_restart: Option<Instant> = None;
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if sh.closed.load(Ordering::Relaxed) {
            return;
        }
        sh.timers(udp);
        if !sh.is_ready() {
            continue;
        }
        let now = Instant::now();
        if !sh.cfg.ping.is_zero() {
            let at = *next_ping.get_or_insert(now + sh.cfg.ping);
            if now >= at {
                if sh.since_send() >= sh.cfg.ping {
                    sh.send_ping();
                    log::debug!("openvpn({}): sent ping", sh.cfg.name);
                }
                next_ping = Some(at + sh.cfg.ping);
            }
        }
        if !sh.cfg.ping_restart.is_zero() {
            let at = *next_restart.get_or_insert(now + sh.cfg.ping_restart);
            if now >= at {
                if sh.since_recv() >= sh.cfg.ping_restart {
                    sh.fail(format!("ping-restart timeout: no packet received for {}s", sh.since_recv().as_secs()));
                    return;
                }
                next_restart = Some(at + sh.cfg.ping_restart);
            }
        }
    }
}
