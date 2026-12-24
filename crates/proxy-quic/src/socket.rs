//! A quinn `AsyncUdpSocket` that adds packet obfuscation and port hopping
//! on top of a plain UDP socket (GSO/GRO kept where the obfuscation keeps
//! segment sizes uniform):
//!
//! * hysteria2 `salamander` (8-byte salt, BLAKE2b-256(password || salt) XOR) and
//!   `gecko` (salamander plus random fragmentation/padding of long-header
//!   packets);
//! * hysteria v1 `obfs` (XPlus: 16-byte salt, SHA-256(key || salt) XOR) and the
//!   `wechat-video` header;
//! * port hopping: quinn talks to one fixed "virtual" server address; the
//!   socket sends to the currently selected port and reports every received
//!   packet as coming from the virtual address (sing-quic `SetRemoteAddr`,
//!   hysteria v1 `udpHopAddr`). The v1 flavour also rotates the local socket on
//!   each hop and keeps receiving on the previous one.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use blake2::{Blake2b, Digest};
use parking_lot::{Mutex, RwLock};
use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use sha2::Sha256;
use tokio::io::Interest;

type Blake2b256 = Blake2b<blake2::digest::consts::U32>;

pub const SALAMANDER_SALT: usize = 8;
pub const XPLUS_SALT: usize = 16;
const WECHAT_HDR: usize = 13;

#[inline]
fn xor_key(data: &mut [u8], key: &[u8; 32]) {
    let mut chunks = data.chunks_exact_mut(32);
    for c in &mut chunks {
        for i in 0..32 {
            c[i] ^= key[i];
        }
    }
    for (i, b) in chunks.into_remainder().iter_mut().enumerate() {
        *b ^= key[i];
    }
}

/// Salamander with the password absorbed once.
#[derive(Clone)]
pub struct Salamander {
    base: Blake2b256,
}

impl Salamander {
    pub fn new(password: &[u8]) -> Salamander {
        let mut base = Blake2b256::new();
        base.update(password);
        Salamander { base }
    }
    fn key(&self, salt: &[u8]) -> [u8; 32] {
        let mut h = self.base.clone();
        h.update(salt);
        h.finalize().into()
    }
    /// `out` = salt || payload ^ key; returns the written length.
    pub fn obfuscate(&self, input: &[u8], out: &mut [u8]) -> usize {
        crate::util::fill_random(&mut out[..SALAMANDER_SALT]);
        let key = self.key(&out[..SALAMANDER_SALT]);
        out[SALAMANDER_SALT..SALAMANDER_SALT + input.len()].copy_from_slice(input);
        xor_key(&mut out[SALAMANDER_SALT..SALAMANDER_SALT + input.len()], &key);
        input.len() + SALAMANDER_SALT
    }
    /// In-place: `buf` = salt || cipher, result moved to `buf[..n-8]`.
    /// Packets not longer than the salt are returned unchanged (as Go does).
    pub fn deobfuscate_in_place(&self, buf: &mut [u8]) -> usize {
        if buf.len() <= SALAMANDER_SALT {
            return buf.len();
        }
        let key = self.key(&buf[..SALAMANDER_SALT]);
        let n = buf.len() - SALAMANDER_SALT;
        buf.copy_within(SALAMANDER_SALT.., 0);
        xor_key(&mut buf[..n], &key);
        n
    }
}

/// Hysteria v1 XPlus obfuscator.
#[derive(Clone)]
pub struct XPlus {
    base: Sha256,
}

impl XPlus {
    pub fn new(key: &[u8]) -> XPlus {
        let mut base = Sha256::new();
        base.update(key);
        XPlus { base }
    }
    fn key(&self, salt: &[u8]) -> [u8; 32] {
        let mut h = self.base.clone();
        h.update(salt);
        h.finalize().into()
    }
    pub fn obfuscate(&self, input: &[u8], out: &mut [u8]) -> usize {
        crate::util::secure_random(&mut out[..XPLUS_SALT]);
        let key = self.key(&out[..XPLUS_SALT]);
        out[XPLUS_SALT..XPLUS_SALT + input.len()].copy_from_slice(input);
        xor_key(&mut out[XPLUS_SALT..XPLUS_SALT + input.len()], &key);
        input.len() + XPLUS_SALT
    }
    /// Returns 0 for packets without payload (dropped, as Go does).
    pub fn deobfuscate_in_place(&self, buf: &mut [u8]) -> usize {
        if buf.len() <= XPLUS_SALT {
            return 0;
        }
        let key = self.key(&buf[..XPLUS_SALT]);
        let n = buf.len() - XPLUS_SALT;
        buf.copy_within(XPLUS_SALT.., 0);
        xor_key(&mut buf[..n], &key);
        n
    }
}

// ---------------------------------------------------------------- gecko

const GECKO_FRAG_FLAG: u8 = 0x80;
const GECKO_HDR: usize = 5;
const GECKO_MIN_CHUNKS: usize = 2;
const GECKO_MAX_CHUNKS: usize = 8;
pub const GECKO_MAX_ON_WIRE: usize = 2048;
pub const GECKO_DEFAULT_MIN: usize = 512;
pub const GECKO_DEFAULT_MAX: usize = 1200;
const GECKO_TTL: Duration = Duration::from_secs(8);
const GECKO_MAX_REASSEMBLY: usize = 4096;
const GECKO_MAX_PER_SOURCE: usize = 8;

struct GeckoEntry {
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    deadline: Instant,
}

#[derive(Default)]
struct GeckoState {
    map: HashMap<(SocketAddr, u8), GeckoEntry>,
    per_source: HashMap<SocketAddr, usize>,
    last_sweep: Option<Instant>,
}

impl GeckoState {
    fn drop_entry(&mut self, key: &(SocketAddr, u8)) {
        if self.map.remove(key).is_some() {
            if let Some(c) = self.per_source.get_mut(&key.0) {
                *c -= 1;
                if *c == 0 {
                    self.per_source.remove(&key.0);
                }
            }
        }
    }
    fn accept(&mut self, addr: SocketAddr, msg_id: u8, idx: u8, total: u8, payload: &[u8]) -> Option<Vec<u8>> {
        let now = Instant::now();
        if self.last_sweep.map(|t| now.duration_since(t) >= GECKO_TTL / 2).unwrap_or(true) {
            let expired: Vec<_> = self.map.iter().filter(|(_, e)| now > e.deadline).map(|(k, _)| *k).collect();
            for k in expired {
                self.drop_entry(&k);
            }
            self.last_sweep = Some(now);
        }
        let key = (addr, msg_id);
        if !self.map.contains_key(&key) {
            if self.per_source.get(&addr).copied().unwrap_or(0) >= GECKO_MAX_PER_SOURCE {
                return None;
            }
            if self.map.len() >= GECKO_MAX_REASSEMBLY {
                if let Some(k) = self.map.iter().min_by_key(|(_, e)| e.deadline).map(|(k, _)| *k) {
                    self.drop_entry(&k);
                }
            }
            self.map.insert(
                key,
                GeckoEntry { chunks: vec![None; total as usize], received: 0, deadline: now + GECKO_TTL },
            );
            *self.per_source.entry(addr).or_default() += 1;
        }
        let e = self.map.get_mut(&key).unwrap();
        if e.chunks.len() != total as usize {
            return None;
        }
        if idx as usize >= e.chunks.len() || e.chunks[idx as usize].is_some() {
            return None;
        }
        e.chunks[idx as usize] = Some(payload.to_vec());
        e.received += 1;
        if e.received < e.chunks.len() {
            return None;
        }
        let out: Vec<u8> = e.chunks.iter().flat_map(|c| c.as_deref().unwrap_or(&[]).iter().copied()).collect();
        self.drop_entry(&key);
        Some(out)
    }
}

pub struct Gecko {
    sal: Salamander,
    min: usize,
    max: usize,
    msg_id: AtomicU32,
    state: Mutex<GeckoState>,
}

impl Gecko {
    pub fn new(password: &[u8], min: usize, max: usize) -> Gecko {
        Gecko { sal: Salamander::new(password), min, max, msg_id: AtomicU32::new(0), state: Mutex::default() }
    }
    fn pad_len(&self, chunk_len: usize) -> usize {
        let base = SALAMANDER_SALT + GECKO_HDR + chunk_len;
        let lo = self.min.max(base);
        if lo > self.max {
            return 0;
        }
        lo - base + crate::util::rand_below((self.max - lo + 1) as u64) as usize
    }
    /// Produce the wire packets for one QUIC datagram.
    fn write(&self, p: &[u8], mut emit: impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
        let mut out = [0u8; 4096];
        if p.is_empty() {
            return Ok(());
        }
        if p[0] & GECKO_FRAG_FLAG == 0 {
            let n = self.sal.obfuscate(p, &mut out);
            return emit(&out[..n]);
        }
        let chunks = GECKO_MIN_CHUNKS + crate::util::rand_below((GECKO_MAX_CHUNKS - GECKO_MIN_CHUNKS + 1) as u64) as usize;
        let chunk_size = p.len() / chunks;
        let msg_id = self.msg_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1) as u8;
        let mut frame = vec![0u8; GECKO_MAX_ON_WIRE + 64];
        for i in 0..chunks {
            let start = i * chunk_size;
            let end = if i < chunks - 1 { start + chunk_size } else { p.len() };
            let chunk = &p[start..end];
            let pad = self.pad_len(chunk.len());
            let flen = GECKO_HDR + pad + chunk.len();
            if frame.len() < flen {
                frame.resize(flen, 0);
            }
            frame[0] = GECKO_FRAG_FLAG;
            frame[1] = msg_id;
            frame[2] = ((i as u8) << 4) | (chunks as u8 & 0x0f);
            frame[3..5].copy_from_slice(&(pad as u16).to_be_bytes());
            crate::util::secure_random(&mut frame[GECKO_HDR..GECKO_HDR + pad]);
            frame[GECKO_HDR + pad..flen].copy_from_slice(chunk);
            if out.len() < flen + SALAMANDER_SALT {
                let mut big = vec![0u8; flen + SALAMANDER_SALT];
                let n = self.sal.obfuscate(&frame[..flen], &mut big);
                emit(&big[..n])?;
            } else {
                let n = self.sal.obfuscate(&frame[..flen], &mut out);
                emit(&out[..n])?;
            }
        }
        Ok(())
    }
    /// Deobfuscate one wire packet in place; returns the QUIC datagram length
    /// (0 = consumed / not ready).
    fn read(&self, buf: &mut [u8], len: usize, from: SocketAddr) -> usize {
        let n = self.sal.deobfuscate_in_place(&mut buf[..len]);
        if n == 0 {
            return 0;
        }
        if buf[0] & GECKO_FRAG_FLAG == 0 {
            return n;
        }
        if n < GECKO_HDR {
            return 0;
        }
        let msg_id = buf[1];
        let idx = buf[2] >> 4;
        let total = buf[2] & 0x0f;
        let pad = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        if (total as usize) < GECKO_MIN_CHUNKS || total as usize > GECKO_MAX_CHUNKS || idx >= total {
            return 0;
        }
        let start = GECKO_HDR + pad;
        if start > n {
            return 0;
        }
        match self.state.lock().accept(from, msg_id, idx, total, &buf[start..n]) {
            Some(out) if out.len() <= buf.len() => {
                buf[..out.len()].copy_from_slice(&out);
                out.len()
            }
            _ => 0,
        }
    }
}

// ---------------------------------------------------------------- obfs

pub enum Obfs {
    None,
    Salamander(Salamander),
    Gecko(Gecko),
    /// hysteria v1 XPlus (`obfs:` key)
    XPlus(XPlus),
    /// hysteria v1 `wechat-video` with optional XPlus (dummy otherwise)
    WeChat(Option<XPlus>, AtomicU32),
}

impl Obfs {
    fn overhead(&self) -> usize {
        match self {
            Obfs::None => 0,
            Obfs::Salamander(_) | Obfs::Gecko(_) => SALAMANDER_SALT,
            Obfs::XPlus(_) => XPLUS_SALT,
            Obfs::WeChat(x, _) => WECHAT_HDR + if x.is_some() { XPLUS_SALT } else { 0 },
        }
    }
    fn uniform(&self) -> bool {
        !matches!(self, Obfs::Gecko(_))
    }
    fn obfuscate_one(&self, input: &[u8], out: &mut [u8]) -> usize {
        match self {
            Obfs::None => {
                out[..input.len()].copy_from_slice(input);
                input.len()
            }
            Obfs::Salamander(s) => s.obfuscate(input, out),
            Obfs::XPlus(x) => x.obfuscate(input, out),
            Obfs::WeChat(x, sn) => {
                out[0] = 0xa1;
                out[1] = 0x08;
                let n = sn.fetch_add(1, Ordering::Relaxed);
                out[2..6].copy_from_slice(&n.to_be_bytes());
                out[6..13].copy_from_slice(&[0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
                WECHAT_HDR
                    + match x {
                        Some(x) => x.obfuscate(input, &mut out[WECHAT_HDR..]),
                        None => {
                            out[WECHAT_HDR..WECHAT_HDR + input.len()].copy_from_slice(input);
                            input.len()
                        }
                    }
            }
            Obfs::Gecko(_) => unreachable!(),
        }
    }
    /// In place; returns the plaintext length (0 = drop).
    fn deobfuscate_one(&self, buf: &mut [u8], from: SocketAddr) -> usize {
        match self {
            Obfs::None => buf.len(),
            Obfs::Salamander(s) => s.deobfuscate_in_place(buf),
            Obfs::Gecko(g) => {
                let l = buf.len();
                g.read(buf, l, from)
            }
            Obfs::XPlus(x) => x.deobfuscate_in_place(buf),
            Obfs::WeChat(x, _) => {
                if buf.len() <= WECHAT_HDR {
                    return 0;
                }
                let n = buf.len() - WECHAT_HDR;
                buf.copy_within(WECHAT_HDR.., 0);
                match x {
                    Some(x) => x.deobfuscate_in_place(&mut buf[..n]),
                    None => n,
                }
            }
        }
    }
}

// ---------------------------------------------------------------- socket

struct RawSock {
    io: tokio::net::UdpSocket,
    state: UdpSocketState,
}

impl RawSock {
    fn new(sock: tokio::net::UdpSocket, gro: bool) -> io::Result<Arc<RawSock>> {
        let state = UdpSocketState::new((&sock).into())?;
        if !gro {
            disable_gro(&sock);
        }
        Ok(Arc::new(RawSock { io: sock, state }))
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        loop {
            match self.io.poll_recv_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
            if let Ok(res) = self.io.try_io(Interest::READABLE, || self.state.recv((&self.io).into(), bufs, meta)) {
                return Poll::Ready(Ok(res));
            }
        }
    }
}

#[allow(unused_variables)]
fn disable_gro(sock: &tokio::net::UdpSocket) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        use std::os::fd::AsRawFd;
        let off: libc::c_int = 0;
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_UDP,
            libc::UDP_GRO,
            &off as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

/// Port hopping state.
pub struct Hop {
    ip: IpAddr,
    ports: Vec<u16>,
    cur: AtomicU16,
}

impl Hop {
    pub fn new(ip: IpAddr, ports: Vec<u16>, initial: u16) -> Hop {
        Hop { ip, ports, cur: AtomicU16::new(initial) }
    }
    pub fn pick(&self) {
        if self.ports.is_empty() {
            return;
        }
        let p = self.ports[crate::util::rand_below(self.ports.len() as u64) as usize];
        self.cur.store(p, Ordering::Relaxed);
    }
    fn target(&self) -> SocketAddr {
        SocketAddr::new(self.ip, self.cur.load(Ordering::Relaxed))
    }
}

struct Socks {
    cur: Arc<RawSock>,
    prev: Option<Arc<RawSock>>,
}

pub struct ObfsSocket {
    socks: RwLock<Socks>,
    virt: SocketAddr,
    obfs: Obfs,
    hop: Option<Hop>,
    scratch: Mutex<Vec<u8>>,
    recv_waker: Mutex<Option<std::task::Waker>>,
}

impl fmt::Debug for ObfsSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObfsSocket").field("virt", &self.virt).finish()
    }
}

impl ObfsSocket {
    /// `virt` is the server address handed to quinn.
    pub fn new(sock: tokio::net::UdpSocket, virt: SocketAddr, obfs: Obfs, hop: Option<Hop>) -> io::Result<Arc<ObfsSocket>> {
        let gro = obfs.uniform();
        Ok(Arc::new(ObfsSocket {
            socks: RwLock::new(Socks { cur: RawSock::new(sock, gro)?, prev: None }),
            virt,
            obfs,
            hop,
            scratch: Mutex::new(vec![0u8; 1 << 16]),
            recv_waker: Mutex::new(None),
        }))
    }

    pub fn hop(&self) -> Option<&Hop> {
        self.hop.as_ref()
    }

    /// Hysteria v1 hop: rotate to a fresh local socket, keep the old one
    /// readable until the next hop, and pick a new server port.
    pub fn rotate(&self, sock: tokio::net::UdpSocket) -> io::Result<()> {
        let raw = RawSock::new(sock, self.obfs.uniform())?;
        let mut s = self.socks.write();
        let old = std::mem::replace(&mut s.cur, raw);
        s.prev = Some(old);
        drop(s);
        if let Some(h) = &self.hop {
            h.pick();
        }
        // the endpoint driver only waits on the old sockets: wake it so that
        // it registers interest in the new one
        if let Some(w) = self.recv_waker.lock().take() {
            w.wake();
        }
        Ok(())
    }

    fn cur(&self) -> Arc<RawSock> {
        self.socks.read().cur.clone()
    }

    fn dest(&self, d: SocketAddr) -> SocketAddr {
        match &self.hop {
            Some(h) => h.target(),
            None => d,
        }
    }

    fn post_recv(&self, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta], n: usize) {
        for i in 0..n {
            let m = &mut meta[i];
            let from = m.addr;
            m.addr = self.virt;
            if matches!(self.obfs, Obfs::None) {
                continue;
            }
            if let Obfs::Gecko(g) = &self.obfs {
                let k = g.read(&mut bufs[i][..], m.len, from);
                m.len = k;
                m.stride = k;
                continue;
            }
            let buf = &mut bufs[i][..m.len];
            let stride = if m.stride == 0 { m.len } else { m.stride };
            if stride >= m.len || !self.obfs.uniform() {
                let k = self.obfs.deobfuscate_one(buf, from);
                m.len = k;
                m.stride = k;
                continue;
            }
            // GRO batch: deobfuscate each segment and compact
            let mut out = 0usize;
            let mut off = 0usize;
            let mut out_stride = 0usize;
            while off < m.len {
                let end = (off + stride).min(m.len);
                let k = self.obfs.deobfuscate_one(&mut buf[off..end], from);
                if k > 0 {
                    if out_stride == 0 {
                        out_stride = k;
                    }
                    if out != off {
                        buf.copy_within(off..off + k, out);
                    }
                    out += k;
                }
                off = end;
            }
            m.len = out;
            m.stride = if out_stride == 0 { out.max(1) } else { out_stride };
        }
    }
}

struct Poller {
    sock: Arc<ObfsSocket>,
}

impl fmt::Debug for Poller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Poller")
    }
}

impl UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.sock.cur().io.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for ObfsSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller { sock: self })
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        let cur = self.cur();
        let dst = self.dest(t.destination);
        let send = |contents: &[u8], seg: Option<usize>| -> io::Result<()> {
            let tx = Transmit { destination: dst, ecn: t.ecn, contents, segment_size: seg, src_ip: t.src_ip };
            cur.io.try_io(Interest::WRITABLE, || cur.state.send((&cur.io).into(), &tx))
        };
        match &self.obfs {
            Obfs::None => send(t.contents, t.segment_size),
            Obfs::Gecko(g) => {
                let seg = t.segment_size.unwrap_or(t.contents.len()).max(1);
                for d in t.contents.chunks(seg) {
                    g.write(d, |pkt| send(pkt, None))?;
                }
                Ok(())
            }
            o => {
                let ov = o.overhead();
                let seg = t.segment_size.unwrap_or(t.contents.len()).max(1);
                let segs = t.contents.len().div_ceil(seg);
                let mut scratch = self.scratch.lock();
                let need = t.contents.len() + segs * ov;
                if scratch.len() < need {
                    scratch.resize(need, 0);
                }
                let mut w = 0;
                for d in t.contents.chunks(seg) {
                    w += o.obfuscate_one(d, &mut scratch[w..]);
                }
                let out_seg = if segs > 1 { Some(seg + ov) } else { None };
                send(&scratch[..w], out_seg)
            }
        }
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let (cur, prev) = {
            let s = self.socks.read();
            (s.cur.clone(), s.prev.clone())
        };
        if self.hop.is_some() {
            let mut w = self.recv_waker.lock();
            if !w.as_ref().map(|x| x.will_wake(cx.waker())).unwrap_or(false) {
                *w = Some(cx.waker().clone());
            }
        }
        match cur.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(n)) => {
                self.post_recv(bufs, meta, n);
                return Poll::Ready(Ok(n));
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {}
        }
        if let Some(p) = prev {
            if let Poll::Ready(Ok(n)) = p.poll_recv(cx, bufs, meta) {
                self.post_recv(bufs, meta, n);
                return Poll::Ready(Ok(n));
            }
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.cur().io.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        if self.obfs.uniform() {
            self.cur().state.max_gso_segments().min(32)
        } else {
            1
        }
    }

    fn max_receive_segments(&self) -> usize {
        if self.obfs.uniform() {
            self.cur().state.gro_segments()
        } else {
            1
        }
    }

    fn may_fragment(&self) -> bool {
        self.cur().state.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salamander_roundtrip_and_vector() {
        let s = Salamander::new(b"pw");
        let mut out = [0u8; 64];
        let n = s.obfuscate(b"hello world", &mut out);
        assert_eq!(n, 19);
        // key = blake2b-256(pw || salt)
        let mut h = Blake2b256::new();
        h.update(b"pw");
        h.update(&out[..8]);
        let key: [u8; 32] = h.finalize().into();
        for (i, c) in b"hello world".iter().enumerate() {
            assert_eq!(out[8 + i], c ^ key[i]);
        }
        let mut buf = out[..n].to_vec();
        let k = s.deobfuscate_in_place(&mut buf);
        assert_eq!(&buf[..k], b"hello world");
    }

    #[test]
    fn xplus_roundtrip() {
        let x = XPlus::new(b"key");
        let mut out = [0u8; 100];
        let n = x.obfuscate(&[7u8; 50], &mut out);
        assert_eq!(n, 66);
        let mut h = Sha256::new();
        h.update(b"key");
        h.update(&out[..16]);
        let key: [u8; 32] = h.finalize().into();
        assert_eq!(out[16 + 40], 7 ^ key[40 % 32]);
        let mut buf = out[..n].to_vec();
        let k = x.deobfuscate_in_place(&mut buf);
        assert_eq!(&buf[..k], &[7u8; 50]);
        assert_eq!(x.deobfuscate_in_place(&mut [0u8; 16]), 0);
    }

    #[test]
    fn gecko_fragment_reassembly() {
        let g = Gecko::new(b"g", 600, 1000);
        let mut pkt = vec![0xc3u8; 1200];
        pkt[1] = 9;
        let mut wire = Vec::new();
        g.write(&pkt, |p| {
            wire.push(p.to_vec());
            Ok(())
        })
        .unwrap();
        assert!(wire.len() >= 2 && wire.len() <= 8);
        let from: SocketAddr = "1.2.3.4:5".parse().unwrap();
        let mut got = None;
        for w in wire.iter().rev() {
            let mut b = w.clone();
            let l = b.len();
            b.resize(4096, 0);
            let n = g.read(&mut b, l, from);
            if n > 0 {
                got = Some(b[..n].to_vec());
            }
        }
        assert_eq!(got.unwrap(), pkt);
        // short-header packets are plain salamander
        let mut wire2 = Vec::new();
        g.write(&[0x40, 1, 2, 3], |p| {
            wire2.push(p.to_vec());
            Ok(())
        })
        .unwrap();
        assert_eq!(wire2.len(), 1);
        let mut b = wire2[0].clone();
        let l = b.len();
        let n = g.read(&mut b, l, from);
        assert_eq!(&b[..n], &[0x40, 1, 2, 3]);
    }
}
