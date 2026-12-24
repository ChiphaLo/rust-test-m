//! mKCP (mihomo transport/mkcp: config.go, header.go, auth.go, packet.go,
//! segment.go, conn.go), the client connection.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use parking_lot::Mutex;
use rand::{Rng, RngCore};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;

use proxy_core::{OptResult, Opts};

/// `mkcp-opts` (`MKCPOptions`)
#[derive(Clone, Debug, Default)]
pub struct Config {
    pub mtu: u32,
    pub tti: u32,
    pub uplink_capacity: u32,
    pub downlink_capacity: u32,
    pub congestion: bool,
    pub write_buffer: u32,
    pub read_buffer: u32,
    pub seed: String,
    pub header: String,
}

fn nz(v: u32, d: u32) -> u32 {
    if v == 0 {
        d
    } else {
        v
    }
}

impl Config {
    pub fn parse(m: &Opts<'_>) -> OptResult<Config> {
        let u = |k: &str| -> OptResult<u32> { Ok(m.uint(k)?.unwrap_or(0) as u32) };
        Ok(Config {
            mtu: u("mtu")?,
            tti: u("tti")?,
            uplink_capacity: u("uplink-capacity")?,
            downlink_capacity: u("downlink-capacity")?,
            congestion: m.flag("congestion")?,
            write_buffer: u("write-buffer")?,
            read_buffer: u("read-buffer")?,
            seed: m.string("seed")?,
            header: m.string("header")?,
        })
    }
    fn mtu(&self) -> u32 {
        nz(self.mtu, 1350)
    }
    fn tti(&self) -> u32 {
        nz(self.tti, 50)
    }
    fn sending_in_flight_size(&self) -> u32 {
        (nz(self.uplink_capacity, 5) * 1024 * 1024 / self.mtu() / (1000 / self.tti()).max(1)).max(8)
    }
    fn receiving_in_flight_size(&self) -> u32 {
        (nz(self.downlink_capacity, 20) * 1024 * 1024 / self.mtu() / (1000 / self.tti()).max(1)).max(8)
    }
    fn sending_buffer_size(&self) -> u32 {
        nz(self.write_buffer, 2 * 1024 * 1024) / self.mtu()
    }
}

/// The packet obfuscation header (`newPacketHeader`).
enum Header {
    None,
    Srtp { number: u16 },
    Utp { conn_id: u16 },
    Wechat { sn: u32 },
    Dtls { epoch: u16, length: u16, sequence: u32 },
    Wireguard,
}

fn rand16() -> u16 {
    (rand::thread_rng().gen::<u64>() >> 48) as u16
}

impl Header {
    fn new(name: &str) -> Header {
        match name.to_ascii_lowercase().as_str() {
            "srtp" => Header::Srtp { number: rand16() },
            "utp" => Header::Utp { conn_id: rand16() },
            "wechat-video" | "wechat" => Header::Wechat { sn: rand16() as u32 },
            "dtls" => Header::Dtls { epoch: rand16(), length: 17, sequence: 0 },
            "wireguard" => Header::Wireguard,
            _ => Header::None,
        }
    }
    fn size(&self) -> usize {
        match self {
            Header::None => 0,
            Header::Srtp { .. } | Header::Utp { .. } | Header::Wireguard => 4,
            Header::Wechat { .. } | Header::Dtls { .. } => 13,
        }
    }
    fn serialize(&mut self, b: &mut Vec<u8>) {
        match self {
            Header::None => {}
            Header::Srtp { number } => {
                *number = number.wrapping_add(1);
                b.extend_from_slice(&0xb5e8u16.to_be_bytes());
                b.extend_from_slice(&number.to_be_bytes());
            }
            Header::Utp { conn_id } => {
                b.extend_from_slice(&conn_id.to_be_bytes());
                b.extend_from_slice(&[1, 0]);
            }
            Header::Wechat { sn } => {
                *sn = sn.wrapping_add(1);
                b.extend_from_slice(&[0xa1, 0x08]);
                b.extend_from_slice(&sn.to_be_bytes());
                b.extend_from_slice(&[0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
            }
            Header::Dtls { epoch, length, sequence } => {
                b.extend_from_slice(&[23, 254, 253]);
                b.extend_from_slice(&epoch.to_be_bytes());
                b.extend_from_slice(&[0, 0]);
                b.extend_from_slice(&sequence.to_be_bytes());
                *sequence = sequence.wrapping_add(1);
                b.extend_from_slice(&length.to_be_bytes());
                *length += 17;
                if *length > 100 {
                    *length -= 50;
                }
            }
            Header::Wireguard => b.extend_from_slice(&[4, 0, 0, 0]),
        }
    }
}

/// `Config.security()`: AES-128-GCM keyed by SHA-256(seed)[:16], or the
/// FNV-1a "simple authenticator".
enum Security {
    Simple,
    Gcm(LessSafeKey),
}

fn fnv1a(b: &[u8]) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for &c in b {
        h ^= c as u32;
        h = h.wrapping_mul(0x01000193);
    }
    h
}

fn xorfwd(x: &mut [u8]) {
    for i in 4..x.len() {
        x[i] ^= x[i - 4];
    }
}

fn xorbkd(x: &mut [u8]) {
    for i in (4..x.len()).rev() {
        x[i] ^= x[i - 4];
    }
}

impl Security {
    fn new(seed: &str) -> Security {
        if seed.is_empty() {
            return Security::Simple;
        }
        let h = Sha256::digest(seed.as_bytes());
        Security::Gcm(LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM, &h[..16]).unwrap()))
    }
    fn overhead(&self) -> usize {
        match self {
            Security::Simple => 6,
            Security::Gcm(_) => 16,
        }
    }
    /// Appends the sealed `plain` to `out`.
    fn seal(&self, out: &mut Vec<u8>, plain: &[u8]) {
        match self {
            Security::Simple => {
                let st = out.len();
                out.extend_from_slice(&[0, 0, 0, 0]);
                out.extend_from_slice(&(plain.len() as u16).to_be_bytes());
                out.extend_from_slice(plain);
                let h = fnv1a(&out[st + 4..]);
                out[st..st + 4].copy_from_slice(&h.to_be_bytes());
                let len = out.len() - st;
                let extra = (4 - len % 4) % 4;
                out.resize(out.len() + extra, 0);
                xorfwd(&mut out[st..]);
                out.truncate(st + len);
            }
            Security::Gcm(k) => {
                let mut nonce = [0u8; 12];
                rand::thread_rng().fill_bytes(&mut nonce);
                out.extend_from_slice(&nonce);
                let st = out.len();
                out.extend_from_slice(plain);
                let tag = k.seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut out[st..]).unwrap();
                out.extend_from_slice(tag.as_ref());
            }
        }
    }
    /// The plaintext of a received packet body.
    fn open<'a>(&self, b: &'a mut Vec<u8>) -> Option<&'a [u8]> {
        match self {
            Security::Simple => {
                if b.len() <= 6 {
                    return None;
                }
                let len = b.len();
                let extra = (4 - len % 4) % 4;
                b.resize(len + extra, 0);
                xorbkd(b);
                b.truncate(len);
                if fnv1a(&b[4..]) != u32::from_be_bytes([b[0], b[1], b[2], b[3]]) {
                    return None;
                }
                let l = u16::from_be_bytes([b[4], b[5]]) as usize;
                if b.len() - 6 != l {
                    return None;
                }
                Some(&b[6..])
            }
            Security::Gcm(k) => {
                if b.len() <= 12 + 16 {
                    return None;
                }
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&b[..12]);
                k.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut b[12..]).ok().map(|p| &*p)
            }
        }
    }
}

const CMD_ACK: u8 = 0;
const CMD_DATA: u8 = 1;
const CMD_TERMINATE: u8 = 2;
const CMD_PING: u8 = 3;
const OPT_CLOSE: u8 = 1;
const DATA_OVERHEAD: usize = 18;

enum Segment {
    Data { conv: u16, option: u8, timestamp: u32, number: u32, sending_next: u32, payload: Bytes },
    Ack { conv: u16, option: u8, window: u32, receiving_next: u32, timestamp: u32, numbers: Vec<u32> },
    Cmd { conv: u16, cmd: u8, option: u8, sending_next: u32, receiving_next: u32, peer_rto: u32 },
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// `readSegment`
fn read_segment(b: &[u8]) -> Option<(Segment, &[u8])> {
    if b.len() < 4 {
        return None;
    }
    let conv = u16::from_be_bytes([b[0], b[1]]);
    let cmd = b[2];
    let opt = b[3];
    let b = &b[4..];
    match cmd {
        CMD_DATA => {
            if b.len() < 14 {
                return None;
            }
            let l = u16::from_be_bytes([b[12], b[13]]) as usize;
            if b.len() < 14 + l {
                return None;
            }
            Some((
                Segment::Data {
                    conv,
                    option: opt,
                    timestamp: be32(b),
                    number: be32(&b[4..]),
                    sending_next: be32(&b[8..]),
                    payload: Bytes::copy_from_slice(&b[14..14 + l]),
                },
                &b[14 + l..],
            ))
        }
        CMD_ACK => {
            if b.len() < 13 {
                return None;
            }
            let count = b[12] as usize;
            if b.len() < 13 + count * 4 {
                return None;
            }
            let numbers = (0..count).map(|i| be32(&b[13 + i * 4..])).collect();
            Some((
                Segment::Ack { conv, option: opt, window: be32(b), receiving_next: be32(&b[4..]), timestamp: be32(&b[8..]), numbers },
                &b[13 + count * 4..],
            ))
        }
        _ => {
            if b.len() < 12 {
                return None;
            }
            Some((
                Segment::Cmd { conv, cmd, option: opt, sending_next: be32(b), receiving_next: be32(&b[4..]), peer_rto: be32(&b[8..]) },
                &b[12..],
            ))
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Active,
    ReadyToClose,
    PeerClosed,
    Terminating,
    PeerTerminating,
    Terminated,
}

struct DataSeg {
    number: u32,
    payload: Bytes,
    timeout: u32,
    transmit: u32,
}

struct AckItem {
    number: u32,
    timestamp: u32,
    next_flush: u32,
}

struct St {
    cfg: Config,
    conv: u16,
    created: Instant,
    mss: usize,
    rto: u32,
    rtt_var: u32,
    srtt: u32,
    min_rtt: u32,
    rto_updated: u32,
    state: State,
    state_begin: u32,
    last_incoming: u32,
    last_ping: u32,
    read_buf: BytesMut,
    recv_cache: HashMap<u32, Bytes>,
    recv_next: u32,
    ack_list: Vec<AckItem>,
    ack_dirty: bool,
    send_window: Vec<DataSeg>,
    send_next: u32,
    first_unacked: u32,
    remote_recv_win: u32,
    total_in_flight: u32,
    control_window: u32,
    first_unacked_updated: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    // packet writer
    header: Header,
    security: Security,
    terminated: bool,
}

/// A segment to serialize: data segments are referenced by window index.
enum Out {
    Data(usize, u8, u32, u32),
    Ack(u8, u32, u32, u32, Vec<u32>),
    Cmd(u8, u8, u32, u32, u32),
}

impl St {
    fn elapsed(&self) -> u32 {
        self.created.elapsed().as_millis() as u32
    }
    fn signal_read(&mut self) {
        if let Some(w) = self.read_waker.take() {
            w.wake();
        }
    }
    fn signal_write(&mut self) {
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
    }
    fn set_state(&mut self, s: State) {
        if self.state == s {
            return;
        }
        self.state = s;
        self.state_begin = self.elapsed();
        match s {
            State::ReadyToClose => {
                self.signal_read();
                self.signal_write();
            }
            State::PeerClosed => {
                self.send_window.clear();
                self.signal_write();
            }
            State::Terminating | State::PeerTerminating | State::Terminated => {
                self.send_window.clear();
                self.signal_read();
                self.signal_write();
            }
            State::Active => {}
        }
    }
    fn handle_option(&mut self, opt: u8) {
        if opt & OPT_CLOSE == OPT_CLOSE {
            match self.state {
                State::ReadyToClose => self.set_state(State::Terminating),
                State::Active => self.set_state(State::PeerClosed),
                _ => {}
            }
        }
    }
    fn deliver(&mut self) {
        let mut delivered = false;
        while let Some(p) = self.recv_cache.remove(&self.recv_next) {
            self.recv_next = self.recv_next.wrapping_add(1);
            self.read_buf.extend_from_slice(&p);
            delivered = true;
        }
        if delivered {
            self.signal_read();
        }
    }
    fn process_sending_next(&mut self, next: u32) {
        if !self.ack_list.is_empty() {
            let before = self.ack_list.len();
            self.ack_list.retain(|a| a.number >= next);
            if self.ack_list.len() != before {
                self.ack_dirty = true;
            }
        }
    }
    fn process_receiving_next(&mut self, next: u32) {
        let before = self.send_window.len();
        self.send_window.retain(|s| s.number >= next);
        let changed = self.send_window.len() != before;
        self.find_first_unacked();
        if changed {
            self.signal_write();
        }
    }
    fn process_ack(&mut self, number: u32) -> bool {
        if number.wrapping_sub(self.first_unacked) > 0x7fffffff || number.wrapping_sub(self.send_next) < 0x7fffffff {
            return false;
        }
        if let Some(i) = self.send_window.iter().position(|s| s.number == number) {
            if self.total_in_flight > 0 {
                self.total_in_flight -= 1;
            }
            self.send_window.remove(i);
            self.find_first_unacked();
            self.signal_write();
            return true;
        }
        false
    }
    fn handle_fast_ack(&mut self, number: u32) {
        if self.send_window.is_empty() {
            return;
        }
        let reduction = self.rto / 3;
        if reduction == 0 {
            return;
        }
        for s in self.send_window.iter_mut() {
            if number == s.number || number.wrapping_sub(s.number) > 0x7fffffff {
                return;
            }
            if s.transmit > 0 && s.timeout > reduction {
                s.timeout -= reduction;
            }
        }
    }
    fn find_first_unacked(&mut self) {
        let first = self.first_unacked;
        self.first_unacked = match self.send_window.first() {
            Some(s) => s.number,
            None => self.send_next,
        };
        if first != self.first_unacked {
            self.first_unacked_updated = true;
        }
    }
    fn update_rtt(&mut self, rtt: u32, current: u32) {
        if rtt > 0x7fffffff {
            return;
        }
        if self.srtt == 0 {
            self.srtt = rtt;
            self.rtt_var = rtt / 2;
        } else {
            let delta = if self.srtt > rtt { self.srtt - rtt } else { rtt.wrapping_sub(self.srtt) };
            self.rtt_var = (3 * self.rtt_var + delta) / 4;
            self.srtt = (7 * self.srtt + rtt) / 8;
            if self.srtt < self.min_rtt {
                self.srtt = self.min_rtt;
            }
        }
        let mut rto = if self.min_rtt < 4 * self.rtt_var { self.srtt + 4 * self.rtt_var } else { self.srtt + self.rtt_var };
        if rto > 10000 {
            rto = 10000;
        }
        self.rto = rto * 5 / 4;
        self.rto_updated = current;
    }
    fn update_peer_rto(&mut self, rto: u32, current: u32) {
        if rto == 0 || current.wrapping_sub(self.rto_updated) < 3000 {
            return;
        }
        self.rto_updated = current;
        self.rto = rto;
    }
    fn on_packet_loss(&mut self, rate: u32) {
        if self.rto == 0 {
            return;
        }
        if rate >= 15 {
            self.control_window = 3 * self.control_window / 4;
        } else if rate <= 5 {
            self.control_window += self.control_window / 4;
        }
        if self.control_window < 16 {
            self.control_window = 16;
        }
        let max = 2 * self.cfg.sending_in_flight_size();
        if self.control_window > max {
            self.control_window = max;
        }
    }

    /// `Input`; returns (wake flush, terminate)
    fn input(&mut self, segs: Vec<Segment>) -> (bool, bool) {
        let mut wake = false;
        let mut terminate = false;
        if segs.is_empty() || self.state == State::Terminated {
            return (false, false);
        }
        let current = self.elapsed();
        self.last_incoming = current;
        for seg in segs {
            match seg {
                Segment::Data { conv, option, timestamp, number, sending_next, payload } => {
                    if conv != self.conv {
                        break;
                    }
                    self.handle_option(option);
                    self.process_sending_next(sending_next);
                    let idx = number.wrapping_sub(self.recv_next);
                    if idx < self.cfg.receiving_in_flight_size() {
                        self.ack_list.push(AckItem { number, timestamp, next_flush: 0 });
                        self.ack_dirty = true;
                        self.recv_cache.entry(number).or_insert(payload);
                    }
                    self.deliver();
                    wake = true;
                }
                Segment::Ack { conv, option, window, receiving_next, timestamp, numbers } => {
                    if conv != self.conv {
                        break;
                    }
                    self.handle_option(option);
                    if window > self.remote_recv_win {
                        self.remote_recv_win = window;
                    }
                    self.process_receiving_next(receiving_next);
                    if numbers.is_empty() {
                        continue;
                    }
                    let mut maxack = 0u32;
                    let mut maxack_removed = false;
                    for n in numbers {
                        let removed = self.process_ack(n);
                        if maxack < n {
                            maxack = n;
                            maxack_removed = removed;
                        }
                    }
                    if maxack_removed {
                        self.handle_fast_ack(maxack);
                        if current.wrapping_sub(timestamp) < 10000 {
                            self.update_rtt(current.wrapping_sub(timestamp), current);
                        }
                    }
                    wake = true;
                }
                Segment::Cmd { conv, cmd, option, sending_next, receiving_next, peer_rto } => {
                    if conv != self.conv {
                        break;
                    }
                    self.handle_option(option);
                    if cmd == CMD_TERMINATE {
                        match self.state {
                            State::Active | State::PeerClosed => self.set_state(State::PeerTerminating),
                            State::ReadyToClose => self.set_state(State::Terminating),
                            State::Terminating => {
                                self.set_state(State::Terminated);
                                terminate = true;
                            }
                            _ => {}
                        }
                    }
                    self.process_receiving_next(receiving_next);
                    self.process_sending_next(sending_next);
                    self.update_peer_rto(peer_rto, current);
                    if option == OPT_CLOSE || cmd == CMD_TERMINATE {
                        self.signal_read();
                        self.signal_write();
                    }
                }
            }
        }
        (wake, terminate)
    }

    fn ping(&mut self, cmd: u8, current: u32) -> Out {
        let opt = if self.state == State::ReadyToClose { OPT_CLOSE } else { 0 };
        self.last_ping = current;
        Out::Cmd(cmd, opt, self.first_unacked, self.recv_next, self.rto)
    }

    fn new_ack(&self) -> (u8, u32, u32, u32, Vec<u32>) {
        let opt = if self.state == State::ReadyToClose { OPT_CLOSE } else { 0 };
        (opt, self.recv_next.wrapping_add(self.cfg.receiving_in_flight_size()), self.recv_next, 0, Vec::new())
    }

    fn flush_acks(&mut self, current: u32, out: &mut Vec<Out>) {
        if self.ack_list.is_empty() {
            return;
        }
        let mut candidates: Vec<u32> = Vec::with_capacity(128);
        let mut ack = self.new_ack();
        let timeout = (self.rto / 2).max(20);
        let mut full: Vec<(u8, u32, u32, u32, Vec<u32>)> = Vec::new();
        for i in 0..self.ack_list.len() {
            let item = &mut self.ack_list[i];
            if item.next_flush > current {
                if candidates.len() < 128 {
                    candidates.push(item.number);
                }
                continue;
            }
            ack.4.push(item.number);
            if item.timestamp.wrapping_sub(ack.3) < 0x7fffffff {
                ack.3 = item.timestamp;
            }
            item.next_flush = current.wrapping_add(timeout);
            if ack.4.len() == 128 {
                full.push(std::mem::replace(&mut ack, self.new_ack()));
                self.ack_dirty = false;
            }
        }
        for a in full {
            out.push(Out::Ack(a.0, a.1, a.2, a.3, a.4));
        }
        if self.ack_dirty || !ack.4.is_empty() {
            for n in candidates {
                if ack.4.len() == 128 {
                    break;
                }
                ack.4.push(n);
            }
            out.push(Out::Ack(ack.0, ack.1, ack.2, ack.3, ack.4));
            self.ack_dirty = false;
        }
    }

    fn flush_send(&mut self, current: u32, out: &mut Vec<Out>) {
        if self.send_window.is_empty() {
            if self.first_unacked_updated {
                self.first_unacked_updated = false;
                let p = self.ping(CMD_PING, current);
                out.push(p);
            }
            return;
        }
        let mut cwnd = self.cfg.sending_in_flight_size();
        let remote = self.remote_recv_win.wrapping_sub(self.first_unacked);
        if cwnd > remote {
            cwnd = remote;
        }
        if self.cfg.congestion && cwnd > self.control_window {
            cwnd = self.control_window;
        }
        let cwnd = cwnd.wrapping_mul(20);
        let mut lost = 0u32;
        let mut in_flight = 0u32;
        let opt = if self.state == State::ReadyToClose { OPT_CLOSE } else { 0 };
        let timeout = self.rto.max(self.cfg.tti());
        let first = self.first_unacked;
        for i in 0..self.send_window.len() {
            let s = &mut self.send_window[i];
            if current.wrapping_sub(s.timeout) >= 0x7fffffff {
                continue;
            }
            if s.transmit == 0 {
                self.total_in_flight += 1;
            } else {
                lost += 1;
            }
            s.transmit += 1;
            s.timeout = current.wrapping_add(timeout);
            out.push(Out::Data(i, opt, current, first));
            in_flight += 1;
            if in_flight >= cwnd {
                break;
            }
        }
        if self.cfg.congestion && in_flight > 0 && self.total_in_flight != 0 {
            let rate = lost * 100 / self.total_in_flight;
            self.on_packet_loss(rate);
        }
        self.first_unacked_updated = false;
    }

    /// `flush`: the packets to send and whether to terminate.
    fn flush(&mut self) -> (Vec<Vec<u8>>, bool) {
        let mut segs = Vec::new();
        let current = self.elapsed();
        if self.state == State::Terminated {
            return (Vec::new(), false);
        }
        if self.state == State::Active && current.wrapping_sub(self.last_incoming) >= 30000 {
            self.set_state(State::ReadyToClose);
        }
        if self.state == State::ReadyToClose && self.send_window.is_empty() {
            self.set_state(State::Terminating);
        }
        if self.state == State::Terminating {
            let p = self.ping(CMD_TERMINATE, current);
            segs.push(p);
            let mut term = false;
            if current.wrapping_sub(self.state_begin) > 8000 {
                self.set_state(State::Terminated);
                term = true;
            }
            return (self.serialize(segs), term);
        }
        if self.state == State::PeerTerminating && current.wrapping_sub(self.state_begin) > 4000 {
            self.set_state(State::Terminating);
        }
        if self.state == State::ReadyToClose && current.wrapping_sub(self.state_begin) > 15000 {
            self.set_state(State::Terminating);
        }
        self.flush_acks(current, &mut segs);
        self.flush_send(current, &mut segs);
        if current.wrapping_sub(self.last_ping) >= 3000 {
            let p = self.ping(CMD_PING, current);
            segs.push(p);
        }
        let term = self.state == State::Terminated;
        (self.serialize(segs), term)
    }

    /// `packetWriter.writeSegment` for each segment.
    fn serialize(&mut self, segs: Vec<Out>) -> Vec<Vec<u8>> {
        let mut pkts = Vec::with_capacity(segs.len());
        let mut payload = Vec::with_capacity(self.cfg.mtu() as usize);
        for s in segs {
            payload.clear();
            payload.extend_from_slice(&self.conv.to_be_bytes());
            match s {
                Out::Data(i, opt, ts, sn) => {
                    let d = &self.send_window[i];
                    payload.extend_from_slice(&[CMD_DATA, opt]);
                    payload.extend_from_slice(&ts.to_be_bytes());
                    payload.extend_from_slice(&d.number.to_be_bytes());
                    payload.extend_from_slice(&sn.to_be_bytes());
                    payload.extend_from_slice(&(d.payload.len() as u16).to_be_bytes());
                    payload.extend_from_slice(&d.payload);
                }
                Out::Ack(opt, win, rn, ts, nums) => {
                    payload.extend_from_slice(&[CMD_ACK, opt]);
                    payload.extend_from_slice(&win.to_be_bytes());
                    payload.extend_from_slice(&rn.to_be_bytes());
                    payload.extend_from_slice(&ts.to_be_bytes());
                    payload.push(nums.len() as u8);
                    for n in nums {
                        payload.extend_from_slice(&n.to_be_bytes());
                    }
                }
                Out::Cmd(cmd, opt, sn, rn, rto) => {
                    payload.extend_from_slice(&[cmd, opt]);
                    payload.extend_from_slice(&sn.to_be_bytes());
                    payload.extend_from_slice(&rn.to_be_bytes());
                    payload.extend_from_slice(&rto.to_be_bytes());
                }
            }
            let mut out = Vec::with_capacity(self.header.size() + payload.len() + 32);
            self.header.serialize(&mut out);
            self.security.seal(&mut out, &payload);
            pkts.push(out);
        }
        pkts
    }
}

/// What carries the mKCP packets: a connected UDP socket, or mekya's
/// HTTP polling session.
#[async_trait::async_trait]
pub trait PacketLink: Send + Sync + 'static {
    async fn send(&self, p: &[u8]) -> io::Result<()>;
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize>;
}

#[async_trait::async_trait]
impl PacketLink for UdpSocket {
    async fn send(&self, p: &[u8]) -> io::Result<()> {
        UdpSocket::send(self, p).await.map(|_| ())
    }
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        UdpSocket::recv(self, buf).await
    }
}

struct Shared {
    st: Mutex<St>,
    flush: tokio::sync::Notify,
    sock: Arc<dyn PacketLink>,
    done: tokio::sync::Notify,
}

impl Shared {
    fn terminate(&self) {
        let mut s = self.st.lock();
        if s.terminated {
            return;
        }
        s.terminated = true;
        s.set_state(State::Terminated);
        drop(s);
        self.done.notify_waiters();
        self.done.notify_one();
    }
}

static GLOBAL_CONV: std::sync::OnceLock<AtomicU32> = std::sync::OnceLock::new();

/// An mKCP connection over a connected UDP socket (`mkcp.Dial`).
pub struct KcpConn {
    sh: Arc<Shared>,
}

async fn send_all(sock: &Arc<dyn PacketLink>, pkts: Vec<Vec<u8>>) {
    for p in pkts {
        for _ in 0..5 {
            if sock.send(&p).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

pub fn dial(sock: Arc<dyn PacketLink>, cfg: &Config) -> KcpConn {
    let conv = GLOBAL_CONV.get_or_init(|| AtomicU32::new(rand16() as u32)).fetch_add(1, Ordering::Relaxed).wrapping_add(1) as u16;
    let security = Security::new(&cfg.seed);
    let header = Header::new(&cfg.header);
    // `packetWriter.overhead()` counts the AEAD overhead (not the nonce)
    let w_over = header.size() + security.overhead();
    let mss = (cfg.mtu() as i64 - w_over as i64 - DATA_OVERHEAD as i64).max(576) as usize;
    let st = St {
        cfg: cfg.clone(),
        conv,
        created: Instant::now(),
        mss,
        rto: 100,
        rtt_var: 0,
        srtt: 0,
        min_rtt: cfg.tti(),
        rto_updated: 0,
        state: State::Active,
        state_begin: 0,
        last_incoming: 0,
        last_ping: 0,
        read_buf: BytesMut::new(),
        recv_cache: HashMap::new(),
        recv_next: 0,
        ack_list: Vec::new(),
        ack_dirty: false,
        send_window: Vec::new(),
        send_next: 0,
        first_unacked: 0,
        remote_recv_win: 32,
        total_in_flight: 0,
        control_window: cfg.sending_in_flight_size(),
        first_unacked_updated: false,
        read_waker: None,
        write_waker: None,
        header,
        security,
        terminated: false,
    };
    let sh = Arc::new(Shared { st: Mutex::new(st), flush: tokio::sync::Notify::new(), sock: sock.clone(), done: tokio::sync::Notify::new() });
    // reader
    let (sh2, rsock) = (sh.clone(), sock.clone());
    let rh_cfg_hdr = Header::new(&cfg.header).size();
    let rsec = Security::new(&cfg.seed);
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match rsock.recv(&mut buf).await {
                Ok(n) => n,
                Err(_) => return,
            };
            if n <= rh_cfg_hdr {
                continue;
            }
            let mut body = buf[rh_cfg_hdr..n].to_vec();
            let Some(plain) = rsec.open(&mut body) else { continue };
            let mut segs = Vec::new();
            let mut b = plain;
            while !b.is_empty() {
                match read_segment(b) {
                    Some((s, rest)) => {
                        segs.push(s);
                        b = rest;
                    }
                    None => break,
                }
            }
            let (wake, term) = sh2.st.lock().input(segs);
            if wake {
                sh2.flush.notify_one();
            }
            if term {
                sh2.terminate();
                return;
            }
        }
    });
    // flusher
    let sh3 = sh.clone();
    let tti = cfg.tti() as u64;
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(tti));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = sh3.flush.notified() => {}
                _ = sh3.done.notified() => break,
            }
            if sh3.st.lock().terminated {
                break;
            }
            let (pkts, term) = sh3.st.lock().flush();
            send_all(&sh3.sock, pkts).await;
            if term {
                sh3.terminate();
                break;
            }
        }
        reader.abort();
    });
    KcpConn { sh }
}

impl Drop for KcpConn {
    /// `Conn.Close`
    fn drop(&mut self) {
        let mut s = self.sh.st.lock();
        let terminate = match s.state {
            State::Active => {
                s.set_state(State::ReadyToClose);
                false
            }
            State::PeerClosed => {
                s.set_state(State::Terminating);
                false
            }
            State::PeerTerminating => {
                s.set_state(State::Terminated);
                true
            }
            _ => false,
        };
        drop(s);
        self.sh.flush.notify_one();
        if terminate {
            self.sh.terminate();
        }
    }
}

impl AsyncRead for KcpConn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut s = self.sh.st.lock();
        if !s.read_buf.is_empty() {
            let n = s.read_buf.len().min(buf.remaining());
            buf.put_slice(&s.read_buf[..n]);
            s.read_buf.advance(n);
            drop(s);
            self.sh.flush.notify_one();
            return Poll::Ready(Ok(()));
        }
        if matches!(s.state, State::ReadyToClose | State::Terminating | State::Terminated) {
            return Poll::Ready(Ok(()));
        }
        s.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for KcpConn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut s = self.sh.st.lock();
        let mut written = 0;
        while written < buf.len() {
            if s.state != State::Active {
                if written > 0 {
                    break;
                }
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "io: read/write on closed pipe")));
            }
            if s.send_window.len() as u32 > s.cfg.sending_buffer_size() {
                break;
            }
            let end = (written + s.mss).min(buf.len());
            let number = s.send_next;
            s.send_next = s.send_next.wrapping_add(1);
            s.send_window.push(DataSeg { number, payload: Bytes::copy_from_slice(&buf[written..end]), timeout: 0, transmit: 0 });
            written = end;
        }
        if written == 0 {
            s.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        drop(s);
        self.sh.flush.notify_one();
        Poll::Ready(Ok(written))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_auth_roundtrip() {
        let s = Security::Simple;
        for n in [0usize, 1, 5, 6, 7, 100, 1350] {
            let plain: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let mut out = Vec::new();
            s.seal(&mut out, &plain);
            assert_eq!(out.len(), n + 6);
            if n == 0 {
                continue;
            }
            assert_eq!(s.open(&mut out).unwrap(), &plain[..]);
        }
        let g = Security::new("seed");
        let mut out = Vec::new();
        g.seal(&mut out, b"hello");
        assert_eq!(g.open(&mut out).unwrap(), b"hello");
    }

    #[test]
    fn config_sizes() {
        let c = Config::default();
        assert_eq!(c.sending_in_flight_size(), 5 * 1024 * 1024 / 1350 / 20);
        assert_eq!(c.receiving_in_flight_size(), 20 * 1024 * 1024 / 1350 / 20);
        assert_eq!(c.sending_buffer_size(), 2 * 1024 * 1024 / 1350);
    }
}
