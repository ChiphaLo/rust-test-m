//! kcptun plugin (mihomo `transport/kcptun`): kcp-go sessions (block crypt,
//! Reed-Solomon FEC, KCP ARQ) carrying snappy-compressed smux, one smux
//! stream per Shadowsocks connection.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use proxy_core::dialer::{self, DialOpts};
use proxy_core::outbound::BoxStream;
use proxy_core::{OptResult, Opts};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Notify};

use crate::mux::{smux_header, SMUX_FIN, SMUX_NOP, SMUX_PSH, SMUX_SYN, SMUX_UPD};

// ------------------------------------------------------------- config

#[derive(Clone, Debug, Default)]
pub struct Config {
    pub key: String,
    pub crypt: String,
    pub mode: String,
    pub conn: i64,
    pub auto_expire: i64,
    pub scavenge_ttl: i64,
    pub mtu: i64,
    pub rate_limit: i64,
    pub snd_wnd: i64,
    pub rcv_wnd: i64,
    pub data_shard: i64,
    pub parity_shard: i64,
    pub dscp: i64,
    pub no_comp: bool,
    pub ack_nodelay: bool,
    pub no_delay: i64,
    pub interval: i64,
    pub resend: i64,
    pub no_congestion: i64,
    pub sock_buf: i64,
    pub smux_ver: i64,
    pub smux_buf: i64,
    pub frame_size: i64,
    pub stream_buf: i64,
    pub keep_alive: i64,
}

impl Config {
    pub fn from_opts(o: &Opts<'_>) -> OptResult<Config> {
        let mut c = Config {
            key: o.string("key")?,
            crypt: o.string("crypt")?,
            mode: o.string("mode")?,
            conn: o.int_or("conn", 0)?,
            auto_expire: o.int_or("autoexpire", 0)?,
            scavenge_ttl: o.int_or("scavengettl", 0)?,
            mtu: o.int_or("mtu", 0)?,
            rate_limit: o.int_or("ratelimit", 0)?,
            snd_wnd: o.int_or("sndwnd", 0)?,
            rcv_wnd: o.int_or("rcvwnd", 0)?,
            data_shard: o.int_or("datashard", 0)?,
            parity_shard: o.int_or("parityshard", 0)?,
            dscp: o.int_or("dscp", 0)?,
            no_comp: o.flag("nocomp")?,
            ack_nodelay: o.flag("acknodelay")?,
            no_delay: o.int_or("nodelay", 0)?,
            interval: o.int_or("interval", 0)?,
            resend: o.int_or("resend", 0)?,
            no_congestion: o.int_or("nc", 0)?,
            sock_buf: o.int_or("sockbuf", 0)?,
            smux_ver: o.int_or("smuxver", 0)?,
            smux_buf: o.int_or("smuxbuf", 0)?,
            frame_size: o.int_or("framesize", 0)?,
            stream_buf: o.int_or("streambuf", 0)?,
            keep_alive: o.int_or("keepalive", 0)?,
        };
        c.fill_defaults();
        Ok(c)
    }

    /// `Config.FillDefaults`.
    pub fn fill_defaults(&mut self) {
        macro_rules! def {
            ($f:ident, $v:expr) => {
                if self.$f == 0 {
                    self.$f = $v;
                }
            };
        }
        if self.key.is_empty() {
            self.key = "it's a secrect".into();
        }
        if self.crypt.is_empty() {
            self.crypt = "aes".into();
        }
        if self.mode.is_empty() {
            self.mode = "fast".into();
        }
        def!(conn, 1);
        def!(scavenge_ttl, 600);
        def!(mtu, 1350);
        def!(snd_wnd, 128);
        def!(rcv_wnd, 512);
        def!(data_shard, 10);
        def!(parity_shard, 3);
        def!(interval, 50);
        def!(sock_buf, 4194304);
        def!(smux_ver, 1);
        def!(smux_buf, 4194304);
        def!(frame_size, 8192);
        def!(stream_buf, 2097152);
        def!(keep_alive, 10);
        let m = match self.mode.as_str() {
            "normal" => Some((0, 40, 2, 1)),
            "fast" => Some((0, 30, 2, 1)),
            "fast2" => Some((1, 20, 2, 1)),
            "fast3" => Some((1, 10, 2, 1)),
            _ => None,
        };
        if let Some((a, b, c, d)) = m {
            self.no_delay = a;
            self.interval = b;
            self.resend = c;
            self.no_congestion = d;
        }
        if self.smux_ver > 2 {
            log::warn!("unsupported smux version: {}", self.smux_ver);
            self.smux_ver = 2;
        }
    }
}

// --------------------------------------------------------- block crypt

const INITIAL_VECTOR: [u8; 16] = [167, 115, 79, 156, 18, 172, 27, 1, 164, 21, 242, 193, 252, 120, 230, 107];
const NONCE_SIZE: usize = 16;
const CRYPT_HEADER: usize = NONCE_SIZE + 4;
const MTU_LIMIT: usize = 1500;

/// A 64/128-bit block cipher used in kcp-go's fixed-IV CFB mode.
enum Block {
    Aes128(aes::Aes128),
    Aes192(aes::Aes192),
    Aes256(aes::Aes256),
    Blowfish(Box<blowfish::Blowfish>),
    Twofish(Box<twofish::Twofish>),
    Cast5(Box<cast5::Cast5>),
    Tdes(Box<des::TdesEde3>),
    Tea([u32; 4]),
    Xtea([u32; 4]),
}

impl Block {
    fn size(&self) -> usize {
        match self {
            Block::Aes128(_) | Block::Aes192(_) | Block::Aes256(_) | Block::Twofish(_) => 16,
            _ => 8,
        }
    }
    fn encrypt(&self, b: &mut [u8]) {
        use aes::cipher::generic_array::GenericArray;
        use aes::cipher::BlockEncrypt;
        match self {
            Block::Aes128(c) => c.encrypt_block(GenericArray::from_mut_slice(b)),
            Block::Aes192(c) => c.encrypt_block(GenericArray::from_mut_slice(b)),
            Block::Aes256(c) => c.encrypt_block(GenericArray::from_mut_slice(b)),
            Block::Twofish(c) => c.encrypt_block(GenericArray::from_mut_slice(b)),
            Block::Blowfish(c) => c.encrypt_block(GenericArray::from_mut_slice(b)),
            Block::Cast5(c) => c.encrypt_block(GenericArray::from_mut_slice(b)),
            Block::Tdes(c) => c.encrypt_block(GenericArray::from_mut_slice(b)),
            Block::Tea(k) => {
                // x/crypto/tea with 16 rounds (8 cycles)
                let mut v0 = u32::from_be_bytes(b[0..4].try_into().unwrap());
                let mut v1 = u32::from_be_bytes(b[4..8].try_into().unwrap());
                let mut sum: u32 = 0;
                for _ in 0..8 {
                    sum = sum.wrapping_add(0x9E3779B9);
                    v0 = v0.wrapping_add((v1 << 4).wrapping_add(k[0]) ^ v1.wrapping_add(sum) ^ (v1 >> 5).wrapping_add(k[1]));
                    v1 = v1.wrapping_add((v0 << 4).wrapping_add(k[2]) ^ v0.wrapping_add(sum) ^ (v0 >> 5).wrapping_add(k[3]));
                }
                b[0..4].copy_from_slice(&v0.to_be_bytes());
                b[4..8].copy_from_slice(&v1.to_be_bytes());
            }
            Block::Xtea(k) => {
                let mut v0 = u32::from_be_bytes(b[0..4].try_into().unwrap());
                let mut v1 = u32::from_be_bytes(b[4..8].try_into().unwrap());
                let mut sum: u32 = 0;
                for _ in 0..32 {
                    v0 = v0.wrapping_add((((v1 << 4) ^ (v1 >> 5)).wrapping_add(v1)) ^ sum.wrapping_add(k[(sum & 3) as usize]));
                    sum = sum.wrapping_add(0x9E3779B9);
                    v1 = v1.wrapping_add((((v0 << 4) ^ (v0 >> 5)).wrapping_add(v0)) ^ sum.wrapping_add(k[((sum >> 11) & 3) as usize]));
                }
                b[0..4].copy_from_slice(&v0.to_be_bytes());
                b[4..8].copy_from_slice(&v1.to_be_bytes());
            }
        }
    }

    fn cfb_encrypt(&self, data: &mut [u8]) {
        let bs = self.size();
        let mut tbl = [0u8; 16];
        tbl[..bs].copy_from_slice(&INITIAL_VECTOR[..bs]);
        self.encrypt(&mut tbl[..bs]);
        for chunk in data.chunks_mut(bs) {
            for (d, k) in chunk.iter_mut().zip(tbl.iter()) {
                *d ^= k;
            }
            if chunk.len() == bs {
                tbl[..bs].copy_from_slice(chunk);
                self.encrypt(&mut tbl[..bs]);
            }
        }
    }

    fn cfb_decrypt(&self, data: &mut [u8]) {
        let bs = self.size();
        let mut tbl = [0u8; 16];
        tbl[..bs].copy_from_slice(&INITIAL_VECTOR[..bs]);
        self.encrypt(&mut tbl[..bs]);
        for chunk in data.chunks_mut(bs) {
            let full = chunk.len() == bs;
            let mut next = [0u8; 16];
            if full {
                next[..bs].copy_from_slice(chunk);
            }
            for (d, k) in chunk.iter_mut().zip(tbl.iter()) {
                *d ^= k;
            }
            if full {
                tbl = next;
                self.encrypt(&mut tbl[..bs]);
            }
        }
    }
}

enum Crypt {
    /// `crypt: null`: no crypt header at all
    Null,
    None,
    Xor(Vec<u8>),
    Salsa20([u8; 32]),
    Cfb(Block),
    AesGcm(Box<crate::crypto::Aead>),
}

impl Crypt {
    /// `Config.NewBlock`.
    fn new(cfg: &Config) -> Crypt {
        use aes::cipher::KeyInit;
        let mut pass = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha1::Sha1>(cfg.key.as_bytes(), b"kcp-go", 4096, &mut pass);
        let words = |k: &[u8]| -> [u32; 4] { std::array::from_fn(|i| u32::from_be_bytes(k[4 * i..4 * i + 4].try_into().unwrap())) };
        match cfg.crypt.as_str() {
            "null" => Crypt::Null,
            "tea" => Crypt::Cfb(Block::Tea(words(&pass[..16]))),
            "xor" => {
                let mut t = vec![0u8; MTU_LIMIT];
                pbkdf2::pbkdf2_hmac::<sha1::Sha1>(&pass, b"sH3CIVoF#rWLtJo6", 32, &mut t);
                Crypt::Xor(t)
            }
            "none" => Crypt::None,
            "aes-128" => Crypt::Cfb(Block::Aes128(aes::Aes128::new((&pass[..16]).into()))),
            "aes-192" => Crypt::Cfb(Block::Aes192(aes::Aes192::new((&pass[..24]).into()))),
            "blowfish" => Crypt::Cfb(Block::Blowfish(Box::new(blowfish::Blowfish::new_from_slice(&pass).unwrap()))),
            "twofish" => Crypt::Cfb(Block::Twofish(Box::new(twofish::Twofish::new_from_slice(&pass).unwrap()))),
            "cast5" => Crypt::Cfb(Block::Cast5(Box::new(cast5::Cast5::new_from_slice(&pass[..16]).unwrap()))),
            "3des" => Crypt::Cfb(Block::Tdes(Box::new(des::TdesEde3::new_from_slice(&pass[..24]).unwrap()))),
            "xtea" => Crypt::Cfb(Block::Xtea(words(&pass[..16]))),
            "salsa20" => Crypt::Salsa20(pass),
            "aes-128-gcm" => Crypt::AesGcm(Box::new(
                crate::crypto::Aead::new(crate::crypto::AeadKind::Aes128Gcm, &pass[..16]).unwrap(),
            )),
            _ => Crypt::Cfb(Block::Aes256(aes::Aes256::new((&pass[..]).into()))),
        }
    }

    /// bytes reserved in front of the FEC header
    fn header_size(&self) -> usize {
        match self {
            Crypt::Null => 0,
            Crypt::AesGcm(_) => 12,
            _ => CRYPT_HEADER,
        }
    }

    fn xor_payload(&self, pkt: &mut [u8]) {
        use salsa20::cipher::{KeyIvInit, StreamCipher};
        match self {
            Crypt::Xor(t) => {
                for (b, k) in pkt.iter_mut().zip(t.iter()) {
                    *b ^= k;
                }
            }
            Crypt::Salsa20(key) => {
                let nonce: [u8; 8] = pkt[..8].try_into().unwrap();
                salsa20::Salsa20::new(key.into(), (&nonce).into()).apply_keystream(&mut pkt[8..]);
            }
            _ => {}
        }
    }

    /// Seal a packet whose first `header_size()` bytes are reserved.
    fn seal(&self, pkt: &mut Vec<u8>) {
        match self {
            Crypt::Null => {}
            Crypt::AesGcm(a) => {
                crate::crypto::fill_random(&mut pkt[..12]);
                let nonce: [u8; 12] = pkt[..12].try_into().unwrap();
                let pl = pkt.len() - 12;
                pkt.resize(pkt.len() + 16, 0);
                a.seal(&nonce, &mut pkt[12..], pl);
            }
            other => {
                crate::crypto::fill_random(&mut pkt[..NONCE_SIZE]);
                let crc = crc32fast::hash(&pkt[CRYPT_HEADER..]);
                pkt[NONCE_SIZE..CRYPT_HEADER].copy_from_slice(&crc.to_le_bytes());
                match other {
                    Crypt::Cfb(b) => b.cfb_encrypt(pkt),
                    c => c.xor_payload(pkt),
                }
            }
        }
    }

    /// Open a received packet in place; returns the payload range.
    fn open(&self, pkt: &mut [u8]) -> Option<(usize, usize)> {
        match self {
            Crypt::Null => Some((0, pkt.len())),
            Crypt::AesGcm(a) => {
                if pkt.len() < 12 + 16 {
                    return None;
                }
                let nonce: [u8; 12] = pkt[..12].try_into().unwrap();
                let n = a.open(&nonce, &mut pkt[12..]).ok()?;
                Some((12, 12 + n))
            }
            other => {
                if pkt.len() < CRYPT_HEADER {
                    return None;
                }
                match other {
                    Crypt::Cfb(b) => b.cfb_decrypt(pkt),
                    c => c.xor_payload(pkt),
                }
                let crc = u32::from_le_bytes(pkt[NONCE_SIZE..CRYPT_HEADER].try_into().unwrap());
                if crc32fast::hash(&pkt[CRYPT_HEADER..]) != crc {
                    return None;
                }
                Some((CRYPT_HEADER, pkt.len()))
            }
        }
    }
}

// ------------------------------------------------------------------ FEC

const FEC_HEADER: usize = 6;
const FEC_HEADER_PLUS2: usize = 8;
const TYPE_DATA: u16 = 0xf1;
const TYPE_PARITY: u16 = 0xf2;
const MAX_SHARD_SETS: i64 = 3;
const MAX_FEC_ENCODE_LATENCY_MS: u128 = 500;

type Rs = reed_solomon_erasure::galois_8::ReedSolomon;

struct FecEncoder {
    data: usize,
    parity: usize,
    paws: u32,
    next: u32,
    shards: Vec<Vec<u8>>,
    count: usize,
    max_size: usize,
    header_offset: usize,
    last: Option<Instant>,
    rs: Rs,
}

impl FecEncoder {
    fn new(data: usize, parity: usize, header_offset: usize) -> Option<FecEncoder> {
        if data == 0 || parity == 0 {
            return None;
        }
        let total = (data + parity) as u32;
        Some(FecEncoder {
            data,
            parity,
            paws: 0xffffffff / total * total,
            next: 0,
            shards: vec![Vec::new(); data],
            count: 0,
            max_size: 0,
            header_offset,
            last: None,
            rs: Rs::new(data, parity).ok()?,
        })
    }

    /// Stamp the FEC header of a data packet and return the parity packets
    /// (each with `header_offset` reserved bytes) to send after it.
    fn encode(&mut self, pkt: &mut [u8]) -> Vec<Vec<u8>> {
        let ho = self.header_offset;
        let po = ho + FEC_HEADER;
        pkt[ho..ho + 4].copy_from_slice(&self.next.to_le_bytes());
        pkt[ho + 4..ho + 6].copy_from_slice(&TYPE_DATA.to_le_bytes());
        self.next = (self.next + 1) % self.paws;
        let sz = (pkt.len() - po) as u16;
        pkt[po..po + 2].copy_from_slice(&sz.to_le_bytes());
        let s = &mut self.shards[self.count];
        s.clear();
        s.extend_from_slice(&pkt[po..]);
        self.count += 1;
        self.max_size = self.max_size.max(pkt.len());
        let now = Instant::now();
        let mut out = Vec::new();
        if self.count == self.data {
            let continuous = self.last.map(|t| now.duration_since(t).as_millis() < MAX_FEC_ENCODE_LATENCY_MS).unwrap_or(false);
            if continuous {
                let plen = self.max_size - po;
                let mut all: Vec<Vec<u8>> = Vec::with_capacity(self.data + self.parity);
                for s in &self.shards {
                    let mut v = s.clone();
                    v.resize(plen, 0);
                    all.push(v);
                }
                for _ in 0..self.parity {
                    all.push(vec![0u8; plen]);
                }
                if self.rs.encode(&mut all).is_ok() {
                    for p in all.drain(self.data..) {
                        let mut pkt = vec![0u8; po];
                        pkt[ho..ho + 4].copy_from_slice(&self.next.to_le_bytes());
                        pkt[ho + 4..ho + 6].copy_from_slice(&TYPE_PARITY.to_le_bytes());
                        self.next = (self.next + 1) % self.paws;
                        pkt.extend_from_slice(&p);
                        out.push(pkt);
                    }
                } else {
                    self.next = (self.next + self.parity as u32) % self.paws;
                }
            } else {
                // non-continuous data: skip parity but keep the seqid layout
                self.next = (self.next + self.parity as u32) % self.paws;
            }
            self.count = 0;
            self.max_size = 0;
        }
        self.last = Some(now);
        out
    }
}

struct FecDecoder {
    data: usize,
    total: usize,
    paws: u32,
    sets: HashMap<u32, Vec<(u32, u16, Vec<u8>)>>,
    newest: u32,
    rs: Rs,
}

fn itimediff(a: u32, b: u32) -> i64 {
    (a as i32).wrapping_sub(b as i32) as i64
}

impl FecDecoder {
    fn new(data: usize, parity: usize) -> Option<FecDecoder> {
        if data == 0 || parity == 0 || data + parity > 256 {
            return None;
        }
        let total = data + parity;
        Some(FecDecoder {
            data,
            total,
            paws: 0xffffffff / total as u32 * total as u32,
            sets: HashMap::new(),
            newest: 0,
            rs: Rs::new(data, parity).ok()?,
        })
    }

    /// Feed one FEC packet (`seqid|flag|size|kcp`); returns recovered data
    /// shards (`size(2)|kcp|padding`).
    fn decode(&mut self, pkt: &[u8]) -> Vec<Vec<u8>> {
        let seq = u32::from_le_bytes(pkt[..4].try_into().unwrap());
        let flag = u16::from_le_bytes([pkt[4], pkt[5]]);
        let mut recovered = Vec::new();
        if seq >= self.paws {
            return recovered;
        }
        let pos = (seq % self.total as u32) as usize;
        // the peer uses other shard counts (kcp-go would auto-tune): no recovery
        if (pos < self.data) != (flag == TYPE_DATA) {
            return recovered;
        }
        let shard_id = seq / self.total as u32;
        let set = self.sets.entry(shard_id).or_default();
        if set.iter().any(|(s, _, _)| *s == seq) {
            return recovered;
        }
        set.push((seq, flag, pkt[FEC_HEADER..].to_vec()));
        if set.len() >= self.data {
            let items = std::mem::take(set);
            let num_data = items.iter().filter(|(_, f, _)| *f == TYPE_DATA).count();
            if num_data < self.data {
                let maxlen = items.iter().map(|(_, _, d)| d.len()).max().unwrap_or(0);
                let mut shards: Vec<Option<Vec<u8>>> = vec![None; self.total];
                for (s, _, mut d) in items {
                    d.resize(maxlen, 0);
                    shards[(s % self.total as u32) as usize] = Some(d);
                }
                let present: Vec<bool> = shards.iter().map(|s| s.is_some()).collect();
                if self.rs.reconstruct_data(&mut shards).is_ok() {
                    for k in 0..self.data {
                        if !present[k] {
                            if let Some(d) = shards[k].take() {
                                recovered.push(d);
                            }
                        }
                    }
                }
            }
        }
        let total = self.total as u32;
        if itimediff(shard_id.wrapping_mul(total), self.newest.wrapping_mul(total)) > 0 {
            self.newest = shard_id;
        }
        let newest = self.newest;
        self.sets.retain(|id, _| itimediff(newest.wrapping_mul(total), id.wrapping_mul(total)) <= MAX_SHARD_SETS * total as i64);
        recovered
    }
}

// --------------------------------------------------------------- KCP conn

#[derive(Clone, Default)]
struct OutQueue(Arc<Mutex<VecDeque<Vec<u8>>>>);

impl io::Write for OutQueue {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().push_back(buf.to_vec());
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct KcpDriver {
    sock: UdpSocket,
    remote: SocketAddr,
    kcp: kcp::Kcp<OutQueue>,
    out: OutQueue,
    crypt: Crypt,
    fec_enc: Option<FecEncoder>,
    fec_dec: Option<FecDecoder>,
    ack_nodelay: bool,
    rate_limit: u64,
    start: Instant,
    sent_bytes: u64,
}

impl KcpDriver {
    fn now(&self) -> u32 {
        self.start.elapsed().as_millis() as u32
    }

    fn kcp_input(&mut self, data: &[u8]) {
        if data.len() < 6 {
            return;
        }
        let flag = u16::from_le_bytes([data[4], data[5]]);
        match flag {
            TYPE_DATA | TYPE_PARITY => {
                if data.len() < FEC_HEADER_PLUS2 {
                    return;
                }
                if flag == TYPE_DATA {
                    let _ = self.kcp.input(&data[FEC_HEADER_PLUS2..]);
                }
                if let Some(dec) = &mut self.fec_dec {
                    for r in dec.decode(data) {
                        if r.len() >= 2 {
                            let sz = u16::from_le_bytes([r[0], r[1]]) as usize;
                            if sz <= r.len() && sz >= 2 {
                                let _ = self.kcp.input(&r[2..sz]);
                            }
                        }
                    }
                }
            }
            0xf3 => {} // OOB
            _ => {
                let _ = self.kcp.input(data);
            }
        }
        if self.ack_nodelay {
            let _ = self.kcp.flush_ack();
        }
    }

    /// KCP output -> FEC -> CRC/crypt -> socket.
    async fn send_output(&mut self) {
        loop {
            let seg = self.out.0.lock().pop_front();
            let Some(seg) = seg else { return };
            let fec_hdr = if self.fec_enc.is_some() { FEC_HEADER_PLUS2 } else { 0 };
            let ch = self.crypt.header_size();
            let mut pkt = vec![0u8; ch + fec_hdr];
            pkt.extend_from_slice(&seg);
            let mut parity = Vec::new();
            if let Some(enc) = &mut self.fec_enc {
                parity = enc.encode(&mut pkt);
            }
            self.crypt.seal(&mut pkt);
            self.pace(pkt.len()).await;
            let _ = self.sock.send_to(&pkt, self.remote).await;
            for mut p in parity {
                self.crypt.seal(&mut p);
                self.pace(p.len()).await;
                let _ = self.sock.send_to(&p, self.remote).await;
            }
        }
    }

    /// `ratelimit` (bytes per second; 0 = unlimited).
    async fn pace(&mut self, n: usize) {
        if self.rate_limit == 0 {
            return;
        }
        self.sent_bytes += n as u64;
        let due = Duration::from_secs_f64(self.sent_bytes as f64 / self.rate_limit as f64);
        let el = self.start.elapsed();
        if due > el {
            tokio::time::sleep(due - el).await;
        }
    }

    async fn run(mut self, app: DuplexStream, closed: Arc<AtomicBool>) {
        let (mut ar, mut aw) = tokio::io::split(app);
        let mut rbuf = vec![0u8; MTU_LIMIT * 2];
        let mut abuf = vec![0u8; 64 * 1024];
        let mut pending: Vec<u8> = Vec::new();
        let mut app_eof = false;
        let _ = self.kcp.update(self.now());
        loop {
            let now = self.now();
            let next = self.kcp.check(now);
            let wait = Duration::from_millis((next.wrapping_sub(now) as i32).clamp(0, 5000) as u64);
            let can_send = !app_eof && self.kcp.wait_snd() < self.kcp.snd_wnd() as usize;
            tokio::select! {
                r = self.sock.recv_from(&mut rbuf) => {
                    let Ok((n, from)) = r else { break };
                    if from == self.remote {
                        if let Some((a, b)) = self.crypt.open(&mut rbuf[..n]) {
                            let data = rbuf[a..b].to_vec();
                            self.kcp_input(&data);
                        }
                    }
                }
                r = ar.read(&mut abuf), if can_send => {
                    match r {
                        Ok(0) | Err(_) => app_eof = true,
                        Ok(n) => {
                            let _ = self.kcp.send(&abuf[..n]);
                            let _ = self.kcp.flush(); // SetWriteDelay(false)
                        }
                    }
                }
                r = aw.write(&pending), if !pending.is_empty() => {
                    match r {
                        Ok(n) => { pending.drain(..n); }
                        Err(_) => break,
                    }
                }
                _ = tokio::time::sleep(wait) => {
                    let n = self.now();
                    let _ = self.kcp.update(n);
                }
            }
            while pending.len() < 256 * 1024 {
                match self.kcp.peeksize() {
                    Ok(sz) if sz > 0 => {
                        let base = pending.len();
                        pending.resize(base + sz, 0);
                        match self.kcp.recv(&mut pending[base..]) {
                            Ok(n) => pending.truncate(base + n),
                            Err(_) => {
                                pending.truncate(base);
                                break;
                            }
                        }
                    }
                    _ => break,
                }
            }
            self.send_output().await;
            if closed.load(Ordering::Relaxed) || self.kcp.is_dead_link() {
                break;
            }
            if app_eof && pending.is_empty() && self.kcp.wait_snd() == 0 {
                break;
            }
        }
        closed.store(true, Ordering::Relaxed);
    }
}

async fn kcp_conn(cfg: &Config, server: &str, port: u16, d: &DialOpts) -> io::Result<(DuplexStream, Arc<AtomicBool>)> {
    let (sock, remote) = dialer::udp_for_server(server, port, d).await?;
    {
        let s = socket2::SockRef::from(&sock);
        let _ = s.set_recv_buffer_size(cfg.sock_buf as usize);
        let _ = s.set_send_buffer_size(cfg.sock_buf as usize);
        if cfg.dscp > 0 {
            let _ = s.set_tos((cfg.dscp as u32) << 2);
        }
    }
    let crypt = Crypt::new(cfg);
    let ch = crypt.header_size();
    let (ds, ps) = if cfg.data_shard > 0 && cfg.parity_shard > 0 { (cfg.data_shard as usize, cfg.parity_shard as usize) } else { (0, 0) };
    let fec_enc = FecEncoder::new(ds, ps, ch);
    let fec_dec = FecDecoder::new(ds, ps);
    let mut header = ch;
    if fec_enc.is_some() {
        header += FEC_HEADER_PLUS2;
    }
    let out = OutQueue::default();
    let conv: u32 = rand::random();
    let mut k = kcp::Kcp::new_stream(conv, out.clone());
    let mut mtu = (cfg.mtu.max(0) as usize).min(MTU_LIMIT).saturating_sub(header);
    if matches!(crypt, Crypt::AesGcm(_)) {
        mtu = mtu.saturating_sub(16);
    }
    k.set_mtu(mtu).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    k.set_nodelay(cfg.no_delay != 0, cfg.interval as i32, cfg.resend as i32, cfg.no_congestion != 0);
    k.set_wndsize(cfg.snd_wnd as u16, cfg.rcv_wnd as u16);
    let (app, drv_side) = tokio::io::duplex(1 << 20);
    let closed = Arc::new(AtomicBool::new(false));
    let drv = KcpDriver {
        sock,
        remote,
        kcp: k,
        out,
        crypt,
        fec_enc,
        fec_dec,
        ack_nodelay: cfg.ack_nodelay,
        rate_limit: cfg.rate_limit.max(0) as u64,
        start: Instant::now(),
        sent_bytes: 0,
    };
    tokio::spawn(drv.run(drv_side, closed.clone()));
    Ok((app, closed))
}

// -------------------------------------------------------------- snappy

/// Castagnoli CRC, masked as in the snappy framing format.
fn crc32c_masked(data: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let t = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, v) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0x82F63B78 ^ (c >> 1) } else { c >> 1 };
            }
            *v = c;
        }
        t
    });
    let mut c = !0u32;
    for b in data {
        c = t[((c ^ *b as u32) & 0xff) as usize] ^ (c >> 8);
    }
    let c = !c;
    (c >> 15 | c << 17).wrapping_add(0xa282ead8)
}

/// snappy framed stream (`snappy.NewBufferedWriter` flushed on every write
/// + `snappy.NewReader`), kcptun `CompStream`.
struct CompStream<S> {
    inner: S,
    header_sent: bool,
    enc: snap::raw::Encoder,
    dec: snap::raw::Decoder,
    out: Vec<u8>,
    out_pos: usize,
    ack: Option<usize>,
    rraw: Vec<u8>,
    plain: Vec<u8>,
    ppos: usize,
}

impl<S> CompStream<S> {
    fn new(inner: S) -> Self {
        CompStream {
            inner,
            header_sent: false,
            enc: snap::raw::Encoder::new(),
            dec: snap::raw::Decoder::new(),
            out: Vec::new(),
            out_pos: 0,
            ack: None,
            rraw: Vec::new(),
            plain: Vec::new(),
            ppos: 0,
        }
    }

    fn encode(&mut self, data: &[u8]) {
        if !self.header_sent {
            self.header_sent = true;
            self.out.extend_from_slice(b"\xff\x06\x00\x00sNaPpY");
        }
        for chunk in data.chunks(65536) {
            let crc = crc32c_masked(chunk);
            let comp = self.enc.compress_vec(chunk).unwrap_or_default();
            let (ty, body): (u8, &[u8]) =
                if comp.is_empty() || comp.len() >= chunk.len() - chunk.len() / 8 { (1, chunk) } else { (0, &comp) };
            let l = body.len() + 4;
            self.out.push(ty);
            self.out.extend_from_slice(&(l as u32).to_le_bytes()[..3]);
            self.out.extend_from_slice(&crc.to_le_bytes());
            self.out.extend_from_slice(body);
        }
    }
}

fn corrupt() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "snappy: corrupt input")
}

impl<S: AsyncRead + Unpin> AsyncRead for CompStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.ppos < this.plain.len() {
                let n = (this.plain.len() - this.ppos).min(buf.remaining());
                buf.put_slice(&this.plain[this.ppos..this.ppos + n]);
                this.ppos += n;
                return Poll::Ready(Ok(()));
            }
            if this.rraw.len() >= 4 {
                let ty = this.rraw[0];
                let l = u32::from_le_bytes([this.rraw[1], this.rraw[2], this.rraw[3], 0]) as usize;
                if this.rraw.len() >= 4 + l {
                    let body: Vec<u8> = this.rraw.drain(..4 + l).skip(4).collect();
                    match ty {
                        0x00 | 0x01 => {
                            if body.len() < 4 {
                                return Poll::Ready(Err(corrupt()));
                            }
                            let p = if ty == 0 {
                                this.dec.decompress_vec(&body[4..]).map_err(|_| corrupt())?
                            } else {
                                body[4..].to_vec()
                            };
                            if crc32c_masked(&p) != u32::from_le_bytes(body[..4].try_into().unwrap()) {
                                return Poll::Ready(Err(corrupt()));
                            }
                            this.plain = p;
                            this.ppos = 0;
                        }
                        0x02..=0x7f => return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "snappy: unsupported input"))),
                        _ => {} // stream identifier, skippable, padding
                    }
                    continue;
                }
            }
            let mut tmp = [0u8; 16384];
            let mut rb = ReadBuf::new(&mut tmp);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            if rb.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
            this.rraw.extend_from_slice(rb.filled());
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CompStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.out.is_empty() && this.ack.is_none() {
            this.encode(buf);
            this.ack = Some(buf.len());
            this.out_pos = 0;
        }
        while this.out_pos < this.out.len() {
            let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.out[this.out_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            this.out_pos += n;
        }
        this.out.clear();
        Poll::Ready(Ok(this.ack.take().unwrap_or(0)))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------- smux

struct StreamState {
    /// writer into the application's pipe (taken while a write is pending)
    to_app: Option<tokio::io::WriteHalf<DuplexStream>>,
    num_read: u32,
    incr: u32,
    peer_consumed: Arc<AtomicU32>,
    peer_window: Arc<AtomicU32>,
    notify: Arc<Notify>,
}

/// smux client session (v1/v2) with any number of streams.
struct SmuxSession {
    ver: u8,
    max_frame: usize,
    max_stream_buffer: u32,
    tx: mpsc::Sender<Vec<u8>>,
    streams: Mutex<HashMap<u32, StreamState>>,
    next_id: AtomicU32,
    closed: Arc<AtomicBool>,
}

fn smux_verify(cfg: &Config) -> io::Result<(Duration, Duration)> {
    let bad = |m: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, m.to_string()));
    if cfg.smux_ver != 1 && cfg.smux_ver != 2 {
        return bad("unsupported protocol version");
    }
    let ka = Duration::from_secs(cfg.keep_alive.max(0) as u64);
    let mut kt = Duration::from_secs(30);
    if ka >= kt {
        kt = 3 * ka;
    }
    if ka.is_zero() {
        return bad("keep-alive interval must be positive");
    }
    if cfg.frame_size <= 0 {
        return bad("max frame size must be positive");
    }
    if cfg.frame_size > 65535 {
        return bad("max frame size must not be larger than 65535");
    }
    if cfg.smux_buf <= 0 {
        return bad("max receive buffer must be positive");
    }
    if cfg.stream_buf <= 0 {
        return bad("max stream buffer must be positive");
    }
    if cfg.stream_buf > cfg.smux_buf {
        return bad("max stream buffer must not be larger than max receive buffer");
    }
    if cfg.stream_buf > i32::MAX as i64 {
        return bad("max stream buffer cannot be larger than 2147483647");
    }
    Ok((ka, kt))
}

impl SmuxSession {
    fn start<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(conn: S, cfg: &Config, closed: Arc<AtomicBool>) -> io::Result<Arc<SmuxSession>> {
        let (ka, kt) = smux_verify(cfg)?;
        let (r, mut w) = tokio::io::split(conn);
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(1024);
        let sess = Arc::new(SmuxSession {
            ver: cfg.smux_ver as u8,
            max_frame: cfg.frame_size as usize,
            max_stream_buffer: cfg.stream_buf as u32,
            tx,
            streams: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(1),
            closed,
        });
        // writer: batches queued frames into one write
        let s1 = sess.clone();
        tokio::spawn(async move {
            let mut batch = Vec::with_capacity(128 * 1024);
            while let Some(f) = rx.recv().await {
                batch.clear();
                batch.extend_from_slice(&f);
                while batch.len() < 64 * 1024 {
                    match rx.try_recv() {
                        Ok(f) => batch.extend_from_slice(&f),
                        Err(_) => break,
                    }
                }
                if w.write_all(&batch).await.is_err() || s1.is_closed() {
                    break;
                }
            }
            s1.closed.store(true, Ordering::Relaxed);
            let _ = w.shutdown().await;
        });
        // keepalive (NOP every interval, close when nothing arrived for a timeout)
        let active = Arc::new(AtomicBool::new(false));
        let s2 = sess.clone();
        let a2 = active.clone();
        tokio::spawn(async move {
            let mut ping = tokio::time::interval(ka);
            let mut tmo = tokio::time::interval(kt);
            ping.tick().await;
            tmo.tick().await;
            loop {
                tokio::select! {
                    _ = ping.tick() => {
                        if s2.tx.send(smux_header(s2.ver, SMUX_NOP, 0, 0).to_vec()).await.is_err() { break; }
                    }
                    _ = tmo.tick() => {
                        if !a2.swap(false, Ordering::Relaxed) {
                            s2.closed.store(true, Ordering::Relaxed);
                        }
                    }
                }
                if s2.is_closed() {
                    break;
                }
            }
        });
        // reader
        let s3 = sess.clone();
        tokio::spawn(async move {
            let mut r = r;
            let mut hdr = [0u8; 8];
            let mut data = vec![0u8; 65536];
            while !s3.is_closed() {
                if r.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                active.store(true, Ordering::Relaxed);
                if hdr[0] != s3.ver {
                    break;
                }
                let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
                let sid = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
                match hdr[1] {
                    SMUX_NOP | SMUX_SYN => {}
                    SMUX_FIN => {
                        if let Some(st) = s3.streams.lock().get_mut(&sid) {
                            st.to_app = None; // EOF to the application
                        }
                    }
                    SMUX_PSH => {
                        if len == 0 {
                            continue;
                        }
                        if r.read_exact(&mut data[..len]).await.is_err() {
                            break;
                        }
                        let w = s3.streams.lock().get_mut(&sid).and_then(|st| st.to_app.take());
                        let Some(mut w) = w else { continue };
                        let ok = w.write_all(&data[..len]).await.is_ok();
                        let mut upd = None;
                        if let Some(st) = s3.streams.lock().get_mut(&sid) {
                            if ok {
                                st.to_app = Some(w);
                            }
                            st.num_read = st.num_read.wrapping_add(len as u32);
                            st.incr = st.incr.wrapping_add(len as u32);
                            if s3.ver == 2 && (st.incr >= s3.max_stream_buffer / 2 || st.num_read == len as u32) {
                                st.incr = 0;
                                upd = Some(st.num_read);
                            }
                        }
                        if let Some(consumed) = upd {
                            let mut f = smux_header(s3.ver, SMUX_UPD, 8, sid).to_vec();
                            f.extend_from_slice(&consumed.to_le_bytes());
                            f.extend_from_slice(&s3.max_stream_buffer.to_le_bytes());
                            let _ = s3.tx.send(f).await;
                        }
                    }
                    SMUX_UPD => {
                        let mut u = [0u8; 8];
                        if r.read_exact(&mut u).await.is_err() {
                            break;
                        }
                        if let Some(st) = s3.streams.lock().get(&sid) {
                            st.peer_consumed.store(u32::from_le_bytes(u[..4].try_into().unwrap()), Ordering::Relaxed);
                            st.peer_window.store(u32::from_le_bytes(u[4..].try_into().unwrap()), Ordering::Relaxed);
                            st.notify.notify_waiters();
                        }
                    }
                    _ => break,
                }
            }
            s3.closed.store(true, Ordering::Relaxed);
            for st in s3.streams.lock().values_mut() {
                st.to_app = None;
                st.notify.notify_waiters();
            }
        });
        Ok(sess)
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    async fn open_stream(self: &Arc<Self>) -> io::Result<BoxStream> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "io: read/write on closed pipe"));
        }
        let sid = self.next_id.fetch_add(2, Ordering::Relaxed);
        let (app, sess_side) = tokio::io::duplex(256 * 1024);
        let (mut from_app, to_app) = tokio::io::split(sess_side);
        let peer_consumed = Arc::new(AtomicU32::new(0));
        let peer_window = Arc::new(AtomicU32::new(262144));
        let notify = Arc::new(Notify::new());
        self.streams.lock().insert(
            sid,
            StreamState {
                to_app: Some(to_app),
                num_read: 0,
                incr: 0,
                peer_consumed: peer_consumed.clone(),
                peer_window: peer_window.clone(),
                notify: notify.clone(),
            },
        );
        self.tx
            .send(smux_header(self.ver, SMUX_SYN, 0, sid).to_vec())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "io: read/write on closed pipe"))?;
        let s = self.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; s.max_frame];
            let mut written: u32 = 0;
            loop {
                let n = match from_app.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                if s.ver == 2 {
                    // respect the peer's receive window
                    loop {
                        let inflight = written.wrapping_sub(peer_consumed.load(Ordering::Relaxed)) as i32 as i64;
                        let win = peer_window.load(Ordering::Relaxed) as i64 - inflight;
                        if win > 0 || s.is_closed() {
                            break;
                        }
                        let _ = tokio::time::timeout(Duration::from_millis(100), notify.notified()).await;
                    }
                }
                let mut f = smux_header(s.ver, SMUX_PSH, n as u16, sid).to_vec();
                f.extend_from_slice(&buf[..n]);
                written = written.wrapping_add(n as u32);
                if s.tx.send(f).await.is_err() {
                    break;
                }
            }
            let _ = s.tx.send(smux_header(s.ver, SMUX_FIN, 0, sid).to_vec()).await;
            s.streams.lock().remove(&sid);
        });
        Ok(Box::new(app))
    }
}

// --------------------------------------------------------------- client

struct Timed {
    session: Arc<SmuxSession>,
    expiry: Option<Instant>,
}

/// kcptun `Client`: `conn` round-robin smux sessions over KCP.
pub struct Client {
    cfg: Config,
    slots: tokio::sync::Mutex<(Vec<Option<Timed>>, u16)>,
}

impl Client {
    pub fn new(cfg: Config) -> Client {
        let n = cfg.conn.clamp(1, 65535) as usize;
        Client { cfg, slots: tokio::sync::Mutex::new(((0..n).map(|_| None).collect(), 0)) }
    }

    async fn create(&self, server: &str, port: u16, d: &DialOpts) -> io::Result<Arc<SmuxSession>> {
        let cfg = &self.cfg;
        smux_verify(cfg)?;
        let (conn, closed) = kcp_conn(cfg, server, port, d).await?;
        if cfg.no_comp {
            SmuxSession::start(conn, cfg, closed)
        } else {
            SmuxSession::start(CompStream::new(conn), cfg, closed)
        }
    }

    pub async fn open_stream(&self, server: &str, port: u16, d: &DialOpts) -> io::Result<BoxStream> {
        let mut g = self.slots.lock().await;
        let n = g.0.len() as u16;
        let idx = (g.1 % n) as usize;
        let need = match &g.0[idx] {
            None => true,
            Some(t) => t.session.is_closed() || t.expiry.map(|e| Instant::now() > e).unwrap_or(false),
        };
        if need {
            let s = self.create(server, port, d).await?;
            let expiry = if self.cfg.auto_expire > 0 { Some(Instant::now() + Duration::from_secs(self.cfg.auto_expire as u64)) } else { None };
            if let Some(old) = g.0[idx].take() {
                if self.cfg.auto_expire > 0 {
                    // scavenger: close an expired session after scavengettl
                    let ttl = Duration::from_secs(self.cfg.scavenge_ttl.max(0) as u64);
                    let sess = old.session;
                    tokio::spawn(async move {
                        tokio::time::sleep(ttl).await;
                        sess.closed.store(true, Ordering::Relaxed);
                    });
                }
            }
            g.0[idx] = Some(Timed { session: s, expiry });
        }
        g.1 = g.1.wrapping_add(1);
        let s = g.0[idx].as_ref().unwrap().session.clone();
        drop(g);
        s.open_stream().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypt_roundtrip() {
        let mut cfg = Config::default();
        cfg.fill_defaults();
        for c in ["aes", "aes-128", "aes-192", "tea", "xtea", "blowfish", "twofish", "cast5", "3des", "salsa20", "xor", "none", "aes-128-gcm", "null"] {
            cfg.crypt = c.into();
            let cr = Crypt::new(&cfg);
            let h = cr.header_size();
            let mut pkt = vec![0u8; h];
            pkt.extend((0..100u8).collect::<Vec<_>>());
            let orig = pkt[h..].to_vec();
            cr.seal(&mut pkt);
            let (a, b) = cr.open(&mut pkt).expect(c);
            assert_eq!(&pkt[a..b], &orig[..], "{c}");
        }
    }

    #[test]
    fn fec_recover() {
        let mut enc = FecEncoder::new(3, 2, 0).unwrap();
        let mut dec = FecDecoder::new(3, 2).unwrap();
        let mut pkts = Vec::new();
        let mut parity = Vec::new();
        for i in 0..3u8 {
            let mut p = vec![0u8; FEC_HEADER_PLUS2];
            p.extend(std::iter::repeat(i + 1).take(30 + i as usize));
            parity.extend(enc.encode(&mut p));
            pkts.push(p);
        }
        assert_eq!(parity.len(), 2);
        assert!(dec.decode(&pkts[0]).is_empty());
        assert!(dec.decode(&pkts[2]).is_empty());
        let rec = dec.decode(&parity[0]);
        assert_eq!(rec.len(), 1);
        let sz = u16::from_le_bytes([rec[0][0], rec[0][1]]) as usize;
        assert_eq!(&rec[0][2..sz], &pkts[1][FEC_HEADER_PLUS2..]);
    }
}
