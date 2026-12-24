//! SSR protocol layers, client side (mihomo `transport/ssr/protocol`).

use std::io;

use parking_lot::Mutex;

use super::tools::{
    adler32, append_rand, b64, crc32, hmac_md5, hmac_sha1, intn, kdf, md5_sum, now_unix, rand_bytes,
    rand_f64, sha1_sum, Rc4, XorShift128Plus,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtoKind {
    Origin,
    AuthSha1V4,
    AuthAes128 { sha1: bool },
    AuthChain { b: bool },
}

/// `protocol.PickProtocol`: kind and the overhead it adds.
pub fn pick(name: &str) -> Result<(ProtoKind, usize), String> {
    Ok(match name {
        "origin" => (ProtoKind::Origin, 0),
        "auth_sha1_v4" => (ProtoKind::AuthSha1V4, 7),
        "auth_aes128_md5" => (ProtoKind::AuthAes128 { sha1: false }, 9),
        "auth_aes128_sha1" => (ProtoKind::AuthAes128 { sha1: true }, 9),
        "auth_chain_a" => (ProtoKind::AuthChain { b: false }, 4),
        "auth_chain_b" => (ProtoKind::AuthChain { b: true }, 4),
        _ => return Err(format!("protocol {name} not supported")),
    })
}

fn err(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

const E_SHA1V4_CRC: &str = "auth_sha1_v4 decode data wrong crc32";
const E_SHA1V4_LEN: &str = "auth_sha1_v4 decode data wrong length";
const E_SHA1V4_ADLER: &str = "auth_sha1_v4 decode data wrong adler32";
const E_AES_MAC: &str = "auth_aes128 decode data wrong mac";
const E_AES_LEN: &str = "auth_aes128 decode data wrong length";
const E_AES_CHK: &str = "auth_aes128 decode data wrong checksum";
const E_CHAIN_LEN: &str = "auth_chain decode data wrong length";
const E_CHAIN_CHK: &str = "auth_chain decode data wrong checksum";

#[derive(Default)]
struct AuthState {
    client_id: [u8; 4],
    connection_id: u32,
}

/// Per-outbound protocol state (`protocol.Base` + `authData` + `userData`).
pub struct ProtoCfg {
    pub kind: ProtoKind,
    pub key: Vec<u8>,
    pub overhead: usize,
    pub user_id: [u8; 4],
    pub user_key: Vec<u8>,
    auth: Mutex<AuthState>,
    /// auth_chain_b data size lists and the generator state after building them
    chain_b: Option<(Vec<usize>, Vec<usize>, XorShift128Plus)>,
}

/// Go `strconv.ParseUint(s, 10, 32)`.
fn parse_u32_dec(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

impl ProtoCfg {
    pub fn new(kind: ProtoKind, key: Vec<u8>, overhead: usize, param: &str) -> ProtoCfg {
        let mut user_id = [0u8; 4];
        let mut user_key: Vec<u8> = Vec::new();
        let salt = salt(kind);
        if matches!(kind, ProtoKind::AuthAes128 { .. } | ProtoKind::AuthChain { .. }) {
            let params: Vec<&str> = param.split(':').collect();
            if params.len() > 1 {
                if let Some(uid) = parse_u32_dec(params[0]) {
                    user_id = uid.to_le_bytes();
                    user_key = match kind {
                        ProtoKind::AuthAes128 { sha1: true } => sha1_sum(params[1].as_bytes()),
                        ProtoKind::AuthAes128 { sha1: false } => md5_sum(params[1].as_bytes()),
                        _ => params[1].as_bytes().to_vec(),
                    };
                } else {
                    log::warn!("Wrong protocol-param for {salt}, only digits are expected before ':'");
                }
            }
            if user_key.is_empty() {
                user_key = key.clone();
                user_id = rand_bytes::<4>();
            }
        }
        let chain_b = if kind == (ProtoKind::AuthChain { b: true }) { Some(init_data_size(&key)) } else { None };
        ProtoCfg { kind, key, overhead, user_id, user_key, auth: Mutex::new(AuthState::default()), chain_b }
    }

    /// Server-side view: a known user's key (test server).
    pub fn with_user(kind: ProtoKind, key: Vec<u8>, overhead: usize, user_id: [u8; 4], user_key: Vec<u8>) -> ProtoCfg {
        let chain_b = if kind == (ProtoKind::AuthChain { b: true }) { Some(init_data_size(&key)) } else { None };
        ProtoCfg { kind, key, overhead, user_id, user_key, auth: Mutex::new(AuthState::default()), chain_b }
    }

    pub fn chain_b_state(&self) -> Option<XorShift128Plus> {
        self.chain_b.as_ref().map(|c| c.2)
    }

    pub fn hmac_trunc(&self, key: &[u8], data: &[u8]) -> [u8; 20] {
        self.hmac(key, data)
    }

    /// `authData.next()`
    fn next_auth(&self) -> ([u8; 4], u32) {
        let mut a = self.auth.lock();
        if a.connection_id > 0xff00_0000 || a.connection_id == 0 {
            a.client_id = rand_bytes::<4>();
            a.connection_id = (rand::random::<u32>()) & 0xff_ffff;
        }
        a.connection_id = a.connection_id.wrapping_add(1);
        (a.client_id, a.connection_id)
    }

    fn hmac(&self, key: &[u8], data: &[u8]) -> [u8; 20] {
        match self.kind {
            ProtoKind::AuthAes128 { sha1: true } => hmac_sha1(key, data),
            _ => {
                let m = hmac_md5(key, data);
                let mut o = [0u8; 20];
                o[..16].copy_from_slice(&m);
                o
            }
        }
    }

    pub fn new_conn(&self, iv: &[u8]) -> ProtoConn {
        let (client_id, connection_id) = match self.kind {
            ProtoKind::Origin => ([0; 4], 0),
            _ => self.next_auth(),
        };
        let mut c = ProtoConn {
            iv: iv.to_vec(),
            client_id,
            connection_id,
            sent_header: false,
            raw_trans: false,
            pack_id: 1,
            recv_id: 1,
            under: Vec::new(),
            last_client_hash: [0; 16],
            last_server_hash: [0; 16],
            enc: None,
            dec: None,
            rnd_client: XorShift128Plus::default(),
            rnd_server: XorShift128Plus::default(),
        };
        if let Some((_, _, st)) = &self.chain_b {
            c.rnd_server = *st;
        }
        c
    }
}

pub fn salt(kind: ProtoKind) -> &'static str {
    match kind {
        ProtoKind::Origin => "origin",
        ProtoKind::AuthSha1V4 => "auth_sha1_v4",
        ProtoKind::AuthAes128 { sha1: false } => "auth_aes128_md5",
        ProtoKind::AuthAes128 { sha1: true } => "auth_aes128_sha1",
        ProtoKind::AuthChain { b: false } => "auth_chain_a",
        ProtoKind::AuthChain { b: true } => "auth_chain_b",
    }
}

/// `authChainB.initDataSize`
fn init_data_size(key: &[u8]) -> (Vec<usize>, Vec<usize>, XorShift128Plus) {
    let mut r = XorShift128Plus::default();
    r.init_from_bin(key);
    let mut l1 = Vec::new();
    let mut n = r.next() % 8 + 4;
    while n > 0 {
        l1.push((r.next() % 2340 % 2040 % 1440) as usize);
        n -= 1;
    }
    l1.sort_unstable();
    let mut l2 = Vec::new();
    let mut n = r.next() % 16 + 8;
    while n > 0 {
        l2.push((r.next() % 2340 % 2040 % 1440) as usize);
        n -= 1;
    }
    l2.sort_unstable();
    (l1, l2, r)
}

/// `getHeadSize`
fn head_size(b: &[u8], default: usize) -> usize {
    if b.len() < 2 {
        return default;
    }
    match b[0] & 7 {
        1 => 7,
        4 => 19,
        3 => 4 + b[1] as usize,
        _ => default,
    }
}

/// `getDataLength`
fn first_data_length(b: &[u8]) -> usize {
    (head_size(b, 30) + intn(32)).min(b.len())
}

/// `putEncryptedData`: one AES-128-CBC block with a zero IV.
fn encrypted_auth(client_id: &[u8; 4], conn_id: u32, user_key: &[u8], p0: u16, p1: u16, salt: &str) -> [u8; 16] {
    use aes::cipher::{BlockEncrypt, KeyInit};
    let mut blk = [0u8; 16];
    blk[..4].copy_from_slice(&now_unix().to_le_bytes());
    blk[4..8].copy_from_slice(client_id);
    blk[8..12].copy_from_slice(&conn_id.to_le_bytes());
    blk[12..14].copy_from_slice(&p0.to_le_bytes());
    blk[14..16].copy_from_slice(&p1.to_le_bytes());
    let key = kdf(format!("{}{}", b64(user_key), salt).as_bytes(), 16);
    let c = aes::Aes128::new(key.as_slice().into());
    c.encrypt_block(aes::Block::from_mut_slice(&mut blk));
    blk
}

fn trapezoid_random(max: isize, d: f64) -> usize {
    let mut base = rand_f64();
    if d - 0.0 > 1e-6 {
        let a = 1.0 - d;
        base = ((a * a + 4.0 * d * base).sqrt() - a) / (2.0 * d);
    }
    (base * max as f64) as isize as usize
}

pub(crate) fn rand_start_pos(length: usize, r: &mut XorShift128Plus) -> usize {
    if length == 0 {
        return 0;
    }
    ((r.next() % 8_589_934_609) as i64 % length as i64) as usize
}

/// Per-connection protocol state.
pub struct ProtoConn {
    iv: Vec<u8>,
    client_id: [u8; 4],
    connection_id: u32,
    sent_header: bool,
    raw_trans: bool,
    pack_id: u32,
    recv_id: u32,
    under: Vec<u8>,
    last_client_hash: [u8; 16],
    last_server_hash: [u8; 16],
    enc: Option<Rc4>,
    dec: Option<Rc4>,
    rnd_client: XorShift128Plus,
    rnd_server: XorShift128Plus,
}

impl ProtoConn {
    /// `Encode(buf, b)`: appends the framed form of `b` to `out`.
    pub fn encode(&mut self, cfg: &ProtoCfg, b: &[u8], out: &mut Vec<u8>) {
        match cfg.kind {
            ProtoKind::Origin => out.extend_from_slice(b),
            ProtoKind::AuthSha1V4 => {
                let mut b = b;
                if !self.sent_header {
                    let n = first_data_length(b);
                    self.sha1v4_pack_auth(cfg, &b[..n], out);
                    b = &b[n..];
                    self.sent_header = true;
                }
                while b.len() > 8100 {
                    sha1v4_pack_data(&b[..8100], out);
                    b = &b[8100..];
                }
                if !b.is_empty() {
                    sha1v4_pack_data(b, out);
                }
            }
            ProtoKind::AuthAes128 { .. } => {
                let full = b.len();
                let mut b = b;
                if !self.sent_header {
                    let n = first_data_length(b);
                    self.aes_pack_auth(cfg, &b[..n], out);
                    b = &b[n..];
                    self.sent_header = true;
                }
                while b.len() > 8100 {
                    self.aes_pack_data(cfg, &b[..8100], full, out);
                    b = &b[8100..];
                }
                if !b.is_empty() {
                    self.aes_pack_data(cfg, b, full, out);
                }
            }
            ProtoKind::AuthChain { .. } => {
                let mut b = b;
                if !self.sent_header {
                    let n = first_data_length(b);
                    self.chain_pack_auth(cfg, &b[..n], out);
                    b = &b[n..];
                    self.sent_header = true;
                }
                while b.len() > 2800 {
                    self.chain_pack_data(cfg, &b[..2800], out);
                    b = &b[2800..];
                }
                if !b.is_empty() {
                    self.chain_pack_data(cfg, b, out);
                }
            }
        }
    }

    /// `Decode(dst, src)`: `input` is appended to the undecoded bytes and
    /// every complete frame's payload goes to `dst`.
    pub fn decode(&mut self, cfg: &ProtoCfg, input: &[u8], dst: &mut Vec<u8>) -> io::Result<()> {
        if cfg.kind == ProtoKind::Origin || self.raw_trans {
            dst.extend_from_slice(input);
            return Ok(());
        }
        let mut under = std::mem::take(&mut self.under);
        if under.is_empty() {
            let used = self.decode_frames(cfg, input, dst)?;
            under.extend_from_slice(&input[used..]);
        } else {
            under.extend_from_slice(input);
            let used = self.decode_frames(cfg, &under, dst)?;
            under.drain(..used);
        }
        self.under = under;
        Ok(())
    }

    /// Decode complete frames from `src`; returns the bytes consumed. On an
    /// error the undecoded bytes are dropped (Go `src.Reset()`).
    fn decode_frames(&mut self, cfg: &ProtoCfg, src: &[u8], dst: &mut Vec<u8>) -> io::Result<usize> {
        match cfg.kind {
            ProtoKind::AuthSha1V4 => self.sha1v4_decode(src, dst),
            ProtoKind::AuthAes128 { .. } => self.aes_decode(cfg, src, dst),
            ProtoKind::AuthChain { .. } => self.chain_decode(cfg, src, dst),
            ProtoKind::Origin => unreachable!(),
        }
    }

    // ---------------------------------------------------------------- auth_sha1_v4

    fn sha1v4_pack_auth(&mut self, cfg: &ProtoCfg, data: &[u8], out: &mut Vec<u8>) {
        let rand_len = sha1v4_rand_len(12 + data.len());
        let mut packed = 2 + 4 + 3 + rand_len + 12 + data.len() + 10;
        if rand_len < 128 {
            packed -= 2;
        }
        let start = out.len();
        let mut crc_data = Vec::with_capacity(2 + 12 + cfg.key.len());
        crc_data.extend_from_slice(&(packed as u16).to_be_bytes());
        crc_data.extend_from_slice(b"auth_sha1_v4");
        crc_data.extend_from_slice(&cfg.key);
        let mut key = Vec::with_capacity(self.iv.len() + cfg.key.len());
        key.extend_from_slice(&self.iv);
        key.extend_from_slice(&cfg.key);

        out.extend_from_slice(&crc_data[..2]);
        out.extend_from_slice(&crc32(&crc_data).to_le_bytes());
        pack_rand_be(out, rand_len);
        out.extend_from_slice(&now_unix().to_le_bytes());
        out.extend_from_slice(&self.client_id);
        out.extend_from_slice(&self.connection_id.to_le_bytes());
        out.extend_from_slice(data);
        let h = hmac_sha1(&key, &out[start..]);
        out.extend_from_slice(&h[..10]);
    }

    fn sha1v4_decode(&mut self, src: &[u8], dst: &mut Vec<u8>) -> io::Result<usize> {
        let mut pos = 0;
        while src.len() - pos > 4 {
            let s = &src[pos..];
            if (crc32(&s[..2]) & 0xffff) as u16 != u16::from_le_bytes([s[2], s[3]]) {
                return Err(err(E_SHA1V4_CRC));
            }
            let length = u16::from_be_bytes([s[0], s[1]]) as usize;
            if !(7..8192).contains(&length) {
                self.raw_trans = true;
                return Err(err(E_SHA1V4_LEN));
            }
            if length > s.len() {
                break;
            }
            if adler32(&s[..length - 4]) != u32::from_le_bytes(s[length - 4..length].try_into().unwrap()) {
                self.raw_trans = true;
                return Err(err(E_SHA1V4_ADLER));
            }
            let mut p = s[4] as usize;
            if p < 255 {
                p += 4;
            } else {
                p = u16::from_be_bytes([s[5], s[6]]) as usize + 4;
            }
            if p > length - 4 {
                self.raw_trans = true;
                return Err(err(E_SHA1V4_LEN));
            }
            dst.extend_from_slice(&s[p..length - 4]);
            pos += length;
        }
        Ok(pos)
    }

    // ---------------------------------------------------------------- auth_aes128

    fn aes_pack_auth(&mut self, cfg: &ProtoCfg, data: &[u8], out: &mut Vec<u8>) {
        if data.is_empty() {
            return;
        }
        let rand_len = if data.len() > 400 { intn(512) } else { intn(1024) };
        let packed = 7 + 4 + 16 + 4 + rand_len + data.len() + 4;
        let mut mac_key = Vec::with_capacity(self.iv.len() + cfg.key.len());
        mac_key.extend_from_slice(&self.iv);
        mac_key.extend_from_slice(&cfg.key);
        let start = out.len();
        out.push(intn(256) as u8);
        let h = cfg.hmac(&mac_key, &out[start..]);
        out.extend_from_slice(&h[..6]);
        out.extend_from_slice(&cfg.user_id);
        let enc = encrypted_auth(
            &self.client_id,
            self.connection_id,
            &cfg.user_key,
            packed as u16,
            rand_len as u16,
            salt(cfg.kind),
        );
        out.extend_from_slice(&enc);
        let h = cfg.hmac(&mac_key, &out[start + 7..]);
        out.extend_from_slice(&h[..4]);
        append_rand(out, rand_len);
        out.extend_from_slice(data);
        let h = cfg.hmac(&cfg.user_key, &out[start..]);
        out.extend_from_slice(&h[..4]);
    }

    fn aes_pack_data(&mut self, cfg: &ProtoCfg, data: &[u8], full: usize, out: &mut Vec<u8>) {
        let rand_len = aes_rand_len(cfg.overhead, data.len(), full);
        let mut packed = 2 + 2 + 3 + rand_len + data.len() + 4;
        if rand_len < 128 {
            packed -= 2;
        }
        let mut mac_key = Vec::with_capacity(cfg.user_key.len() + 4);
        mac_key.extend_from_slice(&cfg.user_key);
        mac_key.extend_from_slice(&self.pack_id.to_le_bytes());
        self.pack_id = self.pack_id.wrapping_add(1);
        let start = out.len();
        out.extend_from_slice(&(packed as u16).to_le_bytes());
        let h = cfg.hmac(&mac_key, &out[start..]);
        out.extend_from_slice(&h[..2]);
        pack_rand_le(out, rand_len);
        out.extend_from_slice(data);
        let h = cfg.hmac(&mac_key, &out[start..]);
        out.extend_from_slice(&h[..4]);
    }

    fn aes_decode(&mut self, cfg: &ProtoCfg, src: &[u8], dst: &mut Vec<u8>) -> io::Result<usize> {
        let mut pos = 0;
        let mut mac_key = Vec::with_capacity(cfg.user_key.len() + 4);
        while src.len() - pos > 4 {
            let s = &src[pos..];
            mac_key.clear();
            mac_key.extend_from_slice(&cfg.user_key);
            mac_key.extend_from_slice(&self.recv_id.to_le_bytes());
            if cfg.hmac(&mac_key, &s[..2])[..2] != s[2..4] {
                return Err(err(E_AES_MAC));
            }
            let length = u16::from_le_bytes([s[0], s[1]]) as usize;
            if !(7..8192).contains(&length) {
                self.raw_trans = true;
                return Err(err(E_AES_LEN));
            }
            if length > s.len() {
                break;
            }
            if cfg.hmac(&mac_key, &s[..length - 4])[..4] != s[length - 4..length] {
                self.raw_trans = true;
                return Err(err(E_AES_CHK));
            }
            self.recv_id = self.recv_id.wrapping_add(1);
            let mut p = s[4] as usize;
            if p < 255 {
                p += 4;
            } else {
                p = u16::from_le_bytes([s[5], s[6]]) as usize + 4;
            }
            if p > length - 4 {
                self.raw_trans = true;
                return Err(err(E_AES_LEN));
            }
            dst.extend_from_slice(&s[p..length - 4]);
            pos += length;
        }
        Ok(pos)
    }

    // ---------------------------------------------------------------- auth_chain

    pub(crate) fn chain_rand_len(cfg: &ProtoCfg, length: usize, last_hash: &[u8; 16], r: &mut XorShift128Plus) -> usize {
        match &cfg.chain_b {
            None => {
                if length > 1440 {
                    return 0;
                }
                r.init_from_bin_and_length(last_hash, length);
                if length > 1300 {
                    return (r.next() % 31) as usize;
                }
                if length > 900 {
                    return (r.next() % 127) as usize;
                }
                if length > 400 {
                    return (r.next() % 521) as usize;
                }
                (r.next() % 1021) as usize
            }
            Some((l1, l2, _)) => {
                if length >= 1440 {
                    return 0;
                }
                r.init_from_bin_and_length(last_hash, length);
                let want = length + cfg.overhead;
                let pos = l1.partition_point(|&x| x < want);
                let fin = pos + (r.next() % l1.len() as u64) as usize;
                if fin < l1.len() {
                    return l1[fin] - length - cfg.overhead;
                }
                let pos = l2.partition_point(|&x| x < want);
                let fin = pos + (r.next() % l2.len() as u64) as usize;
                if fin < l2.len() {
                    return l2[fin] - length - cfg.overhead;
                }
                if fin < pos + l2.len() - 1 {
                    return 0;
                }
                if length > 1300 {
                    return (r.next() % 31) as usize;
                }
                if length > 900 {
                    return (r.next() % 127) as usize;
                }
                if length > 400 {
                    return (r.next() % 521) as usize;
                }
                (r.next() % 1021) as usize
            }
        }
    }

    fn chain_pack_auth(&mut self, cfg: &ProtoCfg, data: &[u8], out: &mut Vec<u8>) {
        let mut mac_key = Vec::with_capacity(self.iv.len() + cfg.key.len());
        mac_key.extend_from_slice(&self.iv);
        mac_key.extend_from_slice(&cfg.key);
        let start = out.len();
        append_rand(out, 4);
        self.last_client_hash = hmac_md5(&mac_key, &out[start..]);
        let rc4_key = kdf(format!("{}{}", b64(&cfg.user_key), b64(&self.last_client_hash)).as_bytes(), 16);
        self.enc = Some(Rc4::new(&rc4_key));
        self.dec = Some(Rc4::new(&rc4_key));
        out.extend_from_slice(&self.last_client_hash[..8]);
        let uid = u32::from_le_bytes(cfg.user_id) ^ u32::from_le_bytes(self.last_client_hash[8..12].try_into().unwrap());
        out.extend_from_slice(&uid.to_le_bytes());
        let enc = encrypted_auth(&self.client_id, self.connection_id, &cfg.user_key, cfg.overhead as u16, 0, salt(cfg.kind));
        out.extend_from_slice(&enc);
        self.last_server_hash = hmac_md5(&cfg.user_key, &out[start + 12..]);
        out.extend_from_slice(&self.last_server_hash[..4]);
        self.chain_pack_data(cfg, data, out);
    }

    fn chain_pack_data(&mut self, cfg: &ProtoCfg, data: &[u8], out: &mut Vec<u8>) {
        let mut mac_key = Vec::with_capacity(cfg.user_key.len() + 4);
        mac_key.extend_from_slice(&cfg.user_key);
        mac_key.extend_from_slice(&self.pack_id.to_le_bytes());
        self.pack_id = self.pack_id.wrapping_add(1);

        let length = (data.len() as u16) ^ u16::from_le_bytes([self.last_client_hash[14], self.last_client_hash[15]]);
        let orig = out.len();
        out.extend_from_slice(&length.to_le_bytes());
        // putMixedRandDataAndData
        let rand_len = Self::chain_rand_len(cfg, data.len(), &self.last_client_hash, &mut self.rnd_client);
        if data.is_empty() {
            append_rand(out, rand_len);
        } else {
            let (before, after) = if rand_len > 0 {
                let sp = rand_start_pos(rand_len, &mut self.rnd_client);
                (sp, rand_len - sp)
            } else {
                (0, 0)
            };
            append_rand(out, before);
            let ds = out.len();
            out.extend_from_slice(data);
            self.enc.as_mut().expect("rc4 set by pack_auth").apply(&mut out[ds..]);
            append_rand(out, after);
        }
        self.last_client_hash = hmac_md5(&mac_key, &out[orig..]);
        out.extend_from_slice(&self.last_client_hash[..2]);
    }

    fn chain_decode(&mut self, cfg: &ProtoCfg, src: &[u8], dst: &mut Vec<u8>) -> io::Result<usize> {
        let mut pos = 0;
        let mut mac_key = Vec::with_capacity(cfg.user_key.len() + 4);
        while src.len() - pos > 4 {
            let s = &src[pos..];
            mac_key.clear();
            mac_key.extend_from_slice(&cfg.user_key);
            mac_key.extend_from_slice(&self.recv_id.to_le_bytes());
            let data_len = (u16::from_le_bytes([s[0], s[1]])
                ^ u16::from_le_bytes([self.last_server_hash[14], self.last_server_hash[15]])) as usize;
            let rand_len = Self::chain_rand_len(cfg, data_len, &self.last_server_hash, &mut self.rnd_server);
            let length = data_len + rand_len;
            if length >= 4096 {
                self.raw_trans = true;
                return Err(err(E_CHAIN_LEN));
            }
            if 4 + length > s.len() {
                break;
            }
            let server_hash = hmac_md5(&mac_key, &s[..length + 2]);
            if server_hash[..2] != s[length + 2..length + 4] {
                self.raw_trans = true;
                return Err(err(E_CHAIN_CHK));
            }
            self.last_server_hash = server_hash;
            let mut p = 2;
            if data_len > 0 && rand_len > 0 {
                p += rand_start_pos(rand_len, &mut self.rnd_server);
            }
            let ds = dst.len();
            dst.extend_from_slice(&s[p..p + data_len]);
            self.dec.as_mut().ok_or_else(|| err(E_CHAIN_CHK))?.apply(&mut dst[ds..]);
            if self.recv_id == 1 {
                // the server's first packet starts with two bytes (its TCP MSS)
                if data_len < 2 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "ssr crashing blocked"));
                }
                dst.drain(ds..ds + 2);
            }
            self.recv_id = self.recv_id.wrapping_add(1);
            pos += length + 4;
        }
        Ok(pos)
    }
}

fn sha1v4_rand_len(size: usize) -> usize {
    if size > 1200 {
        return 0;
    }
    if size > 400 {
        return intn(256);
    }
    intn(512)
}

pub(crate) fn sha1v4_pack_data(data: &[u8], out: &mut Vec<u8>) {
    let rand_len = sha1v4_rand_len(data.len());
    let mut packed = 2 + 2 + 3 + rand_len + data.len() + 4;
    if rand_len < 128 {
        packed -= 2;
    }
    let start = out.len();
    out.extend_from_slice(&(packed as u16).to_be_bytes());
    let c = (crc32(&out[start..]) & 0xffff) as u16;
    out.extend_from_slice(&c.to_le_bytes());
    pack_rand_be(out, rand_len);
    out.extend_from_slice(data);
    let a = adler32(&out[start..]);
    out.extend_from_slice(&a.to_le_bytes());
}

fn pack_rand_be(out: &mut Vec<u8>, size: usize) {
    if size < 128 {
        out.push((size + 1) as u8);
    } else {
        out.push(255);
        out.extend_from_slice(&((size + 3) as u16).to_be_bytes());
    }
    append_rand(out, size);
}

pub(crate) fn pack_rand_le(out: &mut Vec<u8>, size: usize) {
    if size < 128 {
        out.push((size + 1) as u8);
    } else {
        out.push(255);
        out.extend_from_slice(&((size + 3) as u16).to_le_bytes());
    }
    append_rand(out, size);
}

/// `getRandDataLengthForPackData`
pub(crate) fn aes_rand_len(overhead: usize, data_len: usize, full: usize) -> usize {
    if full >= 32 * 1024 - overhead {
        return 0;
    }
    let rev = 1460 - data_len as isize - 9;
    if rev == 0 {
        return 0;
    }
    if rev < 0 {
        if rev > -1460 {
            return trapezoid_random(rev + 1460, -0.3);
        }
        return intn(32);
    }
    if data_len > 900 {
        return intn(rev as usize);
    }
    trapezoid_random(rev, -0.3)
}

// ---------------------------------------------------------------------- UDP

impl ProtoCfg {
    /// `EncodePacket` (only auth_aes128 and auth_chain wrap packets; origin
    /// and auth_sha1_v4 return the conn unchanged).
    pub fn encode_packet(&self, b: &mut Vec<u8>) {
        match self.kind {
            ProtoKind::Origin | ProtoKind::AuthSha1V4 => {}
            ProtoKind::AuthAes128 { .. } => {
                b.extend_from_slice(&self.user_id);
                let h = self.hmac(&self.user_key, b);
                b.extend_from_slice(&h[..4]);
            }
            ProtoKind::AuthChain { .. } => {
                let auth: [u8; 3] = rand_bytes();
                let md5 = hmac_md5(&self.key, &auth);
                let mut r = XorShift128Plus::default();
                r.init_from_bin(&md5);
                let rand_len = (r.next() % 127) as usize;
                let key = kdf(format!("{}{}", b64(&self.user_key), b64(&md5)).as_bytes(), 16);
                Rc4::new(&key).apply(b);
                append_rand(b, rand_len);
                b.extend_from_slice(&auth);
                let uid = u32::from_le_bytes(self.user_id) ^ u32::from_le_bytes(md5[..4].try_into().unwrap());
                b.extend_from_slice(&uid.to_le_bytes());
                let h = hmac_md5(&self.user_key, b);
                b.push(h[0]);
            }
        }
    }

    /// `DecodePacket`: returns the payload length at the front of `b`.
    pub fn decode_packet(&self, b: &mut [u8]) -> io::Result<usize> {
        match self.kind {
            ProtoKind::Origin | ProtoKind::AuthSha1V4 => Ok(b.len()),
            ProtoKind::AuthAes128 { .. } => {
                if b.len() < 4 {
                    return Err(err(E_AES_LEN));
                }
                let n = b.len() - 4;
                if self.hmac(&self.key, &b[..n])[..4] != b[n..] {
                    return Err(err(E_AES_CHK));
                }
                Ok(n)
            }
            ProtoKind::AuthChain { .. } => {
                if b.len() < 9 {
                    return Err(err(E_CHAIN_LEN));
                }
                let n = b.len();
                if hmac_md5(&self.user_key, &b[..n - 1])[0] != b[n - 1] {
                    return Err(err(E_CHAIN_CHK));
                }
                let md5 = hmac_md5(&self.key, &b[n - 8..n - 1]);
                let mut r = XorShift128Plus::default();
                r.init_from_bin(&md5);
                let rand_len = (r.next() % 127) as usize;
                if n < 8 + rand_len {
                    return Err(err(E_CHAIN_LEN));
                }
                let key = kdf(format!("{}{}", b64(&self.user_key), b64(&md5)).as_bytes(), 16);
                let w = n - 8 - rand_len;
                Rc4::new(&key).apply(&mut b[..w]);
                Ok(w)
            }
        }
    }
}

// Items the test server reuses.
pub(crate) mod shared {
    pub(crate) use super::{aes_rand_len, pack_rand_le, rand_start_pos, sha1v4_pack_data};
}
