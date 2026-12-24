//! Mieru v3.38 building blocks: key derivation, the XChaCha20-Poly1305 block
//! cipher with nonce patterns and user hints, metadata, padding, the
//! low-entropy payload codec and the traffic pattern configuration.

use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use rand::Rng;
use sha2::{Digest, Sha256};

pub const NONCE: usize = 24;
pub const TAG: usize = 16;
pub const META: usize = 32;
pub const MAX_PDU: usize = 32 * 1024;
pub const MAX_SESSION_OPEN_PAYLOAD: usize = 1024;
pub const PACKET_OVERHEAD: usize = NONCE + META + TAG * 2;
pub const STREAM_OVERHEAD: usize = META + TAG * 2;
pub const DEFAULT_MTU: usize = 1400;
pub const APP_VERSION: &str = "3.38.0";

pub const OPEN_SESSION_REQUEST: u8 = 2;
pub const OPEN_SESSION_RESPONSE: u8 = 3;
pub const CLOSE_SESSION_REQUEST: u8 = 4;
pub const CLOSE_SESSION_RESPONSE: u8 = 5;
pub const DATA_C2S: u8 = 6;
pub const DATA_S2C: u8 = 7;
pub const ACK_C2S: u8 = 8;
pub const ACK_S2C: u8 = 9;
pub const DATA_C2S_LE: u8 = 10;
pub const DATA_S2C_LE: u8 = 11;

pub fn is_session_proto(p: u8) -> bool {
    (OPEN_SESSION_REQUEST..=CLOSE_SESSION_RESPONSE).contains(&p)
}
pub fn is_data_ack_proto(p: u8) -> bool {
    (DATA_C2S..=DATA_S2C_LE).contains(&p)
}
pub fn is_low_entropy_proto(p: u8) -> bool {
    p == DATA_C2S_LE || p == DATA_S2C_LE
}

// ------------------------------------------------------------------ rng

fn sha_u31(s: &str) -> u32 {
    let mut b: [u8; 32] = Sha256::digest(s.as_bytes()).into();
    b[0] &= 0x7f;
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// rng.FixedInt
pub fn fixed_int(n: i64, hint: &str) -> i64 {
    if n <= 0 {
        return 0;
    }
    sha_u31(hint) as i64 % n
}
/// rng.FixedIntV
pub fn fixed_int_v(n: i64, hint: &str) -> i64 {
    fixed_int(n, &format!("{hint} {APP_VERSION}"))
}
pub fn hostname() -> String {
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| {
        let mut buf = [0u8; 256];
        let r = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len() - 1) };
        if r != 0 {
            return String::new();
        }
        let n = buf.iter().position(|&c| c == 0).unwrap_or(0);
        String::from_utf8_lossy(&buf[..n]).into_owned()
    })
    .clone()
}
/// rng.FixedIntVH
pub fn fixed_int_vh(n: i64) -> i64 {
    fixed_int_v(n, &hostname())
}

/// math/rand Intn: [0, n)
pub fn intn(n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    rand::thread_rng().gen_range(0..n)
}
/// rng.Intn: [0, n) skewed towards small values.
pub fn scaled_intn(n: usize) -> usize {
    let base: f64 = rand::thread_rng().gen();
    (intn(n + 1) as f64 * (base * base * base).sqrt()) as usize
}

pub fn recommended_ascii_run() -> usize {
    static V: OnceLock<usize> = OnceLock::new();
    *V.get_or_init(|| 24 + fixed_int_vh(17) as usize)
}
pub fn low_entropy_padding_bit() -> u8 {
    static V: OnceLock<u8> = OnceLock::new();
    *V.get_or_init(|| fixed_int_vh(2) as u8)
}
/// scheduleIdleTime = KeyRefreshInterval + FixedIntVH(61) s
pub fn schedule_idle_time() -> std::time::Duration {
    std::time::Duration::from_secs(120 + fixed_int_vh(61) as u64)
}

// ------------------------------------------------------------- key / aead

/// cipher.HashPassword(password, username)
pub fn hash_password(password: &str, username: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(password.as_bytes());
    h.update([0u8]);
    h.update(username.as_bytes());
    h.finalize().into()
}

/// The key of `cipherList[1]` (time rounded to 2 minutes) at `unix_ns`.
pub fn derive_key(hashed: &[u8; 32], unix_ns: i128) -> [u8; 32] {
    const W: i128 = 120_000_000_000;
    let r = unix_ns.rem_euclid(W);
    let rounded = unix_ns - r + if r * 2 >= W { W } else { 0 };
    let secs = rounded.div_euclid(1_000_000_000) as i64;
    let salt: [u8; 32] = Sha256::digest((secs as u64).to_be_bytes()).into();
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(hashed, &salt, 64, &mut key);
    key
}

pub fn now_ns() -> i128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as i128).unwrap_or(0)
}
pub fn unix_minutes() -> u32 {
    (SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) / 60) as u32
}

#[derive(Clone)]
pub struct Aead(XChaCha20Poly1305);

impl Aead {
    pub fn new(key: &[u8; 32]) -> Aead {
        Aead(XChaCha20Poly1305::new(key.into()))
    }
    /// Encrypts `out[start..]` in place and appends the tag.
    pub fn seal_tail(&self, nonce: &[u8; NONCE], out: &mut Vec<u8>, start: usize) {
        let tag = self.0.encrypt_in_place_detached(XNonce::from_slice(nonce), &[], &mut out[start..]).expect("seal");
        out.extend_from_slice(&tag);
    }
    /// Appends `pt` sealed to `out`.
    pub fn seal_append(&self, nonce: &[u8; NONCE], out: &mut Vec<u8>, pt: &[u8]) {
        let s = out.len();
        out.extend_from_slice(pt);
        self.seal_tail(nonce, out, s);
    }
    /// Opens `buf` (ciphertext || tag) in place; returns the plaintext length.
    pub fn open(&self, nonce: &[u8; NONCE], buf: &mut [u8]) -> bool {
        if buf.len() < TAG {
            return false;
        }
        let n = buf.len() - TAG;
        let (ct, tag) = buf.split_at_mut(n);
        self.0.decrypt_in_place_detached(XNonce::from_slice(nonce), &[], ct, Tag::from_slice(tag)).is_ok()
    }
}

pub fn increment_nonce(n: &mut [u8; NONCE]) {
    for i in (0..NONCE).rev() {
        n[i] = n[i].wrapping_add(1);
        if n[i] != 0 {
            break;
        }
    }
}

// ---------------------------------------------------------- traffic pattern

#[derive(Clone, Debug, Default)]
pub struct NoncePattern {
    pub ty: i32,
    pub apply_all_udp: bool,
    pub min_len: i32,
    pub max_len: i32,
    pub custom: Vec<Vec<u8>>,
}

/// The effective traffic pattern (`trafficpattern.Config.Effective()`).
#[derive(Clone, Debug, Default)]
pub struct TrafficPattern {
    pub tcp_fragment: bool,
    pub tcp_fragment_max_sleep_ms: i32,
    pub nonce: NoncePattern,
    pub max_middle_padding: i32,
    pub max_end_padding: i32,
    pub low_entropy_mode: i32,
    pub low_entropy_rotation: i32,
}

#[derive(Default)]
struct RawPattern {
    seed: Option<i32>,
    unlock_all: Option<bool>,
    frag_enable: Option<bool>,
    frag_sleep: Option<i32>,
    nonce_type: Option<i32>,
    nonce_all: Option<bool>,
    nonce_min: Option<i32>,
    nonce_max: Option<i32>,
    nonce_hex: Vec<String>,
    mid_pad: Option<i32>,
    end_pad: Option<i32>,
    le_mode: Option<i32>,
    le_rot: Option<i32>,
}

struct Pb<'a> {
    b: &'a [u8],
    off: usize,
}

impl<'a> Pb<'a> {
    fn varint(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let c = *self.b.get(self.off)?;
            self.off += 1;
            v |= ((c & 0x7f) as u64) << shift;
            if c & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.varint()? as usize;
        if n > self.b.len() - self.off {
            return None;
        }
        let s = &self.b[self.off..self.off + n];
        self.off += n;
        Some(s)
    }
    fn skip(&mut self, wt: u64) -> Option<()> {
        match wt {
            0 => {
                self.varint()?;
            }
            1 => {
                if self.b.len() - self.off < 8 {
                    return None;
                }
                self.off += 8
            }
            2 => {
                self.bytes()?;
            }
            5 => {
                if self.b.len() - self.off < 4 {
                    return None;
                }
                self.off += 4
            }
            _ => return None,
        }
        Some(())
    }
    /// Iterate (field, wiretype) calling `f`, which must consume the value
    /// (returning false to skip it).
    fn each(&mut self, mut f: impl FnMut(&mut Pb<'a>, u64, u64) -> Option<bool>) -> Option<()> {
        while self.off < self.b.len() {
            let tag = self.varint()?;
            let (field, wt) = (tag >> 3, tag & 7);
            if field == 0 {
                return None;
            }
            if !f(self, field, wt)? {
                self.skip(wt)?;
            }
        }
        Some(())
    }
}

fn parse_raw(b: &[u8]) -> Option<RawPattern> {
    let mut r = RawPattern::default();
    let mut p = Pb { b, off: 0 };
    p.each(|p, f, wt| {
        Some(match (f, wt) {
            (1, 0) => {
                r.seed = Some(p.varint()? as i32);
                true
            }
            (2, 0) => {
                r.unlock_all = Some(p.varint()? != 0);
                true
            }
            (3, 2) => {
                let mut s = Pb { b: p.bytes()?, off: 0 };
                s.each(|s, f, wt| {
                    Some(match (f, wt) {
                        (1, 0) => {
                            r.frag_enable = Some(s.varint()? != 0);
                            true
                        }
                        (2, 0) => {
                            r.frag_sleep = Some(s.varint()? as i32);
                            true
                        }
                        _ => false,
                    })
                })?;
                true
            }
            (4, 2) => {
                let mut s = Pb { b: p.bytes()?, off: 0 };
                s.each(|s, f, wt| {
                    Some(match (f, wt) {
                        (1, 0) => {
                            r.nonce_type = Some(s.varint()? as i32);
                            true
                        }
                        (2, 0) => {
                            r.nonce_all = Some(s.varint()? != 0);
                            true
                        }
                        (3, 0) => {
                            r.nonce_min = Some(s.varint()? as i32);
                            true
                        }
                        (4, 0) => {
                            r.nonce_max = Some(s.varint()? as i32);
                            true
                        }
                        (5, 2) => {
                            let v = s.bytes()?;
                            r.nonce_hex.push(String::from_utf8(v.to_vec()).ok()?);
                            true
                        }
                        _ => false,
                    })
                })?;
                true
            }
            (5, 2) => {
                let mut s = Pb { b: p.bytes()?, off: 0 };
                s.each(|s, f, wt| {
                    Some(match (f, wt) {
                        (1, 0) => {
                            r.mid_pad = Some(s.varint()? as i32);
                            true
                        }
                        (2, 0) => {
                            r.end_pad = Some(s.varint()? as i32);
                            true
                        }
                        _ => false,
                    })
                })?;
                true
            }
            (6, 2) => {
                let mut s = Pb { b: p.bytes()?, off: 0 };
                s.each(|s, f, wt| {
                    Some(match (f, wt) {
                        (1, 0) => {
                            r.le_mode = Some(s.varint()? as i32);
                            true
                        }
                        (2, 0) => {
                            r.le_rot = Some(s.varint()? as i32);
                            true
                        }
                        _ => false,
                    })
                })?;
                true
            }
            _ => false,
        })
    })?;
    Some(r)
}

pub fn valid_rotation(r: i32) -> bool {
    (0..=15).contains(&r) || ((16..=240).contains(&r) && r % 16 == 0)
}

fn validate(r: &RawPattern) -> Result<(), String> {
    if let Some(v) = r.frag_sleep {
        if v < 0 {
            return Err(format!("TCPFragment maxSleepMs {v} is negative"));
        }
        if v > 100 {
            return Err(format!("TCPFragment maxSleepMs {v} exceeds maximum value 100"));
        }
    }
    if let Some(v) = r.nonce_min {
        if v < 0 {
            return Err(format!("NoncePattern minLen {v} is negative"));
        }
        if v > 12 {
            return Err(format!("NoncePattern minLen {v} exceeds maximum value 12"));
        }
    }
    if let Some(v) = r.nonce_max {
        if v < 0 {
            return Err(format!("NoncePattern maxLen {v} is negative"));
        }
        if v > 12 {
            return Err(format!("NoncePattern maxLen {v} exceeds maximum value 12"));
        }
    }
    if let (Some(a), Some(b)) = (r.nonce_min, r.nonce_max) {
        if a > b {
            return Err(format!("NoncePattern minLen {a} is greater than maxLen {b}"));
        }
    }
    for (i, h) in r.nonce_hex.iter().enumerate() {
        match hex::decode(h) {
            Err(e) => return Err(format!("NoncePattern customHexStrings[{i}] {h:?} is not a valid hex string: {e}")),
            Ok(d) if d.len() > 12 => {
                return Err(format!("NoncePattern customHexStrings[{i}] decoded length {} exceeds maximum 12 bytes", d.len()))
            }
            _ => {}
        }
    }
    for (name, v) in [("maxMiddlePaddingLen", r.mid_pad), ("maxEndPaddingLen", r.end_pad)] {
        if let Some(v) = v {
            if v < 0 {
                return Err(format!("PaddingPattern {name} {v} is negative"));
            }
            if v > 255 {
                return Err(format!("PaddingPattern {name} {v} exceeds maximum value 255"));
            }
        }
    }
    if let Some(m) = r.le_mode {
        if !(0..=4).contains(&m) {
            return Err(format!("LowEntropyPattern mode {m} is invalid"));
        }
    }
    if let Some(m) = r.le_rot {
        if !valid_rotation(m) {
            return Err(format!("LowEntropyPattern maskRotation {m} is invalid"));
        }
    }
    Ok(())
}

pub enum PatternError {
    Decode(String),
    Invalid(String),
}

/// trafficpattern.Decode + Validate + NewConfig().Effective()
pub fn parse_traffic_pattern(encoded: &str) -> Result<TrafficPattern, PatternError> {
    let raw = if encoded.is_empty() {
        RawPattern::default()
    } else {
        let b = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|e| PatternError::Decode(format!("decode base64 string failed: {e}")))?;
        parse_raw(&b).ok_or_else(|| PatternError::Decode("proto.Unmarshal() failed: proto: cannot parse invalid wire-format data".into()))?
    };
    validate(&raw).map_err(PatternError::Invalid)?;
    Ok(effective(&raw, None))
}

fn effective(r: &RawPattern, host_seed: Option<i64>) -> TrafficPattern {
    let seed = match r.seed {
        Some(s) => s as i64,
        None => host_seed.unwrap_or_else(|| fixed_int_vh(i32::MAX as i64)),
    };
    let ua = r.unlock_all.unwrap_or(false);
    let h = |k: &str| format!("{seed}:{k}");
    let mut t = TrafficPattern {
        tcp_fragment: r.frag_enable.unwrap_or_else(|| ua && fixed_int(2, &h("tcpFragment.enable")) == 1),
        tcp_fragment_max_sleep_ms: r
            .frag_sleep
            .unwrap_or_else(|| if ua { fixed_int(100, &h("tcpFragment.maxSleepMs")) as i32 + 1 } else { 0 }),
        ..Default::default()
    };
    t.nonce.ty = r.nonce_type.unwrap_or_else(|| {
        if ua {
            fixed_int(3, &h("nonce.type")) as i32
        } else {
            fixed_int(2, &h("nonce.type")) as i32 + 1
        }
    });
    t.nonce.apply_all_udp = r.nonce_all.unwrap_or_else(|| fixed_int(2, &h("nonce.applyToAllUDPPacket")) == 1);
    t.nonce.min_len = r.nonce_min.unwrap_or_else(|| {
        if ua {
            fixed_int(13, &h("nonce.minLen")) as i32
        } else {
            fixed_int(7, &h("nonce.minLen")) as i32 + 6
        }
    });
    let ml = t.nonce.min_len;
    t.nonce.max_len = r.nonce_max.unwrap_or_else(|| ml + fixed_int((13 - ml) as i64, &h("nonce.maxLen")) as i32);
    t.nonce.custom = r.nonce_hex.iter().filter_map(|x| hex::decode(x).ok()).collect();
    t.max_middle_padding = r.mid_pad.unwrap_or_else(|| (fixed_int(256, &h("padding.maxMiddlePaddingLen")) as i32 - 128).max(0));
    t.max_end_padding = r.end_pad.unwrap_or_else(|| if ua { fixed_int(256, &h("padding.maxEndPaddingLen")) as i32 } else { 255 });
    t.low_entropy_mode = r.le_mode.unwrap_or_else(|| if ua { fixed_int(5, &h("lowEntropy.mode")) as i32 } else { 0 });
    t.low_entropy_rotation = r.le_rot.unwrap_or_else(|| {
        let idx = fixed_int(31, &h("lowEntropy.maskRotation")) as i32;
        if idx <= 15 {
            idx
        } else {
            (idx - 15) * 16
        }
    });
    t
}

// ------------------------------------------------------------------ nonce

const COMMON64: &[u8; 64] = b"CCOzB3KKr9NDAgVnJcCn9ib37T1JH6vRSVx8YaNnXbfo6yFU1EHPy2r3D5LM1Qi4";

/// common.ToPrintableChar
pub fn to_printable(b: &mut [u8], begin: usize, end: usize) {
    let mut rng = rand::thread_rng();
    for c in &mut b[begin..end] {
        if !(0x20..=0x7e).contains(c) {
            let low = *c & 0x7f;
            if *c & 0x80 != 0 && (0x20..=0x7e).contains(&low) {
                *c = low;
            } else {
                *c = 0x20 + rng.gen_range(0..95u8);
            }
        }
    }
}

/// The nonce generator of one `aeadBlockCipher` (pattern state + user hint).
pub struct NonceGen {
    pattern: NoncePattern,
    implicit: bool,
    applied: bool,
    username: String,
}

impl NonceGen {
    pub fn new(pattern: &NoncePattern, implicit: bool, username: &str) -> NonceGen {
        NonceGen { pattern: pattern.clone(), implicit, applied: false, username: username.to_string() }
    }

    fn rewrite_len(&self) -> usize {
        let mut lo = self.pattern.min_len.max(0) as usize;
        let hi = (self.pattern.max_len.max(0) as usize).min(NONCE);
        if lo > hi {
            lo = hi;
        }
        if lo == hi {
            lo
        } else {
            lo + intn(hi - lo + 1)
        }
    }

    /// newNonce + addUserHintToNonce
    pub fn next(&mut self) -> [u8; NONCE] {
        let mut n = [0u8; NONCE];
        rand::thread_rng().fill(&mut n[..]);
        if !(!self.implicit && self.applied && !self.pattern.apply_all_udp) {
            match self.pattern.ty {
                1 => {
                    let l = self.rewrite_len();
                    to_printable(&mut n, 0, l);
                }
                2 => {
                    let l = self.rewrite_len();
                    for c in &mut n[..l] {
                        *c = COMMON64[(*c & 0x3f) as usize];
                    }
                }
                3 => {
                    if !self.pattern.custom.is_empty() {
                        let p = &self.pattern.custom[intn(self.pattern.custom.len())];
                        let k = p.len().min(NONCE);
                        n[..k].copy_from_slice(&p[..k]);
                    }
                }
                _ => {}
            }
            self.applied = true;
        }
        add_user_hint(&mut n, &self.username);
        n
    }
}

pub fn add_user_hint(n: &mut [u8; NONCE], username: &str) {
    if username.is_empty() {
        return;
    }
    let mut h = Sha256::new();
    h.update(username.as_bytes());
    h.update(&n[..16]);
    let o = h.finalize();
    n[NONCE - 4..].copy_from_slice(&o[..4]);
}

// ---------------------------------------------------------------- padding

/// newPadding with asciiPaddingOpts
pub fn padding_ascii(out: &mut Vec<u8>, max_len: usize, min_run: usize) -> usize {
    let min_run = min_run.min(max_len);
    let len = scaled_intn(max_len - min_run + 1) + min_run;
    let s = out.len();
    out.resize(s + len, 0);
    rand::thread_rng().fill(&mut out[s..]);
    if len > 0 && min_run > 0 {
        let begin = if len > min_run { intn(len - min_run) } else { 0 };
        to_printable(&mut out[s..], begin, begin + min_run);
    }
    len
}

/// newPadding with entropyPaddingOpts (existing data = `existing` random bytes)
pub fn padding_entropy(out: &mut Vec<u8>, max_len: usize, existing: usize) -> usize {
    const TARGET: f64 = 0.325;
    let mut rng = rand::thread_rng();
    let mut ones = 0usize;
    let mut tmp = [0u8; 64];
    let mut left = existing;
    while left > 0 {
        let k = left.min(64);
        rng.fill(&mut tmp[..k]);
        ones += tmp[..k].iter().map(|c| c.count_ones() as usize).sum::<usize>();
        left -= k;
    }
    let zeros = existing * 8 - ones;
    // lowerBit = 0 unless bit1 < bit0
    let (lower_bit, lower_count) = if ones < zeros { (1u8, ones) } else { (0u8, zeros) };
    let min_bits = ((lower_count as f64 / TARGET - (existing * 8) as f64) as i64).max(0) as usize;
    let min_bytes = min_bits.div_ceil(8);
    let len = if min_bytes >= max_len { max_len } else { scaled_intn(max_len - min_bytes + 1) + min_bytes };
    let s = out.len();
    out.resize(s + len, if lower_bit == 0 { 0xff } else { 0 });
    let flip = (((existing + len) * 8) as f64 * TARGET) as i64 - lower_count as i64;
    let flip = (flip.max(0) as usize).min(len * 8);
    for _ in 0..flip {
        let j = rng.gen_range(0..len * 8);
        if lower_bit == 0 {
            out[s + j / 8] &= !(1 << (j % 8));
        } else {
            out[s + j / 8] |= 1 << (j % 8);
        }
    }
    len
}

#[derive(Clone, Copy, PartialEq)]
pub enum PadPos {
    Middle,
    End,
}

/// maxPaddingSizeWithTrafficPattern
pub fn max_padding(tp: &TrafficPattern, mtu: usize, packet: bool, frag: usize, existing: usize, pos: PadPos) -> usize {
    let m = if !packet {
        255
    } else {
        let res = mtu as i64 - frag as i64 - PACKET_OVERHEAD as i64;
        if res <= existing as i64 {
            0
        } else {
            ((res - existing as i64) as usize).min(255)
        }
    };
    let c = match pos {
        PadPos::Middle => tp.max_middle_padding,
        PadPos::End => tp.max_end_padding,
    };
    if c < 0 {
        0
    } else {
        m.min(c as usize)
    }
}

/// buildRecommendedPaddingOpts + newPadding for session segments.
pub fn session_padding(out: &mut Vec<u8>, max_len: usize, random_len: usize, username: &str) -> usize {
    if fixed_int_v(2, username) == 0 {
        padding_ascii(out, max_len, max_len.min(recommended_ascii_run()))
    } else {
        padding_entropy(out, max_len, random_len)
    }
}

// ------------------------------------------------------------ low entropy

pub fn le_bytes_per_chunk(mode: i32) -> usize {
    match mode {
        1..=4 => mode as usize + 3,
        _ => 0,
    }
}

pub fn le_encoded_len(n: usize, mode: i32) -> usize {
    let c = le_bytes_per_chunk(mode);
    if c == 0 {
        return 0;
    }
    n.div_ceil(c) * 8
}

fn pdep(src: u64, mut mask: u64) -> u64 {
    let mut r = 0u64;
    let mut bb = 1u64;
    while mask != 0 {
        if src & bb != 0 {
            r |= mask & mask.wrapping_neg();
        }
        mask &= mask - 1;
        bb <<= 1;
    }
    r
}
fn pext(src: u64, mut mask: u64) -> u64 {
    let mut r = 0u64;
    let mut bb = 1u64;
    while mask != 0 {
        if src & mask & mask.wrapping_neg() != 0 {
            r |= bb;
        }
        mask &= mask - 1;
        bb <<= 1;
    }
    r
}
fn chunk_mask(half: u32, rotation: i32, idx: usize) -> u64 {
    let m = ((half as u64) << 32) | half as u64;
    if rotation == 0 || idx == 0 {
        return m;
    }
    let i = (idx % 64) as u32;
    if rotation <= 15 {
        m.rotate_right((i * rotation as u32) % 64)
    } else {
        m.rotate_left((i * (rotation as u32 / 16)) % 64)
    }
}
fn low_bits(n: usize) -> u64 {
    if n >= 64 {
        u64::MAX
    } else {
        (1u64 << n) - 1
    }
}

pub fn le_params_ok(mode: i32, half: u32, rotation: i32) -> bool {
    let c = le_bytes_per_chunk(mode);
    c != 0 && half.count_ones() as usize == c * 4 && valid_rotation(rotation)
}

/// encodeLowEntropyPayloadWithPaddingBit, appended to `out`.
pub fn le_encode(out: &mut Vec<u8>, src: &[u8], mode: i32, half: u32, rotation: i32, padding_bit: u8) {
    let c = le_bytes_per_chunk(mode);
    for (idx, chunk) in src.chunks(c).enumerate() {
        let n = chunk.len();
        let mut s = [0u8; 8];
        s[8 - n..].copy_from_slice(chunk);
        let source = u64::from_be_bytes(s);
        let mask = chunk_mask(half, rotation, idx);
        let data_mask = pdep(low_bits(n * 8), mask);
        let mut v = pdep(source, mask);
        if padding_bit == 1 {
            v |= !data_mask;
        }
        out.extend_from_slice(&v.to_be_bytes());
    }
}

pub fn le_decode(encoded: &[u8], extracted: usize, mode: i32, half: u32, rotation: i32) -> Option<Vec<u8>> {
    if !le_params_ok(mode, half, rotation) || encoded.len() != le_encoded_len(extracted, mode) {
        return None;
    }
    let c = le_bytes_per_chunk(mode);
    let mut out = vec![0u8; extracted];
    let mut pbit = 0u8;
    for (idx, dst) in out.chunks_mut(c).enumerate() {
        let n = dst.len();
        let v = u64::from_be_bytes(encoded[idx * 8..idx * 8 + 8].try_into().unwrap());
        let mask = chunk_mask(half, rotation, idx);
        let pad_mask = !pdep(low_bits(n * 8), mask);
        let pad = v & pad_mask;
        if idx == 0 {
            if pad == 0 {
                pbit = 0;
            } else if pad == pad_mask {
                pbit = 1;
            } else {
                return None;
            }
        } else if (pbit == 0 && pad != 0) || (pbit == 1 && pad != pad_mask) {
            return None;
        }
        let s = pext(v, mask).to_be_bytes();
        dst.copy_from_slice(&s[8 - n..]);
    }
    Some(out)
}

/// rng.Uint32WithBits
pub fn uint32_with_bits(n: usize) -> u32 {
    let mut pos: [u32; 32] = std::array::from_fn(|i| i as u32);
    let mut r = 0u32;
    for i in 0..n {
        let j = i + intn(32 - i);
        pos.swap(i, j);
        r |= 1 << pos[i];
    }
    r
}

/// maxFragmentSize
pub fn max_fragment(mtu: usize, packet: bool, le_mode: i32) -> usize {
    let plain = if packet { mtu.saturating_sub(PACKET_OVERHEAD) } else { MAX_PDU };
    let c = le_bytes_per_chunk(le_mode);
    if c == 0 {
        return plain;
    }
    if !packet {
        plain.min((65535 / 8) * c)
    } else {
        (mtu.saturating_sub(PACKET_OVERHEAD) / 8) * c
    }
}

// ---------------------------------------------------------------- metadata

pub fn session_meta(proto: u8, sid: u32, seq: u32, status: u8, payload_len: u16, suffix: u8) -> [u8; META] {
    let mut b = [0u8; META];
    b[0] = proto;
    b[2..6].copy_from_slice(&unix_minutes().to_be_bytes());
    b[6..10].copy_from_slice(&sid.to_be_bytes());
    b[10..14].copy_from_slice(&seq.to_be_bytes());
    b[14] = status;
    b[15..17].copy_from_slice(&payload_len.to_be_bytes());
    b[17] = suffix;
    b
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DataAck {
    pub proto: u8,
    pub sid: u32,
    pub seq: u32,
    pub unack: u32,
    pub window: u16,
    pub fragment: u8,
    pub prefix: u8,
    pub payload_len: u16,
    pub suffix: u8,
    pub le_mode: u8,
    pub le_mask: u32,
    pub extracted_len: u16,
    pub le_rotation: u8,
}

impl DataAck {
    pub fn marshal(&self) -> [u8; META] {
        let mut b = [0u8; META];
        b[0] = self.proto;
        let le = is_low_entropy_proto(self.proto);
        if le {
            b[1] = self.le_mode;
        }
        b[2..6].copy_from_slice(&unix_minutes().to_be_bytes());
        b[6..10].copy_from_slice(&self.sid.to_be_bytes());
        b[10..14].copy_from_slice(&self.seq.to_be_bytes());
        b[14..18].copy_from_slice(&self.unack.to_be_bytes());
        b[18..20].copy_from_slice(&self.window.to_be_bytes());
        b[20] = self.fragment;
        b[21] = self.prefix;
        b[22..24].copy_from_slice(&self.payload_len.to_be_bytes());
        b[24] = self.suffix;
        if le {
            b[25..29].copy_from_slice(&self.le_mask.to_be_bytes());
            b[29..31].copy_from_slice(&self.extracted_len.to_be_bytes());
            b[31] = self.le_rotation;
        }
        b
    }
    pub fn parse(b: &[u8]) -> DataAck {
        let be32 = |o: usize| u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let be16 = |o: usize| u16::from_be_bytes([b[o], b[o + 1]]);
        let mut d = DataAck {
            proto: b[0],
            sid: be32(6),
            seq: be32(10),
            unack: be32(14),
            window: be16(18),
            fragment: b[20],
            prefix: b[21],
            payload_len: be16(22),
            suffix: b[24],
            ..Default::default()
        };
        if is_low_entropy_proto(d.proto) {
            d.le_mode = b[1];
            d.le_mask = be32(25);
            d.extracted_len = be16(29);
            d.le_rotation = b[31];
        }
        d
    }
    pub fn le_valid(&self) -> bool {
        if self.extracted_len as usize > MAX_PDU || self.payload_len % 8 != 0 {
            return false;
        }
        if !le_params_ok(self.le_mode as i32, self.le_mask, self.le_rotation as i32) {
            return false;
        }
        if self.extracted_len == 0 {
            return self.payload_len == 0;
        }
        self.payload_len as usize == le_encoded_len(self.extracted_len as usize, self.le_mode as i32)
    }
}

/// Timestamp check of incoming metadata (within one minute).
pub fn timestamp_ok(b: &[u8]) -> bool {
    let ts = u32::from_be_bytes([b[2], b[3], b[4], b[5]]);
    let now = unix_minutes();
    ts.abs_diff(now) <= 1
}

/// Appends a sealed data segment (metadata, prefix padding, payload, suffix
/// padding). `seal(out, start)` encrypts `out[start..]` in place and appends
/// the tag (the caller decides the nonce).
#[allow(clippy::too_many_arguments)]
pub fn encode_data_segment(
    out: &mut Vec<u8>,
    tp: &TrafficPattern,
    mtu: usize,
    packet: bool,
    mut d: DataAck,
    payload: &[u8],
    mut seal: impl FnMut(&mut Vec<u8>, usize),
) {
    let le = is_low_entropy_proto(d.proto);
    if le {
        d.le_mode = tp.low_entropy_mode as u8;
        d.le_rotation = tp.low_entropy_rotation as u8;
        d.extracted_len = payload.len() as u16;
        d.payload_len = le_encoded_len(payload.len(), tp.low_entropy_mode) as u16;
        d.le_mask = uint32_with_bits(le_bytes_per_chunk(tp.low_entropy_mode) * 4);
    } else {
        d.payload_len = payload.len() as u16;
    }
    let mut p1 = Vec::new();
    let n1 = padding_ascii(&mut p1, max_padding(tp, mtu, packet, d.payload_len as usize, 0, PadPos::Middle), 0);
    let mut p2buf = Vec::new();
    let n2 = padding_ascii(&mut p2buf, max_padding(tp, mtu, packet, d.payload_len as usize, n1, PadPos::End), 0);
    d.prefix = n1 as u8;
    d.suffix = n2 as u8;
    let meta_at = out.len();
    out.extend_from_slice(&d.marshal());
    seal(out, meta_at);
    out.extend_from_slice(&p1);
    if !payload.is_empty() {
        let s = out.len();
        out.extend_from_slice(payload);
        seal(out, s);
        if le {
            let body: Vec<u8> = out[s..s + payload.len()].to_vec();
            let tag: [u8; TAG] = out[s + payload.len()..].try_into().unwrap();
            out.truncate(s);
            le_encode(out, &body, d.le_mode as i32, d.le_mask, d.le_rotation as i32, low_entropy_padding_bit());
            out.extend_from_slice(&tag);
        }
    }
    out.extend_from_slice(&p2buf);
}

/// Appends a sealed session segment.
#[allow(clippy::too_many_arguments)]
pub fn encode_session_segment(
    out: &mut Vec<u8>,
    tp: &TrafficPattern,
    mtu: usize,
    packet: bool,
    username: &str,
    proto: u8,
    sid: u32,
    seq: u32,
    status: u8,
    payload: &[u8],
    mut seal: impl FnMut(&mut Vec<u8>, usize),
) {
    let maxp = max_padding(tp, mtu, packet, payload.len(), 0, PadPos::End);
    let overhead = if packet { PACKET_OVERHEAD } else { STREAM_OVERHEAD };
    let mut pad = Vec::new();
    let plen = session_padding(&mut pad, maxp, overhead + payload.len(), username);
    let s = out.len();
    out.extend_from_slice(&session_meta(proto, sid, seq, status, payload.len() as u16, plen as u8));
    seal(out, s);
    if !payload.is_empty() {
        let s = out.len();
        out.extend_from_slice(payload);
        seal(out, s);
    }
    out.extend_from_slice(&pad);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_entropy_roundtrip() {
        for mode in 1..=4 {
            let half = uint32_with_bits(le_bytes_per_chunk(mode) * 4);
            for rot in [0, 3, 15, 16, 48, 240] {
                for bit in [0u8, 1] {
                    let src: Vec<u8> = (0..1001).map(|i| (i * 31) as u8).collect();
                    let mut enc = Vec::new();
                    le_encode(&mut enc, &src, mode, half, rot, bit);
                    assert_eq!(enc.len(), le_encoded_len(src.len(), mode));
                    assert_eq!(le_decode(&enc, src.len(), mode, half, rot).unwrap(), src);
                }
            }
        }
    }

    #[test]
    fn key_rounding() {
        // halfway rounds up; values in one window share a key
        let h = hash_password("p", "u");
        let base: i128 = 1_700_000_040 * 1_000_000_000; // multiple of 120 s
        assert_eq!(base % 120_000_000_000, 0);
        assert_eq!(derive_key(&h, base + 59_000_000_000), derive_key(&h, base));
        assert_eq!(derive_key(&h, base + 60_000_000_000), derive_key(&h, base + 120_000_000_000));
        assert_ne!(derive_key(&h, base), derive_key(&h, base + 120_000_000_000));
    }

    #[test]
    fn fixed_int_vector() {
        // sha256("a")[0..4] = ca 97 81 12 -> 0x4a978112
        assert_eq!(fixed_int(1 << 30, "a"), 0x4a978112 % (1 << 30));
    }

    #[test]
    fn pattern_parse() {
        // seed=5, unlockAll=true, padding{maxMiddlePaddingLen=10}
        let b = [0x08, 0x05, 0x10, 0x01, 0x2a, 0x02, 0x08, 0x0a];
        let s = base64::engine::general_purpose::STANDARD.encode(b);
        let tp = match parse_traffic_pattern(&s) {
            Ok(t) => t,
            Err(_) => panic!(),
        };
        assert_eq!(tp.max_middle_padding, 10);
        // invalid: padding maxEnd 300
        let b = [0x2a, 0x03, 0x10, 0xac, 0x02];
        let s = base64::engine::general_purpose::STANDARD.encode(b);
        assert!(matches!(parse_traffic_pattern(&s), Err(PatternError::Invalid(_))));
        assert!(matches!(parse_traffic_pattern("!!"), Err(PatternError::Decode(_))));
    }

    #[test]
    fn metadata_layout() {
        let d = DataAck { proto: DATA_C2S, sid: 7, seq: 9, unack: 3, window: 100, fragment: 2, prefix: 4, payload_len: 10, suffix: 5, ..Default::default() };
        let b = d.marshal();
        let p = DataAck::parse(&b);
        assert_eq!((p.sid, p.seq, p.unack, p.window, p.fragment, p.prefix, p.payload_len, p.suffix), (7, 9, 3, 100, 2, 4, 10, 5));
        assert!(timestamp_ok(&b));
    }
}
