//! OpenVPN wire pieces as mihomo's transport/openvpn has them: control
//! packet framing with tls-auth / tls-crypt / tls-crypt-v2, key method 2
//! with the TLS 1.0 PRF, PUSH_REPLY parsing, the data channel (AEAD and
//! AES-CBC + HMAC, P_DATA_V1 / P_DATA_V2) and LZO1X decompression.

use std::net::IpAddr;

use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, StreamCipher};
use parking_lot::Mutex;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use smoltcp::wire::IpCidr;

pub const KEY_ID_MASK: u8 = 0x07;

pub const P_CONTROL_HARD_RESET_CLIENT_V1: u8 = 1;
pub const P_CONTROL_HARD_RESET_SERVER_V1: u8 = 2;
pub const P_CONTROL_SOFT_RESET_V1: u8 = 3;
pub const P_CONTROL_V1: u8 = 4;
pub const P_ACK_V1: u8 = 5;
pub const P_DATA_V1: u8 = 6;
pub const P_CONTROL_HARD_RESET_CLIENT_V2: u8 = 7;
pub const P_CONTROL_HARD_RESET_SERVER_V2: u8 = 8;
pub const P_DATA_V2: u8 = 9;
pub const P_CONTROL_HARD_RESET_CLIENT_V3: u8 = 10;
pub const P_CONTROL_WKC_V1: u8 = 11;

pub const SESSION_ID_SIZE: usize = 8;
pub const HEADER_SIZE: usize = 1 + SESSION_ID_SIZE;
/// RELIABLE_ACK_SIZE.
pub const RELIABLE_ACK_SIZE: usize = 8;
/// CONTROL_SEND_ACK_MAX.
pub const CONTROL_SEND_ACK_MAX: usize = 4;
/// Receive window of the reliable layer.
pub const RELIABLE_CAPACITY: u32 = 12;
/// TLS ciphertext per P_CONTROL_V1 message.
pub const MAX_TLS_CONTROL_PAYLOAD: usize = 1100;
pub const PEER_ID_UNSET: u32 = 0xffffff;

/// OpenVPN's PING_STRING.
pub const PING: [u8; 16] = [0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48];

pub fn is_control(op: u8) -> bool {
    matches!(op, 1 | 2 | 3 | 4 | 5 | 7 | 8 | 10 | 11)
}

pub fn has_message_id(op: u8) -> bool {
    is_control(op) && op != P_ACK_V1
}

/// 0 is the first epoch, then 1..=7 cycle.
pub fn next_key_id(cur: u8) -> u8 {
    let n = (cur + 1) & KEY_ID_MASK;
    if n == 0 {
        1
    } else {
        n
    }
}

// ------------------------------------------------------------------ digests

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Digest {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Digest {
    pub fn from_auth(name: &str) -> Option<Digest> {
        Some(match name {
            "MD5" => Digest::Md5,
            "SHA1" => Digest::Sha1,
            "SHA256" => Digest::Sha256,
            "SHA384" => Digest::Sha384,
            "SHA512" => Digest::Sha512,
            _ => return None,
        })
    }

    pub fn size(self) -> usize {
        match self {
            Digest::Md5 => 16,
            Digest::Sha1 => 20,
            Digest::Sha256 => 32,
            Digest::Sha384 => 48,
            Digest::Sha512 => 64,
        }
    }
}

/// A keyed HMAC with its precomputed state.
#[derive(Clone)]
pub enum HmacKey {
    Md5(hmac::Hmac<md5::Md5>),
    Ring(ring::hmac::Key),
}

impl HmacKey {
    pub fn new(d: Digest, key: &[u8]) -> HmacKey {
        use hmac::Mac;
        let alg = match d {
            Digest::Md5 => return HmacKey::Md5(hmac::Hmac::<md5::Md5>::new_from_slice(key).expect("hmac key")),
            Digest::Sha1 => ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Digest::Sha256 => ring::hmac::HMAC_SHA256,
            Digest::Sha384 => ring::hmac::HMAC_SHA384,
            Digest::Sha512 => ring::hmac::HMAC_SHA512,
        };
        HmacKey::Ring(ring::hmac::Key::new(alg, key))
    }

    /// HMAC over the concatenation of `parts`, written to `out` (returns its length).
    pub fn sign_into(&self, parts: &[&[u8]], out: &mut [u8]) -> usize {
        use hmac::Mac;
        match self {
            HmacKey::Md5(m) => {
                let mut m = m.clone();
                for p in parts {
                    m.update(p);
                }
                let t = m.finalize().into_bytes();
                out[..16].copy_from_slice(&t);
                16
            }
            HmacKey::Ring(k) => {
                let mut c = ring::hmac::Context::with_key(k);
                for p in parts {
                    c.update(p);
                }
                let t = c.sign();
                let t = t.as_ref();
                out[..t.len()].copy_from_slice(t);
                t.len()
            }
        }
    }

    pub fn sign(&self, parts: &[&[u8]]) -> Vec<u8> {
        let mut out = [0u8; 64];
        let n = self.sign_into(parts, &mut out);
        out[..n].to_vec()
    }
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ------------------------------------------------------------- key method 2

pub struct KeySource {
    pub pre_master: [u8; 48],
    pub random1: [u8; 32],
    pub random2: [u8; 32],
}

impl KeySource {
    pub fn random() -> KeySource {
        let mut pre_master = [0u8; 48];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut pre_master);
        KeySource { pre_master, random1: rand::random(), random2: rand::random() }
    }
}

/// 64-byte key slots: cipher and HMAC keys for each direction.
#[derive(Clone)]
pub struct KeyMaterial {
    pub send_cipher: [u8; 64],
    pub send_hmac: [u8; 64],
    pub recv_cipher: [u8; 64],
    pub recv_hmac: [u8; 64],
}

fn p_hash(d: Digest, secret: &[u8], seed: &[u8], n: usize) -> Vec<u8> {
    let k = HmacKey::new(d, secret);
    let mut out = Vec::with_capacity(n + 64);
    let mut a = k.sign(&[seed]);
    while out.len() < n {
        out.extend_from_slice(&k.sign(&[&a, seed]));
        a = k.sign(&[&a]);
    }
    out.truncate(n);
    out
}

/// The TLS 1.0 PRF (MD5 xor SHA1) as OpenVPN uses it.
pub fn prf(secret: &[u8], label: &str, client_seed: &[u8], server_seed: &[u8], client_sid: &[u8], server_sid: &[u8], n: usize) -> Vec<u8> {
    let mut seed = Vec::with_capacity(label.len() + 96);
    seed.extend_from_slice(label.as_bytes());
    seed.extend_from_slice(client_seed);
    seed.extend_from_slice(server_seed);
    seed.extend_from_slice(client_sid);
    seed.extend_from_slice(server_sid);
    let split = (secret.len() + 1) / 2;
    let a = p_hash(Digest::Md5, &secret[..split], &seed, n);
    let b = p_hash(Digest::Sha1, &secret[secret.len() - split..], &seed, n);
    a.iter().zip(&b).map(|(x, y)| x ^ y).collect()
}

pub fn derive_keys(c: &KeySource, server_random1: &[u8], server_random2: &[u8], client_sid: &[u8], server_sid: &[u8]) -> KeyMaterial {
    let master = prf(&c.pre_master, "OpenVPN master secret", &c.random1, server_random1, &[], &[], 48);
    let block = prf(&master, "OpenVPN key expansion", &c.random2, server_random2, client_sid, server_sid, 256);
    let mut k = KeyMaterial { send_cipher: [0; 64], send_hmac: [0; 64], recv_cipher: [0; 64], recv_hmac: [0; 64] };
    k.send_cipher.copy_from_slice(&block[0..64]);
    k.send_hmac.copy_from_slice(&block[64..128]);
    k.recv_cipher.copy_from_slice(&block[128..192]);
    k.recv_hmac.copy_from_slice(&block[192..256]);
    k
}

fn put_string(out: &mut Vec<u8>, s: &str) {
    if s.is_empty() {
        out.extend_from_slice(&[0, 0]);
        return;
    }
    let b = s.as_bytes();
    let b = if b.len() + 1 > 0xffff { &b[..0xfffe] } else { b };
    out.extend_from_slice(&((b.len() + 1) as u16).to_be_bytes());
    out.extend_from_slice(b);
    out.push(0);
}

pub fn km2_client_record(src: &KeySource, options: &str, user: &str, pass: &str, peer_info: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 1 + 112 + options.len() + peer_info.len() + 64);
    out.extend_from_slice(&[0, 0, 0, 0, 2]);
    out.extend_from_slice(&src.pre_master);
    out.extend_from_slice(&src.random1);
    out.extend_from_slice(&src.random2);
    put_string(&mut out, options);
    put_string(&mut out, user);
    put_string(&mut out, pass);
    put_string(&mut out, peer_info);
    out
}

pub struct ServerKm2 {
    pub random1: [u8; 32],
    pub random2: [u8; 32],
    pub options: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Km2Error {
    /// More bytes are needed.
    Short,
    Fatal(String),
}

/// Reads one length-prefixed string; Err(None) = truncated.
fn read_string(b: &[u8], off: usize) -> Result<(String, usize), ()> {
    if off + 2 > b.len() {
        return Err(());
    }
    let n = u16::from_be_bytes([b[off], b[off + 1]]) as usize;
    if n == 0 {
        return Ok((String::new(), off + 2));
    }
    if off + 2 + n > b.len() {
        return Err(());
    }
    let mut raw = &b[off + 2..off + 2 + n];
    if raw.last() == Some(&0) {
        raw = &raw[..raw.len() - 1];
    }
    Ok((String::from_utf8_lossy(raw).into_owned(), off + 2 + n))
}

fn looks_like_following_control(mut b: &[u8]) -> bool {
    while let Some((0, rest)) = b.split_first() {
        b = rest;
    }
    if b.is_empty() {
        return false;
    }
    ["PUSH_REPLY", "AUTH_FAILED", "PUSH_REQUEST", "AUTH_PENDING", "INFO_PRE", "INFO", "RESTART", "HALT", "EXIT", "CR_RESPONSE"]
        .iter()
        .any(|w| b.starts_with(w.as_bytes()))
}

fn km2_str_complete(b: &[u8], off: usize) -> bool {
    if off + 2 > b.len() {
        return false;
    }
    let n = u16::from_be_bytes([b[off], b[off + 1]]) as usize;
    n == 0 || off + 2 + n <= b.len()
}

/// mihomo RecordComplete: all four strings present.
fn record_complete(b: &[u8]) -> bool {
    if b.len() < 69 || b[..4] != [0, 0, 0, 0] || b[4] & 0x0f != 2 {
        return false;
    }
    let mut off = 69;
    for _ in 0..4 {
        if !km2_str_complete(b, off) {
            return false;
        }
        off += 2 + u16::from_be_bytes([b[off], b[off + 1]]) as usize;
    }
    true
}

/// Parses the server's key method 2 record from TLS plaintext; returns it
/// with the bytes consumed. OpenVPN 2.6 may leave out the trailing strings
/// when a control message follows.
pub fn parse_server_km2(b: &[u8]) -> Result<(ServerKm2, usize), Km2Error> {
    let complete = record_complete(b);
    if b.len() < 69 {
        return Err(Km2Error::Short);
    }
    if b[..4] != [0, 0, 0, 0] {
        return Err(Km2Error::Fatal("invalid key method 2 prefix".into()));
    }
    if b[4] & 0x0f != 2 {
        return Err(Km2Error::Fatal(format!("unsupported key method {}", b[4])));
    }
    let mut r = ServerKm2 { random1: [0; 32], random2: [0; 32], options: String::new() };
    r.random1.copy_from_slice(&b[5..37]);
    r.random2.copy_from_slice(&b[37..69]);
    let (opts, mut off) = read_string(b, 69).map_err(|_| Km2Error::Short)?;
    r.options = opts;
    for _ in 0..3 {
        match read_string(b, off) {
            Ok((_, n)) => off = n,
            Err(()) if !complete && looks_like_following_control(&b[off..]) => break,
            Err(()) => return Err(Km2Error::Short),
        }
    }
    Ok((r, off))
}

// --------------------------------------------------------------- push reply

#[derive(Clone, Debug, Default)]
pub struct PushReply {
    pub prefixes: Vec<IpCidr>,
    pub routes: Vec<IpCidr>,
    pub dns: Vec<IpAddr>,
    pub peer_id: Option<u32>,
    pub redirect: bool,
    pub block_ipv6: bool,
    pub data_ciphers: Vec<String>,
    pub cipher: String,
    pub auth_token_user: String,
    pub auth_token_pass: String,
    pub continuation: u8,
    pub has_push_reply: bool,
    /// AUTH_PENDING timeout (seconds) when one was seen.
    pub auth_pending: Option<u64>,
}

impl PushReply {
    pub fn peer_id(&self) -> u32 {
        self.peer_id.unwrap_or(PEER_ID_UNSET)
    }
}

fn split_options(msg: &str) -> Vec<&str> {
    let msg = msg.trim_end_matches('\0');
    let mut parts: Vec<&str> = msg.split(',').collect();
    if parts.first() == Some(&"PUSH_REPLY") {
        parts.remove(0);
    }
    parts.into_iter().map(|p| p.trim()).filter(|p| !p.is_empty()).collect()
}

fn mask_bits(m: u32) -> Option<u8> {
    let ones = m.leading_ones();
    if m.checked_shl(ones).unwrap_or(0) != 0 {
        return None;
    }
    Some(ones as u8)
}

fn parse_v4(s: &str) -> Option<std::net::Ipv4Addr> {
    s.parse().ok()
}

/// Go netip.ParsePrefix (the address is kept as is).
pub fn parse_prefix(s: &str) -> Result<IpCidr, String> {
    let Some((a, bits)) = s.split_once('/') else { return Err(format!("netip.ParsePrefix({s:?}): no '/'")) };
    let ip: IpAddr = a.parse().map_err(|_| format!("netip.ParsePrefix({s:?}): ParseAddr({a:?}): unable to parse IP"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let n: u8 = bits
        .parse::<u8>()
        .ok()
        .filter(|n| *n <= max && !bits.starts_with('+') && !(bits.len() > 1 && bits.starts_with('0')))
        .ok_or_else(|| format!("netip.ParsePrefix({s:?}): bad bits after slash: {bits:?}"))?;
    Ok(IpCidr::new(ip.into(), n))
}

fn b64_any(s: &str) -> Result<String, String> {
    use base64::Engine;
    let s = s.trim();
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .map_err(|e| format!("illegal base64 data: {e}"))
}

/// mihomo parsePushReplyInner.
pub fn parse_push_reply(message: &str) -> Result<PushReply, String> {
    let message = message.trim_end_matches('\0');
    if !message.starts_with("PUSH_REPLY") {
        return Err(format!("unexpected openvpn push message {message:?}"));
    }
    let mut r = PushReply { has_push_reply: true, ..Default::default() };
    for opt in split_options(message) {
        let f: Vec<&str> = opt.split_whitespace().collect();
        let Some(k) = f.first() else { continue };
        match *k {
            "ifconfig" if f.len() >= 3 => {
                let a = parse_v4(f[1]).ok_or_else(|| format!("parse pushed ipv4 address {:?}: ParseAddr({:?}): unable to parse IP", f[1], f[1]))?;
                let m = parse_v4(f[2]).ok_or_else(|| format!("parse pushed ipv4 mask {:?}: ParseAddr({:?}): unable to parse IP", f[2], f[2]))?;
                // "ifconfig <local> <remote>" (net30 / p2p) gives a host prefix
                let bits = mask_bits(u32::from(m)).unwrap_or(32);
                r.prefixes.push(IpCidr::new(IpAddr::V4(a).into(), bits));
            }
            "ifconfig-ipv6" if f.len() >= 2 => {
                let p = parse_prefix(f[1]).map_err(|e| format!("parse pushed ipv6 address {:?}: {e}", f[1]))?;
                r.prefixes.push(p);
            }
            "route" if f.len() >= 3 => {
                if let (Some(a), Some(m)) = (parse_v4(f[1]), parse_v4(f[2])) {
                    if let Some(bits) = mask_bits(u32::from(m)) {
                        r.routes.push(IpCidr::new(IpAddr::V4(a).into(), bits));
                    }
                }
            }
            "route-ipv6" if f.len() >= 2 => {
                if let Ok(p) = parse_prefix(f[1]) {
                    r.routes.push(p);
                }
            }
            "dhcp-option" if f.len() >= 3 && f[1] == "DNS" => {
                if let Ok(a) = f[2].parse() {
                    r.dns.push(a);
                }
            }
            "peer-id" if f.len() >= 2 => {
                let id = f[1].parse::<u32>().ok().filter(|v| *v <= 0xffffff && !f[1].starts_with('+'));
                let id = id.ok_or_else(|| format!("parse pushed peer-id {:?}: strconv.ParseUint: parsing {:?}: invalid syntax", f[1], f[1]))?;
                r.peer_id = Some(id);
            }
            "redirect-gateway" => r.redirect = true,
            "block-ipv6" => r.block_ipv6 = true,
            "data-ciphers" | "ncp-ciphers" if f.len() >= 2 => {
                for c in f[1].split(':') {
                    let c = c.trim();
                    if !c.is_empty() {
                        r.data_ciphers.push(c.to_string());
                    }
                }
            }
            "cipher" if f.len() >= 2 => r.cipher = f[1].trim().to_string(),
            "auth-token" if f.len() >= 2 => r.auth_token_pass = f[1].trim().to_string(),
            "auth-token-user" if f.len() >= 2 => {
                r.auth_token_user = b64_any(f[1]).map_err(|e| format!("decode auth-token-user: {e}"))?;
            }
            "push-continuation" => {
                if f.len() != 2 {
                    return Err("invalid push-continuation".into());
                }
                match f[1].parse::<u8>() {
                    Ok(n) if n <= 2 => r.continuation = n,
                    _ => return Err(format!("invalid push-continuation {:?}", f[1])),
                }
            }
            _ => {}
        }
    }
    Ok(r)
}

/// AUTH_PENDING[,timeout N] (seconds, capped at 30 minutes; 60 when absent).
pub fn parse_auth_pending(msg: &str) -> Option<PushReply> {
    let rest = msg.strip_prefix("AUTH_PENDING")?;
    let rest = rest.strip_prefix(',').unwrap_or(rest);
    let mut timeout = 60u64;
    for part in rest.split(',') {
        let f: Vec<&str> = part.split_whitespace().collect();
        if f.len() != 2 || f[0] != "timeout" {
            continue;
        }
        if f[1].bytes().all(|c| c.is_ascii_digit()) && !f[1].is_empty() {
            timeout = f[1].parse::<u64>().map(|v| v.min(1800)).unwrap_or(1800);
        }
    }
    Some(PushReply { auth_pending: Some(timeout), ..Default::default() })
}

fn push_unique<T: PartialEq + Clone>(into: &mut Vec<T>, more: &[T]) {
    for m in more {
        if !into.contains(m) {
            into.push(m.clone());
        }
    }
}

/// mihomo mergePushReply(prev, next).
pub fn merge_push(prev: Option<PushReply>, next: PushReply) -> PushReply {
    let Some(prev) = prev else { return next };
    let mut n = next;
    let mut prefixes = prev.prefixes.clone();
    push_unique(&mut prefixes, &n.prefixes);
    n.prefixes = prefixes;
    let mut routes = prev.routes.clone();
    push_unique(&mut routes, &n.routes);
    n.routes = routes;
    let mut dns = prev.dns.clone();
    push_unique(&mut dns, &n.dns);
    n.dns = dns;
    let mut dc = prev.data_ciphers.clone();
    push_unique(&mut dc, &n.data_ciphers);
    n.data_ciphers = dc;
    if n.peer_id.is_none() {
        n.peer_id = prev.peer_id;
    }
    if n.cipher.is_empty() {
        n.cipher = prev.cipher;
    }
    n.redirect |= prev.redirect;
    n.block_ipv6 |= prev.block_ipv6;
    if n.auth_token_pass.is_empty() {
        n.auth_token_pass = prev.auth_token_pass;
    }
    if n.auth_token_user.is_empty() {
        n.auth_token_user = prev.auth_token_user;
    }
    if n.auth_pending.is_none() {
        n.auth_pending = prev.auth_pending;
    }
    if !n.has_push_reply {
        n.continuation = prev.continuation;
    }
    n.has_push_reply |= prev.has_push_reply;
    n
}

/// Complete NUL-terminated control messages and the incomplete rest.
pub fn split_messages(buf: &[u8]) -> (Vec<&[u8]>, &[u8]) {
    let mut msgs = Vec::new();
    let mut b = buf;
    while let Some(i) = b.iter().position(|c| *c == 0) {
        msgs.push(&b[..i]);
        b = &b[i + 1..];
    }
    (msgs, b)
}

/// mihomo controlMessageError: AUTH_FAILED, RESTART / HALT / EXIT and
/// invalid PUSH_REPLY messages.
pub fn control_message_error(buf: &[u8]) -> Option<String> {
    let (msgs, _) = split_messages(buf);
    for m in &msgs {
        if m.starts_with(b"AUTH_FAILED") {
            return Some(format!("openvpn authentication failed: {}", String::from_utf8_lossy(m).trim()));
        }
    }
    for m in &msgs {
        for p in ["RESTART", "HALT", "EXIT"] {
            if m.starts_with(p.as_bytes()) {
                return Some(format!("openvpn server terminated the control session: {}", String::from_utf8_lossy(m).trim()));
            }
        }
        if m.starts_with(b"PUSH_REPLY") {
            if let Err(e) = parse_push_reply(&String::from_utf8_lossy(m)) {
                return Some(format!("invalid openvpn push reply: {e}"));
            }
        }
    }
    None
}

/// mihomo takePushReply: the merged reply of the complete messages, the
/// rest, and whether a final PUSH_REPLY segment was seen.
pub fn take_push_reply(buf: &[u8]) -> (Option<PushReply>, Vec<u8>, bool) {
    let (msgs, rest) = split_messages(buf);
    let rest = rest.to_vec();
    if msgs.is_empty() {
        return (None, rest, false);
    }
    let mut reply: Option<PushReply> = None;
    let mut parsed = false;
    let mut continuation = false;
    let mut failed = false;
    for m in msgs {
        if m.starts_with(b"AUTH_FAILED") {
            failed = true;
            continue;
        }
        let s = String::from_utf8_lossy(m);
        if m.starts_with(b"AUTH_PENDING") {
            if let Some(r) = parse_auth_pending(&s) {
                reply = Some(merge_push(reply, r));
            }
            continue;
        }
        if m.starts_with(b"PUSH_REPLY") {
            if let Ok(r) = parse_push_reply(&s) {
                continuation = r.continuation == 2;
                reply = Some(merge_push(reply, r));
                parsed = true;
            }
        }
    }
    if failed {
        return (None, rest, false);
    }
    let done = parsed && !continuation;
    (reply, rest, done)
}

// ----------------------------------------------------------- control crypto

pub struct TlsAuth {
    digest: Digest,
    enc: HmacKey,
    dec: HmacKey,
}

impl TlsAuth {
    pub fn new(key: &[u8], dir: &str, d: Digest) -> TlsAuth {
        let (k0, k1) = (&key[..128], &key[128..256]);
        let (enc, dec) = match dir {
            "1" => (k1, k0),
            "0" => (k0, k1),
            _ => (k0, k0),
        };
        let n = d.size();
        TlsAuth { digest: d, enc: HmacKey::new(d, &enc[64..64 + n]), dec: HmacKey::new(d, &dec[64..64 + n]) }
    }
}

pub struct TlsCrypt {
    enc_key: [u8; 32],
    enc_mac: HmacKey,
    dec_key: [u8; 32],
    dec_mac: HmacKey,
}

impl TlsCrypt {
    pub fn new(key: &[u8], client: bool) -> TlsCrypt {
        let (k0, k1) = (&key[..128], &key[128..256]);
        let (enc, dec) = if client { (k1, k0) } else { (k0, k1) };
        let mut enc_key = [0u8; 32];
        enc_key.copy_from_slice(&enc[..32]);
        let mut dec_key = [0u8; 32];
        dec_key.copy_from_slice(&dec[..32]);
        TlsCrypt {
            enc_key,
            enc_mac: HmacKey::new(Digest::Sha256, &enc[64..96]),
            dec_key,
            dec_mac: HmacKey::new(Digest::Sha256, &dec[64..96]),
        }
    }
}

fn aes256_ctr(key: &[u8; 32], iv: &[u8], data: &mut [u8]) {
    let mut c = ctr::Ctr128BE::<aes::Aes256>::new(key.into(), iv.into());
    c.apply_keystream(data);
}

/// The control channel's packet protection.
pub enum Wrap {
    None,
    Auth(TlsAuth),
    Crypt(TlsCrypt),
}

impl Wrap {
    pub fn is_none(&self) -> bool {
        matches!(self, Wrap::None)
    }

    /// `header` (9 bytes) and `plain` into a wire packet.
    pub fn wrap(&self, header: &[u8], pid: u32, time: u32, plain: &[u8]) -> Vec<u8> {
        let mut p = [0u8; 8];
        p[..4].copy_from_slice(&pid.to_be_bytes());
        p[4..].copy_from_slice(&time.to_be_bytes());
        match self {
            Wrap::None => [header, plain].concat(),
            Wrap::Auth(a) => {
                let tag = a.enc.sign(&[&p, header, plain]);
                [header, &tag, &p, plain].concat()
            }
            Wrap::Crypt(c) => {
                let tag = c.enc_mac.sign(&[header, &p, plain]);
                let mut ct = plain.to_vec();
                aes256_ctr(&c.enc_key, &tag[..16], &mut ct);
                [header, &p, &tag, &ct].concat()
            }
        }
    }

    /// Returns (header, pid, time, plain).
    pub fn unwrap(&self, pkt: &[u8]) -> Option<([u8; HEADER_SIZE], u32, u32, Vec<u8>)> {
        let mut header = [0u8; HEADER_SIZE];
        match self {
            Wrap::None => {
                if pkt.len() < HEADER_SIZE + 1 {
                    return None;
                }
                header.copy_from_slice(&pkt[..HEADER_SIZE]);
                Some((header, 0, 0, pkt[HEADER_SIZE..].to_vec()))
            }
            Wrap::Auth(a) => {
                let ts = a.digest.size();
                if pkt.len() < HEADER_SIZE + ts + 8 + 1 {
                    return None;
                }
                header.copy_from_slice(&pkt[..HEADER_SIZE]);
                let tag = &pkt[HEADER_SIZE..HEADER_SIZE + ts];
                let p = &pkt[HEADER_SIZE + ts..HEADER_SIZE + ts + 8];
                let plain = &pkt[HEADER_SIZE + ts + 8..];
                let mut check = [0u8; 64];
                let n = a.dec.sign_into(&[p, &header, plain], &mut check);
                if !ct_eq(tag, &check[..n]) {
                    return None;
                }
                let pid = u32::from_be_bytes(p[..4].try_into().unwrap());
                let t = u32::from_be_bytes(p[4..].try_into().unwrap());
                Some((header, pid, t, plain.to_vec()))
            }
            Wrap::Crypt(c) => {
                if pkt.len() < HEADER_SIZE + 8 + 32 {
                    return None;
                }
                let ad = &pkt[..HEADER_SIZE + 8];
                let tag = &pkt[HEADER_SIZE + 8..HEADER_SIZE + 40];
                let mut plain = pkt[HEADER_SIZE + 40..].to_vec();
                aes256_ctr(&c.dec_key, &tag[..16], &mut plain);
                let mut check = [0u8; 64];
                let n = c.dec_mac.sign_into(&[ad, &plain], &mut check);
                if !ct_eq(tag, &check[..n]) {
                    return None;
                }
                header.copy_from_slice(&pkt[..HEADER_SIZE]);
                let pid = u32::from_be_bytes(pkt[9..13].try_into().unwrap());
                let t = u32::from_be_bytes(pkt[13..17].try_into().unwrap());
                Some((header, pid, t, plain))
            }
        }
    }
}

/// A decoded control packet.
#[derive(Debug, Clone)]
pub struct ControlPacket {
    pub opcode: u8,
    pub key_id: u8,
    pub session: [u8; 8],
    pub acks: Vec<u32>,
    pub ack_remote: [u8; 8],
    pub message_id: u32,
    pub payload: Vec<u8>,
}

/// The plaintext part of a control packet (acks, message id, payload).
pub fn encode_control_plain(op: u8, acks: &[u32], remote: &[u8; 8], msg_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + acks.len() * 4 + 8 + 4 + payload.len());
    out.push(acks.len() as u8);
    for a in acks {
        out.extend_from_slice(&a.to_be_bytes());
    }
    if !acks.is_empty() {
        out.extend_from_slice(remote);
    }
    if has_message_id(op) {
        out.extend_from_slice(&msg_id.to_be_bytes());
        out.extend_from_slice(payload);
    }
    out
}

/// mihomo DecodeControlPlain.
pub fn decode_control(header: &[u8; HEADER_SIZE], plain: &[u8]) -> Option<ControlPacket> {
    let opcode = header[0] >> 3;
    let key_id = header[0] & KEY_ID_MASK;
    if !is_control(opcode) || plain.is_empty() {
        return None;
    }
    let n = plain[0] as usize;
    if n > RELIABLE_ACK_SIZE {
        return None;
    }
    let mut off = 1;
    if plain.len() < off + n * 4 {
        return None;
    }
    let mut acks = Vec::with_capacity(n);
    for _ in 0..n {
        acks.push(u32::from_be_bytes(plain[off..off + 4].try_into().unwrap()));
        off += 4;
    }
    let mut ack_remote = [0u8; 8];
    if n > 0 {
        if plain.len() < off + 8 {
            return None;
        }
        ack_remote.copy_from_slice(&plain[off..off + 8]);
        off += 8;
    }
    let mut message_id = 0;
    let mut payload = Vec::new();
    if has_message_id(opcode) {
        if plain.len() < off + 4 {
            return None;
        }
        message_id = u32::from_be_bytes(plain[off..off + 4].try_into().unwrap());
        payload = plain[off + 4..].to_vec();
    } else if plain.len() != off {
        return None;
    }
    let mut session = [0u8; 8];
    session.copy_from_slice(&header[1..9]);
    Some(ControlPacket { opcode, key_id, session, acks, ack_remote, message_id, payload })
}

/// The tls-auth / tls-crypt receive replay window (packet_id_rec).
#[derive(Default)]
pub struct ControlReplay {
    seen: bool,
    time: u32,
    high: u32,
    bits: u64,
}

impl ControlReplay {
    pub fn check(&mut self, id: u32, t: u32) -> bool {
        if id == 0 {
            return false;
        }
        if !self.seen || t > self.time {
            *self = ControlReplay { seen: true, time: t, high: id, bits: 1 };
            return true;
        }
        if t < self.time {
            return false;
        }
        if id > self.high {
            let shift = id - self.high;
            self.bits = if shift >= 64 { 1 } else { (self.bits << shift) | 1 };
            self.high = id;
            return true;
        }
        let diff = self.high - id;
        if diff >= 64 {
            return false;
        }
        let bit = 1u64 << diff;
        if self.bits & bit != 0 {
            return false;
        }
        self.bits |= bit;
        true
    }
}

// ------------------------------------------------------------ data channel

pub fn cipher_key_length(c: &str) -> usize {
    match c {
        "AES-256-GCM" | "AES-256-CBC" | "CHACHA20-POLY1305" => 32,
        "AES-192-GCM" | "AES-192-CBC" => 24,
        _ => 16,
    }
}

pub fn is_aead(c: &str) -> bool {
    matches!(c, "AES-128-GCM" | "AES-192-GCM" | "AES-256-GCM" | "CHACHA20-POLY1305")
}

enum Aead {
    Ring(LessSafeKey),
    Aes192(Box<aes_gcm::AesGcm<aes::Aes192, aes_gcm::aead::consts::U12>>),
}

impl Aead {
    fn new(cipher: &str, key: &[u8]) -> Aead {
        use aes_gcm::KeyInit;
        let alg = match cipher {
            "AES-128-GCM" => &aead::AES_128_GCM,
            "AES-256-GCM" => &aead::AES_256_GCM,
            "CHACHA20-POLY1305" => &aead::CHACHA20_POLY1305,
            _ => return Aead::Aes192(Box::new(aes_gcm::AesGcm::new_from_slice(key).expect("aes-192 key"))),
        };
        Aead::Ring(LessSafeKey::new(UnboundKey::new(alg, key).expect("aead key")))
    }

    fn seal(&self, nonce: [u8; 12], aad: &[u8], data: &mut [u8], tag_out: &mut [u8]) {
        match self {
            Aead::Ring(k) => {
                let tag = k.seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), data).expect("seal");
                tag_out.copy_from_slice(tag.as_ref());
            }
            Aead::Aes192(k) => {
                use aes_gcm::AeadInPlace;
                let tag = k.encrypt_in_place_detached((&nonce).into(), aad, data).expect("seal");
                tag_out.copy_from_slice(&tag);
            }
        }
    }

    fn open(&self, nonce: [u8; 12], aad: &[u8], data: &mut [u8], tag: &[u8]) -> bool {
        match self {
            Aead::Ring(k) => {
                let Ok(t) = <[u8; 16]>::try_from(tag) else { return false };
                k.open_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), aead::Tag::from(t), data, 0..).is_ok()
            }
            Aead::Aes192(k) => {
                use aes_gcm::AeadInPlace;
                k.decrypt_in_place_detached((&nonce).into(), aad, data, tag.into()).is_ok()
            }
        }
    }
}

#[derive(Clone)]
enum CbcKey {
    A128([u8; 16]),
    A192([u8; 24]),
    A256([u8; 32]),
}

impl CbcKey {
    fn new(k: &[u8]) -> CbcKey {
        match k.len() {
            16 => CbcKey::A128(k.try_into().unwrap()),
            24 => CbcKey::A192(k.try_into().unwrap()),
            _ => CbcKey::A256(k[..32].try_into().unwrap()),
        }
    }

    /// Encrypts whole blocks in place.
    fn encrypt(&self, iv: &[u8; 16], data: &mut [u8]) {
        use aes::cipher::block_padding::NoPadding;
        let n = data.len();
        match self {
            CbcKey::A128(k) => drop(cbc::Encryptor::<aes::Aes128>::new(k.into(), iv.into()).encrypt_padded_mut::<NoPadding>(data, n)),
            CbcKey::A192(k) => drop(cbc::Encryptor::<aes::Aes192>::new(k.into(), iv.into()).encrypt_padded_mut::<NoPadding>(data, n)),
            CbcKey::A256(k) => drop(cbc::Encryptor::<aes::Aes256>::new(k.into(), iv.into()).encrypt_padded_mut::<NoPadding>(data, n)),
        }
    }

    fn decrypt(&self, iv: &[u8; 16], data: &mut [u8]) {
        use aes::cipher::block_padding::NoPadding;
        match self {
            CbcKey::A128(k) => drop(cbc::Decryptor::<aes::Aes128>::new(k.into(), iv.into()).decrypt_padded_mut::<NoPadding>(data)),
            CbcKey::A192(k) => drop(cbc::Decryptor::<aes::Aes192>::new(k.into(), iv.into()).decrypt_padded_mut::<NoPadding>(data)),
            CbcKey::A256(k) => drop(cbc::Decryptor::<aes::Aes256>::new(k.into(), iv.into()).decrypt_padded_mut::<NoPadding>(data)),
        }
    }
}

enum Mode {
    Aead { send: Aead, recv: Aead, send_iv: [u8; 8], recv_iv: [u8; 8] },
    Cbc { send: CbcKey, recv: CbcKey, send_mac: HmacKey, recv_mac: HmacKey, mac_size: usize },
}

struct ReplayWindow {
    seen: bool,
    highest: u32,
    window: u64,
}

/// Packet ids from here make mihomo stop using the key.
pub const PACKET_ID_LIMIT: u32 = 0xFF00_0000;

/// One data channel key (epoch).
pub struct DataKey {
    pub key_id: u8,
    header: [u8; 4],
    header_len: usize,
    mode: Mode,
    send_id: std::sync::atomic::AtomicU32,
    replay: Mutex<ReplayWindow>,
    /// A packet labelled with this key decrypted (the peer activated it).
    pub peer_active: std::sync::atomic::AtomicBool,
}

/// Space a sender must leave in front of the payload for any data key.
pub const DATA_HEADROOM: usize = 4 + 64 + 16 + 4;
/// Space after the payload (CBC padding).
pub const DATA_TAILROOM: usize = 16;

impl DataKey {
    pub fn new(km: &KeyMaterial, cipher: &str, auth: Digest, peer_id: u32, key_id: u8) -> DataKey {
        let key_id = key_id & KEY_ID_MASK;
        let klen = cipher_key_length(cipher);
        let (header, header_len) = if peer_id != PEER_ID_UNSET {
            ([(P_DATA_V2 << 3) | key_id, (peer_id >> 16) as u8, (peer_id >> 8) as u8, peer_id as u8], 4)
        } else {
            ([(P_DATA_V1 << 3) | key_id, 0, 0, 0], 1)
        };
        let mode = if is_aead(cipher) {
            let mut send_iv = [0u8; 8];
            send_iv.copy_from_slice(&km.send_hmac[..8]);
            let mut recv_iv = [0u8; 8];
            recv_iv.copy_from_slice(&km.recv_hmac[..8]);
            Mode::Aead { send: Aead::new(cipher, &km.send_cipher[..klen]), recv: Aead::new(cipher, &km.recv_cipher[..klen]), send_iv, recv_iv }
        } else {
            let n = auth.size();
            Mode::Cbc {
                send: CbcKey::new(&km.send_cipher[..klen]),
                recv: CbcKey::new(&km.recv_cipher[..klen]),
                send_mac: HmacKey::new(auth, &km.send_hmac[..n]),
                recv_mac: HmacKey::new(auth, &km.recv_hmac[..n]),
                mac_size: n,
            }
        };
        DataKey {
            key_id,
            header,
            header_len,
            mode,
            send_id: std::sync::atomic::AtomicU32::new(0),
            replay: Mutex::new(ReplayWindow { seen: false, highest: 0, window: 0 }),
            peer_active: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn nonce(iv: &[u8; 8], id: u32) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..4].copy_from_slice(&id.to_be_bytes());
        n[4..].copy_from_slice(iv);
        n
    }

    /// Encrypts `buf[start..start+len]` in place. The packet is written to
    /// `buf[out_start..start+len+pad]`; returns `(out_start, out_end)`, or
    /// None when the packet id is exhausted. Needs [`DATA_HEADROOM`] bytes
    /// before `start` and [`DATA_TAILROOM`] after the payload.
    pub fn encrypt(&self, buf: &mut [u8], start: usize, len: usize) -> Option<(usize, usize)> {
        use std::sync::atomic::Ordering;
        let id = self.send_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        if id >= PACKET_ID_LIMIT || id == 0 {
            self.send_id.store(PACKET_ID_LIMIT, Ordering::Relaxed);
            return None;
        }
        let hl = self.header_len;
        match &self.mode {
            Mode::Aead { send, send_iv, .. } => {
                let pid_at = start - 20;
                let out = pid_at - hl;
                buf[out..out + hl].copy_from_slice(&self.header[..hl]);
                buf[pid_at..pid_at + 4].copy_from_slice(&id.to_be_bytes());
                let mut aad = [0u8; 8];
                let alen = if hl == 4 {
                    aad[..4].copy_from_slice(&self.header);
                    aad[4..].copy_from_slice(&id.to_be_bytes());
                    8
                } else {
                    aad[..4].copy_from_slice(&id.to_be_bytes());
                    4
                };
                let (head, data) = buf.split_at_mut(start);
                send.seal(Self::nonce(send_iv, id), &aad[..alen], &mut data[..len], &mut head[start - 16..]);
                Some((out, start + len))
            }
            Mode::Cbc { send, send_mac, mac_size, .. } => {
                let plain_at = start - 4;
                let plain_len = 4 + len;
                let pad = 16 - plain_len % 16;
                buf[plain_at..start].copy_from_slice(&id.to_be_bytes());
                buf[start + len..start + len + pad].fill(pad as u8);
                let iv_at = plain_at - 16;
                let iv: [u8; 16] = rand::random();
                buf[iv_at..plain_at].copy_from_slice(&iv);
                send.encrypt(&iv, &mut buf[plain_at..plain_at + plain_len + pad]);
                let mac_at = iv_at - mac_size;
                let mut tag = [0u8; 64];
                send_mac.sign_into(&[&buf[iv_at..plain_at + plain_len + pad]], &mut tag);
                buf[mac_at..iv_at].copy_from_slice(&tag[..*mac_size]);
                let out = mac_at - hl;
                buf[out..out + hl].copy_from_slice(&self.header[..hl]);
                Some((out, plain_at + plain_len + pad))
            }
        }
    }

    fn header_size(pkt: &[u8]) -> Option<usize> {
        match pkt.first()? >> 3 {
            P_DATA_V1 => Some(1),
            P_DATA_V2 if pkt.len() >= 4 => Some(4),
            _ => None,
        }
    }

    /// Decrypts a data packet in place; returns the plaintext's range.
    pub fn decrypt(&self, pkt: &mut [u8]) -> Option<std::ops::Range<usize>> {
        let hs = Self::header_size(pkt)?;
        let (id, range) = match &self.mode {
            Mode::Aead { recv, recv_iv, .. } => {
                if pkt.len() < hs + 4 + 16 + 1 {
                    return None;
                }
                let id = u32::from_be_bytes(pkt[hs..hs + 4].try_into().unwrap());
                let mut aad = [0u8; 8];
                let alen = if hs == 4 {
                    aad.copy_from_slice(&pkt[..8]);
                    8
                } else {
                    aad[..4].copy_from_slice(&pkt[1..5]);
                    4
                };
                let mut tag = [0u8; 16];
                tag.copy_from_slice(&pkt[hs + 4..hs + 20]);
                if !recv.open(Self::nonce(recv_iv, id), &aad[..alen], &mut pkt[hs + 20..], &tag) {
                    return None;
                }
                (id, hs + 20..pkt.len())
            }
            Mode::Cbc { recv, recv_mac, mac_size, .. } => {
                let ms = *mac_size;
                if pkt.len() < hs + ms + 32 {
                    return None;
                }
                let mut check = [0u8; 64];
                recv_mac.sign_into(&[&pkt[hs + ms..]], &mut check);
                if !ct_eq(&pkt[hs..hs + ms], &check[..ms]) {
                    return None;
                }
                let iv: [u8; 16] = pkt[hs + ms..hs + ms + 16].try_into().unwrap();
                let ct = &mut pkt[hs + ms + 16..];
                if ct.is_empty() || ct.len() % 16 != 0 {
                    return None;
                }
                recv.decrypt(&iv, ct);
                let pad = *ct.last()? as usize;
                if pad == 0 || pad > 16 || pad > ct.len() || ct[ct.len() - pad..].iter().any(|b| *b as usize != pad) {
                    return None;
                }
                let body = ct.len() - pad;
                if body < 4 {
                    return None;
                }
                let id = u32::from_be_bytes(ct[..4].try_into().unwrap());
                let s = hs + ms + 16;
                (id, s + 4..s + body)
            }
        };
        if !self.accept(id) {
            return None;
        }
        Some(range)
    }

    fn accept(&self, id: u32) -> bool {
        let mut r = self.replay.lock();
        if !r.seen {
            *r = ReplayWindow { seen: true, highest: id, window: 1 };
            return true;
        }
        if id > r.highest {
            let shift = id - r.highest;
            r.window = if shift >= 64 { 1 } else { (r.window << shift) | 1 };
            r.highest = id;
            return true;
        }
        let diff = r.highest - id;
        if diff >= 64 {
            return false;
        }
        let bit = 1u64 << diff;
        if r.window & bit != 0 {
            return false;
        }
        r.window |= bit;
        true
    }
}

// --------------------------------------------------------------------- lzo

/// LZO1X decompression with bounds checks (OpenVPN comp-lzo payloads).
pub fn lzo1x_decompress(input: &[u8], limit: usize) -> Option<Vec<u8>> {
    struct D<'a> {
        i: &'a [u8],
        ip: usize,
        out: Vec<u8>,
        limit: usize,
    }
    impl D<'_> {
        fn next(&mut self) -> Option<usize> {
            let v = *self.i.get(self.ip)? as usize;
            self.ip += 1;
            Some(v)
        }
        fn long_length(&mut self, base: usize) -> Option<usize> {
            let mut extra = 0usize;
            loop {
                let b = *self.i.get(self.ip)?;
                if b != 0 {
                    break;
                }
                extra += 255;
                if extra > self.limit + 255 {
                    return None;
                }
                self.ip += 1;
            }
            Some(extra + base + self.next()?)
        }
        fn literals(&mut self, n: usize) -> Option<()> {
            if n > self.i.len() - self.ip || self.out.len() + n > self.limit {
                return None;
            }
            self.out.extend_from_slice(&self.i[self.ip..self.ip + n]);
            self.ip += n;
            Some(())
        }
        fn copy_match(&mut self, dist: usize, len: usize) -> Option<()> {
            if dist == 0 || dist > self.out.len() || self.out.len() + len > self.limit {
                return None;
            }
            let from = self.out.len() - dist;
            for k in 0..len {
                let b = self.out[from + k];
                self.out.push(b);
            }
            Some(())
        }
        fn trailing(&self) -> usize {
            self.i[self.ip - 2] as usize & 3
        }
    }
    #[derive(Clone, Copy)]
    enum Step {
        Instruction,
        FirstLiteralRun,
        Match,
        MatchNext,
    }
    if input.is_empty() {
        return None;
    }
    let mut d = D { i: input, ip: 0, out: Vec::with_capacity(input.len() * 2), limit };
    let mut t;
    let mut step = Step::Instruction;
    t = 0;
    if input[0] > 17 {
        t = input[0] as usize - 17;
        d.ip = 1;
        if t < 4 {
            step = Step::MatchNext;
        } else {
            d.literals(t)?;
            step = Step::FirstLiteralRun;
        }
    }
    loop {
        match step {
            Step::Instruction => {
                t = d.next()?;
                if t >= 16 {
                    step = Step::Match;
                    continue;
                }
                if t == 0 {
                    t = d.long_length(15)?;
                }
                d.literals(t + 3)?;
                step = Step::FirstLiteralRun;
            }
            Step::FirstLiteralRun => {
                t = d.next()?;
                if t >= 16 {
                    step = Step::Match;
                    continue;
                }
                let hi = d.next()?;
                let dist = 1 + 0x0800 + (t >> 2) + (hi << 2);
                d.copy_match(dist, 3)?;
                t = d.trailing();
                step = if t != 0 { Step::MatchNext } else { Step::Instruction };
            }
            Step::Match => {
                let (dist, len);
                if t >= 64 {
                    let hi = d.next()?;
                    dist = 1 + ((t >> 2) & 7) + (hi << 3);
                    len = (t >> 5) - 1 + 2;
                } else if t >= 32 {
                    let mut l = t & 31;
                    if l == 0 {
                        l = d.long_length(31)?;
                    }
                    len = l + 2;
                    let lo = d.next()?;
                    let hi = d.next()?;
                    dist = 1 + (lo >> 2) + (hi << 6);
                } else if t >= 16 {
                    let base = (t & 8) << 11;
                    let mut l = t & 7;
                    if l == 0 {
                        l = d.long_length(7)?;
                    }
                    len = l + 2;
                    let lo = d.next()?;
                    let hi = d.next()?;
                    let dd = base + (lo >> 2) + (hi << 6);
                    if dd == 0 {
                        return if d.ip == input.len() { Some(d.out) } else { None };
                    }
                    dist = dd + 0x4000;
                } else {
                    let hi = d.next()?;
                    dist = 1 + (t >> 2) + (hi << 2);
                    len = 2;
                }
                d.copy_match(dist, len)?;
                t = d.trailing();
                step = if t != 0 { Step::MatchNext } else { Step::Instruction };
            }
            Step::MatchNext => {
                d.literals(t)?;
                t = d.next()?;
                step = Step::Match;
            }
        }
    }
}

// ----------------------------------------------------------------- keys/pem

/// Go encoding/pem.Decode: the first PEM block's type and body.
pub fn pem_decode(input: &str) -> Option<(String, Vec<u8>)> {
    use base64::Engine;
    let mut rest = input;
    loop {
        let i = rest.find("-----BEGIN ")?;
        // must start a line
        if i > 0 && !rest[..i].ends_with('\n') {
            rest = &rest[i + 11..];
            continue;
        }
        let after = &rest[i + 11..];
        let Some(e) = after.find("-----") else { return None };
        let ty = &after[..e];
        let body_start = &after[e + 5..];
        let end_marker = format!("-----END {ty}-----");
        let Some(j) = body_start.find(&end_marker) else {
            rest = body_start;
            continue;
        };
        let body = &body_start[..j];
        let b64: String = body
            .lines()
            .filter(|l| !l.contains(':'))
            .flat_map(|l| l.chars())
            .filter(|c| !c.is_whitespace())
            .collect();
        match base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()) {
            Ok(b) => return Some((ty.to_string(), b)),
            Err(_) => {
                rest = &body_start[j..];
                continue;
            }
        }
    }
}

/// mihomo DecodeStaticKey ("OpenVPN Static key V1", 256 bytes of hex).
pub fn decode_static_key(block: &str) -> Result<Vec<u8>, String> {
    let mut hex_s = String::new();
    for raw in block.split('\n') {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("-----BEGIN OpenVPN Static key") || line.starts_with("-----END OpenVPN Static key") {
            continue;
        }
        hex_s.push_str(line);
    }
    let key = hex::decode(&hex_s).map_err(|e| match e {
        hex::FromHexError::OddLength => "encoding/hex: odd length hex string".to_string(),
        hex::FromHexError::InvalidHexCharacter { c, .. } => format!("encoding/hex: invalid byte: U+{:04X} {c:?}", c as u32),
        other => other.to_string(),
    })?;
    if key.len() != 256 {
        return Err(format!("invalid static key length {}, expected 256 bytes", key.len()));
    }
    Ok(key)
}

/// The tls-crypt-v2 client key: 256 bytes of key material and the wrapped key.
pub fn decode_tls_crypt_v2(pem: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
    match pem_decode(pem) {
        Some((ty, body)) if ty == "OpenVPN tls-crypt-v2 client key" => {
            if body.len() <= 256 {
                return Err("tls-crypt-v2 client PEM missing wrapped key".into());
            }
            Ok((body[..256].to_vec(), body[256..].to_vec()))
        }
        _ => Err("invalid tls-crypt-v2 client PEM".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prf_matches_tls10_vector() {
        // RFC 2246 PRF with a 48-byte secret, as OpenVPN computes it
        let secret = [0xabu8; 48];
        let out = prf(&secret, "OpenVPN master secret", &[1u8; 32], &[2u8; 32], &[], &[], 48);
        assert_eq!(out.len(), 48);
        // splitting is symmetric for even lengths: recompute by hand
        let mut seed = b"OpenVPN master secret".to_vec();
        seed.extend_from_slice(&[1u8; 32]);
        seed.extend_from_slice(&[2u8; 32]);
        let a = p_hash(Digest::Md5, &secret[..24], &seed, 48);
        let b = p_hash(Digest::Sha1, &secret[24..], &seed, 48);
        let x: Vec<u8> = a.iter().zip(&b).map(|(p, q)| p ^ q).collect();
        assert_eq!(out, x);
    }

    #[test]
    fn km2_roundtrip_and_short_records() {
        let src = KeySource::random();
        let rec = km2_client_record(&src, "V4,dev-type tun", "u", "p", "IV_VER=x\n");
        assert_eq!(&rec[..5], &[0, 0, 0, 0, 2]);
        // a server record: no pre-master
        let mut srv = vec![0, 0, 0, 0, 2];
        srv.extend_from_slice(&[7u8; 64]);
        put_string(&mut srv, "V4,dev-type tun");
        let base = srv.clone();
        put_string(&mut srv, "");
        put_string(&mut srv, "");
        put_string(&mut srv, "");
        let (r, n) = parse_server_km2(&srv).unwrap();
        assert_eq!(n, srv.len());
        assert_eq!(r.options, "V4,dev-type tun");
        // truncated: more data needed
        assert!(matches!(parse_server_km2(&srv[..srv.len() - 1]), Err(Km2Error::Short)));
        // OpenVPN 2.6 short record followed by PUSH_REPLY
        let mut short = base.clone();
        short.extend_from_slice(b"PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0\0");
        let (_, n) = parse_server_km2(&short).unwrap();
        assert_eq!(n, base.len());
        let mut bad = srv.clone();
        bad[0] = 1;
        assert!(matches!(parse_server_km2(&bad), Err(Km2Error::Fatal(_))));
    }

    #[test]
    fn push_reply_parsing() {
        let r = parse_push_reply("PUSH_REPLY,route-gateway 10.8.0.1,topology subnet,ping 10,ping-restart 120,ifconfig 10.8.0.2 255.255.255.0,ifconfig-ipv6 fd00::1000/64 fd00::1,peer-id 3,cipher AES-256-GCM,auth-token SESS_abc,auth-token-user dXNlcg==,dhcp-option DNS 1.1.1.1\0").unwrap();
        assert_eq!(r.prefixes.len(), 2);
        assert_eq!(r.prefixes[0].to_string(), "10.8.0.2/24");
        assert_eq!(r.prefixes[1].to_string(), "fd00::1000/64");
        assert_eq!(r.peer_id(), 3);
        assert_eq!(r.cipher, "AES-256-GCM");
        assert_eq!(r.auth_token_pass, "SESS_abc");
        assert_eq!(r.auth_token_user, "user");
        assert_eq!(r.dns.len(), 1);
        // net30 / p2p
        let r = parse_push_reply("PUSH_REPLY,ifconfig 10.8.0.6 10.8.0.5").unwrap();
        assert_eq!(r.prefixes[0].to_string(), "10.8.0.6/32");
        assert!(parse_push_reply("PUSH_REPLY,peer-id 99999999").is_err());
        assert!(parse_push_reply("PUSH_REPLY,push-continuation 3").is_err());
        // continuation segments
        let buf = b"PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,push-continuation 2\0PUSH_REPLY,peer-id 1,push-continuation 1\0rest";
        let (r, rest, done) = take_push_reply(buf);
        assert!(done);
        assert_eq!(rest, b"rest");
        let r = r.unwrap();
        assert_eq!(r.peer_id(), 1);
        assert_eq!(r.prefixes.len(), 1);
        let (_, _, done) = take_push_reply(b"PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,push-continuation 2\0");
        assert!(!done);
        assert!(control_message_error(b"AUTH_FAILED,bad\0").unwrap().contains("AUTH_FAILED"));
        assert!(control_message_error(b"RESTART\0").is_some());
        assert_eq!(parse_auth_pending("AUTH_PENDING,timeout 99999").unwrap().auth_pending, Some(1800));
    }

    #[test]
    fn control_wrap_roundtrip() {
        let key: Vec<u8> = (0..=255u8).collect();
        let header = [P_CONTROL_V1 << 3, 1, 2, 3, 4, 5, 6, 7, 8];
        let plain = encode_control_plain(P_CONTROL_V1, &[5, 6], &[9; 8], 7, b"hello");
        for (c, s) in [
            (Wrap::Auth(TlsAuth::new(&key, "1", Digest::Sha256)), Wrap::Auth(TlsAuth::new(&key, "0", Digest::Sha256))),
            (Wrap::Crypt(TlsCrypt::new(&key, true)), Wrap::Crypt(TlsCrypt::new(&key, false))),
            (Wrap::None, Wrap::None),
        ] {
            let pkt = c.wrap(&header, 42, 1000, &plain);
            let (h, pid, t, p) = s.unwrap(&pkt).expect("unwrap");
            assert_eq!(h, header);
            if !c.is_none() {
                assert_eq!((pid, t), (42, 1000));
            }
            let cp = decode_control(&h, &p).unwrap();
            assert_eq!(cp.acks, vec![5, 6]);
            assert_eq!(cp.message_id, 7);
            assert_eq!(cp.payload, b"hello");
            // the sender's own key does not open it (direction matters)
            if !c.is_none() {
                assert!(c.unwrap(&pkt).is_none());
            }
        }
    }

    #[test]
    fn data_channel_roundtrip_all_ciphers() {
        let mut km = KeyMaterial { send_cipher: [1; 64], send_hmac: [2; 64], recv_cipher: [1; 64], recv_hmac: [2; 64] };
        km.recv_cipher = km.send_cipher;
        km.recv_hmac = km.send_hmac;
        for cipher in ["AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "CHACHA20-POLY1305", "AES-128-CBC", "AES-192-CBC", "AES-256-CBC"] {
            for auth in [Digest::Md5, Digest::Sha1, Digest::Sha256, Digest::Sha512] {
                for peer in [PEER_ID_UNSET, 7] {
                    let k = DataKey::new(&km, cipher, auth, peer, 3);
                    for len in [0usize, 1, 15, 16, 1400] {
                        if len == 0 && is_aead(cipher) {
                            continue; // mihomo rejects empty AEAD packets
                        }
                        let payload: Vec<u8> = (0..len).map(|i| i as u8).collect();
                        let mut buf = vec![0u8; DATA_HEADROOM + len + DATA_TAILROOM];
                        buf[DATA_HEADROOM..DATA_HEADROOM + len].copy_from_slice(&payload);
                        let (s, e) = k.encrypt(&mut buf, DATA_HEADROOM, len).unwrap();
                        let mut pkt = buf[s..e].to_vec();
                        assert_eq!(pkt[0] & 7, 3);
                        assert_eq!(pkt[0] >> 3, if peer == PEER_ID_UNSET { P_DATA_V1 } else { P_DATA_V2 });
                        let r = k.decrypt(&mut pkt).unwrap_or_else(|| panic!("{cipher} {auth:?} {len}"));
                        assert_eq!(&pkt[r], &payload[..]);
                        // replay is rejected
                        let mut again = buf[s..e].to_vec();
                        assert!(k.decrypt(&mut again).is_none());
                    }
                }
            }
        }
    }

    #[test]
    fn aead_layout_matches_openvpn() {
        // P_DATA_V2 AEAD: opcode|peer-id, packet id, tag, ciphertext; the
        // nonce is packet id || implicit IV (first 8 bytes of the HMAC slot)
        let km = KeyMaterial { send_cipher: [3; 64], send_hmac: [4; 64], recv_cipher: [3; 64], recv_hmac: [4; 64] };
        let k = DataKey::new(&km, "AES-256-GCM", Digest::Sha256, 0x010203, 0);
        let mut buf = vec![0u8; DATA_HEADROOM + 5 + DATA_TAILROOM];
        buf[DATA_HEADROOM..DATA_HEADROOM + 5].copy_from_slice(b"hello");
        let (s, e) = k.encrypt(&mut buf, DATA_HEADROOM, 5).unwrap();
        let pkt = &buf[s..e];
        assert_eq!(&pkt[..8], &[9 << 3, 1, 2, 3, 0, 0, 0, 1]);
        let key = LessSafeKey::new(UnboundKey::new(&aead::AES_256_GCM, &[3; 32]).unwrap());
        let mut nonce = [4u8; 12];
        nonce[..4].copy_from_slice(&1u32.to_be_bytes());
        let mut ct = pkt[24..].to_vec();
        ct.extend_from_slice(&pkt[8..24]);
        let p = key.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(&pkt[..8]), &mut ct).unwrap();
        assert_eq!(p, b"hello");
    }

    #[test]
    fn lzo_decodes_literal_and_match_streams() {
        // literal-only stream: first byte 17 + n, then the end marker
        let mut s = vec![17 + 5];
        s.extend_from_slice(b"hello");
        s.extend_from_slice(&[0x11, 0, 0]);
        assert_eq!(lzo1x_decompress(&s, 1000).unwrap(), b"hello");
        // "abcd" then an M2 match of 4 bytes 4 back: t = ((len-1)<<5) | ((dist-1)&7)<<2
        let mut s = vec![17 + 4];
        s.extend_from_slice(b"abcd");
        let (len, dist) = (4usize, 4usize);
        s.push((((len - 1) << 5) | (((dist - 1) & 7) << 2)) as u8);
        s.push(((dist - 1) >> 3) as u8);
        s.extend_from_slice(&[0x11, 0, 0]);
        assert_eq!(lzo1x_decompress(&s, 1000).unwrap(), b"abcdabcd");
        assert!(lzo1x_decompress(&[0x11, 0, 1], 1000).is_none());
    }

    #[test]
    fn static_keys_and_pem() {
        let mut block = String::from("#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n");
        for i in 0..16 {
            block.push_str(&hex::encode([i as u8; 16]));
            block.push('\n');
        }
        block.push_str("-----END OpenVPN Static key V1-----\n");
        let k = decode_static_key(&block).unwrap();
        assert_eq!(k.len(), 256);
        assert!(decode_static_key("abcd").is_err());
        let pem = "-----BEGIN X-----\nAAEC\n-----END X-----\n";
        assert_eq!(pem_decode(pem).unwrap(), ("X".to_string(), vec![0, 1, 2]));
        assert!(pem_decode("nothing").is_none());
    }
}
