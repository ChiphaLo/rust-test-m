//! The TLS 1.3 client side of a QUIC handshake authenticated with JLS
//! (ShadowQUIC, metacubex/jls-tls). rustls cannot choose the ClientHello
//! random, which JLS derives from the rest of the hello, so this module is
//! a small sans-I/O TLS 1.3 client plugged into quinn as its crypto
//! session; packet protection uses ring.
//!
//! JLS: random = AES-256-GCM(key = SHA256(password || H), nonce =
//! SHA256(username || H)).Seal(random[:16]) where H is the ClientHello
//! with a zeroed random. The server proves the same over its ServerHello;
//! its certificate is camouflage and is not verified (as in jls-tls once
//! JLS authenticated). Not supported: HelloRetryRequest (JLS v3 forbids
//! it), PSK / 0-RTT, client certificates.

use std::any::Any;
use std::sync::Arc;

use aes_gcm::aead::consts::U32;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::aes::Aes256;
use aes_gcm::AesGcm;
use bytes::BytesMut;
use quinn_proto::crypto::{self, CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectError, ConnectionId, Side, TransportError, TransportErrorCode};
use ring::aead::{self, quic as rquic, LessSafeKey, Nonce, UnboundKey};
use ring::{agreement, digest, hkdf, hmac};
use sha2::{Digest, Sha256};

use crate::quicv2::header_to_v2;

const TLS13_AES_128_GCM_SHA256: u16 = 0x1301;
const TLS13_AES_256_GCM_SHA384: u16 = 0x1302;
const TLS13_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];
const INITIAL_SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
];
const RETRY_KEY_V1: [u8; 16] = [0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e];
const RETRY_NONCE_V1: [u8; 12] = [0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb];
const RETRY_KEY_V2: [u8; 16] = [0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7b, 0xa5, 0xdd];
const RETRY_NONCE_V2: [u8; 12] = [0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a];

const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C,
    0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

// ------------------------------------------------------------- JLS

fn jls_cipher(user: &str, pass: &str, auth: &[u8]) -> (AesGcm<Aes256, U32>, [u8; 32]) {
    let mut h = Sha256::new();
    h.update(user.as_bytes());
    h.update(auth);
    let nonce: [u8; 32] = h.finalize().into();
    let mut h = Sha256::new();
    h.update(pass.as_bytes());
    h.update(auth);
    let key: [u8; 32] = h.finalize().into();
    (AesGcm::<Aes256, U32>::new(&key.into()), nonce)
}

fn forbidden_suffix(r: &[u8]) -> bool {
    let s = &r[24..];
    s == b"DOWNGRD\x01" || s == b"DOWNGRD\x00" || s == &HRR_RANDOM[24..]
}

/// jls-tls jlsBuildFakeRandom.
pub fn jls_fake_random(user: &str, pass: &str, seed16: &[u8], auth: &[u8]) -> [u8; 32] {
    let (c, nonce) = jls_cipher(user, pass, auth);
    let mut seed = seed16.to_vec();
    loop {
        let ct = c.encrypt((&nonce).into(), &seed[..]).expect("aes-gcm");
        let mut out = [0u8; 32];
        out.copy_from_slice(&ct);
        if !forbidden_suffix(&out) {
            return out;
        }
        seed = rand::random::<[u8; 16]>().to_vec();
    }
}

/// jls-tls jlsCheckFakeRandom.
pub fn jls_check(user: &str, pass: &str, fake: &[u8], auth: &[u8]) -> bool {
    if fake.len() != 32 {
        return false;
    }
    let (c, nonce) = jls_cipher(user, pass, auth);
    matches!(c.decrypt((&nonce).into(), fake), Ok(p) if p.len() == 16)
}

// ------------------------------------------------------------- key schedule

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Suite {
    Aes128,
    Aes256,
    Chacha,
}

impl Suite {
    fn from_id(id: u16) -> Option<Suite> {
        match id {
            TLS13_AES_128_GCM_SHA256 => Some(Suite::Aes128),
            TLS13_AES_256_GCM_SHA384 => Some(Suite::Aes256),
            TLS13_CHACHA20_POLY1305_SHA256 => Some(Suite::Chacha),
            _ => None,
        }
    }
    fn hkdf(self) -> hkdf::Algorithm {
        if self == Suite::Aes256 {
            hkdf::HKDF_SHA384
        } else {
            hkdf::HKDF_SHA256
        }
    }
    fn hmac(self) -> hmac::Algorithm {
        if self == Suite::Aes256 {
            hmac::HMAC_SHA384
        } else {
            hmac::HMAC_SHA256
        }
    }
    fn digest(self) -> &'static digest::Algorithm {
        if self == Suite::Aes256 {
            &digest::SHA384
        } else {
            &digest::SHA256
        }
    }
    fn hash_len(self) -> usize {
        self.digest().output_len()
    }
    fn aead(self) -> &'static aead::Algorithm {
        match self {
            Suite::Aes128 => &aead::AES_128_GCM,
            Suite::Aes256 => &aead::AES_256_GCM,
            Suite::Chacha => &aead::CHACHA20_POLY1305,
        }
    }
    fn hp(self) -> &'static rquic::Algorithm {
        match self {
            Suite::Aes128 => &rquic::AES_128,
            Suite::Aes256 => &rquic::AES_256,
            Suite::Chacha => &rquic::CHACHA20,
        }
    }
    fn key_len(self) -> usize {
        self.aead().key_len()
    }
}

struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label (RFC 8446 §7.1).
pub fn expand_label(alg: hkdf::Algorithm, secret: &[u8], label: &[u8], ctx: &[u8], len: usize) -> Vec<u8> {
    let prk = hkdf::Prk::new_less_safe(alg, secret);
    let l = (len as u16).to_be_bytes();
    let ll = [(6 + label.len()) as u8];
    let cl = [ctx.len() as u8];
    let info: [&[u8]; 6] = [&l, &ll, b"tls13 ", label, &cl, ctx];
    let okm = prk.expand(&info, Len(len)).expect("hkdf expand");
    let mut out = vec![0u8; len];
    okm.fill(&mut out).expect("hkdf fill");
    out
}

fn extract(alg: hkdf::Algorithm, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    // HKDF-Extract = HMAC(salt, ikm)
    let halg = if alg == hkdf::HKDF_SHA384 { hmac::HMAC_SHA384 } else { hmac::HMAC_SHA256 };
    let k = hmac::Key::new(halg, salt);
    hmac::sign(&k, ikm).as_ref().to_vec()
}

// ------------------------------------------------------------- packet keys

struct PKey {
    key: LessSafeKey,
    iv: [u8; 12],
    suite: Suite,
    v2: bool,
}

impl PKey {
    fn nonce(&self, pn: u64) -> Nonce {
        let mut n = self.iv;
        for (i, b) in pn.to_be_bytes().iter().enumerate() {
            n[4 + i] ^= b;
        }
        Nonce::assume_unique_for_key(n)
    }
}

impl PacketKey for PKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, rest) = buf.split_at_mut(header_len);
        let tag_len = self.key.algorithm().tag_len();
        let plen = rest.len() - tag_len;
        let (payload, tag_out) = rest.split_at_mut(plen);
        let tag = if self.v2 && header[0] & 0x80 != 0 {
            let mut h = header.to_vec();
            header_to_v2(&mut h);
            self.key.seal_in_place_separate_tag(self.nonce(packet), aead::Aad::from(&h[..]), payload)
        } else {
            self.key.seal_in_place_separate_tag(self.nonce(packet), aead::Aad::from(&*header), payload)
        }
        .expect("seal");
        tag_out.copy_from_slice(tag.as_ref());
    }

    fn decrypt(&self, packet: u64, header: &[u8], payload: &mut BytesMut) -> Result<(), CryptoError> {
        let plain_len = if self.v2 && header[0] & 0x80 != 0 {
            let mut h = header.to_vec();
            header_to_v2(&mut h);
            self.key.open_in_place(self.nonce(packet), aead::Aad::from(&h[..]), payload.as_mut()).map_err(|_| CryptoError)?.len()
        } else {
            self.key.open_in_place(self.nonce(packet), aead::Aad::from(header), payload.as_mut()).map_err(|_| CryptoError)?.len()
        };
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.key.algorithm().tag_len()
    }
    fn confidentiality_limit(&self) -> u64 {
        if self.suite == Suite::Chacha {
            u64::MAX
        } else {
            1 << 23
        }
    }
    fn integrity_limit(&self) -> u64 {
        if self.suite == Suite::Chacha {
            1 << 36
        } else {
            1 << 52
        }
    }
}

struct HKey(rquic::HeaderProtectionKey);

impl HKey {
    fn xor(&self, pn_offset: usize, packet: &mut [u8], decrypt: bool) {
        let sample_off = pn_offset + 4;
        let n = self.0.algorithm().sample_len();
        let mask = match self.0.new_mask(&packet[sample_off..sample_off + n]) {
            Ok(m) => m,
            Err(_) => return,
        };
        let long = packet[0] & 0x80 != 0;
        let bits = if long { 0x0f } else { 0x1f };
        let first = packet[0];
        let pn_len = if decrypt {
            ((first ^ (mask[0] & bits)) & 0x03) as usize + 1
        } else {
            (first & 0x03) as usize + 1
        };
        packet[0] ^= mask[0] & bits;
        for i in 0..pn_len {
            packet[pn_offset + i] ^= mask[1 + i];
        }
    }
}

impl HeaderKey for HKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.xor(pn_offset, packet, true)
    }
    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.xor(pn_offset, packet, false)
    }
    fn sample_size(&self) -> usize {
        self.0.algorithm().sample_len()
    }
}

fn labels(v2: bool) -> (&'static [u8], &'static [u8], &'static [u8], &'static [u8]) {
    if v2 {
        // quic-go (and so every mihomo peer) derives key updates with
        // "quic ku" in both versions, not RFC 9369's "quicv2 ku".
        (b"quicv2 key", b"quicv2 iv", b"quicv2 hp", b"quic ku")
    } else {
        (b"quic key", b"quic iv", b"quic hp", b"quic ku")
    }
}

fn packet_key(suite: Suite, secret: &[u8], v2: bool) -> PKey {
    let (kl, il, _, _) = labels(v2);
    let alg = suite.hkdf();
    let key = expand_label(alg, secret, kl, b"", suite.key_len());
    let iv = expand_label(alg, secret, il, b"", 12);
    let mut ivb = [0u8; 12];
    ivb.copy_from_slice(&iv);
    PKey { key: LessSafeKey::new(UnboundKey::new(suite.aead(), &key).expect("aead key")), iv: ivb, suite, v2 }
}

fn header_key(suite: Suite, secret: &[u8], v2: bool) -> HKey {
    let (_, _, hl, _) = labels(v2);
    let hp = expand_label(suite.hkdf(), secret, hl, b"", suite.key_len());
    HKey(rquic::HeaderProtectionKey::new(suite.hp(), &hp).expect("hp key"))
}

fn keys(suite: Suite, local: &[u8], remote: &[u8], v2: bool) -> Keys {
    Keys {
        header: KeyPair { local: Box::new(header_key(suite, local, v2)), remote: Box::new(header_key(suite, remote, v2)) },
        packet: KeyPair { local: Box::new(packet_key(suite, local, v2)), remote: Box::new(packet_key(suite, remote, v2)) },
    }
}

pub fn initial_keys(v2: bool, dcid: &[u8], side: Side) -> Keys {
    let salt: &[u8] = if v2 { &INITIAL_SALT_V2 } else { &INITIAL_SALT_V1 };
    let init = extract(hkdf::HKDF_SHA256, salt, dcid);
    let c = expand_label(hkdf::HKDF_SHA256, &init, b"client in", b"", 32);
    let s = expand_label(hkdf::HKDF_SHA256, &init, b"server in", b"", 32);
    match side {
        Side::Client => keys(Suite::Aes128, &c, &s, v2),
        Side::Server => keys(Suite::Aes128, &s, &c, v2),
    }
}

// ------------------------------------------------------------- config

pub struct JlsConfig {
    pub username: String,
    pub password: String,
    pub alpn: Vec<String>,
    pub v2: bool,
}

impl crypto::ClientConfig for JlsConfig {
    fn start_session(self: Arc<Self>, _version: u32, server_name: &str, params: &TransportParameters) -> Result<Box<dyn crypto::Session>, ConnectError> {
        let mut tp = Vec::new();
        params.write(&mut tp);
        Ok(Box::new(JlsSession::new(self, server_name, tp)))
    }
}

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
enum State {
    Start,
    ServerHello,
    EncryptedExtensions,
    CertOrFinished,
    CertVerify,
    Finished,
    SendFinished,
    Done,
}

pub struct JlsSession {
    cfg: Arc<JlsConfig>,
    state: State,
    hello: Vec<u8>,
    priv_key: Option<agreement::EphemeralPrivateKey>,
    transcript: Vec<u8>,
    inbuf: Vec<u8>,
    suite: Suite,
    hs_secret: Vec<u8>,
    c_hs: Vec<u8>,
    s_hs: Vec<u8>,
    c_ap: Vec<u8>,
    s_ap: Vec<u8>,
    exporter: Vec<u8>,
    pending_hs_keys: bool,
    client_finished: Vec<u8>,
    server_tp: Option<Vec<u8>>,
    alpn: Option<Vec<u8>>,
    got_hs_data: bool,
}

/// Handshake data reported to quinn users.
pub struct HandshakeData {
    pub protocol: Option<Vec<u8>>,
}

fn crypto_err(alert: u8, reason: &str) -> TransportError {
    TransportError { code: TransportErrorCode::crypto(alert), frame: None, reason: reason.into() }
}

fn put_u16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_be_bytes());
}
fn put_ext(v: &mut Vec<u8>, ty: u16, body: &[u8]) {
    put_u16(v, ty);
    put_u16(v, body.len() as u16);
    v.extend_from_slice(body);
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TransportError> {
        if self.0.len() < n {
            return Err(crypto_err(50, "tls: decode error"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, TransportError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, TransportError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    #[allow(dead_code)]
    fn u24(&mut self) -> Result<usize, TransportError> {
        let b = self.take(3)?;
        Ok(((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize)
    }
}

impl JlsSession {
    fn new(cfg: Arc<JlsConfig>, server_name: &str, tp: Vec<u8>) -> JlsSession {
        let rng = ring::rand::SystemRandom::new();
        let priv_key = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng).expect("x25519");
        let pub_key = priv_key.compute_public_key().expect("x25519 pub");
        let hello = build_client_hello(&cfg, server_name, pub_key.as_ref(), &tp);
        JlsSession {
            cfg,
            state: State::Start,
            hello,
            priv_key: Some(priv_key),
            transcript: Vec::new(),
            inbuf: Vec::new(),
            suite: Suite::Aes128,
            hs_secret: Vec::new(),
            c_hs: Vec::new(),
            s_hs: Vec::new(),
            c_ap: Vec::new(),
            s_ap: Vec::new(),
            exporter: Vec::new(),
            pending_hs_keys: false,
            client_finished: Vec::new(),
            server_tp: None,
            alpn: None,
            got_hs_data: false,
        }
    }

    fn th(&self) -> Vec<u8> {
        digest::digest(self.suite.digest(), &self.transcript).as_ref().to_vec()
    }

    fn derive_secret(&self, secret: &[u8], label: &[u8], hash: &[u8]) -> Vec<u8> {
        expand_label(self.suite.hkdf(), secret, label, hash, self.suite.hash_len())
    }

    fn on_server_hello(&mut self, msg: &[u8]) -> Result<(), TransportError> {
        let mut r = Reader(&msg[4..]);
        let _ver = r.u16()?;
        let random = r.take(32)?.to_vec();
        if random == HRR_RANDOM {
            return Err(crypto_err(40, "tls: jls does not permit HelloRetryRequest"));
        }
        let sid_len = r.u8()? as usize;
        r.take(sid_len)?;
        let suite_id = r.u16()?;
        let _comp = r.u8()?;
        let suite = Suite::from_id(suite_id).ok_or_else(|| crypto_err(47, "tls: server chose an unconfigured cipher suite"))?;
        let ext_len = r.u16()? as usize;
        let mut ex = Reader(r.take(ext_len)?);
        let mut share: Option<Vec<u8>> = None;
        let mut version_ok = false;
        while !ex.0.is_empty() {
            let ty = ex.u16()?;
            let l = ex.u16()? as usize;
            let mut body = Reader(ex.take(l)?);
            match ty {
                43 => version_ok = body.u16()? == 0x0304,
                51 => {
                    let group = body.u16()?;
                    if group != 0x001d {
                        return Err(crypto_err(47, "tls: server selected unsupported group"));
                    }
                    let kl = body.u16()? as usize;
                    share = Some(body.take(kl)?.to_vec());
                }
                _ => {}
            }
        }
        if !version_ok {
            return Err(crypto_err(70, "tls: server did not select TLS 1.3"));
        }
        let share = share.ok_or_else(|| crypto_err(109, "tls: server did not send a key share"))?;
        // JLS: the server must prove the password in its random
        let mut auth = msg.to_vec();
        auth[6..38].fill(0);
        if !jls_check(&self.cfg.username, &self.cfg.password, &random, &auth) {
            return Err(crypto_err(42, "tls: jls authentication failed"));
        }
        self.suite = suite;
        self.transcript.extend_from_slice(msg);
        let pk = self.priv_key.take().ok_or_else(|| crypto_err(80, "tls: internal error"))?;
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, share);
        let shared = agreement::agree_ephemeral(pk, &peer, |s| s.to_vec()).map_err(|_| crypto_err(47, "tls: bad key share"))?;
        let hl = suite.hash_len();
        let zeros = vec![0u8; hl];
        let early = extract(suite.hkdf(), &zeros, &zeros);
        let empty_hash = digest::digest(suite.digest(), b"").as_ref().to_vec();
        let derived = self.derive_secret(&early, b"derived", &empty_hash);
        self.hs_secret = extract(suite.hkdf(), &derived, &shared);
        let th = self.th();
        self.c_hs = self.derive_secret(&self.hs_secret, b"c hs traffic", &th);
        self.s_hs = self.derive_secret(&self.hs_secret, b"s hs traffic", &th);
        self.pending_hs_keys = true;
        Ok(())
    }

    fn on_encrypted_extensions(&mut self, msg: &[u8]) -> Result<(), TransportError> {
        let mut r = Reader(&msg[4..]);
        let l = r.u16()? as usize;
        let mut ex = Reader(r.take(l)?);
        while !ex.0.is_empty() {
            let ty = ex.u16()?;
            let l = ex.u16()? as usize;
            let body = ex.take(l)?;
            match ty {
                16 => {
                    let mut b = Reader(body);
                    let _list = b.u16()?;
                    let pl = b.u8()? as usize;
                    self.alpn = Some(b.take(pl)?.to_vec());
                }
                0x39 => self.server_tp = Some(body.to_vec()),
                _ => {}
            }
        }
        if self.server_tp.is_none() {
            return Err(crypto_err(109, "tls: server did not send QUIC transport parameters"));
        }
        if let Some(a) = &self.alpn {
            if !self.cfg.alpn.iter().any(|x| x.as_bytes() == &a[..]) {
                return Err(crypto_err(120, "tls: server selected unadvertised ALPN protocol"));
            }
        }
        self.transcript.extend_from_slice(msg);
        self.got_hs_data = true;
        Ok(())
    }

    fn on_finished(&mut self, msg: &[u8]) -> Result<(), TransportError> {
        let suite = self.suite;
        let fk = expand_label(suite.hkdf(), &self.s_hs, b"finished", b"", suite.hash_len());
        let expect = hmac::sign(&hmac::Key::new(suite.hmac(), &fk), &self.th());
        if msg.len() != 4 + suite.hash_len() || !ring_eq(&msg[4..], expect.as_ref()) {
            return Err(crypto_err(51, "tls: invalid server finished hash"));
        }
        self.transcript.extend_from_slice(msg);
        let th = self.th();
        let empty_hash = digest::digest(suite.digest(), b"").as_ref().to_vec();
        let derived = self.derive_secret(&self.hs_secret, b"derived", &empty_hash);
        let zeros = vec![0u8; suite.hash_len()];
        let master = extract(suite.hkdf(), &derived, &zeros);
        self.c_ap = self.derive_secret(&master, b"c ap traffic", &th);
        self.s_ap = self.derive_secret(&master, b"s ap traffic", &th);
        self.exporter = self.derive_secret(&master, b"exp master", &th);
        // client Finished
        let fk = expand_label(suite.hkdf(), &self.c_hs, b"finished", b"", suite.hash_len());
        let vd = hmac::sign(&hmac::Key::new(suite.hmac(), &fk), &th);
        let mut fin = vec![20u8, 0, 0, vd.as_ref().len() as u8];
        fin.extend_from_slice(vd.as_ref());
        self.transcript.extend_from_slice(&fin);
        self.client_finished = fin;
        Ok(())
    }

    fn process(&mut self) -> Result<(), TransportError> {
        loop {
            if self.inbuf.len() < 4 {
                return Ok(());
            }
            let len = ((self.inbuf[1] as usize) << 16) | ((self.inbuf[2] as usize) << 8) | self.inbuf[3] as usize;
            if self.inbuf.len() < 4 + len {
                if len > 1 << 20 {
                    return Err(crypto_err(50, "tls: handshake message too large"));
                }
                return Ok(());
            }
            let msg: Vec<u8> = self.inbuf.drain(..4 + len).collect();
            let ty = msg[0];
            match (self.state, ty) {
                (State::ServerHello, 2) => {
                    self.on_server_hello(&msg)?;
                    self.state = State::EncryptedExtensions;
                }
                (State::EncryptedExtensions, 8) => {
                    self.on_encrypted_extensions(&msg)?;
                    self.state = State::CertOrFinished;
                }
                (State::CertOrFinished, 13) => return Err(crypto_err(10, "tls: client certificates are not supported")),
                (State::CertOrFinished, 11) => {
                    self.transcript.extend_from_slice(&msg);
                    self.state = State::CertVerify;
                }
                (State::CertVerify, 15) => {
                    // camouflage certificate: not verified once JLS authenticated
                    self.transcript.extend_from_slice(&msg);
                    self.state = State::Finished;
                }
                (State::CertOrFinished, 20) | (State::Finished, 20) => {
                    self.on_finished(&msg)?;
                    self.state = State::SendFinished;
                }
                (State::Done, 4) | (State::SendFinished, 4) => {} // NewSessionTicket
                (State::Done, _) | (State::SendFinished, _) => {}
                _ => return Err(crypto_err(10, "tls: unexpected handshake message")),
            }
        }
    }
}

fn ring_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Build the ClientHello handshake message and replace its random with the
/// JLS proof.
fn build_client_hello(cfg: &JlsConfig, server_name: &str, x25519_pub: &[u8], tp: &[u8]) -> Vec<u8> {
    let mut ext = Vec::new();
    let host = server_name.trim_start_matches('[').trim_end_matches(']');
    if host.parse::<std::net::IpAddr>().is_err() && !host.is_empty() {
        let mut sn = Vec::new();
        put_u16(&mut sn, (host.len() + 3) as u16);
        sn.push(0);
        put_u16(&mut sn, host.len() as u16);
        sn.extend_from_slice(host.as_bytes());
        put_ext(&mut ext, 0, &sn);
    }
    put_ext(&mut ext, 10, &[0, 2, 0x00, 0x1d]); // supported_groups: x25519
    let sigs: [u16; 9] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807];
    let mut sa = Vec::new();
    put_u16(&mut sa, (sigs.len() * 2) as u16);
    for s in sigs {
        put_u16(&mut sa, s);
    }
    put_ext(&mut ext, 13, &sa);
    if !cfg.alpn.is_empty() {
        let mut list = Vec::new();
        for a in &cfg.alpn {
            list.push(a.len() as u8);
            list.extend_from_slice(a.as_bytes());
        }
        let mut al = Vec::new();
        put_u16(&mut al, list.len() as u16);
        al.extend_from_slice(&list);
        put_ext(&mut ext, 16, &al);
    }
    put_ext(&mut ext, 43, &[2, 0x03, 0x04]); // supported_versions: TLS 1.3
    put_ext(&mut ext, 45, &[1, 1]); // psk_key_exchange_modes: psk_dhe_ke
    let mut ks = Vec::new();
    put_u16(&mut ks, (4 + x25519_pub.len()) as u16);
    put_u16(&mut ks, 0x001d);
    put_u16(&mut ks, x25519_pub.len() as u16);
    ks.extend_from_slice(x25519_pub);
    put_ext(&mut ext, 51, &ks);
    put_ext(&mut ext, 0x39, tp);

    let mut body = Vec::new();
    put_u16(&mut body, 0x0303);
    body.extend_from_slice(&[0u8; 32]); // random, filled below
    body.push(0); // legacy_session_id: empty in QUIC
    put_u16(&mut body, 6);
    put_u16(&mut body, TLS13_AES_128_GCM_SHA256);
    put_u16(&mut body, TLS13_AES_256_GCM_SHA384);
    put_u16(&mut body, TLS13_CHACHA20_POLY1305_SHA256);
    body.extend_from_slice(&[1, 0]); // compression: null
    put_u16(&mut body, ext.len() as u16);
    body.extend_from_slice(&ext);
    let mut msg = vec![1u8, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
    msg.extend_from_slice(&body);
    let seed: [u8; 16] = rand::random();
    let fake = jls_fake_random(&cfg.username, &cfg.password, &seed, &msg);
    msg[6..38].copy_from_slice(&fake);
    msg
}

impl crypto::Session for JlsSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        initial_keys(self.cfg.v2, dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_hs_data {
            return None;
        }
        Some(Box::new(HandshakeData { protocol: self.alpn.clone() }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        self.state != State::Done
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        let had = self.got_hs_data;
        self.inbuf.extend_from_slice(buf);
        self.process()?;
        Ok(!had && self.got_hs_data)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        match &self.server_tp {
            None => Ok(None),
            Some(b) => TransportParameters::read(Side::Client, &mut &b[..]).map(Some).map_err(Into::into),
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        match self.state {
            State::Start => {
                buf.extend_from_slice(&self.hello);
                self.transcript.extend_from_slice(&self.hello);
                self.state = State::ServerHello;
                None
            }
            State::SendFinished => {
                buf.extend_from_slice(&self.client_finished);
                self.state = State::Done;
                Some(keys(self.suite, &self.c_ap, &self.s_ap, self.cfg.v2))
            }
            _ => {
                if self.pending_hs_keys {
                    self.pending_hs_keys = false;
                    return Some(keys(self.suite, &self.c_hs, &self.s_hs, self.cfg.v2));
                }
                None
            }
        }
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        if self.c_ap.is_empty() {
            return None;
        }
        let (_, _, _, ku) = labels(self.cfg.v2);
        let hl = self.suite.hash_len();
        self.c_ap = expand_label(self.suite.hkdf(), &self.c_ap, ku, b"", hl);
        self.s_ap = expand_label(self.suite.hkdf(), &self.s_ap, ku, b"", hl);
        Some(KeyPair {
            local: Box::new(packet_key(self.suite, &self.c_ap, self.cfg.v2)),
            remote: Box::new(packet_key(self.suite, &self.s_ap, self.cfg.v2)),
        })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        if payload.len() < 16 {
            return false;
        }
        let (key, nonce) = if self.cfg.v2 { (RETRY_KEY_V2, RETRY_NONCE_V2) } else { (RETRY_KEY_V1, RETRY_NONCE_V1) };
        let mut pseudo = Vec::with_capacity(1 + orig_dst_cid.len() + header.len() + payload.len());
        pseudo.push(orig_dst_cid.len() as u8);
        pseudo.extend_from_slice(orig_dst_cid);
        let hstart = pseudo.len();
        pseudo.extend_from_slice(header);
        if self.cfg.v2 {
            header_to_v2(&mut pseudo[hstart..]);
        }
        let (body, tag) = payload.split_at(payload.len() - 16);
        pseudo.extend_from_slice(body);
        let k = LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM, &key).unwrap());
        let mut empty: [u8; 0] = [];
        match k.seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), aead::Aad::from(&pseudo[..]), &mut empty) {
            Ok(t) => ring_eq(t.as_ref(), tag),
            Err(_) => false,
        }
    }

    fn export_keying_material(&self, output: &mut [u8], label: &[u8], context: &[u8]) -> Result<(), ExportKeyingMaterialError> {
        if self.exporter.is_empty() {
            return Err(ExportKeyingMaterialError);
        }
        let empty = digest::digest(self.suite.digest(), b"");
        let secret = self.derive_secret(&self.exporter, label, empty.as_ref());
        let ctx_hash = digest::digest(self.suite.digest(), context);
        let out = expand_label(self.suite.hkdf(), &secret, b"exporter", ctx_hash.as_ref(), output.len());
        output.copy_from_slice(&out);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9001_initial_secrets() {
        // RFC 9001 A.1: DCID 0x8394c8f03e515708
        let dcid = hex::decode("8394c8f03e515708").unwrap();
        let init = extract(hkdf::HKDF_SHA256, &INITIAL_SALT_V1, &dcid);
        assert_eq!(hex::encode(&init), "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44");
        let c = expand_label(hkdf::HKDF_SHA256, &init, b"client in", b"", 32);
        assert_eq!(hex::encode(&c), "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea");
        assert_eq!(hex::encode(expand_label(hkdf::HKDF_SHA256, &c, b"quic key", b"", 16)), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex::encode(expand_label(hkdf::HKDF_SHA256, &c, b"quic iv", b"", 12)), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex::encode(expand_label(hkdf::HKDF_SHA256, &c, b"quic hp", b"", 16)), "9f50449e04a0e810283a1e9933adedd2");
        // RFC 9369 A.1 (v2) client key
        let init2 = extract(hkdf::HKDF_SHA256, &INITIAL_SALT_V2, &dcid);
        let c2 = expand_label(hkdf::HKDF_SHA256, &init2, b"client in", b"", 32);
        assert_eq!(hex::encode(&c2), "14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b");
        assert_eq!(hex::encode(expand_label(hkdf::HKDF_SHA256, &c2, b"quicv2 key", b"", 16)), "8b1a0bc121284290a29e0971b5cd045d");
    }

    #[test]
    fn jls_roundtrip() {
        let auth = b"some hello bytes".to_vec();
        let r = jls_fake_random("u", "p", &[7u8; 16], &auth);
        assert!(jls_check("u", "p", &r, &auth));
        assert!(!jls_check("u", "q", &r, &auth));
        assert!(!jls_check("v", "p", &r, &auth));
        let cfg = JlsConfig { username: "u".into(), password: "p".into(), alpn: vec!["h3".into()], v2: false };
        let msg = build_client_hello(&cfg, "example.com", &[9u8; 32], b"tp");
        let mut a = msg.clone();
        a[6..38].fill(0);
        assert!(jls_check("u", "p", &msg[6..38], &a));
    }
}
