//! WireGuard's Noise_IKpsk2 handshake (initiator side), MACs and cookies,
//! following wireguard-go's noise-protocol.go / cookie.go.

use std::time::{SystemTime, UNIX_EPOCH};

use blake2::digest::consts::U16;
use blake2::digest::{FixedOutput, KeyInit, Mac, Update};
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use hmac::SimpleHmac;
use x25519_dalek::{PublicKey, StaticSecret};

pub const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
pub const LABEL_MAC1: &[u8] = b"mac1----";
pub const LABEL_COOKIE: &[u8] = b"cookie--";

pub const MSG_INITIATION: u32 = 1;
pub const MSG_RESPONSE: u32 = 2;
pub const MSG_COOKIE_REPLY: u32 = 3;
pub const MSG_TRANSPORT: u32 = 4;

pub const INITIATION_SIZE: usize = 148;
pub const RESPONSE_SIZE: usize = 92;
pub const COOKIE_REPLY_SIZE: usize = 64;
pub const TRANSPORT_HEADER: usize = 16;
pub const TAG: usize = 16;
/// Smallest transport message (a keepalive).
pub const KEEPALIVE_SIZE: usize = TRANSPORT_HEADER + TAG;

pub fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <SimpleHmac<Blake2s256> as KeyInit>::new_from_slice(key).expect("hmac key");
    for p in parts {
        Mac::update(&mut m, p);
    }
    m.finalize_fixed().into()
}

/// KDF_n from the WireGuard paper.
pub fn kdf<const N: usize>(key: &[u8], input: &[u8]) -> [[u8; 32]; N] {
    let prk = hmac(key, &[input]);
    let mut out = [[0u8; 32]; N];
    let mut prev: [u8; 32] = hmac(&prk, &[&[1u8]]);
    out[0] = prev;
    for i in 1..N {
        prev = hmac(&prk, &[&prev, &[(i + 1) as u8]]);
        out[i] = prev;
    }
    out
}

/// Keyed BLAKE2s-128.
pub fn mac16(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut m = <Blake2sMac<U16> as KeyInit>::new_from_slice(key).expect("mac key");
    Update::update(&mut m, data);
    m.finalize_fixed().into()
}

fn nonce12(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n
}

/// ChaCha20-Poly1305 seal of a short handshake field.
pub fn seal(key: &[u8; 32], counter: u64, plain: &[u8], aad: &[u8], out: &mut [u8]) {
    let c = ChaCha20Poly1305::new(key.into());
    let n = plain.len();
    out[..n].copy_from_slice(plain);
    let tag = c.encrypt_in_place_detached((&nonce12(counter)).into(), aad, &mut out[..n]).expect("seal");
    out[n..n + TAG].copy_from_slice(&tag);
}

pub fn open(key: &[u8; 32], counter: u64, sealed: &[u8], aad: &[u8], out: &mut [u8]) -> bool {
    if sealed.len() < TAG {
        return false;
    }
    let c = ChaCha20Poly1305::new(key.into());
    let n = sealed.len() - TAG;
    out[..n].copy_from_slice(&sealed[..n]);
    c.decrypt_in_place_detached((&nonce12(counter)).into(), aad, &mut out[..n], sealed[n..].into()).is_ok()
}

/// TAI64N timestamp with the low 24 bits of the nanoseconds whitened, as
/// wireguard-go does.
pub fn tai64n() -> [u8; 12] {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = 0x400000000000000au64 + now.as_secs();
    let nanos = now.subsec_nanos() & !0x00ff_ffff;
    let mut t = [0u8; 12];
    t[..8].copy_from_slice(&secs.to_be_bytes());
    t[8..].copy_from_slice(&nanos.to_be_bytes());
    t
}

pub fn initial_chain_key() -> [u8; 32] {
    hash(&[CONSTRUCTION])
}

pub fn initial_hash() -> [u8; 32] {
    hash(&[&initial_chain_key(), IDENTIFIER])
}

/// Our static identity.
pub struct StaticKeys {
    pub private: StaticSecret,
    pub public: [u8; 32],
    /// mac1 key for messages addressed to us (responses).
    pub mac1_key: [u8; 32],
}

impl StaticKeys {
    pub fn new(private: [u8; 32]) -> StaticKeys {
        let private = StaticSecret::from(private);
        let public = PublicKey::from(&private).to_bytes();
        StaticKeys { mac1_key: hash(&[LABEL_MAC1, &public]), private, public }
    }
}

/// Per-peer derived constants.
pub struct PeerKeys {
    pub public: [u8; 32],
    pub psk: [u8; 32],
    pub mac1_key: [u8; 32],
    pub cookie_key: [u8; 32],
    /// DH(our static, peer static); `None` when it is all zeros (invalid key).
    pub ss: Option<[u8; 32]>,
}

impl PeerKeys {
    pub fn new(ours: &StaticKeys, public: [u8; 32], psk: [u8; 32]) -> PeerKeys {
        let ss = ours.private.diffie_hellman(&PublicKey::from(public)).to_bytes();
        PeerKeys {
            public,
            psk,
            mac1_key: hash(&[LABEL_MAC1, &public]),
            cookie_key: hash(&[LABEL_COOKIE, &public]),
            ss: if ss == [0u8; 32] { None } else { Some(ss) },
        }
    }
}

/// State kept between sending an initiation and consuming its response.
pub struct Pending {
    pub local_index: u32,
    pub eph: StaticSecret,
    pub chain: [u8; 32],
    pub hash: [u8; 32],
}

/// Builds the 148-byte initiation (macs left zero) and the pending state.
pub fn create_initiation(ours: &StaticKeys, peer: &PeerKeys, msg_type: u32, local_index: u32) -> Option<([u8; INITIATION_SIZE], Pending)> {
    let ss = peer.ss?;
    let mut h = hash(&[&initial_hash(), &peer.public]);
    let eph = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let eph_pub = PublicKey::from(&eph).to_bytes();
    let mut msg = [0u8; INITIATION_SIZE];
    msg[0..4].copy_from_slice(&msg_type.to_le_bytes());
    msg[4..8].copy_from_slice(&local_index.to_le_bytes());
    msg[8..40].copy_from_slice(&eph_pub);

    let [c] = kdf::<1>(&initial_chain_key(), &eph_pub);
    h = hash(&[&h, &eph_pub]);
    let es = eph.diffie_hellman(&PublicKey::from(peer.public)).to_bytes();
    if es == [0u8; 32] {
        return None;
    }
    let [c, k] = kdf::<2>(&c, &es);
    seal(&k, 0, &ours.public, &h, &mut msg[40..88]);
    h = hash(&[&h, &msg[40..88]]);
    let [c, k] = kdf::<2>(&c, &ss);
    seal(&k, 0, &tai64n(), &h, &mut msg[88..116]);
    h = hash(&[&h, &msg[88..116]]);
    Some((msg, Pending { local_index, eph, chain: c, hash: h }))
}

/// Session keys derived from a response: (send, receive, remote index).
pub struct Session {
    pub send: [u8; 32],
    pub recv: [u8; 32],
    pub remote_index: u32,
}

/// Consumes a 92-byte response for `pending`.
pub fn consume_response(ours: &StaticKeys, peer: &PeerKeys, pending: &Pending, msg: &[u8]) -> Option<Session> {
    if msg.len() < RESPONSE_SIZE {
        return None;
    }
    let sender = u32::from_le_bytes(msg[4..8].try_into().unwrap());
    let receiver = u32::from_le_bytes(msg[8..12].try_into().unwrap());
    if receiver != pending.local_index {
        return None;
    }
    let mut e_r = [0u8; 32];
    e_r.copy_from_slice(&msg[12..44]);
    let mut h = hash(&[&pending.hash, &e_r]);
    let [c] = kdf::<1>(&pending.chain, &e_r);
    let ee = pending.eph.diffie_hellman(&PublicKey::from(e_r)).to_bytes();
    let [c] = kdf::<1>(&c, &ee);
    let se = ours.private.diffie_hellman(&PublicKey::from(e_r)).to_bytes();
    let [c] = kdf::<1>(&c, &se);
    let [c, tau, k] = kdf::<3>(&c, &peer.psk);
    h = hash(&[&h, &tau]);
    let mut empty = [0u8; 0];
    if !open(&k, 0, &msg[44..60], &h, &mut empty) {
        return None;
    }
    let _ = hash(&[&h, &msg[44..60]]);
    let [send, recv] = kdf::<2>(&c, &[]);
    Some(Session { send, recv, remote_index: sender })
}

/// Fills mac1 (and mac2 when a cookie is known) of a handshake message.
/// Returns mac1.
pub fn add_macs(msg: &mut [u8], mac1_key: &[u8; 32], cookie: Option<&[u8; 16]>) -> [u8; 16] {
    let n = msg.len();
    let m1 = mac16(mac1_key, &msg[..n - 32]);
    msg[n - 32..n - 16].copy_from_slice(&m1);
    match cookie {
        Some(c) => {
            let m2 = mac16(c, &msg[..n - 16]);
            msg[n - 16..].copy_from_slice(&m2);
        }
        None => msg[n - 16..].fill(0),
    }
    m1
}

pub fn check_mac1(msg: &[u8], mac1_key: &[u8; 32]) -> bool {
    let n = msg.len();
    if n < 32 {
        return false;
    }
    let m1 = mac16(mac1_key, &msg[..n - 32]);
    m1.iter().zip(&msg[n - 32..n - 16]).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0
}

/// Decrypts a cookie reply (64 bytes) for the initiation whose mac1 was `last_mac1`.
pub fn consume_cookie_reply(msg: &[u8], cookie_key: &[u8; 32], last_mac1: &[u8; 16]) -> Option<[u8; 16]> {
    if msg.len() < COOKIE_REPLY_SIZE {
        return None;
    }
    let c = XChaCha20Poly1305::new(cookie_key.into());
    let nonce = &msg[8..32];
    let mut cookie = [0u8; 16];
    cookie.copy_from_slice(&msg[32..48]);
    c.decrypt_in_place_detached(nonce.into(), last_mac1, &mut cookie, msg[48..64].into()).ok()?;
    Some(cookie)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_values() {
        // wireguard-go's InitialChainKey / InitialHash
        assert_eq!(hex::encode(initial_chain_key()), "60e26daef327efc02ec335e2a025d2d016eb4206f87277f52d38d1988b78cd36");
        assert_eq!(hex::encode(initial_hash()), "2211b361081ac566691243db458ad5322d9c6c662293e8b70ee19c65ba079ef3");
    }

    #[test]
    fn kdf_matches_hkdf_definition() {
        let k = kdf::<3>(b"key", b"input");
        let prk = hmac(b"key", &[b"input"]);
        assert_eq!(k[0], hmac(&prk, &[&[1]]));
        assert_eq!(k[1], hmac(&prk, &[&k[0], &[2]]));
        assert_eq!(k[2], hmac(&prk, &[&k[1], &[3]]));
    }
}
