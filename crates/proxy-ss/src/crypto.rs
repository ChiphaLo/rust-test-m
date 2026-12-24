//! AEAD / stream cipher primitives and key derivation used by Shadowsocks
//! and Snell. AES-128/256-GCM and ChaCha20-Poly1305 go through `ring`
//! (hardware accelerated, the hot path); the remaining methods use
//! RustCrypto implementations.

use std::io;

use aes::cipher::{BlockEncrypt, KeyInit, KeyIvInit, StreamCipher, StreamCipherSeek};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::aead::consts::{U12, U16};

/// All AEADs used here have a 16 byte tag.
pub const TAG_LEN: usize = 16;

/// Which AEAD construction a method uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadKind {
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    XChaCha20Poly1305,
    ChaCha8Poly1305,
    XChaCha8Poly1305,
    Aes128Ccm,
    Aes192Ccm,
    Aes256Ccm,
    Aes128GcmSiv,
    Aes256GcmSiv,
    Rabbit128Poly1305,
    Aegis128L,
    Aegis256,
    DeoxysII256,
    Lea128Gcm,
    Lea192Gcm,
    Lea256Gcm,
    Ascon128,
    Ascon128a,
    Aez384,
}

impl AeadKind {
    pub fn key_len(self) -> usize {
        use AeadKind::*;
        match self {
            Aes128Gcm | Aes128Ccm | Aes128GcmSiv | Rabbit128Poly1305 | Aegis128L | Lea128Gcm | Ascon128 | Ascon128a => 16,
            Aes192Gcm | Aes192Ccm | Lea192Gcm => 24,
            Aez384 => 48,
            _ => 32,
        }
    }
    pub fn nonce_len(self) -> usize {
        use AeadKind::*;
        match self {
            XChaCha20Poly1305 | XChaCha8Poly1305 => 24,
            Rabbit128Poly1305 => 8,
            Aegis128L | Ascon128 | Ascon128a | Aez384 => 16,
            Aegis256 => 32,
            DeoxysII256 => 15,
            _ => 12,
        }
    }
}

type Aes192Gcm = aes_gcm::AesGcm<aes::Aes192, U12>;
type Aes128Ccm = ccm::Ccm<aes::Aes128, U16, U12>;
type Aes192Ccm = ccm::Ccm<aes::Aes192, U16, U12>;
type Aes256Ccm = ccm::Ccm<aes::Aes256, U16, U12>;

enum Inner {
    Ring(ring::aead::LessSafeKey),
    Aes192Gcm(Box<Aes192Gcm>),
    XChaCha20(Box<chacha20poly1305::XChaCha20Poly1305>),
    ChaCha8(Box<chacha20poly1305::ChaCha8Poly1305>),
    /// metacubex/chacha XChaCha8: HChaCha**20** subkey + ChaCha8-Poly1305
    XChaCha8([u8; 32]),
    Aes128Ccm(Box<Aes128Ccm>),
    Aes192Ccm(Box<Aes192Ccm>),
    Aes256Ccm(Box<Aes256Ccm>),
    Aes128GcmSiv(Box<aes_gcm_siv::Aes128GcmSiv>),
    Aes256GcmSiv(Box<aes_gcm_siv::Aes256GcmSiv>),
    Rabbit([u8; 16]),
    Aegis128L([u8; 16]),
    Aegis256([u8; 32]),
    Deoxys(Box<deoxys::DeoxysII256>),
    Lea(Box<crate::lea::LeaGcm>),
    Ascon128(Box<ascon_aead::Ascon128>),
    Ascon128a(Box<ascon_aead::Ascon128a>),
    Aez(Box<crate::aez::Aez>),
}

/// A keyed AEAD.
pub struct Aead {
    inner: Inner,
    nonce_len: usize,
}

fn crypto_err() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "cipher: message authentication failed")
}

macro_rules! rc_seal {
    ($c:expr, $nonce:expr, $buf:expr, $plen:expr) => {{
        let (data, tag) = $buf.split_at_mut($plen);
        let t = $c
            .encrypt_in_place_detached($nonce.into(), &[], data)
            .expect("aead encrypt");
        tag[..TAG_LEN].copy_from_slice(&t);
    }};
}
macro_rules! rc_open {
    ($c:expr, $nonce:expr, $buf:expr) => {{
        let n = $buf.len() - TAG_LEN;
        let (data, tag) = $buf.split_at_mut(n);
        $c.decrypt_in_place_detached($nonce.into(), &[], data, (&*tag).into())
            .map_err(|_| crypto_err())?;
        n
    }};
}

impl Aead {
    pub fn new(kind: AeadKind, key: &[u8]) -> io::Result<Aead> {
        if key.len() != kind.key_len() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad aead key length"));
        }
        let ring_key = |alg: &'static ring::aead::Algorithm| -> io::Result<Inner> {
            let k = ring::aead::UnboundKey::new(alg, key)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad aead key"))?;
            Ok(Inner::Ring(ring::aead::LessSafeKey::new(k)))
        };
        let inner = match kind {
            AeadKind::Aes128Gcm => ring_key(&ring::aead::AES_128_GCM)?,
            AeadKind::Aes256Gcm => ring_key(&ring::aead::AES_256_GCM)?,
            AeadKind::ChaCha20Poly1305 => ring_key(&ring::aead::CHACHA20_POLY1305)?,
            AeadKind::Aes192Gcm => Inner::Aes192Gcm(Box::new(Aes192Gcm::new(key.into()))),
            AeadKind::XChaCha20Poly1305 => {
                Inner::XChaCha20(Box::new(chacha20poly1305::XChaCha20Poly1305::new(key.into())))
            }
            AeadKind::ChaCha8Poly1305 => Inner::ChaCha8(Box::new(chacha20poly1305::ChaCha8Poly1305::new(key.into()))),
            AeadKind::XChaCha8Poly1305 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(key);
                Inner::XChaCha8(k)
            }
            AeadKind::Aes128Ccm => Inner::Aes128Ccm(Box::new(Aes128Ccm::new(key.into()))),
            AeadKind::Aes192Ccm => Inner::Aes192Ccm(Box::new(Aes192Ccm::new(key.into()))),
            AeadKind::Aes256Ccm => Inner::Aes256Ccm(Box::new(Aes256Ccm::new(key.into()))),
            AeadKind::Aes128GcmSiv => Inner::Aes128GcmSiv(Box::new(aes_gcm_siv::Aes128GcmSiv::new(key.into()))),
            AeadKind::Aes256GcmSiv => Inner::Aes256GcmSiv(Box::new(aes_gcm_siv::Aes256GcmSiv::new(key.into()))),
            AeadKind::Rabbit128Poly1305 => Inner::Rabbit(key.try_into().unwrap()),
            AeadKind::Aegis128L => Inner::Aegis128L(key.try_into().unwrap()),
            AeadKind::Aegis256 => Inner::Aegis256(key.try_into().unwrap()),
            AeadKind::DeoxysII256 => Inner::Deoxys(Box::new(deoxys::DeoxysII256::new(key.into()))),
            AeadKind::Lea128Gcm | AeadKind::Lea192Gcm | AeadKind::Lea256Gcm => {
                Inner::Lea(Box::new(crate::lea::LeaGcm::new(key)))
            }
            AeadKind::Ascon128 => Inner::Ascon128(Box::new(ascon_aead::Ascon128::new(key.into()))),
            AeadKind::Ascon128a => Inner::Ascon128a(Box::new(ascon_aead::Ascon128a::new(key.into()))),
            AeadKind::Aez384 => Inner::Aez(Box::new(crate::aez::Aez::new(key))),
        };
        Ok(Aead { inner, nonce_len: kind.nonce_len() })
    }

    pub fn nonce_len(&self) -> usize {
        self.nonce_len
    }

    /// Encrypt `buf[..plen]` in place and write the tag to
    /// `buf[plen..plen+16]`. `buf.len()` must be `plen + 16`.
    pub fn seal(&self, nonce: &[u8], buf: &mut [u8], plen: usize) {
        debug_assert_eq!(buf.len(), plen + TAG_LEN);
        let nonce = &nonce[..self.nonce_len];
        match &self.inner {
            Inner::Ring(k) => {
                let n = ring::aead::Nonce::try_assume_unique_for_key(nonce).expect("nonce");
                let (data, tag) = buf.split_at_mut(plen);
                let t = k
                    .seal_in_place_separate_tag(n, ring::aead::Aad::empty(), data)
                    .expect("aead seal");
                tag.copy_from_slice(t.as_ref());
            }
            Inner::Aes192Gcm(c) => rc_seal!(c, nonce, buf, plen),
            Inner::XChaCha20(c) => rc_seal!(c, nonce, buf, plen),
            Inner::ChaCha8(c) => rc_seal!(c, nonce, buf, plen),
            Inner::XChaCha8(k) => {
                let (c, n) = xchacha8_go(k, nonce);
                rc_seal!(c, &n[..], buf, plen)
            }
            Inner::Aes128Ccm(c) => rc_seal!(c, nonce, buf, plen),
            Inner::Aes192Ccm(c) => rc_seal!(c, nonce, buf, plen),
            Inner::Aes256Ccm(c) => rc_seal!(c, nonce, buf, plen),
            Inner::Aes128GcmSiv(c) => rc_seal!(c, nonce, buf, plen),
            Inner::Aes256GcmSiv(c) => rc_seal!(c, nonce, buf, plen),
            Inner::Rabbit(k) => rabbit_seal(k, nonce, buf, plen),
            Inner::Aegis128L(k) => {
                let (data, tag) = buf.split_at_mut(plen);
                let t = aegis::aegis128l::Aegis128L::<16>::new(k, nonce.try_into().unwrap()).encrypt_in_place(data, &[]);
                tag.copy_from_slice(&t);
            }
            Inner::Aegis256(k) => {
                let (data, tag) = buf.split_at_mut(plen);
                let t = aegis::aegis256::Aegis256::<16>::new(k, nonce.try_into().unwrap()).encrypt_in_place(data, &[]);
                tag.copy_from_slice(&t);
            }
            Inner::Deoxys(c) => rc_seal!(c, nonce, buf, plen),
            Inner::Lea(c) => c.seal(nonce, buf, plen),
            Inner::Ascon128(c) => rc_seal!(c, nonce, buf, plen),
            Inner::Ascon128a(c) => rc_seal!(c, nonce, buf, plen),
            Inner::Aez(c) => c.seal(nonce, buf, plen),
        }
    }

    /// Decrypt `buf` (ciphertext || tag) in place; returns the plaintext length.
    pub fn open(&self, nonce: &[u8], buf: &mut [u8]) -> io::Result<usize> {
        if buf.len() < TAG_LEN {
            return Err(crypto_err());
        }
        let nonce = &nonce[..self.nonce_len];
        Ok(match &self.inner {
            Inner::Ring(k) => {
                let n = ring::aead::Nonce::try_assume_unique_for_key(nonce).expect("nonce");
                k.open_in_place(n, ring::aead::Aad::empty(), buf).map_err(|_| crypto_err())?.len()
            }
            Inner::Aes192Gcm(c) => rc_open!(c, nonce, buf),
            Inner::XChaCha20(c) => rc_open!(c, nonce, buf),
            Inner::ChaCha8(c) => rc_open!(c, nonce, buf),
            Inner::XChaCha8(k) => {
                let (c, n) = xchacha8_go(k, nonce);
                rc_open!(c, &n[..], buf)
            }
            Inner::Aes128Ccm(c) => rc_open!(c, nonce, buf),
            Inner::Aes192Ccm(c) => rc_open!(c, nonce, buf),
            Inner::Aes256Ccm(c) => rc_open!(c, nonce, buf),
            Inner::Aes128GcmSiv(c) => rc_open!(c, nonce, buf),
            Inner::Aes256GcmSiv(c) => rc_open!(c, nonce, buf),
            Inner::Rabbit(k) => rabbit_open(k, nonce, buf)?,
            Inner::Aegis128L(k) => {
                let n = buf.len() - TAG_LEN;
                let (data, tag) = buf.split_at_mut(n);
                let tag: [u8; 16] = (&*tag).try_into().unwrap();
                aegis::aegis128l::Aegis128L::<16>::new(k, nonce.try_into().unwrap())
                    .decrypt_in_place(data, &tag, &[])
                    .map_err(|_| crypto_err())?;
                n
            }
            Inner::Aegis256(k) => {
                let n = buf.len() - TAG_LEN;
                let (data, tag) = buf.split_at_mut(n);
                let tag: [u8; 16] = (&*tag).try_into().unwrap();
                aegis::aegis256::Aegis256::<16>::new(k, nonce.try_into().unwrap())
                    .decrypt_in_place(data, &tag, &[])
                    .map_err(|_| crypto_err())?;
                n
            }
            Inner::Deoxys(c) => rc_open!(c, nonce, buf),
            Inner::Lea(c) => c.open(nonce, buf)?,
            Inner::Ascon128(c) => rc_open!(c, nonce, buf),
            Inner::Ascon128a(c) => rc_open!(c, nonce, buf),
            Inner::Aez(c) => c.open(nonce, buf)?,
        })
    }
}

/// sina-ghaderi/rabbitio (a non-standard Rabbit variant: the counter
/// update subtracts), ported verbatim.
struct RabbitGo {
    x: [u32; 8],
    c: [u32; 8],
    carry: u32,
    ks: [u8; 16],
    ks_pos: usize,
}

const RABBIT_A: [u32; 8] = [0x4D34D34D, 0xD34D34D3, 0x34D34D34, 0x4D34D34D, 0xD34D34D3, 0x34D34D34, 0x4D34D34D, 0xD34D34D3];

fn rabbit_g(u: u32, v: u32) -> u32 {
    let uv = u.wrapping_add(v) as u64;
    let sq = uv.wrapping_mul(uv);
    ((sq >> 32) as u32) ^ (sq as u32)
}

impl RabbitGo {
    fn new(key: &[u8], iv: &[u8]) -> RabbitGo {
        let k: [u32; 4] = std::array::from_fn(|i| u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap()));
        let mut r = RabbitGo { x: [0; 8], c: [0; 8], carry: 0, ks: [0; 16], ks_pos: 16 };
        r.x = [
            k[0],
            k[3] << 16 | k[2] >> 16,
            k[1],
            k[0] << 16 | k[3] >> 16,
            k[2],
            k[1] << 16 | k[0] >> 16,
            k[3],
            k[2] << 16 | k[1] >> 16,
        ];
        r.c = [
            k[2].rotate_left(16),
            k[0] & 0xffff0000 | k[1] & 0xffff,
            k[3].rotate_left(16),
            k[1] & 0xffff0000 | k[2] & 0xffff,
            k[0].rotate_left(16),
            k[2] & 0xffff0000 | k[3] & 0xffff,
            k[1].rotate_left(16),
            k[3] & 0xffff0000 | k[0] & 0xffff,
        ];
        for _ in 0..4 {
            r.next_state();
        }
        for i in 0..8 {
            r.c[i] ^= r.x[(i + 4) % 8];
        }
        if !iv.is_empty() {
            let v: [u32; 4] = std::array::from_fn(|i| u16::from_le_bytes([iv[2 * i], iv[2 * i + 1]]) as u32);
            let m = [v[1] << 16 | v[0], v[3] << 16 | v[1], v[3] << 16 | v[2], v[2] << 16 | v[0]];
            for i in 0..8 {
                r.c[i] ^= m[i % 4];
            }
            for _ in 0..4 {
                r.next_state();
            }
        }
        r
    }

    fn next_state(&mut self) {
        for i in 0..8 {
            // `r.carry, r.cbit[i] = bits.Sub32(aro[i], r.cbit[i], r.carry)`:
            // Go assigns the difference to carry and the borrow to cbit
            // (math/bits.Sub32 with its exact formula: borrow-in may exceed 1 here)
            let (x, y) = (RABBIT_A[i], self.c[i]);
            let diff = x.wrapping_sub(y).wrapping_sub(self.carry);
            let borrow = ((!x & y) | (!(x ^ y) & diff)) >> 31;
            self.carry = diff;
            self.c[i] = borrow;
        }
        let g: [u32; 8] = std::array::from_fn(|i| rabbit_g(self.x[i], self.c[i]));
        let r16 = |v: u32| v.rotate_left(16);
        let r8 = |v: u32| v.rotate_left(8);
        self.x[0] = g[0].wrapping_add(r16(g[7])).wrapping_add(r16(g[6]));
        self.x[1] = g[1].wrapping_add(r8(g[0])).wrapping_add(g[7]);
        self.x[2] = g[2].wrapping_add(r16(g[1])).wrapping_add(r16(g[0]));
        self.x[3] = g[3].wrapping_add(r8(g[2])).wrapping_add(g[1]);
        self.x[4] = g[4].wrapping_add(r16(g[3])).wrapping_add(r16(g[2]));
        self.x[5] = g[5].wrapping_add(r8(g[4])).wrapping_add(g[3]);
        self.x[6] = g[6].wrapping_add(r16(g[5])).wrapping_add(r16(g[4]));
        self.x[7] = g[7].wrapping_add(r8(g[6])).wrapping_add(g[5]);
    }

    fn extract(&mut self) {
        self.next_state();
        let x = &self.x;
        let s = [
            x[0] ^ (x[5] >> 16 | x[3] << 16),
            x[2] ^ (x[7] >> 16 | x[5] << 16),
            x[4] ^ (x[1] >> 16 | x[7] << 16),
            x[6] ^ (x[3] >> 16 | x[1] << 16),
        ];
        for i in 0..4 {
            self.ks[4 * i..4 * i + 4].copy_from_slice(&s[i].to_le_bytes());
        }
        self.ks_pos = 0;
    }

    fn apply_keystream(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.ks_pos == 16 {
                self.extract();
            }
            *b ^= self.ks[self.ks_pos];
            self.ks_pos += 1;
        }
    }
}

/// sina-ghaderi/rabaead: poly key = first 32 keystream bytes, then the
/// plaintext is XORed with the keystream restarted from zero.
fn rabbit_mac(key: &[u8; 16], nonce: &[u8], ct: &[u8]) -> [u8; 16] {
    use poly1305::universal_hash::UniversalHash;
    let mut pk = [0u8; 32];
    RabbitGo::new(key, &nonce[..8]).apply_keystream(&mut pk);
    let mut mac = poly1305::Poly1305::new((&pk).into());
    mac.update_padded(ct);
    let mut lens = [0u8; 16];
    lens[8..].copy_from_slice(&(ct.len() as u64).to_le_bytes());
    mac.update_padded(&lens);
    mac.finalize().into()
}

fn rabbit_seal(key: &[u8; 16], nonce: &[u8], buf: &mut [u8], plen: usize) {
    let (data, tag) = buf.split_at_mut(plen);
    RabbitGo::new(key, &nonce[..8]).apply_keystream(data);
    tag.copy_from_slice(&rabbit_mac(key, nonce, data));
}

fn rabbit_open(key: &[u8; 16], nonce: &[u8], buf: &mut [u8]) -> io::Result<usize> {
    let n = buf.len() - TAG_LEN;
    let (data, tag) = buf.split_at_mut(n);
    let t = rabbit_mac(key, nonce, data);
    if !bool::from(subtle_eq(&t, tag)) {
        return Err(crypto_err());
    }
    RabbitGo::new(key, &nonce[..8]).apply_keystream(data);
    Ok(n)
}

fn subtle_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn xchacha8_go(key: &[u8; 32], nonce: &[u8]) -> (chacha20poly1305::ChaCha8Poly1305, [u8; 12]) {
    use aes_gcm::aead::consts::U10;
    let sub = chacha20::hchacha::<U10>(key.into(), nonce[..16].into());
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&nonce[16..24]);
    (chacha20poly1305::ChaCha8Poly1305::new(&sub), n)
}

/// Little-endian nonce increment (Go `increment` / `increaseNonce`).
#[inline]
pub fn increment(nonce: &mut [u8]) {
    for b in nonce.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            return;
        }
    }
}

/// A nonce counter + AEAD, sealing/opening sequential records.
pub struct AeadCounter {
    pub aead: Aead,
    pub nonce: [u8; 32],
}

impl AeadCounter {
    pub fn new(aead: Aead) -> Self {
        AeadCounter { aead, nonce: [0u8; 32] }
    }
    #[inline]
    pub fn seal(&mut self, buf: &mut [u8], plen: usize) {
        self.aead.seal(&self.nonce, buf, plen);
        let nl = self.aead.nonce_len;
        increment(&mut self.nonce[..nl]);
    }
    #[inline]
    pub fn open(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let r = self.aead.open(&self.nonce, buf);
        let nl = self.aead.nonce_len;
        increment(&mut self.nonce[..nl]);
        r
    }
}

// ---------------------------------------------------------------- KDFs

/// OpenSSL `EVP_BytesToKey` with MD5 (shadowsocks legacy key derivation).
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    use md5::{Digest, Md5};
    let mut out = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut h = Md5::new();
        h.update(&prev);
        h.update(password);
        let d = h.finalize();
        out.extend_from_slice(&d);
        prev = d.to_vec();
    }
    out.truncate(key_len);
    out
}

/// HKDF-SHA1(key, salt, "ss-subkey").
pub fn hkdf_sha1(key: &[u8], salt: &[u8], out: &mut [u8]) {
    let hk = hkdf::Hkdf::<sha1::Sha1>::new(Some(salt), key);
    hk.expand(b"ss-subkey", out).expect("hkdf length");
}

/// BLAKE3 `DeriveKey(context, material)` into `out`.
pub fn blake3_derive(context: &str, material: &[u8], out: &mut [u8]) {
    let mut h = blake3::Hasher::new_derive_key(context);
    h.update(material);
    h.finalize_xof().fill(out);
}

/// Shadowsocks 2022 session subkey.
pub fn session_key_2022(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let mut m = Vec::with_capacity(psk.len() + salt.len());
    m.extend_from_slice(psk);
    m.extend_from_slice(salt);
    let mut out = vec![0u8; key_len];
    blake3_derive("shadowsocks 2022 session subkey", &m, &mut out);
    out
}

/// AES-ECB single block encryption with a 16 or 32 byte key.
pub enum AesBlock {
    A128(aes::Aes128),
    A256(aes::Aes256),
}

impl AesBlock {
    pub fn new(key: &[u8]) -> io::Result<AesBlock> {
        match key.len() {
            16 => Ok(AesBlock::A128(aes::Aes128::new(key.into()))),
            32 => Ok(AesBlock::A256(aes::Aes256::new(key.into()))),
            _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "bad aes key length")),
        }
    }
    pub fn encrypt(&self, block: &mut [u8]) {
        let b = aes::Block::from_mut_slice(&mut block[..16]);
        match self {
            AesBlock::A128(c) => c.encrypt_block(b),
            AesBlock::A256(c) => c.encrypt_block(b),
        }
    }
    pub fn decrypt(&self, block: &mut [u8]) {
        use aes::cipher::BlockDecrypt;
        let b = aes::Block::from_mut_slice(&mut block[..16]);
        match self {
            AesBlock::A128(c) => c.decrypt_block(b),
            AesBlock::A256(c) => c.decrypt_block(b),
        }
    }
}

// ------------------------------------------------------ stream ciphers

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamKind {
    Aes128Ctr,
    Aes192Ctr,
    Aes256Ctr,
    Aes128Cfb,
    Aes192Cfb,
    Aes256Cfb,
    Rc4Md5,
    ChaCha20Ietf,
    XChaCha20,
    ChaCha20,
}

impl StreamKind {
    pub fn key_len(self) -> usize {
        match self {
            StreamKind::Aes128Ctr | StreamKind::Aes128Cfb | StreamKind::Rc4Md5 => 16,
            StreamKind::Aes192Ctr | StreamKind::Aes192Cfb => 24,
            _ => 32,
        }
    }
    pub fn iv_len(self) -> usize {
        match self {
            StreamKind::ChaCha20Ietf => 12,
            StreamKind::XChaCha20 => 24,
            StreamKind::ChaCha20 => 8,
            _ => 16,
        }
    }
}

/// RC4 keystream (crypto/rc4).
pub struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    pub fn new(key: &[u8]) -> Rc4 {
        let mut s = [0u8; 256];
        for (i, v) in s.iter_mut().enumerate() {
            *v = i as u8;
        }
        let mut j: u8 = 0;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Rc4 { s, i: 0, j: 0 }
    }
    pub fn apply(&mut self, data: &mut [u8]) {
        let (mut i, mut j) = (self.i, self.j);
        for b in data.iter_mut() {
            i = i.wrapping_add(1);
            j = j.wrapping_add(self.s[i as usize]);
            self.s.swap(i as usize, j as usize);
            let k = self.s[(self.s[i as usize].wrapping_add(self.s[j as usize])) as usize];
            *b ^= k;
        }
        self.i = i;
        self.j = j;
    }
}

type Ctr128<C> = ctr::Ctr128BE<C>;

pub enum StreamCipherState {
    Ctr128(Box<Ctr128<aes::Aes128>>),
    Ctr192(Box<Ctr128<aes::Aes192>>),
    Ctr256(Box<Ctr128<aes::Aes256>>),
    Cfb128E(Box<cfb_mode::BufEncryptor<aes::Aes128>>),
    Cfb192E(Box<cfb_mode::BufEncryptor<aes::Aes192>>),
    Cfb256E(Box<cfb_mode::BufEncryptor<aes::Aes256>>),
    Cfb128D(Box<cfb_mode::BufDecryptor<aes::Aes128>>),
    Cfb192D(Box<cfb_mode::BufDecryptor<aes::Aes192>>),
    Cfb256D(Box<cfb_mode::BufDecryptor<aes::Aes256>>),
    Rc4(Box<Rc4>),
    ChaChaIetf(Box<chacha20::ChaCha20>),
    XChaCha(Box<chacha20::XChaCha20>),
    ChaChaLegacy(Box<chacha20::ChaCha20Legacy>),
}

impl StreamCipherState {
    pub fn new(kind: StreamKind, key: &[u8], iv: &[u8], encrypt: bool) -> StreamCipherState {
        use StreamCipherState as S;
        match kind {
            StreamKind::Aes128Ctr => S::Ctr128(Box::new(Ctr128::new(key.into(), iv.into()))),
            StreamKind::Aes192Ctr => S::Ctr192(Box::new(Ctr128::new(key.into(), iv.into()))),
            StreamKind::Aes256Ctr => S::Ctr256(Box::new(Ctr128::new(key.into(), iv.into()))),
            StreamKind::Aes128Cfb if encrypt => S::Cfb128E(Box::new(cfb_mode::BufEncryptor::new(key.into(), iv.into()))),
            StreamKind::Aes192Cfb if encrypt => S::Cfb192E(Box::new(cfb_mode::BufEncryptor::new(key.into(), iv.into()))),
            StreamKind::Aes256Cfb if encrypt => S::Cfb256E(Box::new(cfb_mode::BufEncryptor::new(key.into(), iv.into()))),
            StreamKind::Aes128Cfb => S::Cfb128D(Box::new(cfb_mode::BufDecryptor::new(key.into(), iv.into()))),
            StreamKind::Aes192Cfb => S::Cfb192D(Box::new(cfb_mode::BufDecryptor::new(key.into(), iv.into()))),
            StreamKind::Aes256Cfb => S::Cfb256D(Box::new(cfb_mode::BufDecryptor::new(key.into(), iv.into()))),
            StreamKind::Rc4Md5 => {
                use md5::{Digest, Md5};
                let mut h = Md5::new();
                h.update(key);
                h.update(iv);
                S::Rc4(Box::new(Rc4::new(&h.finalize())))
            }
            StreamKind::ChaCha20Ietf => S::ChaChaIetf(Box::new(chacha20::ChaCha20::new(key.into(), iv.into()))),
            StreamKind::XChaCha20 => S::XChaCha(Box::new(chacha20::XChaCha20::new(key.into(), iv.into()))),
            StreamKind::ChaCha20 => S::ChaChaLegacy(Box::new(chacha20::ChaCha20Legacy::new(key.into(), iv.into()))),
        }
    }

    pub fn apply(&mut self, data: &mut [u8]) {
        use StreamCipherState as S;
        match self {
            S::Ctr128(c) => c.apply_keystream(data),
            S::Ctr192(c) => c.apply_keystream(data),
            S::Ctr256(c) => c.apply_keystream(data),
            S::Cfb128E(c) => c.encrypt(data),
            S::Cfb192E(c) => c.encrypt(data),
            S::Cfb256E(c) => c.encrypt(data),
            S::Cfb128D(c) => c.decrypt(data),
            S::Cfb192D(c) => c.decrypt(data),
            S::Cfb256D(c) => c.decrypt(data),
            S::Rc4(c) => c.apply(data),
            // Go's chacha "IgnoreCounterOverflow": wrap silently
            S::ChaChaIetf(c) => {
                if c.try_apply_keystream(data).is_err() {
                    c.seek(0u64);
                    c.apply_keystream(data)
                }
            }
            S::XChaCha(c) => {
                if c.try_apply_keystream(data).is_err() {
                    c.seek(0u64);
                    c.apply_keystream(data)
                }
            }
            S::ChaChaLegacy(c) => c.apply_keystream(data),
        }
    }
}

pub fn fill_random(buf: &mut [u8]) {
    use rand::RngCore;
    rand::thread_rng().fill_bytes(buf);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evp() {
        // well known: EVP_BytesToKey("foobar", 32)
        let k = evp_bytes_to_key(b"foobar", 32);
        assert_eq!(hex(&k), "3858f62230ac3c915f300c664312c63f568378529614d22ddb49237d2f60bfdf");
    }

    pub fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn aead_roundtrip_all() {
        use AeadKind::*;
        for k in [
            Aes128Gcm, Aes192Gcm, Aes256Gcm, ChaCha20Poly1305, XChaCha20Poly1305, ChaCha8Poly1305, XChaCha8Poly1305,
            Aes128Ccm, Aes192Ccm, Aes256Ccm, Aes128GcmSiv, Aes256GcmSiv, Rabbit128Poly1305, Aegis128L, Aegis256,
            DeoxysII256, Lea128Gcm, Lea192Gcm, Lea256Gcm, Ascon128, Ascon128a, Aez384,
        ] {
            let key = vec![7u8; k.key_len()];
            let a = Aead::new(k, &key).unwrap();
            let nonce = [1u8; 32];
            let mut buf = b"hello world, this is a test".to_vec();
            let pl = buf.len();
            buf.resize(pl + 16, 0);
            a.seal(&nonce, &mut buf, pl);
            let n = a.open(&nonce, &mut buf).unwrap();
            assert_eq!(&buf[..n], b"hello world, this is a test");
        }
    }
    #[test]
    fn go_vectors() {
        // generated by tests/govectors (the Go packages sing-shadowsocks2 uses)
        let seq = |n: usize| (0..n).map(|i| (i * 7 + 1) as u8).collect::<Vec<u8>>();
        let pt = b"The quick brown fox jumps over the lazy dog, twice over!";
        for (k, want) in [
            (AeadKind::Rabbit128Poly1305, "7ff9eefac35b499f70569b200b25debf571df24e6c0eabf9788f9fe9d7d899bc313f067a084caed8b34f7cf5ed2ad0186fc377d00fc967a15572ed5e8e1f5268dc5663a81e259fd6"),
            (AeadKind::Aegis128L, "4a001c6c779bdde2cbe4c1f1fc80a775bef380dc79bb9fbc8949c48797662cc8317ef6de7f9d588a0a0ed9869e1c8af7cb97b39e812a33f831279b93713491f5769d4aeb94a5982c"),
            (AeadKind::Aegis256, "e5489a64b7a900cd3174cee20abd878b8c423d42d116dcade9be7a58e38a309c8f8a5a170722a92f93d18beecf20bae4af67538e02f8409e367f708e1323fc3a7f80d982e0699d74"),
            (AeadKind::DeoxysII256, "19a2d74d02d850fe81d85130f115af5947e7bed2349574c21079c038bdb7fb1bb7714f7c3c6d7030593de08713b30703c1aa84ca1af42607903e72eff1aede238f1266c8fbf6b854"),
            (AeadKind::Lea128Gcm, "6e417a5e7811995c99b824e26f7d71770cd06897aa7e4cb03c68aa6380ea5cf18c910e6fb35d3e4d136a47ef37f311c674bf4864c9a974ec82b7f106451b3212fcce34622bd8b545"),
            (AeadKind::Lea192Gcm, "977f806562c0675bee826dcfc323808dd08a61ca848317a0992b7906edf9c10f5a7d52e993ab44abafe91c9486a20720fc01d5da2cd54e95333e6640a359771cd50e0e8e8b4254e5"),
            (AeadKind::Lea256Gcm, "d08178f9c05632a7332b92a04a9e43e79da30f96fc61eedc36feb7a2061664ac63860fedaffc0a372b2fbd6924e26ecf7e5a02d1694f5277e0ffa07de4e5bb3147ba715bf9f5f001"),
            (AeadKind::Ascon128, "b542ced8bd255b944b72dd5844c581bd20ac385a0dfb016f95d90c88203ce52107cdb7aa19ff14e354c9a60d1ea2271e33e546b6a44848baadfc65259f1d3b1f69c558991b87d2a6"),
            (AeadKind::Aez384, "ce117d7ccc27a8ada200d1b035a26e7c6ecee5be7ea69e2ebe1712993c09206c4a5d9b31135295f7d77f02ba7b4a3d111973bba4c70386530f399feb8ba1c47490ef41e11dec1870"),
            (AeadKind::Ascon128a, "42465eb6520fdf09423e65691279abc8428616f93be2046c302ad03cb66f85aace963b54c3144bbb1a9735c5850bcdc4bbbeb5ba091455d286682cc64dbdbe4993f8ac4f93128d69"),
        ] {
            let a = Aead::new(k, &seq(k.key_len())).unwrap();
            let mut buf = pt.to_vec();
            buf.resize(pt.len() + 16, 0);
            a.seal(&seq(k.nonce_len()), &mut buf, pt.len());
            assert_eq!(hex(&buf), want, "{k:?}");
            let n = a.open(&seq(k.nonce_len()), &mut buf).unwrap();
            assert_eq!(&buf[..n], &pt[..]);
        }
    }
}
#[cfg(test)]
mod rabbit_dbg {
    #[test]
    fn rabbit_ks() {
        let seq = |n: usize| (0..n).map(|i| (i * 7 + 1) as u8).collect::<Vec<u8>>();
        let mut b = [0u8; 32];
        super::RabbitGo::new(&seq(16), &seq(8)).apply_keystream(&mut b);
        let mut c = [0u8; 32];
        super::RabbitGo::new(&[0u8; 16], &[]).apply_keystream(&mut c);
        assert_eq!(super::tests::hex(&c), "1d8e2d8abc9efbe35adce0f358fdd95a624b30bfbe1c2d46a6163aa7590e890a");
        assert_eq!(super::tests::hex(&b), "2b918bdab22e20fc1b76f9526452b09f31728a6e067bc6890baff09fb2aab9c8");
    }
}

#[cfg(test)]
mod aez_vectors {
    use super::*;
    #[test]
    fn aez_lengths() {
        let seq = |n: usize| (0..n).map(|i| (i * 7 + 1) as u8).collect::<Vec<u8>>();
        let a = Aead::new(AeadKind::Aez384, &seq(48)).unwrap();
        for (n, want) in [
            (0, "7c6ecdb281554924e3855395526f37c9"),
            (1, "a21ff633adb2dcd0cc0a31c8fac43909dd"),
            (2, "4b63070ad8d55c6ec4daf8d05b300a85bb83"),
            (3, "38b197bd9a4059825081c76ae2e328abd027e9"),
            (7, "e0e1c3409ca2a072478c3ee5917825d24ffe185a98389d"),
            (15, "800cec2256c0e5b7465a002923063656ac0b031eda22e62bd9b76969f193c9"),
            (16, "0b046f4a3d1d51241a5db0d911dddfc4ad01a78221ce55d10992e74523e9eac5"),
            (17, "ba45f03454a6e1a65ecb33796f66c39645c26b4c63a9e3aea687006cf5040a35b3"),
            (31, "a173df1fb308348219ebaea0cc45483c1b731101bfd38902598ef8d086be887826c6ff6755b5f231d1031cefc75102"),
            (32, "14f6085d776b6808d02b0f1c06f74324229b44fbeffa4728cbef136cc71a70973d8f12f93c4b4b506e69744c12731518"),
            (33, "d48361e6bb677ce1e69f4f9ea19d9eeba84aa497cb3c07833740df5e3a7a05808c23e96a0713cb4d04388b9548cea4d2e4"),
            (47, "94b419d4889b5ecd3d6640fb3ec66dfd8dcc03127310a6bda124a08b9df68d143f969279aed4fc343c08864cf6aa366b4c51343c888826de76e15b281d32fc"),
            (48, "2526d54099691e392e0590ac2110697a6064914e091afffc88f94501c12bbbdb7c2d8a5b859cae4c0101e289e9ef664351121adbfa9dc1cf0a086a804d760ed0"),
            (63, "b61ff6a6e3f245206ed53abcf735aa8c7eb6e0fb7acb499fd3abc50ff9332abd55be959c14744e1b8ad3b998517772f6c16a04200d6ebce480b6a03d772825473746bd695bdec2cbdc13e506268af2"),
            (64, "291ecc0abb879c9923d51daab23ccbaa9ac9b3d274c08f5ea7c7770e4e182c875f5e7844332696f5d88adb3b73980ccd15d054db618a87b15ddb2f4d6da6a95001328cabf232a8c88d4776346301057c"),
            (65, "d1cf6968880ed720fb316d78fb5152e3d9ae791edc1efa622f5f12117b846875b85f3ee20739cb754d3d2693afdbbbecd99d905228e4ef299519d7da19ca8ee9e8c810a368c93d5676515cad20b9cd7472"),
            (100, "a95d29c946543b2d3d9cf10dd78bb43d294d14f51b9191feee284c98935efdd367c865e3b3984f8ce7f288d3dfd5dd95660be2898c7dbe7a6b83b5c2df05b9c2bf18103e8fc91fe13493e0ee4136b61bbe863f2ed2f3f6cb3e0afb52aa6970112cc468afd5851a9d3dc72375a53fe9f8e0306512"),
            (255, "8f1673c96491bf283507b1bd590908ec8871f5d94bc0443683f305391b8542612906887539f04a4002781d24b50bda1612a55d10e28c65aacfdb2655f1a8e55532d7b8b879ff1cdac51e0a1e2a9543d09699cb42cf8c243bf5a48135c65fc2f087cc99edcaac79dc488241de86be1be1cc30e80c57eab5f5c276cf456f477dca09caed7748526b95db19d73032e419d076087bcbe4fa81be470a2437677fdc01b0973ea9ff52829186a0468174f1bb377e1ae9f0401e652c2967d603199c42cefd9ebd1d87b549a25effb92d404460e0c2197f1c3220687778f1b1ec8c9f42f84124a5bc73ac964d814941dbad8bc88033c01659a30aaacfc53a098a28e781a10d70c5e39dc47d75f98342c7ad6180"),
            (1000, "c34ce08239cdf61fae4b83d408177a8f0617bf905427ec33ddd5ba74e8b8ca110752a9d29291e28cac2aaf01273075d7ce243f3f28adf78efcacb91f7704db941019cbbf6f0e8011c9984c6b253527310fdb13ca47ef64d259fbde467868729a35de7481d17ec5f964b0e89b1610c0749cacefd1e8604dc6014441546a5a7eb4f1345f018a205e4e18b484a42a505b5e4a55f0356f9b581ed0f15e10d48fd061de7e35c8daadeb27994f825a0c845ba22861e23a039cff78df11d8b5a300b6774d6a303feb887beb4e1b433d78a5ec0269914343b8da8c6589850cde885952f3c7dce713e94333981e544847e09d491602b348c3d31dc46268b4624095ced1e343b0196851b17533cadb8e7dec28d4a593505dafdd7a33467090c5550a888019921a7418f14abd89d7951cd3044761f6b6cda7c68ff44bd83dfa5b2caa4e5cbe69a87f90d7d48f737a3cff7cfda1aec090b77b3574ec3da1a98d1168bd1beda0a6c33f05990b170c426f7ffb9555e2d8a39771c220f696a13a23e19a67a271325d5180e15c38442ff6909e6dac72b6bda137b8eb70b85b999b0a090289a8d4ebb96ef9df96f51d4f433001715b68cefe7ffdfbe6a37586b1a07fcc8972b54b2cb011dd05a08c6c91ec570151156501772257af671b04d0bbf00d7ee5a9bcd53439b04477eb3c637a7ebd7d71c9ca1f98a46c331352eb7a423516a4387b82e50f99ea5dd4a80bda1d3b7bb8830db0721498b23ebabb60f5597fe579119b4f1f114f08d2d67e313a7f5da9c92fdb80ef4e2dfcfa40a347bb1a20b6d85e862577717e10763b4c5c36b75fd2fe3cb707472ee7566c96d556c416799df0f1598c0ebc0f372b5cd7c72321501568ae539082d5cd65141ca090d84a85841d85dc97e07ae1981f13ef5b9ce1388a44c3eb5eea50830770df821437975d0a5b10a430e16e06349aba6afe29d2b74af340cea2601519470117e85bac6fc74671cafa94ed89df0aef7374631b4a06f9683cb5fa8e8e9241369da364170e3132326ae4f47b8dffe9d8a09146bc24861904f3800123291da9db42c53e11b20177e025175bdb0fe8005ba4852d61e7832bec8ae3baecec6d3a07ea2ed1b803355e1f6ddc9a951b3609690aee861da4a07f2f93571abca59dd7e22590f478808bc0d6c59ae957621c6529270b62cd87e89692f09a9ca6f9587fa250072de4c0342661626e3288b2dd6011ca160d0ee83e975deeab6897c0786427171dff855afb4eb765a900c79b5412223047861ef0993816847c3faae4527b331baa915274ff5eae636b2bc70ecd55178c956d358fc942c94c1e5bc34fee05fee1c7252b48398b6021e9faca8004054a737a6481d96d33b0e1c54def9490c1d46ec977b93b2e56394f5d417df08b3815be2dc0ad51da2021cdefeeaa37f36c35b5e22be775"),
        ] {
            let pt = seq(n + 3)[3..].to_vec();
            let mut buf = pt.clone();
            buf.resize(n + 16, 0);
            a.seal(&seq(16), &mut buf, n);
            assert_eq!(tests::hex(&buf), want, "len {n}");
            let m = a.open(&seq(16), &mut buf).unwrap();
            assert_eq!(&buf[..m], &pt[..]);
        }
    }
}
