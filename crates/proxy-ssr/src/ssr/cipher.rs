//! The stream ciphers mihomo's SSR accepts (`core.PickCipher` stream list
//! plus `dummy`/`none`).

use aes::cipher::{BlockEncryptMut, KeyInit, KeyIvInit, StreamCipher};
use std::io;

use super::tools::{kdf, Rc4};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Rc4Md5,
    AesCtr,
    AesCfb,
    Chacha20,
    Chacha20Ietf,
    XChacha20,
}

#[derive(Clone, Debug)]
pub struct CipherSpec {
    pub kind: Kind,
    pub key: Vec<u8>,
}

/// Result of resolving the `cipher:` option the way `NewShadowSocksR` does.
pub enum Picked {
    Dummy { key: Vec<u8> },
    Stream(CipherSpec),
}

const AEAD: &[&str] = &[
    "AEAD_AES_128_GCM",
    "AEAD_AES_192_GCM",
    "AEAD_AES_256_GCM",
    "AEAD_CHACHA20_POLY1305",
    "AEAD_XCHACHA20_POLY1305",
    "AEAD_CHACHA8_POLY1305",
    "AEAD_XCHACHA8_POLY1305",
    "AEAD_AES_128_CCM",
    "AEAD_AES_192_CCM",
    "AEAD_AES_256_CCM",
];

pub enum PickError {
    /// `core.ErrCipherNotSupported`
    NotSupported,
    /// An AEAD cipher: valid for Shadowsocks, rejected by SSR.
    NotStream,
}

/// `core.PickCipher` restricted to what SSR accepts.
pub fn pick(name: &str, password: &str) -> Result<Picked, PickError> {
    let mut up = name.to_ascii_uppercase();
    // mihomo uses strings.ToUpper, which is Unicode aware; cipher names are ASCII.
    if !name.is_ascii() {
        up = name.to_uppercase();
    }
    let alias = match up.as_str() {
        "DUMMY" => return Ok(Picked::Dummy { key: kdf(password.as_bytes(), 16) }),
        "CHACHA20-IETF-POLY1305" => "AEAD_CHACHA20_POLY1305",
        "XCHACHA20-IETF-POLY1305" => "AEAD_XCHACHA20_POLY1305",
        "AES-128-GCM" => "AEAD_AES_128_GCM",
        "AES-192-GCM" => "AEAD_AES_192_GCM",
        "AES-256-GCM" => "AEAD_AES_256_GCM",
        "CHACHA8-IETF-POLY1305" => "AEAD_CHACHA8_POLY1305",
        "XCHACHA8-IETF-POLY1305" => "AEAD_XCHACHA8_POLY1305",
        "AES-128-CCM" => "AEAD_AES_128_CCM",
        "AES-192-CCM" => "AEAD_AES_192_CCM",
        "AES-256-CCM" => "AEAD_AES_256_CCM",
        other => other,
    };
    if AEAD.contains(&alias) {
        return Err(PickError::NotStream);
    }
    let (kind, klen) = match alias {
        "RC4-MD5" => (Kind::Rc4Md5, 16),
        "AES-128-CTR" => (Kind::AesCtr, 16),
        "AES-192-CTR" => (Kind::AesCtr, 24),
        "AES-256-CTR" => (Kind::AesCtr, 32),
        "AES-128-CFB" => (Kind::AesCfb, 16),
        "AES-192-CFB" => (Kind::AesCfb, 24),
        "AES-256-CFB" => (Kind::AesCfb, 32),
        "CHACHA20" => (Kind::Chacha20, 32),
        "CHACHA20-IETF" => (Kind::Chacha20Ietf, 32),
        "XCHACHA20" => (Kind::XChacha20, 32),
        _ => return Err(PickError::NotSupported),
    };
    Ok(Picked::Stream(CipherSpec { kind, key: kdf(password.as_bytes(), klen) }))
}

impl CipherSpec {
    pub fn iv_size(&self) -> usize {
        match self.kind {
            Kind::Rc4Md5 | Kind::AesCtr | Kind::AesCfb => 16,
            Kind::Chacha20 => 8,
            Kind::Chacha20Ietf => 12,
            Kind::XChacha20 => 24,
        }
    }

    pub fn encrypter(&self, iv: &[u8]) -> Stream {
        self.make(iv, true)
    }

    pub fn decrypter(&self, iv: &[u8]) -> Stream {
        self.make(iv, false)
    }

    fn make(&self, iv: &[u8], enc: bool) -> Stream {
        let k = &self.key[..];
        match self.kind {
            Kind::Rc4Md5 => {
                use md5::{Digest, Md5};
                let mut h = Md5::new();
                h.update(k);
                h.update(iv);
                Stream::Rc4(Rc4::new(&h.finalize()))
            }
            Kind::AesCtr => match k.len() {
                16 => Stream::Ctr128(ctr::Ctr128BE::<aes::Aes128>::new(k.into(), iv.into())),
                24 => Stream::Ctr192(ctr::Ctr128BE::<aes::Aes192>::new(k.into(), iv.into())),
                _ => Stream::Ctr256(ctr::Ctr128BE::<aes::Aes256>::new(k.into(), iv.into())),
            },
            Kind::AesCfb => {
                let mut next = [0u8; 16];
                next.copy_from_slice(iv);
                let blk = match k.len() {
                    16 => AesBlock::A128(aes::Aes128::new(k.into())),
                    24 => AesBlock::A192(aes::Aes192::new(k.into())),
                    _ => AesBlock::A256(aes::Aes256::new(k.into())),
                };
                Stream::Cfb(Box::new(Cfb { blk, next, out: [0; 16], used: 16, enc }))
            }
            Kind::Chacha20 => Stream::Chacha(chacha20::ChaCha20Legacy::new(k.into(), iv.into())),
            Kind::Chacha20Ietf => Stream::ChachaIetf(chacha20::ChaCha20::new(k.into(), iv.into())),
            Kind::XChacha20 => Stream::XChacha(chacha20::XChaCha20::new(k.into(), iv.into())),
        }
    }
}

enum AesBlock {
    A128(aes::Aes128),
    A192(aes::Aes192),
    A256(aes::Aes256),
}

impl AesBlock {
    fn encrypt_many(&mut self, b: &mut [aes::Block]) {
        match self {
            AesBlock::A128(c) => c.encrypt_blocks_mut(b),
            AesBlock::A192(c) => c.encrypt_blocks_mut(b),
            AesBlock::A256(c) => c.encrypt_blocks_mut(b),
        }
    }

    #[inline]
    fn encrypt(&mut self, b: &mut [u8; 16]) {
        let g = aes::Block::from_mut_slice(b);
        match self {
            AesBlock::A128(c) => c.encrypt_block_mut(g),
            AesBlock::A192(c) => c.encrypt_block_mut(g),
            AesBlock::A256(c) => c.encrypt_block_mut(g),
        }
    }
}

/// Go `cipher.NewCFBEncrypter/Decrypter` (CFB128 with a byte-granular
/// stream interface), written after Go's `cfb.XORKeyStream`.
pub struct Cfb {
    blk: AesBlock,
    next: [u8; 16],
    out: [u8; 16],
    used: usize,
    enc: bool,
}

impl Cfb {
    fn apply(&mut self, data: &mut [u8]) {
        let mut off = 0;
        // whole blocks while aligned on a block boundary
        if self.used == 16 && data.len() >= 16 {
            let full = data.len() / 16 * 16;
            if self.enc {
                // each keystream block depends on the previous ciphertext
                for blk in data[..full].chunks_exact_mut(16) {
                    let mut ks = self.next;
                    self.blk.encrypt(&mut ks);
                    let c = u128::from_ne_bytes(blk.try_into().unwrap()) ^ u128::from_ne_bytes(ks);
                    blk.copy_from_slice(&c.to_ne_bytes());
                    self.next.copy_from_slice(blk);
                }
            } else {
                // decryption: every keystream input is known, encrypt 8 at once
                let mut ks = [aes::Block::default(); 8];
                for group in data[..full].chunks_mut(128) {
                    let n = group.len() / 16;
                    ks[0].copy_from_slice(&self.next);
                    for i in 1..n {
                        ks[i].copy_from_slice(&group[(i - 1) * 16..i * 16]);
                    }
                    self.next.copy_from_slice(&group[(n - 1) * 16..n * 16]);
                    self.blk.encrypt_many(&mut ks[..n]);
                    for i in 0..n {
                        let b = &mut group[i * 16..(i + 1) * 16];
                        let p = u128::from_ne_bytes((&*b).try_into().unwrap()) ^ u128::from_ne_bytes(ks[i].into());
                        b.copy_from_slice(&p.to_ne_bytes());
                    }
                }
            }
            off = full;
        }
        while off < data.len() {
            if self.used == 16 {
                self.out = self.next;
                self.blk.encrypt(&mut self.out);
                self.used = 0;
            }
            let n = (16 - self.used).min(data.len() - off);
            let chunk = &mut data[off..off + n];
            let u = self.used;
            if self.enc {
                for i in 0..n {
                    chunk[i] ^= self.out[u + i];
                }
                self.next[u..u + n].copy_from_slice(chunk);
            } else {
                self.next[u..u + n].copy_from_slice(chunk);
                for i in 0..n {
                    chunk[i] ^= self.out[u + i];
                }
            }
            self.used += n;
            off += n;
        }
    }
}

pub enum Stream {
    Rc4(Rc4),
    Ctr128(ctr::Ctr128BE<aes::Aes128>),
    Ctr192(ctr::Ctr128BE<aes::Aes192>),
    Ctr256(ctr::Ctr128BE<aes::Aes256>),
    Cfb(Box<Cfb>),
    Chacha(chacha20::ChaCha20Legacy),
    ChachaIetf(chacha20::ChaCha20),
    XChacha(chacha20::XChaCha20),
}

impl Stream {
    /// XOR the keystream into `buf` (Go `cipher.Stream.XORKeyStream`).
    pub fn apply(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let r = match self {
            Stream::Rc4(c) => {
                c.apply(buf);
                Ok(())
            }
            Stream::Ctr128(c) => c.try_apply_keystream(buf),
            Stream::Ctr192(c) => c.try_apply_keystream(buf),
            Stream::Ctr256(c) => c.try_apply_keystream(buf),
            Stream::Cfb(c) => {
                c.apply(buf);
                Ok(())
            }
            Stream::Chacha(c) => c.try_apply_keystream(buf),
            Stream::ChachaIetf(c) => c.try_apply_keystream(buf),
            Stream::XChacha(c) => c.try_apply_keystream(buf),
        };
        r.map_err(|_| io::Error::other("stream cipher counter overflow"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunks(data: &mut [u8], s: &mut Stream, seed: usize) {
        let mut off = 0;
        let mut step = seed;
        while off < data.len() {
            let n = step.min(data.len() - off);
            s.apply(&mut data[off..off + n]).unwrap();
            off += n;
            step = (step * 7 + 3) % 300 + 1;
        }
    }

    #[test]
    fn cfb_matches_reference() {
        use aes::cipher::KeyIvInit;
        for klen in [16usize, 24, 32] {
            let spec = CipherSpec { kind: Kind::AesCfb, key: (0..klen as u8).collect() };
            let iv: Vec<u8> = (100..116).collect();
            let plain: Vec<u8> = (0..5000u32).map(|i| (i * 31 + 7) as u8).collect();
            let mut want = plain.clone();
            match klen {
                16 => cfb_mode::BufEncryptor::<aes::Aes128>::new(spec.key[..].into(), iv[..].into()).encrypt(&mut want),
                24 => cfb_mode::BufEncryptor::<aes::Aes192>::new(spec.key[..].into(), iv[..].into()).encrypt(&mut want),
                _ => cfb_mode::BufEncryptor::<aes::Aes256>::new(spec.key[..].into(), iv[..].into()).encrypt(&mut want),
            }
            for seed in [1usize, 16, 17, 100, 4096] {
                let mut got = plain.clone();
                chunks(&mut got, &mut spec.encrypter(&iv), seed);
                assert!(got == want, "enc {klen} {seed}");
                chunks(&mut got, &mut spec.decrypter(&iv), seed + 5);
                assert!(got == plain, "dec {klen} {seed}");
            }
        }
    }

    #[test]
    fn stream_ciphers_roundtrip() {
        for name in ["rc4-md5", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "chacha20", "chacha20-ietf", "xchacha20"] {
            let Ok(Picked::Stream(spec)) = pick(name, "pw") else { panic!() };
            let iv: Vec<u8> = (0..spec.iv_size() as u8).collect();
            let plain: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
            let mut a = plain.clone();
            spec.encrypter(&iv).apply(&mut a).unwrap();
            let mut b = plain.clone();
            chunks(&mut b, &mut spec.encrypter(&iv), 3);
            assert_eq!(a, b, "{name}");
            chunks(&mut b, &mut spec.decrypter(&iv), 9);
            assert_eq!(b, plain, "{name}");
        }
    }

    #[test]
    fn rc4_md5_vector() {
        // shadowsocks rc4-md5: key = MD5(kdf(password) || iv)
        let Ok(Picked::Stream(spec)) = pick("rc4-md5", "foobar") else { panic!() };
        assert_eq!(spec.key, crate::ssr::tools::kdf(b"foobar", 16));
    }
}
