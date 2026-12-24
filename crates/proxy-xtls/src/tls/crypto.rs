//! TLS 1.3 key schedule helpers and the AEAD record protection (ring).

use std::io;

use hmac::{Hmac, Mac};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use sha2::{Digest, Sha256, Sha384};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
}

impl HashAlg {
    pub fn len(self) -> usize {
        match self {
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
        }
    }
    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => Sha256::digest(data).to_vec(),
            HashAlg::Sha384 => Sha384::digest(data).to_vec(),
        }
    }
    pub fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => {
                let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
                for p in parts {
                    m.update(p);
                }
                m.finalize().into_bytes().to_vec()
            }
            HashAlg::Sha384 => {
                let mut m = <Hmac<Sha384> as Mac>::new_from_slice(key).expect("hmac key");
                for p in parts {
                    m.update(p);
                }
                m.finalize().into_bytes().to_vec()
            }
        }
    }
    /// HKDF-Extract.
    pub fn extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        let zero;
        let salt = if salt.is_empty() {
            zero = vec![0u8; self.len()];
            &zero[..]
        } else {
            salt
        };
        self.hmac(salt, &[ikm])
    }
    /// HKDF-Expand.
    pub fn expand(self, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len + self.len());
        let mut t: Vec<u8> = Vec::new();
        let mut i = 1u8;
        while out.len() < len {
            t = self.hmac(prk, &[&t, info, &[i]]);
            out.extend_from_slice(&t);
            i += 1;
        }
        out.truncate(len);
        out
    }
    /// HKDF-Expand-Label (RFC 8446 7.1).
    pub fn expand_label(self, secret: &[u8], label: &str, ctx: &[u8], len: usize) -> Vec<u8> {
        let mut info = Vec::with_capacity(4 + 6 + label.len() + ctx.len());
        info.extend_from_slice(&(len as u16).to_be_bytes());
        info.push((6 + label.len()) as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label.as_bytes());
        info.push(ctx.len() as u8);
        info.extend_from_slice(ctx);
        self.expand(secret, &info, len)
    }
    pub fn derive_secret(self, secret: &[u8], label: &str, transcript: &[u8]) -> Vec<u8> {
        let h = self.hash(transcript);
        self.expand_label(secret, label, &h, self.len())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suite {
    pub id: u16,
    pub hash: HashAlg,
    pub key_len: usize,
    alg: &'static aead::Algorithm,
}

pub const TLS13_SUITES: &[Suite] = &[
    Suite { id: 0x1301, hash: HashAlg::Sha256, key_len: 16, alg: &aead::AES_128_GCM },
    Suite { id: 0x1302, hash: HashAlg::Sha384, key_len: 32, alg: &aead::AES_256_GCM },
    Suite { id: 0x1303, hash: HashAlg::Sha256, key_len: 32, alg: &aead::CHACHA20_POLY1305 },
];

pub fn suite13(id: u16) -> Option<Suite> {
    TLS13_SUITES.iter().copied().find(|s| s.id == id)
}

pub const TAG_LEN: usize = 16;
pub const MAX_PLAINTEXT: usize = 16384;

pub fn bad_record() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "tls: bad record MAC")
}

/// One direction of TLS 1.3 record protection.
pub struct RecordKey {
    key: LessSafeKey,
    iv: [u8; 12],
    pub seq: u64,
}

impl RecordKey {
    pub fn new(suite: Suite, secret: &[u8]) -> RecordKey {
        let key = suite.hash.expand_label(secret, "key", &[], suite.key_len);
        let iv = suite.hash.expand_label(secret, "iv", &[], 12);
        Self::from_key_iv(suite, &key, &iv)
    }

    pub fn from_key_iv(suite: Suite, key: &[u8], iv: &[u8]) -> RecordKey {
        let mut ivb = [0u8; 12];
        ivb.copy_from_slice(&iv[..12]);
        RecordKey { key: LessSafeKey::new(UnboundKey::new(suite.alg, key).expect("aead key")), iv: ivb, seq: 0 }
    }

    fn nonce(&self) -> Nonce {
        let mut n = self.iv;
        let s = self.seq.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= s[i];
        }
        Nonce::assume_unique_for_key(n)
    }

    /// Append one protected record (`23 03 03 len`) carrying `data` of inner type `typ`.
    pub fn seal_record(&mut self, typ: u8, data: &[u8], out: &mut Vec<u8>) {
        let start = out.len();
        let clen = data.len() + 1 + TAG_LEN;
        out.reserve(5 + clen);
        out.extend_from_slice(&[23, 3, 3, (clen >> 8) as u8, clen as u8]);
        out.extend_from_slice(data);
        out.push(typ);
        let mut hdr = [0u8; 5];
        hdr.copy_from_slice(&out[start..start + 5]);
        let nonce = self.nonce();
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(hdr), &mut out[start + 5..])
            .expect("seal");
        out.extend_from_slice(tag.as_ref());
        self.seq += 1;
    }

    /// Open a protected record body in place. Returns (inner type, plaintext length).
    pub fn open_in_place(&mut self, hdr: &[u8], body: &mut [u8]) -> io::Result<(u8, usize)> {
        if body.len() < TAG_LEN + 1 {
            return Err(bad_record());
        }
        let mut h = [0u8; 5];
        h.copy_from_slice(&hdr[..5]);
        let nonce = self.nonce();
        let plain = self.key.open_in_place(nonce, Aad::from(h), body).map_err(|_| bad_record())?;
        self.seq += 1;
        let mut end = plain.len();
        while end > 0 && plain[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "tls: record with no content type"));
        }
        Ok((plain[end - 1], end - 1))
    }
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8448 simple 1-RTT: early secret and derived values.
    #[test]
    fn rfc8448_key_schedule() {
        let h = HashAlg::Sha256;
        let early = h.extract(&[], &[0u8; 32]);
        assert_eq!(hex::encode(&early), "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a");
        let derived = h.derive_secret(&early, "derived", &[]);
        assert_eq!(hex::encode(&derived), "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba");
    }

    #[test]
    fn record_roundtrip() {
        let s = suite13(0x1301).unwrap();
        let secret = [7u8; 32];
        let mut w = RecordKey::new(s, &secret);
        let mut r = RecordKey::new(s, &secret);
        let mut out = Vec::new();
        w.seal_record(23, b"hello", &mut out);
        w.seal_record(22, b"x", &mut out);
        let (hdr, rest) = out.split_at_mut(5);
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let (t, n) = r.open_in_place(hdr, &mut rest[..len]).unwrap();
        assert_eq!((t, &rest[..n]), (23, &b"hello"[..]));
    }
}
