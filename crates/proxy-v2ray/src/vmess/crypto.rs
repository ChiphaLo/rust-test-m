//! VMess key schedule (metacubex/sing-vmess v0.2.5 protocol.go / kdf.go).

use aes::cipher::{BlockEncrypt, KeyInit};
use hmac::Mac;
use md5::{Digest as _, Md5};
use sha2::Sha256;

pub const KDF_SALT_AUTH_ID: &[u8] = b"AES Auth ID Encryption";
pub const KDF_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
pub const KDF_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
pub const KDF_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
pub const KDF_RESP_IV: &[u8] = b"AEAD Resp Header IV";
pub const KDF_ROOT: &[u8] = b"VMess AEAD KDF";
pub const KDF_HDR_KEY: &[u8] = b"VMess Header AEAD Key";
pub const KDF_HDR_IV: &[u8] = b"VMess Header AEAD Nonce";
pub const KDF_HDR_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
pub const KDF_HDR_LEN_IV: &[u8] = b"VMess Header AEAD Nonce_Length";

/// One level of the nested HMAC construction: `HMAC_{H}(key, msg)` where
/// `H` is the level below (SHA-256 at level 0).
fn nested(path: &[&[u8]], msg: &[u8]) -> [u8; 32] {
    let (last, below) = path.split_last().expect("non-empty path");
    if below.is_empty() {
        let mut m = <hmac::Hmac<Sha256> as Mac>::new_from_slice(last).expect("hmac key");
        m.update(msg);
        return m.finalize().into_bytes().into();
    }
    // HMAC with an arbitrary 64-byte-block hash function
    let mut k = [0u8; 64];
    if last.len() > 64 {
        k[..32].copy_from_slice(&nested(below, last));
    } else {
        k[..last.len()].copy_from_slice(last);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(msg);
    let ih = nested(below, &inner);
    let mut outer = Vec::with_capacity(96);
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&ih);
    nested(below, &outer)
}

/// sing-vmess `KDF(key, salt, path...)`.
pub fn kdf(key: &[u8], salt: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut p: Vec<&[u8]> = Vec::with_capacity(2 + path.len());
    p.push(KDF_ROOT);
    p.push(salt);
    p.extend_from_slice(path);
    nested(&p, key)
}

pub fn kdf16(key: &[u8], salt: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let mut o = [0u8; 16];
    o.copy_from_slice(&kdf(key, salt, path)[..16]);
    o
}

pub fn kdf12(key: &[u8], salt: &[u8], path: &[&[u8]]) -> [u8; 12] {
    let mut o = [0u8; 12];
    o.copy_from_slice(&kdf(key, salt, path)[..12]);
    o
}

/// `Key(user)`: the command key.
pub fn cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(uuid);
    h.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    h.finalize().into()
}

/// `AlterId(user)`: the first legacy alter ID.
pub fn alter_id(uuid: &[u8; 16]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(uuid);
    h.update(b"16167dc8-16b6-4e6d-b8bb-65dd68113a81");
    loop {
        let out: [u8; 16] = h.clone().finalize().into();
        if &out != uuid {
            return out;
        }
        h.update(b"533eff8a-4113-4b10-b5ce-0f5d76b98cd2");
    }
}

pub fn md5(b: &[u8]) -> [u8; 16] {
    Md5::digest(b).into()
}

/// `GenerateChacha20Poly1305Key`.
pub fn chacha_key(k: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let a = md5(k);
    out[..16].copy_from_slice(&a);
    let b = md5(&out[..16]);
    out[16..].copy_from_slice(&b);
    out
}

/// `AuthID(key, time)` with the 4 random bytes supplied.
pub fn auth_id(key: &[u8; 16], unix: i64, rnd: [u8; 4]) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&unix.to_be_bytes());
    b[8..12].copy_from_slice(&rnd);
    let crc = crc32fast::hash(&b[..12]);
    b[12..].copy_from_slice(&crc.to_be_bytes());
    let k = kdf16(key, KDF_SALT_AUTH_ID, &[]);
    let c = aes::Aes128::new(&k.into());
    let mut blk = aes::Block::from(b);
    c.encrypt_block(&mut blk);
    blk.into()
}

/// 32-bit FNV-1a.
pub fn fnv1a32(b: &[u8]) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for &c in b {
        h ^= c as u32;
        h = h.wrapping_mul(0x01000193);
    }
    h
}

pub fn sha256_16(b: &[u8]) -> [u8; 16] {
    let d = Sha256::digest(b);
    let mut o = [0u8; 16];
    o.copy_from_slice(&d[..16]);
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    // vectors produced with metacubex/sing-vmess v0.2.5
    #[test]
    fn kdf_vectors() {
        let k = b"0123456789abcdef";
        assert_eq!(hex::encode(kdf(k, KDF_SALT_AUTH_ID, &[])), "ebde3a0b17bf94c86fa140917ec6a0c9773a777693a18a40bb09b38fb9b0b816");
        assert_eq!(
            hex::encode(kdf(k, KDF_HDR_LEN_KEY, &[b"authid0123456789", b"nonce678"])),
            "1351e237a3ff54af2d59e4ab2c8d5bc167248a08abe9288826b99ce988f34810"
        );
        let u = crate::common::uuid_map("2b0c2e3a-8c4e-4c1d-9d3e-111111111111");
        assert_eq!(hex::encode(cmd_key(&u)), "36ef99170923a4778151d8dff50d6cd1");
        assert_eq!(hex::encode(alter_id(&u)), "8613ce9db0ed86747586a151fd9f78ee");
        assert_eq!(hex::encode(chacha_key(k)), "4032af8d61035123906e58e067140cc567304ba676a616064c4340059e1b6370");
    }
}
