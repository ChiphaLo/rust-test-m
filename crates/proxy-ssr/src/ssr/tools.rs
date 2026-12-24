//! Helpers shared by the SSR codecs (mihomo `transport/ssr/tools` and
//! `transport/shadowsocks/core.Kdf`).

use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use rand::RngCore;
use sha1::Sha1;

/// The original Shadowsocks EVP_BytesToKey-style key derivation (MD5).
pub fn kdf(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(key_len + 16);
    let mut prev: [u8; 16] = [0; 16];
    let mut first = true;
    while out.len() < key_len {
        let mut h = Md5::new();
        if !first {
            h.update(prev);
        }
        h.update(password);
        prev = h.finalize().into();
        out.extend_from_slice(&prev);
        first = false;
    }
    out.truncate(key_len);
    out
}

pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut m = <Hmac<Md5> as Mac>::new_from_slice(key).expect("hmac accepts any key");
    m.update(data);
    m.finalize().into_bytes().into()
}

pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut m = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("hmac accepts any key");
    m.update(data);
    m.finalize().into_bytes().into()
}

pub fn md5_sum(b: &[u8]) -> Vec<u8> {
    Md5::digest(b).to_vec()
}

pub fn sha1_sum(b: &[u8]) -> Vec<u8> {
    Sha1::digest(b).to_vec()
}

pub fn crc32(b: &[u8]) -> u32 {
    crc32fast::hash(b)
}

/// zlib Adler-32 (Go `hash/adler32.Checksum`).
pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    const NMAX: usize = 5552;
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(NMAX) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

/// Append `n` random bytes.
pub fn append_rand(buf: &mut Vec<u8>, n: usize) {
    let start = buf.len();
    buf.resize(start + n, 0);
    rand::thread_rng().fill_bytes(&mut buf[start..]);
}

pub fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

/// Go `randv2.IntN(n)` (n > 0).
pub fn intn(n: usize) -> usize {
    use rand::Rng;
    rand::thread_rng().gen_range(0..n)
}

pub fn rand_f64() -> f64 {
    use rand::Rng;
    rand::thread_rng().gen::<f64>()
}

pub fn now_unix() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

/// `tools.XorShift128Plus`.
#[derive(Clone, Copy, Default, Debug)]
pub struct XorShift128Plus {
    s: [u64; 2],
}

#[allow(clippy::should_implement_trait)]
impl XorShift128Plus {
    pub fn next(&mut self) -> u64 {
        let mut x = self.s[0];
        let y = self.s[1];
        self.s[0] = y;
        x ^= x << 23;
        x ^= y ^ (x >> 17) ^ (y >> 26);
        self.s[1] = x;
        x.wrapping_add(y)
    }

    /// `InitFromBin`; `bin` is at least 16 bytes in every caller.
    pub fn init_from_bin(&mut self, bin: &[u8]) {
        let mut full = [0u8; 16];
        let n = bin.len().min(16);
        full[..n].copy_from_slice(&bin[..n]);
        self.s[0] = u64::from_le_bytes(full[..8].try_into().unwrap());
        self.s[1] = u64::from_le_bytes(full[8..16].try_into().unwrap());
    }

    /// `InitFromBinAndLength`. mihomo writes the length into the caller's
    /// hash in place; the callers never read those two bytes afterwards, so a
    /// copy is equivalent.
    pub fn init_from_bin_and_length(&mut self, bin: &[u8], length: usize) {
        let mut full = [0u8; 16];
        let n = bin.len().min(16);
        full[..n].copy_from_slice(&bin[..n]);
        full[..2].copy_from_slice(&(length as u16).to_le_bytes());
        self.s[0] = u64::from_le_bytes(full[..8].try_into().unwrap());
        self.s[1] = u64::from_le_bytes(full[8..16].try_into().unwrap());
        for _ in 0..4 {
            self.next();
        }
    }
}

/// A plain RC4 keystream (Go `crypto/rc4`).
#[derive(Clone)]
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

    pub fn apply(&mut self, buf: &mut [u8]) {
        let (mut i, mut j) = (self.i, self.j);
        let s = &mut self.s;
        for b in buf.iter_mut() {
            i = i.wrapping_add(1);
            let x = s[i as usize];
            j = j.wrapping_add(x);
            let y = s[j as usize];
            s[i as usize] = y;
            s[j as usize] = x;
            *b ^= s[x.wrapping_add(y) as usize];
        }
        self.i = i;
        self.j = j;
    }
}

pub fn b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_vectors() {
        // Values from Go core.Kdf
        assert_eq!(hex(&kdf(b"password", 16)), "5f4dcc3b5aa765d61d8327deb882cf99");
        assert_eq!(
            hex(&kdf(b"password", 32)),
            "5f4dcc3b5aa765d61d8327deb882cf992b95990a9151374abd8ff8c5a7a0fe08"
        );
    }

    #[test]
    fn adler_vectors() {
        assert_eq!(adler32(b"Wikipedia"), 0x11E60398);
        assert_eq!(adler32(b""), 1);
        let big = vec![0xffu8; 100_000];
        // reference: zlib adler32 of 100000 0xff bytes
        let (mut a, mut b) = (1u64, 0u64);
        for &x in &big {
            a = (a + x as u64) % 65521;
            b = (b + a) % 65521;
        }
        assert_eq!(adler32(&big), ((b << 16) | a) as u32);
    }

    #[test]
    fn rc4_vector() {
        let mut r = Rc4::new(b"Key");
        let mut d = *b"Plaintext";
        r.apply(&mut d);
        assert_eq!(hex(&d), "bbf316e8d940af0ad3");
    }

    #[test]
    fn xorshift() {
        let mut x = XorShift128Plus::default();
        x.init_from_bin(&[1u8; 16]);
        let a = x.next();
        let mut y = XorShift128Plus::default();
        y.init_from_bin(&[1u8; 16]);
        assert_eq!(a, y.next());
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
