//! LEA block cipher (KISA, 128/192/256-bit keys) and LEA-GCM, for the
//! `lea-*-gcm` Shadowsocks methods (go-krypto/lea + crypto/cipher GCM).

use std::io;

use ghash::universal_hash::{KeyInit, UniversalHash};

const DELTA: [u32; 8] = [0xc3efe9db, 0x44626b02, 0x79e27c8a, 0x78df30ec, 0x715ea49e, 0xc785da0a, 0xe04ef22a, 0xe5c40957];

pub struct Lea {
    rk: Vec<[u32; 6]>,
}

impl Lea {
    pub fn new(key: &[u8]) -> Lea {
        let w = |i: usize| u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap());
        let mut rk = Vec::new();
        match key.len() {
            16 => {
                let mut t = [w(0), w(1), w(2), w(3)];
                for i in 0..24 {
                    let d = DELTA[i % 4];
                    t[0] = t[0].wrapping_add(d.rotate_left(i as u32)).rotate_left(1);
                    t[1] = t[1].wrapping_add(d.rotate_left(i as u32 + 1)).rotate_left(3);
                    t[2] = t[2].wrapping_add(d.rotate_left(i as u32 + 2)).rotate_left(6);
                    t[3] = t[3].wrapping_add(d.rotate_left(i as u32 + 3)).rotate_left(11);
                    rk.push([t[0], t[1], t[2], t[1], t[3], t[1]]);
                }
            }
            24 => {
                let mut t = [w(0), w(1), w(2), w(3), w(4), w(5)];
                const R: [u32; 6] = [1, 3, 6, 11, 13, 17];
                for i in 0..28 {
                    let d = DELTA[i % 6];
                    for j in 0..6 {
                        t[j] = t[j].wrapping_add(d.rotate_left((i + j) as u32)).rotate_left(R[j]);
                    }
                    rk.push(t);
                }
            }
            _ => {
                let mut t = [w(0), w(1), w(2), w(3), w(4), w(5), w(6), w(7)];
                const R: [u32; 6] = [1, 3, 6, 11, 13, 17];
                for i in 0..32 {
                    let d = DELTA[i % 8];
                    let mut r = [0u32; 6];
                    for j in 0..6 {
                        let k = (6 * i + j) % 8;
                        t[k] = t[k].wrapping_add(d.rotate_left((i + j) as u32)).rotate_left(R[j]);
                        r[j] = t[k];
                    }
                    rk.push(r);
                }
            }
        }
        Lea { rk }
    }

    pub fn encrypt(&self, b: &mut [u8; 16]) {
        let w = |i: usize| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap());
        let mut x = [w(0), w(1), w(2), w(3)];
        for k in &self.rk {
            let x0 = (x[0] ^ k[0]).wrapping_add(x[1] ^ k[1]).rotate_left(9);
            let x1 = (x[1] ^ k[2]).wrapping_add(x[2] ^ k[3]).rotate_right(5);
            let x2 = (x[2] ^ k[4]).wrapping_add(x[3] ^ k[5]).rotate_right(3);
            x = [x0, x1, x2, x[0]];
        }
        for i in 0..4 {
            b[4 * i..4 * i + 4].copy_from_slice(&x[i].to_le_bytes());
        }
    }
}

/// GCM over LEA with a 12-byte nonce and 16-byte tag.
pub struct LeaGcm {
    c: Lea,
    h: [u8; 16],
}

impl LeaGcm {
    pub fn new(key: &[u8]) -> LeaGcm {
        let c = Lea::new(key);
        let mut h = [0u8; 16];
        c.encrypt(&mut h);
        LeaGcm { c, h }
    }

    fn ctr(&self, j0: &[u8; 16], data: &mut [u8]) {
        let mut ctr = u32::from_be_bytes(j0[12..16].try_into().unwrap());
        for chunk in data.chunks_mut(16) {
            ctr = ctr.wrapping_add(1);
            let mut ks = *j0;
            ks[12..16].copy_from_slice(&ctr.to_be_bytes());
            self.c.encrypt(&mut ks);
            for (d, k) in chunk.iter_mut().zip(ks.iter()) {
                *d ^= k;
            }
        }
    }

    fn tag(&self, j0: &[u8; 16], ct: &[u8]) -> [u8; 16] {
        let mut g = ghash::GHash::new(&self.h.into());
        g.update_padded(ct);
        let mut lens = [0u8; 16];
        lens[8..].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
        g.update_padded(&lens);
        let s: [u8; 16] = g.finalize().into();
        let mut ek = *j0;
        self.c.encrypt(&mut ek);
        let mut t = [0u8; 16];
        for i in 0..16 {
            t[i] = s[i] ^ ek[i];
        }
        t
    }

    fn j0(nonce: &[u8]) -> [u8; 16] {
        let mut j = [0u8; 16];
        j[..12].copy_from_slice(&nonce[..12]);
        j[15] = 1;
        j
    }

    pub fn seal(&self, nonce: &[u8], buf: &mut [u8], plen: usize) {
        let j0 = Self::j0(nonce);
        let (data, tag) = buf.split_at_mut(plen);
        self.ctr(&j0, data);
        tag[..16].copy_from_slice(&self.tag(&j0, data));
    }

    pub fn open(&self, nonce: &[u8], buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len() - 16;
        let j0 = Self::j0(nonce);
        let (data, tag) = buf.split_at_mut(n);
        let t = self.tag(&j0, data);
        if t.iter().zip(tag.iter()).fold(0u8, |a, (x, y)| a | (x ^ y)) != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "cipher: message authentication failed"));
        }
        self.ctr(&j0, data);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn h(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    #[test]
    fn kisa_vectors() {
        for (k, p, c) in [
            ("0f1e2d3c4b5a69788796a5b4c3d2e1f0", "101112131415161718191a1b1c1d1e1f", "9fc84e3528c6c6185532c7a704648bfd"),
            ("0f1e2d3c4b5a69788796a5b4c3d2e1f0f0e1d2c3b4a59687", "202122232425262728292a2b2c2d2e2f", "6fb95e325aad1b878cdcf5357674c6f2"),
            ("0f1e2d3c4b5a69788796a5b4c3d2e1f0f0e1d2c3b4a5968778695a4b3c2d1e0f", "303132333435363738393a3b3c3d3e3f", "d651aff647b189c13a8900ca27f9e197"),
        ] {
            let mut b: [u8; 16] = h(p).try_into().unwrap();
            Lea::new(&h(k)).encrypt(&mut b);
            assert_eq!(b.to_vec(), h(c), "lea-{}", k.len() * 4);
        }
    }
}
