//! AEZ v5 (Yawning/aez port) for the `aez-384` Shadowsocks method: 48-byte
//! key, 16-byte nonce, 16-byte tag, no associated data.

use std::io;

use aes::hazmat::cipher_round;
use aes::Block;

const BS: usize = 16;
type B = [u8; BS];
const ZERO: B = [0u8; BS];

#[inline]
fn x2(a: &[u8], b: &[u8], dst: &mut [u8]) {
    for i in 0..BS {
        dst[i] = a[i] ^ b[i];
    }
}

fn double(p: &mut B) {
    let tmp = p[0];
    for i in 0..15 {
        p[i] = (p[i] << 1) | (p[i + 1] >> 7);
    }
    p[15] = (p[15] << 1) ^ if tmp >> 7 == 1 { 135 } else { 0 };
}

fn mult(x: u32, src: &B) -> B {
    let mut t = *src;
    let mut r = ZERO;
    let mut x = x;
    while x != 0 {
        if x & 1 != 0 {
            for i in 0..BS {
                r[i] ^= t[i];
            }
        }
        double(&mut t);
        x >>= 1;
    }
    r
}

pub struct Aez {
    i: [B; 2],
    j: [B; 3],
    l: [B; 8],
    key_i: B,
    key_j: B,
    key_l: B,
}

impl Aez {
    pub fn new(key: &[u8]) -> Aez {
        assert_eq!(key.len(), 48, "aez-384 key");
        let k = |o: usize| -> B { key[o..o + 16].try_into().unwrap() };
        let (ki, kj, kl) = (k(0), k(16), k(32));
        let i1 = mult(2, &ki);
        let j1 = mult(2, &kj);
        let j2 = mult(2, &j1);
        let mut l = [ZERO; 8];
        l[1] = kl;
        l[2] = mult(2, &l[1]);
        x2(&l[2].clone(), &l[1].clone(), &mut l[3]);
        l[4] = mult(2, &l[2]);
        x2(&l[4].clone(), &l[1].clone(), &mut l[5]);
        l[6] = mult(2, &l[3]);
        x2(&l[6].clone(), &l[1].clone(), &mut l[7]);
        Aez { i: [ki, i1], j: [kj, j1, j2], l, key_i: ki, key_j: kj, key_l: kl }
    }

    fn rounds(&self, b: &mut B, keys: &[&B]) {
        let blk = Block::from_mut_slice(b);
        for k in keys {
            cipher_round(blk, Block::from_slice(&k[..]));
        }
    }

    fn aes4(&self, j: &B, i: &B, l: &B, src: &[u8]) -> B {
        let mut d = ZERO;
        for n in 0..BS {
            d[n] = j[n] ^ i[n] ^ l[n] ^ src[n];
        }
        self.rounds(&mut d, &[&self.key_j, &self.key_i, &self.key_l, &ZERO]);
        d
    }

    fn aes10(&self, l: &B, src: &[u8]) -> B {
        let mut d = ZERO;
        x2(src, l, &mut d);
        let (i, j, k) = (&self.key_i, &self.key_j, &self.key_l);
        self.rounds(&mut d, &[i, j, k, i, j, k, i, j, k, i]);
        d
    }

    fn hash(&self, nonce: &[u8], tau: u32) -> B {
        let mut buf = ZERO;
        buf[12..].copy_from_slice(&tau.to_be_bytes());
        let mut jj = ZERO;
        x2(&self.j[0], &self.j[1], &mut jj);
        let mut sum = self.aes4(&jj, &self.i[1], &self.l[1], &buf);
        let empty = nonce.is_empty();
        let mut n = nonce;
        let mut ii = self.i[1];
        let mut idx = 1usize;
        while n.len() >= BS {
            let t = self.aes4(&self.j[2], &ii, &self.l[idx % 8], &n[..BS]);
            for k in 0..BS {
                sum[k] ^= t[k];
            }
            n = &n[BS..];
            if idx % 8 == 0 {
                double(&mut ii);
            }
            idx += 1;
        }
        if !n.is_empty() || empty {
            let mut b = ZERO;
            b[..n.len()].copy_from_slice(n);
            b[n.len()] = 0x80;
            let t = self.aes4(&self.j[2], &self.i[0], &self.l[0], &b);
            for k in 0..BS {
                sum[k] ^= t[k];
            }
        }
        sum
    }

    fn prf(&self, delta: &B, tau: usize, out: &mut [u8]) {
        let mut ctr = ZERO;
        let mut off = 0;
        let mut left = tau;
        while left >= BS {
            let mut b = ZERO;
            x2(delta, &ctr, &mut b);
            let r = self.aes10(&self.l[3], &b);
            out[off..off + BS].copy_from_slice(&r);
            let mut i = 15usize;
            loop {
                ctr[i] = ctr[i].wrapping_add(1);
                if ctr[i] != 0 || i == 0 {
                    break;
                }
                i -= 1;
            }
            left -= BS;
            off += BS;
        }
        if left > 0 {
            let mut b = ZERO;
            x2(delta, &ctr, &mut b);
            let r = self.aes10(&self.l[3], &b);
            out[off..off + left].copy_from_slice(&r[..left]);
        }
    }

    /// In-place AEZ-core over `buf` (len >= 32), `d` = 0 encipher / 1 decipher.
    fn core(&self, delta: &B, buf: &mut [u8], d: usize) {
        let len = buf.len();
        let frag = len % 32;
        let initial = len - frag - 32;
        let mut x = ZERO;
        let mut y = ZERO;
        // pass 1 (in place: out == in)
        if len >= 64 {
            let mut ii = self.i[1];
            let mut idx = 1usize;
            let mut off = 0;
            let mut left = len;
            while left >= 64 {
                let t = self.aes4(&self.j[0], &ii, &self.l[idx % 8], &buf[off + BS..off + 2 * BS]);
                for k in 0..BS {
                    buf[off + k] ^= t[k];
                }
                let t = self.aes4(&ZERO, &self.i[0], &self.l[0], &buf[off..off + BS]);
                for k in 0..BS {
                    buf[off + BS + k] ^= t[k];
                    x[k] ^= buf[off + BS + k];
                }
                off += 32;
                left -= 32;
                if idx % 8 == 0 {
                    double(&mut ii);
                }
                idx += 1;
            }
        }
        // finish X
        {
            let fr = &buf[initial..initial + frag];
            if frag >= BS {
                let t = self.aes4(&ZERO, &self.i[1], &self.l[4], &fr[..BS]);
                for k in 0..BS {
                    x[k] ^= t[k];
                }
                let mut p = ZERO;
                p[..frag - BS].copy_from_slice(&fr[BS..]);
                p[frag - BS] = 0x80;
                let t = self.aes4(&ZERO, &self.i[1], &self.l[5], &p);
                for k in 0..BS {
                    x[k] ^= t[k];
                }
            } else if frag > 0 {
                let mut p = ZERO;
                p[..frag].copy_from_slice(fr);
                p[frag] = 0x80;
                let t = self.aes4(&ZERO, &self.i[1], &self.l[4], &p);
                for k in 0..BS {
                    x[k] ^= t[k];
                }
            }
        }
        // S
        let last = len - 32;
        let mut s = ZERO;
        {
            let tin: [u8; 32] = buf[last..].try_into().unwrap();
            let t = self.aes4(&ZERO, &self.i[1], &self.l[(1 + d) % 8], &tin[BS..]);
            let mut o0 = ZERO;
            for k in 0..BS {
                o0[k] = x[k] ^ tin[k] ^ delta[k] ^ t[k];
            }
            let t = self.aes10(&self.l[(1 + d) % 8], &o0);
            let mut o1 = ZERO;
            for k in 0..BS {
                o1[k] = tin[BS + k] ^ t[k];
                s[k] = o0[k] ^ o1[k];
            }
            buf[last..last + BS].copy_from_slice(&o0);
            buf[last + BS..].copy_from_slice(&o1);
        }
        // pass 2
        if len >= 64 {
            let mut ii = self.i[1];
            let mut idx = 1usize;
            let mut off = 0;
            let mut left = len;
            while left >= 64 {
                let t = self.aes4(&self.j[1], &ii, &self.l[idx % 8], &s);
                for k in 0..BS {
                    buf[off + k] ^= t[k];
                    buf[off + BS + k] ^= t[k];
                    y[k] ^= buf[off + k];
                }
                let t = self.aes4(&ZERO, &self.i[0], &self.l[0], &buf[off + BS..off + 2 * BS]);
                for k in 0..BS {
                    buf[off + k] ^= t[k];
                }
                let t = self.aes4(&self.j[0], &ii, &self.l[idx % 8], &buf[off..off + BS]);
                for k in 0..BS {
                    buf[off + BS + k] ^= t[k];
                }
                // swap the two blocks
                let (a, b) = buf[off..off + 32].split_at_mut(BS);
                a.swap_with_slice(b);
                off += 32;
                left -= 32;
                if idx % 8 == 0 {
                    double(&mut ii);
                }
                idx += 1;
            }
        }
        // finish Y and the fragment
        {
            let mut o = initial;
            let mut fr = frag;
            if fr >= BS {
                let t = self.aes10(&self.l[4], &s);
                for k in 0..BS {
                    buf[o + k] ^= t[k];
                }
                let t = self.aes4(&ZERO, &self.i[1], &self.l[4], &buf[o..o + BS]);
                for k in 0..BS {
                    y[k] ^= t[k];
                }
                o += BS;
                fr -= BS;
                let t = self.aes10(&self.l[5], &s);
                let mut tmp = ZERO;
                for k in 0..fr {
                    tmp[k] = buf[o + k] ^ t[k];
                }
                buf[o..o + fr].copy_from_slice(&tmp[..fr]);
                tmp[fr] = 0x80;
                let t = self.aes4(&ZERO, &self.i[1], &self.l[5], &tmp);
                for k in 0..BS {
                    y[k] ^= t[k];
                }
            } else if fr > 0 {
                let t = self.aes10(&self.l[4], &s);
                let mut tmp = ZERO;
                for k in 0..fr {
                    tmp[k] = buf[o + k] ^ t[k];
                }
                buf[o..o + fr].copy_from_slice(&tmp[..fr]);
                tmp[fr] = 0x80;
                let t = self.aes4(&ZERO, &self.i[1], &self.l[4], &tmp);
                for k in 0..BS {
                    y[k] ^= t[k];
                }
            }
        }
        // last two blocks
        {
            let l2 = &self.l[(2 + 8 - d) % 8];
            let t = self.aes10(l2, &buf[last + BS..last + 2 * BS]);
            for k in 0..BS {
                buf[last + k] ^= t[k];
            }
            let t = self.aes4(&ZERO, &self.i[1], l2, &buf[last..last + BS]);
            for k in 0..BS {
                buf[last + BS + k] ^= t[k] ^ delta[k] ^ y[k];
            }
            let (a, b) = buf[last..].split_at_mut(BS);
            a.swap_with_slice(b);
        }
    }

    fn tiny(&self, delta: &B, buf: &mut [u8], d: usize) {
        let in_bytes = buf.len();
        let (mut i, rounds) = match in_bytes {
            1 => (7usize, 24usize),
            2 => (7, 16),
            n if n < 16 => (7, 10),
            _ => (6, 8),
        };
        if in_bytes >= 16 {
            i = 6;
        }
        let half = (in_bytes + 1) / 2;
        let mut l = ZERO;
        let mut r = ZERO;
        let mut mask = 0x00u8;
        let mut pad = 0x80u8;
        l[..half].copy_from_slice(&buf[..half]);
        r[..half].copy_from_slice(&buf[in_bytes / 2..in_bytes / 2 + half]);
        if in_bytes & 1 != 0 {
            for k in 0..in_bytes / 2 {
                r[k] = (r[k] << 4) | (r[k + 1] >> 4);
            }
            r[in_bytes / 2] <<= 4;
            pad = 0x08;
            mask = 0xf0;
        }
        let (mut j, step): (isize, isize);
        if d != 0 {
            if in_bytes < 16 {
                let mut b = ZERO;
                b[..in_bytes].copy_from_slice(buf);
                b[0] |= 0x80;
                for k in 0..BS {
                    b[k] ^= delta[k];
                }
                let t = self.aes4(&ZERO, &self.i[1], &self.l[3], &b);
                l[0] ^= t[0] & 0x80;
            }
            j = rounds as isize - 1;
            step = -1;
        } else {
            j = 0;
            step = 1;
        }
        for _ in 0..rounds / 2 {
            let mut b = ZERO;
            b[..half].copy_from_slice(&r[..half]);
            b[in_bytes / 2] = (b[in_bytes / 2] & mask) | pad;
            for k in 0..BS {
                b[k] ^= delta[k];
            }
            b[15] ^= j as u8;
            let t = self.aes4(&ZERO, &self.i[1], &self.l[i], &b);
            for k in 0..BS {
                l[k] ^= t[k];
            }
            let mut b = ZERO;
            b[..half].copy_from_slice(&l[..half]);
            b[in_bytes / 2] = (b[in_bytes / 2] & mask) | pad;
            for k in 0..BS {
                b[k] ^= delta[k];
            }
            b[15] ^= (j + step) as u8;
            let t = self.aes4(&ZERO, &self.i[1], &self.l[i], &b);
            for k in 0..BS {
                r[k] ^= t[k];
            }
            j += 2 * step;
        }
        let mut b = [0u8; 2 * BS];
        b[..in_bytes / 2].copy_from_slice(&r[..in_bytes / 2]);
        b[in_bytes / 2..in_bytes / 2 + half].copy_from_slice(&l[..half]);
        if in_bytes & 1 != 0 {
            let mut k = in_bytes - 1;
            while k > in_bytes / 2 {
                b[k] = (b[k] >> 4) | (b[k - 1] << 4);
                k -= 1;
            }
            b[in_bytes / 2] = (l[0] >> 4) | (r[in_bytes / 2] & 0xf0);
        }
        buf.copy_from_slice(&b[..in_bytes]);
        if in_bytes < 16 && d == 0 {
            for v in b[in_bytes..BS].iter_mut() {
                *v = 0;
            }
            b[0] |= 0x80;
            for k in 0..BS {
                b[k] ^= delta[k];
            }
            let t = self.aes4(&ZERO, &self.i[1], &self.l[3], &b[..BS]);
            buf[0] ^= t[0] & 0x80;
        }
        let _ = &mut i;
    }

    fn cipher(&self, delta: &B, buf: &mut [u8], d: usize) {
        if buf.is_empty() {
            return;
        }
        if buf.len() < 32 {
            self.tiny(delta, buf, d);
        } else {
            self.core(delta, buf, d);
        }
    }

    /// `buf[..plen]` plaintext, `buf[plen..plen+16]` scratch for the tag.
    pub fn seal(&self, nonce: &[u8], buf: &mut [u8], plen: usize) {
        let delta = self.hash(&nonce[..16], 16 * 8);
        if plen == 0 {
            self.prf(&delta, 16, buf);
            return;
        }
        for v in buf[plen..].iter_mut() {
            *v = 0;
        }
        self.cipher(&delta, buf, 0);
    }

    pub fn open(&self, nonce: &[u8], buf: &mut [u8]) -> io::Result<usize> {
        let delta = self.hash(&nonce[..16], 16 * 8);
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "aez: Message authentication failed");
        if buf.len() < 16 {
            return Err(bad());
        }
        if buf.len() == 16 {
            let mut x = [0u8; 16];
            self.prf(&delta, 16, &mut x);
            if x.iter().zip(buf.iter()).fold(0u8, |a, (p, q)| a | (p ^ q)) != 0 {
                return Err(bad());
            }
            return Ok(0);
        }
        self.cipher(&delta, buf, 1);
        let n = buf.len() - 16;
        if buf[n..].iter().fold(0u8, |a, v| a | v) != 0 {
            return Err(bad());
        }
        Ok(n)
    }
}
