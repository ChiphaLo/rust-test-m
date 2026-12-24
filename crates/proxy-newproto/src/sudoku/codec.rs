//! Sudoku byte codec (`obfs/sudoku/{rand,padding_prob,encode,conn,packed}.go`).

use std::io;

use super::table::{DirTable, Layout};

/// xorshift64* with cached 32-bit halves (`sudokuRand`).
pub struct SudokuRand {
    state: u64,
    cached: u32,
    have: bool,
}

impl SudokuRand {
    pub fn new(seed: i64) -> SudokuRand {
        let mut s = seed as u64;
        if s == 0 {
            s = 0x9e37_79b9_7f4a_7c15;
        }
        SudokuRand { state: s, cached: 0, have: false }
    }
    pub fn seeded() -> SudokuRand {
        SudokuRand::new(rand::random::<i64>())
    }
    #[inline]
    pub fn uint64(&mut self) -> u64 {
        self.have = false;
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    #[inline]
    pub fn uint32(&mut self) -> u32 {
        if self.have {
            self.have = false;
            return self.cached;
        }
        let v = self.uint64();
        self.cached = v as u32;
        self.have = true;
        (v >> 32) as u32
    }
    #[inline]
    pub fn intn(&mut self, n: usize) -> usize {
        if n <= 1 {
            return 0;
        }
        fast_intn(self.uint32(), n)
    }
}

#[inline]
fn fast_intn(u: u32, n: usize) -> usize {
    ((u as u64 * n as u64) >> 32) as usize
}

pub const PROB_ONE: u64 = 1 << 32;

/// `pickPaddingThreshold`.
pub fn pick_padding_threshold(r: &mut SudokuRand, pmin: i64, pmax: i64) -> u64 {
    let mut pmin = pmin.max(0);
    let mut pmax = pmax.max(pmin);
    pmax = pmax.min(100);
    pmin = pmin.min(100);
    let min = pmin as u64 * PROB_ONE / 100;
    let max = pmax as u64 * PROB_ONE / 100;
    if max <= min {
        return min;
    }
    let u = r.uint32() as u64;
    min + ((u * (max - min)) >> 32)
}

const PERM4: [[usize; 4]; 24] = [
    [0, 1, 2, 3],
    [0, 1, 3, 2],
    [0, 2, 1, 3],
    [0, 2, 3, 1],
    [0, 3, 1, 2],
    [0, 3, 2, 1],
    [1, 0, 2, 3],
    [1, 0, 3, 2],
    [1, 2, 0, 3],
    [1, 2, 3, 0],
    [1, 3, 0, 2],
    [1, 3, 2, 0],
    [2, 0, 1, 3],
    [2, 0, 3, 1],
    [2, 1, 0, 3],
    [2, 1, 3, 0],
    [2, 3, 0, 1],
    [2, 3, 1, 0],
    [3, 0, 1, 2],
    [3, 0, 2, 1],
    [3, 1, 0, 2],
    [3, 1, 2, 0],
    [3, 2, 0, 1],
    [3, 2, 1, 0],
];

/// Uplink (and pure downlink) puzzle encoder (`encodeSudokuPayload`).
pub struct Encoder {
    rng: SudokuRand,
    threshold: u64,
}

impl Encoder {
    pub fn new(pmin: i64, pmax: i64) -> Encoder {
        let mut rng = SudokuRand::seeded();
        let threshold = pick_padding_threshold(&mut rng, pmin, pmax);
        Encoder { rng, threshold }
    }

    /// Appends the encoding of `p` to `out`.
    pub fn encode(&mut self, t: &DirTable, p: &[u8], out: &mut Vec<u8>) {
        if p.is_empty() {
            return;
        }
        let rng = &mut self.rng;
        let th = self.threshold;
        let pads = &t.layout.padding_pool[..];
        let pl = pads.len();
        // Worst case 9 bytes per input byte plus one trailing pad.
        out.reserve(p.len() * 9 + 1);
        let base = out.len();
        let spare = out.spare_capacity_mut();
        let mut w = 0usize;
        macro_rules! put {
            ($v:expr) => {{
                // `spare` holds at least 9 * len + 1 slots (reserved above).
                spare[w].write($v);
                w += 1;
            }};
        }
        if th == 0 {
            for &b in p {
                let pz = t.puzzles(b);
                let z = pz[rng.intn(pz.len())];
                let perm = &PERM4[rng.intn(24)];
                put!(z[perm[0]]);
                put!(z[perm[1]]);
                put!(z[perm[2]]);
                put!(z[perm[3]]);
            }
        } else if th >= PROB_ONE {
            for &b in p {
                put!(pads[rng.intn(pl)]);
                let pz = t.puzzles(b);
                let z = pz[rng.intn(pz.len())];
                let perm = &PERM4[rng.intn(24)];
                for &idx in perm {
                    put!(pads[rng.intn(pl)]);
                    put!(z[idx]);
                }
            }
            put!(pads[rng.intn(pl)]);
        } else {
            for &b in p {
                if (rng.uint32() as u64) < th {
                    put!(pads[rng.intn(pl)]);
                }
                let pz = t.puzzles(b);
                let z = pz[rng.intn(pz.len())];
                let perm = &PERM4[rng.intn(24)];
                for &idx in perm {
                    if (rng.uint32() as u64) < th {
                        put!(pads[rng.intn(pl)]);
                    }
                    put!(z[idx]);
                }
            }
            if (rng.uint32() as u64) < th {
                put!(pads[rng.intn(pl)]);
            }
        }
        // SAFETY: the first `w` spare bytes were initialised above.
        unsafe { out.set_len(base + w) };
    }
}

fn map_miss() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "INVALID_SUDOKU_MAP_MISS")
}

/// Pure puzzle decoder (`Conn.Read`).
#[derive(Default)]
pub struct PureDecoder {
    hint: [u8; 4],
    count: usize,
}

impl PureDecoder {
    pub fn decode(&mut self, t: &DirTable, chunk: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let ht = &t.layout.hint_table;
        out.reserve(chunk.len() / 4 + 1);
        let mut i = 0;
        let n = chunk.len();
        while i < n {
            if self.count == 0 && i + 3 < n {
                let (a, b, c, d) = (chunk[i], chunk[i + 1], chunk[i + 2], chunk[i + 3]);
                if ht[a as usize] && ht[b as usize] && ht[c as usize] && ht[d as usize] {
                    out.push(t.decode4(a, b, c, d).ok_or_else(map_miss)?);
                    i += 4;
                    continue;
                }
            }
            let b = chunk[i];
            i += 1;
            if !ht[b as usize] {
                continue;
            }
            self.hint[self.count] = b;
            self.count += 1;
            if self.count == 4 {
                let h = self.hint;
                out.push(t.decode4(h[0], h[1], h[2], h[3]).ok_or_else(map_miss)?);
                self.count = 0;
            }
        }
        Ok(())
    }
}

/// Packed downlink decoder (`PackedConn.Read`).
#[derive(Default)]
pub struct PackedDecoder {
    buf: u64,
    bits: u32,
}

impl PackedDecoder {
    pub fn decode(&mut self, l: &Layout, chunk: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        out.reserve(chunk.len() * 3 / 4 + 1);
        let (mut rb, mut bits) = (self.buf, self.bits);
        let ht = &l.hint_table;
        let dg = &l.decode_group;
        let mut i = 0;
        let n = chunk.len();
        while i < n {
            if bits == 0 && i + 3 < n {
                let (a, b, c, d) = (chunk[i], chunk[i + 1], chunk[i + 2], chunk[i + 3]);
                if ht[a as usize] && ht[b as usize] && ht[c as usize] && ht[d as usize] {
                    let (g1, g2, g3, g4) = (dg[a as usize], dg[b as usize], dg[c as usize], dg[d as usize]);
                    out.extend_from_slice(&[(g1 << 2) | (g2 >> 4), (g2 << 4) | (g3 >> 2), (g3 << 6) | g4]);
                    i += 4;
                    continue;
                }
            }
            let b = chunk[i];
            i += 1;
            if !ht[b as usize] {
                if b == l.pad_marker {
                    rb = 0;
                    bits = 0;
                }
                continue;
            }
            if !l.group_valid[b as usize] {
                return Err(map_miss());
            }
            rb = (rb << 6) | dg[b as usize] as u64;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((rb >> bits) as u8);
                rb = if bits == 0 { 0 } else { rb & ((1u64 << bits) - 1) };
            }
        }
        self.buf = rb;
        self.bits = bits;
        Ok(())
    }
    pub fn reset(&mut self) {
        self.buf = 0;
        self.bits = 0;
    }
}

/// Packed encoder (server downlink writer); used by the unit tests.
#[cfg(test)]
pub fn packed_encode_simple(l: &Layout, p: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut bb, mut bc) = (0u64, 0u32);
    for &b in p {
        bb = (bb << 8) | b as u64;
        bc += 8;
        while bc >= 6 {
            bc -= 6;
            out.push(l.encode_group[((bb >> bc) & 0x3f) as usize]);
            bb &= (1u64 << bc) - 1;
        }
    }
    if bc > 0 {
        out.push(l.encode_group[((bb << (6 - bc)) & 0x3f) as usize]);
        out.push(l.pad_marker);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::table::new_table;
    use super::*;

    #[test]
    fn roundtrip() {
        for (mode, pat) in [("prefer_entropy", ""), ("prefer_ascii", ""), ("prefer_entropy", "xpxvvpvv")] {
            let t = new_table("seed", mode, pat).unwrap();
            let data: Vec<u8> = (0..5000u32).map(|i| (i * 7 + i / 3) as u8).collect();
            for (lo, hi) in [(0, 0), (10, 30), (100, 100)] {
                let mut e = Encoder::new(lo, hi);
                let mut wire = Vec::new();
                e.encode(&t.up, &data, &mut wire);
                let mut d = PureDecoder::default();
                let mut out = Vec::new();
                for c in wire.chunks(37) {
                    d.decode(&t.up, c, &mut out).unwrap();
                }
                assert_eq!(out, data);
            }
            for len in [1, 2, 3, 4, 100, 1001] {
                let wire = packed_encode_simple(&t.up.layout, &data[..len]);
                let mut d = PackedDecoder::default();
                let mut out = Vec::new();
                for c in wire.chunks(5) {
                    d.decode(&t.up.layout, c, &mut out).unwrap();
                }
                assert_eq!(out, &data[..len]);
            }
        }
    }

    #[test]
    fn rand_vector() {
        let mut r = SudokuRand::new(1);
        let a = r.uint64();
        let mut x = 1u64;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        assert_eq!(a, x.wrapping_mul(0x2545f4914f6cdd1d));
        let mut r = SudokuRand::new(5);
        let v = r.uint64();
        let mut r = SudokuRand::new(5);
        assert_eq!(r.uint32(), (v >> 32) as u32);
        assert_eq!(r.uint32(), v as u32);
    }
}

#[cfg(test)]
mod bench {
    use super::super::table::new_table;
    use super::*;

    #[test]
    #[ignore]
    fn codec_speed() {
        let t = new_table("seed", "prefer_entropy", "").unwrap();
        let data = vec![0x5au8; 64 << 20];
        let mut e = Encoder::new(10, 30);
        let mut wire = Vec::with_capacity(data.len() * 6);
        let st = std::time::Instant::now();
        for c in data.chunks(65507) {
            e.encode(&t.up, c, &mut wire);
        }
        let te = st.elapsed();
        let mut d = PureDecoder::default();
        let mut out = Vec::with_capacity(data.len());
        let st = std::time::Instant::now();
        for c in wire.chunks(65536) {
            d.decode(&t.up, c, &mut out).unwrap();
        }
        let td = st.elapsed();
        assert_eq!(out.len(), data.len());
        let mut small = Vec::with_capacity(1 << 20);
        let st = std::time::Instant::now();
        for c in data.chunks(65507) {
            small.clear();
            e.encode(&t.up, c, &mut small);
        }
        eprintln!("encode reuse {:.0} MB/s", 64.0 / st.elapsed().as_secs_f64());
        let mut e0 = Encoder::new(0, 0);
        let st = std::time::Instant::now();
        for c in data.chunks(65507) {
            small.clear();
            e0.encode(&t.up, c, &mut small);
        }
        eprintln!("encode nopad {:.0} MB/s", 64.0 / st.elapsed().as_secs_f64());
        let mut so = Vec::with_capacity(1 << 20);
        let st = std::time::Instant::now();
        for c in wire.chunks(65536) {
            so.clear();
            d.decode(&t.up, c, &mut so).unwrap();
        }
        eprintln!("decode reuse {:.0} MB/s", 64.0 / st.elapsed().as_secs_f64());
        eprintln!(
            "encode {:.0} MB/s decode {:.0} MB/s (plain)",
            64.0 / te.as_secs_f64(),
            64.0 / td.as_secs_f64()
        );
    }
}
