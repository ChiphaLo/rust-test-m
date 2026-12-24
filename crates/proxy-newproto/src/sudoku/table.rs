//! Sudoku puzzle tables (`obfs/sudoku/{grid,layout,table,ascii_mode}.go`).

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use super::gorand::GoRand;

pub const TOKEN_ASCII: &str = "ascii";
pub const TOKEN_ENTROPY: &str = "entropy";

/// `ASCIIMode` (uplink / downlink tokens).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsciiMode {
    pub up: &'static str,
    pub down: &'static str,
}

fn norm_token(t: &str) -> Option<&'static str> {
    match t.trim().to_ascii_lowercase().as_str() {
        "ascii" | "prefer_ascii" => Some(TOKEN_ASCII),
        "entropy" | "prefer_entropy" | "" => Some(TOKEN_ENTROPY),
        _ => None,
    }
}

/// `ParseASCIIMode`.
pub fn parse_ascii_mode(mode: &str) -> Result<AsciiMode, String> {
    let raw = mode.trim().to_ascii_lowercase();
    match raw.as_str() {
        "" | "entropy" | "prefer_entropy" => return Ok(AsciiMode { up: TOKEN_ENTROPY, down: TOKEN_ENTROPY }),
        "ascii" | "prefer_ascii" => return Ok(AsciiMode { up: TOKEN_ASCII, down: TOKEN_ASCII }),
        _ => {}
    }
    let bad = || format!("invalid ascii mode: {mode}");
    let rest = raw.strip_prefix("up_").ok_or_else(bad)?;
    let (u, d) = rest.split_once("_down_").ok_or_else(bad)?;
    Ok(AsciiMode { up: norm_token(u).ok_or_else(bad)?, down: norm_token(d).ok_or_else(bad)? })
}

impl AsciiMode {
    pub fn canonical(&self) -> String {
        if self.up == TOKEN_ASCII && self.down == TOKEN_ASCII {
            return "prefer_ascii".into();
        }
        if self.up == TOKEN_ENTROPY && self.down == TOKEN_ENTROPY {
            return "prefer_entropy".into();
        }
        format!("up_{}_down_{}", self.up, self.down)
    }
}

/// `byteLayout`.
pub struct Layout {
    pub is_ascii: bool,
    pub pad_marker: u8,
    pub padding_pool: Vec<u8>,
    pub hint_table: [bool; 256],
    pub encode_hint: [[u8; 16]; 4],
    pub encode_group: [u8; 64],
    pub decode_group: [u8; 256],
    pub group_valid: [bool; 256],
}

impl Layout {
    fn blank(is_ascii: bool, pad_marker: u8, padding_pool: Vec<u8>) -> Layout {
        Layout {
            is_ascii,
            pad_marker,
            padding_pool,
            hint_table: [false; 256],
            encode_hint: [[0; 16]; 4],
            encode_group: [0; 64],
            decode_group: [0; 256],
            group_valid: [false; 256],
        }
    }

    fn ascii() -> Layout {
        let mut l = Layout::blank(true, 0x3f, (0..32).map(|i| 0x20 + i as u8).collect());
        for val in 0..4u8 {
            for pos in 0..16u8 {
                let mut b = 0x40 | (val << 4) | pos;
                if b == 0x7f {
                    b = b'\n';
                }
                l.encode_hint[val as usize][pos as usize] = b;
            }
        }
        for g in 0..64u8 {
            let mut b = 0x40 | g;
            if b == 0x7f {
                b = b'\n';
            }
            l.encode_group[g as usize] = b;
        }
        for b in 0..256usize {
            let w = b as u8;
            if w & 0x40 == 0x40 {
                l.hint_table[b] = true;
                l.decode_group[b] = w & 0x3f;
                l.group_valid[b] = true;
            }
        }
        l.hint_table[b'\n' as usize] = true;
        l.decode_group[b'\n' as usize] = 0x3f;
        l.group_valid[b'\n' as usize] = true;
        l
    }

    fn entropy() -> Layout {
        let mut pad = Vec::with_capacity(16);
        for i in 0..8u8 {
            pad.push(0x80 + i);
            pad.push(0x10 + i);
        }
        let mut l = Layout::blank(false, 0x80, pad);
        for val in 0..4u8 {
            for pos in 0..16u8 {
                l.encode_hint[val as usize][pos as usize] = (val << 5) | pos;
            }
        }
        for g in 0..64u8 {
            l.encode_group[g as usize] = ((g & 0x30) << 1) | (g & 0x0f);
        }
        for b in 0..256usize {
            let w = b as u8;
            if w & 0x90 != 0 {
                continue;
            }
            l.hint_table[b] = true;
            l.decode_group[b] = ((w >> 1) & 0x30) | (w & 0x0f);
            l.group_valid[b] = true;
        }
        l
    }

    fn custom(pattern: &str) -> Result<Layout, String> {
        let cleaned: String = pattern.trim().replace(' ', "").to_lowercase();
        if cleaned.len() != 8 {
            return Err(format!("custom table must have 8 symbols, got {}", cleaned.len()));
        }
        let (mut xb, mut pb, mut vb) = (Vec::new(), Vec::new(), Vec::new());
        for (i, c) in cleaned.chars().enumerate() {
            let bit = 7 - i as u8;
            match c {
                'x' => xb.push(bit),
                'p' => pb.push(bit),
                'v' => vb.push(bit),
                _ => return Err(format!("invalid char {} in custom table", go_quote_rune(c))),
            }
        }
        if xb.len() != 2 || pb.len() != 2 || vb.len() != 4 {
            return Err("custom table must contain exactly 2 x, 2 p, 4 v".into());
        }
        let xmask = xb.iter().fold(0u8, |m, b| m | (1 << b));
        let enc = |val: u8, pos: u8, drop: Option<usize>| -> u8 {
            let mut out = xmask;
            if let Some(d) = drop {
                out &= !(1 << xb[d]);
            }
            if val & 2 != 0 {
                out |= 1 << pb[0];
            }
            if val & 1 != 0 {
                out |= 1 << pb[1];
            }
            for (i, bit) in vb.iter().enumerate() {
                if (pos >> (3 - i as u8)) & 1 == 1 {
                    out |= 1 << bit;
                }
            }
            out
        };
        let mut padding: Vec<u8> = Vec::new();
        for drop in 0..xb.len() {
            for val in 0..4u8 {
                for pos in 0..16u8 {
                    let b = enc(val, pos, Some(drop));
                    if b.count_ones() >= 5 && !padding.contains(&b) {
                        padding.push(b);
                    }
                }
            }
        }
        padding.sort_unstable();
        if padding.is_empty() {
            return Err("custom table produced empty padding pool".into());
        }
        let mut l = Layout::blank(false, padding[0], padding);
        for val in 0..4u8 {
            for pos in 0..16u8 {
                l.encode_hint[val as usize][pos as usize] = enc(val, pos, None);
            }
        }
        for g in 0..64u8 {
            l.encode_group[g as usize] = enc((g >> 4) & 3, g & 0x0f, None);
        }
        for b in 0..256usize {
            let w = b as u8;
            if w & xmask != xmask {
                continue;
            }
            l.hint_table[b] = true;
            let mut val = 0u8;
            let mut pos = 0u8;
            if w & (1 << pb[0]) != 0 {
                val |= 2;
            }
            if w & (1 << pb[1]) != 0 {
                val |= 1;
            }
            for (i, bit) in vb.iter().enumerate() {
                if w & (1 << bit) != 0 {
                    pos |= 1 << (3 - i as u8);
                }
            }
            l.decode_group[b] = (val << 4) | pos;
            l.group_valid[b] = true;
        }
        Ok(l)
    }
}

/// Go `%q` for a rune (enough for ASCII and printable characters).
fn go_quote_rune(c: char) -> String {
    match c {
        '\'' => "'\\''".into(),
        '\\' => "'\\\\'".into(),
        '\n' => "'\\n'".into(),
        '\t' => "'\\t'".into(),
        '\r' => "'\\r'".into(),
        c if (c as u32) < 0x20 || c as u32 == 0x7f => format!("'\\x{:02x}'", c as u32),
        c => format!("'{c}'"),
    }
}

fn resolve_layout(mode: &str, custom: &str) -> Result<Layout, String> {
    match mode.to_ascii_lowercase().as_str() {
        "ascii" | "prefer_ascii" => return Ok(Layout::ascii()),
        "entropy" | "prefer_entropy" | "" => {}
        _ => return Err(format!("invalid ascii mode: {mode}")),
    }
    if !custom.trim().is_empty() {
        return Layout::custom(custom);
    }
    Ok(Layout::entropy())
}

/// One direction of a `Table`.
///
/// Decoding does not hash the sorted hint bytes like Go's `DecodeMap`: each
/// hint byte maps to (value, position) through `decode_group`, the four
/// positions select one of the 1820 combinations and the values (in position
/// order) one of 256 tuples, which indexes a dense table.
pub struct DirTable {
    enc: Vec<[u8; 4]>,
    enc_off: Vec<u32>,
    dec: Box<[u8]>,
    dec_ok: Box<[u64]>,
    pub layout: Layout,
}

impl DirTable {
    #[inline]
    pub fn puzzles(&self, b: u8) -> &[[u8; 4]] {
        &self.enc[self.enc_off[b as usize] as usize..self.enc_off[b as usize + 1] as usize]
    }
    /// Decodes four hint bytes (all of which must be hints of this layout).
    #[inline]
    pub fn decode4(&self, a: u8, b: u8, c: u8, d: u8) -> Option<u8> {
        let dg = &self.layout.decode_group;
        let (ga, gb, gc, gd) = (dg[a as usize] as u32, dg[b as usize] as u32, dg[c as usize] as u32, dg[d as usize] as u32);
        let (pa, pb, pc, pd) = (ga & 15, gb & 15, gc & 15, gd & 15);
        let mask = (1u32 << pa) | (1 << pb) | (1 << pc) | (1 << pd);
        let ci = mask_to_combo()[mask as usize];
        if ci == u16::MAX {
            return None;
        }
        let rank = |p: u32| (mask & ((1 << p) - 1)).count_ones() * 2;
        let tuple = (ga >> 4) << rank(pa) | (gb >> 4) << rank(pb) | (gc >> 4) << rank(pc) | (gd >> 4) << rank(pd);
        let idx = ci as usize * 256 + tuple as usize;
        if self.dec_ok[idx >> 6] >> (idx & 63) & 1 == 0 {
            return None;
        }
        Some(self.dec[idx])
    }
}

/// Position bit mask → combination index (u16::MAX when not 4 positions).
fn mask_to_combo() -> &'static [u16] {
    static M: OnceLock<Vec<u16>> = OnceLock::new();
    M.get_or_init(|| {
        let mut m = vec![u16::MAX; 1 << 16];
        for (i, p) in combos().0.iter().enumerate() {
            m[p.iter().fold(0usize, |a, &x| a | 1 << x)] = i as u16;
        }
        m
    })
}

/// `Table` with its opposite direction.
pub struct Table {
    pub up: Arc<DirTable>,
    pub down: Arc<DirTable>,
    pub hint: u32,
}

impl Table {
    pub fn is_ascii(&self) -> bool {
        self.up.layout.is_ascii
    }
}

/// `GenerateAllGrids`: the 288 4x4 sudoku solutions in backtracking order.
pub fn all_grids() -> &'static [[u8; 16]] {
    static G: OnceLock<Vec<[u8; 16]>> = OnceLock::new();
    G.get_or_init(|| {
        fn bt(idx: usize, g: &mut [u8; 16], out: &mut Vec<[u8; 16]>) {
            if idx == 16 {
                out.push(*g);
                return;
            }
            let (row, col) = (idx / 4, idx % 4);
            let (br, bc) = ((row / 2) * 2, (col / 2) * 2);
            for num in 1..=4u8 {
                let mut ok = (0..4).all(|i| g[row * 4 + i] != num && g[i * 4 + col] != num);
                if ok {
                    'o: for r in 0..2 {
                        for c in 0..2 {
                            if g[(br + r) * 4 + bc + c] == num {
                                ok = false;
                                break 'o;
                            }
                        }
                    }
                }
                if ok {
                    g[idx] = num;
                    bt(idx + 1, g, out);
                    g[idx] = 0;
                }
            }
        }
        let mut out = Vec::with_capacity(288);
        bt(0, &mut [0; 16], &mut out);
        out
    })
}

/// 4-of-16 combinations in lexicographic order, and for each one the number of
/// grids showing each (v0,v1,v2,v3) value tuple (index = sum (v-1) << 2i).
fn combos() -> &'static (Vec<[usize; 4]>, Vec<[u16; 256]>) {
    static C: OnceLock<(Vec<[usize; 4]>, Vec<[u16; 256]>)> = OnceLock::new();
    C.get_or_init(|| {
        let mut cs = Vec::with_capacity(1820);
        for a in 0..16 {
            for b in a + 1..16 {
                for c in b + 1..16 {
                    for d in c + 1..16 {
                        cs.push([a, b, c, d]);
                    }
                }
            }
        }
        let grids = all_grids();
        let counts = cs
            .iter()
            .map(|p| {
                let mut cnt = [0u16; 256];
                for g in grids {
                    cnt[tuple_idx(g, p)] += 1;
                }
                cnt
            })
            .collect();
        (cs, counts)
    })
}

#[inline]
fn tuple_idx(g: &[u8; 16], p: &[usize; 4]) -> usize {
    (g[p[0]] as usize - 1) | (g[p[1]] as usize - 1) << 2 | (g[p[2]] as usize - 1) << 4 | (g[p[3]] as usize - 1) << 6
}

fn new_dir_table(key: &str, mode: &str, custom: &str) -> Result<DirTable, String> {
    let layout = resolve_layout(mode, custom)?;
    let grids = all_grids();
    let seed = i64::from_be_bytes(Sha256::digest(key.as_bytes())[..8].try_into().unwrap());
    let mut rng = GoRand::new(seed);
    let mut shuffled: Vec<[u8; 16]> = grids.to_vec();
    rng.shuffle(shuffled.len(), |i, j| shuffled.swap(i, j));
    let (cs, counts) = combos();
    let mut enc = Vec::with_capacity(256 * 400);
    let mut enc_off = Vec::with_capacity(257);
    let mut dec = vec![0u8; cs.len() * 256].into_boxed_slice();
    let mut dec_ok = vec![0u64; cs.len() * 256 / 64].into_boxed_slice();
    for (bv, target) in shuffled.iter().take(256).enumerate() {
        enc_off.push(enc.len() as u32);
        for (ci, p) in cs.iter().enumerate() {
            let ti = tuple_idx(target, p);
            if counts[ci][ti] != 1 {
                continue;
            }
            let mut h = [0u8; 4];
            for (i, &pos) in p.iter().enumerate() {
                let val = target[pos] - 1;
                h[i] = layout.encode_hint[(val & 3) as usize][pos & 0x0f];
            }
            enc.push(h);
            let idx = ci * 256 + ti;
            dec[idx] = bv as u8;
            dec_ok[idx >> 6] |= 1 << (idx & 63);
        }
    }
    enc_off.push(enc.len() as u32);
    Ok(DirTable { enc, enc_off, dec, dec_ok, layout })
}

fn hint_fingerprint(key: &str, mode: &str, up: &str, down: &str) -> u32 {
    let s = ["sudoku-table-hint", key, mode, &up.trim().to_lowercase(), &down.trim().to_lowercase()].join("\x00");
    u32::from_be_bytes(Sha256::digest(s.as_bytes())[..4].try_into().unwrap())
}

fn pref(token: &str) -> &'static str {
    if token == TOKEN_ASCII {
        "prefer_ascii"
    } else {
        "prefer_entropy"
    }
}

fn dir_cached(key: &str, mode: &str, custom: &str) -> Result<Arc<DirTable>, String> {
    static CACHE: OnceLock<Mutex<HashMap<(String, String, String), Arc<DirTable>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let k = (key.to_string(), mode.to_string(), custom.to_string());
    if let Some(t) = cache.lock().get(&k) {
        return Ok(t.clone());
    }
    let t = Arc::new(new_dir_table(key, mode, custom)?);
    let mut g = cache.lock();
    if g.len() > 64 {
        g.clear();
    }
    g.insert(k, t.clone());
    Ok(t)
}

/// `NewTableWithCustom`.
pub fn new_table(key: &str, mode: &str, custom: &str) -> Result<Table, String> {
    let m = parse_ascii_mode(mode)?;
    let up_pat = if m.up == TOKEN_ENTROPY { custom } else { "" };
    let down_pat = if m.down == TOKEN_ENTROPY { custom } else { "" };
    let hint = hint_fingerprint(key, &m.canonical(), up_pat, down_pat);
    let up = dir_cached(key, pref(m.up), up_pat)?;
    let down = if m.up == m.down { up.clone() } else { dir_cached(key, pref(m.down), down_pat)? };
    Ok(Table { up, down, hint })
}

/// `NewClientTablesWithCustomPatterns`.
pub fn client_tables(key: &str, mode: &str, custom: &str, customs: &[String]) -> Result<Vec<Arc<Table>>, String> {
    parse_ascii_mode(mode)?;
    let mut pats: Vec<String> = customs.to_vec();
    if pats.is_empty() && !custom.trim().is_empty() {
        pats = vec![custom.to_string()];
    }
    if pats.is_empty() {
        pats = vec![String::new()];
    }
    pats.iter().map(|p| new_table(key, mode, p.trim()).map(Arc::new)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grids_and_tables() {
        assert_eq!(all_grids().len(), 288);
        assert_eq!(combos().0.len(), 1820);
        let t = new_table("k", "prefer_entropy", "").unwrap();
        for b in 0..256 {
            let l = t.up.puzzles(b as u8);
            assert!(!l.is_empty());
            for h in l {
                assert!(h.iter().all(|&x| t.up.layout.hint_table[x as usize]));
                assert_eq!(t.up.decode4(h[0], h[1], h[2], h[3]), Some(b as u8));
                assert_eq!(t.up.decode4(h[3], h[1], h[0], h[2]), Some(b as u8));
            }
        }
        assert!(Arc::ptr_eq(&t.up, &t.down));
        let t2 = new_table("k", "up_ascii_down_entropy", "xpxvvpvv").unwrap();
        assert!(t2.is_ascii() && !t2.down.layout.is_ascii);
        assert!(Layout::custom("xxpp").is_err());
        assert!(Layout::custom("xxppvvvq").err().unwrap().contains("invalid char 'q'"));
        assert_eq!(parse_ascii_mode("up_entropy_down_ascii").unwrap().canonical(), "up_entropy_down_ascii");
        assert!(parse_ascii_mode("foo").is_err());
    }
}
