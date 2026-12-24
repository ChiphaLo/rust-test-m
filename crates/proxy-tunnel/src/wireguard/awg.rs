//! AmneziaWG obfuscation as amneziawg-go implements it:
//! * `device_v1` (mihomo uses it for every `version` but 3): junk packets
//!   before each initiation (jc/jmin/jmax), random junk in front of each
//!   message (s1..s4), magic message types or type ranges (h1..h4) and the
//!   tag-built "special" (i1..i5) / "controlled" (j1..j3) handshake packets
//!   with `itime`;
//! * `device` (version 3): the same junk, paddings and type ranges, header
//!   protection (ChaCha20 over each message header, nonce = the first 12
//!   padding bytes), content padding, random trailers, obfuscation chains
//!   for i1..i5 and configurable timings.
//!
//! Configuration goes through the same UAPI lines mihomo generates, so
//! validation errors (reported by amneziawg-go at device setup, i.e. on the
//! first dial) match.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chacha20::cipher::{KeyIvInit, StreamCipher};
use parking_lot::Mutex;
use rand::{Rng, RngCore};

use super::noise::{COOKIE_REPLY_SIZE, INITIATION_SIZE, KEEPALIVE_SIZE, RESPONSE_SIZE, TRANSPORT_HEADER};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Init = 0,
    Response = 1,
    Cookie = 2,
    Transport = 3,
}

const BASE_SIZES: [usize; 4] = [INITIATION_SIZE, RESPONSE_SIZE, COOKIE_REPLY_SIZE, KEEPALIVE_SIZE];
const MAX_SEGMENT: i64 = 65535;
pub const DEFAULT_UDP_WINDOW: u32 = 500;

fn rnd_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut v);
    v
}

fn unix_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Go `fastrandn(n)`: uniform in [0, n), 0 for n == 0.
fn fastrandn(n: u32) -> u32 {
    ((rand::random::<u32>() as u64 * n as u64) >> 32) as u32
}

// ------------------------------------------------------------------ v1

/// One generator of a v1 tag packet.
#[derive(Clone, Debug)]
enum Gen {
    Bytes(Vec<u8>),
    Counter,
    Timestamp,
    Random(usize),
    RandomAscii(usize),
    RandomDigits(usize),
    Wait(Duration),
}

impl Gen {
    fn size(&self) -> usize {
        match self {
            Gen::Bytes(b) => b.len(),
            Gen::Counter | Gen::Timestamp => 8,
            Gen::Random(n) | Gen::RandomAscii(n) | Gen::RandomDigits(n) => *n,
            Gen::Wait(_) => 0,
        }
    }
}

#[derive(Clone, Debug)]
struct TagPacket {
    name: String,
    gens: Vec<Gen>,
}

/// Go regexp `([a-zA-Z]+)(?:\s+([^>]+))?>` FindStringSubmatch.
fn match_tag(s: &str) -> Option<(String, String)> {
    let b = s.as_bytes();
    let is_ws = |c: u8| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0c);
    for start in 0..b.len() {
        if !b[start].is_ascii_alphabetic() {
            continue;
        }
        let mut j = start;
        while j < b.len() && b[j].is_ascii_alphabetic() {
            j += 1;
        }
        let name = &s[start..j];
        if j < b.len() && b[j] == b'>' {
            return Some((name.to_string(), String::new()));
        }
        if j < b.len() && is_ws(b[j]) {
            let gt = match s[j..].find('>') {
                Some(g) => j + g,
                None => continue,
            };
            // \s+ then [^>]+: needs at least two characters before '>'
            if gt - j >= 2 {
                return Some((name.to_string(), s[j..gt].trim().to_string()));
            }
        }
    }
    None
}

fn go_atoi(s: &str) -> Result<i64, String> {
    let t = s.strip_prefix('+').unwrap_or(s);
    if t.is_empty() || !t.trim_start_matches('-').bytes().all(|c| c.is_ascii_digit()) || t.trim_start_matches('-').is_empty() {
        return Err(format!("strconv.Atoi: parsing {s:?}: invalid syntax"));
    }
    s.parse::<i64>().map_err(|_| format!("strconv.Atoi: parsing {s:?}: value out of range"))
}

fn hex_to_bytes(s: &str) -> Result<Vec<u8>, String> {
    let mut h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s).to_string();
    if h.len() % 2 != 0 {
        h.insert(0, '0');
    }
    hex::decode(&h).map_err(|e| format!("hexToBytes: {e}"))
}

/// amneziawg-go device_v1 `ParseTagJunkGenerator`.
fn parse_tag_packet(name: &str, input: &str) -> Result<TagPacket, String> {
    let parts: Vec<&str> = input.split('<').collect();
    if parts.len() <= 1 {
        return Err(format!("empty input: {input}"));
    }
    let mut seen_c = false;
    let mut seen_t = false;
    let mut gens = Vec::new();
    for p in &parts[1..] {
        if p.len() <= 1 {
            return Err(format!("empty tag in input: {input}"));
        }
        if p.matches('>').count() != 1 {
            return Err(format!("ill formated input: {input}"));
        }
        let (tag, param) = match_tag(p).ok_or_else(|| format!("ill formated input: {input}"))?;
        let size_of = |what: &str| -> Result<usize, String> {
            let n = go_atoi(&param).map_err(|e| format!("gen: new {what} generator: parse int: {e}"))?;
            if n > 1000 {
                return Err("gen: size must be less than 1000".into());
            }
            if n < 0 {
                return Err("gen: negative size".into());
            }
            Ok(n as usize)
        };
        let g = match tag.as_str() {
            "b" => {
                if !(param.starts_with("0x") || param.starts_with("0X")) {
                    return Err(format!("gen: not correct hex: {param}"));
                }
                Gen::Bytes(hex_to_bytes(&param).map_err(|e| format!("gen: {e}"))?)
            }
            "c" => {
                if !param.is_empty() {
                    return Err(format!("gen: packet counter param needs to be empty: {param}"));
                }
                if seen_c {
                    return Err("tag c needs to be unique".into());
                }
                seen_c = true;
                Gen::Counter
            }
            "t" => {
                if !param.is_empty() {
                    return Err(format!("gen: timestamp param needs to be empty: {param}"));
                }
                if seen_t {
                    return Err("tag t needs to be unique".into());
                }
                seen_t = true;
                Gen::Timestamp
            }
            "r" => Gen::Random(size_of("random bytes")?),
            "rc" => Gen::RandomAscii(size_of("random ascii")?),
            "rd" => Gen::RandomDigits(size_of("random digit")?),
            "wt" => {
                let n = go_atoi(&param).map_err(|e| format!("gen: timeout parse int: {e}"))?;
                if n > 5000 {
                    return Err("gen: timeout must be less than 5000ms".into());
                }
                Gen::Wait(Duration::from_millis(n.max(0) as u64))
            }
            other => return Err(format!("invalid tag: {other}")),
        };
        gens.push(g);
    }
    Ok(TagPacket { name: name.to_string(), gens })
}

fn validate_consecutive(list: &[TagPacket]) -> Result<(), String> {
    let mut seen = vec![false; list.len()];
    for p in list {
        let idx = p.name[1..2].parse::<usize>().unwrap_or(0);
        if idx > list.len() || idx == 0 {
            return Err("junk packet index should be consecutive".into());
        }
        seen[idx - 1] = true;
    }
    if seen.iter().any(|s| !s) {
        return Err("junk packet index should be consecutive".into());
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
struct Range {
    min: u32,
    max: u32,
}

impl Range {
    fn one(v: u32) -> Range {
        Range { min: v, max: v }
    }
    fn contains(&self, v: u32) -> bool {
        self.min <= v && v <= self.max
    }
    /// device_v1 RandomSizeInRange: [min, max) unless equal.
    fn v1_pick(&self) -> u32 {
        if self.min == self.max {
            self.min
        } else {
            self.min + (rand::random::<u64>() % (self.max - self.min) as u64) as u32
        }
    }
    /// v3 UintRange.PickOne: [lo, hi].
    fn pick(&self) -> u32 {
        let span = self.max.wrapping_sub(self.min).wrapping_add(1);
        self.min + fastrandn(span)
    }
    fn is_zero(&self) -> bool {
        self.min == 0 && self.max == 0
    }
}

fn parse_magic_v1(key: &str, v: &str) -> Result<Range, String> {
    let pu = |s: &str| -> Result<u32, String> { s.parse::<u32>().map_err(|e| format!("parse key: {key}; value: {v}; {e}")) };
    match v.find('-') {
        None => Ok(Range::one(pu(v)?)),
        Some(i) => {
            let (lo, hi) = (&v[..i], &v[i + 1..]);
            if lo.is_empty() || hi.is_empty() {
                return Err(format!("invalid value for key: {key}; value: {v}; expected format: min-max"));
            }
            let (lo, hi) = (pu(lo)?, pu(hi)?);
            if lo > hi {
                return Err(format!("min ({lo}) cannot be greater than max ({hi})"));
            }
            Ok(Range { min: lo, max: hi })
        }
    }
}

pub struct V1 {
    jc: usize,
    jmin: usize,
    jmax: usize,
    pads: [usize; 4],
    headers: [Range; 4],
    special: Vec<TagPacket>,
    controlled: Vec<TagPacket>,
    itime: Duration,
    special_handshake: bool,
    hs_state: Mutex<(bool, Option<Instant>)>,
    counter: AtomicU64,
}

impl V1 {
    fn from_lines(lines: &[(String, String)]) -> Result<Option<V1>, String> {
        let mut is_set = false;
        let mut hs_set = false;
        let (mut jc, mut jmin, mut jmax) = (0i64, 0i64, 0i64);
        let mut pads = [0i64; 4];
        let mut heads = [Range::one(0); 4];
        let mut special = Vec::new();
        let mut controlled = Vec::new();
        let mut itime = 0i64;
        for (k, v) in lines {
            let atoi = |what: &str| go_atoi(v).map_err(|e| format!("parse {what} {e}"));
            match k.as_str() {
                "jc" => jc = atoi("junk_packet_count")?,
                "jmin" => jmin = atoi("junk_packet_min_size")?,
                "jmax" => jmax = atoi("junk_packet_max_size")?,
                "s1" | "s2" | "s3" | "s4" => {
                    pads[(k.as_bytes()[1] - b'1') as usize] = atoi("packet_junk_size")?;
                }
                "h1" | "h2" | "h3" | "h4" => {
                    heads[(k.as_bytes()[1] - b'1') as usize] = parse_magic_v1(k, v).map_err(|e| format!("uapi: {e}"))?;
                }
                "i1" | "i2" | "i3" | "i4" | "i5" => {
                    if v.is_empty() {
                        continue;
                    }
                    special.push(parse_tag_packet(k, v).map_err(|e| format!("invalid {k}: {e}"))?);
                    hs_set = true;
                    continue;
                }
                "j1" | "j2" | "j3" => {
                    if v.is_empty() {
                        continue;
                    }
                    controlled.push(parse_tag_packet(k, v).map_err(|e| format!("invalid {k}: {e}"))?);
                    hs_set = true;
                    continue;
                }
                "itime" => {
                    if v.is_empty() {
                        continue;
                    }
                    itime = v.parse::<i64>().map_err(|e| format!("parse itime {e}"))?;
                    hs_set = true;
                    continue;
                }
                other => return Err(format!("invalid UAPI device key: {other}")),
            }
            is_set = true;
        }
        if !is_set && !hs_set {
            return Ok(None);
        }
        let mut errs: Vec<String> = Vec::new();
        if jc < 0 {
            errs.push("JunkPacketCount should be non negative".into());
        }
        if jc > 0 && jmax == jmin {
            jmax += 1;
        }
        if jmax >= MAX_SEGMENT {
            errs.push(format!("JunkPacketMaxSize: {jmax}; should be smaller than maxSegmentSize: {MAX_SEGMENT}"));
        } else if jmax < jmin {
            errs.push(format!("maxSize: {jmax}; should be greater than minSize: {jmin}"));
        }
        if jmin < 0 {
            errs.push(format!("JunkPacketMinSize: {jmin}; should be non negative"));
        }
        let mut headers = [Range::one(1), Range::one(2), Range::one(3), Range::one(4)];
        for i in 0..4 {
            if heads[i].min > 4 {
                headers[i] = heads[i];
            }
        }
        let mut sorted = headers;
        sorted.sort_by_key(|r| r.min);
        for i in 0..3 {
            if sorted[i].max >= sorted[i + 1].min {
                errs.push(format!("new magic headers: magic headers shouldn't overlap; {} > {}", sorted[i].max, sorted[i + 1].min));
                break;
            }
        }
        let mins: std::collections::HashSet<u32> = headers.iter().map(|h| h.min).collect();
        if mins.len() != 4 {
            errs.push("magic headers should differ".into());
        }
        let mut sizes = [0i64; 4];
        for i in 0..4 {
            if pads[i] < 0 {
                errs.push(format!("s{} should be non negative", i + 1));
            }
            sizes[i] = BASE_SIZES[i] as i64 + pads[i];
            if sizes[i] >= MAX_SEGMENT {
                errs.push(format!("header size + junkSize:{}; should be smaller than maxSegmentSize: {MAX_SEGMENT}", pads[i]));
            }
        }
        let distinct: std::collections::HashSet<i64> = sizes.iter().copied().collect();
        if distinct.len() != 4 {
            errs.push(format!(
                "new sizes should differ; init: {}; response: {}; cookie: {}; trans: {}",
                sizes[0], sizes[1], sizes[2], sizes[3]
            ));
        }
        if hs_set {
            if let Err(e) = validate_consecutive(&special).and(validate_consecutive(&controlled)) {
                errs.push(format!("handshake handler validate: {e}"));
            }
        }
        if !errs.is_empty() {
            return Err(errs.join("\n"));
        }
        Ok(Some(V1 {
            jc: jc as usize,
            jmin: jmin as usize,
            jmax: jmax as usize,
            pads: pads.map(|p| p as usize),
            headers,
            special,
            controlled,
            itime: Duration::from_secs(itime.max(0) as u64),
            special_handshake: hs_set,
            hs_state: Mutex::new((false, None)),
            counter: AtomicU64::new(0),
        }))
    }

    fn gen_packets(&self, list: &[TagPacket], wait: &mut Duration) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(list.len() + self.jc);
        let mut rng = rand::thread_rng();
        for p in list {
            let mut pkt = Vec::with_capacity(p.gens.iter().map(Gen::size).sum());
            for g in &p.gens {
                match g {
                    Gen::Bytes(b) => pkt.extend_from_slice(b),
                    Gen::Counter => pkt.extend_from_slice(&self.counter.load(Ordering::Relaxed).to_be_bytes()),
                    Gen::Timestamp => pkt.extend_from_slice(&unix_secs().to_be_bytes()),
                    Gen::Random(n) => pkt.extend(rnd_bytes(*n)),
                    Gen::RandomAscii(n) => {
                        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
                        pkt.extend((0..*n).map(|_| A[(rng.gen::<u8>() % A.len() as u8) as usize]));
                    }
                    Gen::RandomDigits(n) => pkt.extend((0..*n).map(|_| b'0' + rng.gen::<u8>() % 10)),
                    Gen::Wait(d) => *wait += *d,
                }
            }
            out.push(pkt);
            self.counter.fetch_sub(1, Ordering::Relaxed);
        }
        self.counter.fetch_add(self.jc as u64, Ordering::Relaxed);
        out
    }
}

// ------------------------------------------------------------------ v3

/// One element of a v3 obfuscation chain, as used for i-packets (no data).
#[derive(Clone, Debug)]
enum Obf {
    Bytes(Vec<u8>),
    Timestamp,
    Random(usize),
    RandChars(usize),
    RandDigits(usize),
    DataSize(usize),
}

/// amneziawg-go `newObfChain`; `None` when the spec has no tags.
fn parse_obf_chain(spec: &str) -> Result<Option<Vec<Obf>>, String> {
    let mut out = Vec::new();
    let mut errs = Vec::new();
    let mut rest = spec;
    loop {
        let Some(start) = rest.find('<') else { break };
        let Some(end) = rest[start..].find('>') else { return Err("missing enclosing >".into()) };
        let end = start + end;
        let tag = &rest[start + 1..end];
        rest = &rest[end + 1..];
        let parts: Vec<&str> = tag.split_whitespace().collect();
        if parts.is_empty() {
            errs.push("empty tag".to_string());
            continue;
        }
        let key = parts[0];
        let val = parts.get(1).copied().unwrap_or("");
        let len = || -> Result<usize, String> {
            let n = go_atoi(val)?;
            if !(0..=65535).contains(&n) {
                return Err(format!("invalid length {n}"));
            }
            Ok(n as usize)
        };
        let r = match key {
            "b" => {
                let v = val.strip_prefix("0x").unwrap_or(val);
                if v.is_empty() {
                    Err("empty argument".to_string())
                } else if v.len() % 2 != 0 {
                    Err("odd amount of symbols".to_string())
                } else {
                    hex::decode(v).map(Obf::Bytes).map_err(|e| e.to_string())
                }
            }
            "t" => Ok(Obf::Timestamp),
            "r" => len().map(Obf::Random),
            "rc" => len().map(Obf::RandChars),
            "rd" => len().map(Obf::RandDigits),
            "d" | "ds" => continue, // the data: empty for an i-packet
            "dz" => len().map(Obf::DataSize),
            other => {
                errs.push(format!("unknown tag <{other}>"));
                continue;
            }
        };
        match r {
            Ok(o) => out.push(o),
            Err(e) => errs.push(format!("failed to build <{key}>: {e}")),
        }
    }
    if !errs.is_empty() {
        return Err(errs.join("\n"));
    }
    // `d` / `ds` alone still make a (zero-length) chain
    if out.is_empty() && !spec.contains('<') {
        return Ok(None);
    }
    Ok(Some(out))
}

fn obf_packet(chain: &[Obf]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rng = rand::thread_rng();
    for o in chain {
        match o {
            Obf::Bytes(b) => out.extend_from_slice(b),
            Obf::Timestamp => out.extend_from_slice(&(unix_secs() as u32).to_be_bytes()),
            Obf::Random(n) => out.extend(rnd_bytes(*n)),
            Obf::RandChars(n) => {
                const C: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
                out.extend((0..*n).map(|_| C[(rng.gen::<u8>() % 52) as usize]));
            }
            Obf::RandDigits(n) => out.extend((0..*n).map(|_| b'0' + rng.gen::<u8>() % 10)),
            Obf::DataSize(n) => out.extend(std::iter::repeat(0u8).take(*n)),
        }
    }
    out
}

fn parse_range_v3(key: &str, v: &str) -> Result<Range, String> {
    let parts: Vec<&str> = v.split('-').collect();
    if parts.len() > 2 {
        return Err(format!("failed to parse {key}: wrong format"));
    }
    let pu = |s: &str| s.parse::<u32>().map_err(|e| format!("failed to parse {key}: {e}"));
    let lo = pu(parts[0])?;
    let hi = if parts.len() > 1 { pu(parts[1])? } else { lo };
    if hi < lo {
        return Err(format!("failed to parse {key}: wrong range specified"));
    }
    Ok(Range { min: lo, max: hi })
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Timings {
    rekey_after: Option<Range>,
    rekey_timeout: Option<Range>,
    reject_after: Option<Range>,
    keepalive: Option<Range>,
    max_attempts: Option<Range>,
}

impl Timings {
    /// rekey-after, rekey-timeout, reject-after, keepalive, max-attempts.
    pub fn ranges(&self) -> [Option<(u32, u32)>; 5] {
        let f = |r: Option<Range>| r.map(|r| (r.min, r.max));
        [f(self.rekey_after), f(self.rekey_timeout), f(self.reject_after), f(self.keepalive), f(self.max_attempts)]
    }
}

pub struct V3 {
    jc: u32,
    jmin: u32,
    jmax: u32,
    pads: [usize; 4],
    headers: [Range; 4],
    hp_key: Option<[u8; 32]>,
    ipackets: Vec<Vec<Obf>>,
    content_padding: Option<Range>,
    random_trailers: bool,
    pub timings: Timings,
}

impl V3 {
    fn from_lines(lines: &[(String, String)]) -> Result<V3, String> {
        let mut v = V3 {
            jc: 0,
            jmin: 0,
            jmax: 0,
            pads: [0; 4],
            headers: [Range::one(1), Range::one(2), Range::one(3), Range::one(4)],
            hp_key: None,
            ipackets: Vec::new(),
            content_padding: None,
            random_trailers: false,
            timings: Timings::default(),
        };
        let mut ip: [Option<Vec<Obf>>; 5] = Default::default();
        let opt_range = |k: &str, val: &str| -> Result<Option<Range>, String> {
            let r = parse_range_v3(k, val)?;
            Ok(if r.is_zero() { None } else { Some(r) })
        };
        for (k, val) in lines {
            let pu32 = |what: &str| val.parse::<u32>().map_err(|e| format!("failed to parse {what}: {e}"));
            match k.as_str() {
                "jc" => v.jc = pu32("jc")?,
                "jmin" => v.jmin = pu32("jmin")?,
                "jmax" => v.jmax = pu32("jmax")?,
                "s1" | "s2" | "s3" | "s4" => {
                    let p = val.parse::<u16>().map_err(|e| format!("failed to parse {k}: {e}"))?;
                    v.pads[(k.as_bytes()[1] - b'1') as usize] = p as usize;
                }
                "h1" | "h2" | "h3" | "h4" => {
                    v.headers[(k.as_bytes()[1] - b'1') as usize] = parse_range_v3(&k.to_uppercase(), val)?;
                }
                "i1" | "i2" | "i3" | "i4" | "i5" => {
                    let i = (k.as_bytes()[1] - b'1') as usize;
                    ip[i] = parse_obf_chain(val).map_err(|e| format!("failed to parse {}: {e}", k.to_uppercase()))?;
                }
                "header_protection_key" => {
                    let b = hex::decode(val).map_err(|e| format!("failed to set header_protection_key: {e}"))?;
                    if b.len() != 32 {
                        return Err("failed to set header_protection_key: hex string does not fit the slice".into());
                    }
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&b);
                    v.hp_key = if key == [0u8; 32] { None } else { Some(key) };
                }
                "content_padding_addition" => v.content_padding = opt_range("content_padding_addition", val)?,
                "rekey_after_time" => v.timings.rekey_after = opt_range("rekey after time", val)?,
                "rekey_timeout" => v.timings.rekey_timeout = opt_range("rekey timeout", val)?,
                "reject_after_time" => v.timings.reject_after = opt_range("reject after time", val)?,
                "keepalive_timeout" => v.timings.keepalive = opt_range("keepalive timeout", val)?,
                "max_handshake_attempts" => v.timings.max_attempts = opt_range("max handshake attempts", val)?,
                "random_trailers" => v.random_trailers = go_parse_bool(val).ok_or("failed to parse random trailers")?,
                "disable_cookies" => {
                    go_parse_bool(val).ok_or("failed to parse disable cookies")?;
                }
                other => return Err(format!("invalid UAPI device key: {other}")),
            }
        }
        for i in 0..4 {
            for j in i + 1..4 {
                let (l, r) = (v.headers[i], v.headers[j]);
                if l.min <= r.max && r.min <= l.max {
                    return Err("failed to merge with device: headers must not overlap".into());
                }
            }
        }
        if v.hp_key.is_some() {
            for (i, p) in v.pads.iter().enumerate() {
                if *p < 12 {
                    return Err(format!("failed to merge with device: S{i} must be more then 12 to use headerProtection"));
                }
            }
        }
        if v.jc > 0 && v.jmax < v.jmin {
            return Err(format!("maxSize: {}; should be greater than minSize: {}", v.jmax, v.jmin));
        }
        v.ipackets = ip.into_iter().flatten().collect();
        Ok(v)
    }

    fn header_cipher(&self, nonce: &[u8]) -> Option<chacha20::ChaCha20> {
        let key = self.hp_key.as_ref()?;
        Some(chacha20::ChaCha20::new(key.into(), nonce[..12].into()))
    }

    fn trailer(&self, size: usize, window: u32) -> usize {
        if !self.random_trailers {
            return 0;
        }
        let w = window as usize;
        if w < size {
            0
        } else {
            fastrandn((w - size) as u32) as usize
        }
    }
}

fn go_parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

// ------------------------------------------------------------- facade

pub enum Awg {
    V1(V1),
    V3(V3),
}

impl Awg {
    /// Builds the obfuscation from mihomo's UAPI device lines; `version3`
    /// selects amneziawg-go's v3 device. `Ok(None)`: a plain WireGuard device.
    pub fn from_lines(lines: &[(String, String)], version3: bool) -> Result<Option<Awg>, String> {
        if version3 {
            Ok(Some(Awg::V3(V3::from_lines(lines)?)))
        } else {
            Ok(V1::from_lines(lines)?.map(Awg::V1))
        }
    }

    pub fn timings(&self) -> Timings {
        match self {
            Awg::V3(v) => v.timings,
            Awg::V1(_) => Timings::default(),
        }
    }

    pub fn msg_type(&self, k: Kind) -> u32 {
        match self {
            Awg::V1(v) => v.headers[k as usize].v1_pick(),
            Awg::V3(v) => v.headers[k as usize].pick(),
        }
    }

    /// Bytes in front of the 16-byte transport header.
    pub fn transport_prefix(&self) -> usize {
        match self {
            Awg::V1(v) => v.pads[3],
            Awg::V3(v) => v.pads[3],
        }
    }

    /// Plaintext padding of a transport message of `plain_len` bytes.
    pub fn content_padding(&self, plain_len: usize, mtu: usize, udp_window: u32) -> usize {
        match self {
            Awg::V1(_) => calc_padding(plain_len, mtu),
            Awg::V3(v) => {
                let size = plain_len + KEEPALIVE_SIZE + v.pads[3];
                if let Some(add) = v.content_padding {
                    let w = udp_window as usize;
                    if w < size {
                        return 0;
                    }
                    return (add.pick() as usize).min(w - size);
                }
                if v.random_trailers {
                    return v.trailer(size, udp_window);
                }
                calc_padding(plain_len, mtu)
            }
        }
    }

    /// Fills the prefix of a finished transport datagram and protects its header.
    pub fn finish_transport(&self, dgram: &mut [u8]) {
        let p = self.transport_prefix();
        if p > 0 {
            rand::thread_rng().fill_bytes(&mut dgram[..p]);
        }
        if let Awg::V3(v) = self {
            if let Some(mut c) = v.header_cipher(&dgram[..p.max(12)]) {
                c.apply_keystream(&mut dgram[p..p + TRANSPORT_HEADER]);
            }
        }
    }

    /// Wraps a finished handshake message (macs set) for the wire.
    pub fn frame_handshake(&self, k: Kind, msg: &[u8], udp_window: u32) -> Vec<u8> {
        match self {
            Awg::V1(v) => {
                let p = v.pads[k as usize];
                let mut out = rnd_bytes(p);
                out.extend_from_slice(msg);
                out
            }
            Awg::V3(v) => {
                let p = v.pads[k as usize];
                let t = v.trailer(p + msg.len(), udp_window);
                let mut out = rnd_bytes(p + msg.len() + t);
                out[p..p + msg.len()].copy_from_slice(msg);
                if let Some(mut c) = v.header_cipher(&out[..12.max(p)].to_vec()) {
                    c.apply_keystream(&mut out[p..p + msg.len()]);
                }
                out
            }
        }
    }

    /// Packets sent before an initiation, and how long amneziawg-go's
    /// `<wt>` tags make it wait before sending them.
    pub fn prelude(&self) -> (Vec<Vec<u8>>, Duration) {
        let mut wait = Duration::ZERO;
        match self {
            Awg::V1(v) => {
                let mut out = Vec::new();
                if v.special_handshake {
                    let mut special = None;
                    if !v.special.is_empty() {
                        let mut st = v.hs_state.lock();
                        let now = Instant::now();
                        let go = if !st.0 {
                            st.0 = true;
                            true
                        } else {
                            st.1.map(|t| now > t).unwrap_or(true)
                        };
                        if go {
                            special = Some(v.gen_packets(&v.special, &mut wait));
                            st.1 = Some(Instant::now() + wait + v.itime);
                        }
                    }
                    out = match special {
                        Some(s) => s,
                        None if !v.controlled.is_empty() => v.gen_packets(&v.controlled, &mut wait),
                        None => Vec::new(),
                    };
                }
                for _ in 0..v.jc {
                    let n = Range { min: v.jmin as u32, max: v.jmax as u32 }.v1_pick() as usize;
                    out.push(rnd_bytes(n));
                }
                (out, wait)
            }
            Awg::V3(v) => {
                let mut out: Vec<Vec<u8>> = v.ipackets.iter().map(|c| obf_packet(c)).collect();
                for _ in 0..v.jc {
                    let n = v.jmin + fastrandn(v.jmax.wrapping_sub(v.jmin));
                    out.push(rnd_bytes(n as usize));
                }
                (out, wait)
            }
        }
    }

    /// device_v1 counts every buffer sent through `SendAndCountBuffers`
    /// (initiations and transport batches) for the `<c>` tag.
    pub fn count_sent(&self, n: u64) {
        if let Awg::V1(v) = self {
            v.counter.fetch_add(n, Ordering::Relaxed);
        }
    }

    /// Recognises an incoming datagram. Returns the kind and the message's
    /// range in `pkt` (header protection removed in place). For transport
    /// messages the range runs to the end of the datagram.
    pub fn classify(&self, pkt: &mut [u8]) -> Option<(Kind, usize, usize)> {
        match self {
            Awg::V1(v) => {
                let size = pkt.len();
                let min_for = |val: u32| v.headers.iter().find(|h| h.contains(val)).map(|h| h.min);
                let rd = |pkt: &[u8], off: usize| -> Option<u32> {
                    pkt.get(off..off + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                };
                for k in 0..4 {
                    if BASE_SIZES[k] + v.pads[k] == size {
                        let junk = v.pads[k];
                        let actual = rd(pkt, junk).and_then(min_for)?;
                        if actual == v.headers[k].min {
                            let kind = [Kind::Init, Kind::Response, Kind::Cookie, Kind::Transport][k];
                            return Some((kind, junk, size - junk));
                        }
                        break;
                    }
                }
                let junk = v.pads[3];
                let t = rd(pkt, junk).and_then(min_for)?;
                if t != v.headers[3].min {
                    return None;
                }
                Some((Kind::Transport, junk, size - junk))
            }
            Awg::V3(v) => {
                let size = pkt.len();
                if size < KEEPALIVE_SIZE {
                    return None;
                }
                let mut hash = [0u8; 4];
                let mut cip = v.header_cipher(&pkt[..12]);
                if let Some(c) = cip.as_mut() {
                    c.apply_keystream(&mut hash);
                }
                let ty = |pkt: &[u8], p: usize| -> u32 {
                    let mut b = [0u8; 4];
                    b.copy_from_slice(&pkt[p..p + 4]);
                    for i in 0..4 {
                        b[i] ^= hash[i];
                    }
                    u32::from_le_bytes(b)
                };
                let mut found = None;
                for k in 0..3 {
                    let p = v.pads[k];
                    let expected = p + BASE_SIZES[k];
                    if (size == expected || v.random_trailers && size > expected) && v.headers[k].contains(ty(pkt, p)) {
                        found = Some((k, p, BASE_SIZES[k]));
                        break;
                    }
                }
                if found.is_none() {
                    let p = v.pads[3];
                    if size >= p + KEEPALIVE_SIZE && v.headers[3].contains(ty(pkt, p)) {
                        found = Some((3, p, size - p));
                    }
                }
                let (k, p, n) = found?;
                for i in 0..4 {
                    pkt[p + i] ^= hash[i];
                }
                if let Some(c) = cip.as_mut() {
                    let end = if k == 3 { p + TRANSPORT_HEADER } else { p + n };
                    c.apply_keystream(&mut pkt[p + 4..end]);
                }
                let kind = [Kind::Init, Kind::Response, Kind::Cookie, Kind::Transport][k];
                Some((kind, p, n))
            }
        }
    }

    /// The type value a classified message must carry for our checks.
    pub fn canonical(&self, k: Kind) -> u32 {
        match self {
            Awg::V1(v) => v.headers[k as usize].min,
            Awg::V3(_) => k as u32 + 1,
        }
    }

    pub fn is_v3(&self) -> bool {
        matches!(self, Awg::V3(_))
    }
}

/// wireguard-go `calculatePaddingSize`.
pub fn calc_padding(packet_size: usize, mtu: usize) -> usize {
    let mut last = packet_size;
    if mtu == 0 {
        return ((last + 15) & !15) - last;
    }
    if last > mtu {
        last %= mtu;
    }
    let mut padded = (last + 15) & !15;
    if padded > mtu {
        padded = mtu;
    }
    padded - last
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(s: &[(&str, &str)]) -> Vec<(String, String)> {
        s.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn v1_validation() {
        assert!(Awg::from_lines(&[], false).unwrap().is_none());
        let a = Awg::from_lines(&lines(&[("jc", "4"), ("jmin", "40"), ("jmax", "70"), ("s1", "15"), ("s2", "18"), ("h1", "1012345")]), false).unwrap().unwrap();
        assert_eq!(a.msg_type(Kind::Init), 1012345);
        assert_eq!(a.msg_type(Kind::Response), 2);
        // same sizes
        assert!(Awg::from_lines(&lines(&[("s1", "0"), ("s2", "56")]), false).is_err());
        // overlapping ranges
        assert!(Awg::from_lines(&lines(&[("h1", "100-200"), ("h2", "150-300")]), false).is_err());
        // v3-only key
        assert!(Awg::from_lines(&lines(&[("header_protection_key", "00")]), false).is_err());
        assert!(Awg::from_lines(&lines(&[("i2", "<b 0x01>")]), false).is_err());
        assert!(Awg::from_lines(&lines(&[("i1", "<b 0x01>"), ("i2", "<r 4><c>")]), false).is_ok());
        assert!(Awg::from_lines(&lines(&[("i1", "<r 1001>")]), false).is_err());
        assert!(Awg::from_lines(&lines(&[("i1", "<x 1>")]), false).is_err());
        assert!(Awg::from_lines(&lines(&[("i1", "<c><c>")]), false).is_err());
    }

    #[test]
    fn v1_tag_packets() {
        let p = parse_tag_packet("i1", "<b 0xc0ffee><r 16><t><c><rc 5><rd 3><wt 10>").unwrap();
        assert_eq!(p.gens.iter().map(Gen::size).sum::<usize>(), 3 + 16 + 8 + 8 + 5 + 3);
        let v = V1::from_lines(&lines(&[("i1", "<b 0xabc>"), ("jc", "2"), ("jmin", "10"), ("jmax", "10")])).unwrap().unwrap();
        let a = Awg::V1(v);
        let (pkts, w) = a.prelude();
        assert_eq!(pkts.len(), 3);
        assert_eq!(pkts[0], vec![0x0a, 0xbc]);
        assert_eq!(pkts[1].len(), 10);
        assert_eq!(w, Duration::ZERO);
        // second handshake within itime (0): special again only after the time passed
        let (pkts, _) = a.prelude();
        assert_eq!(pkts.len(), 3);
    }

    #[test]
    fn v1_classify() {
        let a = Awg::from_lines(&lines(&[("s1", "10"), ("s2", "20"), ("s4", "5"), ("h2", "2000-2999"), ("h4", "4000")]), false).unwrap().unwrap();
        let mut resp = vec![0u8; 20 + RESPONSE_SIZE];
        resp[20..24].copy_from_slice(&2500u32.to_le_bytes());
        assert_eq!(a.classify(&mut resp), Some((Kind::Response, 20, RESPONSE_SIZE)));
        let mut data = vec![0u8; 5 + 100];
        data[5..9].copy_from_slice(&4000u32.to_le_bytes());
        assert_eq!(a.classify(&mut data), Some((Kind::Transport, 5, 100)));
        data[5..9].copy_from_slice(&4001u32.to_le_bytes());
        assert_eq!(a.classify(&mut data), None);
    }

    #[test]
    fn v3_roundtrip_header_protection() {
        let key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        let a = Awg::from_lines(
            &lines(&[("s1", "16"), ("s2", "20"), ("s3", "24"), ("s4", "12"), ("h1", "1000-1999"), ("h2", "2000"), ("h4", "4000-4999"), ("header_protection_key", key), ("random_trailers", "1")]),
            true,
        )
        .unwrap()
        .unwrap();
        let mut msg = vec![7u8; INITIATION_SIZE];
        msg[0..4].copy_from_slice(&a.msg_type(Kind::Init).to_le_bytes());
        let mut wire = a.frame_handshake(Kind::Init, &msg, 500);
        assert!(wire.len() >= 16 + INITIATION_SIZE);
        assert_ne!(&wire[16..16 + INITIATION_SIZE], &msg[..]);
        let (k, off, n) = a.classify(&mut wire).unwrap();
        assert_eq!((k, off, n), (Kind::Init, 16, INITIATION_SIZE));
        assert_eq!(&wire[off..off + n], &msg[..]);

        // transport
        let mut d = vec![0u8; 12 + 16 + 48];
        d[12..16].copy_from_slice(&a.msg_type(Kind::Transport).to_le_bytes());
        d[16..20].copy_from_slice(&[1, 2, 3, 4]);
        let orig = d[12..28].to_vec();
        a.finish_transport(&mut d);
        assert_ne!(&d[12..28], &orig[..]);
        let (k, off, _) = a.classify(&mut d).unwrap();
        assert_eq!((k, off), (Kind::Transport, 12));
        assert_eq!(&d[12..28], &orig[..]);
    }

    #[test]
    fn v3_validation() {
        assert!(Awg::from_lines(&lines(&[("j1", "<r 2>")]), true).is_err());
        assert!(Awg::from_lines(&lines(&[("h1", "1-5")]), true).is_err()); // overlaps 2
        assert!(Awg::from_lines(&lines(&[("header_protection_key", &"11".repeat(32)), ("s1", "11")]), true).is_err());
        assert!(Awg::from_lines(&lines(&[("i1", "<b 0x1>")]), true).is_err());
        assert!(Awg::from_lines(&lines(&[("i1", "<b 0x0102><t><r 4><rc 2><rd 2><dz 2><d>")]), true).is_ok());
    }

    #[test]
    fn padding() {
        assert_eq!(calc_padding(0, 1420), 0);
        assert_eq!(calc_padding(1, 1420), 15);
        assert_eq!(calc_padding(1419, 1420), 1);
        assert_eq!(calc_padding(1420, 1420), 0);
    }
}
