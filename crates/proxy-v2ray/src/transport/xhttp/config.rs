//! xhttp configuration (mihomo transport/xhttp/config.go, xpadding.go,
//! browser.go).

use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use rand::Rng;

use crate::common::{query_escape, Header};

pub const PLACEMENT_QUERY_IN_HEADER: &str = "queryInHeader";
pub const PLACEMENT_COOKIE: &str = "cookie";
pub const PLACEMENT_HEADER: &str = "header";
pub const PLACEMENT_QUERY: &str = "query";
pub const PLACEMENT_PATH: &str = "path";
pub const PLACEMENT_BODY: &str = "body";
pub const PLACEMENT_AUTO: &str = "auto";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Range {
    pub min: i64,
    pub max: i64,
}

impl Range {
    pub fn rand(&self) -> i64 {
        if self.min == self.max {
            return self.min;
        }
        rand::thread_rng().gen_range(self.min..=self.max)
    }
}

fn atoi(s: &str) -> Result<i64, String> {
    crate::common::atoi(s).ok_or_else(|| format!("strconv.Atoi: parsing {s:?}: invalid syntax"))
}

fn parse_range_inner(s: &str) -> Result<Range, String> {
    let t = s.trim();
    let parts: Vec<&str> = t.split('-').collect();
    if parts.len() == 1 {
        let v = atoi(parts[0])?;
        return Ok(Range { min: v, max: v });
    }
    if parts.len() != 2 {
        return Err(format!("invalid range: {s}"));
    }
    let a = atoi(parts[0].trim())?;
    let b = atoi(parts[1].trim())?;
    if a < 0 || b < a {
        return Err(format!("invalid range: {s}"));
    }
    Ok(Range { min: a, max: b })
}

/// `ParseRange(s, fallback)`
pub fn parse_range(s: &str, fallback: &str) -> Result<Range, String> {
    if s.trim().is_empty() {
        parse_range_inner(fallback)
    } else {
        parse_range_inner(s)
    }
}

#[derive(Clone, Debug, Default)]
pub struct ReuseConfig {
    pub max_concurrency: String,
    pub max_connections: String,
    pub c_max_reuse_times: String,
    pub h_max_request_times: String,
    pub h_max_reusable_secs: String,
}

#[derive(Clone, Debug, Default)]
pub struct Config {
    pub host: String,
    pub path: String,
    pub mode: String,
    pub headers: Vec<(String, String)>,
    pub no_grpc_header: bool,
    pub x_padding_bytes: String,
    pub x_padding_obfs_mode: bool,
    pub x_padding_key: String,
    pub x_padding_header: String,
    pub x_padding_placement: String,
    pub x_padding_method: String,
    pub uplink_http_method: String,
    pub session_placement: String,
    pub session_key: String,
    pub session_table: String,
    pub session_length: String,
    pub seq_placement: String,
    pub seq_key: String,
    pub uplink_data_placement: String,
    pub uplink_data_key: String,
    pub uplink_chunk_size: String,
    pub sc_max_each_post_bytes: String,
    pub sc_min_posts_interval_ms: String,
    pub reuse: Option<ReuseConfig>,
    pub has_download: bool,
}

/// An HTTP request before it is put on the wire.
#[derive(Clone, Debug)]
pub struct Req {
    pub method: String,
    pub host: String,
    pub path: String,
    /// raw (encoded) query, without '?'
    pub query: Vec<(String, String)>,
    pub header: Header,
    pub cookies: Vec<(String, String)>,
}

impl Req {
    pub fn new(method: &str, host: &str, path: &str) -> Req {
        Req { method: method.into(), host: host.into(), path: path.into(), query: Vec::new(), header: Header::new(), cookies: Vec::new() }
    }
    /// `req.URL.String()`
    pub fn url(&self) -> String {
        let q = self.raw_query();
        if q.is_empty() {
            format!("https://{}{}", self.host, crate::common::escape_path(&self.path))
        } else {
            format!("https://{}{}?{}", self.host, crate::common::escape_path(&self.path), q)
        }
    }
    pub fn raw_query(&self) -> String {
        crate::common::encode_query(&self.query)
    }
    pub fn path_and_query(&self) -> String {
        crate::common::request_uri(&self.path, &self.raw_query())
    }
    fn set_query(&mut self, k: &str, v: &str) {
        self.query.retain(|(kk, _)| kk != k);
        self.query.push((k.to_string(), v.to_string()));
    }
    /// `req.AddCookie`
    pub fn add_cookie(&mut self, name: &str, value: &str) {
        self.cookies.push((name.to_string(), value.to_string()));
    }
    /// Final header set (cookies folded into one Cookie header like Go).
    pub fn wire_header(&self) -> Header {
        let mut h = self.header.clone();
        if !self.cookies.is_empty() {
            let mut c = h.get("Cookie").map(|s| s.to_string()).unwrap_or_default();
            for (n, v) in &self.cookies {
                if !c.is_empty() {
                    c.push_str("; ");
                }
                c.push_str(n);
                c.push('=');
                c.push_str(&sanitize_cookie_value(v));
            }
            h.set("Cookie", &c);
        }
        h
    }
}

fn sanitize_cookie_value(v: &str) -> String {
    let ok: String = v.chars().filter(|&c| c as u32 >= 0x20 && (c as u32) < 0x7f && c != '"' && c != ';' && c != '\\').collect();
    if ok.contains(' ') || ok.contains(',') {
        format!("\"{ok}\"")
    } else {
        ok
    }
}

impl Config {
    pub fn normalized_mode(&self) -> &str {
        if self.mode.is_empty() {
            "auto"
        } else {
            &self.mode
        }
    }

    pub fn effective_mode(&self, has_reality: bool) -> String {
        let m = self.normalized_mode();
        if m != "auto" {
            return m.to_string();
        }
        if has_reality {
            if self.has_download {
                return "stream-up".into();
            }
            return "stream-one".into();
        }
        "packet-up".into()
    }

    pub fn session_placement(&self) -> &str {
        if self.session_placement.is_empty() {
            PLACEMENT_PATH
        } else {
            &self.session_placement
        }
    }
    pub fn seq_placement(&self) -> &str {
        if self.seq_placement.is_empty() {
            PLACEMENT_PATH
        } else {
            &self.seq_placement
        }
    }
    pub fn uplink_data_placement(&self) -> &str {
        if self.uplink_data_placement.is_empty() {
            PLACEMENT_BODY
        } else {
            &self.uplink_data_placement
        }
    }
    pub fn session_key(&self) -> String {
        if !self.session_key.is_empty() {
            return self.session_key.clone();
        }
        match self.session_placement() {
            PLACEMENT_HEADER => "X-Session".into(),
            PLACEMENT_COOKIE | PLACEMENT_QUERY => "x_session".into(),
            _ => String::new(),
        }
    }
    pub fn seq_key(&self) -> String {
        if !self.seq_key.is_empty() {
            return self.seq_key.clone();
        }
        match self.seq_placement() {
            PLACEMENT_HEADER => "X-Seq".into(),
            PLACEMENT_COOKIE | PLACEMENT_QUERY => "x_seq".into(),
            _ => String::new(),
        }
    }

    pub fn normalized_path(&self) -> String {
        let mut p = if self.path.is_empty() { "/".to_string() } else { self.path.clone() };
        if !p.starts_with('/') {
            p.insert(0, '/');
        }
        if (self.session_placement() == PLACEMENT_PATH || self.seq_placement() == PLACEMENT_PATH) && !p.ends_with('/') {
            p.push('/');
        }
        p
    }

    pub fn uplink_method(&self) -> &str {
        if self.uplink_http_method.is_empty() {
            "POST"
        } else {
            &self.uplink_http_method
        }
    }

    pub fn request_header(&self) -> Header {
        let mut h = Header::new();
        for (k, v) in &self.headers {
            h.set(k, v);
        }
        try_default_headers(&mut h, "fetch");
        h
    }

    pub fn sc_max_each_post_bytes(&self) -> Result<Range, String> {
        let r = parse_range(&self.sc_max_each_post_bytes, "1000000").map_err(|e| format!("invalid sc-max-each-post-bytes: {e}"))?;
        if r.max == 0 {
            return Err("invalid sc-max-each-post-bytes: must be greater than zero".into());
        }
        Ok(r)
    }
    pub fn sc_min_posts_interval_ms(&self) -> Result<Range, String> {
        let r = parse_range(&self.sc_min_posts_interval_ms, "30").map_err(|e| format!("invalid sc-min-posts-interval-ms: {e}"))?;
        if r.max == 0 {
            return Err("invalid sc-min-posts-interval-ms: must be greater than zero".into());
        }
        Ok(r)
    }
    pub fn uplink_chunk_size(&self) -> Result<Range, String> {
        let mut r = parse_range(&self.uplink_chunk_size, "0").map_err(|e| format!("invalid uplink-chunk-size: {e}"))?;
        if r.max == 0 {
            return match self.uplink_data_placement() {
                PLACEMENT_COOKIE => Ok(Range { min: 2048, max: 3072 }),
                PLACEMENT_HEADER => Ok(Range { min: 3072, max: 4096 }),
                _ => self.sc_max_each_post_bytes(),
            };
        } else if r.min < 64 {
            r.min = 64;
            if r.max < 64 {
                r.max = 64;
            }
        }
        Ok(r)
    }
    pub fn x_padding_bytes(&self) -> Result<Range, String> {
        parse_range(&self.x_padding_bytes, "100-1000").map_err(|e| format!("invalid x-padding-bytes: {e}"))
    }

    /// `ApplyMetaToRequest`
    pub fn apply_meta(&self, req: &mut Req, session: &str, seq: &str) {
        let sk = self.session_key();
        let qk = self.seq_key();
        if !session.is_empty() {
            match self.session_placement() {
                PLACEMENT_PATH => req.path = append_path(&req.path, session),
                PLACEMENT_QUERY => req.set_query(&sk, session),
                PLACEMENT_HEADER => req.header.set(&sk, session),
                PLACEMENT_COOKIE => req.add_cookie(&sk, session),
                _ => {}
            }
        }
        if !seq.is_empty() {
            match self.seq_placement() {
                PLACEMENT_PATH => req.path = append_path(&req.path, seq),
                PLACEMENT_QUERY => req.set_query(&qk, seq),
                PLACEMENT_HEADER => req.header.set(&qk, seq),
                PLACEMENT_COOKIE => req.add_cookie(&qk, seq),
                _ => {}
            }
        }
    }

    fn apply_padding(&self, req: &mut Req) -> Result<(), String> {
        let length = self.x_padding_bytes()?.rand();
        let raw_url = req.url();
        let (placement, key, header, method) = if self.x_padding_obfs_mode {
            (self.x_padding_placement.as_str(), self.x_padding_key.as_str(), self.x_padding_header.as_str(), self.x_padding_method.as_str())
        } else {
            (PLACEMENT_QUERY_IN_HEADER, "x_padding", "Referer", "")
        };
        let value = generate_padding(method, length);
        match placement {
            PLACEMENT_HEADER => req.header.set(header, &value),
            PLACEMENT_QUERY_IN_HEADER => {
                let base = raw_url.split('?').next().unwrap_or("").to_string();
                req.header.set(header, &format!("{base}?{key}={value}"));
            }
            PLACEMENT_COOKIE => {
                if !key.is_empty() && !value.is_empty() {
                    req.add_cookie(key, &value);
                }
            }
            PLACEMENT_QUERY => {
                if !key.is_empty() && !value.is_empty() {
                    req.set_query(key, &value);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// `FillStreamRequest` (stream-one/stream-up uploads and downloads).
    pub fn fill_stream_request(&self, req: &mut Req, session: &str, has_body: bool) -> Result<(), String> {
        req.header = self.request_header();
        self.apply_padding(req)?;
        self.apply_meta(req, session, "");
        if has_body && !self.no_grpc_header {
            req.header.set("Content-Type", "application/grpc");
        }
        Ok(())
    }

    /// `FillPacketRequest`; returns the body, if it goes in the body.
    pub fn fill_packet_request(&self, req: &mut Req, session: &str, seq: &str, data: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let placement = self.uplink_data_placement();
        let mut body = None;
        if placement == PLACEMENT_BODY || placement == PLACEMENT_AUTO {
            req.header = self.request_header();
            body = Some(data.to_vec());
        } else {
            match placement {
                PLACEMENT_HEADER => {
                    let cs = self.uplink_chunk_size()?;
                    let mut h = self.request_header();
                    let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data);
                    let mut rest = enc.as_str();
                    let mut i = 0;
                    while !rest.is_empty() {
                        let n = (cs.rand().max(1) as usize).min(rest.len());
                        h.set(&format!("{}-{}", self.uplink_data_key, i), &rest[..n]);
                        rest = &rest[n..];
                        i += 1;
                    }
                    req.header = h;
                }
                PLACEMENT_COOKIE => {
                    req.header = self.request_header();
                    let cs = self.uplink_chunk_size()?;
                    let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data);
                    let mut rest = enc.as_str();
                    let mut i = 0;
                    while !rest.is_empty() {
                        let n = (cs.rand().max(1) as usize).min(rest.len());
                        req.add_cookie(&format!("{}_{}", self.uplink_data_key, i), &rest[..n]);
                        rest = &rest[n..];
                        i += 1;
                    }
                }
                _ => {}
            }
        }
        self.apply_padding(req)?;
        self.apply_meta(req, session, seq);
        Ok(body)
    }

    /// `GetGenerateSessionID`
    pub fn session_generator(&self) -> Result<SessionGen, String> {
        match self.session_table.as_str() {
            "" => Ok(SessionGen::Hex),
            "uuid" => Ok(SessionGen::Uuid),
            t => {
                let table = match t {
                    "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                    "Alphabet" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                    "BASE36" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                    "Base62" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                    "HEX" => "0123456789ABCDEF",
                    "alphabet" => "abcdefghijklmnopqrstuvwxyz",
                    "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
                    "hex" => "0123456789abcdef",
                    "number" => "0123456789",
                    other => other,
                }
                .to_string();
                let len = parse_range(&self.session_length, "16-32").map_err(|e| format!("invalid session-length: {e}"))?;
                // room = sum(len(table)^k) for k in [min, max] must reach 2^31
                let base = table.len() as f64;
                let mut room = 0f64;
                let mut k = len.min;
                while k <= len.max {
                    room += base.powi(k.clamp(0, 4096) as i32);
                    if room >= (2u64 << 30) as f64 {
                        break;
                    }
                    k += 1;
                }
                if room < (2u64 << 30) as f64 {
                    return Err("session-table or session-length is too small".into());
                }
                if len.min <= 0 {
                    return Err("session-length must be greater than 0".into());
                }
                if table.bytes().any(|b| b >= 0x80) {
                    return Err("session-table must contain only ASCII characters".into());
                }
                Ok(SessionGen::Table(table.into_bytes(), len))
            }
        }
    }
}

fn append_path(p: &str, v: &str) -> String {
    if p.ends_with('/') {
        format!("{p}{v}")
    } else {
        format!("{p}/{v}")
    }
}

#[derive(Clone, Debug)]
pub enum SessionGen {
    Hex,
    Uuid,
    Table(Vec<u8>, Range),
}

impl SessionGen {
    pub fn generate(&self) -> String {
        match self {
            SessionGen::Hex => hex::encode(rand::random::<[u8; 16]>()),
            SessionGen::Uuid => uuid::Uuid::new_v4().hyphenated().to_string(),
            SessionGen::Table(t, len) => {
                let n = len.rand() as usize;
                let mut rng = rand::thread_rng();
                (0..n).map(|_| t[rng.gen_range(0..t.len())] as char).collect()
            }
        }
    }
}

// ---------------------------------------------------------------- padding

const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// HPACK Huffman code lengths (RFC 7541 appendix B) for bytes used here.
fn huffman_bits(c: u8) -> u32 {
    match c {
        b'0' | b'1' | b'2' | b'a' | b'c' | b'e' | b'i' | b'o' | b's' | b't' => 5,
        b'3'..=b'9' | b'=' | b'A' | b'_' | b'b' | b'd' | b'f' | b'g' | b'h' | b'l' | b'm' | b'n' | b'p' | b'r' | b'u' | b' ' | b'%' | b'-' | b'.' | b'/' => 6,
        b':' | b'B' | b'C' | b'D' | b'E' | b'F' | b'G' | b'H' | b'I' | b'J' | b'K' | b'L' | b'M' | b'N' | b'O' | b'P' | b'Q' | b'R' | b'S' | b'T' | b'U' | b'V' | b'W' | b'Y' | b'j' | b'k' | b'q' | b'v' | b'w' | b'x' | b'y' | b'z' => 7,
        b'&' | b'*' | b',' | b';' | b'X' | b'Z' => 8,
        _ => 8,
    }
}

fn huffman_len(s: &[u8]) -> i64 {
    let bits: u64 = s.iter().map(|&c| huffman_bits(c) as u64).sum();
    bits.div_ceil(8) as i64
}

fn tokenish(target: i64) -> String {
    let n = ((target as f64) / 0.8).ceil().max(1.0) as usize;
    let mut rng = rand::thread_rng();
    let mut s: Vec<u8> = (0..n).map(|_| BASE62[rng.gen_range(0..BASE62.len())]).collect();
    let mut adj = b'X';
    for _ in 0..150 {
        let diff = huffman_len(&s) - target;
        if diff.abs() <= 2 {
            break;
        }
        if diff < 0 {
            s.push(adj);
            adj = if adj == b'X' { b'Z' } else { b'X' };
        } else {
            if s.len() <= 1 {
                break;
            }
            s.pop();
        }
    }
    String::from_utf8(s).unwrap()
}

/// `GeneratePadding`
pub fn generate_padding(method: &str, length: i64) -> String {
    if length <= 0 {
        return String::new();
    }
    match method {
        "tokenish" => tokenish(length),
        _ => "X".repeat(length as usize),
    }
}

// ---------------------------------------------------------------- browser

fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// days since 1970-01-01 of a civil date
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn year_of(days: i64) -> i64 {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y + 1
    } else {
        y
    }
}

fn rf() -> f64 {
    rand::thread_rng().gen::<f64>()
}

fn chrome_version() -> i64 {
    let start = days_from_civil(2026, 1, 13);
    let cur = now_unix() / 86400;
    let diff = (cur - start - 35) - (rf().powi(2) * 105.0).floor() as i64;
    144 + diff / 35
}

fn firefox_version() -> i64 {
    let start = days_from_civil(2024, 7, 29);
    let cur = now_unix() / 86400;
    let diff = cur - start - 25 - (rf().powi(2) * 50.0).floor() as i64;
    diff / 30 + 128
}

fn curl_version() -> String {
    let start = days_from_civil(2023, 3, 20);
    let cur = now_unix() / 86400;
    let diff = (cur - start - 60) - (rf().powi(2) * 165.0).floor() as i64;
    format!("8.{}.0", diff / 57)
}

fn safari_version() -> String {
    const MINOR: [i64; 25] = [0, 0, 0, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 4, 4, 4, 5, 5, 5, 5, 5, 6, 6, 6, 6];
    let now = now_unix();
    let mut year = year_of(now / 86400);
    let delayed = (rf().powi(3) * 75.0).floor() as i64;
    let mut split = (days_from_civil(year, 9, 23) + delayed) * 86400;
    if now < split {
        year -= 1;
        split = (days_from_civil(year, 9, 23) + delayed) * 86400;
    }
    let idx = ((now - split) / 1296000).clamp(0, 24) as usize;
    format!("{}.{}", year - 1999, MINOR[idx])
}

const GREASE_NA: [&str; 11] = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];
const VERSION_NA: [&str; 3] = ["8", "99", "24"];
const SHUFFLE3: [[usize; 3]; 6] = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];

fn greased_ch_ua(v: i64, fork: &str) -> String {
    let seed = v.max(0) as usize;
    let invalid = format!("\"Not{}A{}Brand\";v=\"{}\"", GREASE_NA[seed % 11], GREASE_NA[(seed + 1) % 11], VERSION_NA[seed % 3]);
    let mut un = vec![invalid, format!("\"Chromium\";v=\"{v}\"")];
    match fork {
        "chrome" => un.push(format!("\"Google Chrome\";v=\"{v}\"")),
        "edge" => un.push(format!("\"Microsoft Edge\";v=\"{v}\"")),
        _ => {}
    }
    let order: Vec<usize> = match un.len() {
        1 => vec![0],
        2 => vec![seed % 2, (seed + 1) % 2],
        _ => SHUFFLE3[seed % 6].to_vec(),
    };
    let mut out = vec![String::new(); un.len()];
    for (i, e) in order.iter().enumerate() {
        out[*e] = un[i].clone();
    }
    out.join(", ")
}

struct Browsers {
    chrome_ua: String,
    chrome_ch: String,
    edge_ua: String,
    edge_ch: String,
    firefox_ua: String,
    safari_ua: String,
    curl_ua: String,
}

fn browsers() -> &'static Browsers {
    static B: OnceLock<Browsers> = OnceLock::new();
    B.get_or_init(|| {
        let cv = chrome_version();
        let chrome_ua = format!("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{cv}.0.0.0 Safari/537.36");
        let fv = firefox_version();
        Browsers {
            edge_ua: format!("{chrome_ua}Edg/{cv}.0.0.0"),
            chrome_ch: greased_ch_ua(cv, "chrome"),
            edge_ch: greased_ch_ua(cv, "edge"),
            chrome_ua,
            firefox_ua: format!("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{fv}.0) Gecko/20100101 Firefox/{fv}.0"),
            safari_ua: format!("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{} Safari/605.1.15", safari_version()),
            curl_ua: format!("curl/{}", curl_version()),
        }
    })
}

fn apply_masquerade(h: &mut Header, browser: &str, variant: &str) {
    let b = browsers();
    match browser {
        "chrome" | "edge" => {
            h.set_raw("Sec-CH-UA", if browser == "chrome" { &b.chrome_ch } else { &b.edge_ch });
            h.set_raw("Sec-CH-UA-Mobile", "?0");
            h.set_raw("Sec-CH-UA-Platform", "\"Windows\"");
            h.set_raw("DNT", "1");
            h.set("User-Agent", if browser == "chrome" { &b.chrome_ua } else { &b.edge_ua });
            h.set("Accept-Language", "en-US,en;q=0.9");
        }
        "firefox" => {
            h.set("User-Agent", &b.firefox_ua);
            h.set_raw("DNT", "1");
            h.set("Accept-Language", "en-US,en;q=0.5");
        }
        "safari" => {
            h.set("User-Agent", &b.safari_ua);
            h.set("Accept-Language", "en-US,en;q=0.9");
        }
        "golang" => {
            h.del("User-Agent");
            return;
        }
        "curl" => {
            h.set("User-Agent", &b.curl_ua);
            return;
        }
        _ => {}
    }
    if variant == "fetch" {
        h.set("Sec-Fetch-Mode", "cors");
        h.set("Sec-Fetch-Dest", "empty");
        h.set("Sec-Fetch-Site", "same-origin");
        if h.get("Priority").unwrap_or("").is_empty() {
            match browser {
                "chrome" | "edge" => h.set("Priority", "u=1, i"),
                "firefox" => h.set("Priority", "u=4"),
                "safari" => h.set("Priority", "u=3, i"),
                _ => {}
            }
        }
        if h.get("Cache-Control").unwrap_or("").is_empty() {
            h.set("Cache-Control", "no-cache");
        }
        if h.get("Pragma").unwrap_or("").is_empty() {
            h.set("Pragma", "no-cache");
        }
        if h.get("Accept").unwrap_or("").is_empty() {
            h.set("Accept", "*/*");
        }
    }
}

/// `TryDefaultHeadersWith`
pub fn try_default_headers(h: &mut Header, variant: &str) {
    if h.values("User-Agent").is_empty() {
        apply_masquerade(h, "chrome", variant);
        return;
    }
    let ua = h.get("User-Agent").unwrap_or("").to_string();
    if matches!(ua.as_str(), "chrome" | "firefox" | "safari" | "edge" | "curl" | "golang") {
        apply_masquerade(h, &ua, variant);
    }
}

pub fn _unused(s: &str) -> String {
    query_escape(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(parse_range("", "100-1000").unwrap(), Range { min: 100, max: 1000 });
        assert_eq!(parse_range("8192", "x").unwrap(), Range { min: 8192, max: 8192 });
        assert!(parse_range("5-1", "").is_err());
        assert!(parse_range("a", "").is_err());
    }

    #[test]
    fn dates() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2026, 1, 13), 20466);
        assert_eq!(year_of(20466), 2026);
    }

    #[test]
    fn request_defaults() {
        let c = Config { host: "example.com".into(), path: "/x".into(), x_padding_bytes: "100".into(), ..Default::default() };
        let mut r = Req::new("POST", &c.host, &c.normalized_path());
        c.fill_stream_request(&mut r, "sess", true).unwrap();
        assert_eq!(r.path, "/x/sess");
        let h = r.wire_header();
        assert_eq!(h.get("Referer").unwrap(), format!("https://example.com/x/?x_padding={}", "X".repeat(100)));
        assert_eq!(h.get("Content-Type"), Some("application/grpc"));
        assert!(h.get("User-Agent").unwrap().contains("Chrome/"));
        assert_eq!(h.get("Sec-Fetch-Mode"), Some("cors"));
        assert!(huffman_len(b"XXXX") == 4);
    }
}
