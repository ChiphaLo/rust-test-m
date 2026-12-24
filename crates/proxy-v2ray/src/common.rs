//! Helpers shared by the vmess / vless / trojan / x365 outbounds: UUID
//! mapping, Go `net/http` header and URL semantics, option groups.

use std::collections::BTreeMap;
use std::io;

use proxy_core::{OptError, OptResult, Opts};
use rand::Rng;

/// mihomo `utils.UUIDMap` / sing-vmess: a valid UUID string, otherwise
/// UUIDv5(nil namespace, str).
pub fn uuid_map(s: &str) -> [u8; 16] {
    match parse_uuid_go(s) {
        Some(u) => u,
        None => *uuid::Uuid::new_v5(&uuid::Uuid::nil(), s.as_bytes()).as_bytes(),
    }
}

/// gofrs/uuid `FromString`: canonical (36), braced (38), urn (45), hash-like
/// (32 hex digits) and braced/urn hash-like forms.
fn parse_uuid_go(s: &str) -> Option<[u8; 16]> {
    let t: &str = match s.len() {
        32 | 36 => s,
        34 | 38 => {
            if !(s.starts_with('{') && s.ends_with('}')) {
                return None;
            }
            &s[1..s.len() - 1]
        }
        41 | 45 => {
            if !s[..9].eq_ignore_ascii_case("urn:uuid:") {
                return None;
            }
            &s[9..]
        }
        _ => return None,
    };
    let hex: String = if t.len() == 36 {
        let b = t.as_bytes();
        if b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
            return None;
        }
        t.split('-').collect()
    } else if t.len() == 32 {
        t.to_string()
    } else {
        return None;
    };
    let v = hex::decode(hex).ok()?;
    let mut out = [0u8; 16];
    out.copy_from_slice(&v);
    Some(out)
}

pub fn format_uuid(u: &[u8; 16]) -> String {
    uuid::Uuid::from_bytes(*u).hyphenated().to_string()
}

/// Go `textproto.CanonicalMIMEHeaderKey`.
pub fn canonical_key(k: &str) -> String {
    // keys containing a space or invalid token bytes are returned unchanged
    for &c in k.as_bytes() {
        let ok = c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c);
        if !ok {
            return k.to_string();
        }
    }
    let mut out = String::with_capacity(k.len());
    let mut upper = true;
    for c in k.chars() {
        if upper {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push(c.to_ascii_lowercase());
        }
        upper = c == '-';
    }
    out
}

/// A Go `http.Header`: canonicalised keys, multiple values per key.
#[derive(Clone, Debug, Default)]
pub struct Header {
    map: BTreeMap<String, Vec<String>>,
}

impl Header {
    pub fn new() -> Header {
        Header::default()
    }
    pub fn set(&mut self, k: &str, v: &str) {
        self.map.insert(canonical_key(k), vec![v.to_string()]);
    }
    /// Store without canonicalising (Go `header["Sec-CH-UA"] = ...`).
    pub fn set_raw(&mut self, k: &str, v: &str) {
        self.map.insert(k.to_string(), vec![v.to_string()]);
    }
    pub fn add(&mut self, k: &str, v: &str) {
        self.map.entry(canonical_key(k)).or_default().push(v.to_string());
    }
    pub fn get(&self, k: &str) -> Option<&str> {
        self.map.get(&canonical_key(k)).and_then(|v| v.first()).map(|s| s.as_str())
    }
    pub fn values(&self, k: &str) -> &[String] {
        self.map.get(&canonical_key(k)).map(|v| v.as_slice()).unwrap_or(&[])
    }
    pub fn has(&self, k: &str) -> bool {
        self.map.contains_key(&canonical_key(k))
    }
    pub fn del(&mut self, k: &str) {
        self.map.remove(&canonical_key(k));
    }
    pub fn iter(&self) -> impl Iterator<Item = (&String, &Vec<String>)> {
        self.map.iter()
    }
    /// Go `Header.writeSubset` with `reqWriteExcludeHeader` (sorted keys).
    pub fn write_h1(&self, out: &mut String) {
        for (k, vals) in &self.map {
            if matches!(k.as_str(), "Host" | "User-Agent" | "Content-Length" | "Transfer-Encoding" | "Trailer") {
                continue;
            }
            for v in vals {
                out.push_str(k);
                out.push_str(": ");
                out.push_str(sanitize_value(v).trim_matches(|c| c == ' ' || c == '\t'));
                out.push_str("\r\n");
            }
        }
    }
    /// The User-Agent line Go's `Request.Write` emits.
    pub fn user_agent_h1(&self, default: &str) -> Option<String> {
        match self.map.get("User-Agent") {
            Some(v) => v.first().filter(|s| !s.is_empty()).cloned(),
            None => Some(default.to_string()),
        }
    }
}

fn sanitize_value(v: &str) -> String {
    v.replace(['\r', '\n'], " ")
}

/// Go `net/url` `shouldEscape(c, encodePath)`.
fn should_escape_path(c: u8) -> bool {
    if c.is_ascii_alphanumeric() {
        return false;
    }
    match c {
        b'-' | b'_' | b'.' | b'~' => false,
        b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'@' => false,
        _ => true,
    }
}

/// Go `url.URL.EscapedPath()` for a URL without RawPath.
pub fn escape_path(p: &str) -> String {
    if p == "*" {
        return "*".into();
    }
    let mut out = String::with_capacity(p.len());
    for &c in p.as_bytes() {
        if should_escape_path(c) {
            out.push_str(&format!("%{:02X}", c));
        } else {
            out.push(c as char);
        }
    }
    out
}

/// Go `url.QueryEscape`.
pub fn query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &c in s.as_bytes() {
        if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~') {
            out.push(c as char);
        } else if c == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{:02X}", c));
        }
    }
    out
}

/// Go `url.PathUnescape`/`QueryUnescape` (`plus` turns '+' into ' ').
pub fn unescape(s: &str, plus: bool) -> io::Result<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                if i + 2 >= b.len() {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid URL escape {:?}", &s[i..])));
                }
                let h = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok());
                match h {
                    Some(v) if b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() => out.push(v),
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("invalid URL escape {:?}", &s[i..(i + 3).min(s.len())]),
                        ))
                    }
                }
                i += 3;
            }
            b'+' if plus => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Go `url.ParseQuery` (pairs with ';' are dropped, like Go >= 1.17).
pub fn parse_query(q: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for kv in q.split('&') {
        if kv.is_empty() || kv.contains(';') {
            continue;
        }
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        let (Ok(k), Ok(v)) = (unescape(k, true), unescape(v, true)) else { continue };
        out.push((k, v));
    }
    out
}

/// Go `url.Values.Encode` (keys sorted, values in insertion order).
pub fn encode_query(vals: &[(String, String)]) -> String {
    let mut keys: Vec<&String> = vals.iter().map(|(k, _)| k).collect();
    keys.sort();
    keys.dedup();
    let mut parts = Vec::new();
    for k in keys {
        for (kk, v) in vals {
            if kk == k {
                parts.push(format!("{}={}", query_escape(k), query_escape(v)));
            }
        }
    }
    parts.join("&")
}

/// The pieces of `url.Parse(s)` we need for request paths: (path, raw query).
pub fn parse_path_query(s: &str) -> io::Result<(String, String)> {
    if s.bytes().any(|c| c < 0x20 || c == 0x7f) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("parse {s:?}: net/url: invalid control character in URL")));
    }
    let s = s.split('#').next().unwrap_or("");
    let (p, q) = match s.split_once('?') {
        Some((p, q)) => (p, q.to_string()),
        None => (s, String::new()),
    };
    // a scheme://host prefix: keep only the path
    let p = if let Some(idx) = p.find("://") {
        let rest = &p[idx + 3..];
        match rest.find('/') {
            Some(i) => &rest[i..],
            None => "",
        }
    } else {
        p
    };
    Ok((unescape(p, false)?, q))
}

/// Request URI as Go's `URL.RequestURI()` would produce for (path, query).
pub fn request_uri(path: &str, raw_query: &str) -> String {
    let mut p = escape_path(path);
    if p.is_empty() {
        p = "/".into();
    } else if !p.starts_with('/') && p != "*" {
        p.insert(0, '/');
    }
    if !raw_query.is_empty() {
        p.push('?');
        p.push_str(raw_query);
    }
    p
}

pub fn rand_intn(n: usize) -> usize {
    if n <= 1 {
        0
    } else {
        rand::thread_rng().gen_range(0..n)
    }
}

/// `ws-opts`
#[derive(Clone, Debug, Default)]
pub struct WsOptions {
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub max_early_data: usize,
    pub early_data_header_name: String,
    pub v2ray_http_upgrade: bool,
    pub v2ray_http_upgrade_fast_open: bool,
}

impl WsOptions {
    pub fn parse(o: &Opts<'_>) -> OptResult<WsOptions> {
        let w = o.map_or_empty("ws-opts")?;
        let med = w.int_or("max-early-data", 0)?;
        Ok(WsOptions {
            path: w.string("path")?,
            headers: w.string_map("headers")?,
            max_early_data: med.max(0) as usize,
            early_data_header_name: w.string("early-data-header-name")?,
            v2ray_http_upgrade: w.flag("v2ray-http-upgrade")?,
            v2ray_http_upgrade_fast_open: w.flag("v2ray-http-upgrade-fast-open")?,
        })
    }
}

/// `grpc-opts`
#[derive(Clone, Debug, Default)]
pub struct GrpcOptions {
    pub service_name: String,
    pub user_agent: String,
    pub ping_interval: i64,
    pub max_connections: i64,
    pub min_streams: i64,
    pub max_streams: i64,
}

impl GrpcOptions {
    pub fn parse(o: &Opts<'_>) -> OptResult<GrpcOptions> {
        let g = o.map_or_empty("grpc-opts")?;
        Ok(GrpcOptions {
            service_name: g.string("grpc-service-name")?,
            user_agent: g.string("grpc-user-agent")?,
            ping_interval: g.int_or("ping-interval", 0)?,
            max_connections: g.int_or("max-connections", 0)?,
            min_streams: g.int_or("min-streams", 0)?,
            max_streams: g.int_or("max-streams", 0)?,
        })
    }
}

/// `http-opts`
#[derive(Clone, Debug, Default)]
pub struct HttpOptions {
    pub method: String,
    pub path: Vec<String>,
    pub headers: Vec<(String, Vec<String>)>,
}

impl HttpOptions {
    pub fn parse(o: &Opts<'_>) -> OptResult<HttpOptions> {
        let h = o.map_or_empty("http-opts")?;
        Ok(HttpOptions { method: h.string("method")?, path: h.str_list("path")?, headers: h.string_list_map("headers")? })
    }
}

/// `h2-opts`
#[derive(Clone, Debug, Default)]
pub struct H2Options {
    pub host: Vec<String>,
    pub path: String,
}

impl H2Options {
    pub fn parse(o: &Opts<'_>) -> OptResult<H2Options> {
        let h = o.map_or_empty("h2-opts")?;
        Ok(H2Options { host: h.str_list("host")?, path: h.string("path")? })
    }
}

/// Security layers implemented by the proxy-xtls crate. Until it is wired
/// in, a node that enables one of them is rejected at parse time.
/// (mihomo's "enabled" tests: reality `public-key`, shadow-tls `password`
/// or `version`, restls `password`/`version-hint`/`restls-script`, jls
/// `username`/`password`.)
pub fn pending_security(o: &Opts<'_>) -> OptResult<Vec<&'static str>> {
    let mut modes = Vec::new();
    let st = o.map_or_empty("shadow-tls-opts")?;
    if !st.string("password")?.is_empty() || st.int_or("version", 0)? != 0 {
        modes.push("ShadowTLS");
    }
    let rt = o.map_or_empty("restls-opts")?;
    if !rt.string("password")?.is_empty() || !rt.string("version-hint")?.is_empty() || !rt.string("restls-script")?.is_empty() {
        modes.push("Restls");
    }
    let jt = o.map_or_empty("jls-opts")?;
    if !jt.string("username")?.is_empty() || !jt.string("password")?.is_empty() {
        modes.push("JLS");
    }
    let re = o.map_or_empty("reality-opts")?;
    if !re.string("public-key")?.is_empty() {
        modes.push("REALITY");
    }
    Ok(modes)
}

/// mihomo's security-mode validation followed by the pending-integration
/// rejection. `tlsmirror` is passed when `tlsmirror-opts.primary-key` is set.
pub fn check_security(o: &Opts<'_>, tls: bool, tlsmirror: bool) -> OptResult<()> {
    let mut modes = pending_security(o)?;
    if tlsmirror {
        modes.push("TLSMirror");
    }
    if modes.len() > 1 {
        return Err(OptError(format!("security modes are mutually exclusive: {}", modes.join(", "))));
    }
    if let Some(m) = modes.first() {
        if !tls {
            return Err(OptError(format!("{m} requires TLS")));
        }
        return Err(pending_error(m));
    }
    Ok(())
}

pub fn pending_error(mode: &str) -> OptError {
    let opt = match mode {
        "ShadowTLS" => "shadow-tls-opts",
        "Restls" => "restls-opts",
        "JLS" => "jls-opts",
        "REALITY" => "reality-opts",
        "TLSMirror" => "tlsmirror-opts",
        "vision" => "flow",
        other => other,
    };
    OptError(format!("{opt}: pending proxy-xtls integration"))
}

/// Go `strconv.Atoi` restricted to what `ParseRange` needs.
pub fn atoi(s: &str) -> Option<i64> {
    let s = s.strip_prefix('+').unwrap_or(s);
    if s.is_empty() {
        return None;
    }
    s.parse::<i64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_forms() {
        let want = [0x2bu8, 0x0c, 0x2e, 0x3a, 0x8c, 0x4e, 0x4c, 0x1d, 0x9d, 0x3e, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11];
        assert_eq!(uuid_map("2b0c2e3a-8c4e-4c1d-9d3e-111111111111"), want);
        assert_eq!(uuid_map("{2b0c2e3a-8c4e-4c1d-9d3e-111111111111}"), want);
        assert_eq!(uuid_map("urn:uuid:2b0c2e3a-8c4e-4c1d-9d3e-111111111111"), want);
        assert_eq!(uuid_map("2b0c2e3a8c4e4c1d9d3e111111111111"), want);
        // custom id -> UUIDv5(nil, "example") (Xray "uuid" mapping)
        assert_eq!(format_uuid(&uuid_map("example")), "feb54431-301b-52bb-a6dd-e1e93e81bb9e");
    }

    #[test]
    fn go_url() {
        assert_eq!(escape_path("/a b!*()"), "/a%20b%21%2A%28%29");
        assert_eq!(escape_path("/x;y=1,$&+:@"), "/x;y=1,$&+:@");
        assert_eq!(query_escape("a b/c"), "a+b%2Fc");
        let q = parse_query("b=2&a=1&ed=2048");
        assert_eq!(encode_query(&q), "a=1&b=2&ed=2048");
        assert_eq!(canonical_key("sec-websocket-protocol"), "Sec-Websocket-Protocol");
        assert_eq!(canonical_key("x y"), "x y");
    }
}
