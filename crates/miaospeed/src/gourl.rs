//! The subset of Go's `net/url` that miaospeed relies on.

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Url {
    pub scheme: String,
    pub opaque: String,
    pub user: Option<String>,
    pub host: String,
    /// path as it appeared (escaped form)
    pub raw_path: String,
    pub raw_query: String,
    pub force_query: bool,
    pub fragment: String,
}

fn get_scheme(raw: &str) -> Result<(String, &str), String> {
    for (i, c) in raw.char_indices() {
        if c.is_ascii_alphabetic() {
            continue;
        }
        if c.is_ascii_digit() || c == '+' || c == '-' || c == '.' {
            if i == 0 {
                return Ok((String::new(), raw));
            }
            continue;
        }
        if c == ':' {
            if i == 0 {
                return Err("missing protocol scheme".into());
            }
            return Ok((raw[..i].to_string(), &raw[i + 1..]));
        }
        return Ok((String::new(), raw));
    }
    Ok((String::new(), raw))
}

pub fn parse(raw: &str) -> Result<Url, String> {
    let (rest, frag) = match raw.find('#') {
        Some(i) => (&raw[..i], &raw[i + 1..]),
        None => (raw, ""),
    };
    let mut u = Url { fragment: unescape(frag).unwrap_or_else(|| frag.to_string()), ..Default::default() };
    if rest.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f) {
        return Err(format!("parse {:?}: net/url: invalid control character in URL", raw));
    }
    if rest.is_empty() {
        return Ok(u);
    }
    let (scheme, mut rest) = get_scheme(rest).map_err(|e| format!("parse {:?}: {e}", raw))?;
    u.scheme = scheme.to_ascii_lowercase();
    if rest.ends_with('?') && rest.matches('?').count() == 1 {
        u.force_query = true;
        rest = &rest[..rest.len() - 1];
    } else if let Some(i) = rest.find('?') {
        u.raw_query = rest[i + 1..].to_string();
        rest = &rest[..i];
    }
    if !rest.starts_with('/') {
        if !u.scheme.is_empty() {
            u.opaque = rest.to_string();
            return Ok(u);
        }
        if let Some(c) = rest.find(':') {
            if rest.find('/').map(|s| c < s).unwrap_or(true) {
                return Err(format!("parse {:?}: first path segment in URL cannot contain colon", raw));
            }
        }
    }
    if (!u.scheme.is_empty() || !raw.starts_with("///")) && rest.starts_with("//") {
        let after = &rest[2..];
        let (auth, path) = match after.find('/') {
            Some(i) => (&after[..i], &after[i..]),
            None => (after, ""),
        };
        let host = match auth.rfind('@') {
            Some(i) => {
                u.user = Some(auth[..i].to_string());
                &auth[i + 1..]
            }
            None => auth,
        };
        validate_host(host).map_err(|e| format!("parse {:?}: {e}", raw))?;
        u.host = host.to_string();
        rest = path;
    }
    u.raw_path = rest.to_string();
    Ok(u)
}

fn validate_host(h: &str) -> Result<(), String> {
    if let Some(stripped) = h.strip_prefix('[') {
        let Some(end) = stripped.find(']') else { return Err("missing ']' in host".into()) };
        let port = &stripped[end + 1..];
        if !port.is_empty() {
            let p = port.strip_prefix(':').ok_or_else(|| format!("invalid port {:?} after host", port))?;
            if !p.chars().all(|c| c.is_ascii_digit()) {
                return Err(format!("invalid port {:?} after host", port));
            }
        }
        return Ok(());
    }
    if let Some(i) = h.rfind(':') {
        let p = &h[i + 1..];
        if !p.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!("invalid port {:?} after host", &h[i..]));
        }
    }
    Ok(())
}

impl Url {
    pub fn hostname(&self) -> String {
        let h = &self.host;
        if let Some(s) = h.strip_prefix('[') {
            if let Some(e) = s.find(']') {
                return s[..e].to_string();
            }
        }
        match h.rfind(':') {
            Some(i) => h[..i].to_string(),
            None => h.clone(),
        }
    }
    pub fn port(&self) -> String {
        let h = &self.host;
        let after = if let Some(s) = h.strip_prefix('[') {
            match s.find(']') {
                Some(e) => &s[e + 1..],
                None => "",
            }
        } else {
            match h.rfind(':') {
                Some(i) => &h[i..],
                None => "",
            }
        };
        after.strip_prefix(':').unwrap_or("").to_string()
    }
    pub fn path(&self) -> String {
        unescape(&self.raw_path).unwrap_or_else(|| self.raw_path.clone())
    }
    /// Go `EscapedPath` (we keep the original escaping).
    pub fn escaped_path(&self) -> String {
        self.raw_path.clone()
    }
    /// Go `URL.String()`.
    pub fn to_go_string(&self) -> String {
        let mut s = String::new();
        if !self.scheme.is_empty() {
            s.push_str(&self.scheme);
            s.push(':');
        }
        if !self.opaque.is_empty() {
            s.push_str(&self.opaque);
        } else {
            if !self.scheme.is_empty() || !self.host.is_empty() || self.user.is_some() {
                if !self.host.is_empty() || !self.raw_path.is_empty() || self.user.is_some() {
                    s.push_str("//");
                }
                if let Some(u) = &self.user {
                    s.push_str(u);
                    s.push('@');
                }
                s.push_str(&self.host);
            }
            let p = self.escaped_path();
            if !p.is_empty() && !p.starts_with('/') && !self.host.is_empty() {
                s.push('/');
            }
            s.push_str(&p);
        }
        if self.force_query || !self.raw_query.is_empty() {
            s.push('?');
            s.push_str(&self.raw_query);
        }
        if !self.fragment.is_empty() {
            s.push('#');
            s.push_str(&self.fragment);
        }
        s
    }
    /// Go `Query().Encode()`.
    pub fn query_encode(&self) -> String {
        let mut pairs: Vec<(String, String)> = Vec::new();
        for kv in self.raw_query.split('&') {
            if kv.is_empty() || kv.contains(';') {
                continue;
            }
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            let (Some(k), Some(v)) = (query_unescape(k), query_unescape(v)) else { continue };
            pairs.push((k, v));
        }
        // stable sort by key keeps value order per key
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        pairs.iter().map(|(k, v)| format!("{}={}", query_escape(k), query_escape(v))).collect::<Vec<_>>().join("&")
    }
}

fn hexval(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

pub fn unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = hexval(*b.get(i + 1)?)?;
            let l = hexval(*b.get(i + 2)?)?;
            out.push(h * 16 + l);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

pub fn query_unescape(s: &str) -> Option<String> {
    unescape(&s.replace('+', " "))
}

pub fn query_escape(s: &str) -> String {
    let mut out = String::new();
    for &c in s.as_bytes() {
        match c {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(c as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", c)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basics() {
        let u = parse("http://gstatic.com/generate_204").unwrap();
        assert_eq!(u.hostname(), "gstatic.com");
        assert_eq!(u.port(), "");
        assert_eq!(u.escaped_path(), "/generate_204");
        let u = parse("wss://Panel.Example.com:443/reverse?a=1").unwrap();
        assert_eq!(u.to_go_string(), "wss://Panel.Example.com:443/reverse?a=1");
        assert!(parse("example.com:443").unwrap().opaque == "443");
        assert!(parse("1.2.3.4:80").is_err());
        let u = parse("http://[::1]:8080/x").unwrap();
        assert_eq!(u.hostname(), "::1");
        assert_eq!(u.port(), "8080");
        let u = parse("http://h/p?b=2&a=1&a=0").unwrap();
        assert_eq!(u.query_encode(), "a=1&a=0&b=2");
    }
}
