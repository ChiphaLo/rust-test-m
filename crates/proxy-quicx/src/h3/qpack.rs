//! Minimal QPACK (RFC 9204) without a dynamic table: we advertise
//! `SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0`, so peers may only use the static
//! table and literals. Huffman-coded strings are decoded.

use std::io;
use std::sync::OnceLock;

use super::huffman_table::{ENCODE_CODES, ENCODE_CODE_LENGTHS};

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("qpack: {msg}"))
}

/// The QPACK static table (RFC 9204 Appendix A).
pub static STATIC_TABLE: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

/// Append a QPACK/HPACK prefixed integer.
pub fn put_int(out: &mut Vec<u8>, first: u8, prefix_bits: u8, mut v: u64) {
    let max = (1u64 << prefix_bits) - 1;
    if v < max {
        out.push(first | v as u8);
        return;
    }
    out.push(first | max as u8);
    v -= max;
    while v >= 128 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Read a prefixed integer; returns (value, bytes used).
pub fn get_int(b: &[u8], prefix_bits: u8) -> io::Result<(u64, usize)> {
    let first = *b.first().ok_or_else(|| bad("truncated integer"))?;
    let max = (1u64 << prefix_bits) - 1;
    let mut v = (first as u64) & max;
    if v < max {
        return Ok((v, 1));
    }
    let mut shift = 0u32;
    let mut i = 1;
    loop {
        let c = *b.get(i).ok_or_else(|| bad("truncated integer"))?;
        i += 1;
        if shift > 56 {
            return Err(bad("integer overflow"));
        }
        v += ((c & 0x7f) as u64) << shift;
        shift += 7;
        if c & 0x80 == 0 {
            return Ok((v, i));
        }
    }
}

fn put_str(out: &mut Vec<u8>, first: u8, prefix_bits: u8, s: &[u8]) {
    // No Huffman on the way out: headers are short and peers decode both.
    put_int(out, first, prefix_bits, s.len() as u64);
    out.extend_from_slice(s);
}

fn get_str(b: &[u8], prefix_bits: u8) -> io::Result<(Vec<u8>, usize)> {
    let first = *b.first().ok_or_else(|| bad("truncated string"))?;
    let huff = first & (1 << prefix_bits) != 0;
    let (len, n) = get_int(b, prefix_bits)?;
    let end = n.checked_add(len as usize).ok_or_else(|| bad("bad length"))?;
    if b.len() < end {
        return Err(bad("truncated string"));
    }
    let raw = &b[n..end];
    let s = if huff { huffman_decode(raw)? } else { raw.to_vec() };
    Ok((s, end))
}

/// Encode a header block (field section) for `fields` (name, value), names
/// lowercase. Pseudo headers come first, in the given order.
pub fn encode(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.push(0); // required insert count
    out.push(0); // delta base
    for (name, value) in fields {
        // exact static match: indexed field line
        if let Some(i) = STATIC_TABLE.iter().position(|(n, v)| n == name && v == value) {
            put_int(&mut out, 0xC0, 6, i as u64);
            continue;
        }
        if let Some(i) = STATIC_TABLE.iter().position(|(n, _)| n == name) {
            // literal with static name reference: 01NT xxxx (N=0, T=1)
            put_int(&mut out, 0x50, 4, i as u64);
            put_str(&mut out, 0x00, 7, value.as_bytes());
            continue;
        }
        // literal with literal name: 001N H xxx
        put_str(&mut out, 0x20, 3, name.as_bytes());
        put_str(&mut out, 0x00, 7, value.as_bytes());
    }
    out
}

/// Decode a field section; dynamic table references are an error.
pub fn decode(b: &[u8]) -> io::Result<Vec<(String, String)>> {
    let (ric, n1) = get_int(b, 8)?;
    if ric != 0 {
        return Err(bad("dynamic table reference without a dynamic table"));
    }
    let (_base, n2) = get_int(&b[n1..], 7)?;
    let mut p = n1 + n2;
    let mut out = Vec::new();
    while p < b.len() {
        let c = b[p];
        if c & 0x80 != 0 {
            // indexed field line
            if c & 0x40 == 0 {
                return Err(bad("dynamic indexed field"));
            }
            let (i, n) = get_int(&b[p..], 6)?;
            p += n;
            let (name, value) = STATIC_TABLE.get(i as usize).ok_or_else(|| bad("bad static index"))?;
            out.push((name.to_string(), value.to_string()));
        } else if c & 0x40 != 0 {
            // literal with name reference
            if c & 0x10 == 0 {
                return Err(bad("dynamic name reference"));
            }
            let (i, n) = get_int(&b[p..], 4)?;
            p += n;
            let (name, _) = STATIC_TABLE.get(i as usize).ok_or_else(|| bad("bad static index"))?;
            let (v, n) = get_str(&b[p..], 7)?;
            p += n;
            out.push((name.to_string(), String::from_utf8_lossy(&v).into_owned()));
        } else if c & 0x20 != 0 {
            // literal with literal name: 001N Hxxx
            let (name, n) = get_str(&b[p..], 3)?;
            p += n;
            let (v, n) = get_str(&b[p..], 7)?;
            p += n;
            out.push((
                String::from_utf8_lossy(&name).to_ascii_lowercase(),
                String::from_utf8_lossy(&v).into_owned(),
            ));
        } else {
            return Err(bad("post-base reference without a dynamic table"));
        }
    }
    Ok(out)
}

struct Tree {
    // node: [child0, child1]; values >= 0x8000 are leaves (symbol | 0x8000)
    nodes: Vec<[u16; 2]>,
}

fn tree() -> &'static Tree {
    static T: OnceLock<Tree> = OnceLock::new();
    T.get_or_init(|| {
        let mut nodes: Vec<[u16; 2]> = vec![[0, 0]];
        let mut add = |code: u32, len: u8, sym: u16| {
            let mut cur = 0usize;
            for i in (0..len).rev() {
                let bit = ((code >> i) & 1) as usize;
                if i == 0 {
                    nodes[cur][bit] = 0x8000 | sym;
                } else {
                    if nodes[cur][bit] == 0 {
                        nodes.push([0, 0]);
                        let idx = (nodes.len() - 1) as u16;
                        nodes[cur][bit] = idx;
                    }
                    cur = nodes[cur][bit] as usize;
                }
            }
        };
        for s in 0..256 {
            add(ENCODE_CODES[s], ENCODE_CODE_LENGTHS[s], s as u16);
        }
        add(0x3fffffff, 30, 256); // EOS
        Tree { nodes }
    })
}

pub fn huffman_decode(src: &[u8]) -> io::Result<Vec<u8>> {
    let t = tree();
    let mut out = Vec::with_capacity(src.len() * 8 / 5 + 1);
    let mut cur = 0usize;
    let mut depth = 0u32;
    let mut all_ones = true;
    for &byte in src {
        for i in (0..8).rev() {
            let bit = ((byte >> i) & 1) as usize;
            let next = t.nodes[cur][bit];
            depth += 1;
            all_ones &= bit == 1;
            if next & 0x8000 != 0 {
                let sym = next & 0x7fff;
                if sym == 256 {
                    return Err(bad("huffman EOS in string"));
                }
                out.push(sym as u8);
                cur = 0;
                depth = 0;
                all_ones = true;
            } else if next == 0 {
                return Err(bad("invalid huffman code"));
            } else {
                cur = next as usize;
            }
        }
    }
    if depth > 7 || !all_ones {
        return Err(bad("invalid huffman padding"));
    }
    Ok(out)
}

#[cfg(test)]
pub fn huffman_encode(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc: u64 = 0;
    let mut bits = 0u32;
    for &c in src {
        acc = (acc << ENCODE_CODE_LENGTHS[c as usize]) | ENCODE_CODES[c as usize] as u64;
        bits += ENCODE_CODE_LENGTHS[c as usize] as u32;
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (8 - bits)) as u8) | (0xff >> bits));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huffman_rfc7541_vectors() {
        // RFC 7541 C.4.1: "www.example.com"
        let enc = hex::decode("f1e3c2e5f23a6ba0ab90f4ff").unwrap();
        assert_eq!(huffman_decode(&enc).unwrap(), b"www.example.com");
        assert_eq!(huffman_encode(b"www.example.com"), enc);
        let enc = hex::decode("a8eb10649cbf").unwrap();
        assert_eq!(huffman_decode(&enc).unwrap(), b"no-cache");
    }

    #[test]
    fn roundtrip() {
        let f = [(":authority", "1.2.3.4:443"), (":method", "CONNECT"), ("user-agent", "linux mihomo/1.10.0"), ("proxy-authorization", "Basic dTpw")];
        let b = encode(&f);
        let d = decode(&b).unwrap();
        assert_eq!(d.len(), 4);
        assert_eq!(d[1], (":method".to_string(), "CONNECT".to_string()));
        assert_eq!(d[3].1, "Basic dTpw");
        // huffman literal with static name ref: :status 299
        let mut b = vec![0, 0];
        let v = huffman_encode(b"299");
        put_int(&mut b, 0x50, 4, 24);
        put_int(&mut b, 0x80, 7, v.len() as u64);
        b.extend_from_slice(&v);
        assert_eq!(decode(&b).unwrap()[0], (":status".into(), "299".into()));
    }
}
