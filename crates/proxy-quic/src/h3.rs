//! The minimal HTTP/3 needed by hysteria2's authentication request: a
//! control stream with SETTINGS, one request (`POST https://hysteria/auth`)
//! encoded the way quic-go's `http3` + `qpack` encoder does (static table
//! references, Huffman literals, no dynamic table), and a QPACK decoder for the
//! response header block.

use std::collections::HashMap;
use std::io;
use std::sync::OnceLock;

use crate::huffman_table::{CODES, LENS, STATIC};
use crate::util::{put_varint, read_varint};

// ------------------------------------------------------------ huffman

pub fn huffman_len(s: &[u8]) -> usize {
    let bits: usize = s.iter().map(|&c| LENS[c as usize] as usize).sum();
    bits.div_ceil(8)
}

pub fn huffman_encode(s: &[u8], out: &mut Vec<u8>) {
    let mut acc: u64 = 0;
    let mut n: u32 = 0;
    for &c in s {
        let code = CODES[c as usize] as u64;
        let len = LENS[c as usize] as u32;
        acc = (acc << len) | code;
        n += len;
        while n >= 8 {
            n -= 8;
            out.push((acc >> n) as u8);
        }
        acc &= (1u64 << n) - 1;
    }
    if n > 0 {
        // pad with the EOS prefix (all ones)
        out.push(((acc << (8 - n)) | (0xff >> n)) as u8);
    }
}

fn decode_map() -> &'static HashMap<(u8, u32), u8> {
    static M: OnceLock<HashMap<(u8, u32), u8>> = OnceLock::new();
    M.get_or_init(|| (0..256usize).map(|i| ((LENS[i], CODES[i]), i as u8)).collect())
}

pub fn huffman_decode(b: &[u8]) -> io::Result<Vec<u8>> {
    let m = decode_map();
    let mut out = Vec::with_capacity(b.len() * 8 / 5);
    let mut code: u32 = 0;
    let mut len: u8 = 0;
    for &byte in b {
        for i in (0..8).rev() {
            code = (code << 1) | ((byte >> i) & 1) as u32;
            len += 1;
            if len >= 5 {
                if let Some(&c) = m.get(&(len, code)) {
                    out.push(c);
                    code = 0;
                    len = 0;
                    continue;
                }
            }
            if len > 30 {
                return Err(bad("invalid huffman code"));
            }
        }
    }
    // remaining bits must be a prefix of EOS (all ones), < 8 bits
    if len >= 8 || (len > 0 && code != (1u32 << len) - 1) {
        return Err(bad("invalid huffman padding"));
    }
    Ok(out)
}

fn bad(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("http3: {m}"))
}

// ------------------------------------------------------------ prefixed ints

fn put_prefixed(out: &mut Vec<u8>, bits: u8, flags: u8, mut v: u64) {
    let max = (1u64 << bits) - 1;
    if v < max {
        out.push(flags | v as u8);
        return;
    }
    out.push(flags | max as u8);
    v -= max;
    while v >= 128 {
        out.push(0x80 | (v & 0x7f) as u8);
        v >>= 7;
    }
    out.push(v as u8);
}

fn get_prefixed(b: &[u8], pos: &mut usize, bits: u8) -> io::Result<u64> {
    let first = *b.get(*pos).ok_or_else(|| bad("truncated integer"))?;
    *pos += 1;
    let max = (1u64 << bits) - 1;
    let mut v = (first as u64) & max;
    if v < max {
        return Ok(v);
    }
    let mut shift = 0;
    loop {
        let c = *b.get(*pos).ok_or_else(|| bad("truncated integer"))?;
        *pos += 1;
        v += ((c & 0x7f) as u64) << shift;
        if c & 0x80 == 0 {
            return Ok(v);
        }
        shift += 7;
        if shift > 56 {
            return Err(bad("integer overflow"));
        }
    }
}

fn get_string(b: &[u8], pos: &mut usize, bits: u8) -> io::Result<String> {
    let first = *b.get(*pos).ok_or_else(|| bad("truncated string"))?;
    let huff = first & (1 << bits) != 0;
    let len = get_prefixed(b, pos, bits)? as usize;
    let end = pos.checked_add(len).filter(|&e| e <= b.len()).ok_or_else(|| bad("truncated string"))?;
    let raw = &b[*pos..end];
    *pos = end;
    let v = if huff { huffman_decode(raw)? } else { raw.to_vec() };
    String::from_utf8(v).map_err(|_| bad("invalid header string"))
}

// ------------------------------------------------------------ qpack

fn static_lookup(name: &str, value: &str) -> (Option<usize>, Option<usize>) {
    // (exact index, first name index), as qpack's encoderMap
    let mut name_idx = None;
    let mut exact = None;
    let mut has_values = false;
    for (i, (n, v)) in STATIC.iter().enumerate() {
        if *n == name {
            if name_idx.is_none() {
                name_idx = Some(i);
            }
            if !v.is_empty() {
                has_values = true;
            }
            if *v == value && exact.is_none() {
                exact = Some(i);
            }
        }
    }
    // names without static values: indexed only when the value is empty
    if name_idx.is_some() && !has_values {
        return (if value.is_empty() { name_idx } else { None }, name_idx);
    }
    (exact, name_idx)
}

/// Encode a header block the way metacubex/qpack's `Encoder.WriteField` does.
pub fn encode_fields(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = vec![0u8, 0u8]; // required insert count 0, base 0
    for (name, value) in fields {
        let (exact, name_idx) = static_lookup(name, value);
        if let Some(i) = exact {
            put_prefixed(&mut out, 6, 0xc0, i as u64);
        } else if let Some(i) = name_idx {
            put_prefixed(&mut out, 4, 0x50, i as u64);
            put_prefixed(&mut out, 7, 0x80, huffman_len(value.as_bytes()) as u64);
            huffman_encode(value.as_bytes(), &mut out);
        } else {
            put_prefixed(&mut out, 3, 0x28, huffman_len(name.as_bytes()) as u64);
            huffman_encode(name.as_bytes(), &mut out);
            put_prefixed(&mut out, 7, 0x80, huffman_len(value.as_bytes()) as u64);
            huffman_encode(value.as_bytes(), &mut out);
        }
    }
    out
}

/// Decode a header block that uses only the static table.
pub fn decode_fields(b: &[u8]) -> io::Result<Vec<(String, String)>> {
    let mut pos = 0;
    let ric = get_prefixed(b, &mut pos, 8)?;
    let _base = get_prefixed(b, &mut pos, 7)?;
    if ric != 0 {
        return Err(bad("dynamic table not supported"));
    }
    let mut out = Vec::new();
    while pos < b.len() {
        let c = b[pos];
        if c & 0x80 != 0 {
            // indexed field line
            if c & 0x40 == 0 {
                return Err(bad("dynamic table reference"));
            }
            let i = get_prefixed(b, &mut pos, 6)? as usize;
            let (n, v) = STATIC.get(i).ok_or_else(|| bad("invalid static index"))?;
            out.push((n.to_string(), v.to_string()));
        } else if c & 0x40 != 0 {
            // literal with name reference
            if c & 0x10 == 0 {
                return Err(bad("dynamic table reference"));
            }
            let i = get_prefixed(b, &mut pos, 4)? as usize;
            let (n, _) = STATIC.get(i).ok_or_else(|| bad("invalid static index"))?;
            let v = get_string(b, &mut pos, 7)?;
            out.push((n.to_string(), v));
        } else if c & 0x20 != 0 {
            // literal with literal name
            let n = get_string(b, &mut pos, 3)?;
            let v = get_string(b, &mut pos, 7)?;
            out.push((n, v));
        } else {
            return Err(bad("post-base reference"));
        }
    }
    Ok(out)
}

// ------------------------------------------------------------ frames

pub const FRAME_DATA: u64 = 0x00;
pub const FRAME_HEADERS: u64 = 0x01;
pub const FRAME_SETTINGS: u64 = 0x04;
pub const SETTING_MAX_FIELD_SECTION_SIZE: u64 = 0x06;

/// Control stream preamble: stream type 0 + SETTINGS (max field section 10 MiB,
/// quic-go's `defaultMaxResponseHeaderBytes`).
pub fn control_stream_preamble() -> Vec<u8> {
    let mut settings = Vec::new();
    put_varint(&mut settings, SETTING_MAX_FIELD_SECTION_SIZE);
    put_varint(&mut settings, 10 << 20);
    let mut out = Vec::new();
    put_varint(&mut out, 0x00);
    put_varint(&mut out, FRAME_SETTINGS);
    put_varint(&mut out, settings.len() as u64);
    out.extend_from_slice(&settings);
    out
}

pub fn headers_frame(block: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(block.len() + 8);
    put_varint(&mut out, FRAME_HEADERS);
    put_varint(&mut out, block.len() as u64);
    out.extend_from_slice(block);
    out
}

/// Read frames until the first HEADERS frame and decode it.
pub async fn read_response_headers<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> io::Result<Vec<(String, String)>> {
    use tokio::io::AsyncReadExt;
    loop {
        let t = read_varint(r).await?;
        let l = read_varint(r).await?;
        if l > 1 << 20 {
            return Err(bad("frame too large"));
        }
        let mut buf = vec![0u8; l as usize];
        r.read_exact(&mut buf).await?;
        match t {
            FRAME_HEADERS => return decode_fields(&buf),
            FRAME_DATA => return Err(bad("DATA before HEADERS")),
            _ => continue, // reserved / unknown frame types are ignored
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huffman_rfc7541_vectors() {
        let mut out = Vec::new();
        huffman_encode(b"www.example.com", &mut out);
        assert_eq!(hex(&out), "f1e3c2e5f23a6ba0ab90f4ff");
        assert_eq!(huffman_len(b"www.example.com"), 12);
        assert_eq!(huffman_decode(&out).unwrap(), b"www.example.com");
        let mut out = Vec::new();
        huffman_encode(b"no-cache", &mut out);
        assert_eq!(hex(&out), "a8eb10649cbf");
        let all: Vec<u8> = (0..=255u8).collect();
        let mut o = Vec::new();
        huffman_encode(&all, &mut o);
        assert_eq!(huffman_decode(&o).unwrap(), all);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn qpack_roundtrip() {
        let fields = [
            (":authority", "hysteria"),
            (":method", "POST"),
            (":path", "/auth"),
            (":scheme", "https"),
            ("hysteria-auth", "pw"),
            ("content-length", "0"),
            ("accept-encoding", "gzip"),
            ("user-agent", "quic-go HTTP/3"),
        ];
        let b = encode_fields(&fields);
        // :method POST is static 20 -> 0xd4, :scheme https 23 -> 0xd7, content-length 0 -> 0xc4
        assert!(b.contains(&0xd4) && b.contains(&0xd7) && b.contains(&0xc4));
        let d = decode_fields(&b).unwrap();
        let got: Vec<(&str, &str)> = d.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        assert_eq!(got, fields);
    }
}
