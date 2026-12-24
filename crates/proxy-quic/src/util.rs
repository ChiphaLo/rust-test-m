//! Small helpers shared by the QUIC based outbounds: QUIC varints, mihomo's
//! `utils.StringToBps`, `utils.NewUnsignedRanges` / `NewUnsignedRange`.

use std::io;

use proxy_core::opts::{OptError, OptResult};

/// Encoded length of a QUIC variable-length integer.
pub fn varint_len(v: u64) -> usize {
    if v <= 63 {
        1
    } else if v <= 16383 {
        2
    } else if v <= 1_073_741_823 {
        4
    } else {
        8
    }
}

/// Append a QUIC variable-length integer.
pub fn put_varint(out: &mut Vec<u8>, v: u64) {
    match varint_len(v) {
        1 => out.push(v as u8),
        2 => out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes()),
        4 => out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// Decode a QUIC varint from the front of `b`: `Ok(Some((value, len)))`,
/// `Ok(None)` when more bytes are needed.
pub fn get_varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let len = 1usize << (first >> 6);
    if b.len() < len {
        return None;
    }
    let mut v = (first & 0x3f) as u64;
    for x in &b[1..len] {
        v = (v << 8) | *x as u64;
    }
    Some((v, len))
}

/// Read a QUIC varint from an async reader.
pub async fn read_varint<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> io::Result<u64> {
    use tokio::io::AsyncReadExt;
    let first = r.read_u8().await?;
    let len = 1usize << (first >> 6);
    let mut v = (first & 0x3f) as u64;
    for _ in 1..len {
        v = (v << 8) | r.read_u8().await? as u64;
    }
    Ok(v)
}

/// mihomo `utils.StringToBps`: `^(\d+)\s*([KMGT]?)([Bb])ps$`, a bare integer
/// means Mbps; anything else is 0.
pub fn string_to_bps(s: &str) -> u64 {
    if s.is_empty() {
        return 0;
    }
    if let Some(v) = go_atoi(s) {
        return string_to_bps(&format!("{v} Mbps"));
    }
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return 0;
    }
    let digits = &s[..i];
    let mut j = i;
    while j < b.len() && matches!(b[j], b' ' | b'\t' | b'\n' | b'\r' | b'\x0c' | b'\x0b') {
        j += 1;
    }
    let mut unit = b'\0';
    if j < b.len() && matches!(b[j], b'K' | b'M' | b'G' | b'T') {
        unit = b[j];
        j += 1;
    }
    if j >= b.len() || !matches!(b[j], b'B' | b'b') {
        return 0;
    }
    let bits = b[j] == b'b';
    j += 1;
    if &s[j..] != "ps" {
        return 0;
    }
    let mut n: u64 = 1;
    let mul = match unit {
        b'T' => 4,
        b'G' => 3,
        b'M' => 2,
        b'K' => 1,
        _ => 0,
    };
    for _ in 0..mul {
        n = n.wrapping_mul(1000);
    }
    // strconv.ParseUint error -> 0
    let v: u64 = digits.parse().unwrap_or(0);
    n = n.wrapping_mul(v);
    if bits {
        n /= 8;
    }
    n
}

/// Go `strconv.Atoi` (base 10, optional sign, no surrounding space).
fn go_atoi(s: &str) -> Option<i64> {
    let body = s.strip_prefix(['+', '-']).unwrap_or(s);
    if body.is_empty() || !body.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

fn parse_unsigned(s: &str) -> Option<u64> {
    // strconv.ParseUint(s, 10, 64)
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

/// mihomo `utils.newIntRange` for unsigned types (values truncated to the
/// target width by the caller, as Go's `T(val)` conversion does).
pub fn unsigned_range(s: &str) -> OptResult<(u64, u64)> {
    let s = s.trim();
    if s.is_empty() {
        return Ok((0, 0));
    }
    let parts: Vec<&str> = s.split('-').collect();
    let trim = |x: &str| x.trim_matches(|c| c == '[' || c == ' ' || c == ']').to_string();
    let err = || OptError(format!("invalid range: {s}"));
    let start = parse_unsigned(&trim(parts[0])).ok_or_else(err)?;
    match parts.len() {
        1 => Ok((start, start)),
        2 => {
            let end = parse_unsigned(&trim(parts[1])).ok_or_else(err)?;
            Ok(if start > end { (end, start) } else { (start, end) })
        }
        _ => Err(err()),
    }
}

/// mihomo `utils.NewUnsignedRanges[uint16](s)` expanded with `Range`.
pub fn port_ranges(expected: &str) -> OptResult<Vec<u16>> {
    let expected = expected.trim();
    if expected.is_empty() || expected == "*" {
        return Ok(Vec::new());
    }
    let replaced = expected.replace(',', "/");
    let list: Vec<&str> = replaced.split('/').collect();
    if list.len() > 28 {
        return Err(OptError("intRanges error, too many ranges to use, maximum support 28 ranges".into()));
    }
    let mut out = Vec::new();
    for item in list {
        if item.is_empty() {
            continue;
        }
        let (a, b) = unsigned_range_u16(item)?;
        let mut i = a;
        loop {
            out.push(i);
            if i == b || i == u16::MAX {
                break;
            }
            i += 1;
        }
    }
    Ok(out)
}

fn unsigned_range_u16(s: &str) -> OptResult<(u16, u16)> {
    // parse as u64 then truncate like Go's T(val), then NewRange orders them
    let st = s.trim();
    if st.is_empty() {
        return Ok((0, 0));
    }
    let parts: Vec<&str> = st.split('-').collect();
    let trim = |x: &str| x.trim_matches(|c| c == '[' || c == ' ' || c == ']').to_string();
    let err = || OptError(format!("invalid range: {st}"));
    let start = parse_unsigned(&trim(parts[0])).ok_or_else(err)? as u16;
    match parts.len() {
        1 => Ok((start, start)),
        2 => {
            let end = parse_unsigned(&trim(parts[1])).ok_or_else(err)? as u16;
            Ok(if start > end { (end, start) } else { (start, end) })
        }
        _ => Err(err()),
    }
}

/// Hysteria v1 `conns/udp.parsePorts` (comma list, `a-b` ranges).
pub fn hy1_parse_ports(s: &str) -> io::Result<Vec<u16>> {
    let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m.to_string());
    let mut ports = Vec::new();
    for p in s.split(',') {
        if p.contains('-') {
            let r: Vec<&str> = p.split('-').collect();
            if r.len() != 2 {
                return Err(bad("invalid port range"));
            }
            let mut a: u16 = r[0].parse().map_err(|_| bad("invalid port range"))?;
            let mut b: u16 = r[1].parse().map_err(|_| bad("invalid port range"))?;
            if a > b {
                std::mem::swap(&mut a, &mut b);
            }
            let mut i = a as u32;
            while i <= b as u32 {
                ports.push(i as u16);
                i += 1;
            }
        } else {
            ports.push(p.parse().map_err(|_| bad("invalid port"))?);
        }
    }
    if ports.is_empty() {
        return Err(bad("invalid port"));
    }
    Ok(ports)
}

/// A cheap thread-local xorshift RNG for padding and ids.
pub fn fast_rand() -> u64 {
    use std::cell::Cell;
    thread_local! {
        static S: Cell<u64> = Cell::new({
            let mut b = [0u8; 8];
            let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b);
            u64::from_le_bytes(b) | 1
        });
    }
    S.with(|s| {
        let mut x = s.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.set(x);
        x
    })
}

pub fn rand_below(n: u64) -> u64 {
    if n == 0 {
        0
    } else {
        fast_rand() % n
    }
}

pub fn fill_random(b: &mut [u8]) {
    let mut i = 0;
    while i < b.len() {
        let r = fast_rand().to_le_bytes();
        let n = (b.len() - i).min(8);
        b[i..i + n].copy_from_slice(&r[..n]);
        i += n;
    }
}

/// Secure random bytes (salts).
pub fn secure_random(b: &mut [u8]) {
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), b);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bps() {
        assert_eq!(string_to_bps("100"), 12_500_000);
        assert_eq!(string_to_bps("64 Mbps"), 8_000_000);
        assert_eq!(string_to_bps("1 MBps"), 1_000_000);
        assert_eq!(string_to_bps("10Kbps"), 1250);
        assert_eq!(string_to_bps("5 bps"), 0);
        assert_eq!(string_to_bps("abc"), 0);
        assert_eq!(string_to_bps("1 Gbps"), 125_000_000);
        assert_eq!(string_to_bps("-1"), string_to_bps("-1 Mbps"));
    }

    #[test]
    fn ranges() {
        assert_eq!(port_ranges("443,8443-8445").unwrap(), vec![443, 8443, 8444, 8445]);
        assert_eq!(port_ranges("5/3-1").unwrap(), vec![5, 1, 2, 3]);
        assert!(port_ranges("a").is_err());
        assert_eq!(unsigned_range("").unwrap(), (0, 0));
        assert_eq!(unsigned_range("30-10").unwrap(), (10, 30));
        assert_eq!(hy1_parse_ports("1000-1002,7").unwrap(), vec![1000, 1001, 1002, 7]);
    }

    #[test]
    fn varints() {
        for v in [0u64, 63, 64, 16383, 16384, 1 << 30, (1 << 62) - 1] {
            let mut b = Vec::new();
            put_varint(&mut b, v);
            assert_eq!(b.len(), varint_len(v));
            assert_eq!(get_varint(&b), Some((v, b.len())));
        }
        let mut b = Vec::new();
        put_varint(&mut b, 0x401);
        assert_eq!(b, vec![0x44, 0x01]);
    }
}

/// mihomo `ECHOptions.Parse` validation (`ech-opts`). ECH itself is not
/// available with the ring-based rustls build, so the handshake goes without
/// it (logged once per outbound).
pub fn check_ech(o: &proxy_core::Opts<'_>, name: &str) -> OptResult<()> {
    use base64::Engine;
    let e = o.map_or_empty("ech-opts")?;
    if !e.flag("enable")? {
        return Ok(());
    }
    let c = e.string("config")?;
    if !c.is_empty() {
        base64::engine::general_purpose::STANDARD
            .decode(c.as_bytes())
            .map_err(|err| OptError(format!("base64 decode ech config string failed: {err}")))?;
    }
    log::warn!("[{name}] ech-opts is not supported natively; connecting without ECH");
    Ok(())
}
