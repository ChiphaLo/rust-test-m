//! QUIC variable-length integers (RFC 9000 §16).

pub fn len(v: u64) -> usize {
    if v < 1 << 6 {
        1
    } else if v < 1 << 14 {
        2
    } else if v < 1 << 30 {
        4
    } else {
        8
    }
}

pub fn put(out: &mut Vec<u8>, v: u64) {
    let mut a = [0u8; 8];
    let n = write(&mut a, v);
    out.extend_from_slice(&a[..n]);
}

/// Write into `buf` (at least 8 bytes); returns the length.
pub fn write(buf: &mut [u8], v: u64) -> usize {
    match len(v) {
        1 => {
            buf[0] = v as u8;
            1
        }
        2 => {
            buf[..2].copy_from_slice(&((v as u16) | 0x4000).to_be_bytes());
            2
        }
        4 => {
            buf[..4].copy_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
            4
        }
        _ => {
            buf[..8].copy_from_slice(&(v | 0xC000_0000_0000_0000).to_be_bytes());
            8
        }
    }
}

/// Parse a varint from the front of `b`: (value, length), or None if truncated.
pub fn get(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let n = 1usize << (first >> 6);
    if b.len() < n {
        return None;
    }
    let mut v = (first & 0x3f) as u64;
    for &c in &b[1..n] {
        v = (v << 8) | c as u64;
    }
    Some((v, n))
}

pub async fn read<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> std::io::Result<u64> {
    use tokio::io::AsyncReadExt;
    let first = r.read_u8().await?;
    let n = 1usize << (first >> 6);
    let mut v = (first & 0x3f) as u64;
    for _ in 1..n {
        v = (v << 8) | r.read_u8().await? as u64;
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    #[test]
    fn vectors() {
        // RFC 9000 A.1
        for (hex, v) in [("c2197c5eff14e88c", 151288809941952652u64), ("9d7f3e7d", 494878333), ("7bbd", 15293), ("25", 37)] {
            let b = hex::decode(hex).unwrap();
            assert_eq!(super::get(&b), Some((v, b.len())));
            let mut o = Vec::new();
            super::put(&mut o, v);
            assert_eq!(o, b);
        }
    }
}
