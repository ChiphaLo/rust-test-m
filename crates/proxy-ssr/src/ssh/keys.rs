//! Private key loading with x/crypto/ssh semantics (`ParsePrivateKey`,
//! `ParsePrivateKeyWithPassphrase`) and mihomo's safe-path rule for key files.

use base64::Engine;
use russh::keys::PrivateKey;

struct PemBlock {
    typ: String,
    headers: Vec<(String, String)>,
    der: Vec<u8>,
}

impl PemBlock {
    fn header(&self, k: &str) -> Option<&str> {
        self.headers.iter().find(|(h, _)| h == k).map(|(_, v)| v.as_str())
    }
}

/// Go `pem.Decode` (first block only).
fn pem_decode(data: &[u8]) -> Option<PemBlock> {
    let text = String::from_utf8_lossy(data);
    let mut lines = text.lines();
    let typ = loop {
        let l = lines.next()?.trim_end();
        if let Some(rest) = l.strip_prefix("-----BEGIN ") {
            if let Some(t) = rest.strip_suffix("-----") {
                break t.to_string();
            }
        }
    };
    let end = format!("-----END {typ}-----");
    let mut headers = Vec::new();
    let mut body = String::new();
    let mut in_headers = true;
    let mut ended = false;
    for l in lines {
        let l = l.trim();
        if l == end {
            ended = true;
            break;
        }
        if in_headers {
            if let Some((k, v)) = l.split_once(':') {
                if !k.contains(' ') || k == "Proc-Type" || k == "DEK-Info" {
                    headers.push((k.trim().to_string(), v.trim().to_string()));
                    continue;
                }
            }
            if l.is_empty() {
                in_headers = false;
                continue;
            }
            in_headers = false;
        }
        body.push_str(l);
    }
    if !ended {
        return None;
    }
    let der = base64::engine::general_purpose::STANDARD.decode(body.as_bytes()).ok()?;
    Some(PemBlock { typ, headers, der })
}

fn encrypted_block(b: &PemBlock) -> bool {
    b.header("Proc-Type").map(|v| v.contains("ENCRYPTED")).unwrap_or(false)
}

const INCORRECT_PASSWORD: &str = "x509: decryption password incorrect";

/// x509.DecryptPEMBlock
fn decrypt_pem(b: &PemBlock, pass: &[u8]) -> Result<Vec<u8>, String> {
    use aes::cipher::{BlockDecryptMut, KeyIvInit};
    let dek = b.header("DEK-Info").ok_or("x509: no DEK-Info header in block")?;
    let (mode, hexiv) = dek.split_once(',').ok_or("x509: malformed DEK-Info header")?;
    let iv = hex_decode(hexiv.trim()).ok_or("x509: malformed DEK-Info header")?;
    let (klen, blen) = match mode {
        "DES-CBC" => (8, 8),
        "DES-EDE3-CBC" => (24, 8),
        "AES-128-CBC" => (16, 16),
        "AES-192-CBC" => (24, 16),
        "AES-256-CBC" => (32, 16),
        _ => return Err("x509: unknown encryption mode".into()),
    };
    if iv.len() != blen {
        return Err("x509: incorrect IV size".into());
    }
    // deriveKey: MD5(prev || password || salt), salt = iv[:8]
    let mut key = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    while key.len() < klen {
        use md5::{Digest, Md5};
        let mut h = Md5::new();
        h.update(&prev);
        h.update(pass);
        h.update(&iv[..8]);
        prev = h.finalize().to_vec();
        key.extend_from_slice(&prev);
    }
    key.truncate(klen);
    let mut data = b.der.clone();
    if !data.len().is_multiple_of(blen) {
        return Err("x509: encrypted PEM data is not a multiple of the block size".into());
    }
    let r = match mode {
        "DES-CBC" => cbc::Decryptor::<des::Des>::new(key[..].into(), iv[..].into())
            .decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut data)
            .map(|_| ()),
        "DES-EDE3-CBC" => cbc::Decryptor::<des::TdesEde3>::new(key[..].into(), iv[..].into())
            .decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut data)
            .map(|_| ()),
        "AES-128-CBC" => cbc::Decryptor::<aes::Aes128>::new(key[..].into(), iv[..].into())
            .decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut data)
            .map(|_| ()),
        "AES-192-CBC" => cbc::Decryptor::<aes::Aes192>::new(key[..].into(), iv[..].into())
            .decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut data)
            .map(|_| ()),
        _ => cbc::Decryptor::<aes::Aes256>::new(key[..].into(), iv[..].into())
            .decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut data)
            .map(|_| ()),
    };
    r.map_err(|_| INCORRECT_PASSWORD.to_string())?;
    // PKCS#7 padding check, as Go does
    let pad = *data.last().ok_or(INCORRECT_PASSWORD)? as usize;
    if pad == 0 || pad > blen || pad > data.len() || data[data.len() - pad..].iter().any(|&x| x as usize != pad) {
        return Err(INCORRECT_PASSWORD.into());
    }
    data.truncate(data.len() - pad);
    Ok(data)
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn pem_encode(typ: &str, der: &[u8]) -> String {
    let b = base64::engine::general_purpose::STANDARD.encode(der);
    let mut s = format!("-----BEGIN {typ}-----\n");
    for c in b.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(c).unwrap());
        s.push('\n');
    }
    s.push_str(&format!("-----END {typ}-----\n"));
    s
}

// --- minimal DER for wrapping a SEC1 EC key into PKCS#8

fn der_len(n: usize, out: &mut Vec<u8>) {
    if n < 128 {
        out.push(n as u8);
    } else if n < 256 {
        out.extend_from_slice(&[0x81, n as u8]);
    } else {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    der_len(body.len(), &mut v);
    v.extend_from_slice(body);
    v
}

/// Read one TLV: (tag, header_len, body_len).
fn der_read(b: &[u8]) -> Option<(u8, usize, usize)> {
    let tag = *b.first()?;
    let l0 = *b.get(1)? as usize;
    if l0 < 128 {
        return Some((tag, 2, l0));
    }
    let n = l0 & 0x7f;
    if n == 0 || n > 3 || b.len() < 2 + n {
        return None;
    }
    let mut l = 0usize;
    for i in 0..n {
        l = (l << 8) | b[2 + i] as usize;
    }
    Some((tag, 2 + n, l))
}

fn sec1_to_pkcs8(sec1: &[u8]) -> Option<Vec<u8>> {
    let (t, h, l) = der_read(sec1)?;
    if t != 0x30 || sec1.len() < h + l {
        return None;
    }
    let mut p = &sec1[h..h + l];
    let mut curve = None;
    while !p.is_empty() {
        let (t, h, l) = der_read(p)?;
        if p.len() < h + l {
            return None;
        }
        if t == 0xa0 {
            curve = Some(p[h..h + l].to_vec());
        }
        p = &p[h + l..];
    }
    let curve = curve?;
    let mut alg = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
    alg.extend_from_slice(&curve);
    let mut body = der_tlv(0x02, &[0]);
    body.extend_from_slice(&der_tlv(0x30, &alg));
    body.extend_from_slice(&der_tlv(0x04, sec1));
    Some(der_tlv(0x30, &body))
}

fn openssh_encrypted(der: &[u8]) -> Option<bool> {
    let magic = b"openssh-key-v1\0";
    if !der.starts_with(magic) || der.len() < magic.len() + 4 {
        return None;
    }
    let p = &der[magic.len()..];
    let n = u32::from_be_bytes(p[..4].try_into().ok()?) as usize;
    let name = p.get(4..4 + n)?;
    Some(name != b"none")
}

fn russh_decode(pem: &str, pass: Option<&str>) -> Result<PrivateKey, String> {
    russh::keys::decode_secret_key(pem, pass).map_err(|e| format!("ssh: {e}"))
}

fn from_der(typ: &str, der: &[u8]) -> Result<PrivateKey, String> {
    match typ {
        "RSA PRIVATE KEY" => russh_decode(&pem_encode("RSA PRIVATE KEY", der), None),
        "PRIVATE KEY" => russh_decode(&pem_encode("PRIVATE KEY", der), None),
        "EC PRIVATE KEY" => {
            let p8 = sec1_to_pkcs8(der).ok_or("x509: failed to parse EC private key")?;
            russh_decode(&pem_encode("PRIVATE KEY", &p8), None)
        }
        "DSA PRIVATE KEY" => Err("ssh: DSA private keys are not supported".into()),
        other => Err(format!("ssh: unsupported key type {other:?}")),
    }
}

/// `ssh.ParsePrivateKey` / `ssh.ParsePrivateKeyWithPassphrase`.
pub fn parse_private_key(pem: &[u8], passphrase: &str) -> Result<PrivateKey, String> {
    let b = pem_decode(pem).ok_or("ssh: no key found")?;
    if passphrase.is_empty() {
        if encrypted_block(&b) {
            return Err("ssh: this private key is passphrase protected".into());
        }
        return match b.typ.as_str() {
            "OPENSSH PRIVATE KEY" => {
                if openssh_encrypted(&b.der) == Some(true) {
                    return Err("ssh: this private key is passphrase protected".into());
                }
                russh_decode(&pem_encode("OPENSSH PRIVATE KEY", &b.der), None)
            }
            t => from_der(t, &b.der),
        };
    }
    if b.typ == "OPENSSH PRIVATE KEY" {
        if openssh_encrypted(&b.der) == Some(false) {
            return Err("ssh: key is not password protected".into());
        }
        return russh_decode(&pem_encode("OPENSSH PRIVATE KEY", &b.der), Some(passphrase)).map_err(|e| {
            if e.contains("crypt") || e.contains("assword") || e.contains("Could not read") {
                INCORRECT_PASSWORD.to_string()
            } else {
                e
            }
        });
    }
    if !encrypted_block(&b) || b.header("DEK-Info").is_none() {
        return Err("ssh: not an encrypted key".into());
    }
    let der = decrypt_pem(&b, passphrase.as_bytes()).map_err(|e| {
        if e == INCORRECT_PASSWORD {
            e
        } else {
            format!("ssh: cannot decode encrypted private keys: {e}")
        }
    })?;
    match b.typ.as_str() {
        "RSA PRIVATE KEY" | "EC PRIVATE KEY" | "DSA PRIVATE KEY" => {
            from_der(&b.typ, &der).map_err(|_| INCORRECT_PASSWORD.to_string())
        }
        other => Err(format!("ssh: unsupported key type {other:?}")),
    }
}

// ------------------------------------------------------------ C.Path

/// mihomo `C.Path.HomeDir()` (miaospeed never calls SetHomeDir).
fn home_dir() -> String {
    let home = std::env::var("HOME").ok().filter(|h| !h.is_empty()).unwrap_or_else(|| {
        std::env::current_dir().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()
    });
    let mut dir = clean(&format!("{home}/.config/mihomo"));
    if std::fs::metadata(&dir).is_err() {
        if let Ok(x) = std::env::var("XDG_CONFIG_HOME") {
            dir = clean(&format!("{x}/mihomo"));
        }
    }
    dir
}

/// Go `filepath.Clean` for Unix paths.
pub fn clean(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let abs = p.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                if out.last().map(|l| *l != "..").unwrap_or(false) {
                    out.pop();
                } else if !abs {
                    out.push("..");
                }
            }
            c => out.push(c),
        }
    }
    let s = out.join("/");
    if abs {
        format!("/{s}")
    } else if s.is_empty() {
        ".".into()
    } else {
        s
    }
}

fn go_parse_bool(s: &str) -> bool {
    matches!(s, "1" | "t" | "T" | "TRUE" | "true" | "True")
}

/// `filepath.Rel(base, path)` followed by `filepath.IsLocal`.
fn is_within(base: &str, path: &str) -> bool {
    let (b, p) = (clean(base), clean(path));
    if b.starts_with('/') != p.starts_with('/') {
        return false;
    }
    if b == p {
        return true;
    }
    let bc: Vec<&str> = b.split('/').filter(|c| !c.is_empty() && *c != ".").collect();
    let pc: Vec<&str> = p.split('/').filter(|c| !c.is_empty() && *c != ".").collect();
    pc.len() > bc.len() && pc[..bc.len()] == bc[..]
}

/// Resolve and read a `private-key` path the way mihomo does.
pub fn read_key_file(path: &str) -> Result<String, String> {
    let home = home_dir();
    let resolved = if path.starts_with('/') { path.to_string() } else { clean(&format!("{home}/{path}")) };
    let allow = std::env::var("SKIP_SAFE_PATH_CHECK").map(|v| go_parse_bool(&v)).unwrap_or(false);
    let mut safe = vec![home.clone()];
    if let Ok(list) = std::env::var("SAFE_PATHS") {
        for s in list.split(':') {
            let s = s.trim();
            if !s.is_empty() {
                safe.push(s.to_string());
            }
        }
    }
    if !allow && !safe.iter().any(|s| is_within(s, &resolved)) {
        return Err(format!(
            "path is not subpath of home directory or SAFE_PATHS: {resolved} \n allowed paths: [{}]",
            safe.join(" ")
        ));
    }
    std::fs::read(&resolved).map(|b| String::from_utf8_lossy(&b).into_owned()).map_err(|e| {
        let what = match e.kind() {
            std::io::ErrorKind::NotFound => "no such file or directory".to_string(),
            std::io::ErrorKind::PermissionDenied => "permission denied".to_string(),
            _ => e.to_string(),
        };
        format!("open {resolved}: {what}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_paths() {
        assert_eq!(clean("/a/b/../c/./d/"), "/a/c/d");
        assert_eq!(clean("a/../../b"), "../b");
        assert_eq!(clean("/.."), "/");
        assert!(is_within("/home/x/.config/mihomo", "/home/x/.config/mihomo/id_ed25519"));
        assert!(!is_within("/home/x/.config/mihomo", "/home/x/.config/mihomo2/k"));
        assert!(!is_within("/home/x/.config/mihomo", "/etc/passwd"));
    }

    #[test]
    fn key_errors() {
        assert_eq!(parse_private_key(b"nope", "").unwrap_err(), "ssh: no key found");
        let enc = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        assert_eq!(parse_private_key(enc.as_bytes(), "").unwrap_err(), "ssh: this private key is passphrase protected");
        let plain = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        assert_eq!(parse_private_key(plain.as_bytes(), "x").unwrap_err(), "ssh: not an encrypted key");
        let unk = "-----BEGIN FOO PRIVATE KEY-----\nAAAA\n-----END FOO PRIVATE KEY-----\n";
        assert_eq!(parse_private_key(unk.as_bytes(), "").unwrap_err(), "ssh: unsupported key type \"FOO PRIVATE KEY\"");
    }
}
