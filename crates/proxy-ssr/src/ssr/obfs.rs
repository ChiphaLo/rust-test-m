//! SSR obfuscation layers, client side (mihomo `transport/ssr/obfs`).
//!
//! Each `write` call corresponds to one Go `Write` on the obfs conn (the
//! cipher layer above writes the IV once, then the ciphertext in chunks of
//! at most 2048 bytes, exactly like `shadowstream.Writer`), so record and
//! header boundaries on the wire match mihomo's.

use std::io;

use super::tools::{append_rand, crc32, hmac_sha1, intn, now_unix, rand_bytes};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObfsKind {
    Plain,
    Http { post: bool },
    RandomHead,
    Tls12,
}

/// `obfs.PickObfs`: kind and overhead.
pub fn pick(name: &str) -> Result<(ObfsKind, usize), String> {
    Ok(match name {
        "plain" => (ObfsKind::Plain, 0),
        "http_simple" => (ObfsKind::Http { post: false }, 0),
        "http_post" => (ObfsKind::Http { post: true }, 0),
        "random_head" => (ObfsKind::RandomHead, 0),
        "tls1.2_ticket_auth" | "tls1.2_ticket_fastauth" => (ObfsKind::Tls12, 5),
        _ => return Err(format!("Obfs {name} not supported")),
    })
}

/// `obfs.Base` plus the per-outbound tls1.2 client id.
#[derive(Clone, Debug)]
pub struct ObfsCfg {
    pub kind: ObfsKind,
    pub host: String,
    pub port: u16,
    pub key: Vec<u8>,
    pub iv_size: usize,
    pub param: String,
    pub client_id: [u8; 32],
}

impl ObfsCfg {
    pub fn new(kind: ObfsKind, host: &str, port: u16, key: Vec<u8>, iv_size: usize, param: &str) -> ObfsCfg {
        ObfsCfg {
            kind,
            host: host.to_string(),
            port,
            key,
            iv_size,
            param: param.to_string(),
            client_id: rand_bytes::<32>(),
        }
    }

    fn tls_hmac(&self, data: &[u8]) -> [u8; 10] {
        let mut key = Vec::with_capacity(self.key.len() + 32);
        key.extend_from_slice(&self.key);
        key.extend_from_slice(&self.client_id);
        let h = hmac_sha1(&key, data);
        let mut o = [0u8; 10];
        o.copy_from_slice(&h[..10]);
        o
    }
}

const RELAY_BUFFER: usize = 32 * 1024;

pub enum ObfsConn {
    Plain,
    Http { sent: bool, recv: bool, acc: Vec<u8> },
    RandomHead { sent: bool, raw_sent: bool, raw_recv: bool, buf: Vec<u8> },
    Tls { status: u8, send_buf: Vec<u8>, under: Vec<u8>, hs: Vec<u8> },
}

impl ObfsConn {
    pub fn new(cfg: &ObfsCfg) -> ObfsConn {
        match cfg.kind {
            ObfsKind::Plain => ObfsConn::Plain,
            ObfsKind::Http { .. } => ObfsConn::Http { sent: false, recv: false, acc: Vec::new() },
            ObfsKind::RandomHead => ObfsConn::RandomHead { sent: false, raw_sent: false, raw_recv: false, buf: Vec::new() },
            ObfsKind::Tls12 => ObfsConn::Tls { status: 0, send_buf: Vec::new(), under: Vec::new(), hs: Vec::new() },
        }
    }

    /// Writes go to the wire unchanged.
    pub fn write_passthrough(&self) -> bool {
        match self {
            ObfsConn::Plain => true,
            ObfsConn::Http { sent, .. } => *sent,
            ObfsConn::RandomHead { raw_sent, .. } => *raw_sent,
            ObfsConn::Tls { .. } => false,
        }
    }

    /// Reads come from the wire unchanged.
    pub fn read_passthrough(&self) -> bool {
        match self {
            ObfsConn::Plain => true,
            ObfsConn::Http { recv, acc, .. } => *recv && acc.is_empty(),
            ObfsConn::RandomHead { raw_recv, .. } => *raw_recv,
            ObfsConn::Tls { .. } => false,
        }
    }

    /// Bytes accepted from above but held until the server answers.
    pub fn holding(&self) -> usize {
        match self {
            ObfsConn::RandomHead { raw_sent: false, buf, .. } => buf.len(),
            ObfsConn::Tls { status, send_buf, .. } if *status != 8 => send_buf.len(),
            _ => 0,
        }
    }

    /// One Go `Write(b)`; wire bytes are appended to `out`.
    pub fn write(&mut self, cfg: &ObfsCfg, b: &[u8], out: &mut Vec<u8>) {
        match self {
            ObfsConn::Plain => out.extend_from_slice(b),
            ObfsConn::Http { sent, .. } => {
                if *sent {
                    out.extend_from_slice(b);
                    return;
                }
                let post = matches!(cfg.kind, ObfsKind::Http { post: true });
                http_header(cfg, post, b, out);
                *sent = true;
            }
            ObfsConn::RandomHead { sent, raw_sent, raw_recv, buf } => {
                if *raw_sent {
                    out.extend_from_slice(b);
                    return;
                }
                buf.extend_from_slice(b);
                if !*sent {
                    *sent = true;
                    let n = intn(96) + 4;
                    let start = out.len();
                    append_rand(out, n);
                    let c = 0xffff_ffffu32.wrapping_sub(crc32(&out[start..]));
                    out.extend_from_slice(&c.to_le_bytes());
                    return;
                }
                if *raw_recv {
                    out.extend_from_slice(buf);
                    buf.clear();
                    buf.shrink_to_fit();
                    *raw_sent = true;
                }
            }
            ObfsConn::Tls { status, send_buf, .. } => {
                if *status == 8 {
                    let mut b = b;
                    while b.len() > 2048 {
                        let size = (intn(4096) + 100).min(b.len());
                        pack_record(out, &b[..size]);
                        b = &b[size..];
                    }
                    if !b.is_empty() {
                        pack_record(out, b);
                    }
                    return;
                }
                if !b.is_empty() {
                    pack_record(send_buf, b);
                }
                if *status == 0 {
                    *status = 1;
                    client_hello(cfg, out);
                } else if *status == 1 && b.is_empty() {
                    let start = out.len();
                    out.extend_from_slice(&[0x14, 3, 3, 0, 1, 1, 0x16, 3, 3, 0, 0x20]);
                    append_rand(out, 22);
                    let h = cfg.tls_hmac(&out[start..]);
                    out.extend_from_slice(&h);
                    out.append(send_buf);
                    send_buf.shrink_to_fit();
                    *status = 8;
                }
            }
        }
    }

    /// Process bytes read from the wire. Decoded bytes are appended to `dec`;
    /// bytes the obfs must send back (handshake replies) go to `out`.
    pub fn read(&mut self, cfg: &ObfsCfg, input: &[u8], dec: &mut Vec<u8>, out: &mut Vec<u8>) -> io::Result<()> {
        match self {
            ObfsConn::Plain => {
                dec.extend_from_slice(input);
                Ok(())
            }
            ObfsConn::Http { recv, acc, .. } => {
                if *recv {
                    dec.extend_from_slice(input);
                    return Ok(());
                }
                acc.extend_from_slice(input);
                match find(acc, b"\r\n\r\n") {
                    Some(pos) => {
                        *recv = true;
                        dec.extend_from_slice(&acc[pos + 4..]);
                        *acc = Vec::new();
                        Ok(())
                    }
                    None if acc.len() >= RELAY_BUFFER => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF")),
                    None => Ok(()),
                }
            }
            ObfsConn::RandomHead { raw_recv, .. } => {
                if *raw_recv {
                    dec.extend_from_slice(input);
                    return Ok(());
                }
                // The server's random head is read once and dropped; then the
                // held client data is flushed (Go: `c.Write(nil)`).
                *raw_recv = true;
                self.write(cfg, &[], out);
                Ok(())
            }
            ObfsConn::Tls { status, under, hs, .. } => {
                if *status == 8 {
                    return decode_records(under, input, dec);
                }
                hs.extend_from_slice(input);
                let Some(end) = handshake_end(hs) else {
                    if hs.len() >= RELAY_BUFFER {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "tls1.2_ticket_auth too short data"));
                    }
                    return Ok(());
                };
                let n = end;
                if n < 11 + 32 + 1 + 32 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "tls1.2_ticket_auth too short data"));
                }
                let ok1 = hs[33..43] == cfg.tls_hmac(&hs[11..33]);
                let ok2 = hs[n - 10..n] == cfg.tls_hmac(&hs[..n - 10]);
                if !ok1 || !ok2 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "tls1.2_ticket_auth hmac verifying failed"));
                }
                let rest = hs.split_off(n);
                *hs = Vec::new();
                self.write(cfg, &[], out);
                if let ObfsConn::Tls { under, .. } = self {
                    if !rest.is_empty() {
                        return decode_records(under, &rest, dec);
                    }
                }
                Ok(())
            }
        }
    }

    pub fn awaiting_server(&self) -> bool {
        match self {
            ObfsConn::RandomHead { raw_recv, .. } => !*raw_recv,
            ObfsConn::Tls { status, .. } => *status != 8,
            _ => false,
        }
    }
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

fn pack_record(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&[0x17, 3, 3]);
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);
}

/// mihomo reads the server's whole handshake in one Read; this finds where
/// it ends (the record after ChangeCipherSpec) so a split read also works.
fn handshake_end(b: &[u8]) -> Option<usize> {
    let mut pos = 0;
    let mut seen_ccs = false;
    while pos + 5 <= b.len() {
        let typ = b[pos];
        let len = u16::from_be_bytes([b[pos + 3], b[pos + 4]]) as usize;
        if pos + 5 + len > b.len() {
            return None;
        }
        pos += 5 + len;
        if seen_ccs {
            return Some(pos);
        }
        if typ == 0x14 {
            seen_ccs = true;
        }
    }
    None
}

fn decode_records(under: &mut Vec<u8>, input: &[u8], dec: &mut Vec<u8>) -> io::Result<()> {
    // fast path: nothing buffered, consume whole records straight from input
    let mut src: &[u8] = input;
    let owned;
    if !under.is_empty() {
        under.extend_from_slice(input);
        owned = std::mem::take(under);
        src = &owned;
    }
    let mut pos = 0;
    while src.len() - pos > 5 {
        if src[pos..pos + 3] != [0x17, 3, 3] {
            under.clear();
            return Err(io::Error::new(io::ErrorKind::InvalidData, "tls1.2_ticket_auth incorrect magic number"));
        }
        let size = u16::from_be_bytes([src[pos + 3], src[pos + 4]]) as usize;
        if src.len() - pos < 5 + size {
            break;
        }
        dec.extend_from_slice(&src[pos + 5..pos + 5 + size]);
        pos += 5 + size;
    }
    under.clear();
    under.extend_from_slice(&src[pos..]);
    Ok(())
}

fn http_header(cfg: &ObfsCfg, post: bool, b: &[u8], out: &mut Vec<u8>) {
    let head_length = cfg.iv_size as isize + 30;
    let blen = b.len() as isize;
    let mut hdl = b.len();
    if blen - head_length > 64 {
        hdl = (head_length as usize) + intn(65);
    }
    let (head, rest) = b.split_at(hdl);

    let mut body = String::new();
    let mut host = cfg.host.clone();
    if !cfg.param.is_empty() {
        if let Some(pos) = cfg.param.find('#') {
            body = cfg.param[pos + 1..].replace('\n', "\r\n").replace("\\n", "\r\n");
            host = cfg.param[..pos].to_string();
        } else {
            host = cfg.param.clone();
        }
    }
    let hosts: Vec<&str> = host.split(',').collect();
    let host = hosts[intn(hosts.len())];

    out.reserve(512 + head.len() * 3 + rest.len());
    out.extend_from_slice(if post { b"POST /" } else { b"GET /" });
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &x in head {
        out.extend_from_slice(&[b'%', HEX[(x >> 4) as usize], HEX[(x & 15) as usize]]);
    }
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(host.as_bytes());
    if cfg.port != 80 {
        out.push(b':');
        out.extend_from_slice(cfg.port.to_string().as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    if !body.is_empty() {
        out.extend_from_slice(body.as_bytes());
        out.extend_from_slice(b"\r\n\r\n");
    } else {
        out.extend_from_slice(b"User-Agent: ");
        out.extend_from_slice(USER_AGENTS[intn(USER_AGENTS.len())].as_bytes());
        out.extend_from_slice(b"\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Encoding: gzip, deflate\r\n");
        if post {
            out.extend_from_slice(b"Content-Type: multipart/form-data; boundary=");
            const SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
            for _ in 0..32 {
                out.push(SET[intn(62)]);
            }
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"DNT: 1\r\nConnection: keep-alive\r\n\r\n");
    }
    out.extend_from_slice(rest);
}

fn tls_host(cfg: &ObfsCfg) -> String {
    let mut host = if cfg.param.is_empty() { cfg.host.clone() } else { cfg.param.clone() };
    if let Some(&last) = host.as_bytes().last() {
        if last.is_ascii_digit() {
            host.clear();
        }
    }
    let hosts: Vec<&str> = host.split(',').collect();
    hosts[intn(hosts.len())].to_string()
}

fn client_hello(cfg: &ObfsCfg, out: &mut Vec<u8>) {
    let mut data: Vec<u8> = Vec::with_capacity(512);
    data.extend_from_slice(&[3, 3]);
    // packAuthData
    data.extend_from_slice(&now_unix().to_be_bytes());
    append_rand(&mut data, 18);
    let h = cfg.tls_hmac(&data[data.len() - 22..]);
    data.extend_from_slice(&h);
    data.push(0x20);
    data.extend_from_slice(&cfg.client_id);
    data.extend_from_slice(&[
        0x00, 0x1c, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0x14, 0xcc, 0x13, 0xc0, 0x0a, 0xc0, 0x14,
        0xc0, 0x09, 0xc0, 0x13, 0x00, 0x9c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0x0a,
    ]);
    data.extend_from_slice(&[0x1, 0x0]);

    let mut ext: Vec<u8> = Vec::with_capacity(512);
    let host = tls_host(cfg);
    ext.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);
    // packSNIData
    let l = host.len() as u16;
    ext.extend_from_slice(&[0, 0]);
    ext.extend_from_slice(&l.wrapping_add(5).to_be_bytes());
    ext.extend_from_slice(&l.wrapping_add(3).to_be_bytes());
    ext.push(0);
    ext.extend_from_slice(&l.to_be_bytes());
    ext.extend_from_slice(host.as_bytes());
    ext.extend_from_slice(&[0, 0x17, 0, 0]);
    // packTicketBuf
    let tl = 16 * (intn(17) + 8);
    ext.extend_from_slice(&[0, 0x23]);
    ext.extend_from_slice(&(tl as u16).to_be_bytes());
    append_rand(&mut ext, tl);
    ext.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x16, 0x00, 0x14, 0x06, 0x01, 0x06, 0x03, 0x05, 0x01, 0x05, 0x03, 0x04, 0x01, 0x04, 0x03,
        0x03, 0x01, 0x03, 0x03, 0x02, 0x01, 0x02, 0x03,
    ]);
    ext.extend_from_slice(&[0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00]);
    ext.extend_from_slice(&[0x00, 0x12, 0x00, 0x00]);
    ext.extend_from_slice(&[0x75, 0x50, 0x00, 0x00]);
    ext.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    ext.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x18]);

    data.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    data.extend_from_slice(&ext);

    out.extend_from_slice(&[0x16, 3, 1]);
    out.extend_from_slice(&((data.len() + 4) as u16).to_be_bytes());
    out.extend_from_slice(&[1, 0]);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(&data);
}

pub(crate) const USER_AGENTS: &[&str] = &include!("user_agents.in");
