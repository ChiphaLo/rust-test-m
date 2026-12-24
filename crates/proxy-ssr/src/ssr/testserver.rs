//! The server role of the SSR codecs. There is no SSR server in mihomo, so
//! the interop tests validate this server against mihomo's own SSR client
//! and then use it against ours. It checks every MAC and checksum the
//! client sends, so a client that deviates from mihomo's format fails.
#![allow(clippy::large_enum_variant)]
//!
//! Formats follow the ShadowsocksR server (python `obfsplugin` /
//! `auth_*` server sides), as answered to mihomo's client.

use std::io;
use std::sync::Arc;

use aes::cipher::{BlockDecrypt, KeyInit};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::cipher::{self as sc, CipherSpec, Picked, Stream};
use super::obfs::{self as so, ObfsKind};
use super::protocol::{self as sp, shared, ProtoCfg, ProtoConn, ProtoKind};
use super::tools::*;
use proxy_core::Address;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub cipher: String,
    pub password: String,
    pub obfs: String,
    pub protocol: String,
    /// known users for auth_aes128 / auth_chain ("uid:pass")
    pub users: Vec<(u32, String)>,
}

pub struct Server {
    cipher: Option<CipherSpec>,
    key: Vec<u8>,
    obfs: ObfsKind,
    proto: ProtoKind,
    users: Vec<(u32, String)>,
}

impl Server {
    pub fn new(c: &ServerConfig) -> io::Result<Arc<Server>> {
        let name = if c.cipher == "none" { "dummy" } else { c.cipher.as_str() };
        let (cipher, key) = match sc::pick(name, &c.password) {
            Ok(Picked::Dummy { key }) => (None, key),
            Ok(Picked::Stream(s)) => {
                let k = s.key.clone();
                (Some(s), k)
            }
            Err(_) => return Err(bad("cipher")),
        };
        let (obfs, _) = so::pick(&c.obfs).map_err(bad)?;
        let (proto, _) = sp::pick(&c.protocol).map_err(bad)?;
        Ok(Arc::new(Server { cipher, key, obfs, proto, users: c.users.clone() }))
    }

    fn user_key(&self, uid: [u8; 4]) -> Vec<u8> {
        let id = u32::from_le_bytes(uid);
        for (u, p) in &self.users {
            if *u == id {
                return match self.proto {
                    ProtoKind::AuthAes128 { sha1: true } => sha1_sum(p.as_bytes()),
                    ProtoKind::AuthAes128 { sha1: false } => md5_sum(p.as_bytes()),
                    _ => p.as_bytes().to_vec(),
                };
            }
        }
        self.key.clone()
    }

    fn tls_hmac(&self, client_id: &[u8], data: &[u8]) -> [u8; 10] {
        let mut k = self.key.clone();
        k.extend_from_slice(client_id);
        let h = hmac_sha1(&k, data);
        h[..10].try_into().unwrap()
    }

    /// Accept one connection: obfs handshake, cipher, protocol auth and the
    /// target address. Returns the reader, the writer and the target.
    pub async fn accept<S>(self: &Arc<Self>, io: S) -> io::Result<(ServerReader<S>, ServerWriter<S>, Address)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut r, mut w) = tokio::io::split(io);
        // ---- obfs
        let mut pre: Vec<u8> = Vec::new();
        let mut obfs_rd = ObfsRead::Raw;
        let mut http_pending = false;
        match self.obfs {
            ObfsKind::Plain => {}
            ObfsKind::Http { .. } => {
                let mut acc = Vec::new();
                let pos = loop {
                    read_more(&mut r, &mut acc).await?;
                    if let Some(p) = acc.windows(4).position(|x| x == b"\r\n\r\n") {
                        break p;
                    }
                    if acc.len() > 65536 {
                        return Err(bad("http header too long"));
                    }
                };
                let line_end = acc.windows(2).position(|x| x == b"\r\n").unwrap();
                let line = std::str::from_utf8(&acc[..line_end]).map_err(|_| bad("request line"))?;
                let path = line
                    .strip_prefix("GET /")
                    .or_else(|| line.strip_prefix("POST /"))
                    .ok_or_else(|| bad(format!("bad request line {line}")))?;
                let path = path.strip_suffix(" HTTP/1.1").ok_or_else(|| bad("bad request line"))?;
                let pb = path.as_bytes();
                if pb.len() % 3 != 0 {
                    return Err(bad("bad url data"));
                }
                for c in pb.chunks(3) {
                    if c[0] != b'%' {
                        return Err(bad("bad url data"));
                    }
                    let h = std::str::from_utf8(&c[1..]).map_err(|_| bad("hex"))?;
                    pre.push(u8::from_str_radix(h, 16).map_err(|_| bad("hex"))?);
                }
                pre.extend_from_slice(&acc[pos + 4..]);
                http_pending = true;
            }
            ObfsKind::RandomHead => {
                let mut acc = Vec::new();
                loop {
                    read_more(&mut r, &mut acc).await?;
                    if acc.len() >= 8 && crc32(&acc) == 0xffff_ffff {
                        break;
                    }
                    if acc.len() > 104 {
                        return Err(bad("random_head crc"));
                    }
                }
                let mut resp = Vec::new();
                append_rand(&mut resp, intn(88) + 8);
                let c = 0xffff_ffffu32.wrapping_sub(crc32(&resp));
                resp.extend_from_slice(&c.to_le_bytes());
                w.write_all(&resp).await?;
            }
            ObfsKind::Tls12 => {
                let mut acc = Vec::new();
                while acc.len() < 5 || acc.len() < 5 + u16::from_be_bytes([acc[3], acc[4]]) as usize {
                    read_more(&mut r, &mut acc).await?;
                }
                if acc[..3] != [0x16, 3, 1] || acc[5] != 1 {
                    return Err(bad("not a client hello"));
                }
                let hello_len = 5 + u16::from_be_bytes([acc[3], acc[4]]) as usize;
                if acc[43] != 0x20 {
                    return Err(bad("session id length"));
                }
                let client_id = acc[44..76].to_vec();
                if acc[33..43] != self.tls_hmac(&client_id, &acc[11..33]) {
                    return Err(bad("client hello hmac"));
                }
                acc.drain(..hello_len);
                // server hello [+ ticket] + ccs + finished
                let mut d = vec![3u8, 3];
                d.extend_from_slice(&now_unix().to_be_bytes());
                append_rand(&mut d, 18);
                let h = self.tls_hmac(&client_id, &d[2..24]);
                d.extend_from_slice(&h);
                d.push(0x20);
                d.extend_from_slice(&client_id);
                d.extend_from_slice(&[0xc0, 0x2f, 0x00, 0x00, 0x05, 0xff, 0x01, 0x00, 0x01, 0x00]);
                let mut hs = vec![2u8, 0];
                hs.extend_from_slice(&(d.len() as u16).to_be_bytes());
                hs.extend_from_slice(&d);
                let mut out = vec![0x16u8, 3, 3];
                out.extend_from_slice(&(hs.len() as u16).to_be_bytes());
                out.extend_from_slice(&hs);
                if intn(2) == 0 {
                    let mut t = Vec::new();
                    append_rand(&mut t, intn(164) * 2 + 64);
                    out.extend_from_slice(&[0x16, 3, 3]);
                    out.extend_from_slice(&((t.len() + 4) as u16).to_be_bytes());
                    out.extend_from_slice(&[0x04, 0x00]);
                    out.extend_from_slice(&(t.len() as u16).to_be_bytes());
                    out.extend_from_slice(&t);
                }
                out.extend_from_slice(&[0x14, 3, 3, 0, 1, 1]);
                let fl = if intn(2) == 0 { 32 } else { 40 };
                out.extend_from_slice(&[0x16, 3, 3]);
                out.extend_from_slice(&(fl as u16).to_be_bytes());
                append_rand(&mut out, fl - 10);
                let h = self.tls_hmac(&client_id, &out);
                out.extend_from_slice(&h);
                w.write_all(&out).await?;
                // client ccs + finished
                while acc.len() < 6 + 5 + 32 {
                    read_more(&mut r, &mut acc).await?;
                }
                if acc[..11] != [0x14, 3, 3, 0, 1, 1, 0x16, 3, 3, 0, 0x20] {
                    return Err(bad("client finished"));
                }
                if acc[33..43] != self.tls_hmac(&client_id, &acc[..33]) {
                    return Err(bad("client finished hmac"));
                }
                acc.drain(..43);
                obfs_rd = ObfsRead::Tls { under: acc };
            }
        }
        let mut reader = ServerReader {
            io: r,
            obfs: obfs_rd,
            cipher: self.cipher.clone(),
            dec: None,
            iv: Vec::new(),
            proto: ServerProtoRead::Pending,
            srv: self.clone(),
            plain: Vec::new(),
            under: Vec::new(),
        };
        // feed what the obfs handshake left over
        let mut first = pre;
        if let ObfsRead::Tls { under } = &mut reader.obfs {
            let u = std::mem::take(under);
            decode_records(under, &u, &mut first)?;
        }
        reader.feed_deobfuscated(&mut first)?;
        // read until the protocol header and the socks address are complete
        let addr = loop {
            if let Some((a, n)) = reader.try_addr() {
                reader.plain.drain(..n);
                break a;
            }
            if reader.fill().await? == 0 {
                return Err(bad("eof before address"));
            }
        };
        let (client_iv, wproto) = match &reader.proto {
            ServerProtoRead::Ready { write, .. } => (reader.iv.clone(), write.clone()),
            ServerProtoRead::Pending => return Err(bad("no protocol header")),
        };
        let _ = client_iv;
        let writer = ServerWriter {
            io: w,
            obfs: match self.obfs {
                ObfsKind::Http { .. } => ObfsWrite::Http { pending: http_pending },
                ObfsKind::Tls12 => ObfsWrite::Tls,
                _ => ObfsWrite::Raw,
            },
            enc: None,
            iv_sent: false,
            cipher: self.cipher.clone(),
            proto: wproto,
            srv: self.clone(),
            buf: Vec::new(),
        };
        Ok((reader, writer, addr))
    }

    // ------------------------------------------------------------------ UDP

    /// Open a client packet: returns the user key used and the plaintext
    /// (socks address + payload).
    pub fn open_packet(&self, pkt: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let mut b = pkt.to_vec();
        if let Some(c) = &self.cipher {
            if b.len() < c.iv_size() {
                return Err(bad("short"));
            }
            let iv = b[..c.iv_size()].to_vec();
            b.drain(..c.iv_size());
            c.decrypter(&iv).apply(&mut b)?;
        }
        match self.proto {
            ProtoKind::Origin | ProtoKind::AuthSha1V4 => Ok((self.key.clone(), b)),
            ProtoKind::AuthAes128 { .. } => {
                if b.len() < 8 {
                    return Err(bad("short"));
                }
                let n = b.len();
                let uid: [u8; 4] = b[n - 8..n - 4].try_into().unwrap();
                let uk = self.user_key(uid);
                let cfg = ProtoCfg::with_user(self.proto, self.key.clone(), 0, uid, uk.clone());
                if cfg.hmac_trunc(&uk, &b[..n - 4])[..4] != b[n - 4..] {
                    return Err(bad("udp aes128 hmac"));
                }
                b.truncate(n - 8);
                Ok((uk, b))
            }
            ProtoKind::AuthChain { .. } => {
                let n = b.len();
                if n < 9 {
                    return Err(bad("short"));
                }
                let md5 = hmac_md5(&self.key, &b[n - 8..n - 5]);
                let uid = u32::from_le_bytes(b[n - 5..n - 1].try_into().unwrap()) ^ u32::from_le_bytes(md5[..4].try_into().unwrap());
                let uk = self.user_key(uid.to_le_bytes());
                if hmac_md5(&uk, &b[..n - 1])[0] != b[n - 1] {
                    return Err(bad("udp chain hmac"));
                }
                let mut x = XorShift128Plus::default();
                x.init_from_bin(&md5);
                let rl = (x.next() % 127) as usize;
                let w = n.checked_sub(8 + rl).ok_or_else(|| bad("short"))?;
                let key = kdf(format!("{}{}", b64(&uk), b64(&md5)).as_bytes(), 16);
                b.truncate(w);
                Rc4::new(&key).apply(&mut b);
                Ok((uk, b))
            }
        }
    }

    pub fn seal_packet(&self, user_key: &[u8], plain: &[u8]) -> io::Result<Vec<u8>> {
        let mut b = plain.to_vec();
        match self.proto {
            ProtoKind::Origin | ProtoKind::AuthSha1V4 => {}
            ProtoKind::AuthAes128 { .. } => {
                let cfg = ProtoCfg::with_user(self.proto, self.key.clone(), 0, [0; 4], user_key.to_vec());
                let h = cfg.hmac_trunc(&self.key, &b);
                b.extend_from_slice(&h[..4]);
            }
            ProtoKind::AuthChain { .. } => {
                let auth: [u8; 7] = rand_bytes();
                let md5 = hmac_md5(&self.key, &auth);
                let mut x = XorShift128Plus::default();
                x.init_from_bin(&md5);
                let rl = (x.next() % 127) as usize;
                let key = kdf(format!("{}{}", b64(user_key), b64(&md5)).as_bytes(), 16);
                Rc4::new(&key).apply(&mut b);
                append_rand(&mut b, rl);
                b.extend_from_slice(&auth);
                let h = hmac_md5(user_key, &b);
                b.push(h[0]);
            }
        }
        match &self.cipher {
            None => Ok(b),
            Some(c) => {
                let mut out = Vec::new();
                append_rand(&mut out, c.iv_size());
                c.encrypter(&out).apply(&mut b)?;
                out.extend_from_slice(&b);
                Ok(out)
            }
        }
    }
}

async fn read_more<R: AsyncRead + Unpin>(r: &mut R, acc: &mut Vec<u8>) -> io::Result<()> {
    let mut b = [0u8; 16384];
    let n = r.read(&mut b).await?;
    if n == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    acc.extend_from_slice(&b[..n]);
    Ok(())
}

fn decode_records(under: &mut Vec<u8>, input: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
    under.extend_from_slice(input);
    let mut pos = 0;
    while under.len() - pos >= 5 {
        if under[pos..pos + 3] != [0x17, 3, 3] {
            return Err(bad("tls record magic"));
        }
        let size = u16::from_be_bytes([under[pos + 3], under[pos + 4]]) as usize;
        if under.len() - pos < 5 + size {
            break;
        }
        out.extend_from_slice(&under[pos + 5..pos + 5 + size]);
        pos += 5 + size;
    }
    under.drain(..pos);
    Ok(())
}

enum ObfsRead {
    Raw,
    Tls { under: Vec<u8> },
}

enum ObfsWrite {
    Raw,
    Http { pending: bool },
    Tls,
}

/// Protocol state the server's writer needs, learnt from the client's auth.
#[derive(Clone)]
enum WriteProto {
    Origin,
    Sha1V4,
    Aes { cfg: Arc<ProtoCfg>, pack_id: u32 },
    Chain { cfg: Arc<ProtoCfg>, last_hash: [u8; 16], rnd: XorShift128Plus, rc4: Rc4, pack_id: u32 },
}

enum ServerProtoRead {
    Pending,
    Ready { state: ReadProto, write: WriteProto },
}

enum ReadProto {
    Origin,
    Sha1V4,
    Aes { cfg: Arc<ProtoCfg>, recv_id: u32 },
    Chain { cfg: Arc<ProtoCfg>, last_hash: [u8; 16], rnd: XorShift128Plus, rc4: Rc4, recv_id: u32 },
}

pub struct ServerReader<S> {
    io: tokio::io::ReadHalf<S>,
    obfs: ObfsRead,
    cipher: Option<CipherSpec>,
    dec: Option<Stream>,
    iv: Vec<u8>,
    proto: ServerProtoRead,
    srv: Arc<Server>,
    plain: Vec<u8>,
    /// undecoded protocol bytes
    under: Vec<u8>,
}

impl<S: AsyncRead + Unpin> ServerReader<S> {
    /// Read once from the socket; returns bytes of new plaintext (0 at EOF).
    pub async fn fill(&mut self) -> io::Result<usize> {
        let mut b = vec![0u8; 65536];
        let n = self.io.read(&mut b).await?;
        if n == 0 {
            return Ok(0);
        }
        let before = self.plain.len();
        let mut d = Vec::new();
        match &mut self.obfs {
            ObfsRead::Raw => d.extend_from_slice(&b[..n]),
            ObfsRead::Tls { under } => decode_records(under, &b[..n], &mut d)?,
        }
        self.feed_deobfuscated(&mut d)?;
        Ok((self.plain.len() - before).max(1))
    }

    /// Read decoded payload into `out`; Ok(0) at EOF.
    pub async fn read(&mut self, out: &mut Vec<u8>) -> io::Result<usize> {
        while self.plain.is_empty() {
            if self.fill().await? == 0 {
                return Ok(0);
            }
        }
        let n = self.plain.len();
        out.append(&mut self.plain);
        Ok(n)
    }

    fn feed_deobfuscated(&mut self, d: &mut Vec<u8>) -> io::Result<()> {
        let mut data: &mut [u8] = &mut d[..];
        if let Some(c) = &self.cipher {
            if self.dec.is_none() {
                let need = c.iv_size() - self.iv.len();
                let t = need.min(data.len());
                self.iv.extend_from_slice(&data[..t]);
                data = &mut data[t..];
                if self.iv.len() == c.iv_size() {
                    self.dec = Some(c.decrypter(&self.iv));
                }
            }
            if let Some(dec) = &mut self.dec {
                dec.apply(data)?;
            }
        }
        let data = data.to_vec();
        self.under.extend_from_slice(&data);
        self.decode_frames()
    }

    fn try_addr(&self) -> Option<(Address, usize)> {
        if matches!(self.proto, ServerProtoRead::Pending) {
            return None;
        }
        // need the whole address
        let p = &self.plain;
        if p.is_empty() {
            return None;
        }
        let need = match p[0] {
            1 => 7,
            4 => 19,
            3 if p.len() >= 2 => 4 + p[1] as usize,
            _ => return None,
        };
        if p.len() < need {
            return None;
        }
        Address::read_socks(p).ok()
    }

    fn decode_frames(&mut self) -> io::Result<()> {
        loop {
            let progressed = match &mut self.proto {
                ServerProtoRead::Pending => self.decode_auth()?,
                ServerProtoRead::Ready { state, .. } => {
                    let srv = &*self.srv;
                    let (used, more) = decode_one(srv, state, &self.under, &mut self.plain)?;
                    self.under.drain(..used);
                    more
                }
            };
            if !progressed {
                return Ok(());
            }
        }
    }

    fn decode_auth(&mut self) -> io::Result<bool> {
        let srv = self.srv.clone();
        let u = &self.under;
        let iv = self.iv.clone();
        let (used, state, write) = match srv.proto {
            ProtoKind::Origin => (0, ReadProto::Origin, WriteProto::Origin),
            ProtoKind::AuthSha1V4 => {
                if u.len() < 2 {
                    return Ok(false);
                }
                let len = u16::from_be_bytes([u[0], u[1]]) as usize;
                if u.len() < len {
                    return Ok(false);
                }
                let mut crc_data = u[..2].to_vec();
                crc_data.extend_from_slice(b"auth_sha1_v4");
                crc_data.extend_from_slice(&srv.key);
                if crc32(&crc_data).to_le_bytes() != u[2..6] {
                    return Err(bad("sha1_v4 auth crc"));
                }
                let mut k = iv.clone();
                k.extend_from_slice(&srv.key);
                if hmac_sha1(&k, &u[..len - 10])[..10] != u[len - 10..len] {
                    return Err(bad("sha1_v4 auth hmac"));
                }
                let rb = if u[6] < 255 { u[6] as usize } else { u16::from_be_bytes([u[7], u[8]]) as usize };
                let start = 6 + rb + 12;
                self.plain.extend_from_slice(&u[start..len - 10]);
                (len, ReadProto::Sha1V4, WriteProto::Sha1V4)
            }
            ProtoKind::AuthAes128 { .. } => {
                if u.len() < 31 {
                    return Ok(false);
                }
                let mut mk = iv.clone();
                mk.extend_from_slice(&srv.key);
                let probe = ProtoCfg::with_user(srv.proto, srv.key.clone(), 0, [0; 4], Vec::new());
                if probe.hmac_trunc(&mk, &u[..1])[..6] != u[1..7] {
                    return Err(bad("aes128 auth head hmac"));
                }
                let uid: [u8; 4] = u[7..11].try_into().unwrap();
                let uk = srv.user_key(uid);
                let dec = decrypt_auth(&uk, sp::salt(srv.proto), &u[11..27]);
                if probe.hmac_trunc(&mk, &u[7..27])[..4] != u[27..31] {
                    return Err(bad("aes128 auth hmac"));
                }
                let packed = u16::from_le_bytes([dec[12], dec[13]]) as usize;
                let rl = u16::from_le_bytes([dec[14], dec[15]]) as usize;
                if u.len() < packed {
                    return Ok(false);
                }
                if probe.hmac_trunc(&uk, &u[..packed - 4])[..4] != u[packed - 4..packed] {
                    return Err(bad("aes128 auth packet hmac"));
                }
                self.plain.extend_from_slice(&u[31 + rl..packed - 4]);
                let cfg = Arc::new(ProtoCfg::with_user(srv.proto, srv.key.clone(), 9, uid, uk));
                (packed, ReadProto::Aes { cfg: cfg.clone(), recv_id: 1 }, WriteProto::Aes { cfg, pack_id: 1 })
            }
            ProtoKind::AuthChain { .. } => {
                if u.len() < 36 {
                    return Ok(false);
                }
                let mut mk = iv.clone();
                mk.extend_from_slice(&srv.key);
                let lch = hmac_md5(&mk, &u[..4]);
                if lch[..8] != u[4..12] {
                    return Err(bad("chain auth head hmac"));
                }
                let uid = u32::from_le_bytes(u[12..16].try_into().unwrap()) ^ u32::from_le_bytes(lch[8..12].try_into().unwrap());
                let uk = srv.user_key(uid.to_le_bytes());
                let lsh = hmac_md5(&uk, &u[12..32]);
                if lsh[..4] != u[32..36] {
                    return Err(bad("chain auth hmac (wrong user key?)"));
                }
                let dec = decrypt_auth(&uk, sp::salt(srv.proto), &u[16..32]);
                let overhead = u16::from_le_bytes([dec[12], dec[13]]) as usize;
                let key = kdf(format!("{}{}", b64(&uk), b64(&lch)).as_bytes(), 16);
                let cfg = Arc::new(ProtoCfg::with_user(srv.proto, srv.key.clone(), overhead, uid.to_le_bytes(), uk));
                let rnd = cfg.chain_b_state().unwrap_or_default();
                (
                    36,
                    ReadProto::Chain { cfg: cfg.clone(), last_hash: lch, rnd: XorShift128Plus::default(), rc4: Rc4::new(&key), recv_id: 1 },
                    WriteProto::Chain { cfg, last_hash: lsh, rnd, rc4: Rc4::new(&key), pack_id: 1 },
                )
            }
        };
        self.under.drain(..used);
        self.proto = ServerProtoRead::Ready { state, write };
        Ok(true)
    }
}

fn decrypt_auth(user_key: &[u8], salt: &str, enc: &[u8]) -> [u8; 16] {
    let key = kdf(format!("{}{}", b64(user_key), salt).as_bytes(), 16);
    let c = aes::Aes128::new(key.as_slice().into());
    let mut b: [u8; 16] = enc.try_into().unwrap();
    c.decrypt_block(aes::Block::from_mut_slice(&mut b));
    b
}

/// Decode one client data frame; returns (consumed, decoded_one).
fn decode_one(srv: &Server, st: &mut ReadProto, u: &[u8], out: &mut Vec<u8>) -> io::Result<(usize, bool)> {
    match st {
        ReadProto::Origin => {
            out.extend_from_slice(u);
            Ok((u.len(), false))
        }
        ReadProto::Sha1V4 => {
            if u.len() < 4 {
                return Ok((0, false));
            }
            if (crc32(&u[..2]) & 0xffff) as u16 != u16::from_le_bytes([u[2], u[3]]) {
                return Err(bad("sha1_v4 crc16"));
            }
            let len = u16::from_be_bytes([u[0], u[1]]) as usize;
            if u.len() < len {
                return Ok((0, false));
            }
            if adler32(&u[..len - 4]).to_le_bytes() != u[len - 4..len] {
                return Err(bad("sha1_v4 adler"));
            }
            let rb = if u[4] < 255 { u[4] as usize } else { u16::from_be_bytes([u[5], u[6]]) as usize };
            out.extend_from_slice(&u[4 + rb..len - 4]);
            Ok((len, true))
        }
        ReadProto::Aes { cfg, recv_id } => {
            if u.len() < 4 {
                return Ok((0, false));
            }
            let mut mk = cfg.user_key.clone();
            mk.extend_from_slice(&recv_id.to_le_bytes());
            if cfg.hmac_trunc(&mk, &u[..2])[..2] != u[2..4] {
                return Err(bad("aes128 len mac"));
            }
            let len = u16::from_le_bytes([u[0], u[1]]) as usize;
            if u.len() < len {
                return Ok((0, false));
            }
            if cfg.hmac_trunc(&mk, &u[..len - 4])[..4] != u[len - 4..len] {
                return Err(bad("aes128 data mac"));
            }
            *recv_id += 1;
            let rb = if u[4] < 255 { u[4] as usize } else { u16::from_le_bytes([u[5], u[6]]) as usize };
            out.extend_from_slice(&u[4 + rb..len - 4]);
            Ok((len, true))
        }
        ReadProto::Chain { cfg, last_hash, rnd, rc4, recv_id } => {
            let _ = srv;
            if u.len() < 4 {
                return Ok((0, false));
            }
            let dl = (u16::from_le_bytes([u[0], u[1]]) ^ u16::from_le_bytes([last_hash[14], last_hash[15]])) as usize;
            let rl = ProtoConn::chain_rand_len(cfg, dl, last_hash, rnd);
            let len = dl + rl;
            if u.len() < len + 4 {
                return Ok((0, false));
            }
            let mut mk = cfg.user_key.clone();
            mk.extend_from_slice(&recv_id.to_le_bytes());
            let h = hmac_md5(&mk, &u[..len + 2]);
            if h[..2] != u[len + 2..len + 4] {
                return Err(bad("chain data mac"));
            }
            *last_hash = h;
            let mut p = 2;
            if dl > 0 && rl > 0 {
                p += shared::rand_start_pos(rl, rnd);
            }
            let s = out.len();
            out.extend_from_slice(&u[p..p + dl]);
            rc4.apply(&mut out[s..]);
            *recv_id += 1;
            Ok((len + 4, true))
        }
    }
}

pub struct ServerWriter<S> {
    io: tokio::io::WriteHalf<S>,
    obfs: ObfsWrite,
    enc: Option<Stream>,
    iv_sent: bool,
    cipher: Option<CipherSpec>,
    proto: WriteProto,
    srv: Arc<Server>,
    buf: Vec<u8>,
}

impl<S: AsyncWrite + Unpin> ServerWriter<S> {
    pub async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        let _ = &self.srv;
        // protocol
        let mut p = Vec::with_capacity(data.len() + 1024);
        match &mut self.proto {
            WriteProto::Origin => p.extend_from_slice(data),
            WriteProto::Sha1V4 => {
                for c in data.chunks(8100) {
                    shared::sha1v4_pack_data(c, &mut p);
                }
            }
            WriteProto::Aes { cfg, pack_id } => {
                for c in data.chunks(8100) {
                    let rl = shared::aes_rand_len(cfg.overhead, c.len(), data.len());
                    let mut packed = 2 + 2 + 3 + rl + c.len() + 4;
                    if rl < 128 {
                        packed -= 2;
                    }
                    let mut mk = cfg.user_key.clone();
                    mk.extend_from_slice(&pack_id.to_le_bytes());
                    *pack_id += 1;
                    let s = p.len();
                    p.extend_from_slice(&(packed as u16).to_le_bytes());
                    let h = cfg.hmac_trunc(&mk, &p[s..]);
                    p.extend_from_slice(&h[..2]);
                    shared::pack_rand_le(&mut p, rl);
                    p.extend_from_slice(c);
                    let h = cfg.hmac_trunc(&mk, &p[s..]);
                    p.extend_from_slice(&h[..4]);
                }
            }
            WriteProto::Chain { cfg, last_hash, rnd, rc4, pack_id } => {
                let mut first = Vec::new();
                let mut d: &[u8] = data;
                if *pack_id == 1 {
                    first.extend_from_slice(&1460u16.to_le_bytes());
                    first.extend_from_slice(data);
                    d = &first;
                }
                for c in d.chunks(2800) {
                    let mut mk = cfg.user_key.clone();
                    mk.extend_from_slice(&pack_id.to_le_bytes());
                    *pack_id += 1;
                    let s = p.len();
                    let l = (c.len() as u16) ^ u16::from_le_bytes([last_hash[14], last_hash[15]]);
                    p.extend_from_slice(&l.to_le_bytes());
                    let rl = ProtoConn::chain_rand_len(cfg, c.len(), last_hash, rnd);
                    let (before, after) = if rl > 0 && !c.is_empty() {
                        let sp = shared::rand_start_pos(rl, rnd);
                        (sp, rl - sp)
                    } else {
                        (rl, 0)
                    };
                    append_rand(&mut p, before);
                    let ds = p.len();
                    p.extend_from_slice(c);
                    rc4.apply(&mut p[ds..]);
                    append_rand(&mut p, after);
                    *last_hash = hmac_md5(&mk, &p[s..]);
                    p.extend_from_slice(&last_hash[..2]);
                }
            }
        }
        // cipher
        let mut c = Vec::with_capacity(p.len() + 32);
        if let Some(spec) = &self.cipher {
            if !self.iv_sent {
                append_rand(&mut c, spec.iv_size());
                self.enc = Some(spec.encrypter(&c));
                self.iv_sent = true;
            }
            self.enc.as_mut().unwrap().apply(&mut p)?;
        }
        c.extend_from_slice(&p);
        // obfs
        self.buf.clear();
        match &mut self.obfs {
            ObfsWrite::Raw => self.buf.extend_from_slice(&c),
            ObfsWrite::Http { pending } => {
                if *pending {
                    *pending = false;
                    self.buf.extend_from_slice(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Encoding: gzip\r\nContent-Type: text/html\r\nServer: nginx\r\nVary: Accept-Encoding\r\n\r\n");
                }
                self.buf.extend_from_slice(&c);
            }
            ObfsWrite::Tls => {
                let mut b: &[u8] = &c;
                while b.len() > 2048 {
                    let size = (intn(4096) + 100).min(b.len());
                    self.buf.extend_from_slice(&[0x17, 3, 3]);
                    self.buf.extend_from_slice(&(size as u16).to_be_bytes());
                    self.buf.extend_from_slice(&b[..size]);
                    b = &b[size..];
                }
                if !b.is_empty() {
                    self.buf.extend_from_slice(&[0x17, 3, 3]);
                    self.buf.extend_from_slice(&(b.len() as u16).to_be_bytes());
                    self.buf.extend_from_slice(b);
                }
            }
        }
        self.io.write_all(&self.buf).await
    }

    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.io.shutdown().await
    }
}

/// Run a TCP + UDP SSR server on loopback that relays to loopback targets.
/// Returns the port; errors seen by the server are counted in `errors`.
pub async fn spawn_server(cfg: ServerConfig, errors: Arc<std::sync::atomic::AtomicUsize>) -> io::Result<u16> {
    use std::sync::atomic::Ordering;
    let srv = Server::new(&cfg)?;
    // TCP and UDP have independent ephemeral port spaces. Keep both sockets
    // bound once we find a common port; never retry a running test case.
    let mut remaining = 32;
    let (tcp, udp, port) = loop {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = tcp.local_addr()?.port();
        match tokio::net::UdpSocket::bind(("127.0.0.1", port)).await {
            Ok(udp) => break (tcp, Arc::new(udp), port),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && remaining > 1 => remaining -= 1,
            Err(e) => return Err(e),
        }
    };
    let s2 = srv.clone();
    let e2 = errors.clone();
    tokio::spawn(async move {
        loop {
            let Ok((c, _)) = tcp.accept().await else { return };
            let _ = c.set_nodelay(true);
            let srv = s2.clone();
            let errors = e2.clone();
            tokio::spawn(async move {
                let (mut rd, mut wr, addr) = match srv.accept(c).await {
                    Ok(x) => x,
                    Err(e) => {
                        eprintln!("ssr test server: accept: {e}");
                        errors.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                };
                let Ok(up) = tokio::net::TcpStream::connect(("127.0.0.1", addr.port())).await else { return };
                let _ = up.set_nodelay(true);
                let (mut ur, mut uw) = up.into_split();
                let up_task = tokio::spawn(async move {
                    let mut b = vec![0u8; 65536];
                    loop {
                        match ur.read(&mut b).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if wr.write(&b[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = wr.shutdown().await;
                });
                let mut v = Vec::new();
                // first payload bytes that came with the address
                loop {
                    v.clear();
                    match rd.read(&mut v).await {
                        Ok(0) => break,
                        Ok(_) => {
                            if uw.write_all(&v).await.is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            eprintln!("ssr test server: read: {e}");
                            errors.fetch_add(1, Ordering::SeqCst);
                            break;
                        }
                    }
                }
                let _ = uw.shutdown().await;
                let _ = up_task.await;
            });
        }
    });
    let e3 = errors.clone();
    tokio::spawn(async move {
        let mut b = vec![0u8; 65536];
        loop {
            let Ok((n, from)) = udp.recv_from(&mut b).await else { return };
            let (uk, plain) = match srv.open_packet(&b[..n]) {
                Ok(x) => x,
                Err(e) => {
                    eprintln!("ssr test server: udp: {e}");
                    e3.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
            };
            let Ok((addr, al)) = Address::read_socks(&plain) else { continue };
            let srv = srv.clone();
            let udp = udp.clone();
            tokio::spawn(async move {
                let Ok(up) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else { return };
                let _ = up.send_to(&plain[al..], ("127.0.0.1", addr.port())).await;
                let mut r = vec![0u8; 65536];
                let Ok(Ok(m)) = tokio::time::timeout(std::time::Duration::from_secs(2), up.recv(&mut r)).await else { return };
                let mut reply = addr.socks_bytes();
                reply.extend_from_slice(&r[..m]);
                if let Ok(pkt) = srv.seal_packet(&uk, &reply) {
                    let _ = udp.send_to(&pkt, from).await;
                }
            });
        }
    });
    Ok(port)
}
