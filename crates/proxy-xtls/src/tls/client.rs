//! A TLS 1.3 client with full control over the ClientHello, used where
//! rustls cannot express what mihomo does (uTLS parrots, REALITY's session
//! ID, ShadowTLS v3's HMAC session ID, JLS' random, Restls' masking) and for
//! XTLS Vision, which needs to bypass the record layer mid-stream.
//!
//! Supported: X25519, X25519MLKEM768, P-256 and P-384 key exchange (with
//! HelloRetryRequest), AES-128/256-GCM and ChaCha20-Poly1305, certificate
//! compression (brotli, zlib), client certificates, KeyUpdate. Not
//! supported: PSK/0-RTT (uTLS has session tickets disabled here) and
//! TLS 1.2 (see `tls12` for the cases that need it).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::crypto::{suite13, HashAlg, RecordKey, Suite, MAX_PLAINTEXT};
use super::spec::{supported_group, Hello, HelloOptions, EXT_ALPN, EXT_COOKIE, EXT_KEY_SHARE, EXT_SUPPORTED_VERSIONS};
use super::verify::{verify_signature, CertPolicy, ClientCert};

pub const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16,
    0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

pub const CT_CCS: u8 = 20;
pub const CT_ALERT: u8 = 21;
pub const CT_HANDSHAKE: u8 = 22;
pub const CT_APPDATA: u8 = 23;

const RBUF: usize = 64 * 1024 + 5 + 256;
const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;
const WRITE_CHUNK: usize = 4 * MAX_PLAINTEXT;

pub fn tls_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

pub fn alert_text(code: u8) -> &'static str {
    match code {
        0 => "close notify",
        10 => "unexpected message",
        20 => "bad record MAC",
        22 => "record overflow",
        40 => "handshake failure",
        42 => "bad certificate",
        43 => "unsupported certificate",
        44 => "revoked certificate",
        45 => "expired certificate",
        46 => "unknown certificate",
        47 => "illegal parameter",
        48 => "unknown certificate authority",
        49 => "access denied",
        50 => "error decoding message",
        51 => "error decrypting message",
        70 => "protocol version not supported",
        71 => "insufficient security level",
        80 => "internal error",
        86 => "inappropriate fallback",
        90 => "user canceled",
        109 => "missing extension",
        110 => "unsupported extension",
        112 => "unrecognized name",
        116 => "certificate required",
        120 => "no application protocol",
        _ => "alert",
    }
}

fn remote_alert(body: &[u8]) -> io::Error {
    let code = body.get(1).copied().unwrap_or(0);
    tls_err(format!("remote error: tls: {}", alert_text(code)))
}

/// What the server hello carried (for hooks).
pub struct ServerHelloInfo<'a> {
    /// The ServerHello handshake message (header included).
    pub raw: &'a [u8],
    pub random: [u8; 32],
    pub cipher: u16,
    pub group: u16,
    /// A HelloRetryRequest came first.
    pub hrr: bool,
}

/// Customisation points of the handshake.
pub trait Hooks: Send {
    /// The hello is built; the hook may change its random and session ID.
    fn on_client_hello(&mut self, _hello: &mut Hello) -> io::Result<()> {
        Ok(())
    }
    /// The (final) ServerHello was received.
    fn on_server_hello(&mut self, _sh: &ServerHelloInfo<'_>) -> io::Result<()> {
        Ok(())
    }
    /// The first protected handshake record, before decryption (Restls unmasking).
    fn on_first_encrypted_record(&mut self, _server_random: &[u8; 32], _body: &mut [u8]) {}
    /// Certificate check (after CertificateVerify was verified).
    fn verify_certificate(&mut self, chain: &[Vec<u8>], name: &str, policy: &CertPolicy) -> io::Result<()> {
        policy.verify(chain, name)
    }
}

pub struct NoHooks;
impl Hooks for NoHooks {}

pub struct ClientOptions {
    pub hello: HelloOptions,
    pub policy: CertPolicy,
    /// Name to verify the certificate for (Go: `config.ServerName`).
    pub verify_name: String,
    pub client_cert: Option<Arc<ClientCert>>,
    /// Complete the handshake when the server picks TLS 1.2 (ECDHE AEAD
    /// suites); otherwise that is an error.
    pub allow_tls12: bool,
    /// Encrypted Client Hello: `hello` becomes ClientHelloInner.
    pub ech: Option<super::ech::EchConfig>,
}

/// Negotiated parameters.
#[derive(Clone, Debug, Default)]
pub struct TlsInfo {
    pub cipher: u16,
    pub group: u16,
    pub alpn: Option<String>,
    pub client_random: [u8; 32],
    pub server_random: [u8; 32],
    pub hrr: bool,
    pub peer_certificates: Vec<Vec<u8>>,
    /// The client Finished record as sent (header included, after the CCS).
    pub client_finished_record: Vec<u8>,
}

/// Record reader shared by the handshake and the stream.
struct RecBuf {
    buf: Box<[u8]>,
    pos: usize,
    end: usize,
}

impl RecBuf {
    fn new() -> RecBuf {
        RecBuf { buf: vec![0u8; RBUF].into_boxed_slice(), pos: 0, end: 0 }
    }
    fn avail(&self) -> &[u8] {
        &self.buf[self.pos..self.end]
    }
    /// Length of a complete record at `pos`, if buffered.
    fn complete(&self) -> io::Result<Option<usize>> {
        let a = self.avail();
        if a.len() < 5 {
            return Ok(None);
        }
        let len = u16::from_be_bytes([a[3], a[4]]) as usize;
        if len > MAX_CIPHERTEXT + 2048 {
            return Err(tls_err("tls: oversized record received"));
        }
        if a.len() < 5 + len {
            return Ok(None);
        }
        Ok(Some(5 + len))
    }
    fn make_room(&mut self) {
        if self.pos == self.end {
            self.pos = 0;
            self.end = 0;
        } else if self.buf.len() - self.end < MAX_CIPHERTEXT + 5 && self.pos > 0 {
            self.buf.copy_within(self.pos..self.end, 0);
            self.end -= self.pos;
            self.pos = 0;
        }
    }
    async fn fill<S: AsyncRead + Unpin>(&mut self, io: &mut S) -> io::Result<usize> {
        self.make_room();
        let n = io.read(&mut self.buf[self.end..]).await?;
        self.end += n;
        Ok(n)
    }
    fn poll_fill<S: AsyncRead + Unpin>(&mut self, io: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        self.make_room();
        let mut rb = ReadBuf::new(&mut self.buf[self.end..]);
        ready!(Pin::new(io).poll_read(cx, &mut rb))?;
        let n = rb.filled().len();
        self.end += n;
        Poll::Ready(Ok(n))
    }
}

struct Handshaker<'a, S> {
    io: S,
    rb: RecBuf,
    transcript: Vec<u8>,
    hs_msgs: Vec<u8>,
    read_key: Option<RecordKey>,
    hooks: &'a mut dyn Hooks,
    first_encrypted: bool,
    server_random: [u8; 32],
}

impl<'a, S: AsyncRead + AsyncWrite + Unpin> Handshaker<'a, S> {
    /// Next record: (type, plaintext). Handles protection when a read key is set.
    async fn record(&mut self) -> io::Result<(u8, Vec<u8>)> {
        loop {
            if let Some(len) = self.rb.complete()? {
                let pos = self.rb.pos;
                self.rb.pos += len;
                let typ = self.rb.buf[pos];
                if typ == CT_CCS {
                    // middlebox compatibility: ignore
                    continue;
                }
                if let Some(key) = self.read_key.as_mut() {
                    if typ == CT_ALERT {
                        // plaintext alert before the server could switch keys
                        return Err(remote_alert(&self.rb.buf[pos + 5..pos + len]));
                    }
                    if typ != CT_APPDATA {
                        return Err(tls_err("tls: unexpected record type in encrypted handshake"));
                    }
                    let (hdr, body) = self.rb.buf[pos..pos + len].split_at_mut(5);
                    if self.first_encrypted {
                        self.first_encrypted = false;
                        self.hooks.on_first_encrypted_record(&self.server_random, body);
                    }
                    let (inner, n) = key.open_in_place(hdr, body)?;
                    return Ok((inner, body[..n].to_vec()));
                }
                return Ok((typ, self.rb.buf[pos + 5..pos + len].to_vec()));
            }
            if self.rb.fill(&mut self.io).await? == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF"));
            }
        }
    }

    /// Next handshake message (header included).
    async fn message(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if self.hs_msgs.len() >= 4 {
                let len = ((self.hs_msgs[1] as usize) << 16) | ((self.hs_msgs[2] as usize) << 8) | self.hs_msgs[3] as usize;
                if len > 256 * 1024 {
                    return Err(tls_err("tls: handshake message too large"));
                }
                if self.hs_msgs.len() >= 4 + len {
                    let m: Vec<u8> = self.hs_msgs.drain(..4 + len).collect();
                    return Ok(m);
                }
            }
            let (typ, body) = self.record().await?;
            match typ {
                CT_HANDSHAKE => self.hs_msgs.extend_from_slice(&body),
                CT_ALERT => return Err(remote_alert(&body)),
                _ => return Err(tls_err(format!("tls: unexpected record type {typ} during handshake"))),
            }
        }
    }
}

struct ParsedServerHello {
    random: [u8; 32],
    cipher: u16,
    version: u16,
    key_share: Option<(u16, Vec<u8>)>,
    hrr_group: Option<u16>,
    cookie: Option<Vec<u8>>,
    /// Offset in the message of the HRR's ECH confirmation (8 bytes).
    ech_conf: Option<usize>,
}

fn parse_server_hello(m: &[u8]) -> io::Result<ParsedServerHello> {
    let bad = || tls_err("tls: failed to parse ServerHello");
    if m.len() < 4 || m[0] != 2 {
        return Err(tls_err(format!("tls: unexpected handshake message type {} (want ServerHello)", m.first().copied().unwrap_or(0))));
    }
    let b = &m[4..];
    if b.len() < 2 + 32 + 1 {
        return Err(bad());
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&b[2..34]);
    let sid_len = b[34] as usize;
    let mut p = 35 + sid_len;
    if b.len() < p + 3 {
        return Err(bad());
    }
    let cipher = u16::from_be_bytes([b[p], b[p + 1]]);
    p += 3; // cipher + compression
    let is_hrr = random == HRR_RANDOM;
    let mut sh = ParsedServerHello {
        random,
        cipher,
        version: u16::from_be_bytes([b[0], b[1]]),
        key_share: None,
        hrr_group: None,
        cookie: None,
        ech_conf: None,
    };
    if b.len() < p + 2 {
        return Ok(sh);
    }
    let elen = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    p += 2;
    let mut e = b.get(p..p + elen).ok_or_else(bad)?;
    let mut off = 4 + p; // of `e` inside the message
    while e.len() >= 4 {
        let t = u16::from_be_bytes([e[0], e[1]]);
        let l = u16::from_be_bytes([e[2], e[3]]) as usize;
        let d = e.get(4..4 + l).ok_or_else(bad)?;
        match t {
            EXT_SUPPORTED_VERSIONS if d.len() == 2 => sh.version = u16::from_be_bytes([d[0], d[1]]),
            EXT_KEY_SHARE => {
                if is_hrr {
                    if d.len() != 2 {
                        return Err(bad());
                    }
                    sh.hrr_group = Some(u16::from_be_bytes([d[0], d[1]]));
                } else {
                    if d.len() < 4 {
                        return Err(bad());
                    }
                    let g = u16::from_be_bytes([d[0], d[1]]);
                    let kl = u16::from_be_bytes([d[2], d[3]]) as usize;
                    sh.key_share = Some((g, d.get(4..4 + kl).ok_or_else(bad)?.to_vec()));
                }
            }
            EXT_COOKIE if d.len() >= 2 => {
                let cl = u16::from_be_bytes([d[0], d[1]]) as usize;
                sh.cookie = Some(d.get(2..2 + cl).ok_or_else(bad)?.to_vec());
            }
            super::ech::EXT_ECH if is_hrr && d.len() == 8 => sh.ech_conf = Some(off + 4),
            _ => {}
        }
        e = &e[4 + l..];
        off += 4 + l;
    }
    Ok(sh)
}

fn record_header(typ: u8, version: u16, len: usize) -> [u8; 5] {
    let v = version.to_be_bytes();
    [typ, v[0], v[1], (len >> 8) as u8, len as u8]
}

fn plain_records(out: &mut Vec<u8>, typ: u8, version: u16, data: &[u8]) {
    for chunk in data.chunks(MAX_PLAINTEXT) {
        out.extend_from_slice(&record_header(typ, version, chunk.len()));
        out.extend_from_slice(chunk);
    }
}

fn hs_msg(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(4 + body.len());
    m.push(typ);
    m.extend_from_slice(&[(body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8]);
    m.extend_from_slice(body);
    m
}

fn u24(b: &[u8]) -> usize {
    ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize
}

fn parse_certificate(body: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    let bad = || tls_err("tls: failed to parse certificate message");
    let ctx_len = *body.first().ok_or_else(bad)? as usize;
    let mut p = 1 + ctx_len;
    let list_len = u24(body.get(p..p + 3).ok_or_else(bad)?);
    p += 3;
    let mut list = body.get(p..p + list_len).ok_or_else(bad)?;
    let mut out = Vec::new();
    while !list.is_empty() {
        let cl = u24(list.get(0..3).ok_or_else(bad)?);
        out.push(list.get(3..3 + cl).ok_or_else(bad)?.to_vec());
        let el = u16::from_be_bytes(list.get(3 + cl..5 + cl).ok_or_else(bad)?.try_into().unwrap()) as usize;
        list = list.get(5 + cl + el..).ok_or_else(bad)?;
    }
    Ok(out)
}

fn decompress_certificate(body: &[u8]) -> io::Result<Vec<u8>> {
    let bad = || tls_err("tls: failed to parse CompressedCertificate");
    if body.len() < 8 {
        return Err(bad());
    }
    let alg = u16::from_be_bytes([body[0], body[1]]);
    let ulen = u24(&body[2..5]);
    let clen = u24(&body[5..8]);
    let data = body.get(8..8 + clen).ok_or_else(bad)?;
    if ulen > 1 << 24 {
        return Err(bad());
    }
    let out = match alg {
        1 => miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(data, ulen).map_err(|_| bad())?,
        2 => {
            let mut out = Vec::with_capacity(ulen);
            let mut r = brotli_decompressor::Decompressor::new(data, 4096);
            std::io::Read::read_to_end(&mut r, &mut out).map_err(|_| bad())?;
            out
        }
        _ => return Err(tls_err("tls: unsupported certificate compression algorithm")),
    };
    if out.len() != ulen {
        return Err(bad());
    }
    Ok(out)
}

fn parse_encrypted_extensions(body: &[u8]) -> io::Result<Option<String>> {
    let bad = || tls_err("tls: failed to parse EncryptedExtensions");
    if body.len() < 2 {
        return Err(bad());
    }
    let l = u16::from_be_bytes([body[0], body[1]]) as usize;
    let mut e = body.get(2..2 + l).ok_or_else(bad)?;
    let mut alpn = None;
    while e.len() >= 4 {
        let t = u16::from_be_bytes([e[0], e[1]]);
        let l = u16::from_be_bytes([e[2], e[3]]) as usize;
        let d = e.get(4..4 + l).ok_or_else(bad)?;
        if t == EXT_ALPN && d.len() >= 3 {
            let pl = d[2] as usize;
            alpn = Some(String::from_utf8_lossy(d.get(3..3 + pl).ok_or_else(bad)?).into_owned());
        }
        e = &e[4 + l..];
    }
    Ok(alpn)
}

fn parse_cert_request_sigalgs(body: &[u8]) -> Vec<u16> {
    // context, extensions
    let mut out = Vec::new();
    let Some(&cl) = body.first() else { return out };
    let p = 1 + cl as usize;
    let Some(l) = body.get(p..p + 2) else { return out };
    let l = u16::from_be_bytes([l[0], l[1]]) as usize;
    let Some(mut e) = body.get(p + 2..p + 2 + l) else { return out };
    while e.len() >= 4 {
        let t = u16::from_be_bytes([e[0], e[1]]);
        let l = u16::from_be_bytes([e[2], e[3]]) as usize;
        let Some(d) = e.get(4..4 + l) else { break };
        if t == 13 && d.len() >= 2 {
            for c in d[2..].chunks(2) {
                if c.len() == 2 {
                    out.push(u16::from_be_bytes([c[0], c[1]]));
                }
            }
        }
        e = &e[4 + l..];
    }
    out
}

/// Perform a TLS 1.3 handshake over `io`.
pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    io: S,
    opts: &ClientOptions,
    hooks: &mut dyn Hooks,
) -> io::Result<TlsStream<S>> {
    let mut hello = Hello::build(&opts.hello)?;
    if !hello.supports_tls13 {
        return Err(tls_err("tls: the client fingerprint does not offer TLS 1.3"));
    }
    hooks.on_client_hello(&mut hello)?;
    let inner_name = super::spec::sni_name(&opts.hello.server_name);
    let mut ech = match &opts.ech {
        Some(c) => {
            hello.set_ech_inner();
            Some(super::ech::EchState::new(c.clone())?)
        }
        None => None,
    };
    // With ECH, `ch` is ClientHelloInner (the transcript) and `wire` the
    // ClientHelloOuter that is sent.
    let (ch, wire) = match ech.as_mut() {
        Some(st) => super::ech::outer_hello(&mut hello, st, inner_name.as_deref(), true)?,
        None => {
            let ch = hello.encode();
            (ch.clone(), ch)
        }
    };
    let mut hs = Handshaker {
        io,
        rb: RecBuf::new(),
        transcript: Vec::with_capacity(8192),
        hs_msgs: Vec::new(),
        read_key: None,
        hooks,
        first_encrypted: true,
        server_random: [0; 32],
    };
    let mut out = Vec::with_capacity(wire.len() + 10);
    plain_records(&mut out, CT_HANDSHAKE, 0x0301, &wire);
    hs.io.write_all(&out).await?;
    hs.transcript.extend_from_slice(&ch);

    let mut msg = hs.message().await?;
    let mut sh = parse_server_hello(&msg)?;
    let mut hrr = false;
    if sh.random == HRR_RANDOM {
        hrr = true;
        let suite = suite13(sh.cipher).ok_or_else(|| tls_err("tls: server chose an unconfigured cipher suite"))?;
        if sh.version != 0x0304 {
            return Err(tls_err("tls: server sent a HelloRetryRequest for a version other than TLS 1.3"));
        }
        let group = match sh.hrr_group {
            Some(g) if supported_group(g) && hello.offers_group(g) && !hello.keys.has(g) => g,
            Some(_) => return Err(tls_err("tls: server selected unsupported group")),
            None if sh.cookie.is_some() => 0,
            None => return Err(tls_err("tls: server sent an unnecessary HelloRetryRequest message")),
        };
        // transcript := message_hash(CH1) || HRR
        let h1 = suite.hash.hash(&hs.transcript);
        let mut t = vec![254, 0, 0, h1.len() as u8];
        t.extend_from_slice(&h1);
        if ech.is_some() {
            // the server shows it took ClientHelloInner by a confirmation in
            // the HRR's ECH extension
            let off = sh.ech_conf.ok_or_else(super::ech::rejected)?;
            let mut z = t.clone();
            let mut hz = msg.clone();
            hz[off..off + 8].fill(0);
            z.extend_from_slice(&hz);
            let want = super::ech::confirmation(suite.hash, &hello.random, "hrr ech accept confirmation", &z);
            if !super::crypto::ct_eq(&want, &msg[off..off + 8]) {
                return Err(super::ech::rejected());
            }
        }
        t.extend_from_slice(&msg);
        hs.transcript = t;
        if group != 0 {
            hello.retry(group, sh.cookie.as_deref())?;
        } else {
            return Err(tls_err("tls: HelloRetryRequest without key share is not supported"));
        }
        let (ch2, wire2) = match ech.as_mut() {
            Some(st) => super::ech::outer_hello(&mut hello, st, inner_name.as_deref(), false)?,
            None => {
                let ch2 = hello.encode();
                (ch2.clone(), ch2)
            }
        };
        let mut out = Vec::with_capacity(wire2.len() + 16);
        out.extend_from_slice(&[CT_CCS, 3, 3, 0, 1, 1]);
        plain_records(&mut out, CT_HANDSHAKE, 0x0303, &wire2);
        hs.io.write_all(&out).await?;
        hs.transcript.extend_from_slice(&ch2);
        msg = hs.message().await?;
        sh = parse_server_hello(&msg)?;
        if sh.random == HRR_RANDOM {
            return Err(tls_err("tls: server sent two HelloRetryRequest messages"));
        }
    }
    if sh.version != 0x0304 && ech.is_some() {
        return Err(super::ech::rejected());
    }
    if sh.version != 0x0304 {
        if sh.version == 0x0303 && opts.allow_tls12 && !hrr {
            hs.server_random = sh.random;
            hs.hooks.on_server_hello(&ServerHelloInfo { raw: &msg, random: sh.random, cipher: sh.cipher, group: 0, hrr })?;
            let raw = hs.rb.avail().to_vec();
            let pending = std::mem::take(&mut hs.hs_msgs);
            let transcript = std::mem::take(&mut hs.transcript);
            let sess = super::tls12::continue_from_server_hello(
                &mut hs.io,
                raw,
                pending,
                transcript,
                msg,
                hello.random,
                &mut hello.keys,
                &opts.policy,
                &opts.verify_name,
                &hello.alpn,
            )
            .await?;
            let mut rb = RecBuf::new();
            rb.buf[..sess.leftover.len()].copy_from_slice(&sess.leftover);
            rb.end = sess.leftover.len();
            return Ok(TlsStream {
                io: hs.io,
                rb,
                ppos: 0,
                pend: 0,
                rprot: Prot::V12(sess.read),
                wprot: Prot::V12(sess.write),
                hash_alg: sess.suite.hash,
                wbuf: Vec::with_capacity(WRITE_CHUNK + 1024),
                wpos: 0,
                waiters: Default::default(),
                hs_pending: Vec::new(),
                read_eof: false,
                close_sent: false,
                read_direct: false,
                write_direct: false,
                info: TlsInfo {
                    cipher: sess.suite.id,
                    group: 0,
                    alpn: sess.alpn,
                    client_random: hello.random,
                    server_random: sess.server_random,
                    hrr,
                    peer_certificates: Vec::new(),
                    client_finished_record: sess.client_finished_record,
                },
            });
        }
        if sh.version == 0x0303 {
            return Err(tls_err("tls: server selected TLS 1.2, which this client does not support here"));
        }
        return Err(tls_err(format!("tls: server selected unsupported protocol version {:x}", sh.version)));
    }
    let suite: Suite = suite13(sh.cipher).ok_or_else(|| tls_err("tls: server chose an unconfigured cipher suite"))?;
    let (group, share) = sh.key_share.take().ok_or_else(|| tls_err("tls: server did not send a key share"))?;
    if !hello.keys.has(group) {
        return Err(tls_err("tls: server selected unsupported group"));
    }
    if ech.is_some() {
        let mut z = hs.transcript.clone();
        let mut shz = msg.clone();
        shz[4 + 2 + 24..4 + 2 + 32].fill(0);
        z.extend_from_slice(&shz);
        let want = super::ech::confirmation(suite.hash, &hello.random, "ech accept confirmation", &z);
        if !super::crypto::ct_eq(&want, &sh.random[24..32]) {
            return Err(super::ech::rejected());
        }
    }
    hs.transcript.extend_from_slice(&msg);
    hs.server_random = sh.random;
    hs.hooks.on_server_hello(&ServerHelloInfo { raw: &msg, random: sh.random, cipher: sh.cipher, group, hrr })?;
    let shared = hello.keys.agree(group, &share)?;

    // key schedule
    let h = suite.hash;
    let early = h.extract(&[], &vec![0u8; h.len()]);
    let derived = h.derive_secret(&early, "derived", &[]);
    let hs_secret = h.extract(&derived, &shared);
    let c_hs = h.derive_secret(&hs_secret, "c hs traffic", &hs.transcript);
    let s_hs = h.derive_secret(&hs_secret, "s hs traffic", &hs.transcript);
    let derived2 = h.derive_secret(&hs_secret, "derived", &[]);
    let master = h.extract(&derived2, &vec![0u8; h.len()]);
    hs.read_key = Some(RecordKey::new(suite, &s_hs));
    let mut write_key = RecordKey::new(suite, &c_hs);

    // server's encrypted flight
    let mut alpn = None;
    let mut chain: Vec<Vec<u8>> = Vec::new();
    let mut cert_req: Option<Vec<u16>> = None;
    let mut cert_verified = false;
    let m = hs.message().await?;
    if m[0] != 8 {
        return Err(tls_err(format!("tls: unexpected handshake message type {} (want EncryptedExtensions)", m[0])));
    }
    if let Some(a) = parse_encrypted_extensions(&m[4..])? {
        if !hello.alpn.iter().any(|p| *p == a) {
            return Err(tls_err("tls: server selected unadvertised ALPN protocol"));
        }
        alpn = Some(a);
    }
    hs.transcript.extend_from_slice(&m);
    loop {
        let m = hs.message().await?;
        match m[0] {
            13 => {
                cert_req = Some(parse_cert_request_sigalgs(&m[4..]));
                hs.transcript.extend_from_slice(&m);
            }
            11 | 25 => {
                let body = if m[0] == 25 { decompress_certificate(&m[4..])? } else { m[4..].to_vec() };
                chain = parse_certificate(&body)?;
                if chain.is_empty() {
                    return Err(tls_err("tls: received empty certificates message"));
                }
                hs.transcript.extend_from_slice(&m);
            }
            15 => {
                if chain.is_empty() {
                    return Err(tls_err("tls: unexpected CertificateVerify"));
                }
                let b = &m[4..];
                if b.len() < 4 {
                    return Err(tls_err("tls: failed to parse CertificateVerify"));
                }
                let scheme = u16::from_be_bytes([b[0], b[1]]);
                let sl = u16::from_be_bytes([b[2], b[3]]) as usize;
                let sig = b.get(4..4 + sl).ok_or_else(|| tls_err("tls: failed to parse CertificateVerify"))?;
                let mut content = vec![0x20u8; 64];
                content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                content.extend_from_slice(&h.hash(&hs.transcript));
                verify_signature(&chain[0], scheme, &content, sig, false)?;
                hs.hooks.verify_certificate(&chain, &opts.verify_name, &opts.policy)?;
                cert_verified = true;
                hs.transcript.extend_from_slice(&m);
            }
            20 => {
                if !cert_verified {
                    return Err(tls_err("tls: server finished without a certificate"));
                }
                let fk = h.expand_label(&s_hs, "finished", &[], h.len());
                let want = h.hmac(&fk, &[&h.hash(&hs.transcript)]);
                if !super::crypto::ct_eq(&want, &m[4..]) {
                    return Err(tls_err("tls: invalid server finished hash"));
                }
                hs.transcript.extend_from_slice(&m);
                break;
            }
            t => return Err(tls_err(format!("tls: unexpected handshake message type {t}"))),
        }
    }
    let c_ap = h.derive_secret(&master, "c ap traffic", &hs.transcript);
    let s_ap = h.derive_secret(&master, "s ap traffic", &hs.transcript);

    // client flight: CCS, [Certificate, CertificateVerify], Finished
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&[CT_CCS, 3, 3, 0, 1, 1]);
    if let Some(offered) = cert_req {
        let mut body = vec![0u8]; // empty context
        let mut list = Vec::new();
        let cc = opts.client_cert.as_ref();
        if let Some(cc) = cc {
            for c in &cc.chain {
                list.extend_from_slice(&[(c.len() >> 16) as u8, (c.len() >> 8) as u8, c.len() as u8]);
                list.extend_from_slice(c);
                list.extend_from_slice(&[0, 0]);
            }
        }
        body.extend_from_slice(&[(list.len() >> 16) as u8, (list.len() >> 8) as u8, list.len() as u8]);
        body.extend_from_slice(&list);
        let cm = hs_msg(11, &body);
        write_key.seal_record(CT_HANDSHAKE, &cm, &mut out);
        hs.transcript.extend_from_slice(&cm);
        if let Some(cc) = cc {
            let mut content = vec![0x20u8; 64];
            content.extend_from_slice(b"TLS 1.3, client CertificateVerify\0");
            content.extend_from_slice(&h.hash(&hs.transcript));
            let (scheme, sig) = cc.sign(&offered, &content)?;
            let mut b = Vec::with_capacity(sig.len() + 4);
            b.extend_from_slice(&scheme.to_be_bytes());
            b.extend_from_slice(&(sig.len() as u16).to_be_bytes());
            b.extend_from_slice(&sig);
            let cv = hs_msg(15, &b);
            write_key.seal_record(CT_HANDSHAKE, &cv, &mut out);
            hs.transcript.extend_from_slice(&cv);
        }
    }
    let fk = h.expand_label(&c_hs, "finished", &[], h.len());
    let vd = h.hmac(&fk, &[&h.hash(&hs.transcript)]);
    let fin = hs_msg(20, &vd);
    let fin_start = out.len();
    write_key.seal_record(CT_HANDSHAKE, &fin, &mut out);
    let client_finished_record = out[fin_start..].to_vec();
    hs.io.write_all(&out).await?;
    hs.io.flush().await?;

    let info = TlsInfo {
        cipher: sh.cipher,
        group,
        alpn,
        client_random: hello.random,
        server_random: sh.random,
        hrr,
        peer_certificates: chain,
        client_finished_record,
    };
    // Handshake messages still buffered after Finished (e.g. NewSessionTicket
    // in the same record) are not application data; carry the raw records on.
    let pending_hs = std::mem::take(&mut hs.hs_msgs);
    Ok(TlsStream {
        io: hs.io,
        rb: hs.rb,
        ppos: 0,
        pend: 0,
        rprot: Prot::v13(suite, s_ap),
        wprot: Prot::v13(suite, c_ap),
        hash_alg: suite.hash,
        wbuf: Vec::with_capacity(WRITE_CHUNK + 1024),
        wpos: 0,
        waiters: Default::default(),
        hs_pending: pending_hs,
        read_eof: false,
        close_sent: false,
        read_direct: false,
        write_direct: false,
        info,
    })
}

/// Record protection of one direction (TLS 1.3 or TLS 1.2).
pub(crate) enum Prot {
    V13 { key: RecordKey, suite: Suite, secret: Vec<u8> },
    V12(super::tls12::Aead12),
}

impl Prot {
    fn v13(suite: Suite, secret: Vec<u8>) -> Prot {
        Prot::V13 { key: RecordKey::new(suite, &secret), suite, secret }
    }
    fn seal(&mut self, typ: u8, data: &[u8], out: &mut Vec<u8>) {
        match self {
            Prot::V13 { key, .. } => key.seal_record(typ, data, out),
            Prot::V12(a) => a.seal(typ, data, out),
        }
    }
    /// Open a record in place: (content type, plaintext start, length) within `body`.
    fn open_in_place(&mut self, hdr: &[u8], body: &mut [u8]) -> io::Result<(u8, usize, usize)> {
        match self {
            Prot::V13 { key, .. } => {
                let (t, n) = key.open_in_place(hdr, body)?;
                Ok((t, 0, n))
            }
            Prot::V12(a) => {
                let (start, n) = a.open_in_place(hdr, body).ok_or_else(super::crypto::bad_record)?;
                Ok((hdr[0], start, n))
            }
        }
    }
    /// TLS 1.3 KeyUpdate: next traffic secret.
    fn update(&mut self) {
        if let Prot::V13 { key, suite, secret } = self {
            *secret = suite.hash.expand_label(secret, "traffic upd", &[], suite.hash.len());
            *key = RecordKey::new(*suite, secret);
        }
    }
    fn is_v13(&self) -> bool {
        matches!(self, Prot::V13 { .. })
    }
}

/// The server's read protection after the handshake (see [`TlsStream::into_parts`]).
pub struct RecordOpener(Prot);

impl RecordOpener {
    /// Open a protected record (header included). Returns its content type
    /// and plaintext; a TLS 1.3 KeyUpdate from the server rolls the read key.
    pub fn open(&mut self, record: &mut [u8]) -> io::Result<(u8, Vec<u8>)> {
        if record.len() < 5 {
            return Err(tls_err("tls: short record"));
        }
        let (hdr, body) = record.split_at_mut(5);
        let (t, start, n) = self.0.open_in_place(hdr, body)?;
        let plain = body[start..start + n].to_vec();
        if t == CT_HANDSHAKE && plain.len() >= 4 && plain[0] == 24 {
            self.0.update();
        }
        Ok((t, plain))
    }
}

/// An established TLS 1.3 connection.
pub struct TlsStream<S> {
    io: S,
    rb: RecBuf,
    /// plaintext of the current record inside `rb.buf`
    ppos: usize,
    pend: usize,
    rprot: Prot,
    wprot: Prot,
    hash_alg: HashAlg,
    wbuf: Vec<u8>,
    wpos: usize,
    waiters: proxy_core::wakers::Waiters,
    hs_pending: Vec<u8>,
    read_eof: bool,
    close_sent: bool,
    read_direct: bool,
    write_direct: bool,
    pub info: TlsInfo,
}

impl<S> TlsStream<S> {
    pub fn get_ref(&self) -> &S {
        &self.io
    }
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.io
    }
    pub fn hash(&self) -> HashAlg {
        self.hash_alg
    }
    /// Negotiated version (0x0304 or 0x0303).
    pub fn version(&self) -> u16 {
        if self.rprot.is_v13() {
            0x0304
        } else {
            0x0303
        }
    }

    /// Vision: from now on, reads bypass TLS. Any decrypted plaintext still
    /// buffered is returned first, then raw bytes already read, then the socket.
    pub fn set_read_direct(&mut self) {
        if self.read_direct {
            return;
        }
        self.read_direct = true;
        // plaintext left in the current record and raw bytes behind it are
        // delivered in order: move the plaintext right before the raw bytes.
        let plain = self.pend - self.ppos;
        if plain > 0 {
            let raw = self.rb.end - self.rb.pos;
            let mut v = Vec::with_capacity(plain + raw);
            v.extend_from_slice(&self.rb.buf[self.ppos..self.pend]);
            v.extend_from_slice(&self.rb.buf[self.rb.pos..self.rb.end]);
            self.rb.buf[..v.len()].copy_from_slice(&v);
            self.rb.pos = 0;
            self.rb.end = v.len();
        }
        self.ppos = 0;
        self.pend = 0;
    }

    /// Vision: from now on, writes bypass TLS (after pending records are flushed).
    pub fn set_write_direct(&mut self) {
        self.write_direct = true;
    }

    pub fn is_read_direct(&self) -> bool {
        self.read_direct
    }
    pub fn is_write_direct(&self) -> bool {
        self.write_direct
    }

    /// Plaintext already decrypted but not yet read.
    pub fn buffered_plaintext(&self) -> &[u8] {
        &self.rb.buf[self.ppos..self.pend]
    }

    /// Give up TLS: the transport and the raw bytes read past the last
    /// processed record (ShadowTLS / Restls take over the record layer).
    pub fn into_raw(self) -> (S, Vec<u8>) {
        let raw = self.rb.buf[self.rb.pos..self.rb.end].to_vec();
        (self.io, raw)
    }

    /// Give up the record layer but keep the read key: the transport, the
    /// raw bytes read past the last processed record, and an opener for
    /// further protected records from the server (Restls).
    pub fn into_parts(self) -> (S, Vec<u8>, RecordOpener) {
        let raw = self.rb.buf[self.rb.pos..self.rb.end].to_vec();
        (self.io, raw, RecordOpener(self.rprot))
    }

    fn handle_post_handshake(&mut self, data: &[u8]) -> io::Result<()> {
        self.hs_pending.extend_from_slice(data);
        while self.hs_pending.len() >= 4 {
            let len = u24(&self.hs_pending[1..4]);
            if self.hs_pending.len() < 4 + len {
                break;
            }
            let m: Vec<u8> = self.hs_pending.drain(..4 + len).collect();
            match m[0] {
                4 => {} // NewSessionTicket: no resumption
                0 if !self.rprot.is_v13() => {} // TLS 1.2 HelloRequest: no renegotiation
                24 if self.rprot.is_v13() => {
                    let request = m.get(4).copied().unwrap_or(0) == 1;
                    self.rprot.update();
                    if request && !self.write_direct {
                        let ku = [24u8, 0, 0, 1, 0];
                        let mut out = std::mem::take(&mut self.wbuf);
                        self.wprot.seal(CT_HANDSHAKE, &ku, &mut out);
                        self.wbuf = out;
                        self.wprot.update();
                    }
                }
                t => return Err(tls_err(format!("tls: received unexpected handshake message of type {t}"))),
            }
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    fn poll_flush_wbuf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = self.poll_drain_inner(cx);
        self.waiters.track(cx, result)
    }

    fn poll_drain_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.wpos < self.wbuf.len() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.wbuf[self.wpos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.wpos += n;
        }
        self.wbuf.clear();
        self.wpos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // keep pending records moving even if the caller never flushes
        if this.wpos < this.wbuf.len() {
            if let Poll::Ready(Err(e)) = this.poll_flush_wbuf(cx) {
                return Poll::Ready(Err(e));
            }
        }
        if this.read_direct {
            if this.rb.pos < this.rb.end {
                let n = (this.rb.end - this.rb.pos).min(buf.remaining());
                buf.put_slice(&this.rb.buf[this.rb.pos..this.rb.pos + n]);
                this.rb.pos += n;
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.io).poll_read(cx, buf);
        }
        loop {
            if this.ppos < this.pend {
                let n = (this.pend - this.ppos).min(buf.remaining());
                buf.put_slice(&this.rb.buf[this.ppos..this.ppos + n]);
                this.ppos += n;
                return Poll::Ready(Ok(()));
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }
            if let Some(len) = this.rb.complete()? {
                let pos = this.rb.pos;
                this.rb.pos += len;
                let typ = this.rb.buf[pos];
                match typ {
                    CT_APPDATA => {}
                    CT_HANDSHAKE | CT_ALERT if !this.rprot.is_v13() => {}
                    CT_CCS => continue,
                    CT_ALERT => {
                        // unprotected alert
                        this.read_eof = true;
                        let b = &this.rb.buf[pos + 5..pos + len];
                        if b.get(1) == Some(&0) {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(remote_alert(b)));
                    }
                    _ => return Poll::Ready(Err(tls_err(format!("tls: unexpected record type {typ}")))),
                }
                let (hdr, body) = this.rb.buf[pos..pos + len].split_at_mut(5);
                let (inner, start, n) = this.rprot.open_in_place(hdr, body)?;
                let pstart = pos + 5 + start;
                match inner {
                    CT_APPDATA => {
                        this.ppos = pstart;
                        this.pend = pstart + n;
                    }
                    CT_HANDSHAKE => {
                        let data = this.rb.buf[pstart..pstart + n].to_vec();
                        this.handle_post_handshake(&data)?;
                        if this.wpos < this.wbuf.len() {
                            let _ = this.poll_flush_wbuf(cx)?;
                        }
                    }
                    CT_ALERT => {
                        this.read_eof = true;
                        let b = &this.rb.buf[pstart..pstart + n];
                        if b.get(1) == Some(&0) {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(remote_alert(b)));
                    }
                    t => return Poll::Ready(Err(tls_err(format!("tls: unexpected inner record type {t}")))),
                }
                continue;
            }
            let n = ready!(this.rb.poll_fill(&mut this.io, cx))?;
            if n == 0 {
                if this.rb.pos == this.rb.end {
                    // EOF without close_notify: Go reports io.ErrUnexpectedEOF; treat as EOF
                    this.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF")));
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_flush_wbuf(cx))?;
        if this.write_direct {
            return Pin::new(&mut this.io).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(WRITE_CHUNK);
        for chunk in buf[..n].chunks(MAX_PLAINTEXT) {
            this.wprot.seal(CT_APPDATA, chunk, &mut this.wbuf);
        }
        if let Poll::Ready(Err(e)) = this.poll_flush_wbuf(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.write_direct {
            ready!(this.poll_flush_wbuf(cx))?;
            return Pin::new(&mut this.io).poll_write_vectored(cx, bufs);
        }
        // coalesce small slices into records
        let total: usize = bufs.iter().map(|b| b.len()).sum();
        if total <= WRITE_CHUNK && bufs.len() > 1 {
            ready!(this.poll_flush_wbuf(cx))?;
            let mut tmp = Vec::with_capacity(total);
            for b in bufs {
                tmp.extend_from_slice(b);
            }
            for chunk in tmp.chunks(MAX_PLAINTEXT) {
                this.wprot.seal(CT_APPDATA, chunk, &mut this.wbuf);
            }
            if let Poll::Ready(Err(e)) = this.poll_flush_wbuf(cx) {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(total));
        }
        let first = bufs.iter().find(|b| !b.is_empty()).map(|b| &**b).unwrap_or(&[]);
        Pin::new(this).poll_write(cx, first)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_flush_wbuf(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_flush_wbuf(cx))?;
        if !this.close_sent && !this.write_direct {
            this.close_sent = true;
            this.wprot.seal(CT_ALERT, &[1, 0], &mut this.wbuf);
            ready!(this.poll_flush_wbuf(cx))?;
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}
