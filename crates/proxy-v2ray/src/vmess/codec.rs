//! VMess body framing (sing-vmess CreateReader / CreateWriter): chunk
//! stream with optional SHAKE128 length masking, global padding,
//! authenticated length, AEAD (AES-128-GCM / ChaCha20-Poly1305), legacy
//! AES-128-CFB with FNV checksums, and the raw "none" TCP mode.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use aes::cipher::KeyIvInit;
use bytes::{Buf, BytesMut};
use rand::RngCore;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use proxy_core::BoxStream;

use super::crypto::{chacha_key, fnv1a32, kdf16};

pub const TAG: usize = 16;
/// sing-vmess `WriteChunkSize`
pub const WRITE_CHUNK: usize = 15000;
/// First TCP chunk: mihomo's server sniffs up to 4 KiB before handing the
/// stream over; keeping the first chunk within that avoids leftovers in its
/// chunk reader.
pub const FIRST_TCP_CHUNK: usize = 4096;
const MAX_WRITE: usize = 64 * 1024;

pub type CfbEnc = cfb_mode::BufEncryptor<aes::Aes128>;
pub type CfbDec = cfb_mode::BufDecryptor<aes::Aes128>;

pub fn new_cfb_enc(key: &[u8; 16], iv: &[u8; 16]) -> CfbEnc {
    CfbEnc::new(key.into(), iv.into())
}
pub fn new_cfb_dec(key: &[u8; 16], iv: &[u8; 16]) -> CfbDec {
    CfbDec::new(key.into(), iv.into())
}

pub struct Shake(sha3::Shake128Reader);

impl Shake {
    pub fn new(seed: &[u8]) -> Shake {
        let mut h = sha3::Shake128::default();
        h.update(seed);
        Shake(h.finalize_xof())
    }
    pub fn next_u16(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.0.read(&mut b);
        u16::from_be_bytes(b)
    }
}

/// An AEAD with a 16-bit counter nonce: `nonce[0..2] = count`, the rest from
/// the IV.
pub struct CounterAead {
    key: LessSafeKey,
    iv: [u8; 12],
    count: u16,
}

impl CounterAead {
    pub fn aes(key: &[u8; 16], iv: &[u8]) -> CounterAead {
        Self::new(&aead::AES_128_GCM, key, iv)
    }
    pub fn chacha(key16: &[u8], iv: &[u8]) -> CounterAead {
        Self::new(&aead::CHACHA20_POLY1305, &chacha_key(key16), iv)
    }
    fn new(alg: &'static aead::Algorithm, key: &[u8], iv: &[u8]) -> CounterAead {
        let mut n = [0u8; 12];
        n.copy_from_slice(&iv[..12]);
        CounterAead { key: LessSafeKey::new(UnboundKey::new(alg, key).expect("aead key")), iv: n, count: 0 }
    }
    fn nonce(&mut self) -> Nonce {
        let mut n = self.iv;
        n[..2].copy_from_slice(&self.count.to_be_bytes());
        self.count = self.count.wrapping_add(1);
        Nonce::assume_unique_for_key(n)
    }
    /// Seal `buf[start..]` in place and append the tag.
    pub fn seal_append(&mut self, buf: &mut Vec<u8>, start: usize) {
        let nonce = self.nonce();
        let tag = self.key.seal_in_place_separate_tag(nonce, Aad::empty(), &mut buf[start..]).expect("seal");
        buf.extend_from_slice(tag.as_ref());
    }
    /// Open `data` (ciphertext || tag) in place; returns the plaintext length.
    pub fn open(&mut self, data: &mut [u8]) -> io::Result<usize> {
        let nonce = self.nonce();
        self.key
            .open_in_place(nonce, Aad::empty(), data)
            .map(|p| p.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "cipher: message authentication failed"))
    }
}

pub enum BodyCipher {
    /// security none (no chunk framing at all for TCP)
    Raw,
    /// security none, chunk framing only (UDP)
    Plain,
    Aead(CounterAead),
    /// aes-128-cfb with FNV-1a checksums
    Legacy,
}

/// Per-direction framing state.
pub struct Framing {
    pub cipher: BodyCipher,
    pub padding: Option<Shake>,
    /// chunk masking source; `mask_from_padding` means it shares `padding`
    pub mask: Option<Shake>,
    pub mask_from_padding: bool,
    pub masking: bool,
    pub auth_len: Option<CounterAead>,
}

pub const OPT_CHUNK_STREAM: u8 = 1;
pub const OPT_CHUNK_MASKING: u8 = 4;
pub const OPT_GLOBAL_PADDING: u8 = 8;
pub const OPT_AUTH_LEN: u8 = 16;

pub const SEC_LEGACY: u8 = 1;
pub const SEC_AES128GCM: u8 = 3;
pub const SEC_CHACHA: u8 = 4;
pub const SEC_NONE: u8 = 5;

impl Framing {
    /// CreateReader / CreateWriter: `key`/`nonce` are this direction's body
    /// key and IV, `req_key`/`req_nonce` the request ones (authenticated
    /// length uses the request key in both directions).
    pub fn new(security: u8, option: u8, key: &[u8; 16], nonce: &[u8; 16], req_key: &[u8; 16], req_nonce: &[u8; 16]) -> Framing {
        let chunk = option & OPT_CHUNK_STREAM != 0;
        let gp = option & OPT_GLOBAL_PADDING != 0;
        let authlen = option & OPT_AUTH_LEN != 0;
        let masking = option & OPT_CHUNK_MASKING != 0;
        let cipher = match security {
            SEC_NONE => {
                if chunk {
                    BodyCipher::Plain
                } else {
                    BodyCipher::Raw
                }
            }
            SEC_LEGACY => {
                if chunk {
                    BodyCipher::Legacy
                } else {
                    BodyCipher::Raw
                }
            }
            SEC_AES128GCM => BodyCipher::Aead(CounterAead::aes(key, nonce)),
            _ => BodyCipher::Aead(CounterAead::chacha(key, nonce)),
        };
        let padding = if gp && chunk { Some(Shake::new(nonce)) } else { None };
        let mut f = Framing { cipher, padding, mask: None, mask_from_padding: false, masking: false, auth_len: None };
        if !chunk {
            return f;
        }
        if authlen && !matches!(f.cipher, BodyCipher::Legacy) {
            let k = kdf16(req_key, b"auth_len", &[]);
            f.auth_len = Some(if security == SEC_CHACHA { CounterAead::chacha(&k, req_nonce) } else { CounterAead::aes(&k, req_nonce) });
        } else if masking {
            f.masking = true;
            if f.padding.is_some() {
                f.mask_from_padding = true;
            } else {
                f.mask = Some(Shake::new(nonce));
            }
        }
        f
    }

    fn next_padding(&mut self) -> usize {
        match &mut self.padding {
            Some(p) => (p.next_u16() % 64) as usize,
            None => 0,
        }
    }

    fn next_mask(&mut self) -> u16 {
        if !self.masking {
            return 0;
        }
        if self.mask_from_padding {
            self.padding.as_mut().unwrap().next_u16()
        } else {
            self.mask.as_mut().unwrap().next_u16()
        }
    }

    pub fn is_raw(&self) -> bool {
        matches!(self.cipher, BodyCipher::Raw)
    }

    /// Append one chunk carrying `p` to `out`. Legacy chunks are left in
    /// plaintext; the caller CFB-encrypts the output.
    pub fn encode_chunk(&mut self, p: &[u8], out: &mut Vec<u8>) {
        if self.auth_len.is_some() {
            let padding = self.next_padding();
            let sealed = p.len() + TAG;
            let data_len = (sealed as u16).wrapping_add(padding as u16).wrapping_sub(TAG as u16);
            let at = out.len();
            out.extend_from_slice(&data_len.to_be_bytes());
            self.auth_len.as_mut().unwrap().seal_append(out, at);
            let st = out.len();
            out.extend_from_slice(p);
            if let BodyCipher::Aead(a) = &mut self.cipher {
                a.seal_append(out, st);
            }
            push_random(out, padding);
            return;
        }
        match &mut self.cipher {
            BodyCipher::Raw => out.extend_from_slice(p),
            BodyCipher::Plain => {
                let padding = self.next_padding();
                let mut size = (p.len() as u16).wrapping_add(padding as u16);
                size ^= self.next_mask();
                out.extend_from_slice(&size.to_be_bytes());
                out.extend_from_slice(p);
                push_random(out, padding);
            }
            BodyCipher::Legacy => {
                let padding = self.next_padding();
                let mut size = ((4 + p.len()) as u16).wrapping_add(padding as u16);
                size ^= self.next_mask();
                out.extend_from_slice(&size.to_be_bytes());
                out.extend_from_slice(&fnv1a32(p).to_be_bytes());
                out.extend_from_slice(p);
                push_random(out, padding);
            }
            BodyCipher::Aead(_) => {
                let padding = self.next_padding();
                let mut size = ((p.len() + TAG) as u16).wrapping_add(padding as u16);
                size ^= self.next_mask();
                out.extend_from_slice(&size.to_be_bytes());
                let st = out.len();
                out.extend_from_slice(p);
                if let BodyCipher::Aead(a) = &mut self.cipher {
                    a.seal_append(out, st);
                }
                push_random(out, padding);
            }
        }
    }
}

fn push_random(out: &mut Vec<u8>, n: usize) {
    if n > 0 {
        let st = out.len();
        out.resize(st + n, 0);
        rand::thread_rng().fill_bytes(&mut out[st..]);
    }
}

/// How the response header is authenticated.
pub enum RespHeader {
    /// AEAD response header (alterId 0)
    Aead { len: CounterAeadOnce, body: CounterAeadOnce },
    /// legacy: 4 bytes under AES-CFB, first byte must equal `check`
    Legacy { dec: Box<CfbDec>, check: u8 },
}

/// A single-shot AES-128-GCM opener with a fixed nonce.
pub struct CounterAeadOnce {
    key: LessSafeKey,
    nonce: [u8; 12],
}

impl CounterAeadOnce {
    pub fn new(key: &[u8; 16], nonce: [u8; 12]) -> Self {
        CounterAeadOnce { key: LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM, key).unwrap()), nonce }
    }
    pub fn open(&self, data: &mut [u8]) -> io::Result<usize> {
        self.key
            .open_in_place(Nonce::assume_unique_for_key(self.nonce), Aad::empty(), data)
            .map(|p| p.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "cipher: message authentication failed"))
    }
}

enum Phase {
    AeadLen,
    AeadHeader(usize),
    LegacyHeader,
    LegacySkip(usize),
    Body,
}

/// Read half state of a VMess connection.
pub struct ReadState {
    framing: Framing,
    resp: Option<RespHeader>,
    phase: Phase,
    /// body CFB (legacy security)
    cfb: Option<Box<CfbDec>>,
    buf: BytesMut,
    dec_upto: usize,
    plain_off: usize,
    plain_len: usize,
    skip_after: usize,
    /// (size including padding, padding) of the chunk being received
    cur: Option<(usize, usize)>,
    eof: bool,
    packet: bool,
}

enum Step {
    Chunk,
    NeedMore,
    Eof,
}

fn bad_len(len: usize, padding: usize) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("bad length chunk: length={len}, padding={padding}"))
}

impl ReadState {
    pub fn new(framing: Framing, resp: RespHeader, body_cfb: Option<Box<CfbDec>>, packet: bool) -> ReadState {
        let phase = match &resp {
            RespHeader::Aead { .. } => Phase::AeadLen,
            RespHeader::Legacy { .. } => Phase::LegacyHeader,
        };
        ReadState {
            framing,
            resp: Some(resp),
            phase,
            cfb: body_cfb,
            buf: BytesMut::with_capacity(32 * 1024),
            dec_upto: 0,
            plain_off: 0,
            plain_len: 0,
            skip_after: 0,
            cur: None,
            eof: false,
            packet,
        }
    }

    fn consume(&mut self, n: usize) {
        self.buf.advance(n);
        self.dec_upto = self.dec_upto.saturating_sub(n);
    }

    fn step(&mut self) -> io::Result<Step> {
        loop {
            match self.phase {
                Phase::AeadLen => {
                    if self.buf.len() < 2 + TAG {
                        return Ok(Step::NeedMore);
                    }
                    let Some(RespHeader::Aead { len, .. }) = &self.resp else { unreachable!() };
                    len.open(&mut self.buf[..2 + TAG])?;
                    let hl = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
                    self.consume(2 + TAG);
                    self.phase = Phase::AeadHeader(hl);
                }
                Phase::AeadHeader(hl) => {
                    if self.buf.len() < hl + TAG {
                        return Ok(Step::NeedMore);
                    }
                    let Some(RespHeader::Aead { body, .. }) = &self.resp else { unreachable!() };
                    body.open(&mut self.buf[..hl + TAG])?;
                    self.consume(hl + TAG);
                    self.resp = None;
                    self.phase = Phase::Body;
                }
                Phase::LegacyHeader => {
                    if self.buf.len() < 4 {
                        return Ok(Step::NeedMore);
                    }
                    let Some(RespHeader::Legacy { dec, check }) = &mut self.resp else { unreachable!() };
                    let mut h = [0u8; 4];
                    h.copy_from_slice(&self.buf[..4]);
                    dec.decrypt(&mut h);
                    if h[0] != *check {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad response header"));
                    }
                    self.consume(4);
                    self.phase = Phase::LegacySkip(h[3] as usize);
                }
                Phase::LegacySkip(n) => {
                    if self.buf.len() < n {
                        return Ok(Step::NeedMore);
                    }
                    self.consume(n);
                    // legacy body continues the header's CFB stream
                    if let Some(RespHeader::Legacy { .. }) = &self.resp {
                        if matches!(self.framing.cipher, BodyCipher::Legacy) && self.cfb.is_none() {
                            if let Some(RespHeader::Legacy { dec, .. }) = self.resp.take() {
                                self.cfb = Some(dec);
                            }
                        }
                    }
                    self.resp = None;
                    self.dec_upto = 0;
                    self.phase = Phase::Body;
                }
                Phase::Body => return self.body_step(),
            }
        }
    }

    fn body_step(&mut self) -> io::Result<Step> {
        if let Some(c) = &mut self.cfb {
            if self.dec_upto < self.buf.len() {
                c.decrypt(&mut self.buf[self.dec_upto..]);
                self.dec_upto = self.buf.len();
            }
        }
        if self.framing.auth_len.is_some() {
            return self.authlen_step();
        }
        if self.framing.is_raw() {
            if self.buf.is_empty() {
                return Ok(Step::NeedMore);
            }
            self.plain_off = 0;
            self.plain_len = self.buf.len();
            self.skip_after = self.buf.len();
            return Ok(Step::Chunk);
        }
        let (size, padding) = match self.cur {
            Some(c) => c,
            None => {
                if self.buf.len() < 2 {
                    return Ok(Step::NeedMore);
                }
                let mut len = u16::from_be_bytes([self.buf[0], self.buf[1]]);
                let padding = self.framing.next_padding();
                len ^= self.framing.next_mask();
                let c = (len as usize, padding);
                self.cur = Some(c);
                c
            }
        };
        if size < padding {
            return Err(bad_len(size, padding));
        }
        let data_len = size - padding;
        if data_len == 0 {
            self.cur = None;
            return Ok(Step::Eof);
        }
        if self.buf.len() < 2 + size {
            if self.buf.capacity() < 2 + size {
                self.buf.reserve(2 + size - self.buf.len());
            }
            return Ok(Step::NeedMore);
        }
        self.cur = None;
        let chunk = &mut self.buf[2..2 + data_len];
        match &mut self.framing.cipher {
            BodyCipher::Aead(a) => {
                let n = a.open(chunk)?;
                self.plain_off = 2;
                self.plain_len = n;
            }
            BodyCipher::Legacy => {
                if data_len < 4 {
                    return Err(bad_len(size, padding));
                }
                let sum = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                if fnv1a32(&chunk[4..]) != sum {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "vmess: invalid chunk checksum"));
                }
                self.plain_off = 6;
                self.plain_len = data_len - 4;
            }
            _ => {
                self.plain_off = 2;
                self.plain_len = data_len;
            }
        }
        self.skip_after = 2 + size;
        Ok(Step::Chunk)
    }

    fn authlen_step(&mut self) -> io::Result<Step> {
        let (size, padding) = match self.cur {
            Some(c) => c,
            None => {
                if self.buf.len() < 2 + TAG {
                    return Ok(Step::NeedMore);
                }
                self.framing.auth_len.as_mut().unwrap().open(&mut self.buf[..2 + TAG])?;
                let len = u16::from_be_bytes([self.buf[0], self.buf[1]]).wrapping_add(TAG as u16) as usize;
                let padding = self.framing.next_padding();
                self.cur = Some((len, padding));
                (len, padding)
            }
        };
        if size < padding {
            return Err(bad_len(size, padding));
        }
        let data_len = size - padding;
        if data_len == 0 {
            self.cur = None;
            return Ok(Step::Eof);
        }
        let hl = 2 + TAG;
        if self.buf.len() < hl + size {
            if self.buf.capacity() < hl + size {
                self.buf.reserve(hl + size - self.buf.len());
            }
            return Ok(Step::NeedMore);
        }
        self.cur = None;
        let chunk = &mut self.buf[hl..hl + data_len];
        let n = match &mut self.framing.cipher {
            BodyCipher::Aead(a) => a.open(chunk)?,
            _ => data_len,
        };
        self.plain_off = hl;
        self.plain_len = n;
        self.skip_after = hl + size;
        Ok(Step::Chunk)
    }

    fn poll_fill<R: AsyncRead + ?Sized>(&mut self, mut inner: Pin<&mut R>, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        if self.buf.capacity() - self.buf.len() < 16 * 1024 {
            self.buf.reserve(64 * 1024);
        }
        let dst = self.buf.spare_capacity_mut();
        let mut rb = ReadBuf::uninit(dst);
        ready!(inner.as_mut().poll_read(cx, &mut rb))?;
        let n = rb.filled().len();
        unsafe { self.buf.set_len(self.buf.len() + n) };
        Poll::Ready(Ok(n))
    }

    pub fn poll_read<R: AsyncRead + ?Sized>(&mut self, mut inner: Pin<&mut R>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let start = out.filled().len();
        loop {
            if self.plain_len > 0 {
                let n = self.plain_len.min(out.remaining());
                out.put_slice(&self.buf[self.plain_off..self.plain_off + n]);
                if self.packet {
                    self.plain_len = 0;
                } else {
                    self.plain_off += n;
                    self.plain_len -= n;
                }
                if self.plain_len == 0 {
                    let k = self.skip_after;
                    self.skip_after = 0;
                    self.consume(k);
                }
                if self.packet || out.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            if self.skip_after > 0 {
                let k = self.skip_after;
                self.skip_after = 0;
                self.consume(k);
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            // raw body with nothing buffered: read straight into the caller
            if matches!(self.phase, Phase::Body) && self.framing.is_raw() && self.buf.is_empty() && self.cfb.is_none() {
                if out.filled().len() > start {
                    return Poll::Ready(Ok(()));
                }
                return inner.as_mut().poll_read(cx, out);
            }
            match self.step()? {
                Step::Chunk => {
                    if self.plain_len == 0 && self.packet {
                        // empty datagram
                        let k = self.skip_after;
                        self.skip_after = 0;
                        self.consume(k);
                        return Poll::Ready(Ok(()));
                    }
                    continue;
                }
                Step::Eof => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Step::NeedMore => {}
            }
            if out.filled().len() > start {
                return Poll::Ready(Ok(()));
            }
            let n = ready!(self.poll_fill(inner.as_mut(), cx))?;
            if n == 0 {
                self.eof = true;
                let partial = !self.buf.is_empty() || !matches!(self.phase, Phase::Body);
                if partial {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                return Poll::Ready(Ok(()));
            }
        }
    }
}

/// Write half state of a VMess connection.
pub struct WriteState {
    waiters: crate::wakers::Waiters,
    /// the read side started sending the header and must finish it
    pub reader_inflight: bool,
    framing: Framing,
    header: Option<Vec<u8>>,
    cfb: Option<Box<CfbEnc>>,
    out: Vec<u8>,
    pos: usize,
    first: bool,
    packet: bool,
}

impl WriteState {
    pub fn new(framing: Framing, header: Vec<u8>, cfb: Option<Box<CfbEnc>>, packet: bool) -> WriteState {
        WriteState { waiters: Default::default(), reader_inflight: false, framing, header: Some(header), cfb, out: Vec::with_capacity(MAX_WRITE + 1024), pos: 0, first: !packet, packet }
    }

    pub fn header_pending(&self) -> bool {
        self.header.is_some()
    }

    pub fn has_pending(&self) -> bool {
        self.pos < self.out.len()
    }

    fn poll_drain<W: AsyncWrite + ?Sized>(&mut self, mut inner: Pin<&mut W>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pos >= self.out.len() {
            return Poll::Ready(Ok(()));
        }
        while self.pos < self.out.len() {
            let n = match inner.as_mut().poll_write(cx, &self.out[self.pos..]) {
                Poll::Ready(r) => r?,
                Poll::Pending => {
                    self.waiters.register(cx.waker());
                    return Poll::Pending;
                }
            };
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pos += n;
        }
        self.out.clear();
        self.pos = 0;
        self.waiters.wake_all();
        Poll::Ready(Ok(()))
    }

    /// Queue the request header alone (a read before any write).
    pub fn poll_send_header<W: AsyncWrite + ?Sized>(&mut self, mut inner: Pin<&mut W>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(h) = self.header.take() {
            self.out.extend_from_slice(&h);
        }
        ready!(self.poll_drain(inner.as_mut(), cx))?;
        inner.poll_flush(cx)
    }

    pub fn poll_write<W: AsyncWrite + ?Sized>(&mut self, mut inner: Pin<&mut W>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        ready!(self.poll_drain(inner.as_mut(), cx))?;
        if buf.is_empty() && !self.packet {
            return Poll::Ready(Ok(0));
        }
        if let Some(h) = self.header.take() {
            self.out.extend_from_slice(&h);
        }
        let take;
        if self.framing.is_raw() {
            if self.out.is_empty() {
                return inner.poll_write(cx, buf);
            }
            take = buf.len().min(MAX_WRITE);
            self.out.extend_from_slice(&buf[..take]);
        } else {
            take = if self.packet { buf.len() } else { buf.len().min(MAX_WRITE) };
            let enc_start = self.out.len();
            let mut p = &buf[..take];
            let max = match self.framing.cipher {
                BodyCipher::Plain => usize::MAX,
                _ => WRITE_CHUNK,
            };
            if p.is_empty() {
                self.framing.encode_chunk(p, &mut self.out);
            }
            while !p.is_empty() {
                let lim = if self.first { FIRST_TCP_CHUNK.min(max) } else { max };
                self.first = false;
                let k = p.len().min(lim);
                self.framing.encode_chunk(&p[..k], &mut self.out);
                p = &p[k..];
            }
            if let Some(c) = &mut self.cfb {
                c.encrypt(&mut self.out[enc_start..]);
            }
        }
        if let Poll::Ready(Err(e)) = self.poll_drain(inner, cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(take))
    }

    pub fn poll_flush<W: AsyncWrite + ?Sized>(&mut self, mut inner: Pin<&mut W>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(inner.as_mut(), cx))?;
        inner.poll_flush(cx)
    }

    pub fn poll_shutdown<W: AsyncWrite + ?Sized>(&mut self, mut inner: Pin<&mut W>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.header.is_some() {
            ready!(self.poll_send_header(inner.as_mut(), cx))?;
        }
        ready!(self.poll_drain(inner.as_mut(), cx))?;
        inner.poll_shutdown(cx)
    }
}

/// A VMess connection as a byte stream (TCP / mux) or, with `packet`, a
/// sequence of chunks where every read returns exactly one datagram.
pub struct VmessStream {
    inner: BoxStream,
    r: ReadState,
    w: WriteState,
}

impl VmessStream {
    pub fn new(inner: BoxStream, r: ReadState, w: WriteState) -> VmessStream {
        VmessStream { inner, r, w }
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.w.header_pending() || this.w.reader_inflight {
            // a read before any write: send the request header first
            this.w.reader_inflight = true;
            match this.w.poll_send_header(Pin::new(&mut this.inner), cx) {
                Poll::Ready(Ok(())) => this.w.reader_inflight = false,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }
        this.r.poll_read(Pin::new(&mut this.inner), cx, buf)
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        this.w.poll_write(Pin::new(&mut this.inner), cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.w.poll_flush(Pin::new(&mut this.inner), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.w.poll_shutdown(Pin::new(&mut this.inner), cx)
    }
}
