//! Chunked AEAD stream shared by Shadowsocks AEAD (legacy), Shadowsocks 2022
//! and Snell v1-v3.
//!
//! Wire format of a chunk: `seal(len_be16) || seal(payload)`, nonces are
//! little-endian counters starting at zero, one increment per seal.
//!
//! Hot path design: the writer seals up to [`WRITE_BATCH`] bytes of
//! plaintext per `poll_write` into one reusable buffer and hands it to the
//! socket in a single write (salt, request header and first payload are
//! coalesced). The reader pulls large blocks from the socket and decrypts
//! chunks in place, so there is no per-chunk allocation on either side.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::crypto::{
    blake3_derive, fill_random, hkdf_sha1, session_key_2022, Aead, AeadCounter, AeadKind, AesBlock, TAG_LEN,
};

/// Legacy / Snell maximum payload per chunk.
pub const LEGACY_MAX_PAYLOAD: usize = 0x3FFF;
/// sing-shadowsocks2 2022 writer: `buf.BufferSize - 2 - 2*16`.
pub const SS2022_MAX_PAYLOAD: usize = 32 * 1024 - 2 - 2 * TAG_LEN;
/// Plaintext sealed per `poll_write` call (several chunks, one syscall).
pub const WRITE_BATCH: usize = 64 * 1024;
fn write_batch() -> usize {
    static B: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *B.get_or_init(|| std::env::var("PROXY_SS_WRITE_BATCH").ok().and_then(|s| s.parse().ok()).unwrap_or(WRITE_BATCH))
}

const MAX_PADDING_2022: usize = 900;

/// How session keys are derived from the salt.
#[derive(Clone)]
pub enum Kdf {
    /// HKDF-SHA1(master, salt, "ss-subkey") — Shadowsocks AEAD.
    Hkdf(Vec<u8>),
    /// Argon2id(psk, salt, t=3, m=8, p=1)[:key_len] — Snell.
    Argon2(Vec<u8>),
    /// BLAKE3 derive_key("shadowsocks 2022 session subkey", psk || salt).
    Blake3(Vec<u8>),
}

/// Extensible identity headers (Shadowsocks 2022 multi-user).
pub struct Eih {
    /// identity PSKs (all but the last key)
    pub ipsks: Vec<Vec<u8>>,
    /// blake3(psk[i+1])[..16] for each identity PSK
    pub hashes: Vec<[u8; 16]>,
}

pub struct AeadConfig {
    pub kind: AeadKind,
    pub salt_len: usize,
    pub kdf: Kdf,
    /// Shadowsocks 2022 framing (headers, timestamps, padding).
    pub ss2022: bool,
    pub eih: Option<Eih>,
    pub max_payload: usize,
    /// Snell: length is masked with 0x3FFF and a zero chunk means EOF.
    pub snell: bool,
}

impl AeadConfig {
    pub fn derive(&self, salt: &[u8]) -> io::Result<Aead> {
        let kl = self.kind.key_len();
        let key = match &self.kdf {
            Kdf::Hkdf(master) => {
                let mut k = vec![0u8; kl];
                hkdf_sha1(master, salt, &mut k);
                k
            }
            Kdf::Argon2(psk) => snell_kdf(psk, salt, kl),
            Kdf::Blake3(psk) => session_key_2022(psk, salt, kl),
        };
        Aead::new(self.kind, &key)
    }
}

pub fn snell_kdf(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let params = argon2::Params::new(8, 3, 1, Some(32)).expect("argon2 params");
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = [0u8; 32];
    a.hash_password_into(psk, salt, &mut out).expect("argon2");
    out[..key_len].to_vec()
}

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RPhase {
    Salt,
    /// 2022 fixed response header chunk (1 + 8 + salt + 2)
    Fixed,
    Len,
    Payload(usize),
    Eof,
}

/// Chunked AEAD stream over `S`.
pub struct AeadStream<S> {
    inner: S,
    cfg: Arc<AeadConfig>,
    // ---- write side
    enc: Option<AeadCounter>,
    /// plaintext request header to send with the first payload
    header: Vec<u8>,
    header_sent: bool,
    hdr_flush: bool,
    request_salt: Vec<u8>,
    out: Vec<u8>,
    out_pos: usize,
    ack: Option<usize>,
    // ---- read side
    dec: Option<AeadCounter>,
    rbuf: Vec<u8>,
    rpos: usize,
    rend: usize,
    pstart: usize,
    pend: usize,
    phase: RPhase,
    /// a zero-length chunk was received (Snell half close)
    pub peer_zero_chunk: bool,
}

impl<S> AeadStream<S> {
    /// `header` is the plaintext prefix (e.g. the SOCKS address) written
    /// together with the first payload.
    pub fn new(inner: S, cfg: Arc<AeadConfig>, header: Vec<u8>) -> Self {
        let rcap = if cfg.snell { 2 * (LEGACY_MAX_PAYLOAD + 2 + 2 * TAG_LEN) + 64 } else { 2 * (0xFFFF + 2 + 2 * TAG_LEN) };
        AeadStream {
            inner,
            cfg,
            enc: None,
            header,
            header_sent: false,
            hdr_flush: false,
            request_salt: Vec::new(),
            out: Vec::with_capacity(WRITE_BATCH + 4096),
            out_pos: 0,
            ack: None,
            dec: None,
            rbuf: vec![0u8; rcap.max(64 * 1024)],
            rpos: 0,
            rend: 0,
            pstart: 0,
            pend: 0,
            phase: RPhase::Salt,
            peer_zero_chunk: false,
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Queue a plaintext prefix (Snell reuse: next request header).
    pub fn set_header(&mut self, header: Vec<u8>) {
        self.header = header;
        self.header_sent = false;
    }

    /// Reset the reader for a new response on a reused connection
    /// (keeps the session keys).
    pub fn reset_peer_zero(&mut self) {
        self.peer_zero_chunk = false;
        if self.phase == RPhase::Eof {
            self.phase = RPhase::Len;
        }
    }

    /// Seal `data` as one or more chunks into `out`.
    fn seal_chunks(enc: &mut AeadCounter, out: &mut Vec<u8>, data: &[u8], max: usize) {
        let mut rest = data;
        loop {
            let n = rest.len().min(max);
            let base = out.len();
            out.resize(base + 2 + TAG_LEN + n + TAG_LEN, 0);
            out[base] = (n >> 8) as u8;
            out[base + 1] = n as u8;
            enc.seal(&mut out[base..base + 2 + TAG_LEN], 2);
            let p = base + 2 + TAG_LEN;
            out[p..p + n].copy_from_slice(&rest[..n]);
            enc.seal(&mut out[p..p + n + TAG_LEN], n);
            rest = &rest[n..];
            if rest.is_empty() {
                break;
            }
        }
    }

    /// Seal a zero-length chunk (Snell half close).
    pub fn queue_zero_chunk(&mut self) -> io::Result<()> {
        self.ensure_writer()?;
        let enc = self.enc.as_mut().unwrap();
        let base = self.out.len();
        self.out.resize(base + 2 + TAG_LEN, 0);
        enc.seal(&mut self.out[base..], 2);
        Ok(())
    }

    fn ensure_writer(&mut self) -> io::Result<()> {
        if self.enc.is_some() {
            return Ok(());
        }
        let sl = self.cfg.salt_len;
        let mut salt = vec![0u8; sl];
        fill_random(&mut salt);
        let aead = self.cfg.derive(&salt)?;
        self.out.extend_from_slice(&salt);
        if self.cfg.ss2022 {
            if let Some(eih) = &self.cfg.eih {
                for (i, ipsk) in eih.ipsks.iter().enumerate() {
                    let mut material = Vec::with_capacity(sl * 2);
                    material.extend_from_slice(ipsk);
                    material.extend_from_slice(&salt);
                    let mut subkey = vec![0u8; sl];
                    blake3_derive("shadowsocks 2022 identity subkey", &material, &mut subkey);
                    let blk = AesBlock::new(&subkey)?;
                    let mut h = eih.hashes[i];
                    blk.encrypt(&mut h);
                    self.out.extend_from_slice(&h);
                }
            }
        }
        self.request_salt = salt;
        self.enc = Some(AeadCounter::new(aead));
        Ok(())
    }

    /// Encode as much of `data` as fits in one batch; returns consumed bytes.
    fn encode(&mut self, data: &[u8]) -> io::Result<usize> {
        let first = self.enc.is_none();
        self.ensure_writer()?;
        let max = self.cfg.max_payload;
        if first && self.cfg.ss2022 {
            return self.encode_2022_request(data);
        }
        let take = data.len().min(write_batch());
        let enc = self.enc.as_mut().unwrap();
        if !self.header_sent {
            self.header_sent = true;
            if !self.header.is_empty() {
                // coalesce header + first payload into the first chunk(s)
                let mut first_chunk = std::mem::take(&mut self.header);
                let room = max.saturating_sub(first_chunk.len());
                let n = take.min(room);
                first_chunk.extend_from_slice(&data[..n]);
                Self::seal_chunks(enc, &mut self.out, &first_chunk, max);
                if take > n {
                    Self::seal_chunks(enc, &mut self.out, &data[n..take], max);
                }
                return Ok(take);
            }
        }
        if take > 0 {
            Self::seal_chunks(enc, &mut self.out, &data[..take], max);
        }
        Ok(take)
    }

    /// Shadowsocks 2022 request: fixed header chunk + variable header chunk
    /// (address, padding, initial payload) — sing-shadowsocks2 `writeRequest`.
    fn encode_2022_request(&mut self, payload: &[u8]) -> io::Result<usize> {
        self.header_sent = true;
        let addr = std::mem::take(&mut self.header);
        let sl = self.cfg.salt_len;
        let enc = self.enc.as_mut().unwrap();
        let padding = if payload.len() < MAX_PADDING_2022 { rand::thread_rng().gen_range(1..=MAX_PADDING_2022) } else { 0 };
        // requestBuffer is a 32 KiB buffer: salt + EIH + fixed chunk + variable chunk
        let eih_len = self.cfg.eih.as_ref().map(|e| e.ipsks.len() * 16).unwrap_or(0);
        let used = sl + eih_len + 11 + TAG_LEN;
        let var_wo_payload = addr.len() + 2 + padding;
        let free = (32 * 1024usize).saturating_sub(used);
        let max_payload = free.saturating_sub(var_wo_payload + TAG_LEN);
        let plen = payload.len().min(max_payload);
        let var_len = var_wo_payload + plen;
        // fixed-length header
        let base = self.out.len();
        self.out.resize(base + 11 + TAG_LEN, 0);
        {
            let f = &mut self.out[base..];
            f[0] = 0; // HeaderTypeClient
            f[1..9].copy_from_slice(&unix_now().to_be_bytes());
            f[9..11].copy_from_slice(&(var_len as u16).to_be_bytes());
        }
        enc.seal(&mut self.out[base..base + 11 + TAG_LEN], 11);
        // variable-length header
        let vb = self.out.len();
        self.out.reserve(var_len + TAG_LEN);
        self.out.extend_from_slice(&addr);
        self.out.extend_from_slice(&(padding as u16).to_be_bytes());
        let ps = self.out.len();
        self.out.resize(ps + padding, 0);
        self.out.extend_from_slice(&payload[..plen]);
        self.out.resize(vb + var_len + TAG_LEN, 0);
        enc.seal(&mut self.out[vb..vb + var_len + TAG_LEN], var_len);
        // remaining payload as normal chunks (bounded batch)
        let total = payload.len().min(plen + WRITE_BATCH);
        if total > plen {
            let max = self.cfg.max_payload;
            Self::seal_chunks(enc, &mut self.out, &payload[plen..total], max);
        }
        Ok(total)
    }
}

impl<S: AsyncWrite + Unpin> AeadStream<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.out[self.out_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_pos += n;
        }
        self.out.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }

    /// Make sure the request header went out before reading (a protocol
    /// whose server speaks first must not wait for our first payload).
    /// Never waits on pending payload writes, so a full send buffer cannot
    /// block reading.
    fn poll_send_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.header_sent && self.out.is_empty() {
            self.encode(&[])?;
            self.hdr_flush = true;
        }
        if self.hdr_flush {
            ready!(self.poll_drain(cx))?;
            self.hdr_flush = false;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_send_all(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.header_sent && self.out.is_empty() {
            self.encode(&[])?;
        }
        ready!(self.poll_drain(cx))?;
        self.hdr_flush = false;
        Poll::Ready(Ok(()))
    }
}

fn eof_err(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, msg.to_string())
}

impl<S> AeadStream<S> {
    /// Whether the next complete chunk is already in the raw buffer.
    fn chunk_buffered(&self) -> bool {
        let have = self.rend - self.rpos;
        match self.phase {
            RPhase::Len => {
                if have < 2 + TAG_LEN {
                    return false;
                }
                // cannot know the payload size without decrypting; decrypting
                // the length is cheap and the state machine handles a short
                // payload by waiting, so only require a plausible minimum
                have >= 2 + TAG_LEN + TAG_LEN
            }
            RPhase::Payload(len) => have >= len + TAG_LEN,
            _ => false,
        }
    }
}

/// Smallest free tail worth handing to a socket read.
const MIN_READ: usize = 16 * 1024 + 64;

impl<S: AsyncRead + AsyncWrite + Unpin> AeadStream<S> {
    /// Ensure at least `need` raw bytes are buffered. Returns Ok(false) on a
    /// clean EOF with nothing buffered.
    fn poll_fill(&mut self, cx: &mut Context<'_>, need: usize) -> Poll<io::Result<bool>> {
        while self.rend - self.rpos < need {
            // compact (plaintext is always consumed before we get here) when
            // the chunk would not fit, or when the free tail is so small
            // that the next socket read would be a tiny one; the copy is at
            // most one partial chunk and saves syscalls
            if self.rbuf.len() - self.rpos < need || self.rbuf.len() - self.rend < MIN_READ.max(need) {
                self.rbuf.copy_within(self.rpos..self.rend, 0);
                self.rend -= self.rpos;
                self.rpos = 0;
                if self.rbuf.len() < need {
                    self.rbuf.resize(need, 0);
                }
            }
            let mut rb = ReadBuf::new(&mut self.rbuf[self.rend..]);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                if self.rend == self.rpos {
                    return Poll::Ready(Ok(false));
                }
                return Poll::Ready(Err(eof_err("unexpected EOF")));
            }
            self.rend += n;
        }
        Poll::Ready(Ok(true))
    }

    /// Decrypt the next chunk; on success `pstart..pend` holds plaintext
    /// (possibly empty). Returns Ok(false) on EOF.
    fn poll_next_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        loop {
            match self.phase {
                RPhase::Eof => return Poll::Ready(Ok(false)),
                RPhase::Salt => {
                    let sl = self.cfg.salt_len;
                    if !ready!(self.poll_fill(cx, sl))? {
                        return Poll::Ready(Ok(false));
                    }
                    let aead = self.cfg.derive(&self.rbuf[self.rpos..self.rpos + sl])?;
                    self.rpos += sl;
                    self.dec = Some(AeadCounter::new(aead));
                    self.phase = if self.cfg.ss2022 { RPhase::Fixed } else { RPhase::Len };
                }
                RPhase::Fixed => {
                    let sl = self.cfg.salt_len;
                    let fl = 1 + 8 + sl + 2;
                    if !ready!(self.poll_fill(cx, fl + TAG_LEN))? {
                        return Poll::Ready(Err(eof_err("unexpected EOF")));
                    }
                    let dec = self.dec.as_mut().unwrap();
                    let b = &mut self.rbuf[self.rpos..self.rpos + fl + TAG_LEN];
                    dec.open(b)?;
                    if b[0] != 1 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("bad header type: expected 1, got {}", b[0]),
                        )));
                    }
                    let epoch = u64::from_be_bytes(b[1..9].try_into().unwrap());
                    let diff = (unix_now() as i64 - epoch as i64).abs();
                    if diff > 30 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("bad timestamp: received {epoch}, diff {diff}s"),
                        )));
                    }
                    if b[9..9 + sl] != self.request_salt[..] {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "bad request salt")));
                    }
                    let len = u16::from_be_bytes([b[9 + sl], b[10 + sl]]) as usize;
                    self.rpos += fl + TAG_LEN;
                    self.phase = RPhase::Payload(len);
                }
                RPhase::Len => {
                    if !ready!(self.poll_fill(cx, 2 + TAG_LEN))? {
                        return Poll::Ready(Ok(false));
                    }
                    let dec = self.dec.as_mut().unwrap();
                    let b = &mut self.rbuf[self.rpos..self.rpos + 2 + TAG_LEN];
                    dec.open(b)?;
                    let mut len = u16::from_be_bytes([b[0], b[1]]) as usize;
                    self.rpos += 2 + TAG_LEN;
                    if self.cfg.snell {
                        len &= 0x3FFF;
                        if len == 0 {
                            self.peer_zero_chunk = true;
                            self.phase = RPhase::Eof;
                            return Poll::Ready(Ok(false));
                        }
                    }
                    self.phase = RPhase::Payload(len);
                }
                RPhase::Payload(len) => {
                    if !ready!(self.poll_fill(cx, len + TAG_LEN))? {
                        return Poll::Ready(Err(eof_err("unexpected EOF")));
                    }
                    let dec = self.dec.as_mut().unwrap();
                    let b = &mut self.rbuf[self.rpos..self.rpos + len + TAG_LEN];
                    dec.open(b)?;
                    self.pstart = self.rpos;
                    self.pend = self.rpos + len;
                    self.rpos += len + TAG_LEN;
                    self.phase = RPhase::Len;
                    return Poll::Ready(Ok(true));
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for AeadStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.header_sent || this.hdr_flush {
            ready!(this.poll_send_header(cx))?;
        }
        let mut copied = false;
        loop {
            if this.pstart < this.pend {
                let n = (this.pend - this.pstart).min(buf.remaining());
                buf.put_slice(&this.rbuf[this.pstart..this.pstart + n]);
                this.pstart += n;
                copied = true;
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
            }
            // keep filling the caller's buffer from chunks that are already
            // buffered, without touching the socket again
            if copied && !this.chunk_buffered() {
                return Poll::Ready(Ok(()));
            }
            match this.poll_next_chunk(cx) {
                Poll::Ready(Ok(true)) => {}
                Poll::Ready(Ok(false)) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(e)) => {
                    if copied {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    if copied {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for AeadStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.out_pos < this.out.len() {
            ready!(this.poll_drain(cx))?;
        } else if !this.out.is_empty() {
            this.out.clear();
            this.out_pos = 0;
        }
        if let Some(n) = this.ack.take() {
            return Poll::Ready(Ok(n));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = this.encode(buf)?;
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                this.ack = Some(n);
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_send_all(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_send_all(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AeadStream<S> {
    /// Snell: send a zero chunk (half close of a reusable request).
    pub fn poll_write_zero_chunk(&mut self, cx: &mut Context<'_>, queued: &mut bool) -> Poll<io::Result<()>> {
        if !*queued {
            ready!(self.poll_send_all(cx))?;
            self.queue_zero_chunk()?;
            *queued = true;
        }
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    /// Snell UDP: write one packet as exactly one chunk.
    pub fn poll_write_packet(&mut self, cx: &mut Context<'_>, pkt: &[u8], queued: &mut bool) -> Poll<io::Result<()>> {
        if !*queued {
            if self.out_pos < self.out.len() {
                ready!(self.poll_drain(cx))?;
            }
            self.ensure_writer()?;
            let enc = self.enc.as_mut().unwrap();
            if !self.header_sent {
                // the request header is its own chunk (mihomo writes it separately)
                self.header_sent = true;
                let h = std::mem::take(&mut self.header);
                if !h.is_empty() {
                    Self::seal_chunks(enc, &mut self.out, &h, LEGACY_MAX_PAYLOAD);
                }
            }
            Self::seal_chunks(enc, &mut self.out, pkt, pkt.len().max(1));
            *queued = true;
        }
        self.poll_drain(cx)
    }

    /// Read exactly one chunk's plaintext into `buf` (datagram semantics).
    pub fn poll_read_packet(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        if !self.header_sent || self.hdr_flush {
            ready!(self.poll_send_header(cx))?;
        }
        loop {
            if self.pstart < self.pend {
                let n = (self.pend - self.pstart).min(buf.len());
                buf[..n].copy_from_slice(&self.rbuf[self.pstart..self.pstart + n]);
                self.pstart = self.pend; // drop the rest of an oversized packet
                return Poll::Ready(Ok(n));
            }
            if !ready!(self.poll_next_chunk(cx))? {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
        }
    }
}
