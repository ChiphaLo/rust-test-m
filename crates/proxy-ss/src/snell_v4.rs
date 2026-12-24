//! Snell v4 framing (mihomo `transport/snell/v4.go`): AES-128-GCM keyed by
//! Argon2id(psk, salt), per-frame encrypted 7-byte headers, an initial
//! bit-balanced padding block mixed into the first frame, and a payload
//! limit that grows from ~1 KiB to 16 KiB.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};

use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::aead_stream::snell_kdf;
use crate::crypto::{fill_random, Aead, AeadCounter, AeadKind, TAG_LEN};

const SALT: usize = 16;
const HDR_PLAIN: usize = 7;
const HDR_CIPHER: usize = HDR_PLAIN + TAG_LEN;
const FRAME_SIZE: usize = 1460;
const MAX_LEN: usize = 0x3FFF;

fn v4_aead(psk: &[u8], salt: &[u8]) -> io::Result<Aead> {
    Aead::new(AeadKind::Aes128Gcm, &snell_kdf(psk, salt, 16))
}

fn swap_padding(padding: &mut [u8], payload: &mut [u8]) {
    let limit = padding.len().min(payload.len());
    let mut i = 0;
    while i < limit {
        std::mem::swap(&mut padding[i], &mut payload[i]);
        i += 2;
    }
}

fn make_padding(payload_cipher: &[u8], len: usize) -> Vec<u8> {
    let random = |l: usize| {
        let mut p = vec![0u8; l];
        fill_random(&mut p);
        p
    };
    if len == 0 {
        return Vec::new();
    }
    let limit = payload_cipher.len() & !3;
    let ones: usize = payload_cipher[..limit].iter().map(|b| b.count_ones() as usize).sum();
    let zeros = (8 * payload_cipher.len()) as isize - ones as isize;
    if zeros <= 0 {
        return random(len);
    }
    let ratio = ones as f64 / zeros as f64;
    if ratio <= 0.5 || ratio >= 1.6 {
        return random(len);
    }
    let base = if (zeros as usize) < ones { 0.4 } else { 1.6 };
    let mut rng = rand::thread_rng();
    let jitter: f64 = (rng.gen::<u64>() >> 11) as f64 / (1u64 << 53) as f64;
    let target_ratio = base + jitter / 10.0;
    let total_bits = 8 * (len + payload_cipher.len());
    let target_ones = (total_bits as f64 * (target_ratio / (target_ratio + 1.0)) - ones as f64) as i64;
    if target_ones < 0 || target_ones > 8 * len as i64 {
        return random(len);
    }
    let total = 8 * len;
    let mut bits = vec![0u8; total];
    for b in bits.iter_mut().take(target_ones as usize) {
        *b = 1;
    }
    for i in (1..total).rev() {
        let j = rng.gen_range(0..=i);
        bits.swap(i, j);
    }
    let mut p = vec![0u8; len];
    for (i, b) in bits.iter().enumerate() {
        if *b == 1 {
            p[i / 8] |= 1 << (i % 8);
        }
    }
    p
}

struct V4Writer {
    enc: AeadCounter,
    salt: [u8; SALT],
    salt_sent: bool,
    initial_padding: u16,
    payload_limit: u16,
    last_write: Option<Instant>,
}

impl V4Writer {
    fn new(psk: &[u8]) -> io::Result<V4Writer> {
        let mut salt = [0u8; SALT];
        fill_random(&mut salt);
        let aead = v4_aead(psk, &salt)?;
        Ok(V4Writer {
            enc: AeadCounter::new(aead),
            salt,
            salt_sent: false,
            initial_padding: (0x100 + rand::thread_rng().gen_range(0..0x100)) as u16,
            payload_limit: 0,
            last_write: None,
        })
    }

    fn next_payload_limit(&mut self) -> usize {
        let now = Instant::now();
        let limit: u16 = match self.last_write {
            None => (FRAME_SIZE as u16 - 55).wrapping_sub(self.initial_padding),
            Some(t) if now.duration_since(t) > Duration::from_secs(30) => (FRAME_SIZE - 39) as u16,
            Some(_) => self.payload_limit,
        };
        self.last_write = Some(now);
        if (limit as usize) <= MAX_LEN - 1 {
            self.payload_limit = (limit as usize + FRAME_SIZE - 39).min(MAX_LEN) as u16;
        } else {
            self.payload_limit = MAX_LEN as u16;
        }
        limit as usize
    }

    fn frame_padding(&self, plen: usize) -> usize {
        if self.salt_sent || plen == 0 {
            0
        } else {
            self.initial_padding as usize
        }
    }

    fn write_frame(&mut self, out: &mut Vec<u8>, payload: &[u8], padding: usize) {
        if !self.salt_sent {
            out.extend_from_slice(&self.salt);
            self.salt_sent = true;
        }
        let hb = out.len();
        out.resize(hb + HDR_CIPHER, 0);
        {
            let h = &mut out[hb..hb + HDR_PLAIN];
            h[0] = 4;
            h[3..5].copy_from_slice(&(padding as u16).to_be_bytes());
            h[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        self.enc.seal(&mut out[hb..hb + HDR_CIPHER], HDR_PLAIN);
        if payload.is_empty() {
            return;
        }
        let pb = out.len();
        out.resize(pb + padding, 0);
        let cb = out.len();
        out.extend_from_slice(payload);
        out.resize(cb + payload.len() + TAG_LEN, 0);
        self.enc.seal(&mut out[cb..cb + payload.len() + TAG_LEN], payload.len());
        if padding > 0 {
            let mut pad = make_padding(&out[cb..], padding);
            let (_, rest) = out.split_at_mut(cb);
            swap_padding(&mut pad, rest);
            out[pb..pb + padding].copy_from_slice(&pad);
        }
    }

    /// v4Writer.Write
    fn write(&mut self, out: &mut Vec<u8>, data: &[u8]) {
        if data.is_empty() {
            self.write_frame(out, &[], 0);
            return;
        }
        let mut written = 0;
        while written < data.len() {
            let mut limit = self.next_payload_limit();
            if limit == 0 || limit > MAX_LEN {
                limit = MAX_LEN;
            }
            let end = (written + limit).min(data.len());
            let pad = self.frame_padding(end - written);
            self.write_frame(out, &data[written..end], pad);
            written = end;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RPhase {
    Salt,
    Header,
    Frame { pad: usize, len: usize },
    Eof,
}

pub struct V4Stream<S> {
    inner: S,
    psk: Vec<u8>,
    w: Option<V4Writer>,
    header: Vec<u8>,
    header_sent: bool,
    hdr_flush: bool,
    out: Vec<u8>,
    out_pos: usize,
    ack: Option<usize>,
    dec: Option<AeadCounter>,
    rbuf: Vec<u8>,
    rpos: usize,
    rend: usize,
    pstart: usize,
    pend: usize,
    phase: RPhase,
    pub peer_zero_chunk: bool,
}

const BATCH: usize = 64 * 1024;

impl<S> V4Stream<S> {
    pub fn new(inner: S, psk: Vec<u8>, header: Vec<u8>) -> Self {
        V4Stream {
            inner,
            psk,
            w: None,
            header,
            header_sent: false,
            hdr_flush: false,
            out: Vec::with_capacity(BATCH + 4096),
            out_pos: 0,
            ack: None,
            dec: None,
            rbuf: vec![0u8; 2 * (2 * MAX_LEN + HDR_CIPHER + TAG_LEN) + 64],
            rpos: 0,
            rend: 0,
            pstart: 0,
            pend: 0,
            phase: RPhase::Salt,
            peer_zero_chunk: false,
        }
    }

    pub fn set_header(&mut self, header: Vec<u8>) {
        self.header = header;
        self.header_sent = false;
    }

    pub fn reset_peer_zero(&mut self) {
        self.peer_zero_chunk = false;
        if self.phase == RPhase::Eof {
            self.phase = RPhase::Header;
        }
    }

    fn writer(&mut self) -> io::Result<&mut V4Writer> {
        if self.w.is_none() {
            self.w = Some(V4Writer::new(&self.psk)?);
        }
        Ok(self.w.as_mut().unwrap())
    }

    fn encode(&mut self, data: &[u8]) -> io::Result<usize> {
        let take = data.len().min(BATCH);
        let mut out = std::mem::take(&mut self.out);
        if !self.header_sent {
            self.header_sent = true;
            let mut first = std::mem::take(&mut self.header);
            if !first.is_empty() || take == 0 {
                first.extend_from_slice(&data[..take]);
                if !first.is_empty() {
                    self.writer()?.write(&mut out, &first);
                }
                self.out = out;
                return Ok(take);
            }
        }
        if take > 0 {
            self.writer()?.write(&mut out, &data[..take]);
        }
        self.out = out;
        Ok(take)
    }

    pub fn queue_zero_chunk(&mut self) -> io::Result<()> {
        let mut out = std::mem::take(&mut self.out);
        self.writer()?.write_frame(&mut out, &[], 0);
        self.out = out;
        Ok(())
    }
}

impl<S: AsyncWrite + Unpin> V4Stream<S> {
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

    pub fn poll_write_zero_chunk(&mut self, cx: &mut Context<'_>, queued: &mut bool) -> Poll<io::Result<()>> {
        if !*queued {
            ready!(self.poll_send_all(cx))?;
            self.queue_zero_chunk()?;
            *queued = true;
        }
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    /// `WritePacketFrame`: one packet, one frame (the header, if pending,
    /// goes first as its own write).
    pub fn poll_write_packet(&mut self, cx: &mut Context<'_>, pkt: &[u8], queued: &mut bool) -> Poll<io::Result<()>> {
        if !*queued {
            if pkt.len() > MAX_LEN {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidInput, "snell v4 frame too large")));
            }
            if self.out_pos < self.out.len() {
                ready!(self.poll_drain(cx))?;
            }
            let mut out = std::mem::take(&mut self.out);
            if !self.header_sent {
                self.header_sent = true;
                let h = std::mem::take(&mut self.header);
                if !h.is_empty() {
                    self.writer()?.write(&mut out, &h);
                }
            }
            let w = self.writer()?;
            let pad = w.frame_padding(pkt.len());
            w.write_frame(&mut out, pkt, pad);
            self.out = out;
            *queued = true;
        }
        self.poll_drain(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> V4Stream<S> {
    fn poll_fill(&mut self, cx: &mut Context<'_>, need: usize) -> Poll<io::Result<bool>> {
        while self.rend - self.rpos < need {
            if self.rbuf.len() - self.rpos < need || self.rbuf.len() - self.rend < (16 * 1024).max(need) {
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
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.rend += n;
        }
        Poll::Ready(Ok(true))
    }

    fn poll_next_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        loop {
            match self.phase {
                RPhase::Eof => return Poll::Ready(Ok(false)),
                RPhase::Salt => {
                    if !ready!(self.poll_fill(cx, SALT))? {
                        return Poll::Ready(Ok(false));
                    }
                    let aead = v4_aead(&self.psk, &self.rbuf[self.rpos..self.rpos + SALT])?;
                    self.rpos += SALT;
                    self.dec = Some(AeadCounter::new(aead));
                    self.phase = RPhase::Header;
                }
                RPhase::Header => {
                    if !ready!(self.poll_fill(cx, HDR_CIPHER))? {
                        return Poll::Ready(Ok(false));
                    }
                    let b = &mut self.rbuf[self.rpos..self.rpos + HDR_CIPHER];
                    let n = self.dec.as_mut().unwrap().open(b)?;
                    if n != HDR_PLAIN || b[0] != 4 {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "snell v4 invalid frame header")));
                    }
                    let pad = u16::from_be_bytes([b[3], b[4]]) as usize;
                    let len = u16::from_be_bytes([b[5], b[6]]) as usize;
                    self.rpos += HDR_CIPHER;
                    if len == 0 {
                        if pad != 0 {
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "snell v4 zero chunk with padding")));
                        }
                        self.peer_zero_chunk = true;
                        self.phase = RPhase::Eof;
                        return Poll::Ready(Ok(false));
                    }
                    if len > MAX_LEN || pad > MAX_LEN {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "snell v4 frame too large")));
                    }
                    self.phase = RPhase::Frame { pad, len };
                }
                RPhase::Frame { pad, len } => {
                    let total = pad + len + TAG_LEN;
                    if !ready!(self.poll_fill(cx, total))? {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    let f = &mut self.rbuf[self.rpos..self.rpos + total];
                    if pad > 0 {
                        let (p, c) = f.split_at_mut(pad);
                        swap_padding(p, c);
                    }
                    self.dec.as_mut().unwrap().open(&mut f[pad..])?;
                    self.pstart = self.rpos + pad;
                    self.pend = self.pstart + len;
                    self.rpos += total;
                    self.phase = RPhase::Header;
                    return Poll::Ready(Ok(true));
                }
            }
        }
    }

    pub fn poll_read_packet(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        if !self.header_sent || self.hdr_flush {
            ready!(self.poll_send_header(cx))?;
        }
        loop {
            if self.pstart < self.pend {
                let n = (self.pend - self.pstart).min(buf.len());
                buf[..n].copy_from_slice(&self.rbuf[self.pstart..self.pstart + n]);
                self.pstart = self.pend;
                return Poll::Ready(Ok(n));
            }
            if !ready!(self.poll_next_frame(cx))? {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for V4Stream<S> {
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
            if copied && this.rend - this.rpos < HDR_CIPHER + 1 {
                return Poll::Ready(Ok(()));
            }
            match this.poll_next_frame(cx) {
                Poll::Ready(Ok(true)) => {}
                Poll::Ready(Ok(false)) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(e)) => return Poll::Ready(if copied { Ok(()) } else { Err(e) }),
                Poll::Pending => return if copied { Poll::Ready(Ok(())) } else { Poll::Pending },
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for V4Stream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.out_pos < this.out.len() {
            ready!(this.poll_drain(cx))?;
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
