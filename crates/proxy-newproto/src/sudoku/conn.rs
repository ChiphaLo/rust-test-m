//! Obfuscated record stream: `sudoku.Conn` / `PackedConn` underneath
//! `crypto.RecordConn`, as built by `buildClientObfsConn` + `NewRecordConn`.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use hmac::{Hmac, Mac};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, CHACHA20_POLY1305};
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::codec::{Encoder, PackedDecoder, PureDecoder};
use super::table::{DirTable, Table};

pub const KEY_UPDATE_AFTER_BYTES: i64 = 32 << 20;
const HDR: usize = 12;
const MAX_BODY: usize = 65535;
const TAG: usize = 16;
const MAX_PLAIN: usize = MAX_BODY - HDR - TAG;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Method {
    None,
    Aes128Gcm,
    Chacha20,
}

impl Method {
    pub fn parse(s: &str) -> Option<Method> {
        match s {
            "none" => Some(Method::None),
            "aes-128-gcm" => Some(Method::Aes128Gcm),
            "chacha20-poly1305" | "" => Some(Method::Chacha20),
            _ => None,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Method::None => "none",
            Method::Aes128Gcm => "aes-128-gcm",
            Method::Chacha20 => "chacha20-poly1305",
        }
    }
}

fn rand_nz32() -> u32 {
    loop {
        let v: u32 = rand::random();
        if v != 0 && v != u32::MAX {
            return v;
        }
    }
}
fn rand_nz64() -> u64 {
    loop {
        let v: u64 = rand::random();
        if v != 0 && v != u64::MAX {
            return v;
        }
    }
}

/// `crypto.RecordConn` traffic state.
struct Record {
    method: Method,
    base_send: Vec<u8>,
    base_recv: Vec<u8>,
    send_key: Option<(u32, LessSafeKey)>,
    recv_key: Option<(u32, LessSafeKey)>,
    send_epoch: u32,
    send_seq: u64,
    send_bytes: i64,
    updates: u32,
    recv_epoch: u32,
    recv_seq: u64,
    recv_init: bool,
}

impl Record {
    fn new(method: Method, send: &[u8], recv: &[u8]) -> Record {
        let mut r = Record {
            method,
            base_send: send.to_vec(),
            base_recv: recv.to_vec(),
            send_key: None,
            recv_key: None,
            send_epoch: 0,
            send_seq: 0,
            send_bytes: 0,
            updates: 0,
            recv_epoch: 0,
            recv_seq: 0,
            recv_init: false,
        };
        r.reset();
        r
    }
    fn reset(&mut self) {
        self.send_epoch = rand_nz32();
        self.send_seq = rand_nz64();
        self.send_bytes = 0;
        self.updates = 0;
        self.recv_epoch = 0;
        self.recv_seq = 0;
        self.recv_init = false;
        self.send_key = None;
        self.recv_key = None;
    }
    fn key_for(method: Method, base: &[u8], epoch: u32) -> LessSafeKey {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(base).expect("hmac key");
        mac.update(b"sudoku-record:");
        mac.update(method.name().as_bytes());
        mac.update(&epoch.to_be_bytes());
        let k = mac.finalize().into_bytes();
        let uk = match method {
            Method::Aes128Gcm => UnboundKey::new(&AES_128_GCM, &k[..16]),
            _ => UnboundKey::new(&CHACHA20_POLY1305, &k[..32]),
        }
        .expect("aead key");
        LessSafeKey::new(uk)
    }
    /// Appends one frame carrying `chunk` (≤ MAX_PLAIN) to `out`.
    fn seal(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        if !matches!(&self.send_key, Some((e, _)) if *e == self.send_epoch) {
            self.send_key = Some((self.send_epoch, Self::key_for(self.method, &self.base_send, self.send_epoch)));
        }
        let key = &self.send_key.as_ref().unwrap().1;
        let mut hdr = [0u8; HDR];
        hdr[..4].copy_from_slice(&self.send_epoch.to_be_bytes());
        hdr[4..].copy_from_slice(&self.send_seq.to_be_bytes());
        self.send_seq = self.send_seq.wrapping_add(1);
        let body = HDR + chunk.len() + TAG;
        let start = out.len();
        out.extend_from_slice(&(body as u16).to_be_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(chunk);
        let tag = key
            .seal_in_place_separate_tag(Nonce::assume_unique_for_key(hdr), Aad::from(hdr), &mut out[start + 2 + HDR..])
            .expect("seal");
        out.extend_from_slice(tag.as_ref());
        // maybeBumpSendEpochLocked
        self.send_bytes += chunk.len() as i64;
        if self.send_bytes >= KEY_UPDATE_AFTER_BYTES * (self.updates as i64 + 1) {
            self.send_epoch = self.send_epoch.wrapping_add(1);
            self.updates += 1;
            self.send_seq = rand_nz64();
        }
    }
    /// Opens the frame body `body` (header + ciphertext + tag) in place and
    /// returns the plaintext length (it starts at offset HDR).
    fn open(&mut self, body: &mut [u8]) -> io::Result<usize> {
        let mut hdr = [0u8; HDR];
        hdr.copy_from_slice(&body[..HDR]);
        let epoch = u32::from_be_bytes(hdr[..4].try_into().unwrap());
        let seq = u64::from_be_bytes(hdr[4..].try_into().unwrap());
        if self.recv_init {
            let bad = |m: String| Err(io::Error::new(io::ErrorKind::InvalidData, m));
            if epoch < self.recv_epoch {
                return bad(format!("replayed epoch: got {epoch} want >={}", self.recv_epoch));
            }
            if epoch == self.recv_epoch && seq != self.recv_seq {
                return bad(format!("out of order: epoch={epoch} got={seq} want={}", self.recv_seq));
            }
            if epoch > self.recv_epoch && epoch - self.recv_epoch > 8 {
                return bad(format!("epoch jump too large: got={} want<=8", epoch - self.recv_epoch));
            }
        }
        if !matches!(&self.recv_key, Some((e, _)) if *e == epoch) {
            self.recv_key = Some((epoch, Self::key_for(self.method, &self.base_recv, epoch)));
        }
        let key = &self.recv_key.as_ref().unwrap().1;
        let pt = key
            .open_in_place(Nonce::assume_unique_for_key(hdr), Aad::from(hdr), &mut body[HDR..])
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("decryption failed: epoch={epoch} seq={seq}: chacha20poly1305: message authentication failed"),
                )
            })?
            .len();
        self.recv_epoch = epoch;
        self.recv_seq = seq.wrapping_add(1);
        self.recv_init = true;
        Ok(pt)
    }
}

enum Down {
    Pure(PureDecoder),
    Packed(PackedDecoder),
}

/// Client side of a Sudoku connection after the obfuscation layers.
pub struct SudokuStream<S> {
    io: S,
    up: Arc<DirTable>,
    down: Arc<DirTable>,
    enc: Encoder,
    dec: Down,
    rec: Record,
    frame: Vec<u8>,
    wbuf: Vec<u8>,
    wpos: usize,
    raw: Box<[u8]>,
    dbuf: Vec<u8>,
    dpos: usize,
    ps: usize,
    pe: usize,
    eof: bool,
}

impl<S> SudokuStream<S> {
    pub fn new(io: S, table: &Table, pmin: i64, pmax: i64, pure_down: bool, method: Method, send: &[u8], recv: &[u8]) -> Self {
        // newClientDownlinkReader: pure → sudoku decode with the opposite
        // table (or the shared one); otherwise packed with the opposite table.
        let dec = if pure_down { Down::Pure(PureDecoder::default()) } else { Down::Packed(PackedDecoder::default()) };
        SudokuStream {
            io,
            up: table.up.clone(),
            down: table.down.clone(),
            enc: Encoder::new(pmin, pmax),
            dec,
            rec: Record::new(method, send, recv),
            frame: Vec::with_capacity(4096),
            wbuf: Vec::with_capacity(16 * 1024),
            wpos: 0,
            raw: vec![0u8; 64 * 1024].into_boxed_slice(),
            dbuf: Vec::with_capacity(80 * 1024),
            dpos: 0,
            ps: 0,
            pe: 0,
            eof: false,
        }
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.io
    }

    /// `RecordConn.Rekey`.
    pub fn rekey(&mut self, send: &[u8], recv: &[u8]) {
        if self.rec.method == Method::None {
            return;
        }
        self.rec.base_send = send.to_vec();
        self.rec.base_recv = recv.to_vec();
        self.rec.reset();
        self.ps = 0;
        self.pe = 0;
    }

    fn encode(&mut self, p: &[u8]) {
        if self.rec.method == Method::None {
            self.enc.encode(&self.up, p, &mut self.wbuf);
            return;
        }
        self.frame.clear();
        self.rec.seal(p, &mut self.frame);
        self.enc.encode(&self.up, &self.frame, &mut self.wbuf);
    }

    /// Moves decoded bytes into the plaintext range; false when a full frame
    /// is not available yet.
    fn next_plain(&mut self) -> io::Result<bool> {
        let avail = self.dbuf.len() - self.dpos;
        if avail == 0 {
            return Ok(false);
        }
        if self.rec.method == Method::None {
            self.ps = self.dpos;
            self.pe = self.dbuf.len();
            self.dpos = self.pe;
            return Ok(true);
        }
        if avail < 2 {
            return Ok(false);
        }
        let body = u16::from_be_bytes([self.dbuf[self.dpos], self.dbuf[self.dpos + 1]]) as usize;
        if body < HDR + TAG {
            let m = if body < HDR { "frame too short" } else { "decryption failed: frame too short" };
            return Err(io::Error::new(io::ErrorKind::InvalidData, m));
        }
        if avail < 2 + body {
            return Ok(false);
        }
        let start = self.dpos + 2;
        let n = self.rec.open(&mut self.dbuf[start..start + body])?;
        self.ps = start + HDR;
        self.pe = self.ps + n;
        self.dpos = start + body;
        Ok(true)
    }

    fn decode_raw(&mut self, n: usize) -> io::Result<()> {
        let chunk = &self.raw[..n];
        match &mut self.dec {
            Down::Pure(d) => d.decode(&self.down, chunk, &mut self.dbuf),
            Down::Packed(d) => d.decode(&self.down.layout, chunk, &mut self.dbuf),
        }
    }
}

impl<S: AsyncWrite + Unpin> SudokuStream<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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

impl<S: AsyncRead + Unpin> AsyncRead for SudokuStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        loop {
            if me.ps < me.pe {
                let n = (me.pe - me.ps).min(buf.remaining());
                buf.put_slice(&me.dbuf[me.ps..me.ps + n]);
                me.ps += n;
                return Poll::Ready(Ok(()));
            }
            if me.next_plain()? {
                continue;
            }
            if me.eof {
                if me.dpos < me.dbuf.len() {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                return Poll::Ready(Ok(()));
            }
            // Compact: plaintext is consumed, keep only the partial frame.
            if me.dpos > 0 {
                me.dbuf.drain(..me.dpos);
                me.dpos = 0;
                me.ps = 0;
                me.pe = 0;
            }
            let mut rb = ReadBuf::new(&mut me.raw);
            ready!(Pin::new(&mut me.io).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                me.eof = true;
                if let Down::Packed(d) = &mut me.dec {
                    d.reset();
                }
                continue;
            }
            me.decode_raw(n)?;
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SudokuStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let me = &mut *self;
        ready!(me.poll_drain(cx))?;
        let n = buf.len().min(MAX_PLAIN);
        me.encode(&buf[..n]);
        match me.poll_drain(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            _ => Poll::Ready(Ok(n)),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_roundtrip_and_rekey_epoch() {
        let mut a = Record::new(Method::Chacha20, &[1u8; 32], &[2u8; 32]);
        let mut b = Record::new(Method::Chacha20, &[2u8; 32], &[1u8; 32]);
        for i in 0..3 {
            let mut f = Vec::new();
            a.seal(&[i as u8; 100], &mut f);
            let mut body = f[2..].to_vec();
            let n = b.open(&mut body).unwrap();
            assert_eq!(&body[HDR..HDR + n], &[i as u8; 100][..]);
        }
        let mut f = Vec::new();
        a.seal(b"x", &mut f);
        let mut body = f[2..].to_vec();
        body[HDR] ^= 1;
        assert!(b.open(&mut body).is_err());
        let mut g = Record::new(Method::Aes128Gcm, &[3u8; 32], &[3u8; 32]);
        let mut f = Vec::new();
        g.seal(b"hello", &mut f);
        let mut body = f[2..].to_vec();
        let n = g.open(&mut body).unwrap();
        assert_eq!(&body[HDR..HDR + n], b"hello");
    }
}
