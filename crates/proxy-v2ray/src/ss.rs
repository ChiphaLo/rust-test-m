//! Shadowsocks AEAD stream layer for trojan `ss-opts` (mihomo
//! transport/shadowsocks/core + shadowaead): salt, HKDF-SHA1 subkey,
//! `[len+tag][payload+tag]` chunks of at most 0x3FFF bytes.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use aes_gcm::aead::AeadInPlace;
use aes_gcm::KeyInit;
use bytes::{Buf, BytesMut};
use md5::Digest;
use rand::RngCore;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use proxy_core::{BoxStream, OptError, OptResult};

const MAX_PAYLOAD: usize = 0x3FFF;
const TAG: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
    Chacha20,
    XChacha20,
    Dummy,
}

#[derive(Clone)]
pub struct SsCipher {
    kind: Kind,
    key: Vec<u8>,
}

/// `core.Kdf` (EVP_BytesToKey with MD5).
pub fn evp_bytes_to_key(password: &str, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < len {
        let mut h = md5::Md5::new();
        h.update(&prev);
        h.update(password.as_bytes());
        prev = h.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(len);
    out
}

impl SsCipher {
    /// `core.PickCipher(method, nil, password)` for the AEAD methods.
    pub fn pick(method: &str, password: &str) -> OptResult<SsCipher> {
        let kind = match method.to_ascii_uppercase().as_str() {
            "DUMMY" => Kind::Dummy,
            "AES-128-GCM" | "AEAD_AES_128_GCM" => Kind::Aes128Gcm,
            "AES-192-GCM" | "AEAD_AES_192_GCM" => Kind::Aes192Gcm,
            "AES-256-GCM" | "AEAD_AES_256_GCM" => Kind::Aes256Gcm,
            "CHACHA20-IETF-POLY1305" | "AEAD_CHACHA20_POLY1305" => Kind::Chacha20,
            "XCHACHA20-IETF-POLY1305" | "AEAD_XCHACHA20_POLY1305" => Kind::XChacha20,
            _ => return Err(OptError("cipher not supported".into())),
        };
        let ks = match kind {
            Kind::Aes128Gcm => 16,
            Kind::Aes192Gcm => 24,
            Kind::Dummy => 0,
            _ => 32,
        };
        Ok(SsCipher { kind, key: evp_bytes_to_key(password, ks) })
    }

    fn salt_size(&self) -> usize {
        self.key.len().max(16)
    }

    fn subkey(&self, salt: &[u8]) -> Aead {
        let hk = hkdf::Hkdf::<sha1::Sha1>::new(Some(salt), &self.key);
        let mut sk = vec![0u8; self.key.len()];
        hk.expand(b"ss-subkey", &mut sk).expect("hkdf");
        match self.kind {
            Kind::Aes128Gcm => Aead::Ring(LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM, &sk).unwrap())),
            Kind::Aes256Gcm => Aead::Ring(LessSafeKey::new(UnboundKey::new(&aead::AES_256_GCM, &sk).unwrap())),
            Kind::Chacha20 => Aead::Ring(LessSafeKey::new(UnboundKey::new(&aead::CHACHA20_POLY1305, &sk).unwrap())),
            Kind::Aes192Gcm => Aead::Aes192(Box::new(aes_gcm::AesGcm::<aes::Aes192, aes_gcm::aead::consts::U12>::new_from_slice(&sk).unwrap())),
            Kind::XChacha20 => Aead::XChacha(Box::new(chacha20poly1305::XChaCha20Poly1305::new_from_slice(&sk).unwrap())),
            Kind::Dummy => unreachable!(),
        }
    }

    pub fn stream(&self, inner: BoxStream) -> BoxStream {
        if self.kind == Kind::Dummy {
            return inner;
        }
        Box::new(SsStream { inner, cipher: self.clone(), enc: None, dec: None, wbuf: Vec::new(), wpos: 0, rbuf: BytesMut::with_capacity(32 * 1024), plain: 0, plain_off: 0, need_len: None, eof: false })
    }
}

enum Aead {
    Ring(LessSafeKey),
    Aes192(Box<aes_gcm::AesGcm<aes::Aes192, aes_gcm::aead::consts::U12>>),
    XChacha(Box<chacha20poly1305::XChaCha20Poly1305>),
}

struct Sealer {
    aead: Aead,
    nonce: [u8; 24],
}

impl Sealer {
    fn new(aead: Aead) -> Sealer {
        Sealer { aead, nonce: [0; 24] }
    }
    fn incr(&mut self) {
        for b in self.nonce.iter_mut() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
    }
    fn seal_append(&mut self, out: &mut Vec<u8>, start: usize) {
        match &self.aead {
            Aead::Ring(k) => {
                let mut n = [0u8; 12];
                n.copy_from_slice(&self.nonce[..12]);
                let tag = k.seal_in_place_separate_tag(Nonce::assume_unique_for_key(n), Aad::empty(), &mut out[start..]).unwrap();
                out.extend_from_slice(tag.as_ref());
            }
            Aead::Aes192(k) => {
                let tag = k.encrypt_in_place_detached(self.nonce[..12].into(), &[], &mut out[start..]).unwrap();
                out.extend_from_slice(&tag);
            }
            Aead::XChacha(k) => {
                let tag = k.encrypt_in_place_detached((&self.nonce).into(), &[], &mut out[start..]).unwrap();
                out.extend_from_slice(&tag);
            }
        }
        self.incr();
    }
    fn open(&mut self, data: &mut [u8]) -> io::Result<usize> {
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "cipher: message authentication failed");
        let n = data.len() - TAG;
        match &self.aead {
            Aead::Ring(k) => {
                let mut nn = [0u8; 12];
                nn.copy_from_slice(&self.nonce[..12]);
                k.open_in_place(Nonce::assume_unique_for_key(nn), Aad::empty(), data).map_err(|_| bad())?;
            }
            Aead::Aes192(k) => {
                let (d, t) = data.split_at_mut(n);
                k.decrypt_in_place_detached(self.nonce[..12].into(), &[], d, (&*t).into()).map_err(|_| bad())?;
            }
            Aead::XChacha(k) => {
                let (d, t) = data.split_at_mut(n);
                k.decrypt_in_place_detached((&self.nonce).into(), &[], d, (&*t).into()).map_err(|_| bad())?;
            }
        }
        self.incr();
        Ok(n)
    }
}

pub struct SsStream {
    inner: BoxStream,
    cipher: SsCipher,
    enc: Option<Sealer>,
    dec: Option<Sealer>,
    wbuf: Vec<u8>,
    wpos: usize,
    rbuf: BytesMut,
    plain: usize,
    plain_off: usize,
    need_len: Option<usize>,
    eof: bool,
}

impl SsStream {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.wpos < self.wbuf.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.wbuf[self.wpos..]))?;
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

impl AsyncWrite for SsStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.enc.is_none() {
            let mut salt = vec![0u8; this.cipher.salt_size()];
            rand::thread_rng().fill_bytes(&mut salt);
            this.enc = Some(Sealer::new(this.cipher.subkey(&salt)));
            this.wbuf.extend_from_slice(&salt);
        }
        let take = buf.len().min(64 * 1024);
        let enc = this.enc.as_mut().unwrap();
        for chunk in buf[..take].chunks(MAX_PAYLOAD) {
            let st = this.wbuf.len();
            this.wbuf.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            enc.seal_append(&mut this.wbuf, st);
            let st = this.wbuf.len();
            this.wbuf.extend_from_slice(chunk);
            enc.seal_append(&mut this.wbuf, st);
        }
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(take))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncRead for SsStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let start = out.filled().len();
        loop {
            if this.plain > 0 {
                let n = this.plain.min(out.remaining());
                out.put_slice(&this.rbuf[this.plain_off..this.plain_off + n]);
                this.plain_off += n;
                this.plain -= n;
                if this.plain == 0 {
                    let k = this.plain_off + TAG;
                    this.rbuf.advance(k);
                    this.plain_off = 0;
                }
                if out.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            // decode
            if this.dec.is_none() {
                let ss = this.cipher.salt_size();
                if this.rbuf.len() >= ss {
                    let salt = this.rbuf.split_to(ss);
                    this.dec = Some(Sealer::new(this.cipher.subkey(&salt)));
                    continue;
                }
            } else {
                let dec = this.dec.as_mut().unwrap();
                match this.need_len {
                    None if this.rbuf.len() >= 2 + TAG => {
                        dec.open(&mut this.rbuf[..2 + TAG])?;
                        let l = (u16::from_be_bytes([this.rbuf[0], this.rbuf[1]]) as usize) & MAX_PAYLOAD;
                        this.rbuf.advance(2 + TAG);
                        this.need_len = Some(l);
                        continue;
                    }
                    Some(l) if this.rbuf.len() >= l + TAG => {
                        dec.open(&mut this.rbuf[..l + TAG])?;
                        this.need_len = None;
                        if l == 0 {
                            this.rbuf.advance(TAG);
                            continue;
                        }
                        this.plain = l;
                        this.plain_off = 0;
                        continue;
                    }
                    _ => {}
                }
            }
            if out.filled().len() > start {
                return Poll::Ready(Ok(()));
            }
            if this.rbuf.capacity() - this.rbuf.len() < 16 * 1024 {
                this.rbuf.reserve(32 * 1024);
            }
            let dst = this.rbuf.spare_capacity_mut();
            let mut rb = ReadBuf::uninit(dst);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                this.eof = true;
                if !this.rbuf.is_empty() || this.need_len.is_some() {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                return Poll::Ready(Ok(()));
            }
            unsafe { this.rbuf.set_len(this.rbuf.len() + n) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf() {
        // EVP_BytesToKey("password", 32) as used by shadowsocks
        assert_eq!(hex::encode(evp_bytes_to_key("password", 32)), "5f4dcc3b5aa765d61d8327deb882cf992b95990a9151374abd8ff8c5a7a0fe08");
    }
}

