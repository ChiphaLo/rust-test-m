//! Shadowsocks stream-cipher (`aes-*-cfb`, `rc4-md5`, `chacha20`, ...) and
//! `none` TCP streams.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::crypto::{fill_random, StreamCipherState, StreamKind};

const BATCH: usize = 64 * 1024;

pub struct StreamCfg {
    pub kind: StreamKind,
    pub key: Vec<u8>,
}

/// Either a stream-cipher conn (`cfg = Some`) or a `none` conn.
pub struct SimpleStream<S> {
    inner: S,
    cfg: Option<Arc<StreamCfg>>,
    header: Vec<u8>,
    header_sent: bool,
    hdr_flush: bool,
    enc: Option<StreamCipherState>,
    dec: Option<StreamCipherState>,
    salt: Vec<u8>,
    salt_got: usize,
    out: Vec<u8>,
    out_pos: usize,
    ack: Option<usize>,
}

impl<S> SimpleStream<S> {
    pub fn new(inner: S, cfg: Option<Arc<StreamCfg>>, header: Vec<u8>) -> Self {
        let sl = cfg.as_ref().map(|c| c.kind.iv_len()).unwrap_or(0);
        SimpleStream {
            inner,
            cfg,
            header,
            header_sent: false,
            hdr_flush: false,
            enc: None,
            dec: None,
            salt: vec![0u8; sl],
            salt_got: 0,
            out: Vec::with_capacity(BATCH + 512),
            out_pos: 0,
            ack: None,
        }
    }

    fn encode(&mut self, data: &[u8]) -> usize {
        let take = data.len().min(BATCH);
        let base = self.out.len();
        if !self.header_sent {
            self.header_sent = true;
            if let Some(cfg) = &self.cfg {
                let mut iv = vec![0u8; cfg.kind.iv_len()];
                fill_random(&mut iv);
                self.enc = Some(StreamCipherState::new(cfg.kind, &cfg.key, &iv, true));
                self.out.extend_from_slice(&iv);
            }
            let start = self.out.len();
            self.out.extend_from_slice(&self.header);
            self.out.extend_from_slice(&data[..take]);
            if let Some(e) = &mut self.enc {
                e.apply(&mut self.out[start..]);
            }
            self.header = Vec::new();
            return take;
        }
        self.out.extend_from_slice(&data[..take]);
        if let Some(e) = &mut self.enc {
            e.apply(&mut self.out[base..]);
        }
        take
    }
}

impl<S: AsyncWrite + Unpin> SimpleStream<S> {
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
            self.encode(&[]);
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
            self.encode(&[]);
        }
        ready!(self.poll_drain(cx))?;
        self.hdr_flush = false;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SimpleStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.header_sent || this.hdr_flush {
            ready!(this.poll_send_header(cx))?;
        }
        let Some(cfg) = this.cfg.clone() else {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        };
        while this.dec.is_none() {
            let mut rb = ReadBuf::new(&mut this.salt[this.salt_got..]);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                if this.salt_got == 0 {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            this.salt_got += n;
            if this.salt_got == this.salt.len() {
                this.dec = Some(StreamCipherState::new(cfg.kind, &cfg.key, &this.salt, false));
            }
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        let dec = this.dec.as_mut().unwrap();
        dec.apply(&mut buf.filled_mut()[before..]);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SimpleStream<S> {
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
        if this.header_sent && this.cfg.is_none() {
            // `none` after the header: pass through without copying
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        let n = this.encode(buf);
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
