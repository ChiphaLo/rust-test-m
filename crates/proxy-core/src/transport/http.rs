//! HTTP/1.1 header obfuscation (`network: http`, mihomo `transport/vmess/http.go`):
//! the first write is sent as the body of an HTTP request, the first read
//! skips the response head.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use bytes::{Buf, BytesMut};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::outbound::BoxStream;
use crate::transport::ws::canonical_header;

#[derive(Clone, Debug, Default)]
pub struct HttpObfsConfig {
    pub method: String,
    pub host: String,
    pub path: Vec<String>,
    pub headers: Vec<(String, Vec<String>)>,
}

pub struct HttpObfsStream {
    inner: BoxStream,
    cfg: HttpObfsConfig,
    wrote: bool,
    pending: Vec<u8>,
    pending_len: usize,
    head_done: bool,
    rbuf: BytesMut,
}

impl HttpObfsStream {
    pub fn new(inner: BoxStream, cfg: HttpObfsConfig) -> Self {
        HttpObfsStream { inner, cfg, wrote: false, pending: Vec::new(), pending_len: 0, head_done: false, rbuf: BytesMut::new() }
    }

    fn build(&self, body: &[u8]) -> Vec<u8> {
        let mut rng = rand::thread_rng();
        let path = if self.cfg.path.is_empty() { "/".to_string() } else { self.cfg.path[rng.gen_range(0..self.cfg.path.len())].clone() };
        let mut host = self.cfg.host.clone();
        let mut hdrs = String::new();
        for (k, list) in &self.cfg.headers {
            if list.is_empty() {
                continue;
            }
            let v = &list[rng.gen_range(0..list.len())];
            if k.eq_ignore_ascii_case("host") {
                host = v.clone();
                continue;
            }
            hdrs.push_str(&format!("{}: {}\r\n", canonical_header(k), v));
        }
        let method = if self.cfg.method.is_empty() { "GET" } else { &self.cfg.method };
        let mut out = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
        if !self.cfg.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("user-agent")) {
            out.push_str("User-Agent: Go-http-client/1.1\r\n");
        }
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
        out.push_str(&hdrs);
        out.push_str("\r\n");
        let mut v = out.into_bytes();
        v.extend_from_slice(body);
        v
    }
}

impl AsyncRead for HttpObfsStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.head_done {
            if !this.rbuf.is_empty() {
                let n = this.rbuf.len().min(buf.remaining());
                buf.put_slice(&this.rbuf[..n]);
                this.rbuf.advance(n);
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        loop {
            if let Some(p) = this.rbuf.windows(4).position(|w| w == b"\r\n\r\n") {
                this.rbuf.advance(p + 4);
                this.head_done = true;
                return Pin::new(this).poll_read(cx, buf);
            }
            let mut tmp = [0u8; 4096];
            let mut rb = ReadBuf::new(&mut tmp);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            if rb.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            this.rbuf.extend_from_slice(rb.filled());
        }
    }
}

impl AsyncWrite for HttpObfsStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.wrote {
            this.pending = this.build(buf);
            this.pending_len = buf.len();
            this.wrote = true;
        }
        if !this.pending.is_empty() {
            while !this.pending.is_empty() {
                let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.pending))?;
                this.pending.drain(..n);
            }
            return Poll::Ready(Ok(this.pending_len));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
