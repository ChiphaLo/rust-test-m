//! `network: http` (mihomo transport/vmess/http.go): the first write goes
//! out as the body of an HTTP/1.1 request, the first read skips the
//! response head.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use proxy_core::BoxStream;

use crate::common::{escape_path, rand_intn, Header};

#[derive(Clone, Debug, Default)]
pub struct HttpObfsConfig {
    pub method: String,
    pub host: String,
    pub path: Vec<String>,
    pub headers: Vec<(String, Vec<String>)>,
}

impl HttpObfsConfig {
    /// Go `http.Request.Write` of the obfuscation request.
    pub fn request(&self, body: &[u8]) -> Vec<u8> {
        let path = if self.path.is_empty() { "/".to_string() } else { self.path[rand_intn(self.path.len())].clone() };
        let mut host = self.host.clone();
        for (k, list) in &self.headers {
            if k == "Host" && !list.is_empty() {
                host = list[rand_intn(list.len())].clone();
            }
        }
        let mut h = Header::new();
        for (k, list) in &self.headers {
            if !list.is_empty() {
                h.set(k, &list[rand_intn(list.len())]);
            }
        }
        let method = if self.method.is_empty() { "GET" } else { &self.method };
        let mut p = escape_path(&path);
        if !p.starts_with('/') {
            p.insert(0, '/');
        }
        let mut out = format!("{method} {p} HTTP/1.1\r\nHost: {host}\r\n");
        if let Some(ua) = h.user_agent_h1("Go-http-client/1.1") {
            out.push_str(&format!("User-Agent: {ua}\r\n"));
        }
        if !body.is_empty() || !matches!(method, "GET" | "HEAD") {
            out.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        h.write_h1(&mut out);
        out.push_str("\r\n");
        let mut v = out.into_bytes();
        v.extend_from_slice(body);
        v
    }
}

pub struct HttpObfsStream {
    inner: BoxStream,
    cfg: Arc<HttpObfsConfig>,
    wrote: bool,
    pending: Vec<u8>,
    pos: usize,
    pending_len: usize,
    head_done: bool,
    rbuf: BytesMut,
}

impl HttpObfsStream {
    pub fn new(inner: BoxStream, cfg: Arc<HttpObfsConfig>) -> Self {
        HttpObfsStream { inner, cfg, wrote: false, pending: Vec::new(), pos: 0, pending_len: 0, head_done: false, rbuf: BytesMut::new() }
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
            if this.rbuf.len() > 1 << 20 {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "http header too long")));
            }
            this.rbuf.reserve(4096);
            let dst = this.rbuf.spare_capacity_mut();
            let mut rb = ReadBuf::uninit(dst);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            unsafe { this.rbuf.set_len(this.rbuf.len() + n) };
        }
    }
}

impl AsyncWrite for HttpObfsStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.wrote {
            this.pending = this.cfg.request(buf);
            this.pos = 0;
            this.pending_len = buf.len();
            this.wrote = true;
        }
        if this.pos < this.pending.len() {
            while this.pos < this.pending.len() {
                let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.pending[this.pos..]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                this.pos += n;
            }
            this.pending = Vec::new();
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
