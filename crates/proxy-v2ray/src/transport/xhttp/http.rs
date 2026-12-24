//! Minimal HTTP/2 and HTTP/1.1 round trippers for xhttp, shaped like the Go
//! `http.Transport` mihomo builds (`NewTransport`): one lazily dialed HTTP/2
//! connection, or a keep-alive pool of HTTP/1.1 connections.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use h2::client::SendRequest;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use proxy_core::BoxStream;

use super::config::Req;
use crate::transport::h2conn::{h2err, H2Pipe, StatusCheck};

pub type DialFut = Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send>>;
/// Dials the server and applies TLS (`isH2` selects the h2 ALPN).
pub type DialFn = Arc<dyn Fn(bool) -> DialFut + Send + Sync>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HttpVersion {
    H2,
    H1,
}

pub enum Body {
    None,
    Full(Bytes),
    Stream,
}

/// A request in flight: writes feed a streaming body, reads return the
/// response body (after the status check).
pub trait HttpPipe: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> HttpPipe for T {}
pub type BoxPipe = Box<dyn HttpPipe>;

pub struct HttpTransport {
    pub version: HttpVersion,
    dial: DialFn,
    h2: tokio::sync::Mutex<Option<SendRequest<Bytes>>>,
    idle: Mutex<Vec<BoxStream>>,
    closed: std::sync::atomic::AtomicBool,
    /// Go adds `Accept-Encoding: gzip` unless `DisableCompression`
    gzip: bool,
}

impl HttpTransport {
    pub fn new(version: HttpVersion, dial: DialFn) -> Arc<HttpTransport> {
        Self::new_with(version, dial, true)
    }

    pub fn new_with(version: HttpVersion, dial: DialFn, gzip: bool) -> Arc<HttpTransport> {
        Arc::new(HttpTransport { version, dial, h2: tokio::sync::Mutex::new(None), idle: Mutex::new(Vec::new()), closed: Default::default(), gzip })
    }

    /// `httputils.CloseTransport`: drop idle connections.
    pub fn close(&self) {
        self.closed.store(true, std::sync::atomic::Ordering::Relaxed);
        self.idle.lock().clear();
        if let Ok(mut g) = self.h2.try_lock() {
            *g = None;
        }
    }

    async fn h2_sender(&self) -> io::Result<SendRequest<Bytes>> {
        let mut g = self.h2.lock().await;
        if let Some(sr) = g.as_ref() {
            if let Ok(sr) = sr.clone().ready().await {
                return Ok(sr);
            }
        }
        let io = (self.dial)(true).await?;
        let sr = crate::transport::h2conn::handshake(io).await?;
        let sr = sr.ready().await.map_err(h2err)?;
        *g = Some(sr.clone());
        Ok(sr)
    }

    pub async fn round_trip(self: &Arc<Self>, req: &Req, body: Body, check: StatusCheck) -> io::Result<BoxPipe> {
        match self.version {
            HttpVersion::H2 => self.h2_round_trip(req, body, check).await,
            HttpVersion::H1 => self.h1_round_trip(req, body, check).await,
        }
    }

    async fn h2_round_trip(&self, req: &Req, body: Body, check: StatusCheck) -> io::Result<BoxPipe> {
        let mut sr = self.h2_sender().await?;
        let h = req.wire_header();
        let mut b = http::Request::builder().method(req.method.as_str()).uri(format!("https://{}{}", req.host, req.path_and_query()));
        for (k, vals) in h.iter() {
            if k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("connection") {
                continue;
            }
            for v in vals {
                b = b.header(k.to_ascii_lowercase(), v.as_str());
            }
        }
        if let Some(ua) = h.user_agent_h1("Go-http-client/2.0") {
            if !h.has("User-Agent") {
                b = b.header("user-agent", ua);
            }
        }
        if self.gzip && !h.has("Accept-Encoding") && !h.has("Range") && req.method != "HEAD" {
            b = b.header("accept-encoding", "gzip");
        }
        if let Body::Full(d) = &body {
            if !d.is_empty() || req.method != "GET" {
                b = b.header("content-length", d.len().to_string());
            }
        }
        let request = b.body(()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let end = matches!(body, Body::None) || matches!(&body, Body::Full(d) if d.is_empty());
        let (resp, mut send) = sr.send_request(request, end).map_err(h2err)?;
        let keep = match body {
            Body::Full(d) => {
                if !d.is_empty() {
                    send_all(&mut send, d).await?;
                }
                None
            }
            Body::None => None,
            Body::Stream => Some(send),
        };
        Ok(Box::new(H2Pipe::new(keep, resp, check, false)))
    }

    async fn h1_conn(&self) -> io::Result<BoxStream> {
        if let Some(c) = self.idle.lock().pop() {
            return Ok(c);
        }
        (self.dial)(false).await
    }

    async fn h1_round_trip(self: &Arc<Self>, req: &Req, body: Body, check: StatusCheck) -> io::Result<BoxPipe> {
        let mut c = self.h1_conn().await?;
        let h = req.wire_header();
        let mut head = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", req.method, req.path_and_query(), req.host);
        if let Some(ua) = h.user_agent_h1("Go-http-client/1.1") {
            head.push_str(&format!("User-Agent: {ua}\r\n"));
        }
        let chunked = matches!(body, Body::Stream);
        match &body {
            Body::Stream => head.push_str("Transfer-Encoding: chunked\r\n"),
            Body::Full(d) if !d.is_empty() || req.method != "GET" => head.push_str(&format!("Content-Length: {}\r\n", d.len())),
            _ => {}
        }
        h.write_h1(&mut head);
        if self.gzip && !h.has("Accept-Encoding") {
            head.push_str("Accept-Encoding: gzip\r\n");
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        if let Body::Full(d) = &body {
            out.extend_from_slice(d);
        }
        c.write_all(&out).await?;
        c.flush().await?;
        Ok(Box::new(H1Pipe {
            inner: Some(c),
            transport: self.clone(),
            check,
            chunked_req: chunked,
            req_done: !chunked,
            wbuf: Vec::new(),
            wpos: 0,
            wlen: 0,
            state: RespState::Head,
            rbuf: BytesMut::with_capacity(16 * 1024),
            reusable: false,
        }))
    }
}

async fn send_all(send: &mut h2::SendStream<Bytes>, mut d: Bytes) -> io::Result<()> {
    while !d.is_empty() {
        send.reserve_capacity(d.len());
        let cap = futures::future::poll_fn(|cx| send.poll_capacity(cx)).await;
        match cap {
            Some(Ok(n)) if n > 0 => {
                let chunk = d.split_to(n.min(d.len()));
                send.send_data(chunk, d.is_empty()).map_err(h2err)?;
            }
            Some(Ok(_)) => continue,
            Some(Err(e)) => return Err(h2err(e)),
            None => return Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
    Ok(())
}

enum RespState {
    Head,
    /// bytes left in a Content-Length body
    Length(u64),
    /// chunked: bytes left in the current chunk (None: at a size line)
    Chunked(Option<u64>),
    Close,
    Done,
    Failed(String),
}

pub struct H1Pipe {
    inner: Option<BoxStream>,
    transport: Arc<HttpTransport>,
    check: StatusCheck,
    chunked_req: bool,
    req_done: bool,
    wbuf: Vec<u8>,
    wpos: usize,
    wlen: usize,
    state: RespState,
    rbuf: BytesMut,
    reusable: bool,
}

impl Drop for H1Pipe {
    fn drop(&mut self) {
        if self.reusable && self.req_done && !self.transport.closed.load(std::sync::atomic::Ordering::Relaxed) {
            if let Some(c) = self.inner.take() {
                let mut idle = self.transport.idle.lock();
                if idle.len() < 8 {
                    idle.push(c);
                }
            }
        }
    }
}

fn find(b: &[u8], pat: &[u8]) -> Option<usize> {
    b.windows(pat.len()).position(|w| w == pat)
}

impl H1Pipe {
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        if self.rbuf.capacity() - self.rbuf.len() < 8192 {
            self.rbuf.reserve(32 * 1024);
        }
        let inner = self.inner.as_mut().ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
        let dst = self.rbuf.spare_capacity_mut();
        let mut rb = ReadBuf::uninit(dst);
        ready!(Pin::new(inner).poll_read(cx, &mut rb))?;
        let n = rb.filled().len();
        unsafe { self.rbuf.set_len(self.rbuf.len() + n) };
        Poll::Ready(Ok(n))
    }

    fn parse_head(&mut self) -> io::Result<bool> {
        let Some(end) = find(&self.rbuf, b"\r\n\r\n") else {
            if self.rbuf.len() > 64 * 1024 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "http header too long"));
            }
            return Ok(false);
        };
        let head = String::from_utf8_lossy(&self.rbuf[..end]).into_owned();
        self.rbuf.advance(end + 4);
        let mut lines = head.split("\r\n");
        let status = lines.next().unwrap_or("");
        let mut parts = status.splitn(3, ' ');
        let _ = parts.next();
        let code: u16 = parts.next().and_then(|c| c.parse().ok()).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("malformed HTTP response {status:?}")))?;
        let reason = parts.next().unwrap_or("");
        let mut cl: Option<u64> = None;
        let mut chunked = false;
        let mut close = false;
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                let (k, v) = (k.trim(), v.trim());
                if k.eq_ignore_ascii_case("content-length") {
                    cl = v.parse().ok();
                } else if k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                } else if k.eq_ignore_ascii_case("connection") && v.eq_ignore_ascii_case("close") {
                    close = true;
                }
            }
        }
        let bad = match self.check {
            StatusCheck::Success(m) if !(200..300).contains(&code) => Some(m),
            StatusCheck::Ok(m) if code != 200 => Some(m),
            _ => None,
        };
        if let Some(m) = bad {
            let msg = format!("{m}: {code} {reason}");
            self.state = RespState::Failed(msg.clone());
            return Err(io::Error::other(msg));
        }
        self.state = if chunked {
            RespState::Chunked(None)
        } else if let Some(n) = cl {
            if n == 0 {
                RespState::Done
            } else {
                RespState::Length(n)
            }
        } else {
            RespState::Close
        };
        if matches!(self.state, RespState::Done) && !close {
            self.reusable = true;
        }
        let _ = close;
        Ok(true)
    }
}

impl AsyncRead for H1Pipe {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match &mut this.state {
                RespState::Failed(m) => return Poll::Ready(Err(io::Error::other(m.clone()))),
                RespState::Done => return Poll::Ready(Ok(())),
                RespState::Head => {
                    if this.parse_head()? {
                        continue;
                    }
                }
                RespState::Length(left) => {
                    if !this.rbuf.is_empty() {
                        let n = (*left as usize).min(this.rbuf.len()).min(buf.remaining());
                        buf.put_slice(&this.rbuf[..n]);
                        this.rbuf.advance(n);
                        *left -= n as u64;
                        if *left == 0 {
                            this.state = RespState::Done;
                            this.reusable = true;
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
                RespState::Close => {
                    if !this.rbuf.is_empty() {
                        let n = this.rbuf.len().min(buf.remaining());
                        buf.put_slice(&this.rbuf[..n]);
                        this.rbuf.advance(n);
                        return Poll::Ready(Ok(()));
                    }
                    let inner = this.inner.as_mut().ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
                    return Pin::new(inner).poll_read(cx, buf);
                }
                RespState::Chunked(cur) => match cur {
                    Some(left) if *left > 0 => {
                        if !this.rbuf.is_empty() {
                            let n = (*left as usize).min(this.rbuf.len()).min(buf.remaining());
                            buf.put_slice(&this.rbuf[..n]);
                            this.rbuf.advance(n);
                            *left -= n as u64;
                            return Poll::Ready(Ok(()));
                        }
                    }
                    Some(_) => {
                        // chunk data done: expect CRLF
                        if this.rbuf.len() >= 2 {
                            this.rbuf.advance(2);
                            *cur = None;
                            continue;
                        }
                    }
                    None => {
                        if let Some(e) = find(&this.rbuf, b"\r\n") {
                            let line = String::from_utf8_lossy(&this.rbuf[..e]).into_owned();
                            let size = u64::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
                                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk length"))?;
                            this.rbuf.advance(e + 2);
                            if size == 0 {
                                // trailers end with an empty line
                                if let Some(t) = find(&this.rbuf, b"\r\n") {
                                    this.rbuf.advance(t + 2);
                                }
                                this.state = RespState::Done;
                                this.reusable = true;
                                return Poll::Ready(Ok(()));
                            }
                            *cur = Some(size);
                            continue;
                        }
                    }
                },
            }
            let n = ready!(this.poll_fill(cx))?;
            if n == 0 {
                if matches!(this.state, RespState::Close) {
                    this.state = RespState::Done;
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
        }
    }
}

impl AsyncWrite for H1Pipe {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.chunked_req || this.req_done {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if this.wpos >= this.wbuf.len() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(256 * 1024);
            this.wbuf.clear();
            this.wbuf.extend_from_slice(format!("{take:x}\r\n").as_bytes());
            this.wbuf.extend_from_slice(&buf[..take]);
            this.wbuf.extend_from_slice(b"\r\n");
            this.wpos = 0;
            this.wlen = take;
        }
        let inner = this.inner.as_mut().ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
        while this.wpos < this.wbuf.len() {
            let n = ready!(Pin::new(&mut *inner).poll_write(cx, &this.wbuf[this.wpos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            this.wpos += n;
        }
        Poll::Ready(Ok(this.wlen))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(i) => Pin::new(i).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.chunked_req && !this.req_done
            && this.wpos >= this.wbuf.len() {
                this.wbuf = b"0\r\n\r\n".to_vec();
                this.wpos = 0;
                this.wlen = 0;
                this.req_done = true;
            }
        let Some(inner) = this.inner.as_mut() else { return Poll::Ready(Ok(())) };
        while this.wpos < this.wbuf.len() {
            let n = ready!(Pin::new(&mut *inner).poll_write(cx, &this.wbuf[this.wpos..]))?;
            this.wpos += n;
        }
        Pin::new(inner).poll_flush(cx)
    }
}
