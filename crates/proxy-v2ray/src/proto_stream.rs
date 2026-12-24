//! A stream whose request header is sent with the first write (VLESS,
//! X365, Trojan), optionally followed by a response header to consume.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use proxy_core::BoxStream;

const MAX_COALESCE: usize = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Response {
    None,
    /// version(1)=0 | addons length(1) | addons
    Vless,
    /// "X365" | status(1)=0
    X365,
}

enum RState {
    /// bytes still needed for the fixed part, accumulated so far
    Head { need: usize, got: usize, buf: [u8; 8] },
    /// addons bytes to discard
    Skip(usize),
    Body,
}

pub struct ProtoStream {
    waiters: crate::wakers::Waiters,
    reader_inflight: bool,
    inner: BoxStream,
    header: Option<Vec<u8>>,
    out: Vec<u8>,
    pos: usize,
    resp: Response,
    rstate: RState,
}

impl ProtoStream {
    pub fn new(inner: BoxStream, header: Vec<u8>, resp: Response) -> ProtoStream {
        let rstate = match resp {
            Response::None => RState::Body,
            Response::Vless => RState::Head { need: 2, got: 0, buf: [0; 8] },
            Response::X365 => RState::Head { need: 5, got: 0, buf: [0; 8] },
        };
        ProtoStream { waiters: Default::default(), reader_inflight: false, inner, header: Some(header), out: Vec::new(), pos: 0, resp, rstate }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.out.is_empty() {
            return Poll::Ready(Ok(()));
        }
        while self.pos < self.out.len() {
            let n = match Pin::new(&mut self.inner).poll_write(cx, &self.out[self.pos..]) {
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
        self.out = Vec::new();
        self.pos = 0;
        self.waiters.wake_all();
        Poll::Ready(Ok(()))
    }

    fn poll_header_only(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(h) = self.header.take() {
            self.out = h;
            self.pos = 0;
        }
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }
}

impl AsyncRead for ProtoStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // A first write may have been accepted while the inner transport had
        // no capacity yet (e.g. HTTP/2 flow control); keep driving it from the
        // read side so a caller that writes once and then only reads (Go's
        // blocking Write semantics) still gets its request out.
        if this.header.is_none() && this.pos < this.out.len() {
            if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
                return Poll::Ready(Err(e));
            }
        }
        if this.header.is_some() || this.reader_inflight {
            // a read before any write: send the request header first
            this.reader_inflight = true;
            match this.poll_header_only(cx) {
                Poll::Ready(Ok(())) => this.reader_inflight = false,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }
        loop {
            match &mut this.rstate {
                RState::Body => return Pin::new(&mut this.inner).poll_read(cx, buf),
                RState::Head { need, got, buf: hb } => {
                    let mut rb = ReadBuf::new(&mut hb[*got..*need]);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    *got += n;
                    if *got == *need {
                        match this.resp {
                            Response::Vless => {
                                if hb[0] != 0 {
                                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected response version")));
                                }
                                let l = hb[1] as usize;
                                this.rstate = if l > 0 { RState::Skip(l) } else { RState::Body };
                            }
                            Response::X365 => {
                                if &hb[..4] != b"X365" {
                                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected response magic")));
                                }
                                if hb[4] != 0 {
                                    return Poll::Ready(Err(io::Error::other(
                                        format!("server rejected the request with status 0x{:02x}", hb[4]),
                                    )));
                                }
                                this.rstate = RState::Body;
                            }
                            Response::None => this.rstate = RState::Body,
                        }
                    }
                }
                RState::Skip(left) => {
                    let mut tmp = [0u8; 256];
                    let k = (*left).min(tmp.len());
                    let mut rb = ReadBuf::new(&mut tmp[..k]);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        // mihomo discards with io.CopyN and ignores its error
                        this.rstate = RState::Body;
                        continue;
                    }
                    *left -= n;
                    if *left == 0 {
                        this.rstate = RState::Body;
                    }
                }
            }
        }
    }
}

impl AsyncWrite for ProtoStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        if let Some(mut h) = this.header.take() {
            let take = buf.len().min(MAX_COALESCE);
            h.extend_from_slice(&buf[..take]);
            this.out = h;
            this.pos = 0;
            if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(take));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }
    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        if self.header.is_some() || self.pos < self.out.len() {
            let first = bufs.iter().find(|b| !b.is_empty()).map(|b| &**b).unwrap_or(&[]);
            return self.poll_write(cx, first);
        }
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.header.is_some() {
            ready!(self.poll_header_only(cx))?;
        }
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
