//! simple-obfs (`obfs` plugin `mode: http|tls`, Snell `obfs-opts`),
//! mihomo `transport/simple-obfs`.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use base64::Engine;
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::aead_stream::unix_now;
use crate::crypto::fill_random;

const TLS_CHUNK: usize = 1 << 14;

// --------------------------------------------------------------- HTTP

pub struct HttpObfs<S> {
    inner: S,
    host: String,
    port: String,
    first_request: bool,
    head_done: bool,
    rbuf: Vec<u8>,
    rpos: usize,
    out: Vec<u8>,
    out_pos: usize,
    ack: Option<usize>,
}

impl<S> HttpObfs<S> {
    pub fn new(inner: S, host: &str, port: &str) -> Self {
        HttpObfs {
            inner,
            host: host.to_string(),
            port: port.to_string(),
            first_request: true,
            head_done: false,
            rbuf: Vec::new(),
            rpos: 0,
            out: Vec::new(),
            out_pos: 0,
            ack: None,
        }
    }

    /// Go `http.Request.Write` of the simple-obfs request.
    fn request(&self, body: &[u8]) -> Vec<u8> {
        let mut rng = rand::thread_rng();
        let mut key = [0u8; 16];
        fill_random(&mut key);
        let host = if self.port != "80" { format!("{}:{}", self.host, self.port) } else { self.host.clone() };
        let mut s = format!("GET / HTTP/1.1\r\nHost: {host}\r\n");
        s.push_str(&format!("User-Agent: curl/7.{}.{}\r\n", rng.gen_range(0..54), rng.gen_range(0..2)));
        if !body.is_empty() {
            s.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        s.push_str("Connection: Upgrade\r\n");
        s.push_str(&format!(
            "Sec-Websocket-Key: {}\r\n",
            base64::engine::general_purpose::URL_SAFE.encode(key)
        ));
        s.push_str("Upgrade: websocket\r\n\r\n");
        let mut v = s.into_bytes();
        v.extend_from_slice(body);
        v
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HttpObfs<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.head_done {
            if this.rpos < this.rbuf.len() {
                let n = (this.rbuf.len() - this.rpos).min(buf.remaining());
                buf.put_slice(&this.rbuf[this.rpos..this.rpos + n]);
                this.rpos += n;
                if this.rpos == this.rbuf.len() {
                    this.rbuf = Vec::new();
                    this.rpos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        loop {
            if let Some(p) = this.rbuf.windows(4).position(|w| w == b"\r\n\r\n") {
                this.head_done = true;
                this.rpos = p + 4;
                if this.rpos == this.rbuf.len() {
                    this.rbuf.clear();
                    this.rpos = 0;
                }
                return Pin::new(this).poll_read(cx, buf);
            }
            if this.rbuf.len() > 64 * 1024 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            if rb.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            this.rbuf.extend_from_slice(rb.filled());
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpObfs<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.first_request {
            this.first_request = false;
            this.out = this.request(buf);
            this.out_pos = 0;
            this.ack = Some(buf.len());
        }
        while this.out_pos < this.out.len() {
            let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.out[this.out_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            this.out_pos += n;
        }
        if let Some(n) = this.ack.take() {
            this.out = Vec::new();
            return Poll::Ready(Ok(n));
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

// ---------------------------------------------------------------- TLS

pub struct TlsObfs<S> {
    inner: S,
    server: String,
    first_request: bool,
    first_response: bool,
    /// bytes of the current record still to deliver
    remain: usize,
    /// header bytes to discard / length bytes collected
    skip: usize,
    hdr: [u8; 2],
    hdr_got: usize,
    in_header: bool,
    out: Vec<u8>,
    out_pos: usize,
    ack: Option<usize>,
}

impl<S> TlsObfs<S> {
    pub fn new(inner: S, server: &str) -> Self {
        TlsObfs {
            inner,
            server: server.to_string(),
            first_request: true,
            first_response: true,
            remain: 0,
            skip: 0,
            hdr: [0; 2],
            hdr_got: 0,
            in_header: false,
            out: Vec::with_capacity(70 * 1024),
            out_pos: 0,
            ack: None,
        }
    }

    fn encode(&mut self, data: &[u8]) -> usize {
        let take = data.len().min(4 * TLS_CHUNK);
        for chunk in data[..take].chunks(TLS_CHUNK) {
            if self.first_request {
                self.first_request = false;
                let hello = make_client_hello(chunk, &self.server);
                self.out.extend_from_slice(&hello);
            } else {
                self.out.extend_from_slice(&[0x17, 0x03, 0x03]);
                self.out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                self.out.extend_from_slice(chunk);
            }
        }
        take
    }
}

/// simple-obfs ClientHello carrying `data` in the session ticket extension.
pub fn make_client_hello(data: &[u8], server: &str) -> Vec<u8> {
    let mut random = [0u8; 28];
    let mut sid = [0u8; 32];
    fill_random(&mut random);
    fill_random(&mut sid);
    let mut b = Vec::with_capacity(220 + data.len() + server.len());
    b.push(22);
    b.extend_from_slice(&[0x03, 0x01]);
    b.extend_from_slice(&((212 + data.len() + server.len()) as u16).to_be_bytes());
    b.push(1);
    b.push(0);
    b.extend_from_slice(&((208 + data.len() + server.len()) as u16).to_be_bytes());
    b.extend_from_slice(&[0x03, 0x03]);
    b.extend_from_slice(&(unix_now() as u32).to_be_bytes());
    b.extend_from_slice(&random);
    b.push(32);
    b.extend_from_slice(&sid);
    b.extend_from_slice(&[0x00, 0x38]);
    b.extend_from_slice(&[
        0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0, 0x2f, 0x00, 0x9e, 0xc0,
        0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67, 0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09,
        0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
    ]);
    b.extend_from_slice(&[0x01, 0x00]);
    b.extend_from_slice(&((79 + data.len() + server.len()) as u16).to_be_bytes());
    b.extend_from_slice(&[0x00, 0x23]);
    b.extend_from_slice(&(data.len() as u16).to_be_bytes());
    b.extend_from_slice(data);
    b.extend_from_slice(&[0x00, 0x00]);
    b.extend_from_slice(&((server.len() + 5) as u16).to_be_bytes());
    b.extend_from_slice(&((server.len() + 3) as u16).to_be_bytes());
    b.push(0);
    b.extend_from_slice(&(server.len() as u16).to_be_bytes());
    b.extend_from_slice(server.as_bytes());
    b.extend_from_slice(&[0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02]);
    b.extend_from_slice(&[0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18]);
    b.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05, 0x02, 0x05, 0x03, 0x04,
        0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
    ]);
    b.extend_from_slice(&[0x00, 0x16, 0x00, 0x00]);
    b.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
    b
}

impl<S: AsyncRead + Unpin> AsyncRead for TlsObfs<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.remain > 0 {
                let want = this.remain.min(buf.remaining());
                let n = {
                    let mut sub = buf.take(want);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut sub))?;
                    sub.filled().len()
                };
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                // SAFETY: `n` bytes of the unfilled region were initialised by the read above
                unsafe { buf.assume_init(n) };
                buf.advance(n);
                this.remain -= n;
                return Poll::Ready(Ok(()));
            }
            // start of a record: discard header bytes (105 for the first
            // response: ServerHello + ChangeCipherSpec + record header, else 3)
            if !this.in_header {
                this.in_header = true;
                this.skip = if this.first_response { 105 } else { 3 };
                this.first_response = false;
            }
            while this.skip > 0 {
                let mut tmp = [0u8; 128];
                let k = this.skip.min(tmp.len());
                let mut rb = ReadBuf::new(&mut tmp[..k]);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                let n = rb.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                this.skip -= n;
            }
            while this.hdr_got < 2 {
                let mut rb = ReadBuf::new(&mut this.hdr[this.hdr_got..]);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                let n = rb.filled().len();
                if n == 0 {
                    // Go returns (0, nil) here; surface EOF
                    return Poll::Ready(Ok(()));
                }
                this.hdr_got += n;
            }
            this.hdr_got = 0;
            this.in_header = false;
            this.remain = u16::from_be_bytes(this.hdr) as usize;
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TlsObfs<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.out.is_empty() && this.ack.is_none() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let n = this.encode(buf);
            this.ack = Some(n);
            this.out_pos = 0;
        }
        while this.out_pos < this.out.len() {
            let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.out[this.out_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            this.out_pos += n;
        }
        this.out.clear();
        this.out_pos = 0;
        Poll::Ready(Ok(this.ack.take().unwrap_or(0)))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
