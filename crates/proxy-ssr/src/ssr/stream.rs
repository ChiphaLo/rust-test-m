//! The client stream: protocol -> stream cipher -> obfs -> TCP, mirroring
//! mihomo's `obfs.StreamConn(cipher.StreamConn(protocol.StreamConn(c)))`
//! stack, implemented as a single poll-driven state machine.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::cipher::{CipherSpec, Stream};
use super::obfs::{ObfsCfg, ObfsConn};
use super::protocol::{ProtoCfg, ProtoConn, ProtoKind};
use super::tools::append_rand;

/// Everything an outbound shares between its connections.
pub struct SsrCore {
    /// `None` for the `dummy` / `none` cipher.
    pub cipher: Option<CipherSpec>,
    pub obfs: ObfsCfg,
    pub proto: ProtoCfg,
}

/// shadowstream.Writer chunk size
const CIPHER_CHUNK: usize = 2048;
/// largest user write encoded at once
const MAX_WRITE: usize = 64 * 1024;
const READ_BUF: usize = 64 * 1024;
/// bytes the obfs may hold before the server's handshake arrives
const HOLD_LIMIT: usize = 1 << 20;

pub struct SsrStream<S> {
    io: S,
    core: Arc<SsrCore>,
    obfs: ObfsConn,
    proto: ProtoConn,
    enc: Option<Stream>,
    write_iv: Vec<u8>,
    iv_written: bool,
    dec: Option<Stream>,
    read_iv: Vec<u8>,
    // write side
    wbuf: Vec<u8>,
    wpos: usize,
    pbuf: Vec<u8>,
    // read side
    rbuf: Box<[u8]>,
    obuf: Vec<u8>,
    plain: Vec<u8>,
    ppos: usize,
    eof: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> SsrStream<S> {
    pub fn new(io: S, core: Arc<SsrCore>) -> SsrStream<S> {
        let (enc, write_iv) = match &core.cipher {
            Some(c) => {
                let mut iv = Vec::new();
                append_rand(&mut iv, c.iv_size());
                (Some(c.encrypter(&iv)), iv)
            }
            None => (None, Vec::new()),
        };
        let proto = core.proto.new_conn(&write_iv);
        let obfs = ObfsConn::new(&core.obfs);
        SsrStream {
            io,
            obfs,
            proto,
            enc,
            iv_written: false,
            write_iv,
            dec: None,
            read_iv: Vec::new(),
            wbuf: Vec::with_capacity(MAX_WRITE + 4096),
            wpos: 0,
            pbuf: Vec::new(),
            rbuf: vec![0u8; READ_BUF].into_boxed_slice(),
            obuf: Vec::new(),
            plain: Vec::new(),
            ppos: 0,
            eof: false,
            read_waker: None,
            write_waker: None,
            core,
        }
    }

    /// Encode one upper-layer write into `wbuf` (or into the obfs' hold).
    fn encode(&mut self, data: &[u8]) -> io::Result<()> {
        let core = &*self.core;
        if self.obfs.write_passthrough() && (self.iv_written || self.enc.is_none()) {
            // fast path: frame straight into wbuf and encrypt in place
            let start = self.wbuf.len();
            self.proto.encode(&core.proto, data, &mut self.wbuf);
            if let Some(enc) = self.enc.as_mut() {
                enc.apply(&mut self.wbuf[start..])?;
            }
            return Ok(());
        }
        self.pbuf.clear();
        self.proto.encode(&core.proto, data, &mut self.pbuf);
        match self.enc.as_mut() {
            None => self.obfs.write(&core.obfs, &self.pbuf, &mut self.wbuf),
            Some(enc) => {
                if !self.iv_written {
                    self.iv_written = true;
                    self.obfs.write(&core.obfs, &self.write_iv, &mut self.wbuf);
                }
                for chunk in self.pbuf.chunks_mut(CIPHER_CHUNK) {
                    enc.apply(chunk)?;
                    self.obfs.write(&core.obfs, chunk, &mut self.wbuf);
                }
            }
        }
        Ok(())
    }

    /// Run bytes read from the socket through obfs, cipher and protocol.
    fn process(&mut self, n: usize) -> io::Result<()> {
        let core = &*self.core;
        let mut obuf = std::mem::take(&mut self.obuf);
        obuf.clear();
        let deobf: &mut [u8] = if self.obfs.read_passthrough() {
            &mut self.rbuf[..n]
        } else {
            let r = self.obfs.read(&core.obfs, &self.rbuf[..n], &mut obuf, &mut self.wbuf);
            if let Err(e) = r {
                self.obuf = obuf;
                return Err(e);
            }
            &mut obuf[..]
        };
        let mut data: &mut [u8] = deobf;
        if let Some(c) = &core.cipher {
            if self.dec.is_none() {
                let need = c.iv_size() - self.read_iv.len();
                let take = need.min(data.len());
                self.read_iv.extend_from_slice(&data[..take]);
                data = &mut data[take..];
                if self.read_iv.len() == c.iv_size() {
                    self.dec = Some(c.decrypter(&self.read_iv));
                }
            }
            if let Some(d) = self.dec.as_mut() {
                d.apply(data)?;
            }
        }
        let r = if !data.is_empty() {
            if self.ppos == self.plain.len() {
                self.plain.clear();
                self.ppos = 0;
            }
            self.proto.decode(&core.proto, data, &mut self.plain)
        } else {
            Ok(())
        };
        self.obuf = obuf;
        r
    }

    fn poll_flush_wbuf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.wpos < self.wbuf.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.wbuf[self.wpos..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => self.wpos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.wbuf.clear();
        self.wpos = 0;
        Poll::Ready(Ok(()))
    }

    fn wake_writer(&mut self) {
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
    }

    fn wake_reader(&mut self) {
        if let Some(w) = self.read_waker.take() {
            w.wake();
        }
    }

    /// Read from the socket once; Ready(Ok(true)) when something was processed.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let mut rb = ReadBuf::new(&mut self.rbuf);
        match Pin::new(&mut self.io).poll_read(cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n == 0 {
                    self.eof = true;
                    return Poll::Ready(Ok(false));
                }
                let pending_before = self.wbuf.len();
                self.process(n)?;
                if self.wbuf.len() != pending_before {
                    // the obfs answered the server's handshake
                    let _ = self.poll_flush_wbuf(cx)?;
                    self.wake_writer();
                }
                Poll::Ready(Ok(true))
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SsrStream<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.ppos < this.plain.len() {
                let n = (this.plain.len() - this.ppos).min(buf.remaining());
                buf.put_slice(&this.plain[this.ppos..this.ppos + n]);
                this.ppos += n;
                if this.ppos == this.plain.len() {
                    this.plain.clear();
                    this.ppos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            // fast path: raw obfs, origin protocol, established decrypter:
            // read straight into the caller's buffer and decrypt in place
            if this.wpos == this.wbuf.len()
                && this.obfs.read_passthrough()
                && this.core.proto.kind == ProtoKind::Origin
                && (this.dec.is_some() || this.core.cipher.is_none())
                && buf.remaining() >= 4096
            {
                let before = buf.filled().len();
                match Pin::new(&mut this.io).poll_read(cx, buf) {
                    Poll::Pending => {
                        this.read_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let filled = buf.filled_mut();
                        if filled.len() == before {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        if let Some(d) = this.dec.as_mut() {
                            d.apply(&mut filled[before..])?;
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
            }
            if this.wpos < this.wbuf.len() {
                if let Poll::Ready(r) = this.poll_flush_wbuf(cx) {
                    r?;
                    this.wake_writer();
                }
            }
            match this.poll_fill(cx) {
                Poll::Pending => {
                    this.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(_)) => {}
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SsrStream<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            match this.poll_flush_wbuf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    this.write_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }
            // While the obfs waits for the server and already holds a lot,
            // drive the read side so the handshake can complete.
            if this.obfs.awaiting_server() && this.obfs.holding() >= HOLD_LIMIT && !this.eof {
                match this.poll_fill(cx) {
                    Poll::Pending => {
                        this.write_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(_)) => {
                        if this.ppos < this.plain.len() {
                            this.wake_reader();
                        }
                        continue;
                    }
                }
            }
            break;
        }
        let n = data.len().min(MAX_WRITE);
        this.encode(&data[..n])?;
        if let Poll::Ready(Err(e)) = this.poll_flush_wbuf(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_wbuf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_flush(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                this.write_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_wbuf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_shutdown(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                this.write_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}
