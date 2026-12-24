//! Lightweight single-stream multiplexers used by the websocket plugins:
//! v2ray-plugin's Mux.Cool subset (mihomo `transport/v2ray-plugin/mux.go`)
//! and an smux v1/v2 client carrying exactly one stream (gost-plugin).

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

// ------------------------------------------------------------ Mux.Cool

const STATUS_NEW: u8 = 0x01;
const STATUS_KEEP: u8 = 0x02;
const STATUS_END: u8 = 0x03;
const STATUS_KEEPALIVE: u8 = 0x04;
const OPTION_DATA: u8 = 0x01;

enum MuxRead {
    /// reading the 2-byte metadata length
    MetaLen,
    /// reading metadata of `n` bytes
    Meta(usize),
    DataLen,
    Data(usize),
}

/// mihomo's "mux-compatible client for v2ray-plugin" (session id 0,
/// destination 127.0.0.1:0 tcp).
pub struct V2rayMux<S> {
    inner: S,
    pending_new: Option<Vec<u8>>,
    rstate: MuxRead,
    hdr: [u8; 512],
    hdr_got: usize,
    discard: bool,
    out: Vec<u8>,
    out_pos: usize,
    ack: Option<usize>,
    end_sent: bool,
}

impl<S> V2rayMux<S> {
    pub fn new(inner: S) -> Self {
        // new-session frame, sent with the first write
        let mut meta = vec![0u8, 0, 0, 0, STATUS_NEW, 0x00, 0x01];
        meta.extend_from_slice(&0u16.to_be_bytes()); // port
        meta.push(0x01);
        meta.extend_from_slice(&[127, 0, 0, 1]);
        let l = (meta.len() - 2) as u16;
        meta[..2].copy_from_slice(&l.to_be_bytes());
        V2rayMux {
            inner,
            pending_new: Some(meta),
            rstate: MuxRead::MetaLen,
            hdr: [0; 512],
            hdr_got: 0,
            discard: false,
            out: Vec::new(),
            out_pos: 0,
            ack: None,
            end_sent: false,
        }
    }
}

impl<S: AsyncRead + Unpin> V2rayMux<S> {
    fn poll_exact(&mut self, cx: &mut Context<'_>, n: usize) -> Poll<io::Result<()>> {
        while self.hdr_got < n {
            let mut rb = ReadBuf::new(&mut self.hdr[self.hdr_got..n]);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb))?;
            if rb.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.hdr_got += rb.filled().len();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for V2rayMux<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match this.rstate {
                MuxRead::MetaLen => {
                    // a clean EOF between frames ends the stream
                    if this.hdr_got == 0 {
                        let mut rb = ReadBuf::new(&mut this.hdr[..2]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        if rb.filled().is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        this.hdr_got = rb.filled().len();
                    }
                    ready!(this.poll_exact(cx, 2))?;
                    let l = u16::from_be_bytes([this.hdr[0], this.hdr[1]]) as usize;
                    if l > 512 {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "invalid metalen")));
                    }
                    this.hdr_got = 0;
                    this.rstate = MuxRead::Meta(l);
                }
                MuxRead::Meta(l) => {
                    ready!(this.poll_exact(cx, l))?;
                    this.hdr_got = 0;
                    let status = if l > 2 { this.hdr[2] } else { 0 };
                    let opt = if l > 3 { this.hdr[3] } else { 0 };
                    if opt & OPTION_DATA == 0 {
                        if status == STATUS_END {
                            return Poll::Ready(Ok(()));
                        }
                        this.rstate = MuxRead::MetaLen;
                        continue;
                    }
                    this.discard = status == STATUS_KEEPALIVE;
                    this.rstate = MuxRead::DataLen;
                }
                MuxRead::DataLen => {
                    ready!(this.poll_exact(cx, 2))?;
                    this.hdr_got = 0;
                    let l = u16::from_be_bytes([this.hdr[0], this.hdr[1]]) as usize;
                    this.rstate = if l == 0 { MuxRead::MetaLen } else { MuxRead::Data(l) };
                }
                MuxRead::Data(remain) if this.discard => {
                    let mut tmp = [0u8; 512];
                    let k = remain.min(tmp.len());
                    let mut rb = ReadBuf::new(&mut tmp[..k]);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    this.rstate = if remain == n { MuxRead::MetaLen } else { MuxRead::Data(remain - n) };
                }
                MuxRead::Data(remain) => {
                    let want = remain.min(buf.remaining());
                    let n = {
                        let mut sub = buf.take(want);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut sub))?;
                        sub.filled().len()
                    };
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    // SAFETY: initialised by the read above
                    unsafe { buf.assume_init(n) };
                    buf.advance(n);
                    this.rstate = if remain - n == 0 { MuxRead::MetaLen } else { MuxRead::Data(remain - n) };
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> V2rayMux<S> {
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
}

impl<S: AsyncWrite + Unpin> AsyncWrite for V2rayMux<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.out.is_empty() && this.ack.is_none() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            if let Some(n) = this.pending_new.take() {
                this.out = n;
            }
            let take = buf.len().min(0xFFFF);
            this.out.extend_from_slice(&[0, 4, 0, 0, STATUS_KEEP, OPTION_DATA]);
            this.out.extend_from_slice(&(take as u16).to_be_bytes());
            this.out.extend_from_slice(&buf[..take]);
            this.ack = Some(take);
        }
        ready!(this.poll_drain(cx))?;
        Poll::Ready(Ok(this.ack.take().unwrap_or(0)))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        if !this.end_sent {
            this.end_sent = true;
            this.out.extend_from_slice(&[0x0, 0x4, 0, 0, STATUS_END, 0x00]);
            // ignore errors writing the end frame, like mihomo
            let _ = ready!(this.poll_drain(cx));
            this.out.clear();
            this.out_pos = 0;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ----------------------------------------------------------------- smux

pub const SMUX_SYN: u8 = 0;
pub const SMUX_FIN: u8 = 1;
pub const SMUX_PSH: u8 = 2;
pub const SMUX_NOP: u8 = 3;
pub const SMUX_UPD: u8 = 4;

pub fn smux_header(ver: u8, cmd: u8, len: u16, sid: u32) -> [u8; 8] {
    let mut h = [0u8; 8];
    h[0] = ver;
    h[1] = cmd;
    h[2..4].copy_from_slice(&len.to_le_bytes());
    h[4..8].copy_from_slice(&sid.to_le_bytes());
    h
}

enum SmuxRead {
    Header,
    Data { len: usize, mine: bool },
    Eof,
}

/// smux client session with exactly one stream (sid 1), keepalive off.
pub struct SmuxSingle<S> {
    inner: S,
    ver: u8,
    max_frame: usize,
    syn: bool,
    hdr: [u8; 8],
    hdr_got: usize,
    rstate: SmuxRead,
    out: Vec<u8>,
    out_pos: usize,
    ack: Option<usize>,
    fin_sent: bool,
}

const SID: u32 = 1;

impl<S> SmuxSingle<S> {
    pub fn new(inner: S, ver: u8, max_frame: usize) -> Self {
        SmuxSingle {
            inner,
            ver,
            max_frame,
            syn: false,
            hdr: [0; 8],
            hdr_got: 0,
            rstate: SmuxRead::Header,
            out: Vec::with_capacity(66 * 1024),
            out_pos: 0,
            ack: None,
            fin_sent: false,
        }
    }
    fn queue_syn(&mut self) {
        if !self.syn {
            self.syn = true;
            self.out.extend_from_slice(&smux_header(self.ver, SMUX_SYN, 0, SID));
        }
    }
}

impl<S: AsyncWrite + Unpin> SmuxSingle<S> {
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

    /// OpenStream: the SYN frame is written right away.
    pub async fn open(&mut self) -> io::Result<()>
    where
        S: Send,
    {
        self.queue_syn();
        futures::future::poll_fn(|cx| self.poll_drain(cx)).await
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SmuxSingle<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match this.rstate {
                SmuxRead::Eof => return Poll::Ready(Ok(())),
                SmuxRead::Header => {
                    while this.hdr_got < 8 {
                        let mut rb = ReadBuf::new(&mut this.hdr[this.hdr_got..]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            if this.hdr_got == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        this.hdr_got += n;
                    }
                    this.hdr_got = 0;
                    let cmd = this.hdr[1];
                    let len = u16::from_le_bytes([this.hdr[2], this.hdr[3]]) as usize;
                    let sid = u32::from_le_bytes(this.hdr[4..8].try_into().unwrap());
                    match cmd {
                        SMUX_PSH => this.rstate = SmuxRead::Data { len, mine: sid == SID },
                        SMUX_FIN if sid == SID => this.rstate = SmuxRead::Eof,
                        SMUX_UPD => this.rstate = SmuxRead::Data { len: 8.max(len), mine: false },
                        _ => {
                            if len > 0 {
                                this.rstate = SmuxRead::Data { len, mine: false };
                            }
                        }
                    }
                }
                SmuxRead::Data { len, mine } => {
                    if len == 0 {
                        this.rstate = SmuxRead::Header;
                        continue;
                    }
                    if !mine {
                        let mut tmp = [0u8; 512];
                        let k = len.min(tmp.len());
                        let mut rb = ReadBuf::new(&mut tmp[..k]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        this.rstate = SmuxRead::Data { len: len - n, mine };
                        continue;
                    }
                    let want = len.min(buf.remaining());
                    let n = {
                        let mut sub = buf.take(want);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut sub))?;
                        sub.filled().len()
                    };
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    // SAFETY: initialised by the read above
                    unsafe { buf.assume_init(n) };
                    buf.advance(n);
                    this.rstate = if len == n { SmuxRead::Header } else { SmuxRead::Data { len: len - n, mine } };
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SmuxSingle<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.out.is_empty() && this.ack.is_none() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            this.queue_syn();
            let take = buf.len().min(64 * 1024);
            for chunk in buf[..take].chunks(this.max_frame) {
                this.out.extend_from_slice(&smux_header(this.ver, SMUX_PSH, chunk.len() as u16, SID));
                this.out.extend_from_slice(chunk);
            }
            this.ack = Some(take);
        }
        ready!(this.poll_drain(cx))?;
        Poll::Ready(Ok(this.ack.take().unwrap_or(0)))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.fin_sent {
            ready!(this.poll_drain(cx))?;
            this.fin_sent = true;
            this.queue_syn();
            let h = smux_header(this.ver, SMUX_FIN, 0, SID);
            this.out.extend_from_slice(&h);
        }
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
