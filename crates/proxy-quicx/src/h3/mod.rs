//! A minimal HTTP/3 client (RFC 9114) for CONNECT-style tunnels: control
//! stream with SETTINGS, QPACK without a dynamic table, request streams
//! with DATA framing, and HTTP datagrams (RFC 9297).

mod huffman_table;
pub mod qpack;

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use bytes::{Buf, BytesMut};
use quinn::{Connection, RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;

use crate::quic::{conn_err, write_err};
use crate::varint;

pub const FRAME_DATA: u64 = 0x0;
pub const FRAME_HEADERS: u64 = 0x1;
pub const FRAME_SETTINGS: u64 = 0x4;

pub const SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x1;
pub const SETTING_MAX_FIELD_SECTION_SIZE: u64 = 0x6;
pub const SETTING_ENABLE_CONNECT_PROTOCOL: u64 = 0x8;
pub const SETTING_H3_DATAGRAM: u64 = 0x33;

const STREAM_CONTROL: u64 = 0x0;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Peer SETTINGS as received on its control stream.
#[derive(Clone, Debug, Default)]
pub struct PeerSettings {
    pub values: Vec<(u64, u64)>,
}

impl PeerSettings {
    pub fn get(&self, id: u64) -> Option<u64> {
        self.values.iter().find(|(k, _)| *k == id).map(|(_, v)| *v)
    }
    pub fn datagrams(&self) -> bool {
        self.get(SETTING_H3_DATAGRAM) == Some(1)
    }
}

/// An HTTP/3 client connection.
pub struct H3Conn {
    pub conn: Connection,
    settings: watch::Receiver<Option<PeerSettings>>,
    _control: tokio::sync::Mutex<SendStream>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for H3Conn {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl H3Conn {
    /// Open the control stream with our SETTINGS (`settings` in wire order,
    /// as quic-go writes them) and start reading the peer's streams.
    pub async fn new(conn: Connection, settings: &[(u64, u64)]) -> io::Result<Arc<H3Conn>> {
        let mut ctl = conn.open_uni().await.map_err(conn_err)?;
        let mut body = Vec::new();
        for (k, v) in settings {
            varint::put(&mut body, *k);
            varint::put(&mut body, *v);
        }
        let mut b = Vec::with_capacity(body.len() + 8);
        varint::put(&mut b, STREAM_CONTROL);
        varint::put(&mut b, FRAME_SETTINGS);
        varint::put(&mut b, body.len() as u64);
        b.extend_from_slice(&body);
        ctl.write_all(&b).await.map_err(write_err)?;
        let (tx, rx) = watch::channel(None);
        let c2 = conn.clone();
        let task = tokio::spawn(async move {
            let tx = Arc::new(tx);
            while let Ok(s) = c2.accept_uni().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _ = read_uni(s, &tx).await;
                });
            }
        });
        Ok(Arc::new(H3Conn { conn, settings: rx, _control: tokio::sync::Mutex::new(ctl), task }))
    }

    /// Wait for the peer's SETTINGS.
    pub async fn peer_settings(&self) -> io::Result<PeerSettings> {
        let mut rx = self.settings.clone();
        loop {
            if let Some(s) = rx.borrow_and_update().clone() {
                return Ok(s);
            }
            tokio::select! {
                r = rx.changed() => { if r.is_err() { return Err(bad("h3: connection closed before settings")); } }
                e = self.conn.closed() => return Err(conn_err(e)),
            }
        }
    }

    pub fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }

    /// Open a request stream and send its HEADERS frame. With `fin` the
    /// request has no body.
    pub async fn send_request(&self, fields: &[(&str, &str)], fin: bool) -> io::Result<(SendStream, RecvStream)> {
        let (mut send, recv) = self.conn.open_bi().await.map_err(conn_err)?;
        let block = qpack::encode(fields);
        let mut b = Vec::with_capacity(block.len() + 10);
        varint::put(&mut b, FRAME_HEADERS);
        varint::put(&mut b, block.len() as u64);
        b.extend_from_slice(&block);
        send.write_all(&b).await.map_err(write_err)?;
        if fin {
            let _ = send.finish();
        }
        Ok((send, recv))
    }
}

async fn read_uni(mut s: RecvStream, tx: &watch::Sender<Option<PeerSettings>>) -> io::Result<()> {
    let ty = varint::read(&mut s).await?;
    if ty != STREAM_CONTROL {
        // QPACK streams (unused without a dynamic table), push and
        // reserved types: drain them so the peer never blocks.
        let mut buf = vec![0u8; 4096];
        while let Ok(Some(_)) = s.read(&mut buf).await {}
        return Ok(());
    }
    let mut first = true;
    loop {
        let ft = varint::read(&mut s).await?;
        let len = varint::read(&mut s).await? as usize;
        if len > 1 << 20 {
            return Err(bad("h3: control frame too large"));
        }
        let mut payload = vec![0u8; len];
        tokio::io::AsyncReadExt::read_exact(&mut s, &mut payload).await?;
        if first {
            if ft != FRAME_SETTINGS {
                return Err(bad("h3: first control frame is not SETTINGS"));
            }
            let mut vals = Vec::new();
            let mut p = &payload[..];
            while !p.is_empty() {
                let (k, n) = varint::get(p).ok_or_else(|| bad("h3: bad settings"))?;
                p = &p[n..];
                let (v, n) = varint::get(p).ok_or_else(|| bad("h3: bad settings"))?;
                p = &p[n..];
                vals.push((k, v));
            }
            let _ = tx.send(Some(PeerSettings { values: vals }));
            first = false;
        }
    }
}

/// The response head of a request.
#[derive(Debug, Default)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// Reads the frames of a request stream: response HEADERS, then DATA.
pub struct FrameReader {
    pub recv: RecvStream,
    buf: BytesMut,
    data_left: u64,
    eof: bool,
}

impl FrameReader {
    pub fn new(recv: RecvStream) -> FrameReader {
        FrameReader { recv, buf: BytesMut::with_capacity(16 << 10), data_left: 0, eof: false }
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if self.buf.capacity() - self.buf.len() < 4096 {
            self.buf.reserve(16 << 10);
        }
        let before = self.buf.len();
        let dst = self.buf.spare_capacity_mut();
        let mut rb = ReadBuf::uninit(dst);
        ready!(Pin::new(&mut self.recv).poll_read(cx, &mut rb))?;
        let n = rb.filled().len();
        unsafe { self.buf.set_len(before + n) };
        if n == 0 {
            self.eof = true;
        }
        Poll::Ready(Ok(n > 0))
    }

    /// Next frame header from the buffer: (type, length, header length).
    fn peek_header(&self) -> Option<(u64, u64, usize)> {
        let (t, a) = varint::get(&self.buf)?;
        let (l, b) = varint::get(&self.buf[a..])?;
        Some((t, l, a + b))
    }

    /// Read the response HEADERS (skipping interim 1xx and unknown frames).
    pub async fn read_response(&mut self) -> io::Result<Response> {
        std::future::poll_fn(|cx| self.poll_response(cx)).await
    }

    /// Poll for the response HEADERS; safe to call again after Pending.
    pub fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Response>> {
        loop {
            let Some((t, l, h)) = self.peek_header() else {
                if !ready!(self.poll_fill(cx))? {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "h3: stream ended before response")));
                }
                continue;
            };
            if l > 1 << 20 {
                return Poll::Ready(Err(bad("h3: frame too large")));
            }
            if self.buf.len() < h + l as usize {
                if !ready!(self.poll_fill(cx))? {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "h3: stream ended in a frame")));
                }
                continue;
            }
            self.buf.advance(h);
            let payload = self.buf.split_to(l as usize);
            match t {
                FRAME_HEADERS => {
                    let fields = qpack::decode(&payload)?;
                    let status = fields
                        .iter()
                        .find(|(k, _)| k == ":status")
                        .and_then(|(_, v)| v.parse::<u16>().ok())
                        .ok_or_else(|| bad("h3: response without :status"))?;
                    if (100..200).contains(&status) {
                        continue;
                    }
                    let headers = fields.into_iter().filter(|(k, _)| !k.starts_with(':')).collect();
                    return Poll::Ready(Ok(Response { status, headers }));
                }
                FRAME_DATA => return Poll::Ready(Err(bad("h3: DATA before HEADERS"))),
                _ => continue,
            }
        }
    }

    /// Read DATA payload bytes into `out`; Ok(0) at the end of the stream.
    pub fn poll_data(&mut self, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.data_left > 0 {
                if !self.buf.is_empty() {
                    let n = (self.data_left as usize).min(self.buf.len()).min(out.remaining());
                    out.put_slice(&self.buf[..n]);
                    self.buf.advance(n);
                    self.data_left -= n as u64;
                    return Poll::Ready(Ok(()));
                }
                // read payload straight into the caller's buffer
                let want = (self.data_left as usize).min(out.remaining());
                let mut sub = out.take(want);
                ready!(Pin::new(&mut self.recv).poll_read(cx, &mut sub))?;
                let n = sub.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "h3: stream ended in a DATA frame")));
                }
                unsafe { out.assume_init(n) };
                out.advance(n);
                self.data_left -= n as u64;
                return Poll::Ready(Ok(()));
            }
            if let Some((t, l, h)) = self.peek_header() {
                if t == FRAME_DATA {
                    self.buf.advance(h);
                    self.data_left = l;
                    continue;
                }
                // skip any other frame (trailers, unknown)
                if self.buf.len() >= h + l as usize {
                    self.buf.advance(h + l as usize);
                    continue;
                }
                if l > 1 << 20 {
                    return Poll::Ready(Err(bad("h3: frame too large")));
                }
            } else if self.eof {
                return Poll::Ready(Ok(()));
            }
            if !ready!(self.poll_fill(cx))? {
                if self.buf.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "h3: truncated frame")));
            }
        }
    }
}

/// Writes DATA frames: each poll_write becomes one frame (header + payload).
pub struct FrameWriter {
    pub send: SendStream,
    hdr: [u8; 9],
    hdr_len: u8,
    hdr_off: u8,
    frame_left: usize,
}

const MAX_FRAME: usize = 256 << 10;

impl FrameWriter {
    pub fn new(send: SendStream) -> FrameWriter {
        FrameWriter { send, hdr: [0; 9], hdr_len: 0, hdr_off: 0, frame_left: 0 }
    }

    pub fn poll_write_data(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.frame_left == 0 && self.hdr_len == 0 {
            let l = buf.len().min(MAX_FRAME);
            self.hdr[0] = FRAME_DATA as u8;
            let n = varint::write(&mut self.hdr[1..], l as u64);
            self.hdr_len = 1 + n as u8;
            self.hdr_off = 0;
            self.frame_left = l;
        }
        while self.hdr_off < self.hdr_len {
            let h = &self.hdr[self.hdr_off as usize..self.hdr_len as usize];
            let n = ready!(Pin::new(&mut self.send).poll_write(cx, h)).map_err(io::Error::from)?;
            self.hdr_off += n as u8;
        }
        let take = self.frame_left.min(buf.len());
        let n = ready!(Pin::new(&mut self.send).poll_write(cx, &buf[..take]))?;
        self.frame_left -= n;
        if self.frame_left == 0 {
            self.hdr_len = 0;
            self.hdr_off = 0;
        }
        Poll::Ready(Ok(n))
    }

    /// Write one complete DATA frame (used for packet framings).
    pub async fn write_frame(&mut self, payload: &[u8]) -> io::Result<()> {
        let mut h = [0u8; 9];
        h[0] = FRAME_DATA as u8;
        let n = varint::write(&mut h[1..], payload.len() as u64);
        let mut v = Vec::with_capacity(1 + n + payload.len());
        v.extend_from_slice(&h[..1 + n]);
        v.extend_from_slice(payload);
        self.send.write_all(&v).await.map_err(write_err)
    }
}

/// A request stream as a byte stream of DATA frames.
pub struct H3Stream {
    pub reader: FrameReader,
    pub writer: FrameWriter,
    pub _keep: Option<Arc<dyn std::any::Any + Send + Sync>>,
}

impl AsyncRead for H3Stream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.reader.poll_data(cx, buf)
    }
}

impl AsyncWrite for H3Stream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.writer.poll_write_data(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.writer.send.finish();
        Poll::Ready(Ok(()))
    }
}

impl Drop for H3Stream {
    fn drop(&mut self) {
        let _ = self.reader.recv.stop(0x100u32.into()); // H3_NO_ERROR
        let _ = self.writer.send.finish();
    }
}
