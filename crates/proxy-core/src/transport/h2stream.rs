//! HTTP/2 based tunnels: gRPC "gun" (`grpc-opts`) and plain HTTP/2 (`h2-opts`).

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::outbound::BoxStream;

fn h2err(e: h2::Error) -> io::Error {
    if e.is_io() {
        e.into_io().unwrap()
    } else {
        io::Error::new(io::ErrorKind::Other, e.to_string())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Framing {
    Raw,
    Gun,
}

/// One HTTP/2 request stream exposed as a byte stream.
pub struct H2Stream {
    send: SendStream<Bytes>,
    recv: RecvStream,
    framing: Framing,
    rbuf: BytesMut,
    // gun decoding state: bytes left in the current payload
    gun_left: usize,
    wpending: Option<Bytes>,
    wlen: usize,
    _conn: tokio::task::JoinHandle<()>,
}

impl H2Stream {
    fn release(&mut self, n: usize) {
        let _ = self.recv.flow_control().release_capacity(n);
    }
}

impl AsyncRead for H2Stream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match this.framing {
                Framing::Raw => {
                    if !this.rbuf.is_empty() {
                        let n = this.rbuf.len().min(buf.remaining());
                        buf.put_slice(&this.rbuf[..n]);
                        this.rbuf.advance(n);
                        return Poll::Ready(Ok(()));
                    }
                }
                Framing::Gun => {
                    if this.gun_left > 0 && !this.rbuf.is_empty() {
                        let n = this.gun_left.min(this.rbuf.len()).min(buf.remaining());
                        buf.put_slice(&this.rbuf[..n]);
                        this.rbuf.advance(n);
                        this.gun_left -= n;
                        return Poll::Ready(Ok(()));
                    }
                    if this.gun_left == 0 {
                        // 0x00 | u32 length | 0x0A | uleb128 | payload
                        if let Some((hdr, plen)) = parse_gun_header(&this.rbuf) {
                            this.rbuf.advance(hdr);
                            this.gun_left = plen;
                            if plen == 0 {
                                continue;
                            }
                            continue;
                        }
                    }
                }
            }
            match ready!(this.recv.poll_data(cx)) {
                Some(Ok(d)) => {
                    let n = d.len();
                    this.rbuf.extend_from_slice(&d);
                    this.release(n);
                }
                Some(Err(e)) => {
                    if e.reason() == Some(h2::Reason::NO_ERROR) || e.reason() == Some(h2::Reason::CANCEL) {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(h2err(e)));
                }
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

/// Returns (header length, payload length) if a full gun header is buffered.
fn parse_gun_header(b: &[u8]) -> Option<(usize, usize)> {
    if b.len() < 6 {
        return None;
    }
    let grpc_len = u32::from_be_bytes([b[1], b[2], b[3], b[4]]) as usize;
    if b[5] != 0x0A {
        // not a bytes field: skip the whole message as opaque payload
        return Some((5, grpc_len));
    }
    let mut v: u64 = 0;
    let mut shift = 0;
    let mut i = 6;
    loop {
        if i >= b.len() {
            return None;
        }
        let c = b[i];
        v |= ((c & 0x7f) as u64) << shift;
        i += 1;
        if c & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 63 {
            return Some((5, grpc_len));
        }
    }
    let _ = grpc_len;
    Some((i, v as usize))
}

fn uleb128(mut v: usize, out: &mut BytesMut) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.extend_from_slice(&[b]);
        if v == 0 {
            break;
        }
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.wpending.is_none() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(64 * 1024);
            let data = match this.framing {
                Framing::Raw => Bytes::copy_from_slice(&buf[..take]),
                Framing::Gun => {
                    let mut out = BytesMut::with_capacity(take + 16);
                    let mut lenbuf = BytesMut::new();
                    uleb128(take, &mut lenbuf);
                    let grpc_len = 1 + lenbuf.len() + take;
                    out.extend_from_slice(&[0]);
                    out.extend_from_slice(&(grpc_len as u32).to_be_bytes());
                    out.extend_from_slice(&[0x0A]);
                    out.extend_from_slice(&lenbuf);
                    out.extend_from_slice(&buf[..take]);
                    out.freeze()
                }
            };
            this.wpending = Some(data);
            this.wlen = take;
        }
        // send as capacity permits
        loop {
            let pending = this.wpending.as_mut().unwrap();
            if pending.is_empty() {
                this.wpending = None;
                return Poll::Ready(Ok(this.wlen));
            }
            this.send.reserve_capacity(pending.len());
            let cap = match ready!(this.send.poll_capacity(cx)) {
                Some(Ok(c)) => c,
                Some(Err(e)) => return Poll::Ready(Err(h2err(e))),
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            };
            if cap == 0 {
                continue;
            }
            let chunk = pending.split_to(cap.min(pending.len()));
            this.send.send_data(chunk, false).map_err(h2err)?;
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

async fn open(
    io: BoxStream,
    req: http::Request<()>,
    framing: Framing,
) -> io::Result<BoxStream> {
    let (client, conn) = h2::client::Builder::new()
        .initial_window_size(4 << 20)
        .initial_connection_window_size(8 << 20)
        .max_frame_size(1 << 16)
        .handshake::<_, Bytes>(io)
        .await
        .map_err(h2err)?;
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut client = client.ready().await.map_err(h2err)?;
    let (resp, send) = client.send_request(req, false).map_err(h2err)?;
    let resp = resp.await.map_err(h2err)?;
    if framing == Framing::Raw && resp.status() != http::StatusCode::OK {
        return Err(io::Error::new(io::ErrorKind::Other, format!("unexpected status {}", resp.status())));
    }
    let recv = resp.into_body();
    Ok(Box::new(H2Stream {
        send,
        recv,
        framing,
        rbuf: BytesMut::with_capacity(32 * 1024),
        gun_left: 0,
        wpending: None,
        wlen: 0,
        _conn: task,
    }))
}

/// gRPC gun tunnel (`network: grpc`). `io` must already be TLS with ALPN h2.
pub async fn grpc_connect(io: BoxStream, host: &str, service_name: &str, user_agent: &str) -> io::Result<BoxStream> {
    let service = if service_name.is_empty() { "GunService" } else { service_name };
    let path = if service.starts_with('/') { service.to_string() } else { format!("/{service}/Tun") };
    let ua = if user_agent.is_empty() { "grpc-go/1.36.0" } else { user_agent };
    let req = http::Request::builder()
        .method("POST")
        .uri(format!("https://{host}{path}"))
        .header("content-type", "application/grpc")
        .header("user-agent", ua)
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    open(io, req, Framing::Gun).await
}

/// HTTP/2 tunnel (`network: h2`): a PUT whose body is the stream.
pub async fn h2_connect(io: BoxStream, host: &str, path: &str, headers: &[(String, String)]) -> io::Result<BoxStream> {
    let p = if path.is_empty() { "/" } else { path };
    let mut b = http::Request::builder().method("PUT").uri(format!("https://{host}{p}"));
    for (k, v) in headers {
        b = b.header(k.as_str(), v.as_str());
    }
    let req = b.body(()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    open(io, req, Framing::Raw).await
}
