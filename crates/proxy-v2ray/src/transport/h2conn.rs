//! HTTP/2 request streams as byte pipes, shared by `network: h2`, gRPC
//! (gun) and xhttp.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use futures::FutureExt;
use h2::client::{ResponseFuture, SendRequest};
use h2::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use proxy_core::BoxStream;

use crate::common::rand_intn;

pub fn h2err(e: h2::Error) -> io::Error {
    if e.is_io() {
        e.into_io().unwrap()
    } else {
        io::Error::new(io::ErrorKind::Other, e.to_string())
    }
}

/// Client-side HTTP/2 handshake with Go-transport-like settings.
pub async fn handshake(io: BoxStream) -> io::Result<SendRequest<Bytes>> {
    let (client, conn) = h2::client::Builder::new()
        .enable_push(false)
        .initial_window_size(4 << 20)
        .initial_connection_window_size(1 << 30)
        .max_frame_size(1 << 20)
        .max_header_list_size(10 << 20)
        .max_send_buffer_size(1 << 20)
        .handshake::<_, Bytes>(io)
        .await
        .map_err(h2err)?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(client)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StatusCheck {
    None,
    /// 2xx required; the message prefixes the error
    Success(&'static str),
    /// exactly 200 required
    Ok(&'static str),
}

enum Resp {
    Waiting(ResponseFuture),
    Body(RecvStream),
    Done,
    Failed(String),
}

/// gun framing decoder state
struct GunRead {
    left: usize,
    hdr: [u8; 16],
    hlen: usize,
}

/// One HTTP/2 request: writes go to the request body, reads come from the
/// response body.
pub struct H2Pipe {
    send: Option<SendStream<Bytes>>,
    resp: Resp,
    check: StatusCheck,
    cur: Bytes,
    gun: Option<GunRead>,
    gun_write: bool,
    wpending: Option<Bytes>,
    wlen: usize,
    _guard: Option<Arc<dyn Send + Sync>>,
    on_drop: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl Drop for H2Pipe {
    fn drop(&mut self) {
        if let Some(f) = self.on_drop.take() {
            f();
        }
    }
}

impl H2Pipe {
    pub fn new(send: Option<SendStream<Bytes>>, resp: ResponseFuture, check: StatusCheck, gun: bool) -> H2Pipe {
        H2Pipe {
            send,
            resp: Resp::Waiting(resp),
            check,
            cur: Bytes::new(),
            gun: if gun { Some(GunRead { left: 0, hdr: [0; 16], hlen: 0 }) } else { None },
            gun_write: gun,
            wpending: None,
            wlen: 0,
            _guard: None,
            on_drop: None,
        }
    }

    pub fn with_guard(mut self, g: Arc<dyn Send + Sync>) -> Self {
        self._guard = Some(g);
        self
    }

    pub fn on_drop(mut self, f: Box<dyn FnOnce() + Send + Sync>) -> Self {
        self.on_drop = Some(f);
        self
    }

    /// Wait for the response head (stream-one / downloads check it eagerly).
    pub fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.resp {
                Resp::Waiting(f) => match ready!(f.poll_unpin(cx)) {
                    Ok(r) => {
                        let st = r.status().as_u16();
                        let bad = match self.check {
                            StatusCheck::None => None,
                            StatusCheck::Success(m) if !(200..300).contains(&st) => Some(m),
                            StatusCheck::Ok(m) if st != 200 => Some(m),
                            _ => None,
                        };
                        if let Some(m) = bad {
                            let reason = r.status().canonical_reason().unwrap_or("");
                            let msg = format!("{m}: {st} {reason}");
                            self.resp = Resp::Failed(msg.clone());
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, msg)));
                        }
                        self.resp = Resp::Body(r.into_body());
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        self.resp = Resp::Failed(msg);
                        return Poll::Ready(Err(h2err(e)));
                    }
                },
                Resp::Failed(m) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, m.clone()))),
                _ => return Poll::Ready(Ok(())),
            }
        }
    }

    /// Next DATA chunk into `cur`; false at end of body.
    fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        ready!(self.poll_response(cx))?;
        let Resp::Body(body) = &mut self.resp else { return Poll::Ready(Ok(false)) };
        loop {
            match ready!(body.poll_data(cx)) {
                Some(Ok(d)) => {
                    let _ = body.flow_control().release_capacity(d.len());
                    if d.is_empty() {
                        continue;
                    }
                    self.cur = d;
                    return Poll::Ready(Ok(true));
                }
                Some(Err(e)) => {
                    if e.reason() == Some(h2::Reason::NO_ERROR) || e.reason() == Some(h2::Reason::CANCEL) {
                        self.resp = Resp::Done;
                        return Poll::Ready(Ok(false));
                    }
                    return Poll::Ready(Err(h2err(e)));
                }
                None => {
                    self.resp = Resp::Done;
                    return Poll::Ready(Ok(false));
                }
            }
        }
    }
}

fn read_uvarint(b: &[u8]) -> Option<Result<(u64, usize), ()>> {
    let mut x: u64 = 0;
    let mut s = 0u32;
    for (i, &c) in b.iter().enumerate() {
        if i == 10 {
            return Some(Err(()));
        }
        if c < 0x80 {
            if i == 9 && c > 1 {
                return Some(Err(()));
            }
            return Some(Ok((x | (c as u64) << s, i + 1)));
        }
        x |= ((c & 0x7f) as u64) << s;
        s += 7;
    }
    if b.len() >= 10 {
        return Some(Err(()));
    }
    None
}

pub fn put_uvarint(mut v: u64, out: &mut BytesMut) {
    while v >= 0x80 {
        out.extend_from_slice(&[(v as u8) | 0x80]);
        v >>= 7;
    }
    out.extend_from_slice(&[v as u8]);
}

impl AsyncRead for H2Pipe {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match &mut this.gun {
                None => {
                    if !this.cur.is_empty() {
                        let n = this.cur.len().min(buf.remaining());
                        buf.put_slice(&this.cur[..n]);
                        this.cur.advance(n);
                        return Poll::Ready(Ok(()));
                    }
                }
                Some(g) => {
                    if g.left > 0 && !this.cur.is_empty() {
                        let n = g.left.min(this.cur.len()).min(buf.remaining());
                        buf.put_slice(&this.cur[..n]);
                        this.cur.advance(n);
                        g.left -= n;
                        return Poll::Ready(Ok(()));
                    }
                    if g.left == 0 {
                        // 0x00 | len32 | 0x0A | uvarint | payload
                        while g.hlen < 6 && !this.cur.is_empty() {
                            g.hdr[g.hlen] = this.cur[0];
                            g.hlen += 1;
                            this.cur.advance(1);
                        }
                        if g.hlen >= 6 {
                            let mut done = false;
                            loop {
                                match read_uvarint(&g.hdr[6..g.hlen]) {
                                    Some(Ok((v, _))) => {
                                        g.left = v as usize;
                                        g.hlen = 0;
                                        done = true;
                                        break;
                                    }
                                    Some(Err(())) => {
                                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "invalid length")))
                                    }
                                    None => {}
                                }
                                if this.cur.is_empty() || g.hlen == 16 {
                                    break;
                                }
                                g.hdr[g.hlen] = this.cur[0];
                                g.hlen += 1;
                                this.cur.advance(1);
                            }
                            if done {
                                continue;
                            }
                        }
                    }
                }
            }
            match ready!(this.poll_chunk(cx)) {
                Ok(true) => continue,
                Ok(false) => {
                    if let Some(g) = &this.gun {
                        if g.hlen > 0 && g.hlen < 6 {
                            return Poll::Ready(Ok(())); // io.ErrUnexpectedEOF -> io.EOF
                        }
                        if g.hlen >= 6 {
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "invalid length")));
                        }
                    }
                    return Poll::Ready(Ok(()));
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl AsyncWrite for H2Pipe {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.wpending.is_none() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(256 * 1024);
            let data = if this.gun_write {
                let mut out = BytesMut::with_capacity(take + 16);
                let mut lenbuf = BytesMut::with_capacity(10);
                put_uvarint(take as u64, &mut lenbuf);
                out.extend_from_slice(&[0]);
                out.extend_from_slice(&((1 + lenbuf.len() + take) as u32).to_be_bytes());
                out.extend_from_slice(&[0x0A]);
                out.extend_from_slice(&lenbuf);
                out.extend_from_slice(&buf[..take]);
                out.freeze()
            } else {
                Bytes::copy_from_slice(&buf[..take])
            };
            this.wpending = Some(data);
            this.wlen = take;
        }
        let Some(send) = this.send.as_mut() else { return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())) };
        loop {
            let pending = this.wpending.as_mut().unwrap();
            if pending.is_empty() {
                this.wpending = None;
                return Poll::Ready(Ok(this.wlen));
            }
            if send.capacity() == 0 {
                send.reserve_capacity(pending.len());
                match ready!(send.poll_capacity(cx)) {
                    Some(Ok(_)) => {}
                    Some(Err(e)) => return Poll::Ready(Err(h2err(e))),
                    None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                }
            }
            let cap = send.capacity();
            if cap == 0 {
                continue;
            }
            let chunk = pending.split_to(cap.min(pending.len()));
            send.send_data(chunk, false).map_err(h2err)?;
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(mut s) = self.send.take() {
            let _ = s.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

/// `h2-opts`
#[derive(Clone, Debug, Default)]
pub struct H2Config {
    pub hosts: Vec<String>,
    pub path: String,
}

/// `network: h2` (mihomo transport/vmess/h2.go): one PUT per connection,
/// started on first use. The response status is not checked.
pub async fn connect(io: BoxStream, cfg: &Arc<H2Config>) -> io::Result<BoxStream> {
    let client = handshake(io).await?;
    if cfg.hosts.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "hosts is empty"));
    }
    let host = &cfg.hosts[rand_intn(cfg.hosts.len())];
    let p = crate::common::request_uri(&cfg.path, "");
    let req = http::Request::builder()
        .method("PUT")
        .uri(format!("https://{host}{p}"))
        .header("accept-encoding", "identity")
        .header("user-agent", "Go-http-client/2.0")
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let mut client = client.ready().await.map_err(h2err)?;
    let (resp, send) = client.send_request(req, false).map_err(h2err)?;
    Ok(Box::new(H2Pipe::new(Some(send), resp, StatusCheck::None, false)))
}
