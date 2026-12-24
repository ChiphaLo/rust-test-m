//! HTTP/2 CONNECT tunnels over a shared `h2` client connection.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use bytes::{Buf, Bytes};
use h2::client::{ResponseFuture, SendRequest};
use h2::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub fn h2err(e: h2::Error) -> io::Error {
    if e.is_io() {
        e.into_io().unwrap()
    } else {
        io::Error::new(io::ErrorKind::Other, e.to_string())
    }
}

/// Handshake an HTTP/2 client connection on `io` (Go http2 transport
/// windows: 4 MiB per stream, 1 GiB per connection).
pub async fn handshake<T>(io: T) -> io::Result<(SendRequest<Bytes>, tokio::task::JoinHandle<()>)>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (client, conn) = h2::client::Builder::new()
        .initial_window_size(4 << 20)
        .initial_connection_window_size(1 << 30)
        .max_frame_size(1 << 16)
        .max_send_buffer_size(1 << 20)
        .enable_push(false)
        .handshake::<_, Bytes>(io)
        .await
        .map_err(h2err)?;
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok((client, task))
}

/// Called once with the response status (to reset health timers etc.).
pub type OnResponse = Box<dyn FnOnce(u16) + Send + Sync>;

/// One CONNECT stream. The response is awaited lazily on the first read,
/// like mihomo, which returns the conn as soon as the request is sent.
pub struct H2Tunnel {
    send: SendStream<Bytes>,
    resp: Option<ResponseFuture>,
    recv: Option<RecvStream>,
    rbuf: Bytes,
    wpending: Option<Bytes>,
    wlen: usize,
    on_resp: Option<OnResponse>,
    pub guard: Option<Box<dyn std::any::Any + Send + Sync>>,
}

impl H2Tunnel {
    pub fn new(send: SendStream<Bytes>, resp: ResponseFuture, on_resp: Option<OnResponse>) -> H2Tunnel {
        H2Tunnel { send, resp: Some(resp), recv: None, rbuf: Bytes::new(), wpending: None, wlen: 0, on_resp, guard: None }
    }

    fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(fut) = self.resp.as_mut() {
            let r = ready!(Pin::new(fut).poll(cx));
            self.resp = None;
            let resp = r.map_err(h2err)?;
            let status = resp.status().as_u16();
            if let Some(f) = self.on_resp.take() {
                f(status);
            }
            if status != 200 {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("unexpected status code: {status}"))));
            }
            self.recv = Some(resp.into_body());
        }
        if self.recv.is_none() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "request failed")));
        }
        Poll::Ready(Ok(()))
    }
}

use std::future::Future;

impl AsyncRead for H2Tunnel {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_response(cx))?;
        loop {
            if !this.rbuf.is_empty() {
                let n = this.rbuf.len().min(buf.remaining());
                buf.put_slice(&this.rbuf[..n]);
                this.rbuf.advance(n);
                return Poll::Ready(Ok(()));
            }
            let recv = this.recv.as_mut().unwrap();
            match ready!(recv.poll_data(cx)) {
                Some(Ok(d)) => {
                    let _ = recv.flow_control().release_capacity(d.len());
                    this.rbuf = d;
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

impl AsyncWrite for H2Tunnel {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.wpending.is_none() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(256 << 10);
            this.wpending = Some(Bytes::copy_from_slice(&buf[..take]));
            this.wlen = take;
        }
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

impl Drop for H2Tunnel {
    fn drop(&mut self) {
        self.send.send_reset(h2::Reason::CANCEL);
    }
}
