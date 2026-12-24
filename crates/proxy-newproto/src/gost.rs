//! GostRelay (mihomo `adapter/outbound/gost_relay.go`, `transport/gost/relay.go`):
//! the gost relay v1 protocol over TCP, optionally TLS, optionally a
//! single-stream smux (v1) session per dial.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use proxy_core::dialer::{connect_tcp, resolve_udp, DialOpts};
use proxy_core::opts::{OptResult, Opts};
use proxy_core::tls::{TlsClient, TlsOptions};
use proxy_core::{Address, ArcOutbound, BoxDatagram, BoxStream, Datagram, Outbound, OutboundInfo};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::common::{info, opt_err};

const CMD_CONNECT: u8 = 0x01;
const FLAG_UDP: u8 = 0x80;
const FEATURE_USER_AUTH: u8 = 0x01;
const FEATURE_ADDR: u8 = 0x02;
const FEATURE_NETWORK: u8 = 0x04;

pub struct GostRelay {
    info: OutboundInfo,
    dial: DialOpts,
    server: String,
    port: u16,
    forward: bool,
    tls: Option<TlsClient>,
    mux: bool,
    username: String,
    password: String,
}

fn relay_status_text(s: u8) -> &'static str {
    match s {
        0 => "ok",
        1 => "bad request",
        2 => "unauthorized",
        3 => "forbidden",
        4 => "timeout",
        5 => "service unavailable",
        6 => "host unreachable",
        7 => "network unreachable",
        8 => "internal server error",
        _ => "unknown",
    }
}

fn feature(out: &mut Vec<u8>, ty: u8, payload: &[u8]) {
    out.push(ty);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

/// writeRelayRequest
pub fn relay_request(cmd: u8, target: Option<&Address>, network: u16, user: &str, pass: &str) -> io::Result<Vec<u8>> {
    let mut feats = Vec::new();
    if !user.is_empty() || !pass.is_empty() {
        if user.len() > 0xff || pass.len() > 0xff {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "gost relay username or password too long"));
        }
        let mut a = Vec::with_capacity(2 + user.len() + pass.len());
        a.push(user.len() as u8);
        a.extend_from_slice(user.as_bytes());
        a.push(pass.len() as u8);
        a.extend_from_slice(pass.as_bytes());
        feature(&mut feats, FEATURE_USER_AUTH, &a);
    }
    if let Some(t) = target {
        if let Address::Domain(d, _) = t {
            if d.len() > 0xff {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "relay target host too long"));
            }
        }
        let mut a = Vec::new();
        match t {
            Address::Ip(SocketAddr::V6(v6)) if v6.ip().to_ipv4_mapped().is_some() => {
                a.push(1);
                a.extend_from_slice(&v6.ip().to_ipv4_mapped().unwrap().octets());
                a.extend_from_slice(&v6.port().to_be_bytes());
            }
            other => other.write_socks(&mut a),
        }
        feature(&mut feats, FEATURE_ADDR, &a);
    }
    feature(&mut feats, FEATURE_NETWORK, &network.to_be_bytes());
    if feats.len() > 0xffff {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "gost relay feature list too large"));
    }
    let mut out = vec![1, cmd];
    out.extend_from_slice(&(feats.len() as u16).to_be_bytes());
    out.extend_from_slice(&feats);
    Ok(out)
}

async fn read_response<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<()> {
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await?;
    if h[0] != 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("gost relay bad version: {}", h[0])));
    }
    if h[1] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("gost relay connect failed with status 0x{:02x} ({})", h[1], relay_status_text(h[1])),
        ));
    }
    let mut left = u16::from_be_bytes([h[2], h[3]]) as usize;
    let mut tmp = [0u8; 256];
    while left > 0 {
        let k = left.min(tmp.len());
        s.read_exact(&mut tmp[..k]).await?;
        left -= k;
    }
    Ok(())
}

// ------------------------------------------------------------------ smux

const SMUX_SYN: u8 = 0;
const SMUX_FIN: u8 = 1;
const SMUX_PSH: u8 = 2;
const SMUX_MAX_FRAME: usize = 32768;

/// One smux v1 stream (sid 3, the client's first) owning its session.
pub struct SmuxStream<S> {
    inner: S,
    sid: u32,
    rbuf: BytesMut,
    /// bytes of the current PSH payload still to deliver
    data_left: usize,
    /// bytes of a foreign frame still to skip
    skip_left: usize,
    eof: bool,
    wbuf: Vec<u8>,
    wpos: usize,
}

fn smux_header(out: &mut Vec<u8>, cmd: u8, sid: u32, len: usize) {
    out.push(1);
    out.push(cmd);
    out.extend_from_slice(&(len as u16).to_le_bytes());
    out.extend_from_slice(&sid.to_le_bytes());
}

impl<S: AsyncRead + AsyncWrite + Unpin> SmuxStream<S> {
    pub async fn open(mut inner: S) -> io::Result<SmuxStream<S>> {
        let sid = 3;
        let mut syn = Vec::with_capacity(8);
        smux_header(&mut syn, SMUX_SYN, sid, 0);
        inner.write_all(&syn).await?;
        inner.flush().await?;
        Ok(SmuxStream {
            inner,
            sid,
            rbuf: BytesMut::with_capacity(64 * 1024),
            data_left: 0,
            skip_left: 0,
            eof: false,
            wbuf: Vec::new(),
            wpos: 0,
        })
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        if self.rbuf.capacity() - self.rbuf.len() < 4096 {
            self.rbuf.reserve(64 * 1024);
        }
        let mut rb = ReadBuf::uninit(self.rbuf.spare_capacity_mut());
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb))?;
        let n = rb.filled().len();
        unsafe { self.rbuf.set_len(self.rbuf.len() + n) };
        Poll::Ready(Ok(n))
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.wpos < self.wbuf.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.wbuf[self.wpos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.wpos += n;
        }
        self.wbuf.clear();
        self.wpos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SmuxStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.data_left > 0 && !this.rbuf.is_empty() {
                let n = this.data_left.min(this.rbuf.len()).min(buf.remaining());
                buf.put_slice(&this.rbuf[..n]);
                this.rbuf.advance(n);
                this.data_left -= n;
                return Poll::Ready(Ok(()));
            }
            if this.skip_left > 0 && !this.rbuf.is_empty() {
                let n = this.skip_left.min(this.rbuf.len());
                this.rbuf.advance(n);
                this.skip_left -= n;
                continue;
            }
            if this.data_left == 0 && this.skip_left == 0 && this.rbuf.len() >= 8 {
                let cmd = this.rbuf[1];
                let len = u16::from_le_bytes([this.rbuf[2], this.rbuf[3]]) as usize;
                let sid = u32::from_le_bytes([this.rbuf[4], this.rbuf[5], this.rbuf[6], this.rbuf[7]]);
                this.rbuf.advance(8);
                match cmd {
                    SMUX_PSH if sid == this.sid => this.data_left = len,
                    SMUX_FIN if sid == this.sid => {
                        this.eof = true;
                        continue;
                    }
                    SMUX_PSH | 4 => this.skip_left = len,
                    _ => {}
                }
                continue;
            }
            let n = ready!(this.poll_fill(cx))?;
            if n == 0 {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SmuxStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.wbuf.is_empty() {
            ready!(this.poll_drain(cx))?;
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = data.len().min(4 * SMUX_MAX_FRAME);
        for chunk in data[..take].chunks(SMUX_MAX_FRAME) {
            smux_header(&mut this.wbuf, SMUX_PSH, this.sid, chunk.len());
            this.wbuf.extend_from_slice(chunk);
        }
        // the frames are owned now: report them written; flush drains them
        match this.poll_drain(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            _ => Poll::Ready(Ok(take)),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_drain(cx))?;
        if self.sid != 0 {
            let sid = self.sid;
            smux_header(&mut self.wbuf, SMUX_FIN, sid, 0);
            self.sid = 0;
            ready!(self.as_mut().poll_drain(cx))?;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }
}

impl GostRelay {
    async fn dial_server(&self) -> io::Result<BoxStream> {
        let tcp = connect_tcp(&self.server, self.port, &self.dial).await?;
        let base: BoxStream = match &self.tls {
            Some(t) => Box::new(t.connect(&self.server, tcp).await?),
            None => Box::new(tcp),
        };
        if self.mux {
            return Ok(Box::new(SmuxStream::open(base).await?));
        }
        Ok(base)
    }

    async fn handshake(&self, cmd: u8, target: &Address, network: u16) -> io::Result<BoxStream> {
        let mut c = self.dial_server().await?;
        let t = if self.forward { None } else { Some(target) };
        let req = relay_request(cmd, t, network, &self.username, &self.password)?;
        c.write_all(&req).await?;
        c.flush().await?;
        read_response(&mut c).await?;
        Ok(c)
    }
}

#[async_trait]
impl Outbound for GostRelay {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }
    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        self.handshake(CMD_CONNECT, dst, 0)
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("{} connect error: {e}", self.info.addr)))
    }
    async fn dial_udp(&self, dst: &Address) -> io::Result<BoxDatagram> {
        let raddr = resolve_udp(dst, &self.dial).await?;
        let c = self
            .handshake(CMD_CONNECT | FLAG_UDP, &Address::Ip(raddr), 1)
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("{} udp connect error: {e}", self.info.addr)))?;
        let (r, w) = tokio::io::split(c);
        Ok(Box::new(RelayPacketConn { r: Mutex::new(r), w: Mutex::new(w), raddr, dial: self.dial.clone() }))
    }
}

struct RelayPacketConn {
    r: Mutex<ReadHalf<BoxStream>>,
    w: Mutex<WriteHalf<BoxStream>>,
    raddr: SocketAddr,
    dial: DialOpts,
}

#[async_trait]
impl Datagram for RelayPacketConn {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        if buf.len() > 0xffff {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("gost relay udp packet too large: {}", buf.len())));
        }
        let to = resolve_udp(dst, &self.dial).await?;
        if to != self.raddr {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("gost relay udp association is bound to {}, got {}", self.raddr, to),
            ));
        }
        let mut out = Vec::with_capacity(buf.len() + 2);
        out.extend_from_slice(&(buf.len() as u16).to_be_bytes());
        out.extend_from_slice(buf);
        let mut w = self.w.lock().await;
        w.write_all(&out).await?;
        w.flush().await?;
        Ok(buf.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut r = self.r.lock().await;
        let len = r.read_u16().await? as usize;
        if len <= buf.len() {
            r.read_exact(&mut buf[..len]).await?;
            return Ok((len, Address::Ip(self.raddr)));
        }
        let mut tmp = vec![0u8; len];
        r.read_exact(&mut tmp).await?;
        let n = buf.len();
        buf.copy_from_slice(&tmp[..n]);
        Ok((n, Address::Ip(self.raddr)))
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from(([0, 0, 0, 0], 0)))
    }
    async fn close(&self) -> io::Result<()> {
        let _ = self.w.lock().await.shutdown().await;
        Ok(())
    }
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let name = o.req_str("name")?;
    let server = o.req_str("server")?;
    let port = o.req_int("port")?;
    if server.is_empty() || port <= 0 || port > 0xffff {
        return Err(opt_err(format!("gost-relay {name} requires a valid server and port")));
    }
    let port = port as u16;
    let tls = if o.flag("tls")? {
        let mut t = TlsOptions::from_opts(o, "sni")?;
        t.alpn.clear();
        if t.server_name.is_empty() {
            t.server_name = server.clone();
        }
        Some(t.build()?)
    } else {
        None
    };
    Ok(std::sync::Arc::new(GostRelay {
        info: info(o, "GostRelay", &server, port)?,
        dial: DialOpts::from_opts(o)?,
        server,
        port,
        forward: o.flag("forward")?,
        tls,
        mux: o.flag("mux")?,
        username: o.string("username")?,
        password: o.string("password")?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_vectors() {
        let r = relay_request(1, Some(&Address::Domain("a.b".into(), 80)), 0, "u", "pw").unwrap();
        assert_eq!(
            r,
            vec![1, 1, 0, 23, 1, 0, 5, 1, b'u', 2, b'p', b'w', 2, 0, 7, 3, 3, b'a', b'.', b'b', 0, 80, 4, 0, 2, 0, 0]
        );
        let r = relay_request(0x81, None, 1, "", "").unwrap();
        assert_eq!(r, vec![1, 0x81, 0, 5, 4, 0, 2, 0, 1]);
        let r = relay_request(1, Some(&Address::Ip("1.2.3.4:443".parse().unwrap())), 0, "", "").unwrap();
        assert_eq!(r, vec![1, 1, 0, 15, 2, 0, 7, 1, 1, 2, 3, 4, 1, 187, 4, 0, 2, 0, 0]);
    }

    #[test]
    fn parse_errors() {
        let v = proxy_core::value::parse_yaml("{name: g, type: gost-relay, server: '', port: 1}").unwrap();
        assert!(parse(&Opts::new(&v)).err().unwrap().0.contains("requires a valid server and port"));
        let v = proxy_core::value::parse_yaml("{name: g, type: gost-relay, server: h, port: 70000}").unwrap();
        assert!(parse(&Opts::new(&v)).is_err());
    }
}
