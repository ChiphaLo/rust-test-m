//! Datagram adapters: Shadowsocks over UDP, UDP-over-TCP (sing `uot`).

use std::io;
use std::net::SocketAddr;

use async_trait::async_trait;
use proxy_core::{Address, BoxStream, Datagram};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

use crate::method::UdpCodec;

/// Shadowsocks UDP relay (`method.DialPacketConn(BindPacketConn(pc, server))`).
pub struct SsUdp {
    pub sock: UdpSocket,
    pub server: SocketAddr,
    pub codec: UdpCodec,
}

#[async_trait]
impl Datagram for SsUdp {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        let pkt = self.codec.encode(buf, dst)?;
        self.sock.send_to(&pkt, self.server).await?;
        Ok(buf.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        loop {
            let (n, from) = self.sock.recv_from(buf).await?;
            // BindPacketConn: only packets from the server
            let from = match from {
                SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
                    Some(v4) => SocketAddr::new(v4.into(), v6.port()),
                    None => from,
                },
                f => f,
            };
            if from != self.server {
                continue;
            }
            return self.codec.decode(buf, n);
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }
}

/// sing `uot.AddrParser`: 0x00 IPv4, 0x01 IPv6, 0x02 FQDN.
pub fn uot_addr(dst: &Address, out: &mut Vec<u8>) {
    match dst {
        Address::Ip(SocketAddr::V4(v4)) => {
            out.push(0);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        Address::Ip(SocketAddr::V6(v6)) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                out.push(0);
                out.extend_from_slice(&v4.octets());
            } else {
                out.push(1);
                out.extend_from_slice(&v6.ip().octets());
            }
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        Address::Domain(d, p) => {
            out.push(2);
            let b = &d.as_bytes()[..d.len().min(255)];
            out.push(b.len() as u8);
            out.extend_from_slice(b);
            out.extend_from_slice(&p.to_be_bytes());
        }
    }
}

async fn read_uot_addr<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> io::Result<Address> {
    let fam = r.read_u8().await?;
    match fam {
        0 => {
            let mut b = [0u8; 6];
            r.read_exact(&mut b).await?;
            Ok(Address::Ip(SocketAddr::new(
                std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).into(),
                u16::from_be_bytes([b[4], b[5]]),
            )))
        }
        1 => {
            let mut b = [0u8; 18];
            r.read_exact(&mut b).await?;
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[..16]);
            let ip = std::net::Ipv6Addr::from(o);
            let port = u16::from_be_bytes([b[16], b[17]]);
            Ok(Address::Ip(match ip.to_ipv4_mapped() {
                Some(v4) => SocketAddr::new(v4.into(), port),
                None => SocketAddr::new(ip.into(), port),
            }))
        }
        2 => {
            let l = r.read_u8().await? as usize;
            let mut b = vec![0u8; l + 2];
            r.read_exact(&mut b).await?;
            let port = u16::from_be_bytes([b[l], b[l + 1]]);
            b.truncate(l);
            let s = String::from_utf8_lossy(&b).into_owned();
            Ok(Address::from_host_port(&s, port))
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, format!("unknown address family: {fam}"))),
    }
}

/// UDP over TCP (v1 `uot.NewConn`, v2 `uot.NewLazyConn` with the request
/// header written together with the first packet).
pub struct UotDatagram {
    r: Mutex<ReadHalf<BoxStream>>,
    w: Mutex<(WriteHalf<BoxStream>, Option<Vec<u8>>)>,
}

impl UotDatagram {
    /// `request`: v2 request header (`isConnect=0 || socks addr`), `None` for v1.
    pub fn new(s: BoxStream, request: Option<Vec<u8>>) -> UotDatagram {
        let (r, w) = tokio::io::split(s);
        UotDatagram { r: Mutex::new(r), w: Mutex::new((w, request)) }
    }
}

#[async_trait]
impl Datagram for UotDatagram {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        if buf.len() > 0xFFFF {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "packet too large"));
        }
        let mut g = self.w.lock().await;
        let mut v = Vec::with_capacity(buf.len() + 32);
        if let Some(req) = g.1.take() {
            v.extend_from_slice(&req);
        }
        uot_addr(dst, &mut v);
        v.extend_from_slice(&(buf.len() as u16).to_be_bytes());
        v.extend_from_slice(buf);
        g.0.write_all(&v).await?;
        g.0.flush().await?;
        Ok(buf.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut r = self.r.lock().await;
        let addr = read_uot_addr(&mut *r).await?;
        let len = r.read_u16().await? as usize;
        if buf.len() < len {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "UoT read: short buffer"));
        }
        r.read_exact(&mut buf[..len]).await?;
        Ok((len, addr))
    }
    async fn close(&self) -> io::Result<()> {
        let mut g = self.w.lock().await;
        let _ = g.0.shutdown().await;
        Ok(())
    }
}
