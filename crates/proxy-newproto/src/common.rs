//! Helpers shared by the outbounds of this crate.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use async_trait::async_trait;
use proxy_core::addr::join_host_port;
use proxy_core::dialer::{resolve_udp, DialOpts};
use proxy_core::opts::{OptError, OptResult, Opts};
use proxy_core::{Address, BoxStream, Datagram, OutboundInfo};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

pub fn opt_err(msg: impl Into<String>) -> OptError {
    OptError(msg.into())
}

/// `OutboundInfo` with mihomo's `Addr()` = `JoinHostPort(server, port)`.
pub fn info(o: &Opts<'_>, kind: &'static str, server: &str, port: impl std::fmt::Display) -> OptResult<OutboundInfo> {
    Ok(OutboundInfo { name: o.string("name")?, addr: join_host_port(server, port), kind, udp: o.flag("udp")? })
}

/// mihomo `ResolveUDP` + `metadata.UDPAddr()`.
pub async fn resolve_dst(dst: &Address, dial: &DialOpts) -> io::Result<SocketAddr> {
    resolve_udp(dst, dial).await
}

/// sing `uot.AddrParser` (0 = IPv4, 1 = IPv6, 2 = FQDN).
pub fn write_uot_addr(buf: &mut Vec<u8>, a: &Address) {
    match a {
        Address::Ip(SocketAddr::V4(v4)) => {
            buf.push(0);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
        Address::Ip(SocketAddr::V6(v6)) => {
            buf.push(1);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
        Address::Domain(d, p) => {
            let b = &d.as_bytes()[..d.len().min(255)];
            buf.push(2);
            buf.push(b.len() as u8);
            buf.extend_from_slice(b);
            buf.extend_from_slice(&p.to_be_bytes());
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
                IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                u16::from_be_bytes([b[4], b[5]]),
            )))
        }
        1 => {
            let mut b = [0u8; 18];
            r.read_exact(&mut b).await?;
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[..16]);
            Ok(Address::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(o)), u16::from_be_bytes([b[16], b[17]]))))
        }
        2 => {
            let l = r.read_u8().await? as usize;
            let mut b = vec![0u8; l + 2];
            r.read_exact(&mut b).await?;
            let port = u16::from_be_bytes([b[l], b[l + 1]]);
            b.truncate(l);
            Ok(Address::from_host_port(&String::from_utf8_lossy(&b), port))
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, format!("uot: unknown address family {fam}"))),
    }
}

/// sing `uot.Conn` over a lazy client conn (`uot.NewLazyConn`): the request
/// (`isConnect` + SOCKS destination) goes out with the first packet.
pub struct UotDatagram {
    r: Mutex<ReadHalf<BoxStream>>,
    w: Mutex<(WriteHalf<BoxStream>, Option<Vec<u8>>)>,
    is_connect: bool,
    dst: Address,
    local: SocketAddr,
}

impl UotDatagram {
    pub fn new(stream: BoxStream, is_connect: bool, dst: Address) -> UotDatagram {
        let mut req = Vec::with_capacity(32);
        req.push(is_connect as u8);
        dst.write_socks(&mut req);
        let (r, w) = tokio::io::split(stream);
        UotDatagram {
            r: Mutex::new(r),
            w: Mutex::new((w, Some(req))),
            is_connect,
            dst,
            local: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        }
    }
}

#[async_trait]
impl Datagram for UotDatagram {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        if buf.len() > 0xffff {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "uot: packet too large"));
        }
        let mut g = self.w.lock().await;
        let mut out = g.1.take().unwrap_or_default();
        out.reserve(buf.len() + 24);
        if !self.is_connect {
            write_uot_addr(&mut out, dst);
        }
        out.extend_from_slice(&(buf.len() as u16).to_be_bytes());
        out.extend_from_slice(buf);
        g.0.write_all(&out).await?;
        g.0.flush().await?;
        Ok(buf.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut r = self.r.lock().await;
        let from = if self.is_connect { self.dst.clone() } else { read_uot_addr(&mut *r).await? };
        let len = r.read_u16().await? as usize;
        if len <= buf.len() {
            r.read_exact(&mut buf[..len]).await?;
            Ok((len, from))
        } else {
            let mut tmp = vec![0u8; len];
            r.read_exact(&mut tmp).await?;
            let n = buf.len();
            buf.copy_from_slice(&tmp[..n]);
            Ok((n, from))
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
    async fn close(&self) -> io::Result<()> {
        let mut g = self.w.lock().await;
        let _ = g.0.shutdown().await;
        Ok(())
    }
}

/// Go `strconv.Atoi` (optional sign, decimal digits).
pub fn go_atoi(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.is_empty() {
        return None;
    }
    let (neg, digits) = match b[0] {
        b'+' => (false, &s[1..]),
        b'-' => (true, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let v: i64 = digits.parse().ok()?;
    Some(if neg { -v } else { v })
}
