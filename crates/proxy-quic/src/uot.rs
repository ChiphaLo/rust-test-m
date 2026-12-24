//! sing `common/uot` client (UDP over a stream), used by tuic's
//! `udp-over-stream`.

use std::io;
use std::net::{IpAddr, SocketAddr};

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use proxy_core::addr::Address;
use proxy_core::outbound::{BoxStream, Datagram};

pub const VERSION: u8 = 2;
pub const LEGACY_VERSION: u8 = 1;
pub const MAGIC_ADDRESS: &str = "sp.v2.udp-over-tcp.arpa";
pub const LEGACY_MAGIC_ADDRESS: &str = "sp.udp-over-tcp.arpa";

pub fn request_destination(version: u8) -> Address {
    match version {
        0 | VERSION => Address::Domain(MAGIC_ADDRESS.into(), 0),
        _ => Address::Domain(LEGACY_MAGIC_ADDRESS.into(), 0),
    }
}

fn unmap(a: &Address) -> Address {
    match a {
        Address::Ip(sa) => match sa.ip() {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Address::Ip(SocketAddr::new(v4.into(), sa.port())),
                None => a.clone(),
            },
            _ => a.clone(),
        },
        _ => a.clone(),
    }
}

/// uot `AddrParser`: 0x00 IPv4, 0x01 IPv6, 0x02 FQDN.
pub fn put_uot_addr(out: &mut Vec<u8>, a: &Address) {
    match unmap(a) {
        Address::Ip(SocketAddr::V4(v4)) => {
            out.push(0);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        Address::Ip(SocketAddr::V6(v6)) => {
            out.push(1);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        Address::Domain(d, p) => {
            out.push(2);
            out.push(d.len().min(255) as u8);
            out.extend_from_slice(&d.as_bytes()[..d.len().min(255)]);
            out.extend_from_slice(&p.to_be_bytes());
        }
    }
}

async fn read_uot_addr<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> io::Result<Address> {
    let t = r.read_u8().await?;
    match t {
        0 => {
            let mut b = [0u8; 6];
            r.read_exact(&mut b).await?;
            Ok(Address::Ip(SocketAddr::new(IpAddr::from([b[0], b[1], b[2], b[3]]), u16::from_be_bytes([b[4], b[5]]))))
        }
        1 => {
            let mut b = [0u8; 18];
            r.read_exact(&mut b).await?;
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[..16]);
            Ok(Address::Ip(SocketAddr::new(IpAddr::from(o), u16::from_be_bytes([b[16], b[17]]))))
        }
        2 => {
            let l = r.read_u8().await? as usize;
            let mut b = vec![0u8; l + 2];
            r.read_exact(&mut b).await?;
            let port = u16::from_be_bytes([b[l], b[l + 1]]);
            b.truncate(l);
            Ok(Address::Domain(String::from_utf8_lossy(&b).into_owned(), port))
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "invalid uot address family")),
    }
}

pub struct UotConn {
    r: Mutex<ReadHalf<BoxStream>>,
    w: Mutex<(WriteHalf<BoxStream>, Option<Vec<u8>>)>,
    local: Option<SocketAddr>,
}

impl UotConn {
    /// `lazy_request` = Some(destination) for version 2 (the request header is
    /// sent with the first packet), None for the legacy version.
    pub fn new(s: BoxStream, lazy_request: Option<&Address>, local: Option<SocketAddr>) -> UotConn {
        let (r, w) = tokio::io::split(s);
        let req = lazy_request.map(|d| {
            let mut b = vec![0u8]; // isConnect = false
            d.write_socks(&mut b);
            b
        });
        UotConn { r: Mutex::new(r), w: Mutex::new((w, req)), local }
    }
}

#[async_trait]
impl Datagram for UotConn {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        if buf.len() > u16::MAX as usize {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "packet too large"));
        }
        let mut g = self.w.lock().await;
        let mut out = g.1.take().unwrap_or_default();
        put_uot_addr(&mut out, dst);
        out.extend_from_slice(&(buf.len() as u16).to_be_bytes());
        out.extend_from_slice(buf);
        g.0.write_all(&out).await?;
        g.0.flush().await?;
        Ok(buf.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut r = self.r.lock().await;
        let a = read_uot_addr(&mut *r).await?;
        let l = r.read_u16().await? as usize;
        if buf.len() < l {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "UoT read: short buffer"));
        }
        r.read_exact(&mut buf[..l]).await?;
        Ok((l, a))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.local.ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "no local address"))
    }

    async fn close(&self) -> io::Result<()> {
        let mut g = self.w.lock().await;
        let _ = g.0.shutdown().await;
        Ok(())
    }
}
