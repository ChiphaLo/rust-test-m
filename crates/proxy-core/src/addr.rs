use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::{Buf, BufMut};

/// A destination: either a resolved socket address or a domain and port.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Address {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl Address {
    /// Parse `host:port` (host may be an IPv6 literal in brackets).
    pub fn parse(s: &str) -> io::Result<Address> {
        if let Ok(sa) = s.parse::<SocketAddr>() {
            return Ok(Address::Ip(sa));
        }
        let (host, port) = split_host_port(s)?;
        Ok(Address::from_host_port(&host, port))
    }

    pub fn from_host_port(host: &str, port: u16) -> Address {
        let h = host.trim_start_matches('[').trim_end_matches(']');
        match h.parse::<IpAddr>() {
            Ok(ip) => Address::Ip(SocketAddr::new(ip, port)),
            Err(_) => Address::Domain(h.to_string(), port),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Address::Ip(sa) => sa.port(),
            Address::Domain(_, p) => *p,
        }
    }

    pub fn host(&self) -> String {
        match self {
            Address::Ip(sa) => sa.ip().to_string(),
            Address::Domain(d, _) => d.clone(),
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Address::Ip(sa) => Some(sa.ip()),
            _ => None,
        }
    }

    /// SOCKS5 style address encoding (ATYP | ADDR | PORT), as used by
    /// Shadowsocks, Trojan, VLESS-mux and many others.
    pub fn write_socks(&self, buf: &mut impl BufMut) {
        match self {
            Address::Ip(SocketAddr::V4(v4)) => {
                buf.put_u8(1);
                buf.put_slice(&v4.ip().octets());
                buf.put_u16(v4.port());
            }
            Address::Ip(SocketAddr::V6(v6)) => {
                buf.put_u8(4);
                buf.put_slice(&v6.ip().octets());
                buf.put_u16(v6.port());
            }
            Address::Domain(d, p) => {
                let b = d.as_bytes();
                buf.put_u8(3);
                buf.put_u8(b.len().min(255) as u8);
                buf.put_slice(&b[..b.len().min(255)]);
                buf.put_u16(*p);
            }
        }
    }

    pub fn socks_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.socks_len());
        self.write_socks(&mut v);
        v
    }

    pub fn socks_len(&self) -> usize {
        match self {
            Address::Ip(SocketAddr::V4(_)) => 7,
            Address::Ip(SocketAddr::V6(_)) => 19,
            Address::Domain(d, _) => 4 + d.len().min(255),
        }
    }

    /// Parse a SOCKS5 style address from the front of `buf`; returns the
    /// address and the number of bytes consumed.
    pub fn read_socks(buf: &[u8]) -> io::Result<(Address, usize)> {
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "invalid socks address");
        let mut b = buf;
        if b.is_empty() {
            return Err(bad());
        }
        let atyp = b.get_u8();
        match atyp {
            1 => {
                if b.len() < 6 {
                    return Err(bad());
                }
                let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                b.advance(4);
                let port = b.get_u16();
                Ok((Address::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7))
            }
            4 => {
                if b.len() < 18 {
                    return Err(bad());
                }
                let mut o = [0u8; 16];
                o.copy_from_slice(&b[..16]);
                b.advance(16);
                let port = b.get_u16();
                Ok((Address::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(o)), port)), 19))
            }
            3 => {
                if b.is_empty() {
                    return Err(bad());
                }
                let l = b.get_u8() as usize;
                if b.len() < l + 2 {
                    return Err(bad());
                }
                let d = String::from_utf8_lossy(&b[..l]).into_owned();
                b.advance(l);
                let port = b.get_u16();
                Ok((Address::Domain(d, port), 4 + l))
            }
            _ => Err(bad()),
        }
    }

    /// Read a SOCKS5 style address from an async reader.
    pub async fn read_socks_from<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> io::Result<Address> {
        use tokio::io::AsyncReadExt;
        let atyp = r.read_u8().await?;
        match atyp {
            1 => {
                let mut b = [0u8; 6];
                r.read_exact(&mut b).await?;
                Ok(Address::Ip(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                    u16::from_be_bytes([b[4], b[5]]),
                )))
            }
            4 => {
                let mut b = [0u8; 18];
                r.read_exact(&mut b).await?;
                let mut o = [0u8; 16];
                o.copy_from_slice(&b[..16]);
                Ok(Address::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(o)), u16::from_be_bytes([b[16], b[17]]))))
            }
            3 => {
                let l = r.read_u8().await? as usize;
                let mut b = vec![0u8; l + 2];
                r.read_exact(&mut b).await?;
                let port = u16::from_be_bytes([b[l], b[l + 1]]);
                b.truncate(l);
                Ok(Address::Domain(String::from_utf8_lossy(&b).into_owned(), port))
            }
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "invalid socks address type")),
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Ip(sa) => write!(f, "{sa}"),
            Address::Domain(d, p) => write!(f, "{d}:{p}"),
        }
    }
}

impl From<SocketAddr> for Address {
    fn from(sa: SocketAddr) -> Self {
        Address::Ip(sa)
    }
}

/// Go `net.SplitHostPort`.
pub fn split_host_port(s: &str) -> io::Result<(String, u16)> {
    let bad = || io::Error::new(io::ErrorKind::InvalidInput, format!("address {s}: missing port in address"));
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(bad)?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = after.strip_prefix(':').ok_or_else(bad)?;
        (host.to_string(), port)
    } else {
        let idx = s.rfind(':').ok_or_else(bad)?;
        let host = &s[..idx];
        if host.contains(':') {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("address {s}: too many colons in address")));
        }
        (host.to_string(), &s[idx + 1..])
    };
    let port: u16 = port
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("address {s}: invalid port")))?;
    Ok((host, port))
}

/// Go `net.JoinHostPort`.
pub fn join_host_port(host: &str, port: impl fmt::Display) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
