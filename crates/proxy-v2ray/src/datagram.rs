//! UDP over a proxy stream: VMess single-target chunks, XUDP (sing-vmess
//! xudp.go), packetaddr (sing-vmess/packetaddr), VLESS length-prefixed
//! packets and Trojan UDP framing.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use proxy_core::{Address, BoxStream, Datagram};

/// sing-vmess `ErrUDPRemoteAddrMismatch`
#[allow(dead_code)]
pub fn mismatch() -> io::Error {
    io::Error::other("udp packet dropped due to mismatched remote address")
}

/// VMess / XUDP address: port | atyp (1 v4, 2 domain, 3 v6) | addr.
pub fn write_vmess_addr(a: &Address, out: &mut Vec<u8>) {
    out.extend_from_slice(&a.port().to_be_bytes());
    match a {
        Address::Ip(SocketAddr::V4(v4)) => {
            out.push(1);
            out.extend_from_slice(&v4.ip().octets());
        }
        Address::Ip(SocketAddr::V6(v6)) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                out.push(1);
                out.extend_from_slice(&v4.octets());
            } else {
                out.push(3);
                out.extend_from_slice(&v6.ip().octets());
            }
        }
        Address::Domain(d, _) => {
            let b = d.as_bytes();
            let l = b.len().min(255);
            out.push(2);
            out.push(l as u8);
            out.extend_from_slice(&b[..l]);
        }
    }
}

fn unwrap_v4(ip: Ipv6Addr) -> IpAddr {
    match ip.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(ip),
    }
}

fn bad_addr() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid address")
}

/// Parse a VMess style (port first) address from `b`.
pub fn parse_vmess_addr(b: &[u8]) -> io::Result<(Address, usize)> {
    if b.len() < 3 {
        return Err(bad_addr());
    }
    let port = u16::from_be_bytes([b[0], b[1]]);
    match b[2] {
        1 if b.len() >= 7 => Ok((Address::Ip(SocketAddr::new(Ipv4Addr::new(b[3], b[4], b[5], b[6]).into(), port)), 7)),
        3 if b.len() >= 19 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[3..19]);
            Ok((Address::Ip(SocketAddr::new(unwrap_v4(Ipv6Addr::from(o)), port)), 19))
        }
        2 if b.len() >= 4 && b.len() >= 4 + b[3] as usize => {
            let l = b[3] as usize;
            let d = String::from_utf8_lossy(&b[4..4 + l]).into_owned();
            Ok((Address::from_host_port(&d, port), 4 + l))
        }
        _ => Err(bad_addr()),
    }
}

/// packetaddr: atyp (1 v4, 2 v6) | ip | port.
pub fn write_packetaddr(a: &Address, out: &mut Vec<u8>) -> io::Result<()> {
    match a {
        Address::Ip(SocketAddr::V4(v4)) => {
            out.push(1);
            out.extend_from_slice(&v4.ip().octets());
        }
        Address::Ip(SocketAddr::V6(v6)) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => {
                out.push(1);
                out.extend_from_slice(&v4.octets());
            }
            None => {
                out.push(2);
                out.extend_from_slice(&v6.ip().octets());
            }
        },
        Address::Domain(d, _) => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("packetaddr: fqdn unsupported: {d}"))),
    }
    out.extend_from_slice(&a.port().to_be_bytes());
    Ok(())
}

pub fn parse_packetaddr(b: &[u8]) -> io::Result<(Address, usize)> {
    match b.first() {
        Some(1) if b.len() >= 7 => {
            Ok((Address::Ip(SocketAddr::new(Ipv4Addr::new(b[1], b[2], b[3], b[4]).into(), u16::from_be_bytes([b[5], b[6]]))), 7))
        }
        Some(2) if b.len() >= 19 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[1..17]);
            Ok((Address::Ip(SocketAddr::new(unwrap_v4(Ipv6Addr::from(o)), u16::from_be_bytes([b[17], b[18]]))), 19))
        }
        _ => Err(bad_addr()),
    }
}

pub const PACKETADDR_MAGIC: &str = "sp.packet-addr.v2fly.arpa";

/// How datagrams are framed on the stream.
pub enum Framing {
    /// one VMess chunk per datagram, single destination
    VmessChunk,
    /// one VMess chunk per datagram carrying a packetaddr prefix
    VmessPacketAddr,
    /// VLESS: u16 length | payload, single destination
    LenPrefixed,
    /// VLESS packetaddr: u16 length | packetaddr | payload
    LenPacketAddr,
    /// XUDP frames on a mux.cool stream
    Xudp { global_id: [u8; 8] },
    /// Trojan UDP: socks addr | u16 length | CRLF | payload
    Trojan,
}

struct Writer {
    w: WriteHalf<BoxStream>,
    xudp_started: bool,
    buf: Vec<u8>,
}

enum Reader {
    Raw(ReadHalf<BoxStream>),
    Buffered(BufReader<ReadHalf<BoxStream>>),
}

pub struct StreamDatagram {
    framing: Framing,
    /// the association's (resolved) destination
    target: Address,
    /// the destination as requested (may be a domain)
    requested: Address,
    r: Mutex<(Reader, Vec<u8>)>,
    w: Mutex<Writer>,
}

impl StreamDatagram {
    pub fn new(s: BoxStream, framing: Framing, target: Address, requested: Address) -> StreamDatagram {
        let (r, w) = tokio::io::split(s);
        let reader = match framing {
            Framing::VmessChunk | Framing::VmessPacketAddr => Reader::Raw(r),
            _ => Reader::Buffered(BufReader::with_capacity(64 * 1024, r)),
        };
        StreamDatagram {
            framing,
            target,
            requested,
            r: Mutex::new((reader, vec![0u8; 65536 + 64])),
            w: Mutex::new(Writer { w, xudp_started: false, buf: Vec::with_capacity(2048) }),
        }
    }

    #[allow(dead_code)]
    fn single_target_ok(&self, dst: &Address) -> bool {
        dst == &self.target || dst == &self.requested || dst.to_string() == self.target.to_string()
    }
}

async fn read_exact<R: AsyncRead + Unpin>(r: &mut R, b: &mut [u8]) -> io::Result<()> {
    r.read_exact(b).await.map(|_| ())
}

#[async_trait]
impl Datagram for StreamDatagram {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        let mut g = self.w.lock().await;
        let w = &mut *g;
        w.buf.clear();
        match &self.framing {
            Framing::VmessChunk => {
                // sing-vmess clientPacketConn.WriteTo ignores addr: every
                // datagram goes to the destination fixed in the request header
                let _ = dst;
                w.w.write_all(buf).await?;
                w.w.flush().await?;
                return Ok(buf.len());
            }
            Framing::VmessPacketAddr => {
                write_packetaddr(dst, &mut w.buf)?;
                w.buf.extend_from_slice(buf);
                let Writer { w: ww, buf: b, .. } = w;
                ww.write_all(b).await?;
                ww.flush().await?;
                return Ok(buf.len());
            }
            Framing::LenPrefixed => {
                w.buf.extend_from_slice(&(buf.len() as u16).to_be_bytes());
                w.buf.extend_from_slice(buf);
            }
            Framing::LenPacketAddr => {
                let mut inner = Vec::with_capacity(buf.len() + 19);
                write_packetaddr(dst, &mut inner)?;
                inner.extend_from_slice(buf);
                w.buf.extend_from_slice(&(inner.len() as u16).to_be_bytes());
                w.buf.extend_from_slice(&inner);
            }
            Framing::Xudp { global_id } => {
                let mut addr = Vec::with_capacity(24);
                write_vmess_addr(dst, &mut addr);
                if !w.xudp_started {
                    let gid = *global_id != [0u8; 8];
                    let meta = 5 + addr.len() + if gid { 8 } else { 0 };
                    w.buf.extend_from_slice(&(meta as u16).to_be_bytes());
                    w.buf.extend_from_slice(&[0, 0, 1, 1, 2]);
                    w.buf.extend_from_slice(&addr);
                    if gid {
                        w.buf.extend_from_slice(global_id);
                    }
                    w.xudp_started = true;
                } else {
                    w.buf.extend_from_slice(&((5 + addr.len()) as u16).to_be_bytes());
                    w.buf.extend_from_slice(&[0, 0, 2, 1, 2]);
                    w.buf.extend_from_slice(&addr);
                }
                w.buf.extend_from_slice(&(buf.len() as u16).to_be_bytes());
                w.buf.extend_from_slice(buf);
            }
            Framing::Trojan => {
                let a = dst.socks_bytes();
                for chunk in buf.chunks(8192) {
                    w.buf.extend_from_slice(&a);
                    w.buf.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                    w.buf.extend_from_slice(b"\r\n");
                    w.buf.extend_from_slice(chunk);
                }
                if buf.is_empty() {
                    w.buf.extend_from_slice(&a);
                    w.buf.extend_from_slice(&[0, 0, b'\r', b'\n']);
                }
            }
        }
        let Writer { w: ww, buf: b, .. } = w;
        ww.write_all(b).await?;
        ww.flush().await?;
        Ok(buf.len())
    }

    async fn recv_from(&self, out: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut g = self.r.lock().await;
        let (reader, tmp) = &mut *g;
        match (&self.framing, reader) {
            (Framing::VmessChunk, Reader::Raw(r)) => {
                let n = r.read(out).await?;
                if n == 0 && !out.is_empty() {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                Ok((n, self.target.clone()))
            }
            (Framing::VmessPacketAddr, Reader::Raw(r)) => {
                let n = r.read(tmp).await?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                let (a, k) = parse_packetaddr(&tmp[..n])?;
                let m = (n - k).min(out.len());
                out[..m].copy_from_slice(&tmp[k..k + m]);
                Ok((m, a))
            }
            (Framing::LenPrefixed, Reader::Buffered(r)) => {
                let l = r.read_u16().await? as usize;
                if out.len() < l {
                    return Err(io::Error::other("short buffer"));
                }
                read_exact(r, &mut out[..l]).await?;
                Ok((l, self.target.clone()))
            }
            (Framing::LenPacketAddr, Reader::Buffered(r)) => {
                let l = r.read_u16().await? as usize;
                read_exact(r, &mut tmp[..l]).await?;
                let (a, k) = parse_packetaddr(&tmp[..l])?;
                let m = (l - k).min(out.len());
                out[..m].copy_from_slice(&tmp[k..k + m]);
                Ok((m, a))
            }
            (Framing::Xudp { .. }, Reader::Buffered(r)) => loop {
                let mut h = [0u8; 6];
                read_exact(r, &mut h).await?;
                let len = u16::from_be_bytes([h[0], h[1]]) as usize;
                let meta = len.saturating_sub(4);
                read_exact(r, &mut tmp[..meta]).await?;
                let mut dst = self.target.clone();
                match h[4] {
                    1 => return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected frame new")),
                    2 => {
                        if len != 4 && meta > 1 {
                            dst = parse_vmess_addr(&tmp[1..meta])?.0;
                        }
                    }
                    3 => return Err(io::ErrorKind::UnexpectedEof.into()),
                    4 => {}
                    x => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("unexpected frame: {x}"))),
                }
                if h[5] & 2 == 2 {
                    return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "remote closed"));
                }
                if h[5] & 1 != 1 {
                    continue;
                }
                let l = r.read_u16().await? as usize;
                if l <= out.len() {
                    read_exact(r, &mut out[..l]).await?;
                    return Ok((l, dst));
                }
                read_exact(r, &mut tmp[..l]).await?;
                let m = out.len();
                out.copy_from_slice(&tmp[..m]);
                return Ok((m, dst));
            },
            (Framing::Trojan, Reader::Buffered(r)) => {
                let a = Address::read_socks_from(r).await.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "read addr error"))?;
                let mut lb = [0u8; 4];
                read_exact(r, &mut lb).await.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "read length error"))?;
                let total = u16::from_be_bytes([lb[0], lb[1]]) as usize;
                if total > 8192 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "packet invalid"));
                }
                read_exact(r, &mut tmp[..total]).await.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "read packet error"))?;
                let m = total.min(out.len());
                out[..m].copy_from_slice(&tmp[..m]);
                let a = match a {
                    Address::Ip(SocketAddr::V6(v6)) => Address::Ip(SocketAddr::new(unwrap_v4(*v6.ip()), v6.port())),
                    other => other,
                };
                Ok((m, a))
            }
            _ => unreachable!(),
        }
    }

    async fn close(&self) -> io::Result<()> {
        let mut g = self.w.lock().await;
        let _ = g.w.shutdown().await;
        Ok(())
    }
}

/// `AsyncWrite` helper used when a datagram must go out before the stream
/// is handed over.
pub async fn write_all<W: AsyncWrite + Unpin>(w: &mut W, b: &[u8]) -> io::Result<()> {
    w.write_all(b).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addrs() {
        let a = Address::parse("1.2.3.4:53").unwrap();
        let mut v = Vec::new();
        write_vmess_addr(&a, &mut v);
        assert_eq!(v, [0, 53, 1, 1, 2, 3, 4]);
        assert_eq!(parse_vmess_addr(&v).unwrap(), (a.clone(), 7));
        let mut p = Vec::new();
        write_packetaddr(&a, &mut p).unwrap();
        assert_eq!(p, [1, 1, 2, 3, 4, 0, 53]);
        assert_eq!(parse_packetaddr(&p).unwrap(), (a, 7));
        let d = Address::Domain("example.com".into(), 443);
        let mut v = Vec::new();
        write_vmess_addr(&d, &mut v);
        assert_eq!(&v[..4], &[1, 187, 2, 11]);
    }
}
