//! mihomo `x365` outbound (adapter/outbound/x365.go, transport/x365): the
//! X365 request header over VLESS's TLS/REALITY + xhttp stream-one stack.
//! TCP only.

use std::io;
use std::sync::Arc;

use async_trait::async_trait;

use proxy_core::tls::TlsOptions;
use proxy_core::{Address, ArcOutbound, BoxDatagram, BoxStream, OptResult, Opts, Outbound, OutboundInfo};

use crate::proto_stream::{ProtoStream, Response};
use crate::stack::{Proto, StackOptions};
use crate::transport::{connect_error, Transport};

pub const MAGIC: [u8; 4] = *b"X365";
pub const VERSION: u8 = 1;
pub const CMD_TCP: u8 = 1;
pub const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";

/// "X365" | version | command | uuid | port(2) | atyp | addr  (atyp 1 v4, 2 domain, 3 v6)
pub fn request_header(uuid: &[u8; 16], dst: &Address) -> Vec<u8> {
    let mut b = Vec::with_capacity(32 + 260);
    b.extend_from_slice(&MAGIC);
    b.push(VERSION);
    b.push(CMD_TCP);
    b.extend_from_slice(uuid);
    b.extend_from_slice(&dst.port().to_be_bytes());
    match dst {
        Address::Ip(sa) => match sa.ip() {
            std::net::IpAddr::V4(v4) => {
                b.push(1);
                b.extend_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                b.push(3);
                b.extend_from_slice(&v6.octets());
            }
        },
        Address::Domain(h, _) => {
            b.push(2);
            b.push(h.len() as u8);
            b.extend_from_slice(h.as_bytes());
        }
    }
    b
}

pub struct X365 {
    info: OutboundInfo,
    uuid: [u8; 16],
    transport: Transport,
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let name = o.req_str("name")?;
    let server = o.req_str("server")?;
    let port = o.req_port("port")?;
    let uuid = o.req_str("uuid")?;
    let servername = o.string("servername")?;
    let client_fp = o.string("client-fingerprint")?;
    let _ = o.str_list("alpn")?;
    // only reality-opts is an X365 option (TLS is always on)
    let security = match o.map("reality-opts")? {
        Some(m) => match proxy_xtls::reality::RealityConfig::from_opts(&m)? {
            Some(c) => proxy_xtls::Security::Reality(c),
            None => proxy_xtls::Security::None,
        },
        None => proxy_xtls::Security::None,
    };
    let mut st = StackOptions::parse(o, &server, port, true, Proto::Vless, Arc::new(security))?;
    // the TLS options X365 has: servername, client-fingerprint, alpn
    st.base = TlsOptions { client_fingerprint: client_fp, ..Default::default() };
    st.sni = servername;
    let transport = crate::transport::xhttp::build_vless_transport(o, &st, true)?;
    Ok(Arc::new(X365 {
        info: OutboundInfo { name, addr: st.addr(), kind: "X365", udp: false },
        uuid: crate::common::uuid_map(&uuid),
        transport,
    }))
}

#[async_trait]
impl Outbound for X365 {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        let c = self.transport.connect().await.map_err(|e| connect_error(&self.info.addr, e))?;
        Ok(Box::new(ProtoStream::new(c, request_header(&self.uuid, dst), Response::X365)))
    }

    /// `Base.ListenPacketContext`: UDP is not supported.
    async fn dial_udp(&self, _dst: &Address) -> io::Result<BoxDatagram> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "no support"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn header_layout() {
        let u = [7u8; 16];
        let h = request_header(&u, &Address::Domain("ab.c".into(), 443));
        let mut want = b"X365\x01\x01".to_vec();
        want.extend_from_slice(&u);
        want.extend_from_slice(&[1, 187, 2, 4]);
        want.extend_from_slice(b"ab.c");
        assert_eq!(h, want);
        let h = request_header(&u, &"1.2.3.4:80".parse::<std::net::SocketAddr>().map(Address::Ip).unwrap());
        assert_eq!(&h[22..], &[0, 80, 1, 1, 2, 3, 4]);
    }

    #[tokio::test]
    async fn stream_roundtrip() {
        let (a, mut b) = tokio::io::duplex(4096);
        let dst = Address::Domain("example.com".into(), 80);
        let hdr = request_header(&[1; 16], &dst);
        let mut s = ProtoStream::new(Box::new(a), hdr.clone(), Response::X365);
        s.write_all(b"hello").await.unwrap();
        s.flush().await.unwrap();
        let mut got = vec![0u8; hdr.len() + 5];
        b.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..hdr.len()], &hdr[..]);
        assert_eq!(&got[hdr.len()..], b"hello");
        b.write_all(b"X365\x00world").await.unwrap();
        let mut r = [0u8; 5];
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"world");
        // a rejected request
        let (a, mut b) = tokio::io::duplex(4096);
        let mut s = ProtoStream::new(Box::new(a), hdr, Response::X365);
        s.write_all(b"x").await.unwrap();
        b.write_all(b"X365\x05").await.unwrap();
        let e = s.read(&mut r).await.unwrap_err();
        assert!(e.to_string().contains("0x05"), "{e}");
    }
}
