//! A plain UDP socket as a `Datagram`.

use std::io;
use std::net::SocketAddr;

use async_trait::async_trait;
use tokio::net::UdpSocket;

use crate::addr::Address;
use crate::dialer::{resolve_udp, DialOpts};
use crate::outbound::Datagram;

pub struct UdpDatagram {
    pub sock: UdpSocket,
    pub opts: DialOpts,
}

#[async_trait]
impl Datagram for UdpDatagram {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        let mut sa = resolve_udp(dst, &self.opts).await?;
        // a v4 socket cannot reach v6 and vice versa; map when possible
        if let (Ok(local), SocketAddr::V4(v4)) = (self.sock.local_addr(), sa) {
            if local.is_ipv6() {
                sa = SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port());
            }
        }
        self.sock.send_to(buf, sa).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let (n, from) = self.sock.recv_from(buf).await?;
        let from = match from {
            SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
                Some(v4) => SocketAddr::new(v4.into(), v6.port()),
                None => from,
            },
            _ => from,
        };
        Ok((n, Address::Ip(from)))
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }
}
