use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::addr::Address;
use crate::opts::{OptResult, Opts};

/// A bidirectional byte stream.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncStream for T {}

pub type BoxStream = Box<dyn AsyncStream>;

/// A UDP-like association through a proxy. Mirrors Go's `net.PacketConn`:
/// datagrams may be sent to any destination and carry their source on receive.
#[async_trait]
pub trait Datagram: Send + Sync {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize>;
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)>;
    /// Local address shown to callers (Go `LocalAddr()`); used by the STUN
    /// mapping test to detect "no NAT".
    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "no local address"))
    }
    /// Release resources; recv_from calls pending afterwards should fail.
    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

pub type BoxDatagram = Box<dyn Datagram>;

/// Static information about an outbound, matching mihomo's `C.Proxy`.
#[derive(Clone, Debug, Default)]
pub struct OutboundInfo {
    /// mihomo `Name()`
    pub name: String,
    /// mihomo `Addr()` (`host:port`, IPv6 bracketed)
    pub addr: String,
    /// mihomo `Type().String()`, e.g. "Shadowsocks", "Vmess"
    pub kind: &'static str,
    /// `udp:` option
    pub udp: bool,
}

#[async_trait]
pub trait Outbound: Send + Sync {
    fn info(&self) -> &OutboundInfo;

    /// mihomo `DialContext`.
    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream>;

    /// mihomo `ListenPacketContext`. `dst` is the first destination (used by
    /// protocols that bind a single target per association).
    async fn dial_udp(&self, dst: &Address) -> io::Result<BoxDatagram> {
        let _ = dst;
        Err(unsupported_udp())
    }
}

pub type ArcOutbound = Arc<dyn Outbound>;

pub fn unsupported_udp() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "not support")
}

/// A protocol constructor: receives the full proxy mapping.
pub type ParseFn = fn(&Opts<'_>) -> OptResult<ArcOutbound>;

pub fn io_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Other, msg.into())
}

pub fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}
