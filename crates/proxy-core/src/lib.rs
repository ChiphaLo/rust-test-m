//! Shared building blocks for the native outbound implementations used by
//! miaospeed-rs: option decoding with mihomo semantics, the outbound traits,
//! dialing, TLS, and common v2ray-style transports.

pub mod addr;
pub mod dialer;
pub mod ech;
pub mod direct;
pub mod opts;
pub mod outbound;
pub mod stream;
pub mod tls;
pub mod transport;
pub mod udp;
pub mod value;
pub mod wakers;

pub use addr::Address;
pub use dialer::DialOpts;
pub use opts::{OptError, OptResult, Opts};
pub use outbound::{ArcOutbound, AsyncStream, BoxDatagram, BoxStream, Datagram, Outbound, OutboundInfo};
pub use value::Value;
