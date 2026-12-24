//! mihomo `vmess`, `vless`, `trojan` and `x365` outbounds with their v2ray
//! transports (tcp, ws / httpupgrade, http, h2, grpc, xhttp, mkcp, mekya),
//! VLESS `encryption`, and the proxy-xtls security layers (REALITY, XTLS
//! Vision, ShadowTLS, Restls, JLS) on every TLS-using transport.

pub mod common;
mod convert_data;
pub mod datagram;
pub mod ech;
pub mod proto_stream;
pub mod ss;
pub mod stack;
pub mod transport;
pub mod trojan;
pub mod vless;
pub mod vless_enc;
pub mod vmess;
pub mod x365;
use proxy_core::wakers;

use proxy_core::outbound::ParseFn;

/// mihomo `type:` values handled by this crate.
pub const TYPES: &[(&str, ParseFn)] = &[("vmess", vmess::parse), ("vless", vless::parse), ("trojan", trojan::parse), ("x365", x365::parse)];
