//! Layer-3 tunnel outbounds of mihomo: `wireguard` (with AmneziaWG) and
//! `openvpn`, carried over a userspace TCP/IP stack ([`netstack`]).

pub mod dns;
pub mod netstack;
pub mod openvpn;
pub mod udpbatch;
pub mod wireguard;

use proxy_core::outbound::ParseFn;

/// mihomo `type:` values handled by this crate.
pub const TYPES: &[(&str, ParseFn)] = &[("wireguard", wireguard::parse), ("openvpn", openvpn::parse)];
