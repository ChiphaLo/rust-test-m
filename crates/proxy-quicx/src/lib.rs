//! QUIC-era tunnel outbounds: TrustTunnel, ShadowQUIC and MASQUE.

pub mod cert;
pub mod h2tunnel;
pub mod h3;
pub mod jls;
pub mod masque;
pub mod netstack;
pub mod quic;
pub mod quicv2;
pub mod shadowquic;
pub mod trusttunnel;
pub mod varint;

use proxy_core::outbound::ParseFn;

/// mihomo `type:` values handled by this crate.
pub const TYPES: &[(&str, ParseFn)] = &[("trusttunnel", trusttunnel::parse), ("shadowquic", shadowquic::parse), ("masque", masque::parse)];
