//! QUIC based outbounds with mihomo client semantics:
//! `hysteria2`, `tuic` (v4 token / v5 uuid+password) and `hysteria` (v1).

use proxy_core::outbound::ParseFn;

pub mod bbr;
pub mod cc;
pub mod h3;
mod huffman_table;
pub mod hysteria;
pub mod hysteria2;
pub mod quic;
pub mod realm;
pub mod tuic;
pub mod uot;
pub mod socket;
pub mod util;

/// mihomo `type:` values handled by this crate.
pub const TYPES: &[(&str, ParseFn)] = &[("hysteria2", hysteria2::parse), ("tuic", tuic::parse), ("hysteria", hysteria::parse)];
