//! Shadowsocks and Snell outbounds with mihomo semantics.

pub mod aead_stream;
pub mod aez;
pub mod crypto;
pub mod datagram;
pub mod kcptun;
pub mod lea;
pub mod method;
pub mod mux;
pub mod obfs;
pub mod plugin;
pub mod simple_stream;
pub mod snell;
pub mod snell_v4;
pub mod ss;

use proxy_core::outbound::ParseFn;

pub use snell::parse_snell;
pub use ss::parse_ss;

/// mihomo `type:` values handled by this crate.
pub const TYPES: &[(&str, ParseFn)] = &[("ss", parse_ss), ("snell", parse_snell)];
