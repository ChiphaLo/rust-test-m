//! mihomo `socks5` and `http` outbounds (adapter/outbound/socks5.go, http.go).

mod http;
mod socks5;

use proxy_core::outbound::ParseFn;

/// mihomo `type:` values handled by this crate.
pub const TYPES: &[(&str, ParseFn)] = &[("socks5", socks5::parse), ("http", http::parse)];

pub use http::Http;
pub use socks5::Socks5;
