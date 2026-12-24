//! mihomo `ssr` (ShadowsocksR) and `ssh` outbounds.

use proxy_core::outbound::ParseFn;

pub mod ssh;
pub mod ssr;

/// mihomo `type:` values handled by this crate.
pub const TYPES: &[(&str, ParseFn)] = &[("ssr", ssr::parse), ("ssh", ssh::parse)];
