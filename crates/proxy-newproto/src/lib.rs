//! Native outbounds for newer mihomo protocols: AnyTLS, Mieru, Sudoku, Miu
//! and GostRelay.

use proxy_core::outbound::ParseFn;

pub mod anytls;
pub mod common;
pub mod gost;
pub mod mieru;
pub mod miu;
pub mod sudoku;

/// mihomo `type:` values handled by this crate.
pub const TYPES: &[(&str, ParseFn)] = &[("anytls", anytls::parse), ("gost-relay", gost::parse), ("mieru", mieru::parse), ("miu", miu::parse), ("sudoku", sudoku::parse)];
