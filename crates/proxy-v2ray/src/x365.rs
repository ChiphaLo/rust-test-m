//! mihomo `x365` outbound (adapter/outbound/x365.go, transport/x365).
use proxy_core::{ArcOutbound, OptError, OptResult, Opts};

pub fn parse(_o: &Opts<'_>) -> OptResult<ArcOutbound> {
    Err(OptError("x365: not implemented".into()))
}
