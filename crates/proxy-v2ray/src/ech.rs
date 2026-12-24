//! `ech-opts` (adapter/outbound/ech.go). The options are validated like
//! mihomo; the TLS layer does not offer ECH yet (rustls with the ring
//! provider has no HPKE suite), so connections use plain TLS.

use base64::Engine;
use proxy_core::{OptError, OptResult, Opts};

#[derive(Clone, Debug, Default)]
pub struct EchOptions {
    pub enable: bool,
    pub config: Option<Vec<u8>>,
    pub query_server_name: String,
}

pub fn parse(o: &Opts<'_>) -> OptResult<Option<EchOptions>> {
    let e = o.map_or_empty("ech-opts")?;
    let enable = e.flag("enable")?;
    let config = e.string("config")?;
    let qsn = e.string("query-server-name")?;
    if !enable {
        return Ok(None);
    }
    let cfg = if config.is_empty() {
        None
    } else {
        Some(
            base64::engine::general_purpose::STANDARD
                .decode(config.as_bytes())
                .map_err(|err| OptError(format!("base64 decode ech config string failed: {err}")))?,
        )
    };
    Ok(Some(EchOptions { enable, config: cfg, query_server_name: qsn }))
}
