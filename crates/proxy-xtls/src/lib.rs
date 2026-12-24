//! TLS customisations of mihomo that rustls cannot express: REALITY, XTLS
//! Vision, ShadowTLS v1/v2/v3, Restls and JLS, on top of a small TLS 1.3
//! client with uTLS-compatible ClientHello parrots (`tls`).
//!
//! Entry points:
//! * [`Security::from_opts`] reads `reality-opts`, `shadow-tls-opts`,
//!   `restls-opts` and `jls-opts` of a vmess/vless/trojan node, with
//!   mihomo's parse-time errors; [`shadowtls::ShadowTlsConfig::from_plugin_opts`],
//!   [`restls::RestlsConfig::from_plugin_opts`] and
//!   [`jls::JlsConfig::from_plugin_opts`] read the Shadowsocks plugin forms.
//! * [`connect`] is mihomo's `vmess.StreamTLSConn` for these modes: the TLS
//!   layer over an already connected stream.
//! * [`vision::dial_vless`] / [`vision::dial_vless_udp`] do VLESS over this
//!   crate's TLS (plain or REALITY), with XTLS Vision.

use std::io;

use proxy_core::opts::{OptError, OptResult, Opts};
use proxy_core::outbound::ParseFn;
use proxy_core::tls::TlsOptions;
use proxy_core::BoxStream;

pub mod jls;
mod rec;
pub mod reality;
pub mod restls;
pub mod shadowtls;
pub mod tls;
pub mod vision;

/// mihomo `type:` values handled by this crate (none: it provides layers).
pub const TYPES: &[(&str, ParseFn)] = &[];

/// The TLS "security mode" of a node.
#[derive(Clone, Debug, Default)]
pub enum Security {
    /// Ordinary TLS (or none).
    #[default]
    None,
    Reality(reality::RealityConfig),
    ShadowTls(shadowtls::ShadowTlsConfig),
    Restls(restls::RestlsConfig),
    Jls(jls::JlsConfig),
}

impl Security {
    /// Read `shadow-tls-opts`, `restls-opts`, `jls-opts` and `reality-opts`
    /// (in mihomo's order, with its errors), then reject combinations
    /// ("security modes are mutually exclusive: ..."). Restls takes the SNI
    /// from `servername` (vmess/vless) or `sni` (trojan) and the
    /// `client-fingerprint`, as `RestlsOptions.Parse` does.
    ///
    /// The adapter still checks what depends on it: "<mode> requires TLS"
    /// (vmess/vless, see [`Security::mode_name`]), "only supports TCP
    /// transports" (mkcp), and TLSMirror (vmess) exclusivity.
    pub fn from_opts(o: &Opts<'_>) -> OptResult<Security> {
        let server_name = match o.str("servername")? {
            Some(s) => s,
            None => o.string("sni")?,
        };
        let client_fp = o.string("client-fingerprint")?;
        let st = match o.map("shadow-tls-opts")? {
            Some(m) => shadowtls::ShadowTlsConfig::from_opts(&m)?,
            None => None,
        };
        let rs = match o.map("restls-opts")? {
            Some(m) => restls::RestlsConfig::from_opts(&m, &server_name, &client_fp)?,
            None => None,
        };
        let js = match o.map("jls-opts")? {
            Some(m) => jls::JlsConfig::from_opts(&m)?,
            None => None,
        };
        let re = match o.map("reality-opts")? {
            Some(m) => reality::RealityConfig::from_opts(&m)?,
            None => None,
        };
        let mut modes = Vec::new();
        if st.is_some() {
            modes.push("ShadowTLS");
        }
        if rs.is_some() {
            modes.push("Restls");
        }
        if js.is_some() {
            modes.push("JLS");
        }
        if re.is_some() {
            modes.push("REALITY");
        }
        if modes.len() > 1 {
            return Err(OptError(format!("security modes are mutually exclusive: {}", modes.join(", "))));
        }
        Ok(if let Some(c) = st {
            Security::ShadowTls(c)
        } else if let Some(c) = rs {
            Security::Restls(c)
        } else if let Some(c) = js {
            Security::Jls(c)
        } else if let Some(c) = re {
            Security::Reality(c)
        } else {
            Security::None
        })
    }

    /// mihomo's name for the mode ("ShadowTLS", "Restls", "JLS", "REALITY"), `None` for plain TLS.
    pub fn mode_name(&self) -> Option<&'static str> {
        match self {
            Security::None => None,
            Security::Reality(_) => Some("REALITY"),
            Security::ShadowTls(_) => Some("ShadowTLS"),
            Security::Restls(_) => Some("Restls"),
            Security::Jls(_) => Some("JLS"),
        }
    }

    pub fn is_none(&self) -> bool {
        matches!(self, Security::None)
    }
}

/// mihomo `vmess.StreamTLSConn` for the modes of this crate, over an already
/// connected stream. `server_name` is the effective SNI (`servername`/`sni`,
/// else the server host, or a ws `Host` header as the adapters choose);
/// `alpn` is the node's `alpn` (or the transport's forced ALPN, e.g.
/// `["http/1.1"]` for ws, `["h2"]` for h2/grpc); empty means unset.
///
/// * `Security::None`: plain TLS through rustls (proxy-core's verifier
///   options); `client-fingerprint` is not mimicked here.
/// * `Security::Reality`: REALITY (needs `client-fingerprint`); the result
///   carries the inner protocol.
/// * `Security::ShadowTls`: the returned stream carries the inner protocol
///   bytes exactly as mihomo's shadowtls conn does (v1 raw, v2 framed with
///   the hash prefix, v3 HMAC-framed).
/// * `Security::Restls`: Restls records. `Security::Jls`: JLS-authenticated TLS.
pub async fn connect(
    io: BoxStream,
    server_name: &str,
    alpn: &[&str],
    tls: &TlsOptions,
    security: &Security,
) -> io::Result<BoxStream> {
    match security {
        Security::None => {
            let client = tls.build().map_err(io::Error::from)?;
            let alpn_opt = if alpn.is_empty() { None } else { Some(alpn) };
            let s = client.connect_with_alpn(server_name, io, alpn_opt).await?;
            Ok(Box::new(s))
        }
        Security::Reality(cfg) => {
            let fp = tls::get_fingerprint(&tls.client_fingerprint);
            let s = reality::connect_stream(io, server_name, fp, cfg).await?;
            Ok(Box::new(s))
        }
        Security::ShadowTls(cfg) => shadowtls::connect(io, server_name, alpn, tls, cfg).await,
        Security::Restls(cfg) => restls::connect(io, server_name, alpn, tls, cfg).await,
        Security::Jls(cfg) => jls::connect(io, server_name, alpn, tls, cfg).await,
    }
}
