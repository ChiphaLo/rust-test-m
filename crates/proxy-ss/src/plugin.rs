//! Shadowsocks / Snell plugins: option parsing (mihomo `structure` decoder
//! with tag `obfs`) and the transport dial.

use std::io;
use std::sync::Arc;

use proxy_core::dialer::{self, DialOpts};
use proxy_core::outbound::BoxStream;
use proxy_core::tls::{TlsClient, TlsOptions};
use proxy_core::transport::ws::{self, WsConfig};
use proxy_core::{OptError, OptResult, Opts};

use crate::kcptun;
use crate::mux::{SmuxSingle, V2rayMux};
use crate::obfs::{HttpObfs, TlsObfs};

#[derive(Clone)]
pub struct WsPlugin {
    pub host: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub mux: bool,
    /// `Some` when `tls: true` (build errors surface at dial time like mihomo)
    pub tls: Option<Result<TlsClient, String>>,
    pub http_upgrade: bool,
    pub http_upgrade_fast_open: bool,
}

pub enum Plugin {
    None,
    ObfsHttp { host: String, port: String },
    ObfsTls { host: String },
    V2ray(WsPlugin),
    Gost(WsPlugin),
    Kcptun(Arc<kcptun::Client>),
}

/// shadow-tls plugin options (mihomo `shadowTLSOption`), ready to be handed
/// to the proxy-xtls implementation.
#[derive(Clone, Debug, Default)]
pub struct ShadowTlsPluginOpts {
    pub password: String,
    pub host: String,
    pub fingerprint: String,
    pub certificate: String,
    pub private_key: String,
    pub skip_cert_verify: bool,
    pub name_cert_verify: String,
    pub version: i64,
    pub alpn: Vec<String>,
    pub client_fingerprint: String,
}

/// restls plugin options (mihomo `restlsOption`).
#[derive(Clone, Debug, Default)]
pub struct RestlsPluginOpts {
    pub password: String,
    pub host: String,
    pub version_hint: String,
    pub restls_script: String,
    pub fingerprint: String,
    pub skip_cert_verify: bool,
    pub name_cert_verify: String,
    pub force_tls12: bool,
    pub client_fingerprint: String,
}

/// jls plugin options (mihomo `jlsOption`).
#[derive(Clone, Debug, Default)]
pub struct JlsPluginOpts {
    pub host: String,
    pub username: String,
    pub password: String,
    pub alpn: Vec<String>,
    pub client_fingerprint: String,
}

pub const SHADOWTLS_DEFAULT_ALPN: &[&str] = &["h2", "http/1.1"];

fn unset(keys: &[&str]) -> OptError {
    OptError(format!("'' has unset fields: {}", keys.join(", ")))
}

/// Required (`obfs:"x"` without omitempty) keys missing from a present map.
fn check_required(o: &Opts<'_>, present: bool, keys: &[&str]) -> OptResult<()> {
    if !present {
        return Ok(()); // a nil map decodes to the defaults without error
    }
    let mut miss: Vec<&str> = keys.iter().copied().filter(|k| !o.has(k)).collect();
    miss.sort();
    if miss.is_empty() {
        Ok(())
    } else {
        Err(unset(&miss))
    }
}

pub fn parse_shadow_tls_opts(o: Opts<'_>, present: bool, client_fingerprint: &str) -> OptResult<ShadowTlsPluginOpts> {
    check_required(&o, present, &["host"])?;
    let alpn = if o.get("alpn").is_some() {
        o.str_list("alpn")?
    } else {
        SHADOWTLS_DEFAULT_ALPN.iter().map(|s| s.to_string()).collect()
    };
    Ok(ShadowTlsPluginOpts {
        password: o.string("password")?,
        host: o.string("host")?,
        fingerprint: o.string("fingerprint")?,
        certificate: o.string("certificate")?,
        private_key: o.string("private-key")?,
        skip_cert_verify: o.flag("skip-cert-verify")?,
        name_cert_verify: o.string("name-cert-verify")?,
        version: o.int_or("version", 2)?,
        alpn,
        client_fingerprint: client_fingerprint.to_string(),
    })
}

pub fn parse_restls_opts(o: Opts<'_>, present: bool, client_fingerprint: &str) -> OptResult<RestlsPluginOpts> {
    check_required(&o, present, &["password", "host", "version-hint"])?;
    Ok(RestlsPluginOpts {
        password: o.string("password")?,
        host: o.string("host")?,
        version_hint: o.string("version-hint")?,
        restls_script: o.string("restls-script")?,
        fingerprint: o.string("fingerprint")?,
        skip_cert_verify: o.flag("skip-cert-verify")?,
        name_cert_verify: o.string("name-cert-verify")?,
        force_tls12: o.flag("force-tls12")?,
        client_fingerprint: client_fingerprint.to_string(),
    })
}

pub fn parse_jls_opts(o: Opts<'_>, present: bool, client_fingerprint: &str) -> OptResult<JlsPluginOpts> {
    check_required(&o, present, &["host", "username", "password"])?;
    Ok(JlsPluginOpts {
        host: o.string("host")?,
        username: o.string("username")?,
        password: o.string("password")?,
        alpn: o.str_list("alpn")?,
        client_fingerprint: client_fingerprint.to_string(),
    })
}

fn ws_tls(o: &Opts<'_>, host: &str, headers: &[(String, String)]) -> OptResult<Option<Result<TlsClient, String>>> {
    if !o.flag("tls")? {
        return Ok(None);
    }
    // ech-opts: ECH is not available in the rustls build used here; mihomo
    // only acts on it when `enable: true`.
    if let Some(ech) = o.map("ech-opts")? {
        if ech.flag("enable")? {
            log::warn!("ech-opts.enable is not supported natively; connecting without ECH");
        }
    }
    let mut sni = host.to_string();
    if let Some((_, h)) = headers.iter().rev().find(|(k, _)| k.eq_ignore_ascii_case("host")) {
        if !h.is_empty() {
            sni = h.clone();
        }
    }
    let t = TlsOptions {
        server_name: sni,
        skip_cert_verify: o.flag("skip-cert-verify")?,
        fingerprint: o.string("fingerprint")?,
        name_cert_verify: o.string("name-cert-verify")?,
        alpn: vec!["http/1.1".into()],
        certificate: o.string("certificate")?,
        private_key: o.string("private-key")?,
        client_fingerprint: String::new(),
    };
    Ok(Some(t.build().map_err(|e| e.0)))
}

fn parse_ws_plugin(o: Opts<'_>, present: bool, v2ray: bool) -> OptResult<WsPlugin> {
    check_required(&o, present, &["mode"])?;
    let host = o.str_or("host", "bing.com")?;
    let headers = o.string_map("headers")?;
    let tls = ws_tls(&o, &host, &headers)?;
    Ok(WsPlugin {
        path: o.string("path")?,
        mux: o.bool_or("mux", true)?,
        tls,
        http_upgrade: v2ray && o.flag("v2ray-http-upgrade")?,
        http_upgrade_fast_open: v2ray && o.flag("v2ray-http-upgrade-fast-open")?,
        host,
        headers,
    })
}

/// mihomo `NewShadowSocks` plugin switch.
pub fn parse_ss_plugin(name: &str, o: Opts<'_>, present: bool, addr: &str, client_fingerprint: &str) -> OptResult<Plugin> {
    let port = addr.rsplit(':').next().unwrap_or("").to_string();
    match name {
        "obfs" => {
            let mode = o.string("mode")?;
            let host = o.str_or("host", "bing.com")?;
            match mode.as_str() {
                "tls" => Ok(Plugin::ObfsTls { host }),
                "http" => Ok(Plugin::ObfsHttp { host, port }),
                _ => Err(OptError(format!("ss {addr} obfs mode error: {mode}"))),
            }
        }
        "v2ray-plugin" => {
            let p = parse_ws_plugin(o, present, true).map_err(|e| OptError(format!("ss {addr} initialize v2ray-plugin error: {e}")))?;
            let mode = o.string("mode")?;
            if mode != "websocket" {
                return Err(OptError(format!("ss {addr} obfs mode error: {mode}")));
            }
            Ok(Plugin::V2ray(p))
        }
        "gost-plugin" => {
            let p = parse_ws_plugin(o, present, false).map_err(|e| OptError(format!("ss {addr} initialize gost-plugin error: {e}")))?;
            let mode = o.string("mode")?;
            if mode != "websocket" {
                return Err(OptError(format!("ss {addr} obfs mode error: {mode}")));
            }
            Ok(Plugin::Gost(p))
        }
        "shadow-tls" => {
            let _opts = parse_shadow_tls_opts(o, present, client_fingerprint)
                .map_err(|e| OptError(format!("ss {addr} initialize shadow-tls-plugin error: {e}")))?;
            Err(OptError("shadow-tls plugin: pending proxy-xtls integration".into()))
        }
        "restls" => {
            let _opts = parse_restls_opts(o, present, client_fingerprint)
                .map_err(|e| OptError(format!("ss {addr} initialize restls-plugin error: {e}")))?;
            Err(OptError("restls plugin: pending proxy-xtls integration".into()))
        }
        "jls" => {
            let _opts = parse_jls_opts(o, present, client_fingerprint)
                .map_err(|e| OptError(format!("ss {addr} initialize jls-plugin error: {e}")))?;
            Err(OptError("jls plugin: pending proxy-xtls integration".into()))
        }
        "kcptun" => {
            let cfg = kcptun::Config::from_opts(&o).map_err(|e| OptError(format!("ss {addr} initialize kcptun-plugin error: {e}")))?;
            Ok(Plugin::Kcptun(Arc::new(kcptun::Client::new(cfg))))
        }
        _ => Ok(Plugin::None),
    }
}

async fn dial_ws(s: BoxStream, p: &WsPlugin, server: &str, gost: bool) -> io::Result<BoxStream> {
    let s: BoxStream = match &p.tls {
        None => s,
        Some(Err(e)) => return Err(io::Error::new(io::ErrorKind::InvalidInput, e.clone())),
        Some(Ok(tls)) => {
            let host = if tls.server_name.is_empty() { server } else { &tls.server_name };
            Box::new(tls.connect(host, s).await?)
        }
    };
    let mut headers = vec![("Host".to_string(), p.host.clone())];
    headers.extend(p.headers.iter().cloned());
    let mut cfg = WsConfig {
        host: p.host.clone(),
        port: 0,
        path: p.path.clone(),
        headers,
        max_early_data: 0,
        early_data_header_name: String::new(),
        v2ray_http_upgrade: p.http_upgrade,
        v2ray_http_upgrade_fast_open: p.http_upgrade_fast_open,
    };
    cfg.normalize();
    let s = ws::connect(s, &cfg).await?;
    if !p.mux {
        return Ok(s);
    }
    if gost {
        let mut m = SmuxSingle::new(s, 1, 32768);
        m.open().await?;
        Ok(Box::new(m))
    } else {
        Ok(Box::new(V2rayMux::new(s)))
    }
}

/// Dial the server and apply the stream plugin (mihomo `dialContext` +
/// the obfs part of `StreamConnContext`).
pub async fn dial_transport(p: &Plugin, server: &str, port: u16, d: &DialOpts) -> io::Result<BoxStream> {
    if let Plugin::Kcptun(k) = p {
        return k.open_stream(server, port, d).await;
    }
    let tcp = dialer::connect_tcp(server, port, d).await?;
    let s: BoxStream = Box::new(tcp);
    Ok(match p {
        Plugin::None | Plugin::Kcptun(_) => s,
        Plugin::ObfsHttp { host, port } => Box::new(HttpObfs::new(s, host, port)),
        Plugin::ObfsTls { host } => Box::new(TlsObfs::new(s, host)),
        Plugin::V2ray(w) => dial_ws(s, w, server, false).await?,
        Plugin::Gost(w) => dial_ws(s, w, server, true).await?,
    })
}
