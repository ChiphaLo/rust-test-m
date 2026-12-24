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
    /// shadow-tls / restls / jls through proxy-xtls
    Xtls(XtlsLayer),
}

/// A proxy-xtls TLS layer (mihomo `shadowtls.NewShadowTLS`,
/// `restls.NewRestls`, `jls.NewClient`) in its Shadowsocks/Snell plugin form.
#[derive(Clone)]
pub struct XtlsLayer {
    pub security: proxy_xtls::Security,
    pub tls: TlsOptions,
}

impl XtlsLayer {
    /// mihomo's mode name (`shadow-tls`, `restls`, `jls`).
    pub fn mode(&self) -> &'static str {
        match self.security {
            proxy_xtls::Security::Restls(_) => "restls",
            proxy_xtls::Security::Jls(_) => "jls",
            _ => "shadow-tls",
        }
    }

    /// Run the TLS layer over `s`. Errors carry mihomo's wording:
    /// shadow-tls errors are returned as is, restls/jls ones as
    /// "<addr> (restls) connect error: ...".
    pub async fn connect(&self, s: BoxStream, addr: &str) -> io::Result<BoxStream> {
        match proxy_xtls::connect(s, "", &[], &self.tls, &self.security).await {
            Ok(s) => Ok(s),
            Err(e) => match self.security {
                proxy_xtls::Security::Restls(_) | proxy_xtls::Security::Jls(_) => {
                    Err(io::Error::new(e.kind(), format!("{addr} ({}) connect error: {e}", self.mode())))
                }
                _ => Err(e),
            },
        }
    }
}

/// Decode the plugin options of `mode` (shadow-tls / restls / jls) as
/// mihomo does: required keys first (`'' has unset fields: ...`), then
/// the transport's own config constructor. A missing (nil) option map
/// decodes to zero values without error, so e.g. restls then fails on the
/// empty version hint and jls on the empty server name, like mihomo.
pub fn parse_xtls_plugin(mode: &str, o: Opts<'_>, present: bool, client_fingerprint: &str) -> OptResult<XtlsLayer> {
    use proxy_xtls::{jls::JlsConfig, restls::RestlsConfig, shadowtls::ShadowTlsConfig, Security};
    let zero_yaml = match mode {
        "shadow-tls" => "{host: ''}",
        "restls" => "{host: '', password: '', version-hint: ''}",
        _ => "{host: '', username: '', password: ''}",
    };
    let zero = proxy_core::value::parse_yaml(zero_yaml).map_err(OptError)?;
    let o = if present { o } else { Opts::new(&zero) };
    let security = match mode {
        "shadow-tls" => {
            check_required(&o, true, &["host"])?;
            Security::ShadowTls(ShadowTlsConfig::from_plugin_opts(&o)?)
        }
        "restls" => {
            check_required(&o, true, &["password", "host", "version-hint"])?;
            Security::Restls(RestlsConfig::from_plugin_opts(&o)?)
        }
        _ => {
            check_required(&o, true, &["host", "username", "password"])?;
            Security::Jls(JlsConfig::from_plugin_opts(&o)?)
        }
    };
    let tls = TlsOptions { client_fingerprint: client_fingerprint.to_string(), ..Default::default() };
    Ok(XtlsLayer { security, tls })
}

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

fn ws_tls(
    o: &Opts<'_>,
    host: &str,
    headers: &[(String, String)],
    ech: Option<proxy_core::ech::Ech>,
) -> OptResult<Option<Result<TlsClient, String>>> {
    if !o.flag("tls")? {
        return Ok(None);
    }
    // `ech-opts` is decoded with the other options (type errors) but parsed
    // (base64) only after the mode check, as NewShadowSocks does.
    o.map_or_empty("ech-opts")?;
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
        ech,
    };
    Ok(Some(t.build().map_err(|e| e.0)))
}

fn parse_ws_plugin(o: Opts<'_>, present: bool, v2ray: bool) -> OptResult<WsPlugin> {
    check_required(&o, present, &["mode"])?;
    let host = o.str_or("host", "bing.com")?;
    let headers = o.string_map("headers")?;
    let tls = ws_tls(&o, &host, &headers, None)?;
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
            let mut p = parse_ws_plugin(o, present, true).map_err(|e| OptError(format!("ss {addr} initialize v2ray-plugin error: {e}")))?;
            let mode = o.string("mode")?;
            if mode != "websocket" {
                return Err(OptError(format!("ss {addr} obfs mode error: {mode}")));
            }
            if p.tls.is_some() {
                let ech = proxy_core::ech::parse(&o).map_err(|e| OptError(format!("ss {addr} initialize v2ray-plugin error: {e}")))?;
                if ech.is_some() {
                    p.tls = ws_tls(&o, &p.host, &p.headers, ech)?;
                }
            }
            Ok(Plugin::V2ray(p))
        }
        "gost-plugin" => {
            let mut p = parse_ws_plugin(o, present, false).map_err(|e| OptError(format!("ss {addr} initialize gost-plugin error: {e}")))?;
            let mode = o.string("mode")?;
            if mode != "websocket" {
                return Err(OptError(format!("ss {addr} obfs mode error: {mode}")));
            }
            if p.tls.is_some() {
                let ech = proxy_core::ech::parse(&o).map_err(|e| OptError(format!("ss {addr} initialize gost-plugin error: {e}")))?;
                if ech.is_some() {
                    p.tls = ws_tls(&o, &p.host, &p.headers, ech)?;
                }
            }
            Ok(Plugin::Gost(p))
        }
        "shadow-tls" => {
            let l = parse_xtls_plugin("shadow-tls", o, present, client_fingerprint)
                .map_err(|e| OptError(format!("ss {addr} initialize shadow-tls-plugin error: {e}")))?;
            Ok(Plugin::Xtls(l))
        }
        "restls" => {
            let l = parse_xtls_plugin("restls", o, present, client_fingerprint)
                .map_err(|e| OptError(format!("ss {addr} initialize restls-plugin error: {e}")))?;
            Ok(Plugin::Xtls(l))
        }
        "jls" => {
            let l = parse_xtls_plugin("jls", o, present, client_fingerprint)
                .map_err(|e| OptError(format!("ss {addr} initialize jls-plugin error: {e}")))?;
            Ok(Plugin::Xtls(l))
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
/// the obfs part of `StreamConnContext`), with mihomo's error wording
/// ("<addr> connect error: ..." for the dial and the websocket plugins).
pub async fn dial_transport(p: &Plugin, server: &str, port: u16, d: &DialOpts, addr: &str) -> io::Result<BoxStream> {
    let wrap = |e: io::Error| io::Error::new(e.kind(), format!("{addr} connect error: {e}"));
    if let Plugin::Kcptun(k) = p {
        return k.open_stream(server, port, d).await.map_err(wrap);
    }
    let tcp = dialer::connect_tcp(server, port, d).await.map_err(wrap)?;
    let s: BoxStream = Box::new(tcp);
    Ok(match p {
        Plugin::None | Plugin::Kcptun(_) => s,
        Plugin::ObfsHttp { host, port } => Box::new(HttpObfs::new(s, host, port)),
        Plugin::ObfsTls { host } => Box::new(TlsObfs::new(s, host)),
        Plugin::V2ray(w) => dial_ws(s, w, server, false).await.map_err(wrap)?,
        Plugin::Gost(w) => dial_ws(s, w, server, true).await.map_err(wrap)?,
        Plugin::Xtls(l) => return l.connect(s, addr).await,
    })
}
