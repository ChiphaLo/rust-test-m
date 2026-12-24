//! v2ray transports used by vmess / vless / trojan / x365 (mihomo
//! `transport/vmess`, `transport/gun`, `transport/xhttp`).

pub mod gun;
pub mod h2conn;
pub mod httpobfs;
pub mod ws;
pub mod xhttp;

use std::io;
use std::sync::Arc;

use proxy_core::dialer::{connect_tcp, DialOpts};
use proxy_core::outbound::io_err;
use proxy_core::tls::{TlsClient, TlsOptions};
use proxy_core::BoxStream;

/// A TLS client layer for one use (fixed SNI host and ALPN).
#[derive(Clone)]
pub struct TlsLayer {
    client: Result<TlsClient, String>,
    pub host: String,
}

impl TlsLayer {
    /// mihomo `vmess.TLSConfig` → `ca.GetTLSConfig`; configuration errors
    /// surface at dial time like in mihomo.
    pub fn new(base: &TlsOptions, host: &str, alpn: Vec<String>) -> TlsLayer {
        let mut o = base.clone();
        o.server_name = host.to_string();
        o.alpn = alpn;
        TlsLayer { client: o.build().map_err(|e| e.0), host: host.to_string() }
    }

    pub async fn handshake(&self, io: BoxStream) -> io::Result<(BoxStream, Option<Vec<u8>>)> {
        security_layer(io, self).await
    }
}

/// The single place where the security layer is applied to a raw stream.
///
/// proxy-xtls integration point: REALITY / ShadowTLS / Restls / JLS are
/// currently rejected at parse time (`common::check_security`); once wired,
/// `TlsLayer` gains a `proxy_xtls::Security` and this function calls
/// `proxy_xtls::connect(io, &layer.host, alpn, &tls_options, &security)`.
pub async fn security_layer(io: BoxStream, layer: &TlsLayer) -> io::Result<(BoxStream, Option<Vec<u8>>)> {
    let client = layer.client.as_ref().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.clone()))?;
    let s = client.connect(&layer.host, io).await?;
    let alpn = s.get_ref().1.alpn_protocol().map(|a| a.to_vec());
    if std::env::var("V2RAY_TLS_DEBUG").is_ok() {
        eprintln!("tls suite {:?} alpn {:?}", s.get_ref().1.negotiated_cipher_suite(), alpn);
    }
    Ok((Box::new(s), alpn))
}

/// Dials the proxy server (`v.dialer.DialContext(ctx, "tcp", v.addr)`).
pub struct ServerDialer {
    pub server: String,
    pub port: u16,
    pub opts: DialOpts,
}

impl ServerDialer {
    pub async fn tcp(&self) -> io::Result<BoxStream> {
        let s = connect_tcp(&self.server, self.port, &self.opts).await?;
        let _ = s.set_nodelay(true);
        Ok(Box::new(s))
    }
}

/// `network:` and its options.
pub enum Network {
    Tcp,
    Ws(Arc<ws::WsConfig>),
    Http(Arc<httpobfs::HttpObfsConfig>),
    H2(Arc<h2conn::H2Config>),
    Grpc(Arc<gun::GunClient>),
    Xhttp(Arc<xhttp::XhttpClient>),
}

/// The full stream stack below the proxy protocol.
pub struct Transport {
    pub dialer: Arc<ServerDialer>,
    pub network: Network,
    /// TLS for tcp / http / h2 / ws (ws uses an http/1.1 ALPN layer)
    pub tls: Option<TlsLayer>,
}

impl Transport {
    pub async fn connect(&self) -> io::Result<BoxStream> {
        match &self.network {
            Network::Grpc(g) => return g.dial().await,
            Network::Xhttp(x) => return x.dial().await,
            _ => {}
        }
        let raw = self.dialer.tcp().await?;
        let s = match &self.tls {
            Some(t) => t.handshake(raw).await?.0,
            None => raw,
        };
        match &self.network {
            Network::Tcp => Ok(s),
            Network::Ws(c) => ws::connect(s, c).await,
            Network::Http(c) => Ok(Box::new(httpobfs::HttpObfsStream::new(s, c.clone()))),
            Network::H2(c) => h2conn::connect(s, c).await,
            Network::Grpc(_) | Network::Xhttp(_) => unreachable!(),
        }
    }
}

pub fn connect_error(addr: &str, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{addr} connect error: {e}"))
}

pub fn err_other(msg: impl Into<String>) -> io::Error {
    io_err(msg)
}
