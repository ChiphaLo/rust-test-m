//! v2ray transports used by vmess / vless / trojan / x365 (mihomo
//! `transport/vmess`, `transport/gun`, `transport/xhttp`).

pub mod gun;
pub mod h2conn;
pub mod httpobfs;
pub mod mekya;
pub mod mkcp;
pub mod ws;
pub mod xhttp;

use std::io;
use std::sync::Arc;

use proxy_core::dialer::{connect_tcp, DialOpts};
use proxy_core::outbound::io_err;
use proxy_core::tls::{TlsClient, TlsOptions};
use proxy_core::BoxStream;

/// A TLS client layer for one use (fixed SNI host and ALPN), mihomo's
/// `vmess.StreamTLSConn`: plain TLS (rustls) or one of proxy-xtls's
/// security modes (REALITY, ShadowTLS, Restls, JLS).
#[derive(Clone)]
pub struct TlsLayer {
    client: Result<TlsClient, String>,
    pub host: String,
    pub alpn: Vec<String>,
    opts: TlsOptions,
    pub security: Arc<proxy_xtls::Security>,
}

impl TlsLayer {
    /// mihomo `vmess.TLSConfig` → `ca.GetTLSConfig`; configuration errors
    /// surface at dial time like in mihomo.
    pub fn new(base: &TlsOptions, host: &str, alpn: Vec<String>) -> TlsLayer {
        TlsLayer::with_security(base, host, alpn, Arc::new(proxy_xtls::Security::None))
    }

    pub fn with_security(base: &TlsOptions, host: &str, alpn: Vec<String>, security: Arc<proxy_xtls::Security>) -> TlsLayer {
        let mut o = base.clone();
        o.server_name = host.to_string();
        o.alpn = alpn.clone();
        let client = if security.is_none() { o.build().map_err(|e| e.0) } else { Err(String::new()) };
        TlsLayer { client, host: host.to_string(), alpn, opts: o, security }
    }

    /// Returns the stream and, for plain TLS, the negotiated ALPN (the
    /// security modes do not report it, like mihomo's).
    pub async fn handshake(&self, io: BoxStream) -> io::Result<(BoxStream, Option<Vec<u8>>)> {
        security_layer(io, self).await
    }
}

/// The single place where the security layer is applied to a raw stream.
pub async fn security_layer(io: BoxStream, layer: &TlsLayer) -> io::Result<(BoxStream, Option<Vec<u8>>)> {
    if !layer.security.is_none() {
        let alpn: Vec<&str> = layer.alpn.iter().map(|s| s.as_str()).collect();
        let s = proxy_xtls::connect(io, &layer.host, &alpn, &layer.opts, &layer.security).await?;
        return Ok((s, None));
    }
    let client = layer.client.as_ref().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.clone()))?;
    let s = client.connect(&layer.host, io).await?;
    let alpn = s.get_ref().1.alpn_protocol().map(|a| a.to_vec());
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

    /// `v.dialer.DialContext(ctx, "udp", v.addr)` + `mkcp.Dial`
    pub async fn kcp(&self, cfg: &mkcp::Config) -> io::Result<BoxStream> {
        let (sock, addr) = proxy_core::dialer::udp_for_server(&self.server, self.port, &self.opts).await?;
        sock.connect(addr).await?;
        Ok(Box::new(mkcp::dial(Arc::new(sock), cfg)))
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
    /// mKCP over UDP (vmess `network: mkcp|kcp`), TLS optional above it
    Kcp(Arc<mkcp::Config>),
    /// mekya: mKCP over HTTP polling (vmess)
    Mekya(Arc<mekya::MekyaClient>),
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
            Network::Mekya(m) => return m.dial().await,
            _ => {}
        }
        let raw = match &self.network {
            Network::Kcp(cfg) => self.dialer.kcp(cfg).await?,
            _ => self.dialer.tcp().await?,
        };
        let s = match &self.tls {
            Some(t) => t.handshake(raw).await?.0,
            None => raw,
        };
        match &self.network {
            Network::Tcp | Network::Kcp(_) => Ok(s),
            Network::Ws(c) => ws::connect(s, c).await,
            Network::Http(c) => Ok(Box::new(httpobfs::HttpObfsStream::new(s, c.clone()))),
            Network::H2(c) => h2conn::connect(s, c).await,
            Network::Grpc(_) | Network::Xhttp(_) | Network::Mekya(_) => unreachable!(),
        }
    }
}

pub fn connect_error(addr: &str, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{addr} connect error: {e}"))
}

pub fn err_other(msg: impl Into<String>) -> io::Error {
    io_err(msg)
}
