//! Builds the transport stack (`network` + TLS) for vmess / vless / trojan
//! from mihomo options, following each adapter's `StreamConnContext`.

use std::sync::Arc;

use proxy_core::tls::TlsOptions;
use proxy_core::{DialOpts, OptError, OptResult, Opts};

use crate::common::{GrpcOptions, H2Options, HttpOptions, WsOptions};
use crate::transport::gun::{GunClient, GunConfig};
use crate::transport::h2conn::H2Config;
use crate::transport::httpobfs::HttpObfsConfig;
use crate::transport::ws::WsConfig;
use crate::transport::{Network, ServerDialer, TlsLayer, Transport};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proto {
    Vmess,
    Vless,
    Trojan,
}

pub struct StackOptions {
    pub proto: Proto,
    pub server: String,
    pub port: u16,
    pub tls: bool,
    pub base: TlsOptions,
    /// `servername` (vmess/vless) or `sni` (trojan, defaults to server)
    pub sni: String,
    /// `alpn`, `None` when the key is absent
    pub alpn: Option<Vec<String>>,
    pub ws: WsOptions,
    pub http: HttpOptions,
    pub h2: H2Options,
    pub grpc: GrpcOptions,
    pub dialer: Arc<ServerDialer>,
}

impl StackOptions {
    pub fn parse(o: &Opts<'_>, server: &str, port: u16, tls: bool, proto: Proto) -> OptResult<StackOptions> {
        let sni_key = if proto == Proto::Trojan { "sni" } else { "servername" };
        let mut base = TlsOptions::from_opts(o, sni_key)?;
        let alpn = if o.get("alpn").is_some() { Some(o.str_list("alpn")?) } else { None };
        let mut sni = base.server_name.clone();
        if proto == Proto::Trojan && sni.is_empty() {
            sni = server.to_string();
        }
        base.server_name.clear();
        let ws = WsOptions::parse(o)?;
        let http = HttpOptions::parse(o)?;
        let h2 = H2Options::parse(o)?;
        let grpc = GrpcOptions::parse(o)?;
        let dialer = Arc::new(ServerDialer { server: server.to_string(), port, opts: DialOpts::from_opts(o)? });
        Ok(StackOptions { proto, server: server.to_string(), port, tls, base, sni, alpn, ws, http, h2, grpc, dialer })
    }

    pub fn addr(&self) -> String {
        proxy_core::addr::join_host_port(&self.server, self.port)
    }

    /// `streamTLSConn(isH2)` for vmess / vless.
    fn v2_tls(&self, h2: bool) -> Option<TlsLayer> {
        if !self.tls {
            return None;
        }
        let host = if self.sni.is_empty() { self.server.clone() } else { self.sni.clone() };
        let alpn = if h2 { vec!["h2".to_string()] } else { self.alpn.clone().unwrap_or_default() };
        Some(TlsLayer::new(&self.base, &host, alpn))
    }

    fn trojan_tls(&self, default_alpn: &[&str]) -> TlsLayer {
        let alpn = match &self.alpn {
            Some(a) => a.clone(),
            None => default_alpn.iter().map(|s| s.to_string()).collect(),
        };
        TlsLayer::new(&self.base, &self.sni, alpn)
    }

    pub fn build(&self, network: &str) -> OptResult<Transport> {
        let dialer = self.dialer.clone();
        let (net, tls) = match (self.proto, network) {
            (Proto::Trojan, "ws") => {
                let mut cfg = WsConfig::new(&self.sni, &self.ws);
                cfg.random_host = false;
                (Network::Ws(Arc::new(cfg)), Some(self.trojan_tls(&["http/1.1"])))
            }
            (Proto::Trojan, "grpc") => {
                let tls = TlsLayer::new(&self.base, &self.sni, vec!["h2".into()]);
                let cfg = GunConfig {
                    service_name: self.grpc.service_name.clone(),
                    user_agent: self.grpc.user_agent.clone(),
                    host: self.sni.clone(),
                    ping_interval: self.grpc.ping_interval,
                };
                let g = GunClient::new(dialer.clone(), Some(tls), cfg, self.grpc.max_connections, self.grpc.min_streams, self.grpc.max_streams);
                (Network::Grpc(Arc::new(g)), None)
            }
            (Proto::Trojan, _) => (Network::Tcp, Some(self.trojan_tls(&["h2", "http/1.1"]))),
            (_, "ws") => {
                let mut cfg = WsConfig::new(&self.server, &self.ws);
                let tls = if self.tls {
                    let host = if !self.sni.is_empty() {
                        self.sni.clone()
                    } else if let Some(h) = cfg.headers.get("Host").filter(|h| !h.is_empty()) {
                        h.to_string()
                    } else {
                        self.server.clone()
                    };
                    Some(TlsLayer::new(&self.base, &host, vec!["http/1.1".into()]))
                } else {
                    cfg.random_host = self.proto == Proto::Vless;
                    None
                };
                (Network::Ws(Arc::new(cfg)), tls)
            }
            (_, "http") => {
                let cfg = HttpObfsConfig {
                    method: self.http.method.clone(),
                    host: self.server.clone(),
                    path: self.http.path.clone(),
                    headers: self.http.headers.clone(),
                };
                (Network::Http(Arc::new(cfg)), self.v2_tls(false))
            }
            (_, "h2") => {
                let mut hosts = self.h2.host.clone();
                if hosts.is_empty() {
                    hosts.push("www.example.com".into());
                }
                (Network::H2(Arc::new(H2Config { hosts, path: self.h2.path.clone() })), self.v2_tls(true))
            }
            (_, "grpc") => {
                let tls = if self.tls {
                    let host = if self.sni.is_empty() { self.server.clone() } else { self.sni.clone() };
                    Some(TlsLayer::new(&self.base, &host, vec!["h2".into()]))
                } else {
                    None
                };
                let cfg = GunConfig {
                    service_name: self.grpc.service_name.clone(),
                    user_agent: self.grpc.user_agent.clone(),
                    host: if self.sni.is_empty() { self.addr() } else { self.sni.clone() },
                    ping_interval: self.grpc.ping_interval,
                };
                let g = GunClient::new(dialer.clone(), tls, cfg, self.grpc.max_connections, self.grpc.min_streams, self.grpc.max_streams);
                (Network::Grpc(Arc::new(g)), None)
            }
            (Proto::Vmess, "mkcp" | "kcp" | "mekya") => {
                return Err(OptError(format!("vmess network {network}: not supported by this build")));
            }
            _ => (Network::Tcp, self.v2_tls(false)),
        };
        Ok(Transport { dialer, network: net, tls })
    }
}
