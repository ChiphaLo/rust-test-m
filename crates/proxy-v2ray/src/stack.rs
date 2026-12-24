//! Builds the transport stack (`network` + TLS) for vmess / vless / trojan
//! from mihomo options, following each adapter's `StreamConnContext`.

use std::sync::Arc;

use proxy_core::tls::TlsOptions;
use proxy_core::{DialOpts, OptResult, Opts};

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
    /// REALITY / ShadowTLS / Restls / JLS (proxy-xtls)
    pub security: Arc<proxy_xtls::Security>,
    /// `mkcp-opts` (vmess)
    pub mkcp: crate::transport::mkcp::Config,
    /// `mekya-opts` (vmess)
    pub mekya: crate::transport::mekya::Config,
}

impl StackOptions {
    pub fn parse(o: &Opts<'_>, server: &str, port: u16, tls: bool, proto: Proto, security: Arc<proxy_xtls::Security>) -> OptResult<StackOptions> {
        let sni_key = if proto == Proto::Trojan { "sni" } else { "servername" };
        let mut base = TlsOptions::from_opts(o, sni_key)?.with_ech_opts(o)?;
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
        let mkcp = crate::transport::mkcp::Config::parse(&o.map_or_empty("mkcp-opts")?)?;
        let mekya = crate::transport::mekya::Config::parse(&o.map_or_empty("mekya-opts")?)?;
        Ok(StackOptions { proto, server: server.to_string(), port, tls, base, sni, alpn, ws, http, h2, grpc, dialer, security, mkcp, mekya })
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
        Some(self.full(&host, alpn))
    }

    /// A TLS layer with every security mode (`StreamTLSConn` with the
    /// node's ShadowTLS / Restls / JLS / REALITY config).
    pub fn full(&self, host: &str, alpn: Vec<String>) -> TlsLayer {
        TlsLayer::with_security(&self.base, host, alpn, self.security.clone())
    }

    /// The ws transports: ShadowTLS / Restls / JLS run below the websocket
    /// with ALPN http/1.1; otherwise (REALITY included) plain TLS.
    fn ws_tls(&self, host: &str, plain_alpn: Vec<String>) -> TlsLayer {
        match &*self.security {
            proxy_xtls::Security::ShadowTls(_) | proxy_xtls::Security::Restls(_) | proxy_xtls::Security::Jls(_) => {
                self.full(host, vec!["http/1.1".into()])
            }
            _ => TlsLayer::new(&self.base, host, plain_alpn),
        }
    }

    fn trojan_tls(&self, default_alpn: &[&str]) -> TlsLayer {
        let alpn = match &self.alpn {
            Some(a) => a.clone(),
            None => default_alpn.iter().map(|s| s.to_string()).collect(),
        };
        self.full(&self.sni, alpn)
    }

    pub fn build(&self, network: &str) -> OptResult<Transport> {
        let dialer = self.dialer.clone();
        let (net, tls) = match (self.proto, network) {
            (Proto::Trojan, "ws") => {
                let mut cfg = WsConfig::new(&self.sni, &self.ws);
                cfg.random_host = false;
                let alpn = self.alpn.clone().unwrap_or_else(|| vec!["http/1.1".into()]);
                (Network::Ws(Arc::new(cfg)), Some(self.ws_tls(&self.sni, alpn)))
            }
            (Proto::Trojan, "grpc") => {
                let tls = self.full(&self.sni, vec!["h2".into()]);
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
                    Some(self.ws_tls(&host, vec!["http/1.1".into()]))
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
                    Some(self.full(&host, vec!["h2".into()]))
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
            (Proto::Vmess, "mkcp" | "kcp") => (Network::Kcp(Arc::new(self.mkcp.clone())), self.v2_tls(false)),
            (Proto::Vmess, "mekya") => {
                let mut cfg = self.mekya.clone();
                if cfg.url.is_empty() {
                    cfg.url = format!("https://{}", self.addr());
                }
                let alpn = match &self.alpn {
                    Some(a) if !a.is_empty() => a.clone(),
                    _ => vec!["h2".into(), "http/1.1".into()],
                };
                let tls = if self.tls {
                    let host = if self.sni.is_empty() { self.server.clone() } else { self.sni.clone() };
                    Some(self.full(&host, alpn))
                } else {
                    None
                };
                let m = crate::transport::mekya::MekyaClient::new(cfg, dialer.clone(), tls)?;
                (Network::Mekya(Arc::new(m)), None)
            }
            _ => (Network::Tcp, self.v2_tls(false)),
        };
        Ok(Transport { dialer, network: net, tls })
    }
}
