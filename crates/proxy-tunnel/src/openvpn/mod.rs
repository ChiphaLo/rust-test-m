//! mihomo `openvpn` outbound (adapter/outbound/openvpn.go): a client for
//! `dev tun` servers over UDP or TCP whose tunnel traffic runs on the
//! userspace stack. The session starts on the first dial and is replaced
//! when it ends (link error, ping-restart, failed renegotiation).

pub mod config;
pub mod proto;
pub mod session;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use proxy_core::dialer::DialOpts;
use proxy_core::{Address, ArcOutbound, BoxDatagram, BoxStream, OptError, OptResult, Opts, Outbound, OutboundInfo};

use crate::dns::{self, NameServer, Resolver};
use crate::wireguard::{StackDns, TunnelDatagram};
use config::Config;
use session::Session;

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    Ok(Arc::new(OpenVpn::new(o)?))
}

struct Live {
    session: Session,
    resolver: OnceLock<Option<Arc<Resolver>>>,
}

pub struct OpenVpn {
    info: OutboundInfo,
    cfg: Arc<Config>,
    dial: DialOpts,
    dns: Option<Vec<NameServer>>,
    live: tokio::sync::Mutex<Option<Arc<Live>>>,
}

impl OpenVpn {
    pub fn new(o: &Opts<'_>) -> OptResult<OpenVpn> {
        let cfg = config::parse(o)?;
        let dial = DialOpts::from_opts(o)?;
        let dns = if cfg.remote_dns && !cfg.dns.is_empty() { Some(dns::parse_nameservers(&cfg.dns).map_err(OptError)?) } else { None };
        Ok(OpenVpn {
            info: OutboundInfo { name: cfg.name.clone(), addr: proxy_core::addr::join_host_port(&cfg.server, cfg.port), kind: "OpenVPN", udp: true },
            cfg: Arc::new(cfg),
            dial,
            dns,
            live: tokio::sync::Mutex::new(None),
        })
    }

    async fn live(&self) -> io::Result<Arc<Live>> {
        let mut g = self.live.lock().await;
        if let Some(l) = g.as_ref() {
            if l.session.sh.is_ready() {
                return Ok(l.clone());
            }
        }
        *g = None;
        let tls = self.cfg.tls_config().map_err(|e| io::Error::new(io::ErrorKind::Other, format!("make OpenVPN handshake: {e}")))?;
        let session = Session::start(self.cfg.clone(), &self.dial, tls).await?;
        let l = Arc::new(Live { session, resolver: OnceLock::new() });
        *g = Some(l.clone());
        Ok(l)
    }

    fn stack(l: &Live) -> io::Result<Arc<crate::netstack::Stack>> {
        l.session.sh.stack().ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection"))
    }

    fn resolver(&self, l: &Live) -> Option<Arc<Resolver>> {
        l.resolver
            .get_or_init(|| {
                let servers = self.dns.clone()?;
                let has6 = Self::stack(l).map(|s| s.has_family(true)).unwrap_or(false);
                Some(Arc::new(Resolver::new(servers, has6)))
            })
            .clone()
    }

    async fn resolve_host(&self, l: &Live, host: &str) -> io::Result<Vec<IpAddr>> {
        match self.resolver(l) {
            Some(r) => r.resolve(host, self.dial.ip_version, &StackDns(Self::stack(l)?)).await,
            None => proxy_core::dialer::resolve(host, &self.dial).await,
        }
    }
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

#[async_trait]
impl Outbound for OpenVpn {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        let l = self.live().await?;
        let targets: Vec<SocketAddr> = match dst {
            Address::Ip(sa) => vec![*sa],
            Address::Domain(h, p) => self.resolve_host(&l, h).await?.into_iter().map(|ip| SocketAddr::new(ip, *p)).collect(),
        };
        let stack = Self::stack(&l)?;
        let mut last = None;
        for sa in targets {
            let ip = unmap(sa.ip());
            if !stack.has_family(ip.is_ipv6()) {
                last = Some(io::Error::new(io::ErrorKind::AddrNotAvailable, format!("connect {sa}: no local {} address", if ip.is_ipv6() { "IPv6" } else { "IPv4" })));
                continue;
            }
            match stack.connect_tcp(SocketAddr::new(ip, sa.port())).await {
                Ok(s) => return Ok(Box::new(s)),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address")))
    }

    async fn dial_udp(&self, dst: &Address) -> io::Result<BoxDatagram> {
        let l = self.live().await?;
        if let Address::Domain(h, _) = dst {
            if !h.is_empty() {
                self.resolve_host(&l, h).await.map_err(|e| io::Error::new(e.kind(), format!("can't resolve ip: {e}")))?;
            }
        }
        let stack = Self::stack(&l)?;
        let sock = stack.udp()?;
        Ok(Box::new(TunnelDatagram::new(sock, stack, self.dial.clone(), self.resolver(&l))))
    }
}
