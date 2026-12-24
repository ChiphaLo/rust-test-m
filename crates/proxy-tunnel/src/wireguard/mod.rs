//! mihomo `wireguard` outbound (adapter/outbound/wireguard.go): option
//! parsing with NewWireGuard's checks, lazy device setup on the first dial
//! (as mihomo's init0, whose IpcSet errors stick), DNS through the tunnel
//! for `remote-dns-resolve`, and TCP/UDP over the userspace stack.

pub mod awg;
pub mod device;
pub mod noise;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine;
use parking_lot::Mutex;
use proxy_core::dialer::DialOpts;
use proxy_core::{Address, ArcOutbound, BoxDatagram, BoxStream, Datagram, OptError, OptResult, Opts, Outbound, OutboundInfo, Value};

use crate::dns::{self, DnsTransport, Resolver};
use crate::netstack::{Cidr, Congestion, Stack, StackConfig};
use device::{Device, DeviceConfig, PeerConfig, Prefix};

/// Go `base64.StdEncoding.DecodeString` (padding required, CR/LF ignored,
/// non-zero trailing bits accepted).
pub fn go_b64(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s.chars().filter(|c| *c != '\r' && *c != '\n').collect();
    let cfg = base64::engine::GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireCanonical);
    base64::engine::GeneralPurpose::new(&base64::alphabet::STANDARD, cfg)
        .decode(clean.as_bytes())
        .map_err(|e| format!("illegal base64 data: {e}"))
}

fn err(s: impl Into<String>) -> OptError {
    OptError(s.into())
}

/// `[]uint8` decoded the way mihomo's structure decoder does (a list of
/// numbers, truncated to 8 bits, or a base64 string).
fn reserved_opt(o: &Opts<'_>) -> OptResult<Vec<u8>> {
    match o.get("reserved") {
        None => Ok(Vec::new()),
        Some(Value::Str(s)) => go_b64(s).map_err(|e| err(format!("try decode 'reserved' by base64 error: {e}"))),
        Some(Value::Seq(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for (i, v) in items.iter().enumerate() {
                let name = format!("reserved[{i}]");
                let b = match v {
                    Value::Null => 0,
                    Value::Str(s) => {
                        let n = proxy_core::value::go_parse_uint(s)
                            .filter(|n| *n <= 255)
                            .ok_or_else(|| err(format!("cannot parse '{name}' as int: {s}")))?;
                        n as u8
                    }
                    other => proxy_core::opts::to_uint(&name, other)? as u8,
                };
                out.push(b);
            }
            Ok(out)
        }
        Some(other) => Err(err(format!("'reserved' is not a slice, got {}", other.type_name()))),
    }
}

struct PeerOpt {
    server: String,
    port: u16,
    public_key: Vec<u8>,
    psk: Vec<u8>,
    reserved: Vec<u8>,
    allowed: Vec<String>,
}

fn peer_opt(o: &Opts<'_>, idx: Option<usize>) -> OptResult<PeerOpt> {
    let sfx = idx.map(|i| format!(" for peer {i}")).unwrap_or_default();
    let port = o.int_or("port", 0)?;
    let what = if idx.is_some() { "public key" } else { "peer public key" };
    let public_key = go_b64(&o.string("public-key")?).map_err(|e| err(format!("decode {what}{sfx}: {e}")))?;
    let psk_s = o.string("pre-shared-key")?;
    let psk = if psk_s.is_empty() { Vec::new() } else { go_b64(&psk_s).map_err(|e| err(format!("decode pre shared key{sfx}: {e}")))? };
    let reserved = reserved_opt(o)?;
    if !reserved.is_empty() && reserved.len() != 3 {
        return Err(err(format!("invalid reserved value{sfx}, required 3 bytes, got {}", reserved.len())));
    }
    Ok(PeerOpt { server: o.string("server")?, port: port as u16, public_key, psk, reserved, allowed: o.str_list("allowed-ips")? })
}

/// mihomo `Prefixes()`: netip.ParsePrefix after adding /32 or /128.
fn parse_prefix_local(s: &str, v6: bool) -> Result<Cidr, String> {
    let what = if v6 { "ipv6" } else { "ip" };
    let full = if s.contains('/') {
        s.to_string()
    } else if v6 {
        format!("{s}/128")
    } else {
        format!("{s}/32")
    };
    let (ip, bits) = full.split_once('/').unwrap();
    let ip: IpAddr = ip.parse().map_err(|_| format!("{what} address parse error: netip.ParsePrefix({full:?}): ParseAddr({ip:?}): unable to parse IP"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits: u8 = bits
        .parse::<u8>()
        .ok()
        .filter(|b| *b <= max && !bits.starts_with('+') && !(bits.len() > 1 && bits.starts_with('0')))
        .ok_or_else(|| format!("{what} address parse error: netip.ParsePrefix({full:?}): bad bits after slash: {bits:?}"))?;
    Ok(Cidr::new(ip.into(), bits))
}

struct Parsed {
    private_key: Vec<u8>,
    top: PeerOpt,
    peers: Vec<PeerOpt>,
    local: Vec<Cidr>,
    mtu: usize,
    keepalive: i64,
    awg_lines: Option<(Vec<(String, String)>, bool)>,
    refresh_interval: i64,
    congestion: String,
}

struct Live {
    dev: Arc<Device>,
    endpoints: Vec<SocketAddr>,
    resolved_at: Instant,
}

pub struct WireGuard {
    info: OutboundInfo,
    p: Parsed,
    dial: DialOpts,
    resolver: Option<Arc<Resolver>>,
    live: Mutex<Option<Arc<Live>>>,
    init_lock: tokio::sync::Mutex<()>,
    init_err: Mutex<Option<String>>,
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    Ok(Arc::new(WireGuard::new(o)?))
}

impl WireGuard {
    pub fn new(o: &Opts<'_>) -> OptResult<WireGuard> {
        let name = o.req_str("name")?;
        let server = o.string("server")?;
        let port = o.int_or("port", 0)?;
        let private_key_s = o.req_str("private-key")?;
        let mtu = o.int_or("mtu", 0)?;
        let udp = o.flag("udp")?;
        let keepalive = o.int_or("persistent-keepalive", 0)?;
        let _workers = o.int_or("workers", 0)?;
        let refresh_interval = o.int_or("refresh-server-ip-interval", 0)?;
        let remote_dns = o.flag("remote-dns-resolve")?;
        let dns_list = o.str_list("dns")?;
        let dial = DialOpts::from_opts(o)?;

        let top_reserved = reserved_opt(o)?;
        if !top_reserved.is_empty() && top_reserved.len() != 3 {
            return Err(err(format!("invalid reserved value, required 3 bytes, got {}", top_reserved.len())));
        }

        let ip = o.string("ip")?;
        let ipv6 = o.string("ipv6")?;
        let mut local = Vec::new();
        if !ip.is_empty() {
            local.push(parse_prefix_local(&ip, false).map_err(err)?);
        }
        if !ipv6.is_empty() {
            local.push(parse_prefix_local(&ipv6, true).map_err(err)?);
        }
        if local.is_empty() {
            return Err(err("missing local address"));
        }
        let private_key = go_b64(&private_key_s).map_err(|e| err(format!("decode private key: {e}")))?;

        let mut peers = Vec::new();
        if let Some(list) = o.seq("peers")? {
            for (i, v) in list.iter().enumerate() {
                let p = peer_opt(&Opts::new(v), Some(i))?;
                if p.allowed.is_empty() {
                    return Err(err(format!("missing allowed_ips for peer {i}")));
                }
                peers.push(p);
            }
        }
        let top = if peers.is_empty() {
            peer_opt(o, None)?
        } else {
            PeerOpt {
                server: server.clone(),
                port: port as u16,
                public_key: Vec::new(),
                psk: Vec::new(),
                reserved: top_reserved.clone(),
                allowed: Vec::new(),
            }
        };

        let awg_lines = match o.map("amnezia-wg-option")? {
            None => None,
            Some(a) => Some(awg_ipc_lines(&a)?),
        };

        let ipstack = o.map_or_empty("ip-stack")?;
        let mode = ipstack.string("mode")?.to_ascii_lowercase();
        match mode.as_str() {
            "" | "auto" | "mips" => {}
            // miaospeed builds mihomo without the with_gvisor tag
            "gvisor" => return Err(err("gVisor IP stack requires the with_gvisor build tag")),
            m => return Err(err(format!("invalid IP stack mode {m:?}; expected auto, gvisor, or mips"))),
        }
        let congestion = ipstack.string("congestion-controller")?.to_ascii_lowercase();
        match congestion.as_str() {
            "" | "cubic" | "reno" | "bbr" | "bbr3" => {}
            c => return Err(err(format!("invalid IP stack congestion controller {c:?}; expected cubic, reno, bbr, or bbr3"))),
        }

        let has6 = local.iter().any(|c| matches!(c.address(), smoltcp::wire::IpAddress::Ipv6(_)));
        let resolver = if remote_dns && !dns_list.is_empty() {
            let servers = dns::parse_nameservers(&dns_list).map_err(err)?;
            Some(Arc::new(Resolver::new(servers, has6)))
        } else {
            None
        };

        Ok(WireGuard {
            info: OutboundInfo { name, addr: proxy_core::addr::join_host_port(&server, port), kind: "WireGuard", udp },
            p: Parsed {
                private_key,
                top,
                peers,
                local,
                mtu: if mtu <= 0 { 1408 } else { (mtu as usize).clamp(576, 65535) },
                keepalive,
                awg_lines,
                refresh_interval,
                congestion,
            },
            dial,
            resolver,
            live: Mutex::new(None),
            init_lock: tokio::sync::Mutex::new(()),
            init_err: Mutex::new(None),
        })
    }

    fn peer_list(&self) -> Vec<&PeerOpt> {
        if self.p.peers.is_empty() {
            vec![&self.p.top]
        } else {
            self.p.peers.iter().collect()
        }
    }

    async fn resolve_endpoints(&self) -> io::Result<Vec<SocketAddr>> {
        let mut out = Vec::new();
        for (i, p) in self.peer_list().into_iter().enumerate() {
            let ips = proxy_core::dialer::resolve(&p.server, &self.dial).await.map_err(|e| {
                let what = if self.p.peers.is_empty() { "resolve endpoint domain".to_string() } else { format!("resolve endpoint domain for peer {i}") };
                io::Error::new(e.kind(), format!("{what}: {e}"))
            })?;
            out.push(SocketAddr::new(ips[0], p.port));
        }
        Ok(out)
    }

    /// The checks wireguard-go / amneziawg-go apply in IpcSet.
    fn device_config(&self, endpoints: &[SocketAddr]) -> Result<DeviceConfig, String> {
        let key32 = |b: &[u8], what: &str| -> Result<[u8; 32], String> {
            <[u8; 32]>::try_from(b).map_err(|_| format!("setup wireguard: {what}: hex string does not fit the slice"))
        };
        let private_key = key32(&self.p.private_key, "failed to set private_key")?;
        let (awg, parse_reserved) = match &self.p.awg_lines {
            None => (None, true),
            Some((lines, v3)) => (awg::Awg::from_lines(lines, *v3).map_err(|e| format!("setup wireguard: {e}"))?, false),
        };
        let has4 = self.p.local.iter().any(|c| matches!(c.address(), smoltcp::wire::IpAddress::Ipv4(_)));
        let has6 = self.p.local.iter().any(|c| matches!(c.address(), smoltcp::wire::IpAddress::Ipv6(_)));
        let mut peers = Vec::new();
        for (i, p) in self.peer_list().into_iter().enumerate() {
            let public_key = key32(&p.public_key, "failed to get peer by public key")?;
            let psk = if p.psk.is_empty() { [0u8; 32] } else { key32(&p.psk, "failed to set preshared key")? };
            let mut allowed = Vec::new();
            if self.p.peers.is_empty() {
                if has4 {
                    allowed.push(Prefix::parse("0.0.0.0/0").unwrap());
                }
                if has6 {
                    allowed.push(Prefix::parse("::/0").unwrap());
                }
            } else {
                for a in &p.allowed {
                    allowed.push(Prefix::parse(a).map_err(|e| format!("setup wireguard: failed to set allowed ip: {e}"))?);
                }
            }
            let reserved = if !self.p.peers.is_empty() && p.reserved.len() == 3 {
                Some([p.reserved[0], p.reserved[1], p.reserved[2]])
            } else {
                None
            };
            peers.push(PeerConfig { endpoint: endpoints[i], public_key, psk, reserved, allowed });
        }
        let mut reserved = [0u8; 3];
        if self.p.top.reserved.len() == 3 {
            reserved.copy_from_slice(&self.p.top.reserved);
        }
        let congestion = match self.p.congestion.as_str() {
            "reno" => Congestion::Reno,
            _ => Congestion::Cubic,
        };
        let stack = StackConfig { addrs: self.p.local.clone(), congestion, ..Default::default() };
        Ok(DeviceConfig {
            private_key,
            connect: peers.len() < 2,
            peers,
            mtu: self.p.mtu,
            persistent_keepalive: self.p.keepalive.clamp(0, 65535) as u16,
            reserved,
            parse_reserved,
            awg,
            stack,
            dial: self.dial.clone(),
        })
    }

    async fn live(&self) -> io::Result<Arc<Live>> {
        let cur = self.live.lock().clone();
        if let Some(l) = cur {
            self.maybe_refresh(&l).await;
            return Ok(self.live.lock().clone().unwrap_or(l));
        }
        let _g = self.init_lock.lock().await;
        if let Some(l) = self.live.lock().clone() {
            return Ok(l);
        }
        if let Some(e) = self.init_err.lock().clone() {
            return Err(io::Error::new(io::ErrorKind::Other, e));
        }
        // resolution errors are retried on the next dial (not cached)
        let endpoints = self.resolve_endpoints().await?;
        let cfg = match self.device_config(&endpoints) {
            Ok(c) => c,
            Err(e) => {
                *self.init_err.lock() = Some(e.clone());
                return Err(io::Error::new(io::ErrorKind::Other, e));
            }
        };
        let dev = Device::new(cfg).await?;
        let l = Arc::new(Live { dev: Arc::new(dev), endpoints, resolved_at: Instant::now() });
        *self.live.lock() = Some(l.clone());
        Ok(l)
    }

    /// `refresh-server-ip-interval`: re-resolve the endpoints now and then.
    async fn maybe_refresh(&self, l: &Arc<Live>) {
        if self.p.refresh_interval <= 0 || l.resolved_at.elapsed() <= Duration::from_secs(self.p.refresh_interval as u64) {
            return;
        }
        let Ok(_g) = self.init_lock.try_lock() else { return };
        let Ok(eps) = self.resolve_endpoints().await else { return };
        if eps != l.endpoints {
            for (i, ep) in eps.iter().enumerate() {
                l.dev.set_endpoint(i, *ep).await;
            }
        }
        *self.live.lock() = Some(Arc::new(Live { dev: l.dev.clone(), endpoints: eps, resolved_at: Instant::now() }));
    }

    async fn resolve_host(&self, l: &Live, host: &str) -> io::Result<Vec<IpAddr>> {
        match &self.resolver {
            Some(r) => r.resolve(host, self.dial.ip_version, &StackDns(l.dev.stack.clone())).await,
            None => proxy_core::dialer::resolve(host, &self.dial).await,
        }
    }

    async fn connect(&self, l: &Live, sa: SocketAddr) -> io::Result<BoxStream> {
        let ip = unmap(sa.ip());
        if !l.dev.stack.has_family(ip.is_ipv6()) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("connect {sa}: no local {} address", if ip.is_ipv6() { "IPv6" } else { "IPv4" }),
            ));
        }
        l.dev.wait_session(ip, Duration::from_secs(120)).await?;
        let s = l.dev.stack.connect_tcp(SocketAddr::new(ip, sa.port())).await?;
        Ok(Box::new(s))
    }
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// mihomo's genIpcConf device lines for `amnezia-wg-option`; returns the
/// lines and whether the v3 device is used.
fn awg_ipc_lines(a: &Opts<'_>) -> OptResult<(Vec<(String, String)>, bool)> {
    let version = a.int_or("version", 0)?;
    let mut lines = Vec::new();
    for k in ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4"] {
        let v = a.int_or(k, 0)?;
        if v != 0 {
            lines.push((k.to_string(), v.to_string()));
        }
    }
    for k in ["h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5", "j1", "j2", "j3"] {
        let v = a.string(k)?;
        if !v.is_empty() {
            lines.push((k.to_string(), v));
        }
    }
    let itime = a.int_or("itime", 0)?;
    if itime != 0 {
        lines.push(("itime".into(), itime.to_string()));
    }
    let hpk = a.string("header-protection-key")?;
    if !hpk.is_empty() {
        let b = go_b64(&hpk).map_err(|e| err(format!("decode header protection key: {e}")))?;
        lines.push(("header_protection_key".into(), hex::encode(b)));
    }
    for (yaml, key) in [
        ("content-padding-addition", "content_padding_addition"),
        ("rekey-after-time", "rekey_after_time"),
        ("rekey-timeout", "rekey_timeout"),
        ("reject-after-time", "reject_after_time"),
        ("keepalive-timeout", "keepalive_timeout"),
        ("max-handshake-attempts", "max_handshake_attempts"),
    ] {
        let v = a.string(yaml)?;
        if !v.is_empty() {
            lines.push((key.to_string(), v));
        }
    }
    if a.flag("random-trailers")? {
        lines.push(("random_trailers".into(), "1".into()));
    }
    if a.flag("disable-cookies")? {
        lines.push(("disable_cookies".into(), "1".into()));
    }
    Ok((lines, version == 3))
}

/// DNS through a userspace stack.
pub struct StackDns(pub Arc<Stack>);

#[async_trait]
impl DnsTransport for StackDns {
    async fn udp_exchange(&self, server: SocketAddr, query: &[u8], timeout: Duration) -> io::Result<Vec<u8>> {
        let s = self.0.udp()?;
        let deadline = tokio::time::Instant::now() + timeout;
        let mut buf = vec![0u8; 4096];
        let mut wait = Duration::from_millis(1000);
        loop {
            s.send_to(query, server).await?;
            let until = (tokio::time::Instant::now() + wait).min(deadline);
            loop {
                match tokio::time::timeout_at(until, s.recv_from(&mut buf)).await {
                    Ok(Ok((n, from))) => {
                        if unmap(from.ip()) == unmap(server.ip()) && from.port() == server.port() && n >= 2 && buf[..2] == query[..2] {
                            return Ok(buf[..n].to_vec());
                        }
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_) => break,
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "dns query timeout"));
            }
            wait *= 2;
        }
    }

    async fn tcp_connect(&self, server: SocketAddr) -> io::Result<BoxStream> {
        Ok(Box::new(self.0.connect_tcp(server).await?))
    }
}

#[async_trait]
impl Outbound for WireGuard {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        let l = self.live().await?;
        let targets: Vec<SocketAddr> = match dst {
            Address::Ip(sa) => vec![*sa],
            Address::Domain(h, p) => self.resolve_host(&l, h).await?.into_iter().map(|ip| SocketAddr::new(ip, *p)).collect(),
        };
        let mut last = None;
        for sa in targets {
            match self.connect(&l, sa).await {
                Ok(s) => return Ok(s),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address")))
    }

    async fn dial_udp(&self, dst: &Address) -> io::Result<BoxDatagram> {
        let l = self.live().await?;
        // mihomo ResolveUDP: the first destination must resolve
        if let Address::Domain(h, _) = dst {
            if !h.is_empty() {
                self.resolve_host(&l, h).await.map_err(|e| io::Error::new(e.kind(), format!("can't resolve ip: {e}")))?;
            }
        }
        let sock = l.dev.stack.udp()?;
        Ok(Box::new(TunnelDatagram {
            sock,
            stack: l.dev.stack.clone(),
            route: Some(l.dev.clone()),
            cache: Mutex::new(Vec::new()),
            dial: self.dial.clone(),
            dns: self.resolver.clone(),
        }))
    }
}

impl Drop for WireGuard {
    fn drop(&mut self) {
        if let Some(l) = self.live.lock().take() {
            l.dev.shutdown();
        }
    }
}

/// UDP through a tunnel's stack, with `net.PacketConn` semantics.
pub struct TunnelDatagram {
    pub sock: crate::netstack::UdpSocket,
    pub stack: Arc<Stack>,
    route: Option<Arc<Device>>,
    pub cache: Mutex<Vec<(String, IpAddr)>>,
    pub dial: DialOpts,
    pub dns: Option<Arc<Resolver>>,
}

impl TunnelDatagram {
    pub fn new(sock: crate::netstack::UdpSocket, stack: Arc<Stack>, dial: DialOpts, dns: Option<Arc<Resolver>>) -> TunnelDatagram {
        TunnelDatagram { sock, stack, route: None, cache: Mutex::new(Vec::new()), dial, dns }
    }
}

#[async_trait]
impl Datagram for TunnelDatagram {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        let sa = match dst {
            Address::Ip(sa) => *sa,
            Address::Domain(h, p) => {
                let cached = self.cache.lock().iter().find(|(n, _)| n == h).map(|e| e.1);
                let ip = match cached {
                    Some(ip) => ip,
                    None => {
                        let ips = match &self.dns {
                            Some(r) => r.resolve(h, self.dial.ip_version, &StackDns(self.stack.clone())).await?,
                            None => proxy_core::dialer::resolve(h, &self.dial).await?,
                        };
                        let ip = ips[0];
                        self.cache.lock().push((h.clone(), ip));
                        ip
                    }
                };
                SocketAddr::new(ip, *p)
            }
        };
        let ip = unmap(sa.ip());
        if let Some(dev) = &self.route {
            if !dev.route_ok(&ip) {
                // wireguard-go drops packets no peer allows
                return Ok(buf.len());
            }
        }
        self.sock.send_to(buf, SocketAddr::new(ip, sa.port())).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let (n, from) = self.sock.recv_from(buf).await?;
        Ok((n, Address::Ip(SocketAddr::new(unmap(from.ip()), from.port()))))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::from([0, 0, 0, 0]), self.sock.local_port()))
    }
}
