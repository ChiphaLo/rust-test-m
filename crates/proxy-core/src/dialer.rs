//! Outbound socket creation with mihomo `component/dialer` behaviour:
//! system DNS, IPv6 disabled unless `-ipv6` is given (mihomo's
//! `resolver.DisableIPv6 = true` default), happy-eyeballs between families,
//! `interface-name` / global `-interface` binding, `routing-mark`, `tfo`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::RwLock;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::addr::Address;
use crate::opts::{OptResult, Opts};

static IPV6_ENABLED: AtomicBool = AtomicBool::new(false);
static DEFAULT_INTERFACE: RwLock<String> = RwLock::new(String::new());

/// Mirrors `resolver.DisableIPv6 = !enable`.
pub fn set_ipv6_enabled(enable: bool) {
    IPV6_ENABLED.store(enable, Ordering::Relaxed);
}
pub fn ipv6_enabled() -> bool {
    IPV6_ENABLED.load(Ordering::Relaxed)
}
/// Mirrors `mihomoDialer.DefaultInterface.Store(name)`.
pub fn set_default_interface(name: &str) {
    *DEFAULT_INTERFACE.write() = name.to_string();
}
pub fn default_interface() -> String {
    DEFAULT_INTERFACE.read().clone()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IpVersion {
    #[default]
    Dual,
    Ipv4,
    Ipv6,
    Ipv4Prefer,
    Ipv6Prefer,
}

impl IpVersion {
    pub fn parse(s: &str) -> IpVersion {
        match s.to_ascii_lowercase().as_str() {
            "ipv4" => IpVersion::Ipv4,
            "ipv6" => IpVersion::Ipv6,
            "ipv4-prefer" => IpVersion::Ipv4Prefer,
            "ipv6-prefer" => IpVersion::Ipv6Prefer,
            _ => IpVersion::Dual,
        }
    }
}

/// The `BasicOption` fields shared by every mihomo outbound.
#[derive(Clone, Debug, Default)]
pub struct DialOpts {
    pub interface: String,
    pub routing_mark: u32,
    pub ip_version: IpVersion,
    pub tfo: bool,
    pub mptcp: bool,
    /// `dialer-proxy`: mihomo dials through the named proxy of its tunnel.
    /// miaospeed parses each node alone, with no tunnel, so every dial fails.
    pub dialer_proxy: String,
}

impl DialOpts {
    pub fn from_opts(o: &Opts<'_>) -> OptResult<DialOpts> {
        Ok(DialOpts {
            interface: o.string("interface-name")?,
            routing_mark: o.int_or("routing-mark", 0)? as u32,
            ip_version: IpVersion::parse(&o.string("ip-version")?),
            tfo: o.flag("tfo")?,
            mptcp: o.flag("mptcp")?,
            dialer_proxy: o.string("dialer-proxy")?,
        })
    }

    /// proxydialer.byNameProxyDialer with `TunnelForAPI == nil`.
    pub fn check_dialer_proxy(&self) -> io::Result<()> {
        if self.dialer_proxy.is_empty() {
            Ok(())
        } else {
            Err(io::Error::new(io::ErrorKind::Other, "tunnel is invalid, must be proxydialer.Tunnel, but got: <nil>"))
        }
    }

    fn iface(&self) -> String {
        if !self.interface.is_empty() {
            self.interface.clone()
        } else {
            default_interface()
        }
    }
}

/// Resolve a host to a list of addresses ordered for dialing.
pub async fn resolve(host: &str, opts: &DialOpts) -> io::Result<Vec<IpAddr>> {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = h.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let found: Vec<IpAddr> = tokio::net::lookup_host((h, 0)).await?.map(|sa| sa.ip()).collect();
    let mut v4: Vec<IpAddr> = Vec::new();
    let mut v6: Vec<IpAddr> = Vec::new();
    for ip in found {
        let ip = match ip {
            IpAddr::V6(v6a) => match v6a.to_ipv4_mapped() {
                Some(m) => IpAddr::V4(m),
                None => IpAddr::V6(v6a),
            },
            other => other,
        };
        let list = if ip.is_ipv4() { &mut v4 } else { &mut v6 };
        if !list.contains(&ip) {
            list.push(ip);
        }
    }
    if !ipv6_enabled() {
        v6.clear();
    }
    let out: Vec<IpAddr> = match opts.ip_version {
        IpVersion::Ipv4 => v4,
        IpVersion::Ipv6 => v6,
        IpVersion::Ipv6Prefer => v6.into_iter().chain(v4).collect(),
        _ => v4.into_iter().chain(v6).collect(),
    };
    if out.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("couldn't find ip for {h}")));
    }
    Ok(out)
}

fn bind_socket(fd: &socket2::SockRef<'_>, opts: &DialOpts, ip: IpAddr) -> io::Result<()> {
    let iface = opts.iface();
    if !iface.is_empty() {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if let Err(e) = fd.bind_device(Some(iface.as_bytes())) {
                // Without CAP_NET_RAW bind_device fails; fall back to the
                // interface's address like miaospeed's own dialer.
                if let Some(local) = interface_addr(&iface, ip.is_ipv4()) {
                    fd.bind(&SocketAddr::new(local, 0).into())?;
                } else {
                    return Err(e);
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            if let Some(local) = interface_addr(&iface, ip.is_ipv4()) {
                fd.bind(&SocketAddr::new(local, 0).into())?;
            }
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if opts.routing_mark != 0 {
        fd.set_mark(opts.routing_mark)?;
    }
    let _ = ip;
    Ok(())
}

/// The first address of an interface for the given family.
pub fn interface_addr(name: &str, v4: bool) -> Option<IpAddr> {
    #[cfg(unix)]
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return None;
        }
        let mut cur = ifap;
        let mut found = None;
        while !cur.is_null() {
            let ifa = &*cur;
            cur = ifa.ifa_next;
            if ifa.ifa_addr.is_null() {
                continue;
            }
            let n = std::ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy();
            if n != name {
                continue;
            }
            let fam = (*ifa.ifa_addr).sa_family as i32;
            if v4 && fam == libc::AF_INET {
                let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                found = Some(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr))));
                break;
            }
            if !v4 && fam == libc::AF_INET6 {
                let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                found = Some(IpAddr::V6(std::net::Ipv6Addr::from(sa.sin6_addr.s6_addr)));
                break;
            }
        }
        libc::freeifaddrs(ifap);
        found
    }
    #[cfg(not(unix))]
    {
        let _ = (name, v4);
        None
    }
}

/// Go's default TCP keep-alive (net.Dialer / net.ListenConfig since Go 1.23):
/// idle 15 s, probe interval 15 s, 9 probes.
pub fn set_go_keepalive(s: &socket2::SockRef<'_>) {
    let ka = socket2::TcpKeepalive::new().with_time(std::time::Duration::from_secs(15));
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "freebsd"))]
    let ka = ka.with_interval(std::time::Duration::from_secs(15)).with_retries(9);
    let _ = s.set_tcp_keepalive(&ka);
}

async fn connect_one(ip: IpAddr, port: u16, opts: &DialOpts) -> io::Result<TcpStream> {
    opts.check_dialer_proxy()?;
    let sock = if ip.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    {
        let sref = socket2::SockRef::from(&sock);
        bind_socket(&sref, opts, ip)?;
        let _ = sref.set_nodelay(true);
        set_go_keepalive(&sref);
        #[cfg(target_os = "linux")]
        if opts.tfo {
            unsafe {
                let one: libc::c_int = 1;
                libc::setsockopt(
                    std::os::fd::AsRawFd::as_raw_fd(&sock),
                    libc::IPPROTO_TCP,
                    libc::TCP_FASTOPEN_CONNECT,
                    &one as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }
    sock.connect(SocketAddr::new(ip, port)).await
}

/// Dial a TCP connection to `host:port` (the proxy server).
pub async fn connect_tcp(host: &str, port: u16, opts: &DialOpts) -> io::Result<TcpStream> {
    opts.check_dialer_proxy()?;
    let ips = resolve(host, opts).await?;
    if ips.len() == 1 {
        return connect_one(ips[0], port, opts).await;
    }
    // happy eyeballs: start the next attempt every 300ms until one succeeds
    let mut last_err = None;
    let mut pending = futures::stream::FuturesUnordered::new();
    let mut iter = ips.into_iter();
    use futures::StreamExt;
    loop {
        if let Some(ip) = iter.next() {
            let o = opts.clone();
            pending.push(Box::pin(async move { connect_one(ip, port, &o).await }));
        }
        if pending.is_empty() {
            break;
        }
        tokio::select! {
            r = pending.next() => match r {
                Some(Ok(s)) => return Ok(s),
                Some(Err(e)) => { last_err = Some(e); if iter.len() == 0 && pending.is_empty() { break; } }
                None => break,
            },
            _ = tokio::time::sleep(Duration::from_millis(300)), if iter.len() > 0 => {}
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::Other, "all addresses failed")))
}

pub async fn connect_addr(addr: &Address, opts: &DialOpts) -> io::Result<TcpStream> {
    match addr {
        Address::Ip(sa) => connect_one(sa.ip(), sa.port(), opts).await,
        Address::Domain(h, p) => connect_tcp(h, *p, opts).await,
    }
}

/// Bind an unconnected UDP socket suitable for talking to `peer`'s family.
pub async fn bind_udp_for(peer: IpAddr, opts: &DialOpts) -> io::Result<UdpSocket> {
    opts.check_dialer_proxy()?;
    let domain = if peer.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 };
    let s = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    {
        let sref = socket2::SockRef::from(&s);
        bind_socket(&sref, opts, peer)?;
    }
    let local: SocketAddr = if peer.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    if s.local_addr().ok().and_then(|a| a.as_socket()).map(|a| a.port() == 0).unwrap_or(true) {
        let _ = s.bind(&local.into());
    }
    s.set_nonblocking(true)?;
    let _ = s.set_recv_buffer_size(4 << 20);
    let _ = s.set_send_buffer_size(4 << 20);
    UdpSocket::from_std(s.into())
}

/// Resolve the server and bind a UDP socket for it; returns the socket and
/// the resolved server address.
pub async fn udp_for_server(host: &str, port: u16, opts: &DialOpts) -> io::Result<(UdpSocket, SocketAddr)> {
    opts.check_dialer_proxy()?;
    let ips = resolve(host, opts).await?;
    let ip = ips[0];
    let sock = bind_udp_for(ip, opts).await?;
    Ok((sock, SocketAddr::new(ip, port)))
}

/// Resolve a destination for UDP (mihomo `ResolveUDP`).
pub async fn resolve_udp(addr: &Address, opts: &DialOpts) -> io::Result<SocketAddr> {
    match addr {
        Address::Ip(sa) => Ok(*sa),
        Address::Domain(h, p) => Ok(SocketAddr::new(resolve(h, opts).await?[0], *p)),
    }
}
