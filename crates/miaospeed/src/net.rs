//! utils/dialer.go: plain system dialing honouring `-interface`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::vendors::Network;

fn iface_ip(v4: bool) -> io::Result<Option<IpAddr>> {
    let name = proxy_core::dialer::default_interface();
    if name.is_empty() {
        return Ok(None);
    }
    match proxy_core::dialer::interface_addr(&name, v4) {
        Some(ip) => Ok(Some(ip)),
        None => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("network interface {:?} has no {} address", name, if v4 { "ipv4" } else { "ipv6" }),
        )),
    }
}

/// Resolve like Go's resolver (all records, v4 first) filtered by network.
pub async fn lookup(host: &str, network: Network) -> io::Result<Vec<IpAddr>> {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    let ips: Vec<IpAddr> = if let Ok(ip) = h.parse::<IpAddr>() {
        vec![ip]
    } else {
        tokio::net::lookup_host((h, 0)).await?.map(|s| s.ip()).collect()
    };
    let mut v: Vec<IpAddr> = Vec::new();
    for ip in ips {
        let ip = match ip {
            IpAddr::V6(x) => x.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(x)),
            o => o,
        };
        if network == Network::Tcp6 && ip.is_ipv4() {
            continue;
        }
        if !v.contains(&ip) {
            v.push(ip);
        }
    }
    if v.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("lookup {h}: no such host")));
    }
    Ok(v)
}

async fn connect_ip(ip: IpAddr, port: u16) -> io::Result<TcpStream> {
    let s = if ip.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    if let Some(local) = iface_ip(ip.is_ipv4())? {
        s.bind(SocketAddr::new(local, 0))?;
    }
    let st = s.connect(SocketAddr::new(ip, port)).await?;
    let _ = st.set_nodelay(true);
    Ok(st)
}

/// `utils.DialContext(network, host:port)`.
pub async fn dial(host: &str, port: u16, network: Network) -> io::Result<TcpStream> {
    let ips = lookup(host, network).await?;
    let mut last = None;
    // Go dials primaries then fallbacks with a 300ms head start
    let (v4, v6): (Vec<IpAddr>, Vec<IpAddr>) = ips.iter().partition(|i| i.is_ipv4());
    let primary = if ips[0].is_ipv4() { v4.clone() } else { v6.clone() };
    let fallback = if ips[0].is_ipv4() { v6 } else { v4 };
    let try_list = |list: Vec<IpAddr>| async move {
        let mut last = None;
        for ip in list {
            match connect_ip(ip, port).await {
                Ok(s) => return Ok(s),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::Other, "no address")))
    };
    if fallback.is_empty() {
        return try_list(primary).await;
    }
    let p = try_list(primary);
    tokio::pin!(p);
    tokio::select! {
        r = &mut p => match r { Ok(s) => return Ok(s), Err(e) => last = Some(e) },
        _ = tokio::time::sleep(Duration::from_millis(300)) => {}
    }
    if last.is_some() {
        return try_list(fallback).await;
    }
    let f = try_list(fallback);
    tokio::pin!(f);
    tokio::select! {
        r = &mut p => match r { Ok(s) => Ok(s), Err(_) => f.await },
        r = &mut f => match r { Ok(s) => Ok(s), Err(_) => p.await },
    }
}

pub async fn dial_addr(addr: &str, network: Network) -> io::Result<TcpStream> {
    let (h, p) = proxy_core::addr::split_host_port(addr)?;
    dial(&h, p, network).await
}

pub async fn udp_bind(v4: bool) -> io::Result<UdpSocket> {
    let local: SocketAddr = match iface_ip(v4)? {
        Some(ip) => SocketAddr::new(ip, 0),
        None => if v4 { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() },
    };
    UdpSocket::bind(local).await
}
