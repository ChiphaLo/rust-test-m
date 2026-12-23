//! Small helpers that reproduce Go error / address texts.

use std::io;
use std::net::{IpAddr, SocketAddr};

/// net.Addr.String() for a TCP peer (v4-mapped shown as plain IPv4).
pub fn go_addr(a: &SocketAddr) -> String {
    match a.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => format!("{}:{}", v4, a.port()),
            None => format!("[{}]:{}", v6, a.port()),
        },
        IpAddr::V4(v4) => format!("{}:{}", v4, a.port()),
    }
}

pub fn errno_text(e: &io::Error) -> String {
    match e.raw_os_error() {
        Some(libc::EADDRINUSE) => "address already in use".into(),
        Some(libc::EACCES) => "permission denied".into(),
        Some(libc::EADDRNOTAVAIL) => "cannot assign requested address".into(),
        Some(libc::ENOENT) => "no such file or directory".into(),
        Some(libc::EPERM) => "operation not permitted".into(),
        Some(libc::ECONNREFUSED) => "connection refused".into(),
        Some(libc::ENOTDIR) => "not a directory".into(),
        _ => {
            let s = e.to_string();
            match s.find(" (os error") {
                Some(i) => {
                    let mut t = s[..i].to_string();
                    if let Some(c) = t.get(0..1) {
                        let lower = c.to_lowercase();
                        t.replace_range(0..1, &lower);
                    }
                    t
                }
                None => s,
            }
        }
    }
}

pub fn go_listen_err(net: &str, addr: &str, e: &io::Error) -> String {
    format!("listen {net} {addr}: bind: {}", errno_text(e))
}

pub fn go_remove_err(path: &str, e: &io::Error) -> String {
    format!("remove {path}: {}", errno_text(e))
}

/// net.Listen("tcp", binder)
pub async fn listen_tcp(binder: &str) -> Result<tokio::net::TcpListener, String> {
    let (host, port) = match binder.rfind(':') {
        Some(i) => (binder[..i].trim_start_matches('[').trim_end_matches(']').to_string(), &binder[i + 1..]),
        None => return Err(format!("listen tcp: address {binder}: missing port in address")),
    };
    let port: u16 = match port.parse() {
        Ok(p) => p,
        Err(_) => return Err(format!("listen tcp: lookup tcp/{port}: unknown port")),
    };
    let addrs: Vec<SocketAddr> = if host.is_empty() {
        vec![SocketAddr::new(IpAddr::from([0u16; 8]), port)]
    } else if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        match tokio::net::lookup_host((host.as_str(), port)).await {
            Ok(it) => {
                let mut v: Vec<SocketAddr> = it.collect();
                v.sort_by_key(|a| !a.is_ipv4());
                v.truncate(1);
                v
            }
            Err(_) => return Err(format!("listen tcp: lookup {host}: no such host")),
        }
    };
    let addr = addrs[0];
    let sock = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::STREAM, Some(socket2::Protocol::TCP)).map_err(|e| go_listen_err("tcp", binder, &e))?;
    if addr.is_ipv6() && host.is_empty() {
        let _ = sock.set_only_v6(false);
    }
    let _ = sock.set_reuse_address(true);
    sock.bind(&addr.into()).map_err(|e| go_listen_err("tcp", binder, &e))?;
    sock.listen(4096).map_err(|e| go_listen_err("tcp", binder, &e))?;
    sock.set_nonblocking(true).map_err(|e| go_listen_err("tcp", binder, &e))?;
    let std: std::net::TcpListener = sock.into();
    tokio::net::TcpListener::from_std(std).map_err(|e| go_listen_err("tcp", binder, &e))
}
