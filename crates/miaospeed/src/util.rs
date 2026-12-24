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
    let addr: SocketAddr = if host.is_empty() {
        SocketAddr::new(IpAddr::from([0u8; 4]), port)
    } else if let Ok(ip) = host.parse::<IpAddr>() {
        SocketAddr::new(ip, port)
    } else {
        match tokio::net::lookup_host((host.as_str(), port)).await {
            Ok(it) => {
                let mut v: Vec<SocketAddr> = it.collect();
                v.sort_by_key(|a| !a.is_ipv4());
                match v.first() {
                    Some(a) => *a,
                    None => return Err(format!("listen tcp: lookup {host}: no such host")),
                }
            }
            Err(_) => return Err(format!("listen tcp: lookup {host}: no such host")),
        }
    };
    // Go listens on a wildcard address (":port", "0.0.0.0", "::") with one
    // dual-stack IPv6 socket when the kernel supports IPv6, and with an IPv4
    // socket otherwise (ipv6.disable=1, no IPv6 module). An explicit "[::]"
    // stays IPv6 and fails there, as in Go.
    if addr.ip().is_unspecified() {
        let v6 = SocketAddr::new(IpAddr::from([0u16; 8]), port);
        match bind_tcp(v6, true) {
            Ok(l) => return Ok(l),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse || e.kind() == io::ErrorKind::PermissionDenied => {
                return Err(go_listen_err("tcp", binder, &e))
            }
            Err(e) if addr.is_ipv6() => return Err(go_listen_err("tcp", binder, &e)),
            Err(_) => {}
        }
        let v4 = SocketAddr::new(IpAddr::from([0u8; 4]), port);
        return bind_tcp(v4, false).map_err(|e| go_listen_err("tcp", binder, &e));
    }
    bind_tcp(addr, false).map_err(|e| go_listen_err("tcp", binder, &e))
}

fn bind_tcp(addr: SocketAddr, dual: bool) -> io::Result<tokio::net::TcpListener> {
    let sock = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    if dual {
        sock.set_only_v6(false)?;
    }
    let _ = sock.set_reuse_address(true);
    sock.bind(&addr.into())?;
    sock.listen(4096)?;
    sock.set_nonblocking(true)?;
    let std: std::net::TcpListener = sock.into();
    tokio::net::TcpListener::from_std(std)
}

/// The Go runtime raises the soft RLIMIT_NOFILE to the hard limit at start-up
/// (os package, Go 1.19+); a tester with many nodes in flight needs it.
pub fn raise_nofile_limit() {
    #[cfg(unix)]
    unsafe {
        let mut lim: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 && lim.rlim_cur < lim.rlim_max {
            let mut want = lim;
            want.rlim_cur = lim.rlim_max;
            #[cfg(target_os = "macos")]
            {
                // the kernel refuses more than OPEN_MAX here, as Go accounts for
                want.rlim_cur = want.rlim_cur.min(10240);
            }
            libc::setrlimit(libc::RLIMIT_NOFILE, &want);
        }
    }
}

#[cfg(test)]
mod listen_tests {
    use super::*;

    /// ":port" must work on hosts without IPv6 (falls back to IPv4) and accept
    /// IPv4 clients on dual-stack hosts.
    #[tokio::test]
    async fn wildcard_listen_accepts_ipv4() {
        for b in [":0", "0.0.0.0:0"] {
            let l = listen_tcp(b).await.unwrap_or_else(|e| panic!("{b}: {e}"));
            let port = l.local_addr().unwrap().port();
            let c = tokio::net::TcpStream::connect(("127.0.0.1", port));
            let (a, c) = tokio::join!(l.accept(), c);
            a.unwrap();
            c.unwrap();
        }
    }

    #[test]
    fn nofile_raised_to_hard_limit() {
        raise_nofile_limit();
        unsafe {
            let mut lim: libc::rlimit = std::mem::zeroed();
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim), 0);
            assert_eq!(lim.rlim_cur, lim.rlim_max);
        }
    }
}
