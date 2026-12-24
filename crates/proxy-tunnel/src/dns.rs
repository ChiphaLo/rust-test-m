//! A small DNS client used for `remote-dns-resolve` / `dns`: lookups go to
//! the given nameservers through the tunnel (mihomo builds a resolver whose
//! nameservers have the outbound as their ProxyAdapter).
//!
//! Server syntax follows mihomo's `parseNameServer`: `1.1.1.1`,
//! `1.1.1.1:5353`, `udp://`, `tcp://`, `tls://` (853), `https://` /
//! `http://` (DNS over HTTPS, RFC 8484 POST over HTTP/1.1), `system`, and
//! the schemes that parse but are not reachable through a tunnel here
//! (`quic`, `dhcp`, `rcode`, `ts`, `et`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use async_trait::async_trait;
use proxy_core::BoxStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// How the resolver reaches its nameservers.
#[async_trait]
pub trait DnsTransport: Send + Sync {
    /// Sends `query` over UDP to `server` and returns the first reply.
    async fn udp_exchange(&self, server: SocketAddr, query: &[u8], timeout: Duration) -> io::Result<Vec<u8>>;
    /// Opens a TCP stream to `server`.
    async fn tcp_connect(&self, server: SocketAddr) -> io::Result<BoxStream>;
}

#[derive(Clone, Debug)]
pub enum NameServer {
    Udp(String, u16),
    Tcp(String, u16),
    Tls(String, u16),
    Https { host: String, port: u16, path: String, tls: bool },
    System,
    Unsupported(String),
}

fn host_with_default_port(host: &str, def: u16) -> Result<(String, u16), String> {
    match proxy_core::addr::split_host_port(host) {
        Ok((h, p)) => Ok((h, p)),
        Err(_) => {
            if host.contains(']') && !host.ends_with(']') {
                return Err(format!("address {host}: invalid port"));
            }
            let h = host.trim_start_matches('[').trim_end_matches(']');
            if h.contains(':') && !host.starts_with('[') {
                return Err(format!("address {host}: too many colons in address"));
            }
            Ok((h.to_string(), def))
        }
    }
}

/// mihomo `parseNameServer` (with `parsePureDNSServer`).
pub fn parse_nameservers(servers: &[String]) -> Result<Vec<NameServer>, String> {
    let mut out = Vec::new();
    for (idx, raw) in servers.iter().enumerate() {
        let s = if raw == "system" {
            "system://".to_string()
        } else if let Ok(ip) = raw.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(_) => format!("udp://{raw}"),
                IpAddr::V6(_) => format!("udp://[{raw}]"),
            }
        } else if raw.contains("://") {
            raw.clone()
        } else {
            format!("udp://{raw}")
        };
        let (scheme, rest) = s.split_once("://").ok_or_else(|| format!("DNS NameServer[{idx}] format error: missing scheme"))?;
        let rest = rest.split('#').next().unwrap_or("");
        let (hostport, path) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].to_string()),
            None => (rest, String::new()),
        };
        let hostport = hostport.rsplit('@').next().unwrap_or("");
        let fmt_err = |e: String| format!("DNS NameServer[{idx}] format error: {e}");
        let ns = match scheme.to_ascii_lowercase().as_str() {
            "udp" => {
                let (h, p) = host_with_default_port(hostport, 53).map_err(fmt_err)?;
                NameServer::Udp(h, p)
            }
            "tcp" => {
                let (h, p) = host_with_default_port(hostport, 53).map_err(fmt_err)?;
                NameServer::Tcp(h, p)
            }
            "tls" => {
                let (h, p) = host_with_default_port(hostport, 853).map_err(fmt_err)?;
                NameServer::Tls(h, p)
            }
            "https" | "http" => {
                let tls = scheme.eq_ignore_ascii_case("https");
                let (h, p) = host_with_default_port(hostport, if tls { 443 } else { 80 }).map_err(fmt_err)?;
                NameServer::Https { host: h, port: p, path: if path.is_empty() { "/".into() } else { path }, tls }
            }
            "system" => NameServer::System,
            "quic" => {
                host_with_default_port(hostport, 853).map_err(fmt_err)?;
                NameServer::Unsupported(s.clone())
            }
            "ts" | "tailscale" | "et" | "easytier" => {
                if hostport.is_empty() {
                    return Err(fmt_err("missing proxy name".into()));
                }
                NameServer::Unsupported(s.clone())
            }
            "dhcp" => NameServer::Unsupported(s.clone()),
            "rcode" => match hostport {
                "success" | "format_error" | "server_failure" | "name_error" | "not_implemented" | "refused" => NameServer::Unsupported(s.clone()),
                other => return Err(fmt_err(format!("unsupported RCode type: {other}"))),
            },
            other => return Err(format!("DNS NameServer[{idx}] unsupport scheme: {other}")),
        };
        out.push(ns);
    }
    Ok(out)
}

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;

pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(32 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD, 1 question
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let l = &label.as_bytes()[..label.len().min(63)];
        q.push(l.len() as u8);
        q.extend_from_slice(l);
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

fn skip_name(m: &[u8], mut p: usize) -> Option<usize> {
    loop {
        let l = *m.get(p)? as usize;
        if l & 0xc0 == 0xc0 {
            return Some(p + 2);
        }
        if l == 0 {
            return Some(p + 1);
        }
        p += 1 + l;
    }
}

/// Addresses in the answer section of a reply to query `id`.
pub fn parse_reply(m: &[u8], id: u16) -> Result<Vec<IpAddr>, String> {
    if m.len() < 12 || u16::from_be_bytes([m[0], m[1]]) != id {
        return Err("bad dns reply".into());
    }
    let rcode = m[3] & 0x0f;
    if rcode != 0 {
        return Err(format!("dns rcode {rcode}"));
    }
    let qd = u16::from_be_bytes([m[4], m[5]]) as usize;
    let an = u16::from_be_bytes([m[6], m[7]]) as usize;
    let mut p = 12;
    for _ in 0..qd {
        p = skip_name(m, p).ok_or("bad dns reply")? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        p = skip_name(m, p).ok_or("bad dns reply")?;
        if p + 10 > m.len() {
            break;
        }
        let ty = u16::from_be_bytes([m[p], m[p + 1]]);
        let len = u16::from_be_bytes([m[p + 8], m[p + 9]]) as usize;
        p += 10;
        if p + len > m.len() {
            break;
        }
        match (ty, len) {
            (TYPE_A, 4) => out.push(IpAddr::V4(Ipv4Addr::new(m[p], m[p + 1], m[p + 2], m[p + 3]))),
            (TYPE_AAAA, 16) => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&m[p..p + 16]);
                out.push(IpAddr::V6(Ipv6Addr::from(b)));
            }
            _ => {}
        }
        p += len;
    }
    Ok(out)
}

pub struct Resolver {
    servers: Vec<NameServer>,
    pub ipv6: bool,
    timeout: Duration,
}

impl Resolver {
    pub fn new(servers: Vec<NameServer>, ipv6: bool) -> Resolver {
        Resolver { servers, ipv6, timeout: Duration::from_secs(5) }
    }

    async fn server_addr(host: &str, port: u16) -> io::Result<SocketAddr> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, port));
        }
        let ips = proxy_core::dialer::resolve(host, &proxy_core::DialOpts::default()).await?;
        Ok(SocketAddr::new(ips[0], port))
    }

    async fn exchange_one(&self, ns: &NameServer, t: &dyn DnsTransport, q: &[u8]) -> io::Result<Vec<u8>> {
        match ns {
            NameServer::Udp(h, p) => t.udp_exchange(Self::server_addr(h, *p).await?, q, self.timeout).await,
            NameServer::Tcp(h, p) => {
                let s = t.tcp_connect(Self::server_addr(h, *p).await?).await?;
                tcp_exchange(s, q).await
            }
            NameServer::Tls(h, p) => {
                let s = t.tcp_connect(Self::server_addr(h, *p).await?).await?;
                let tls = proxy_core::tls::TlsOptions { server_name: h.clone(), ..Default::default() }.build().map_err(io::Error::from)?;
                let s = tls.connect(h, s).await?;
                tcp_exchange(Box::new(s), q).await
            }
            NameServer::Https { host, port, path, tls } => {
                let s = t.tcp_connect(Self::server_addr(host, *port).await?).await?;
                let s: BoxStream = if *tls {
                    let mut o = proxy_core::tls::TlsOptions { server_name: host.clone(), ..Default::default() };
                    o.alpn = vec!["http/1.1".into()];
                    let c = o.build().map_err(io::Error::from)?;
                    Box::new(c.connect(host, s).await?)
                } else {
                    s
                };
                doh_exchange(s, host, *port, path, q).await
            }
            NameServer::System => Err(io::Error::new(io::ErrorKind::Unsupported, "system dns")),
            NameServer::Unsupported(s) => Err(io::Error::new(io::ErrorKind::Unsupported, format!("dns server {s} is not supported through this tunnel"))),
        }
    }

    /// Queries all nameservers at once; the first good answer wins.
    pub async fn lookup(&self, host: &str, qtype: u16, t: &dyn DnsTransport) -> io::Result<Vec<IpAddr>> {
        if self.servers.iter().all(|s| matches!(s, NameServer::System)) {
            let ips = proxy_core::dialer::resolve(host, &proxy_core::DialOpts::default()).await?;
            return Ok(ips.into_iter().filter(|ip| ip.is_ipv6() == (qtype == TYPE_AAAA)).collect());
        }
        let id: u16 = rand::random();
        let q = build_query(id, host, qtype);
        let mut futs = futures::stream::FuturesUnordered::new();
        for ns in &self.servers {
            let q = &q;
            futs.push(async move {
                let r = tokio::time::timeout(self.timeout, self.exchange_one(ns, t, q)).await;
                match r {
                    Ok(Ok(m)) => parse_reply(&m, id).map_err(|e| io::Error::new(io::ErrorKind::Other, e)),
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "dns query timeout")),
                }
            });
        }
        use futures::StreamExt;
        let mut last = io::Error::new(io::ErrorKind::NotFound, "no dns server");
        while let Some(r) = futs.next().await {
            match r {
                Ok(ips) => return Ok(ips),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// mihomo `LookupIP` / prefer handling: A (and AAAA when IPv6 is on),
    /// ordered by `ip-version`.
    pub async fn resolve(&self, host: &str, prefer: proxy_core::dialer::IpVersion, t: &dyn DnsTransport) -> io::Result<Vec<IpAddr>> {
        use proxy_core::dialer::IpVersion as V;
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let want4 = !matches!(prefer, V::Ipv6);
        let want6 = self.ipv6 && !matches!(prefer, V::Ipv4);
        let (r4, r6) = tokio::join!(
            async {
                if want4 {
                    self.lookup(host, TYPE_A, t).await
                } else {
                    Ok(Vec::new())
                }
            },
            async {
                if want6 {
                    self.lookup(host, TYPE_AAAA, t).await
                } else {
                    Ok(Vec::new())
                }
            }
        );
        let v4 = r4.as_ref().map(|v| v.clone()).unwrap_or_default();
        let v6 = r6.as_ref().map(|v| v.clone()).unwrap_or_default();
        let out: Vec<IpAddr> = match prefer {
            V::Ipv6Prefer => v6.into_iter().chain(v4).collect(),
            _ => v4.into_iter().chain(v6).collect(),
        };
        if out.is_empty() {
            if let Err(e) = r4.and(r6) {
                return Err(io::Error::new(e.kind(), format!("can't resolve ip: {host}: {e}")));
            }
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("can't resolve ip: {host}: couldn't find ip")));
        }
        Ok(out)
    }
}

async fn tcp_exchange(mut s: BoxStream, q: &[u8]) -> io::Result<Vec<u8>> {
    let mut m = Vec::with_capacity(q.len() + 2);
    m.extend_from_slice(&(q.len() as u16).to_be_bytes());
    m.extend_from_slice(q);
    s.write_all(&m).await?;
    s.flush().await?;
    let mut l = [0u8; 2];
    s.read_exact(&mut l).await?;
    let mut r = vec![0u8; u16::from_be_bytes(l) as usize];
    s.read_exact(&mut r).await?;
    Ok(r)
}

async fn doh_exchange(mut s: BoxStream, host: &str, port: u16, path: &str, q: &[u8]) -> io::Result<Vec<u8>> {
    let hosthdr = if port == 443 || port == 80 { host.to_string() } else { proxy_core::addr::join_host_port(host, port) };
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {hosthdr}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        q.len()
    );
    s.write_all(req.as_bytes()).await?;
    s.write_all(q).await?;
    s.flush().await?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.or_else(|e| if buf.is_empty() { Err(e) } else { Ok(0) })?;
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad doh reply"))?;
    let head = String::from_utf8_lossy(&buf[..end]).to_string();
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return Err(io::Error::new(io::ErrorKind::Other, format!("doh: {}", head.lines().next().unwrap_or(""))));
    }
    let body = &buf[end + 4..];
    if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        let mut out = Vec::new();
        let mut p = 0;
        while let Some(e) = body[p..].windows(2).position(|w| w == b"\r\n") {
            let n = usize::from_str_radix(String::from_utf8_lossy(&body[p..p + e]).trim(), 16).unwrap_or(0);
            p += e + 2;
            if n == 0 || p + n > body.len() {
                break;
            }
            out.extend_from_slice(&body[p..p + n]);
            p += n + 2;
        }
        return Ok(out);
    }
    Ok(body.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_servers() {
        let s = |v: &[&str]| parse_nameservers(&v.iter().map(|x| x.to_string()).collect::<Vec<_>>());
        assert!(matches!(&s(&["10.0.0.1"]).unwrap()[0], NameServer::Udp(h, 53) if h == "10.0.0.1"));
        assert!(matches!(&s(&["fd00::1"]).unwrap()[0], NameServer::Udp(h, 53) if h == "fd00::1"));
        assert!(matches!(&s(&["tcp://1.1.1.1:5353"]).unwrap()[0], NameServer::Tcp(_, 5353)));
        assert!(matches!(&s(&["tls://1.1.1.1"]).unwrap()[0], NameServer::Tls(_, 853)));
        assert!(matches!(&s(&["https://1.1.1.1/dns-query"]).unwrap()[0], NameServer::Https { port: 443, .. }));
        assert!(s(&["foo://1.1.1.1"]).is_err());
        assert!(s(&["rcode://bad"]).is_err());
    }

    #[test]
    fn query_and_reply() {
        let q = build_query(0x1234, "echo.test", TYPE_A);
        assert_eq!(&q[12..23], b"\x04echo\x04test\x00");
        // reply: header, question, one A answer with a compressed name
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1;
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 77, 0, 1]);
        assert_eq!(parse_reply(&r, 0x1234).unwrap(), vec!["10.77.0.1".parse::<IpAddr>().unwrap()]);
        assert!(parse_reply(&r, 1).is_err());
    }
}
