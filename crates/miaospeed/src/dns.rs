//! utils/dns.go and a native subset of utils/mihomo_dns.go.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use base64::Engine;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{dlog, dwarn};

#[derive(Clone, Debug, Default)]
pub struct IpStacks {
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

impl IpStacks {
    pub fn count(&self) -> usize {
        self.ipv4.len() + self.ipv6.len()
    }
}

/// A tiny TTL cache.
pub struct TtlCache<V: Clone> {
    ttl: Duration,
    map: Mutex<HashMap<String, (Instant, V)>>,
}

impl<V: Clone> TtlCache<V> {
    pub fn new(ttl: Duration) -> Self {
        TtlCache { ttl, map: Mutex::new(HashMap::new()) }
    }
    pub fn get(&self, k: &str) -> Option<V> {
        let mut m = self.map.lock();
        match m.get(k) {
            Some((t, v)) if t.elapsed() < self.ttl => Some(v.clone()),
            Some(_) => {
                m.remove(k);
                None
            }
            None => None,
        }
    }
    pub fn set(&self, k: &str, v: V) {
        let mut m = self.map.lock();
        if m.len() > 4096 {
            let ttl = self.ttl;
            m.retain(|_, (t, _)| t.elapsed() < ttl);
        }
        m.insert(k.to_string(), (Instant::now(), v));
    }
}

fn dns_cache() -> &'static TtlCache<IpStacks> {
    static C: OnceLock<TtlCache<IpStacks>> = OnceLock::new();
    C.get_or_init(|| TtlCache::new(Duration::from_secs(60)))
}

// ------------------------------------------------------------ wire format

pub fn build_query(domain: &str, qtype: u16) -> Vec<u8> {
    let id: u16 = rand::random();
    build_query_id(domain, qtype, id)
}

fn build_query_id(domain: &str, qtype: u16, id: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let l = label.as_bytes();
        q.push(l.len().min(63) as u8);
        q.extend_from_slice(&l[..l.len().min(63)]);
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]);
    q
}

fn skip_name(b: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let l = *b.get(i)? as usize;
        if l == 0 {
            return Some(i + 1);
        }
        if l & 0xc0 == 0xc0 {
            return Some(i + 2);
        }
        i += 1 + l;
    }
}

/// Returns (rcode, truncated, A/AAAA answers).
pub fn parse_response(b: &[u8]) -> Option<(u8, bool, Vec<IpAddr>)> {
    if b.len() < 12 {
        return None;
    }
    let tc = b[2] & 0x02 != 0;
    let rcode = b[3] & 0x0f;
    let qd = u16::from_be_bytes([b[4], b[5]]) as usize;
    let an = u16::from_be_bytes([b[6], b[7]]) as usize;
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(b, i)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        i = skip_name(b, i)?;
        if i + 10 > b.len() {
            return None;
        }
        let t = u16::from_be_bytes([b[i], b[i + 1]]);
        let rdlen = u16::from_be_bytes([b[i + 8], b[i + 9]]) as usize;
        i += 10;
        let rd = b.get(i..i + rdlen)?;
        if t == 1 && rdlen == 4 {
            out.push(IpAddr::V4(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3])));
        } else if t == 28 && rdlen == 16 {
            let mut o = [0u8; 16];
            o.copy_from_slice(rd);
            out.push(IpAddr::V6(Ipv6Addr::from(o)));
        }
        i += rdlen;
    }
    Some((rcode, tc, out))
}

async fn exchange_udp(server: SocketAddr, q: &[u8], timeout: Duration) -> std::io::Result<Vec<u8>> {
    let sock = crate::net::udp_bind(server.is_ipv4()).await?;
    sock.connect(server).await?;
    sock.send(q).await?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "i/o timeout"))??;
    buf.truncate(n);
    Ok(buf)
}

async fn exchange_stream<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(mut s: S, q: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut m = Vec::with_capacity(q.len() + 2);
    m.extend_from_slice(&(q.len() as u16).to_be_bytes());
    m.extend_from_slice(q);
    s.write_all(&m).await?;
    let l = s.read_u16().await? as usize;
    let mut buf = vec![0u8; l];
    s.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn exchange_tcp(server: SocketAddr, q: &[u8]) -> std::io::Result<Vec<u8>> {
    let s = crate::net::dial(&server.ip().to_string(), server.port(), crate::vendors::Network::Tcp).await?;
    exchange_stream(s, q).await
}

/// Go net.Resolver with a fixed server (PreferGo, 3s dial timeout): A + AAAA.
async fn plain_lookup(server: &str, domain: &str) -> Vec<IpAddr> {
    let addr = match server.parse::<SocketAddr>() {
        Ok(a) => a,
        Err(_) => match proxy_core::addr::split_host_port(server) {
            Ok((h, p)) => match crate::net::lookup(&h, crate::vendors::Network::Tcp).await {
                Ok(ips) => SocketAddr::new(ips[0], p),
                Err(_) => return Vec::new(),
            },
            Err(_) => return Vec::new(),
        },
    };
    if let Ok(ip) = domain.parse::<IpAddr>() {
        return vec![ip];
    }
    let mut out = Vec::new();
    let (a, b) = tokio::join!(plain_query(addr, domain, 1), plain_query(addr, domain, 28));
    out.extend(a);
    out.extend(b);
    out
}

async fn plain_query(addr: SocketAddr, domain: &str, qtype: u16) -> Vec<IpAddr> {
    let q = build_query(domain, qtype);
    let timeout = Duration::from_secs(3);
    let resp = match exchange_udp(addr, &q, timeout).await {
        Ok(r) => r,
        Err(_) => match tokio::time::timeout(timeout, exchange_tcp(addr, &q)).await {
            Ok(Ok(r)) => r,
            _ => return Vec::new(),
        },
    };
    match parse_response(&resp) {
        Some((_, true, _)) => match tokio::time::timeout(timeout, exchange_tcp(addr, &q)).await {
            Ok(Ok(r)) => parse_response(&r).map(|x| x.2).unwrap_or_default(),
            _ => Vec::new(),
        },
        Some((_, _, ips)) => ips,
        None => Vec::new(),
    }
}

fn normalize_doh(server: &str) -> Result<String, String> {
    let s = server.trim();
    if s.is_empty() {
        return Err("empty DoH server".into());
    }
    let mut u = crate::gourl::parse(s)?;
    let scheme = u.scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(format!("unsupported DoH scheme={:?}", u.scheme));
    }
    if u.host.is_empty() {
        return Err("invalid DoH host".into());
    }
    u.scheme = scheme;
    if u.raw_path.is_empty() || u.raw_path == "/" {
        u.raw_path = "/dns-query".into();
    }
    if u.raw_path != "/" {
        u.raw_path = u.raw_path.trim_end_matches('/').to_string();
    }
    u.fragment.clear();
    Ok(u.to_go_string())
}

/// utils.DohLookup (GET, RFC 8484 base64url query).
pub async fn doh_lookup(domain: &str, base: &str) -> Vec<IpAddr> {
    let endpoint = match normalize_doh(base) {
        Ok(e) => e,
        Err(e) => {
            dlog!("Invalid DoH endpoint | server={:?} | err={}\n", base, e);
            return Vec::new();
        }
    };
    let one = |qtype: u16| {
        let endpoint = endpoint.clone();
        let domain = domain.to_string();
        async move {
            let q = build_query_id(&domain, qtype, 0);
            let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&q);
            let sep = if endpoint.contains('?') { '&' } else { '?' };
            // Go's Query().Set + Encode re-sorts keys; dns= is normally the only one
            let url = format!("{endpoint}{sep}dns={b64}");
            let opts = crate::http::ReqOpts {
                url,
                headers: vec![("Accept".into(), "application/dns-message".into())],
                ..Default::default()
            };
            match tokio::time::timeout(Duration::from_secs(5), crate::http::request_bytes(None, &opts)).await {
                Ok(Ok((code, body))) if code == 200 => parse_response(&body).map(|x| x.2).unwrap_or_default(),
                Ok(Ok((code, _))) => {
                    dlog!("DNS over HTTPS bad status | type={} | status={}\n", qtype, code);
                    Vec::new()
                }
                _ => Vec::new(),
            }
        }
    };
    let (a, b) = tokio::join!(one(1), one(28));
    let mut v = a;
    v.extend(b);
    v
}

pub async fn system_lookup(domain: &str) -> Vec<IpAddr> {
    crate::net::lookup(domain, crate::vendors::Network::Tcp).await.unwrap_or_default()
}

/// utils.DNSLookuper
pub async fn dns_lookuper(addr: &str, servers: &[String]) -> Vec<IpAddr> {
    if servers.is_empty() {
        return system_lookup(addr).await;
    }
    let mut set: Vec<IpAddr> = Vec::new();
    let add = |ips: Vec<IpAddr>, set: &mut Vec<IpAddr>| {
        for ip in ips {
            if !set.contains(&ip) {
                set.push(ip);
            }
        }
    };
    for raw in servers {
        let server = raw.trim();
        if server.is_empty() {
            continue;
        }
        match parse_mihomo_token(server) {
            Some(Ok(cfg)) => {
                if let Ok(ips) = lookup_by_mihomo_config_bytes(&cfg, addr).await {
                    add(ips, &mut set);
                }
                continue;
            }
            Some(Err(_)) => continue,
            None => {}
        }
        let lower = server.to_ascii_lowercase();
        if lower.starts_with("https://") || lower.starts_with("http://") {
            add(doh_lookup(addr, server).await, &mut set);
        } else {
            let s = if proxy_core::addr::split_host_port(server).is_ok() {
                server.to_string()
            } else {
                proxy_core::addr::join_host_port(server, 53)
            };
            add(plain_lookup(&s, addr).await, &mut set);
        }
    }
    set
}

fn go_slice_repr(v: &[String]) -> String {
    format!("[{}]", v.join(" "))
}

/// utils.LookupIPv46
pub async fn lookup_ipv46(addr: &str, retry: usize, servers: &[String]) -> IpStacks {
    let token = format!("{}|{}", addr, go_slice_repr(servers));
    if let Some(r) = dns_cache().get(&token) {
        return r;
    }
    let mut ips = Vec::new();
    let mut i = 0;
    while i < retry && ips.is_empty() {
        ips = dns_lookuper(addr, servers).await;
        i += 1;
    }
    dlog!("DNS Lookup | dns={} result=[{}]", go_slice_repr(servers), ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(" "));
    let mut st = IpStacks::default();
    for ip in ips {
        let s = ip.to_string();
        if s.contains(':') {
            st.ipv6.push(s);
        } else {
            st.ipv4.push(s);
        }
    }
    if st.count() > 0 {
        dns_cache().set(&token, st.clone());
    } else {
        dwarn!("DNS Resolver | fail to resolve domain={}", addr);
    }
    st
}

// ------------------------------------------------------------ mihomo:// tokens

const MIHOMO_PREFIX: &str = "mihomo://";

/// None: not a mihomo token. Some(Err): token but invalid.
pub fn parse_mihomo_token(server: &str) -> Option<Result<Vec<u8>, String>> {
    let s = server.trim();
    if s.len() < MIHOMO_PREFIX.len() || !s[..MIHOMO_PREFIX.len()].eq_ignore_ascii_case(MIHOMO_PREFIX) {
        return None;
    }
    let enc = s[MIHOMO_PREFIX.len()..].trim();
    if enc.is_empty() {
        return None;
    }
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    for e in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(d) = base64::Engine::decode(e, enc) {
            if d.is_empty() {
                return Some(Err("empty base64 mihomo dns config".into()));
            }
            return Some(Ok(d));
        }
    }
    Some(Err("invalid base64 mihomo dns config".into()))
}

#[derive(Clone, Debug)]
enum NsKind {
    Udp,
    Tcp,
    Tls,
    Https,
}

#[derive(Clone, Debug)]
struct NameServer {
    kind: NsKind,
    host: String,
    port: u16,
    path: String,
}

fn parse_ns(raw: &str) -> Option<NameServer> {
    let mut s = raw.trim().to_string();
    if s.eq_ignore_ascii_case("system") || s.starts_with("dhcp://") || s.starts_with("quic://") || s.starts_with("rcode://") {
        return None;
    }
    if let Some(i) = s.find('#') {
        s.truncate(i);
    }
    let (kind, rest) = if let Some(r) = s.strip_prefix("udp://") {
        (NsKind::Udp, r.to_string())
    } else if let Some(r) = s.strip_prefix("tcp://") {
        (NsKind::Tcp, r.to_string())
    } else if let Some(r) = s.strip_prefix("tls://") {
        (NsKind::Tls, r.to_string())
    } else if s.starts_with("https://") {
        let u = crate::gourl::parse(&s).ok()?;
        let port = u.port().parse().unwrap_or(443);
        let path = if u.raw_path.is_empty() { "/dns-query".to_string() } else { u.raw_path.clone() };
        return Some(NameServer { kind: NsKind::Https, host: u.hostname(), port, path });
    } else if s.contains("://") {
        return None;
    } else {
        (NsKind::Udp, s.clone())
    };
    let def = match kind {
        NsKind::Tls => 853,
        _ => 53,
    };
    let (host, port) = match proxy_core::addr::split_host_port(&rest) {
        Ok((h, p)) => (h, p),
        Err(_) => (rest.trim_start_matches('[').trim_end_matches(']').to_string(), def),
    };
    Some(NameServer { kind, host, port, path: String::new() })
}

struct MihomoClient {
    hosts: Vec<(String, Vec<IpAddr>)>,
    policy: Vec<(String, Vec<NameServer>)>,
    main: Vec<NameServer>,
    fallback: Vec<NameServer>,
    default: Vec<NameServer>,
    proxy: Vec<NameServer>,
    direct: Vec<NameServer>,
    ipv6: bool,
}

fn ns_list(v: Option<&proxy_core::Value>) -> Vec<NameServer> {
    v.and_then(|x| x.as_seq())
        .map(|s| s.iter().filter_map(|x| x.as_str()).filter_map(parse_ns).collect())
        .unwrap_or_default()
}

fn build_client(cfg: &[u8]) -> Result<MihomoClient, String> {
    let text = String::from_utf8_lossy(cfg);
    let root = proxy_core::value::parse_yaml(&text).map_err(|e| format!("parse mihomo config failed: {e}"))?;
    let dns = root.get("dns").ok_or("mihomo config has no dns section")?;
    let enable = matches!(dns.get("enable"), Some(proxy_core::Value::Bool(true)));
    if !enable {
        return Err("mihomo dns is disabled in config".into());
    }
    let general_ipv6 = !matches!(root.get("ipv6"), Some(proxy_core::Value::Bool(false)));
    let dns_ipv6 = matches!(dns.get("ipv6"), Some(proxy_core::Value::Bool(true)));
    let mut hosts = Vec::new();
    if let Some(m) = root.get("hosts").and_then(|h| h.as_map()) {
        for (k, v) in m {
            let Some(k) = k.as_str() else { continue };
            let ips: Vec<IpAddr> = match v {
                proxy_core::Value::Str(s) => s.parse().ok().into_iter().collect(),
                proxy_core::Value::Seq(l) => l.iter().filter_map(|x| x.as_str()).filter_map(|s| s.parse().ok()).collect(),
                _ => Vec::new(),
            };
            if !ips.is_empty() {
                hosts.push((k.to_lowercase(), ips));
            }
        }
    }
    let mut policy = Vec::new();
    if let Some(m) = dns.get("nameserver-policy").and_then(|h| h.as_map()) {
        for (k, v) in m {
            let Some(k) = k.as_str() else { continue };
            let list = match v {
                proxy_core::Value::Str(s) => s.split(',').filter_map(|x| parse_ns(x)).collect(),
                proxy_core::Value::Seq(_) => ns_list(Some(v)),
                _ => Vec::new(),
            };
            for key in k.split(',') {
                if !list.is_empty() {
                    policy.push((key.trim().to_lowercase(), list.clone()));
                }
            }
        }
    }
    let mut main = ns_list(dns.get("nameserver"));
    let fallback = ns_list(dns.get("fallback"));
    let default = ns_list(dns.get("default-nameserver"));
    if main.is_empty() {
        main = if !default.is_empty() { default.clone() } else { fallback.clone() };
        if main.is_empty() {
            dwarn!("Mihomo DNS config has no usable nameserver after sanitization; will fallback to system resolver at lookup stage");
        }
    }
    Ok(MihomoClient {
        hosts,
        policy,
        main,
        fallback,
        default,
        proxy: ns_list(dns.get("proxy-server-nameserver")),
        direct: ns_list(dns.get("direct-nameserver")),
        ipv6: general_ipv6 && dns_ipv6,
    })
}

fn domain_match(pattern: &str, d: &str) -> bool {
    if let Some(suf) = pattern.strip_prefix("+.") {
        return d == suf || d.ends_with(&format!(".{suf}"));
    }
    if let Some(suf) = pattern.strip_prefix("*.") {
        return d.ends_with(&format!(".{suf}")) && d[..d.len() - suf.len() - 1].find('.').is_none();
    }
    if let Some(suf) = pattern.strip_prefix('.') {
        return d.ends_with(&format!(".{suf}"));
    }
    pattern == d
}

async fn ns_query(ns: &NameServer, default: &[NameServer], domain: &str, qtype: u16) -> Result<Vec<IpAddr>, String> {
    let q = build_query(domain, qtype);
    let resolve_host = |h: String| async move {
        if let Ok(ip) = h.parse::<IpAddr>() {
            return Ok(ip);
        }
        for d in default {
            if let Ok(ips) = Box::pin(ns_query(d, &[], &h, 1)).await {
                if let Some(ip) = ips.first() {
                    return Ok(*ip);
                }
            }
        }
        system_lookup(&h).await.first().copied().ok_or_else(|| format!("cannot resolve {h}"))
    };
    let timeout = Duration::from_secs(5);
    let resp = match ns.kind {
        NsKind::Udp => {
            let ip = resolve_host(ns.host.clone()).await?;
            exchange_udp(SocketAddr::new(ip, ns.port), &q, timeout).await.map_err(|e| e.to_string())?
        }
        NsKind::Tcp => {
            let ip = resolve_host(ns.host.clone()).await?;
            tokio::time::timeout(timeout, exchange_tcp(SocketAddr::new(ip, ns.port), &q))
                .await
                .map_err(|_| "timeout".to_string())?
                .map_err(|e| e.to_string())?
        }
        NsKind::Tls => {
            let ip = resolve_host(ns.host.clone()).await?;
            let fut = async {
                let tcp = crate::net::dial(&ip.to_string(), ns.port, crate::vendors::Network::Tcp).await?;
                let cfg = proxy_core::tls::default_client_config(false, proxy_core::tls::global_roots(), &[]);
                let tls = tokio_rustls::TlsConnector::from(cfg).connect(proxy_core::tls::server_name(&ns.host)?, tcp).await?;
                exchange_stream(tls, &q).await
            };
            tokio::time::timeout(timeout, fut).await.map_err(|_| "timeout".to_string())?.map_err(|e| e.to_string())?
        }
        NsKind::Https => {
            let url = format!("https://{}{}", proxy_core::addr::join_host_port(&ns.host, ns.port), ns.path);
            let opts = crate::http::ReqOpts {
                method: "POST".into(),
                url,
                headers: vec![
                    ("Accept".into(), "application/dns-message".into()),
                    ("Content-Type".into(), "application/dns-message".into()),
                ],
                body: Some(q.clone()),
                ..Default::default()
            };
            let (code, body) = tokio::time::timeout(timeout, crate::http::request_bytes(None, &opts))
                .await
                .map_err(|_| "timeout".to_string())?
                .map_err(|e| e.to_string())?;
            if code != 200 {
                return Err(format!("doh status {code}"));
            }
            body
        }
    };
    match parse_response(&resp) {
        Some((0, _, ips)) => Ok(ips),
        Some((rc, _, _)) => Err(format!("rcode {rc}")),
        None => Err("bad dns response".into()),
    }
}

async fn group_lookup(list: &[NameServer], default: &[NameServer], domain: &str, ipv6: bool) -> Result<Vec<IpAddr>, String> {
    if list.is_empty() {
        return Err("no nameserver".into());
    }
    let mut last = String::from("no ip found");
    for ns in list {
        let a = ns_query(ns, default, domain, 1);
        let r = if ipv6 {
            let b = ns_query(ns, default, domain, 28);
            let (a, b) = tokio::join!(a, b);
            match (a, b) {
                (Ok(mut x), Ok(y)) => {
                    x.extend(y);
                    Ok(x)
                }
                (Ok(x), Err(_)) | (Err(_), Ok(x)) => Ok(x),
                (Err(e), Err(_)) => Err(e),
            }
        } else {
            a.await
        };
        match r {
            Ok(ips) if !ips.is_empty() => return Ok(ips),
            Ok(_) => {}
            Err(e) => last = e,
        }
    }
    Err(last)
}

impl MihomoClient {
    fn lookup_hosts(&self, domain: &str) -> Option<Vec<IpAddr>> {
        let d = domain.trim().trim_end_matches('.').to_lowercase();
        for (k, ips) in &self.hosts {
            if domain_match(k, &d) {
                let v: Vec<IpAddr> = ips.iter().copied().filter(|i| self.ipv6 || i.is_ipv4()).collect();
                if !v.is_empty() {
                    return Some(v);
                }
            }
        }
        None
    }

    async fn lookup_with(&self, which: &[NameServer], domain: &str) -> Result<Vec<IpAddr>, String> {
        if let Some(h) = self.lookup_hosts(domain) {
            return Ok(h);
        }
        let d = domain.trim_end_matches('.').to_lowercase();
        for (k, list) in &self.policy {
            if domain_match(k, &d) {
                return group_lookup(list, &self.default, domain, self.ipv6).await;
            }
        }
        match group_lookup(which, &self.default, domain, self.ipv6).await {
            Ok(v) => Ok(v),
            Err(e) => {
                if std::ptr::eq(which, self.main.as_slice()) && !self.fallback.is_empty() {
                    group_lookup(&self.fallback, &self.default, domain, self.ipv6).await
                } else {
                    Err(e)
                }
            }
        }
    }

    async fn lookup_prefer_proxy(&self, domain: &str) -> Result<(Vec<IpAddr>, &'static str), String> {
        let mut errs = Vec::new();
        let cands: [(&'static str, &Vec<NameServer>); 3] = [("proxy", &self.proxy), ("main", &self.main), ("direct", &self.direct)];
        let mut any = false;
        for (name, list) in cands {
            if list.is_empty() {
                continue;
            }
            any = true;
            match self.lookup_with(list, domain).await {
                Ok(ips) if !ips.is_empty() => return Ok((ips, name)),
                Ok(_) => errs.push(format!("{name} resolver: no ip found")),
                Err(e) => errs.push(format!("{name} resolver: {e}")),
            }
        }
        if let Some(h) = self.lookup_hosts(domain) {
            return Ok((h, "hosts"));
        }
        if !any {
            return Err("mihomo dns has no available resolver".into());
        }
        Err(format!("all mihomo resolvers failed: {}", errs.join(" | ")))
    }
}

fn client_cache() -> &'static Mutex<HashMap<String, (Instant, std::sync::Arc<MihomoClient>)>> {
    static C: OnceLock<Mutex<HashMap<String, (Instant, std::sync::Arc<MihomoClient>)>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get_client(cfg: &[u8]) -> Result<std::sync::Arc<MihomoClient>, String> {
    let key = hex::encode(Sha256::digest(cfg));
    if let Some((_, c)) = client_cache().lock().get(&key) {
        return Ok(c.clone());
    }
    let c = std::sync::Arc::new(build_client(cfg)?);
    let mut m = client_cache().lock();
    m.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(1800));
    if m.len() > 256 {
        m.clear();
    }
    m.insert(key, (Instant::now(), c.clone()));
    Ok(c)
}

fn log_once(domain: &str) -> bool {
    static C: OnceLock<TtlCache<()>> = OnceLock::new();
    let c = C.get_or_init(|| TtlCache::new(Duration::from_secs(15)));
    let d = domain.trim().to_lowercase();
    if c.get(&d).is_some() {
        return false;
    }
    c.set(&d, ());
    true
}

fn fmt_ips(ips: &[IpAddr]) -> String {
    format!("[{}]", ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(" "))
}

async fn lookup_by_client(domain: &str, source: &str, c: &MihomoClient) -> Result<Vec<IpAddr>, String> {
    let r = tokio::time::timeout(Duration::from_secs(10), c.lookup_prefer_proxy(domain)).await.unwrap_or_else(|_| Err("context deadline exceeded".into()));
    match r {
        Ok((ips, name)) => {
            if log_once(domain) {
                dwarn!("Mihomo DNS lookup done | source={} | domain={:?} | resolver={} | result={}", source, domain, name, fmt_ips(&ips));
            }
            Ok(ips)
        }
        Err(e) => {
            let sys = system_lookup(domain).await;
            if !sys.is_empty() {
                dwarn!("Mihomo DNS lookup done | source={} | domain={:?} | dns=system_fallback | resolver=system | result={} | reason={}", source, domain, fmt_ips(&sys), e);
                return Ok(sys);
            }
            dwarn!("Mihomo DNS lookup failed | source={} | domain={:?} | err={}", source, domain, e);
            Err(e)
        }
    }
}

pub async fn lookup_by_mihomo_config_bytes(cfg: &[u8], domain: &str) -> Result<Vec<IpAddr>, String> {
    match get_client(cfg) {
        Ok(c) => lookup_by_client(domain, "config_bytes", &c).await,
        Err(e) => {
            let sys = system_lookup(domain).await;
            if !sys.is_empty() {
                return Ok(sys);
            }
            Err(e)
        }
    }
}

/// LookupByMihomoDNSServers -> (ips, matched, err)
pub async fn lookup_by_mihomo_dns_servers(domain: &str, servers: &[String]) -> (Vec<IpAddr>, bool, Option<String>) {
    let domain = domain.trim();
    if domain.is_empty() {
        return (Vec::new(), false, Some("empty domain".into()));
    }
    let mut matched = false;
    let mut last: Option<String> = None;
    for (idx, raw) in servers.iter().enumerate() {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        let Some(tok) = parse_mihomo_token(s) else { continue };
        matched = true;
        let cfg = match tok {
            Ok(c) => c,
            Err(e) => {
                last = Some(e);
                continue;
            }
        };
        let client = match get_client(&cfg) {
            Ok(c) => c,
            Err(e) => {
                last = Some(e);
                continue;
            }
        };
        match lookup_by_client(domain, &format!("token[{idx}]"), &client).await {
            Ok(ips) if !ips.is_empty() => return (ips, true, None),
            Ok(_) => {}
            Err(e) => last = Some(e),
        }
    }
    if !matched {
        return (Vec::new(), false, None);
    }
    (Vec::new(), true, Some(last.unwrap_or_else(|| format!("mihomo dns has no ip for domain={:?}", domain))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_roundtrip() {
        let q = build_query_id("example.com", 1, 7);
        assert_eq!(&q[..2], &[0, 7]);
        // fake response: header + question + one A answer with compression pointer
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1;
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        let (rc, tc, ips) = parse_response(&r).unwrap();
        assert_eq!((rc, tc), (0, false));
        assert_eq!(ips, vec!["1.2.3.4".parse::<IpAddr>().unwrap()]);
        assert!(domain_match("+.a.com", "x.a.com"));
        assert!(domain_match("+.a.com", "a.com"));
        assert!(!domain_match("*.a.com", "x.y.a.com"));
    }
}
