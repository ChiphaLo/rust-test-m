//! service/macros/udp: RFC 5780 NAT behaviour discovery over the vendor's UDP.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use proxy_core::{Address, Datagram};
use tokio::sync::{mpsc, Mutex};

use crate::vendors::ArcVendor;

pub const DEFAULT_STUN_SERVER: &str = "udp://stunserver2025.stunprotocol.org:3478";
const MAGIC: u32 = 0x2112_A442;
const NAT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum MapType {
    Failed,
    Independent,
    AddrIndependent,
    AddrPortIndependent,
    NoNat,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FilterType {
    Failed,
    Independent,
    AddrIndependent,
    AddrPortIndependent,
}

fn nat_type_to_string(m: MapType, f: FilterType) -> &'static str {
    if m == MapType::Failed || f == FilterType::Failed {
        return "Unknown";
    }
    if m == MapType::Independent {
        return match f {
            FilterType::Independent => "FullCone",
            FilterType::AddrIndependent => "RestrictedCone",
            _ => "PortRestrictedCone",
        };
    }
    if m == MapType::AddrPortIndependent && f == FilterType::AddrPortIndependent {
        return "Symmetric";
    }
    "SymmetricFirewall"
}

/// Go `strings.TrimLeft(url, "udp://")`: strips a cutset, not a prefix.
fn trim_left_cutset(s: &str, cut: &str) -> String {
    s.trim_start_matches(|c: char| cut.contains(c)).to_string()
}

fn go_addr_string(a: &SocketAddr) -> String {
    match a {
        SocketAddr::V4(v) => format!("{}:{}", v.ip(), v.port()),
        SocketAddr::V6(v) => format!("[{}]:{}", v.ip(), v.port()),
    }
}

fn build_request(change: Option<u32>) -> Vec<u8> {
    let mut m = Vec::with_capacity(28);
    m.extend_from_slice(&0x0001u16.to_be_bytes());
    let len: u16 = if change.is_some() { 8 } else { 0 };
    m.extend_from_slice(&len.to_be_bytes());
    m.extend_from_slice(&MAGIC.to_be_bytes());
    let tx: [u8; 12] = rand::random();
    m.extend_from_slice(&tx);
    if let Some(c) = change {
        m.extend_from_slice(&0x0003u16.to_be_bytes());
        m.extend_from_slice(&4u16.to_be_bytes());
        m.extend_from_slice(&c.to_be_bytes());
    }
    m
}

#[derive(Default, Debug)]
struct Parsed {
    xor: Option<SocketAddr>,
    other: Option<SocketAddr>,
}

/// pion/stun Message.Decode: returns None when the message is invalid.
fn decode(b: &[u8]) -> Option<Parsed> {
    if b.len() < 20 {
        return None;
    }
    let len = u16::from_be_bytes([b[2], b[3]]) as usize;
    let cookie = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
    if cookie != MAGIC || b.len() < 20 + len {
        return None;
    }
    let tx = &b[8..20];
    let mut p = Parsed::default();
    let mut off = 20;
    let end = 20 + len;
    while off < end {
        if end - off < 4 {
            return None;
        }
        let t = u16::from_be_bytes([b[off], b[off + 1]]);
        let l = u16::from_be_bytes([b[off + 2], b[off + 3]]) as usize;
        let padded = (l + 3) & !3;
        if off + 4 + l > end {
            return None;
        }
        let v = &b[off + 4..off + 4 + l];
        match t {
            0x0020 => p.xor = p.xor.or_else(|| parse_addr(v, true, tx)),
            0x802c => p.other = p.other.or_else(|| parse_addr(v, false, tx)),
            _ => {}
        }
        off += 4 + padded.min(end - off - 4);
    }
    Some(p)
}

fn parse_addr(v: &[u8], xor: bool, tx: &[u8]) -> Option<SocketAddr> {
    if v.len() < 4 {
        return None;
    }
    let fam = v[1];
    let mut port = u16::from_be_bytes([v[2], v[3]]);
    if xor {
        port ^= (MAGIC >> 16) as u16;
    }
    match fam {
        1 => {
            if v.len() < 8 {
                return None;
            }
            let mut ip = [v[4], v[5], v[6], v[7]];
            if xor {
                let k = MAGIC.to_be_bytes();
                for i in 0..4 {
                    ip[i] ^= k[i];
                }
            }
            Some(SocketAddr::new(IpAddr::from(ip), port))
        }
        2 => {
            if v.len() < 20 {
                return None;
            }
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&v[4..20]);
            if xor {
                let mut k = Vec::with_capacity(16);
                k.extend_from_slice(&MAGIC.to_be_bytes());
                k.extend_from_slice(tx);
                for i in 0..16 {
                    ip[i] ^= k[i];
                }
            }
            Some(SocketAddr::new(IpAddr::from(ip), port))
        }
        _ => None,
    }
}

#[derive(Debug)]
enum RtErr {
    Closed,
    TimedOut,
    Write(String),
}

struct StunConn {
    conn: Arc<dyn Datagram>,
    local: String,
    remote: SocketAddr,
    other: Option<SocketAddr>,
    rx: Mutex<mpsc::Receiver<Parsed>>,
    // The receive loop holds a reference to `conn`; stop it with the test so
    // the association (and its sockets) is released.
    recv_task: tokio::task::AbortHandle,
}

impl Drop for StunConn {
    fn drop(&mut self) {
        self.recv_task.abort();
    }
}

async fn resolve_udp4(host_port: &str) -> Result<SocketAddr, String> {
    let (h, port) = proxy_core::addr::split_host_port(host_port).map_err(|e| e.to_string())?;
    if h.is_empty() {
        return Ok(SocketAddr::new(IpAddr::from([0, 0, 0, 0]), port));
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        if let IpAddr::V6(v6) = ip {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return Ok(SocketAddr::new(IpAddr::V4(v4), port));
            }
            return Err(format!("address {h}: no suitable address found"));
        }
        return Ok(SocketAddr::new(ip, port));
    }
    let ips = crate::net::lookup(&h, crate::vendors::Network::Tcp).await.map_err(|e| e.to_string())?;
    ips.into_iter()
        .find(|i| i.is_ipv4())
        .map(|ip| SocketAddr::new(ip, port))
        .ok_or_else(|| format!("lookup {h}: no such host"))
}

async fn connect(conn: Arc<dyn Datagram>, addr_str: &str) -> Result<StunConn, String> {
    let remote = resolve_udp4(addr_str).await?;
    let (tx, rx) = mpsc::channel::<Parsed>(1);
    let c2 = conn.clone();
    let recv_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 1024];
        loop {
            let n = match c2.recv_from(&mut buf).await {
                Ok((n, _)) => n,
                Err(_) => return,
            };
            let Some(m) = decode(&buf[..n]) else { return };
            if tx.send(m).await.is_err() {
                return;
            }
        }
    })
    .abort_handle();
    let local = conn.local_addr().map(|a| go_addr_string(&a)).unwrap_or_default();
    Ok(StunConn { conn, local, remote, other: None, rx: Mutex::new(rx), recv_task })
}

impl StunConn {
    async fn round_trip(&self, change: Option<u32>, to: SocketAddr) -> Result<Parsed, RtErr> {
        let msg = build_request(change);
        let dst = Address::Ip(to);
        self.conn.send_to(&msg, &dst).await.map_err(|e| RtErr::Write(e.to_string()))?;
        let mut rx = self.rx.lock().await;
        match tokio::time::timeout(NAT_TIMEOUT, rx.recv()).await {
            Ok(Some(m)) => Ok(m),
            Ok(None) => Err(RtErr::Closed),
            Err(_) => Err(RtErr::TimedOut),
        }
    }
}

fn rt_msg(e: &RtErr) -> String {
    match e {
        RtErr::Closed => "error reading from response message channel".into(),
        RtErr::TimedOut => "timed out waiting for response".into(),
        RtErr::Write(s) => s.clone(),
    }
}

fn s(a: &Option<SocketAddr>) -> String {
    a.map(|a| go_addr_string(&a)).unwrap_or_else(|| "<nil>".into())
}

async fn mapping_tests(conn: Arc<dyn Datagram>, addr: &str) -> MapType {
    let mut c = match connect(conn, addr).await {
        Ok(c) => c,
        Err(e) => {
            crate::dlog!("NAT MAP TEST | cannot connect to stun server: {}", e);
            return MapType::Failed;
        }
    };
    let r1 = match c.round_trip(None, c.remote).await {
        Ok(r) => r,
        Err(e) => {
            crate::dlog!("NAT MAP TEST | TEST I Failed: {}", rt_msg(&e));
            return MapType::Failed;
        }
    };
    let (Some(x1), Some(o1)) = (r1.xor, r1.other) else {
        crate::dlog!("NAT MAP TEST | TEST I Failed: no other address");
        return MapType::Failed;
    };
    let other = match resolve_udp4(&go_addr_string(&o1)).await {
        Ok(a) => a,
        Err(e) => {
            crate::dlog!("NAT MAP TEST | TEST I Resolve Failed: {}", e);
            return MapType::Failed;
        }
    };
    c.other = Some(other);
    if go_addr_string(&x1) == c.local {
        return MapType::NoNat;
    }
    let mut oaddr = other;
    oaddr.set_port(c.remote.port());
    let r2 = match c.round_trip(None, oaddr).await {
        Ok(r) => r,
        Err(e) => {
            crate::dlog!("NAT MAP TEST | TEST II Failed: {}", rt_msg(&e));
            return MapType::Failed;
        }
    };
    if s(&r2.xor) == s(&r1.xor) {
        return MapType::Independent;
    }
    let r3 = match c.round_trip(None, other).await {
        Ok(r) => r,
        Err(e) => {
            crate::dlog!("NAT MAP TEST | TEST III Failed: {}", rt_msg(&e));
            return MapType::Failed;
        }
    };
    if s(&r3.xor) == s(&r2.xor) {
        MapType::AddrIndependent
    } else {
        MapType::AddrPortIndependent
    }
}

async fn filtering_tests(conn: Arc<dyn Datagram>, addr: &str) -> FilterType {
    let mut c = match connect(conn, addr).await {
        Ok(c) => c,
        Err(e) => {
            crate::dlog!("NAT FLT TEST | cannot connect to stun server: {}", e);
            return FilterType::Failed;
        }
    };
    let r = match c.round_trip(None, c.remote).await {
        Ok(r) => r,
        Err(e) => {
            crate::dlog!("NAT FLT TEST | TEST I Failed: {}", rt_msg(&e));
            return FilterType::Failed;
        }
    };
    let (Some(_), Some(o)) = (r.xor, r.other) else {
        crate::dlog!("NAT FLT TEST | TEST I Failed: no other address");
        return FilterType::Failed;
    };
    match resolve_udp4(&go_addr_string(&o)).await {
        Ok(a) => c.other = Some(a),
        Err(e) => {
            crate::dlog!("NAT FLT TEST | TEST I Failed: {}", e);
            return FilterType::Failed;
        }
    }
    match c.round_trip(Some(0x06), c.remote).await {
        Ok(_) => return FilterType::Independent,
        Err(RtErr::TimedOut) => {}
        Err(e) => {
            crate::dlog!("NAT FLT TEST | TEST II Failed: {}", rt_msg(&e));
            return FilterType::Failed;
        }
    }
    match c.round_trip(Some(0x02), c.remote).await {
        Ok(_) => FilterType::AddrIndependent,
        Err(RtErr::TimedOut) => FilterType::AddrPortIndependent,
        Err(_) => FilterType::Failed,
    }
}

pub async fn run(proxy: &ArcVendor, stun_url: &str) -> String {
    let mut url = stun_url.trim().to_string();
    if url.is_empty() {
        url = DEFAULT_STUN_SERVER.to_string();
    }
    let addr = trim_left_cutset(&url, "udp://");
    let (p1, p2) = (proxy.clone(), proxy.clone());
    let (u1, u2) = (url.clone(), url.clone());
    let (a1, a2) = (addr.clone(), addr);
    let m = tokio::spawn(async move {
        match p1.dial_udp(&u1).await {
            Ok(d) => {
                let d: Arc<dyn Datagram> = Arc::from(d);
                let r = mapping_tests(d.clone(), &a1).await;
                let _ = d.close().await;
                r
            }
            Err(_) => MapType::Failed,
        }
    });
    let f = tokio::spawn(async move {
        match p2.dial_udp(&u2).await {
            Ok(d) => {
                let d: Arc<dyn Datagram> = Arc::from(d);
                let r = filtering_tests(d.clone(), &a2).await;
                let _ = d.close().await;
                r
            }
            Err(_) => FilterType::Failed,
        }
    });
    let m = m.await.unwrap_or(MapType::Failed);
    let f = f.await.unwrap_or(FilterType::Failed);
    nat_type_to_string(m, f).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Idle;
    #[async_trait::async_trait]
    impl Datagram for Idle {
        async fn send_to(&self, b: &[u8], _: &Address) -> std::io::Result<usize> {
            Ok(b.len())
        }
        async fn recv_from(&self, _: &mut [u8]) -> std::io::Result<(usize, Address)> {
            std::future::pending().await
        }
    }

    /// Regression: the receive loop used to keep the association alive after
    /// the test, leaking two proxy connections per tested node.
    #[tokio::test]
    async fn stun_conn_releases_association() {
        let d: Arc<dyn Datagram> = Arc::new(Idle);
        let c = connect(d.clone(), "127.0.0.1:3478").await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(Arc::strong_count(&d), 3);
        drop(c);
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(Arc::strong_count(&d), 1);
    }

    #[test]
    fn cutset() {
        assert_eq!(trim_left_cutset("udp://stun.l.google.com:19302", "udp://"), "stun.l.google.com:19302");
        assert_eq!(trim_left_cutset("udp://dup.example:1", "udp://"), ".example:1");
    }

    #[test]
    fn xor_roundtrip() {
        let tx = [7u8; 12];
        let mut msg = vec![0x01, 0x01, 0, 12];
        msg.extend_from_slice(&MAGIC.to_be_bytes());
        msg.extend_from_slice(&tx);
        msg.extend_from_slice(&[0x00, 0x20, 0, 8, 0, 1]);
        let port = 3478u16 ^ 0x2112;
        msg.extend_from_slice(&port.to_be_bytes());
        let ip = [1u8 ^ 0x21, 2 ^ 0x12, 3 ^ 0xA4, 4 ^ 0x42];
        msg.extend_from_slice(&ip);
        let p = decode(&msg).unwrap();
        assert_eq!(p.xor.unwrap().to_string(), "1.2.3.4:3478");
    }
}
