//! hysteria2 "realm" client (sing-quic `hysteria2/realm` + `Client.offerNewRealm`):
//! STUN discovery of the local mapped addresses, a `POST /v1/{realm}/connect`
//! to the control server, UDP hole punching towards the addresses it returns,
//! and then QUIC over the punched socket.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;

use proxy_core::addr::split_host_port;
use proxy_core::dialer::{self, DialOpts};
use proxy_core::opts::{OptError, OptResult, Opts};
use proxy_core::outbound::io_err;
use proxy_core::tls::{TlsClient, TlsOptions};

use crate::util;

const STUN_MAGIC: u32 = 0x2112A442;
const PUNCH_MAGIC: [u8; 8] = *b"HYRLMv1\0";
const SALT: usize = 8;
const MIN_BODY: usize = 8 + 1 + 16;
const MAX_PADDING: usize = 1024;
const PUNCH_HELLO: u8 = 1;
const PUNCH_ACK: u8 = 2;
const PUNCH_TIMEOUT: Duration = Duration::from_secs(10);
const PUNCH_INTERVAL: Duration = Duration::from_millis(100);

pub struct RealmCfg {
    https: bool,
    host: String,
    port: u16,
    base_path: String,
    token: String,
    realm_id: String,
    stun: Vec<String>,
    tls: Option<TlsClient>,
    tls_name: String,
}

impl RealmCfg {
    pub fn parse(r: &Opts<'_>) -> OptResult<RealmCfg> {
        let url = r.string("server-url")?;
        if url.is_empty() {
            return Err(OptError("create control client: control server URL is required".into()));
        }
        let url = url.trim_end_matches('/').to_string();
        let (https, rest) = if let Some(x) = url.strip_prefix("https://") {
            (true, x)
        } else if let Some(x) = url.strip_prefix("http://") {
            (false, x)
        } else {
            return Err(OptError(format!("unsupported realm server url: {url}")));
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].to_string()),
            None => (rest, String::new()),
        };
        let (host, port) = match split_host_port(authority) {
            Ok((h, p)) => (h, p),
            Err(_) => (authority.trim_start_matches('[').trim_end_matches(']').to_string(), if https { 443 } else { 80 }),
        };
        let mut tls_opts = TlsOptions::from_opts(r, "sni")?;
        let sni = r.string("sni")?;
        tls_opts.server_name = if sni.is_empty() { host.clone() } else { sni };
        // net/http with ForceAttemptHTTP2 offers h2 when no ALPN is given
        if tls_opts.alpn.is_empty() {
            tls_opts.alpn = vec!["h2".into(), "http/1.1".into()];
        }
        let tls = tls_opts.build()?;
        Ok(RealmCfg {
            https,
            host,
            port,
            base_path: path,
            token: r.string("token")?,
            realm_id: r.string("realm-id")?,
            stun: r.str_list("stun-servers")?,
            tls: if https { Some(tls) } else { None },
            tls_name: tls_opts.server_name,
        })
    }
}

// ------------------------------------------------------------ STUN

fn stun_request() -> ([u8; 20], [u8; 12]) {
    let mut tid = [0u8; 12];
    util::secure_random(&mut tid);
    let mut raw = [0u8; 20];
    raw[0..2].copy_from_slice(&1u16.to_be_bytes());
    raw[4..8].copy_from_slice(&STUN_MAGIC.to_be_bytes());
    raw[8..20].copy_from_slice(&tid);
    (raw, tid)
}

/// Returns (transaction id, XOR-MAPPED-ADDRESS) of a STUN response.
pub fn stun_parse(b: &[u8]) -> Option<([u8; 12], Option<SocketAddr>)> {
    if b.len() < 20 || u32::from_be_bytes([b[4], b[5], b[6], b[7]]) != STUN_MAGIC {
        return None;
    }
    let al = u16::from_be_bytes([b[2], b[3]]) as usize;
    if b.len() < 20 + al {
        return None;
    }
    let mut tid = [0u8; 12];
    tid.copy_from_slice(&b[8..20]);
    let mut body = &b[20..20 + al];
    while body.len() >= 4 {
        let t = u16::from_be_bytes([body[0], body[1]]);
        let vl = u16::from_be_bytes([body[2], body[3]]) as usize;
        let padded = (vl + 3) & !3;
        if 4 + padded > body.len() {
            return Some((tid, None));
        }
        let v = &body[4..4 + vl];
        body = &body[4 + padded..];
        if t != 0x0020 {
            continue;
        }
        if v.len() < 4 {
            return Some((tid, None));
        }
        let port = u16::from_be_bytes([v[2], v[3]]) ^ (STUN_MAGIC >> 16) as u16;
        let mut key = [0u8; 16];
        key[..4].copy_from_slice(&STUN_MAGIC.to_be_bytes());
        key[4..].copy_from_slice(&tid);
        let ip = match (v[1], v.len()) {
            (1, 8) => IpAddr::V4(Ipv4Addr::new(v[4] ^ key[0], v[5] ^ key[1], v[6] ^ key[2], v[7] ^ key[3])),
            (2, 20) => {
                let mut o = [0u8; 16];
                for i in 0..16 {
                    o[i] = v[4 + i] ^ key[i];
                }
                IpAddr::V6(Ipv6Addr::from(o))
            }
            _ => return Some((tid, None)),
        };
        return Some((tid, Some(SocketAddr::new(ip, port))));
    }
    Some((tid, None))
}

async fn resolve_stun(servers: &[String], dial: &DialOpts, v4: bool, v6: bool) -> io::Result<Vec<SocketAddr>> {
    let mut out = Vec::new();
    for s in servers {
        let (host, port) = match split_host_port(s) {
            Ok((h, p)) => (h, p),
            Err(_) => (s.clone(), 3478),
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            let ip = match ip {
                IpAddr::V6(x) => x.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(x)),
                x => x,
            };
            if (ip.is_ipv4() && v4) || (ip.is_ipv6() && v6) {
                out.push(SocketAddr::new(ip, port));
            }
            continue;
        }
        let ips = dialer::resolve(&host, dial)
            .await
            .map_err(|e| io_err(format!("resolve STUN servers: resolve STUN server: {s}: {e}")))?;
        for ip in ips {
            if (ip.is_ipv4() && v4) || (ip.is_ipv6() && v6) {
                out.push(SocketAddr::new(ip, port));
            }
        }
    }
    Ok(out)
}

async fn discover(sock: &UdpSocket, servers: &[SocketAddr]) -> io::Result<Vec<SocketAddr>> {
    if servers.is_empty() {
        return Err(io_err("no STUN servers"));
    }
    let reqs: Vec<(SocketAddr, [u8; 20], [u8; 12])> = servers
        .iter()
        .map(|s| {
            let (raw, tid) = stun_request();
            (*s, raw, tid)
        })
        .collect();
    let mut pending: HashSet<[u8; 12]> = reqs.iter().map(|r| r.2).collect();
    let mut result: Vec<SocketAddr> = Vec::new();
    let mut last_err = None;
    let mut buf = [0u8; 1500];
    for attempt in [Duration::from_millis(500), Duration::from_secs(2), Duration::from_secs(4)] {
        if pending.is_empty() {
            break;
        }
        let mut sent = 0;
        for (s, raw, tid) in &reqs {
            if pending.contains(tid) {
                match sock.send_to(raw, s).await {
                    Ok(_) => sent += 1,
                    Err(e) => last_err = Some(e),
                }
            }
        }
        if sent == 0 && last_err.is_none() {
            last_err = Some(io_err("no STUN requests sent"));
        }
        let deadline = tokio::time::Instant::now() + attempt;
        while !pending.is_empty() {
            match tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await {
                Err(_) => break,
                Ok(Err(e)) => return Err(io_err(format!("read STUN response: {e}"))),
                Ok(Ok((n, _))) => {
                    let Some((tid, addr)) = stun_parse(&buf[..n]) else { continue };
                    if !pending.remove(&tid) {
                        continue;
                    }
                    if let Some(a) = addr {
                        if !result.contains(&a) {
                            result.push(a);
                        }
                    }
                }
            }
        }
    }
    if !result.is_empty() {
        return Ok(result);
    }
    Err(last_err.unwrap_or_else(|| io_err("no STUN responses received")))
}

// ------------------------------------------------------------ punch

#[derive(Clone, Copy)]
pub struct PunchMeta {
    nonce: [u8; 16],
    key: [u8; 32],
}

fn xor_obfs(key: &[u8; 32], salt: &[u8], body: &mut [u8]) {
    let mut h = Sha256::new();
    h.update(key);
    h.update(salt);
    let k: [u8; 32] = h.finalize().into();
    for (i, b) in body.iter_mut().enumerate() {
        *b ^= k[i % 32];
    }
}

pub fn encode_punch(t: u8, m: &PunchMeta) -> Vec<u8> {
    let mut rnd = [0u8; SALT + 2];
    util::secure_random(&mut rnd);
    let pad = ((rnd[SALT] as usize) << 8 | rnd[SALT + 1] as usize) % (MAX_PADDING + 1);
    let mut p = vec![0u8; SALT + MIN_BODY + pad];
    p[..SALT].copy_from_slice(&rnd[..SALT]);
    p[SALT..SALT + 8].copy_from_slice(&PUNCH_MAGIC);
    p[SALT + 8] = t;
    p[SALT + 9..SALT + 25].copy_from_slice(&m.nonce);
    util::secure_random(&mut p[SALT + MIN_BODY..]);
    let (salt, body) = p.split_at_mut(SALT);
    xor_obfs(&m.key, salt, body);
    p
}

pub fn decode_punch(d: &[u8], m: &PunchMeta) -> Option<u8> {
    if d.len() < SALT + MIN_BODY || d.len() > SALT + MIN_BODY + MAX_PADDING {
        return None;
    }
    let mut body = d[SALT..].to_vec();
    xor_obfs(&m.key, &d[..SALT], &mut body);
    if body[..8] != PUNCH_MAGIC {
        return None;
    }
    let t = body[8];
    if t != PUNCH_HELLO && t != PUNCH_ACK {
        return None;
    }
    if body[9..25] != m.nonce {
        return None;
    }
    Some(t)
}

fn candidates(peers: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for a in peers {
        if a.port() == 0 || !seen.insert(*a) {
            continue;
        }
        out.push(*a);
    }
    // symmetric NAT port prediction (IPv4 only)
    let mut by_ip: HashMap<IpAddr, Vec<u16>> = HashMap::new();
    for a in &out {
        if a.is_ipv4() {
            by_ip.entry(a.ip()).or_default().push(a.port());
        }
    }
    let mut extra = Vec::new();
    for (ip, mut ports) in by_ip {
        ports.sort_unstable();
        ports.dedup();
        if ports.len() < 2 || ports.windows(2).any(|w| w[1] - w[0] > 4) {
            continue;
        }
        let start = ports[0] as u32;
        let end = (ports[ports.len() - 1] as u32 + 4).min(65535);
        let mut added = 0;
        let mut p = start;
        while p <= end && added < 32 {
            let a = SocketAddr::new(ip, p as u16);
            if seen.insert(a) {
                extra.push(a);
                added += 1;
            }
            p += 1;
        }
    }
    out.extend(extra);
    out
}

async fn punch(sock: &UdpSocket, peers: &[SocketAddr], m: &PunchMeta) -> io::Result<SocketAddr> {
    let cands = candidates(peers);
    if cands.is_empty() {
        return Err(io_err("no compatible peer addresses"));
    }
    let end = Instant::now() + PUNCH_TIMEOUT;
    let mut next = Instant::now();
    let mut buf = vec![0u8; SALT + MIN_BODY + MAX_PADDING + 16];
    loop {
        let now = Instant::now();
        if now >= end {
            return Err(io_err("punch timeout: context deadline exceeded"));
        }
        if now >= next {
            for c in &cands {
                let _ = sock.send_to(&encode_punch(PUNCH_HELLO, m), c).await;
            }
            next = now + PUNCH_INTERVAL;
        }
        let wait = next.min(end).saturating_duration_since(Instant::now());
        match tokio::time::timeout(wait, sock.recv_from(&mut buf)).await {
            Err(_) => continue,
            Ok(Err(e)) => return Err(io_err(format!("punch read: {e}"))),
            Ok(Ok((n, from))) => {
                let from = match from {
                    SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
                        Some(v4) => SocketAddr::new(v4.into(), v6.port()),
                        None => from,
                    },
                    f => f,
                };
                let Some(t) = decode_punch(&buf[..n], m) else { continue };
                if t == PUNCH_HELLO {
                    let _ = sock.send_to(&encode_punch(PUNCH_ACK, m), from).await;
                }
                return Ok(from);
            }
        }
    }
}

// ------------------------------------------------------------ control HTTP

#[derive(Serialize)]
struct PunchWire<'a> {
    addresses: Vec<String>,
    nonce: &'a str,
    obfs: &'a str,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PunchWireIn {
    addresses: Vec<String>,
    nonce: String,
    obfs: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ErrorWire {
    error: String,
    message: String,
}

/// Go `url.PathEscape`.
fn path_escape(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        let keep = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'$' | b'&' | b'+' | b'=' | b':' | b'@');
        if keep {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

fn addr_string(a: &SocketAddr) -> String {
    a.to_string()
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

async fn http_post(cfg: &RealmCfg, dial: &DialOpts, path: &str, body: &[u8]) -> io::Result<(u16, Vec<u8>)> {
    let tcp = dialer::connect_tcp(&cfg.host, cfg.port, dial).await?;
    let authority = if (cfg.https && cfg.port == 443) || (!cfg.https && cfg.port == 80) {
        cfg.host.clone()
    } else {
        proxy_core::addr::join_host_port(&cfg.host, cfg.port)
    };
    let mut io: Box<dyn Io> = Box::new(tcp);
    let mut h2 = false;
    if let Some(tls) = &cfg.tls {
        let s = tls.connect(&cfg.tls_name, io).await?;
        h2 = s.get_ref().1.alpn_protocol() == Some(b"h2");
        io = Box::new(s);
    }
    if h2 {
        return h2_post(io, cfg, &authority, path, body).await;
    }
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Go-http-client/1.1\r\nContent-Length: {}\r\nContent-Type: application/json\r\n",
        body.len()
    );
    if !cfg.token.is_empty() {
        req.push_str(&format!("Authorization: Bearer {}\r\n", cfg.token));
    }
    req.push_str("Connection: close\r\n\r\n");
    let mut out = req.into_bytes();
    out.extend_from_slice(body);
    io.write_all(&out).await?;
    io.flush().await?;
    let mut resp = Vec::new();
    let mut tmp = [0u8; 4096];
    let hdr_end = loop {
        let n = io.read(&mut tmp).await?;
        if n == 0 {
            return Err(io_err("realm: unexpected EOF"));
        }
        resp.extend_from_slice(&tmp[..n]);
        if let Some(p) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if resp.len() > 64 * 1024 {
            return Err(io_err("realm: response header too long"));
        }
    };
    let head = String::from_utf8_lossy(&resp[..hdr_end]).into_owned();
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| io_err("realm: malformed HTTP response"))?;
    let mut clen = None;
    let mut chunked = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim();
            if k == "content-length" {
                clen = v.parse::<usize>().ok();
            } else if k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked") {
                chunked = true;
            }
        }
    }
    let mut body_buf = resp[hdr_end..].to_vec();
    if let Some(l) = clen {
        while body_buf.len() < l {
            let n = io.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            body_buf.extend_from_slice(&tmp[..n]);
        }
        body_buf.truncate(l);
    } else {
        loop {
            let n = io.read(&mut tmp).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            body_buf.extend_from_slice(&tmp[..n]);
            if body_buf.len() > 1 << 20 {
                break;
            }
        }
        if chunked {
            body_buf = dechunk(&body_buf);
        }
    }
    Ok((status, body_buf))
}

fn dechunk(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < b.len() {
        let Some(e) = b[p..].windows(2).position(|w| w == b"\r\n") else { break };
        let line = String::from_utf8_lossy(&b[p..p + e]).into_owned();
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).unwrap_or(0);
        p += e + 2;
        if size == 0 || p + size > b.len() {
            break;
        }
        out.extend_from_slice(&b[p..p + size]);
        p += size + 2;
    }
    out
}

async fn h2_post(io: Box<dyn Io>, cfg: &RealmCfg, authority: &str, path: &str, body: &[u8]) -> io::Result<(u16, Vec<u8>)> {
    let e = |x: h2::Error| io_err(format!("realm h2: {x}"));
    let (client, conn) = h2::client::handshake(io).await.map_err(e)?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut client = client.ready().await.map_err(e)?;
    let mut b = http::Request::builder()
        .method("POST")
        .uri(format!("https://{authority}{path}"))
        .header("content-type", "application/json")
        .header("content-length", body.len().to_string())
        .header("user-agent", "Go-http-client/2.0");
    if !cfg.token.is_empty() {
        b = b.header("authorization", format!("Bearer {}", cfg.token));
    }
    let req = b.body(()).map_err(|x| io_err(x.to_string()))?;
    let (resp, mut stream) = client.send_request(req, false).map_err(e)?;
    stream.send_data(bytes::Bytes::copy_from_slice(body), true).map_err(e)?;
    let resp = resp.await.map_err(e)?;
    let status = resp.status().as_u16();
    let mut rb = resp.into_body();
    let mut out = Vec::new();
    while let Some(chunk) = rb.data().await {
        let chunk = chunk.map_err(e)?;
        let _ = rb.flow_control().release_capacity(chunk.len());
        out.extend_from_slice(&chunk);
        if out.len() > 1 << 20 {
            break;
        }
    }
    Ok((status, out))
}

async fn control_connect(cfg: &RealmCfg, dial: &DialOpts, local: &[SocketAddr], m: &PunchMeta) -> io::Result<(Vec<SocketAddr>, PunchMeta)> {
    let nonce = hex(&m.nonce);
    let obfs = hex(&m.key);
    let body = serde_json::to_vec(&PunchWire { addresses: local.iter().map(addr_string).collect(), nonce: &nonce, obfs: &obfs })
        .map_err(|e| io_err(e.to_string()))?;
    let path = format!("{}/v1/{}/connect", cfg.base_path, path_escape(&cfg.realm_id));
    let (status, rb) = http_post(cfg, dial, &path, &body).await.map_err(|e| io_err(format!("realm connect: connect: {e}")))?;
    if !(200..300).contains(&status) {
        let ew: ErrorWire = serde_json::from_slice(&rb).unwrap_or_default();
        let msg = if ew.message.is_empty() {
            format!("control {status}/{}", ew.error)
        } else {
            format!("control {status}/{}: {}", ew.error, ew.message)
        };
        return Err(io_err(format!("realm connect: connect: {msg}")));
    }
    let w: PunchWireIn =
        serde_json::from_slice(&rb).map_err(|e| io_err(format!("realm connect: connect: decode response: {e}")))?;
    let n = unhex(&w.nonce).filter(|v| v.len() == 16).ok_or_else(|| io_err("decode connect response metadata: invalid nonce"))?;
    let k = unhex(&w.obfs).filter(|v| v.len() == 32).ok_or_else(|| io_err("decode connect response metadata: invalid obfs"))?;
    let mut meta = PunchMeta { nonce: [0; 16], key: [0; 32] };
    meta.nonce.copy_from_slice(&n);
    meta.key.copy_from_slice(&k);
    let addrs = w
        .addresses
        .iter()
        .filter_map(|a| a.parse::<SocketAddr>().ok())
        .map(|a| match a {
            SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
                Some(v4) => SocketAddr::new(v4.into(), v6.port()),
                None => a,
            },
            x => x,
        })
        .collect();
    Ok((addrs, meta))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

/// Run discovery, the control request and the punch; returns the punched
/// socket and the peer (server) address.
pub async fn establish(cfg: &RealmCfg, dial: &DialOpts) -> io::Result<(UdpSocket, SocketAddr)> {
    // open one socket per family
    let mut fams: Vec<(bool, UdpSocket)> = Vec::new();
    let mut errs = Vec::new();
    for v4 in [true, false] {
        let ip: IpAddr = if v4 { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        match dialer::bind_udp_for(ip, dial).await {
            Ok(s) => fams.push((v4, s)),
            Err(e) => errs.push(e.to_string()),
        }
    }
    if fams.is_empty() {
        return Err(io_err(format!("listen UDP for realm: {}", errs.join("; "))));
    }
    let need4 = fams.iter().any(|f| f.0);
    let need6 = fams.iter().any(|f| !f.0);
    let servers = resolve_stun(&cfg.stun, dial, need4, need6).await?;
    // discovery per family (concurrently)
    let results = futures::future::join_all(fams.iter().map(|(v4, s)| {
        let list: Vec<SocketAddr> = servers.iter().copied().filter(|a| a.is_ipv4() == *v4).collect();
        async move { discover(s, &list).await }
    }))
    .await;
    let mut surviving = Vec::new();
    let mut local = Vec::new();
    let mut errs = Vec::new();
    for ((v4, s), r) in fams.into_iter().zip(results) {
        match r {
            Ok(a) => {
                local.extend(a);
                surviving.push((v4, Arc::new(s)));
            }
            Err(e) => errs.push(format!("{}: {e}", if v4 { "v4" } else { "v6" })),
        }
    }
    if surviving.is_empty() {
        return Err(io_err(format!("realm STUN discovery: {}", errs.join("; "))));
    }
    let mut meta = PunchMeta { nonce: [0; 16], key: [0; 32] };
    util::secure_random(&mut meta.nonce);
    util::secure_random(&mut meta.key);
    let (peers, pmeta) = control_connect(cfg, dial, &local, &meta).await?;
    // race the punch over the families
    let mut set = tokio::task::JoinSet::new();
    for (v4, s) in &surviving {
        let s = s.clone();
        let list: Vec<SocketAddr> = peers.iter().copied().filter(|a| a.is_ipv4() == *v4).collect();
        let v4 = *v4;
        set.spawn(async move { (v4, punch(&s, &list, &pmeta).await) });
    }
    let mut errs = Vec::new();
    while let Some(r) = set.join_next().await {
        let Ok((v4, r)) = r else { continue };
        match r {
            Ok(peer) => {
                set.abort_all();
                let idx = surviving.iter().position(|f| f.0 == v4).unwrap();
                let (_, s) = surviving.swap_remove(idx);
                drop(surviving);
                // wait for the other tasks to release their clones
                while set.join_next().await.is_some() {}
                let s = Arc::try_unwrap(s).map_err(|_| io_err("realm: socket still in use"))?;
                return Ok((s, peer));
            }
            Err(e) => errs.push(format!("{}: {e}", if v4 { "v4" } else { "v6" })),
        }
    }
    Err(io_err(format!("realm punch: {}", errs.join("; "))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn punch_packets() {
        let m = PunchMeta { nonce: [7; 16], key: [9; 32] };
        let p = encode_punch(PUNCH_HELLO, &m);
        assert!(p.len() >= SALT + MIN_BODY && p.len() <= SALT + MIN_BODY + MAX_PADDING);
        assert_eq!(decode_punch(&p, &m), Some(PUNCH_HELLO));
        let other = PunchMeta { nonce: [8; 16], key: [9; 32] };
        assert_eq!(decode_punch(&p, &other), None);
    }

    #[test]
    fn stun_xor_mapped() {
        let tid = [1u8; 12];
        let mut b = vec![0x01, 0x01, 0, 12];
        b.extend_from_slice(&STUN_MAGIC.to_be_bytes());
        b.extend_from_slice(&tid);
        // XOR-MAPPED-ADDRESS 192.0.2.1:32853
        let port = 32853u16 ^ 0x2112;
        let ip = [192u8 ^ 0x21, 0x12, 2 ^ 0xA4, 1 ^ 0x42];
        b.extend_from_slice(&[0, 0x20, 0, 8, 0, 1]);
        b.extend_from_slice(&port.to_be_bytes());
        b.extend_from_slice(&ip);
        let (t, a) = stun_parse(&b).unwrap();
        assert_eq!(t, tid);
        assert_eq!(a, Some("192.0.2.1:32853".parse().unwrap()));
    }

    #[test]
    fn helpers() {
        assert_eq!(path_escape("a b/c"), "a%20b%2Fc");
        assert_eq!(path_escape("local-interop"), "local-interop");
        let c = candidates(&["1.1.1.1:100".parse().unwrap(), "1.1.1.1:102".parse().unwrap()]);
        assert_eq!(c.len(), 2 + 5); // 100..=106 minus the two known
    }
}
