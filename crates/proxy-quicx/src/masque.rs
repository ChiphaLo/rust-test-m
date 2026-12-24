//! MASQUE (mihomo adapter/outbound/masque.go, transport/masque): Cloudflare
//! WARP's MASQUE endpoint. Both sides authenticate with pinned ECDSA keys:
//! the client presents a self-signed certificate for `private-key`, and every
//! certificate the server sends must carry `public-key`.
//!
//! - network h3 (default): HTTP/3 extended CONNECT with :protocol
//!   cf-connect-ip (RFC 9484 as Cloudflare runs it); IP packets travel in
//!   HTTP datagrams (quarter stream ID, context ID 0) after the client
//!   advertises routes to everything.
//! - network h2: HTTP/2 CONNECT with `cf-connect-proto: cf-connect-ip`; IP
//!   packets travel in DATAGRAM capsules (type 0) on the stream.
//! - network h3-l4proxy: plain HTTP/3 CONNECT to ip:port per TCP dial.
//!
//! In the IP modes a userspace stack (netstack.rs) terminates TCP and UDP
//! at `ip` / `ipv6`. The tunnel starts on the first dial and restarts after
//! it dies; the stack lives as long as the outbound.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use bytes::{Bytes, BytesMut};
use proxy_core::dialer::{connect_tcp, resolve, DialOpts};
use proxy_core::outbound::io_err;
use proxy_core::{Address, ArcOutbound, BoxDatagram, BoxStream, Datagram, OptError, OptResult, Opts, Outbound, OutboundInfo};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivateSec1KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::cert::{self, EcPublic};
use crate::h2tunnel;
use crate::h3::{self, FrameReader, FrameWriter, H3Conn, H3Stream};
use crate::netstack::{prepare_outgoing, valid_incoming, NetStack};
use crate::quic::{self, QuicConn, QuicParams};
use crate::varint;

const CONNECT_SNI: &str = "consumer-masque.cloudflareclient.com";
const L4_CONNECT_SNI: &str = "consumer-masque-proxy.cloudflareclient.com";
const CONNECT_URI: &str = "https://cloudflareaccess.com";
const SETTING_H3_DATAGRAM_00: u64 = 0x276;
/// mihomo's quic.Config InitialPacketSize for MASQUE.
const MASQUE_INITIAL_MTU: u16 = 1242;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Network {
    H3,
    H2,
    L4,
}

// ------------------------------------------------------------- TLS

#[derive(Debug)]
struct PinVerifier {
    pinned: EcPublic,
    skip: bool,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if self.skip {
            return Ok(ServerCertVerified::assertion());
        }
        let mut errs: Vec<&str> = Vec::new();
        for c in std::iter::once(end_entity).chain(intermediates.iter()) {
            let k = cert::cert_spki(c.as_ref()).ok().and_then(|s| cert::parse_spki(s).ok());
            match k {
                Some(Some(k)) if k == self.pinned => {}
                Some(Some(_)) => errs.push("x509: certificate is not valid: remote endpoint has a different public key than what we trust"),
                _ => errs.push("x509: cannot verify signature: algorithm unimplemented"),
            }
        }
        if errs.is_empty() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(errs.join("\n")))
        }
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &proxy_core::tls::provider().signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &proxy_core::tls::provider().signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        proxy_core::tls::provider().signature_verification_algorithms.supported_schemes()
    }
}

fn tls_config(cert: &[u8], key: &[u8], pinned: EcPublic, skip: bool, alpn: &str) -> OptResult<rustls::ClientConfig> {
    let mut cfg = rustls::ClientConfig::builder_with_provider(proxy_core::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| OptError(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinVerifier { pinned, skip }))
        .with_client_auth_cert(vec![CertificateDer::from(cert.to_vec())], PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(key.to_vec())))
        .map_err(|e| OptError(format!("failed to prepare TLS config: {e}")))?;
    cfg.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    Ok(cfg)
}

// ------------------------------------------------------------- options

struct Uri {
    scheme: String,
    host: String,
    path: String,
    templated: bool,
}

fn parse_uri(s: &str) -> Uri {
    let templated = s.contains('{');
    let (scheme, rest) = s.split_once("://").unwrap_or(("https", s));
    let (host, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let mut path = path.to_string();
    if path.is_empty() || path.starts_with('?') {
        path.insert(0, '/');
    }
    Uri { scheme: scheme.to_string(), host: host.to_string(), path, templated }
}

/// authorityFromURL: host:port, defaulting the port to 443.
fn authority_with_port(host: &str) -> String {
    let has_port = if let Some(rest) = host.strip_prefix('[') {
        rest.contains("]:")
    } else {
        host.matches(':').count() == 1
    };
    if has_port || host.is_empty() {
        host.to_string()
    } else {
        format!("{host}:443")
    }
}

struct DnsServer {
    addr: SocketAddr,
    tcp: bool,
}

fn parse_dns(list: &[String]) -> Vec<DnsServer> {
    let mut out = Vec::new();
    for s in list {
        let (tcp, rest) = if let Some(r) = s.strip_prefix("tcp://") {
            (true, r)
        } else if let Some(r) = s.strip_prefix("udp://") {
            (false, r)
        } else if s.contains("://") {
            log::warn!("[Masque] dns server {s}: only plain UDP/TCP servers are queried through the tunnel");
            continue;
        } else {
            (false, s.as_str())
        };
        let rest = rest.split('#').next().unwrap_or(rest);
        let addr = rest
            .parse::<SocketAddr>()
            .ok()
            .or_else(|| rest.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)));
        if let Some(addr) = addr {
            out.push(DnsServer { addr, tcp });
        }
    }
    out
}

struct Cfg {
    name: String,
    server: String,
    port: u16,
    dial: DialOpts,
    network: Network,
    tls: Arc<rustls::ClientConfig>,
    sni: String,
    uri: Uri,
    cc: String,
    cwnd: i64,
    bbr_profile: String,
    handshake_timeout: u64,
    dns: Vec<DnsServer>,
    has6: bool,
}

pub struct Masque {
    info: OutboundInfo,
    cfg: Arc<Cfg>,
    stack: Option<NetStack>,
    running: Arc<AtomicBool>,
    run_lock: tokio::sync::Mutex<Option<Tunnel>>,
    l4: tokio::sync::Mutex<Option<Arc<L4Conn>>>,
}

impl Drop for Masque {
    fn drop(&mut self) {
        if let Some(s) = &self.stack {
            s.close();
        }
    }
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let name = o.req_str("name")?;
    let server = o.req_str("server")?;
    let port = o.req_port("port")?;
    let priv_b64 = o.req_str("private-key")?;
    let pub_b64 = o.req_str("public-key")?;
    if o.int_or("handshake-timeout", 0)? < 0 {
        return Err(OptError("masque handshake timeout must be non-negative".into()));
    }
    let handshake_timeout = o.int_or("handshake-timeout", 0)? as u64;
    let ip_stack = o.map_or_empty("ip-stack")?;
    let mode = ip_stack.string("mode")?.to_ascii_lowercase();
    match mode.as_str() {
        "" | "auto" | "mips" => {}
        "gvisor" => return Err(OptError("gVisor IP stack requires the with_gvisor build tag".into())),
        m => return Err(OptError(format!("invalid IP stack mode {m:?}; expected auto, gvisor, or mips"))),
    }
    let stack_cc = ip_stack.string("congestion-controller")?.to_ascii_lowercase();
    match stack_cc.as_str() {
        "" | "cubic" | "reno" | "bbr" | "bbr3" => {}
        c => return Err(OptError(format!("invalid IP stack congestion controller {c:?}; expected cubic, reno, bbr, or bbr3"))),
    }
    let b64 = base64::engine::general_purpose::STANDARD;
    let priv_der = b64.decode(priv_b64.as_bytes()).map_err(|e| OptError(format!("failed to decode private key: {e}")))?;
    let key = cert::parse_sec1(&priv_der).map_err(|e| OptError(format!("failed to parse private key: {e}")))?;
    let pub_der = b64.decode(pub_b64.as_bytes()).map_err(|e| OptError(format!("failed to decode public key: {e}")))?;
    let pinned = match cert::parse_spki(&pub_der) {
        Ok(Some(k)) => k,
        Ok(None) => return Err(OptError("failed to assert public key as ECDSA".into())),
        Err(e) => return Err(OptError(format!("failed to parse public key: {e}"))),
    };
    let network = match o.string("network")?.as_str() {
        "h2" => Network::H2,
        "h3-l4proxy" => Network::L4,
        _ => Network::H3,
    };
    let uri = {
        let u = o.string("uri")?;
        parse_uri(if u.is_empty() { CONNECT_URI } else { &u })
    };
    let mut sni = o.string("sni")?;
    if sni.is_empty() {
        sni = if network == Network::L4 { L4_CONNECT_SNI.into() } else { CONNECT_SNI.into() };
    }
    let cert_der = cert::self_signed(&key).map_err(|e| OptError(format!("failed to prepare TLS config: {e}")))?;
    let tls = tls_config(&cert_der, &key.sec1, pinned, o.flag("skip-cert-verify")?, if network == Network::H2 { "h2" } else { "h3" })?;
    let mut mtu = o.int_or("mtu", 0)?;
    if mtu == 0 {
        mtu = 1280;
    }
    let mut udp = o.flag("udp")?;
    let mut has6 = false;
    let stack = if network == Network::L4 {
        if udp {
            log::warn!("[Masque]({name}) L4 proxy mode is not supported for UDP");
            udp = false;
        }
        has6 = true;
        None
    } else {
        let mut prefixes: Vec<(IpAddr, u8)> = Vec::new();
        for (key, def_bits) in [("ip", 32u8), ("ipv6", 128u8)] {
            let s = o.string(key)?;
            if s.is_empty() {
                continue;
            }
            let (a, b) = match s.split_once('/') {
                Some((a, b)) => (a.to_string(), b.parse::<u8>().ok()),
                None => (s.clone(), Some(def_bits)),
            };
            let ip: IpAddr = a.parse().map_err(|_| OptError(format!("{} address parse error: netip.ParsePrefix({s:?}): ParseAddr({a:?}): unable to parse IP", if key == "ip" { "ip" } else { "ipv6" })))?;
            let bits = b.filter(|b| *b <= if ip.is_ipv4() { 32 } else { 128 }).ok_or_else(|| OptError(format!("{key} address parse error: netip.ParsePrefix({s:?}): bad bits")))?;
            let ip = match ip {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
                v4 => v4,
            };
            if ip.is_ipv6() {
                has6 = true;
            }
            prefixes.push((ip, bits));
        }
        if prefixes.is_empty() {
            return Err(OptError("missing local address".into()));
        }
        Some(NetStack::new(&prefixes, mtu as usize, &stack_cc))
    };
    let dns = if o.flag("remote-dns-resolve")? { parse_dns(&o.str_list("dns")?) } else { Vec::new() };
    let _ = o.string("name-cert-verify")?;
    let cfg = Arc::new(Cfg {
        name: name.clone(),
        server: server.clone(),
        port,
        dial: DialOpts::from_opts(o)?,
        network,
        tls: Arc::new(tls),
        sni,
        uri,
        cc: o.string("congestion-controller")?,
        cwnd: o.int_or("cwnd", 0)?,
        bbr_profile: o.string("bbr-profile")?,
        handshake_timeout,
        dns,
        has6,
    });
    Ok(Arc::new(Masque {
        info: OutboundInfo { name, addr: proxy_core::addr::join_host_port(&server, port), kind: "Masque", udp },
        cfg,
        stack,
        running: Arc::new(AtomicBool::new(false)),
        run_lock: tokio::sync::Mutex::new(None),
        l4: tokio::sync::Mutex::new(None),
    }))
}

// ------------------------------------------------------------- tunnel

struct Tunnel {
    tasks: Vec<tokio::task::JoinHandle<()>>,
    _keep: Box<dyn std::any::Any + Send + Sync>,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

async fn dial_quic(cfg: &Cfg, datagrams: bool) -> io::Result<QuicConn> {
    let params = QuicParams {
        datagrams,
        initial_mtu: MASQUE_INITIAL_MTU,
        keep_alive: Some(Duration::from_secs(30)),
        cc: quic::cc_factory(&cfg.cc, cfg.cwnd, &cfg.bbr_profile),
        ..Default::default()
    };
    let mut client = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(cfg.tls.clone()).map_err(quic::quic_err)?,
    ));
    client.transport_config(Arc::new(params.transport()));
    quic::connect(quic::DialSpec {
        server: &cfg.server,
        port: cfg.port,
        dial: &cfg.dial,
        server_name: &cfg.sni,
        client,
        cid_len: 20,
        v2: false,
    })
    .await
    .map_err(|e| {
        if e.to_string().contains("0x131") || e.to_string().contains("access denied") {
            io_err("login failed! Please double-check if your tls key and cert is enrolled in the Cloudflare Access service")
        } else {
            e
        }
    })
}

fn route_advertisement() -> Vec<u8> {
    let mut body = Vec::with_capacity(44);
    body.push(4);
    body.extend_from_slice(&[0, 0, 0, 0]);
    body.extend_from_slice(&[255, 255, 255, 255]);
    body.push(0);
    body.push(6);
    body.extend_from_slice(&[0u8; 16]);
    body.extend_from_slice(&[255u8; 16]);
    body.push(0);
    let mut c = Vec::with_capacity(48);
    varint::put(&mut c, 3);
    varint::put(&mut c, body.len() as u64);
    c.extend_from_slice(&body);
    c
}

/// `send_datagram_wait`, re-armed periodically: quinn can miss the wake-up
/// when the buffer drains between its failed attempt and its wait.
async fn send_datagram(conn: &quinn::Connection, d: Bytes) -> Result<(), quinn::SendDatagramError> {
    loop {
        match tokio::time::timeout(Duration::from_millis(50), conn.send_datagram_wait(d.clone())).await {
            Ok(r) => return r,
            Err(_) => continue,
        }
    }
}

/// HTTP/3 CONNECT-IP (ConnectTunnel).
async fn start_h3(cfg: &Cfg, stack: NetStack, running: Arc<AtomicBool>) -> io::Result<Tunnel> {
    if cfg.uri.templated {
        return Err(io_err("failed to dial connect-ip: connect-ip: IP flow forwarding not supported"));
    }
    let q = dial_quic(cfg, true).await?;
    let h3c = H3Conn::new(q.conn.clone(), &[(h3::SETTING_MAX_FIELD_SECTION_SIZE, 10 << 20), (h3::SETTING_H3_DATAGRAM, 1), (SETTING_H3_DATAGRAM_00, 1)]).await?;
    let settings = h3c.peer_settings().await?;
    if !settings.datagrams() {
        return Err(io_err("failed to dial connect-ip: connect-ip: server didn't enable datagrams"));
    }
    let fields = [
        (":authority", cfg.uri.host.as_str()),
        (":method", "CONNECT"),
        (":path", cfg.uri.path.as_str()),
        (":scheme", cfg.uri.scheme.as_str()),
        (":protocol", "cf-connect-ip"),
        ("capsule-protocol", "?1"),
    ];
    let (send, recv) = h3c.send_request(&fields, false).await?;
    let stream_id = u64::from(send.id());
    let mut reader = FrameReader::new(recv);
    let mut writer = FrameWriter::new(send);
    let resp = reader.read_response().await?;
    if !(200..300).contains(&resp.status) {
        return Err(io_err(format!("failed to dial connect-ip: connect-ip: server responded with {}", resp.status)));
    }
    writer.write_frame(&route_advertisement()).await?;
    if resp.status != 200 {
        return Err(io_err(format!("failed to dial connect-ip: {}", resp.status)));
    }
    let conn = q.conn.clone();
    let mut prefix = Vec::with_capacity(9);
    varint::put(&mut prefix, stream_id / 4);
    let qsid = prefix.clone();
    prefix.push(0); // context ID 0
    let mut tasks = Vec::new();
    // The largest IP packet a datagram can always carry: quinn never goes
    // below the initial MTU (1242), so TCP segments are clamped to that and
    // never depend on path MTU discovery or black-hole fallback.
    let base_ip = {
        let cur = conn.stats().path.current_mtu as usize;
        conn.max_datagram_size().unwrap_or(1150).saturating_sub(cur.saturating_sub(MASQUE_INITIAL_MTU as usize)).saturating_sub(prefix.len())
    };
    stack.set_tunnel_limit(Some(base_ip));
    // downlink: datagrams into the stack
    {
        let conn = conn.clone();
        let stack = stack.clone();
        let running = running.clone();
        tasks.push(tokio::spawn(async move {
            while let Ok(d) = conn.read_datagram().await {
                let Some((q, n)) = varint::get(&d) else { continue };
                if d[..n] != qsid[..] || q != stream_id / 4 {
                    continue;
                }
                let Some((ctx, m)) = varint::get(&d[n..]) else { continue };
                if ctx != 0 {
                    continue;
                }
                let p = &d[n + m..];
                if valid_incoming(p) {
                    stack.input(std::iter::once(p.to_vec()));
                }
            }
            running.store(false, Ordering::Release);
        }));
    }
    // uplink: stack output as datagrams
    {
        let conn = conn.clone();
        let stack = stack.clone();
        let running = running.clone();
        tasks.push(tokio::spawn(async move {
            let mut batch = Vec::new();
            let mut d = BytesMut::with_capacity(64 << 10);
            'outer: loop {
                if !stack.next_output(&mut batch).await {
                    break;
                }
                for mut p in batch.drain(..) {
                    if prepare_outgoing(&mut p).is_none() {
                        continue;
                    }
                    if d.capacity() < prefix.len() + p.len() {
                        d.reserve(64 << 10);
                    }
                    d.extend_from_slice(&prefix);
                    d.extend_from_slice(&p);
                    let dg = d.split().freeze();
                    // quic-go SendDatagram blocks while its queue is full and
                    // drops what does not fit the current path MTU
                    match send_datagram(&conn, dg).await {
                        Ok(()) | Err(quinn::SendDatagramError::TooLarge) => {}
                        Err(_) => break 'outer,
                    }
                }
            }
            running.store(false, Ordering::Release);
        }));
    }
    // capsules from the server (address assignment, routes): drained
    {
        let running = running.clone();
        tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut s = H3Stream { reader, writer, _keep: None };
            loop {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            running.store(false, Ordering::Release);
        }));
    }
    {
        let conn = conn.clone();
        let running = running.clone();
        tasks.push(tokio::spawn(async move {
            conn.closed().await;
            running.store(false, Ordering::Release);
        }));
    }
    Ok(Tunnel { tasks, _keep: Box::new((h3c, q)) })
}

/// HTTP/2 CONNECT-IP with DATAGRAM capsules (ConnectTunnelH2).
async fn start_h2(cfg: &Cfg, stack: NetStack, running: Arc<AtomicBool>) -> io::Result<Tunnel> {
    if cfg.uri.templated {
        return Err(io_err("failed to dial connect-ip over HTTP/2: connect-ip: IP flow forwarding not supported"));
    }
    let tcp = connect_tcp(&cfg.server, cfg.port, &cfg.dial).await?;
    let connector = tokio_rustls::TlsConnector::from(cfg.tls.clone());
    let tls = connector.connect(proxy_core::tls::server_name(&cfg.sni)?, tcp).await.map_err(|e| {
        if e.to_string().contains("access denied") {
            io_err("login failed! Please double-check if your tls key and cert is enrolled in the Cloudflare Access service")
        } else {
            e
        }
    })?;
    let (mut sr, conn_task) = h2tunnel::handshake(tls).await?;
    sr = sr.ready().await.map_err(h2tunnel::h2err)?;
    let authority = authority_with_port(&cfg.uri.host);
    let uri = http::Uri::builder()
        .authority(authority.as_str())
        .build()
        .map_err(|e| io_err(format!("connect-ip: failed to create request: {e}")))?;
    let req = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(uri)
        .header("cf-connect-proto", "cf-connect-ip")
        .header("pq-enabled", "false")
        .header("accept-encoding", "gzip")
        .body(())
        .map_err(|e| io_err(e.to_string()))?;
    let (resp, mut send) = sr.send_request(req, false).map_err(h2tunnel::h2err)?;
    let resp = resp.await.map_err(|e| io_err(format!("failed to dial connect-ip over HTTP/2: connect-ip: failed to send request: {e}")))?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(io_err(format!("failed to dial connect-ip over HTTP/2: connect-ip: server responded with {status}")));
    }
    if status != 200 {
        return Err(io_err(format!("failed to dial connect-ip: {status}")));
    }
    let mut body = resp.into_body();
    let mut tasks = vec![conn_task];
    stack.set_tunnel_limit(None);
    {
        let stack = stack.clone();
        let running = running.clone();
        tasks.push(tokio::spawn(async move {
            let mut buf = BytesMut::with_capacity(64 << 10);
            'outer: loop {
                // parse complete capsules
                loop {
                    let Some((ty, a)) = varint::get(&buf) else { break };
                    let Some((len, b)) = varint::get(&buf[a..]) else { break };
                    let total = a + b + len as usize;
                    if buf.len() < total {
                        break;
                    }
                    let cap = buf.split_to(total);
                    if ty == 0 {
                        let p = &cap[a + b..];
                        if valid_incoming(p) {
                            stack.input(std::iter::once(p.to_vec()));
                        }
                    }
                }
                match body.data().await {
                    Some(Ok(d)) => {
                        let _ = body.flow_control().release_capacity(d.len());
                        buf.extend_from_slice(&d);
                    }
                    _ => break 'outer,
                }
            }
            running.store(false, Ordering::Release);
        }));
    }
    {
        let stack = stack.clone();
        let running = running.clone();
        tasks.push(tokio::spawn(async move {
            let mut batch = Vec::new();
            loop {
                if !stack.next_output(&mut batch).await {
                    running.store(false, Ordering::Release);
                    return;
                }
                let mut out = BytesMut::with_capacity(batch.iter().map(|p| p.len() + 6).sum());
                for mut p in batch.drain(..) {
                    if prepare_outgoing(&mut p).is_none() {
                        continue;
                    }
                    let mut h = Vec::with_capacity(6);
                    varint::put(&mut h, 0);
                    varint::put(&mut h, p.len() as u64);
                    out.extend_from_slice(&h);
                    out.extend_from_slice(&p);
                }
                let mut data: Bytes = out.freeze();
                while !data.is_empty() {
                    send.reserve_capacity(data.len());
                    let cap = match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                        Some(Ok(c)) => c,
                        _ => {
                            running.store(false, Ordering::Release);
                            return;
                        }
                    };
                    if cap == 0 {
                        continue;
                    }
                    let chunk = data.split_to(cap.min(data.len()));
                    if send.send_data(chunk, false).is_err() {
                        running.store(false, Ordering::Release);
                        return;
                    }
                }
            }
        }));
    }
    Ok(Tunnel { tasks, _keep: Box::new(sr) })
}

impl Masque {
    fn stack(&self) -> &NetStack {
        self.stack.as_ref().expect("ip mode has a stack")
    }

    async fn run(&self) -> io::Result<()> {
        if self.running.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut g = self.run_lock.lock().await;
        if self.running.load(Ordering::Acquire) {
            return Ok(());
        }
        *g = None;
        let cfg = self.cfg.clone();
        let stack = self.stack().clone();
        let running = self.running.clone();
        let start = async move {
            match cfg.network {
                Network::H2 => start_h2(&cfg, stack, running).await,
                _ => start_h3(&cfg, stack, running).await,
            }
        };
        let t = if self.cfg.handshake_timeout > 0 {
            tokio::time::timeout(Duration::from_secs(self.cfg.handshake_timeout), start)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "context deadline exceeded"))??
        } else {
            start.await?
        };
        self.running.store(true, Ordering::Release);
        *g = Some(t);
        Ok(())
    }

    /// Resolve a host for the tunnel: through its DNS servers when
    /// remote-dns-resolve is set, else with the system resolver.
    async fn resolve_host(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        if let Ok(ip) = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if !self.cfg.dns.is_empty() {
            if let Some(stack) = &self.stack {
                let mut last = io_err(format!("couldn't find ip for {host}"));
                let types: &[u16] = if self.cfg.has6 && self.cfg.dial.ip_version == proxy_core::dialer::IpVersion::Ipv6Prefer {
                    &[28, 1]
                } else if self.cfg.has6 && self.cfg.dial.ip_version == proxy_core::dialer::IpVersion::Ipv6 {
                    &[28]
                } else if self.cfg.has6 && self.cfg.dial.ip_version != proxy_core::dialer::IpVersion::Ipv4 {
                    &[1, 28]
                } else {
                    &[1]
                };
                for s in &self.cfg.dns {
                    for &qt in types {
                        match dns_query(stack, s, host, qt).await {
                            Ok(ips) if !ips.is_empty() => return Ok(ips),
                            Ok(_) => {}
                            Err(e) => last = e,
                        }
                    }
                }
                return Err(last);
            }
        }
        resolve(host, &self.cfg.dial).await
    }

    async fn l4_conn(&self) -> io::Result<Arc<L4Conn>> {
        let mut g = self.l4.lock().await;
        if let Some(c) = g.as_ref() {
            if !c.h3.is_closed() {
                return Ok(c.clone());
            }
        }
        let q = dial_quic(&self.cfg, false).await?;
        let h3 = H3Conn::new(q.conn.clone(), &[(h3::SETTING_MAX_FIELD_SECTION_SIZE, 10 << 20)]).await?;
        let c = Arc::new(L4Conn { h3, _q: q });
        *g = Some(c.clone());
        Ok(c)
    }

    async fn dial_l4(&self, dst: &Address) -> io::Result<BoxStream> {
        let ips = self.resolve_host(&dst.host()).await?;
        let mut last = io_err("no address");
        for ip in ips {
            let authority = SocketAddr::new(ip, dst.port()).to_string();
            let c = self.l4_conn().await?;
            let fields = [(":authority", authority.as_str()), (":method", "CONNECT"), ("accept-encoding", "gzip"), ("user-agent", "quic-go HTTP/3")];
            let (send, recv) = match c.h3.send_request(&fields, false).await {
                Ok(x) => x,
                Err(e) => {
                    c.h3.conn.close(0u32.into(), b"");
                    *self.l4.lock().await = None;
                    return Err(e);
                }
            };
            let mut reader = FrameReader::new(recv);
            match reader.read_response().await {
                Ok(r) if (200..300).contains(&r.status) => {
                    return Ok(Box::new(H3Stream { reader, writer: FrameWriter::new(send), _keep: Some(c.clone()) }));
                }
                Ok(r) => last = io_err(format!("CONNECT rejected with status {}", r.status)),
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

struct L4Conn {
    h3: Arc<H3Conn>,
    _q: QuicConn,
}

// ------------------------------------------------------------- DNS

fn dns_build(id: u16, host: &str, qtype: u16) -> Vec<u8> {
    let mut m = Vec::with_capacity(32 + host.len());
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in host.trim_end_matches('.').split('.') {
        m.push(label.len() as u8);
        m.extend_from_slice(label.as_bytes());
    }
    m.push(0);
    m.extend_from_slice(&qtype.to_be_bytes());
    m.extend_from_slice(&[0, 1]);
    m
}

fn dns_skip_name(m: &[u8], mut p: usize) -> Option<usize> {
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

fn dns_parse(m: &[u8], id: u16, qtype: u16) -> Option<Vec<IpAddr>> {
    if m.len() < 12 || u16::from_be_bytes([m[0], m[1]]) != id || m[2] & 0x80 == 0 {
        return None;
    }
    let qd = u16::from_be_bytes([m[4], m[5]]) as usize;
    let an = u16::from_be_bytes([m[6], m[7]]) as usize;
    let mut p = 12;
    for _ in 0..qd {
        p = dns_skip_name(m, p)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        p = dns_skip_name(m, p)?;
        let ty = u16::from_be_bytes([*m.get(p)?, *m.get(p + 1)?]);
        let rdlen = u16::from_be_bytes([*m.get(p + 8)?, *m.get(p + 9)?]) as usize;
        let rd = m.get(p + 10..p + 10 + rdlen)?;
        if ty == qtype && qtype == 1 && rdlen == 4 {
            out.push(IpAddr::from([rd[0], rd[1], rd[2], rd[3]]));
        } else if ty == qtype && qtype == 28 && rdlen == 16 {
            let mut b = [0u8; 16];
            b.copy_from_slice(rd);
            out.push(IpAddr::from(b));
        }
        p += 10 + rdlen;
    }
    Some(out)
}

async fn dns_query(stack: &NetStack, s: &DnsServer, host: &str, qtype: u16) -> io::Result<Vec<IpAddr>> {
    let id: u16 = rand::random();
    let q = dns_build(id, host, qtype);
    let fut = async {
        if s.tcp {
            let mut c = stack.connect_tcp(s.addr).await?;
            let mut m = (q.len() as u16).to_be_bytes().to_vec();
            m.extend_from_slice(&q);
            c.write_all(&m).await?;
            let mut l = [0u8; 2];
            c.read_exact(&mut l).await?;
            let mut r = vec![0u8; u16::from_be_bytes(l) as usize];
            c.read_exact(&mut r).await?;
            dns_parse(&r, id, qtype).ok_or_else(|| io_err("dns: bad response"))
        } else {
            let u = stack.bind_udp()?;
            let dst = Address::Ip(s.addr);
            for _ in 0..3 {
                u.send_to(&q, &dst).await?;
                let mut b = vec![0u8; 4096];
                if let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_secs(2), u.recv_from(&mut b)).await {
                    if let Some(ips) = dns_parse(&b[..n], id, qtype) {
                        return Ok(ips);
                    }
                }
            }
            Err(io::Error::new(io::ErrorKind::TimedOut, "dns: i/o timeout"))
        }
    };
    tokio::time::timeout(Duration::from_secs(8), fut).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns: i/o timeout"))?
}

// ------------------------------------------------------------- outbound

struct MasqueUdp {
    inner: crate::netstack::UdpConn,
    owner_dns: Arc<Cfg>,
    stack: NetStack,
}

#[async_trait]
impl Datagram for MasqueUdp {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        match dst {
            Address::Ip(_) => self.inner.send_to(buf, dst).await,
            Address::Domain(h, p) => {
                let ips = if self.owner_dns.dns.is_empty() {
                    resolve(h, &self.owner_dns.dial).await?
                } else {
                    let mut r = Err(io_err("dns: no answer"));
                    for s in &self.owner_dns.dns {
                        if let Ok(ips) = dns_query(&self.stack, s, h, 1).await {
                            if !ips.is_empty() {
                                r = Ok(ips);
                                break;
                            }
                        }
                    }
                    r?
                };
                self.inner.send_to(buf, &Address::Ip(SocketAddr::new(ips[0], *p))).await
            }
        }
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        self.inner.recv_from(buf).await
    }
    async fn close(&self) -> io::Result<()> {
        self.inner.close().await
    }
}

#[async_trait]
impl Outbound for Masque {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        if self.cfg.network == Network::L4 {
            return self.dial_l4(dst).await;
        }
        self.run().await?;
        let ips = match dst {
            Address::Ip(sa) => vec![sa.ip()],
            Address::Domain(h, _) => self.resolve_host(h).await?,
        };
        let stack = self.stack();
        let mut last = io_err("no usable address");
        for ip in ips {
            if (ip.is_ipv4() && !stack.has_v4()) || (ip.is_ipv6() && !stack.has_v6()) {
                last = io::Error::new(io::ErrorKind::AddrNotAvailable, format!("no local address for {ip}"));
                continue;
            }
            match stack.connect_tcp(SocketAddr::new(ip, dst.port())).await {
                Ok(c) => return Ok(Box::new(c)),
                Err(e) => last = e,
            }
        }
        let _ = &self.cfg.name;
        Err(last)
    }

    async fn dial_udp(&self, _dst: &Address) -> io::Result<BoxDatagram> {
        if self.cfg.network == Network::L4 {
            return Err(io_err("masque L4 proxy mode is not supported for UDP"));
        }
        self.run().await?;
        let u = self.stack().bind_udp()?;
        Ok(Box::new(MasqueUdp { inner: u, owner_dns: self.cfg.clone(), stack: self.stack().clone() }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_and_capsules() {
        let u = parse_uri("https://cloudflareaccess.com");
        assert_eq!((u.host.as_str(), u.path.as_str(), u.scheme.as_str()), ("cloudflareaccess.com", "/", "https"));
        assert_eq!(authority_with_port(&u.host), "cloudflareaccess.com:443");
        assert_eq!(authority_with_port("a.b:8443"), "a.b:8443");
        assert_eq!(authority_with_port("[::1]"), "[::1]:443");
        let c = route_advertisement();
        assert_eq!(&c[..2], &[3, 44]);
        assert_eq!(c.len(), 46);
        let q = dns_build(7, "example.com", 1);
        assert_eq!(&q[12..25], b"\x07example\x03com\x00");
    }

    #[test]
    fn option_errors() {
        let v = proxy_core::value::parse_yaml("{name: m, server: 1.2.3.4, port: 443, private-key: '!!', public-key: x}").unwrap();
        assert!(parse(&Opts::new(&v)).err().unwrap().0.starts_with("failed to decode private key"));
        let v = proxy_core::value::parse_yaml("{name: m, server: 1.2.3.4, port: 443}").unwrap();
        assert!(parse(&Opts::new(&v)).is_err());
    }
}
