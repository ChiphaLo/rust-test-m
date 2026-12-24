//! VLESS + REALITY / TLS + XTLS Vision against a mihomo server.
//! Run: cargo test -p proxy-xtls --test interop_vless -- --ignored --nocapture

mod common;

use std::sync::Arc;
use std::time::Instant;

use common::*;
use proxy_core::tls::TlsOptions;
use proxy_core::{Address, BoxStream};
use proxy_xtls::reality::RealityConfig;
use proxy_xtls::vision::{self, PacketEncoding};
use proxy_xtls::Security;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const UUID: &str = "2b0c2e3a-8c4e-4c1d-9d3e-111111111111";

fn uuid_bytes() -> [u8; 16] {
    let h = UUID.replace('-', "");
    let v = hex::decode(h).unwrap();
    v.try_into().unwrap()
}

struct Case {
    _dest: Mihomo,
    server: Mihomo,
    port: u16,
    https_port: u16,
    security: Security,
    tls: TlsOptions,
}

fn setup(reality: bool, vision_flow: bool) -> Case {
    let https_port = free_port();
    let dest = Mihomo::start(
        &[format!("{{name: dest, type: http, listen: 127.0.0.1, port: {https_port}, certificate: {{CERT}}, private-key: {{KEY}}}}")],
        "",
    );
    let port = free_port();
    let flow = if vision_flow { ", flow: xtls-rprx-vision" } else { "" };
    let mut listener = format!("{{name: in, type: vless, listen: 127.0.0.1, port: {port}, users: [{{username: u, uuid: {UUID}{flow}}}]");
    let mut tls = TlsOptions { server_name: "example.com".into(), ..Default::default() };
    let security;
    if reality {
        let (sk, pk) = x25519_keypair();
        listener += &format!(
            ", reality-config: {{dest: '127.0.0.1:{https_port}', private-key: '{sk}', short-id: ['0123456789abcdef'], server-names: [example.com]}}}}"
        );
        let v = proxy_core::value::parse_yaml(&format!("public-key: '{pk}'\nshort-id: '0123456789abcdef'\n")).unwrap();
        security = Security::Reality(RealityConfig::from_opts(&proxy_core::Opts::new(&v)).unwrap().unwrap());
        tls.client_fingerprint = "chrome".into();
    } else {
        listener += ", certificate: {CERT}, private-key: {KEY}}";
        tls.skip_cert_verify = true;
        security = Security::None;
    }
    let server = Mihomo::start(&[listener], "");
    Case { _dest: dest, server, port, https_port, security, tls }
}

async fn dial(c: &Case, dst: &Address, flow: &str) -> std::io::Result<BoxStream> {
    dial_with(c.port, &c.tls, &c.security, dst, flow).await
}

async fn dial_with(port: u16, tls: &TlsOptions, sec: &Security, dst: &Address, flow: &str) -> std::io::Result<BoxStream> {
    let io: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", port)).await?);
    vision::dial_vless(io, "example.com", &[], tls, sec, uuid_bytes(), flow, dst, false).await
}

async fn echo_check(s: &mut BoxStream, rounds: usize, size: usize) {
    let mut data = vec![0u8; size];
    let mut back = vec![0u8; size];
    for r in 0..rounds {
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i * 131 + r) as u8;
        }
        s.write_all(&data).await.unwrap();
        s.flush().await.unwrap();
        s.read_exact(&mut back).await.unwrap();
        assert!(back == data, "echo differs in round {r}");
    }
}

/// HTTPS CONNECT through the tunnel to the dest's HTTP proxy, then echo: the
/// inner traffic is TLS 1.3, so Vision switches to direct copy.
async fn inner_tls_check(c: &Case, echo_port: u16, flow: &str) -> (bool, bool) {
    let dst = Address::Ip(([127, 0, 0, 1], c.https_port).into());
    let io: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", c.port)).await.unwrap());
    let tunnel = vision::dial_vless_stream(io, "example.com", &[], &c.tls, &c.security, uuid_bytes(), flow, &dst, false)
        .await
        .unwrap();
    let probe = Probe::new(tunnel);
    let state = probe.state.clone();
    let cfg = proxy_core::tls::insecure_client_config(&["http/1.1"]);
    let sn = rustls_pki_types::ServerName::try_from("example.com").unwrap();
    let mut t = tokio_rustls::TlsConnector::from(cfg).connect(sn, probe).await.unwrap();
    let dest = format!("127.0.0.1:{echo_port}");
    t.write_all(format!("CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n\r\n").as_bytes()).await.unwrap();
    t.flush().await.unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        t.read_exact(&mut b).await.unwrap();
        head.push(b[0]);
    }
    let h = String::from_utf8_lossy(&head);
    assert!(h.starts_with("HTTP/1.1 200"), "{h}");
    let mut data = vec![0u8; 32768];
    let mut back = vec![0u8; 32768];
    for r in 0..16 {
        for (i, x) in data.iter_mut().enumerate() {
            *x = (i * 131 + r) as u8;
        }
        t.write_all(&data).await.unwrap();
        t.flush().await.unwrap();
        t.read_exact(&mut back).await.unwrap();
        assert!(back == data, "inner TLS echo differs in round {r}");
    }
    let st = *state.lock().unwrap();
    st
}

/// Wraps the VLESS stream to observe Vision's direct flags after each I/O.
struct Probe {
    inner: vision::VlessStream,
    state: Arc<std::sync::Mutex<(bool, bool)>>,
}
impl Probe {
    fn new(inner: vision::VlessStream) -> Probe {
        Probe { inner, state: Arc::new(std::sync::Mutex::new((false, false))) }
    }
}
impl tokio::io::AsyncRead for Probe {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        let r = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        self.update();
        r
    }
}
impl tokio::io::AsyncWrite for Probe {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        let r = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        self.update();
        r
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        let r = std::pin::Pin::new(&mut self.inner).poll_flush(cx);
        self.update();
        r
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
impl Probe {
    fn update(&mut self) {
        *self.state.lock().unwrap() = (self.inner.is_direct_read(), self.inner.is_direct_write());
    }
}

async fn udp_check(c: &Case, flow: &str, enc: PacketEncoding) {
    let port = udp_echo().await;
    let dst = Address::Ip(([127, 0, 0, 1], port).into());
    let io: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", c.port)).await.unwrap());
    let d = vision::dial_vless_udp(io, "example.com", &[], &c.tls, &c.security, uuid_bytes(), flow, &dst, enc).await.unwrap();
    for i in 0..5u8 {
        let msg = vec![i; 100 + i as usize * 300];
        d.send_to(&msg, &dst).await.unwrap();
        let mut buf = vec![0u8; 65536];
        let (n, from) = match tokio::time::timeout(std::time::Duration::from_secs(5), d.recv_from(&mut buf)).await.expect("udp timeout") { Ok(x) => x, Err(e) => panic!("udp packet {i} ({enc:?}): {e}") };
        assert_eq!(&buf[..n], &msg[..]);
        assert_eq!(from.port(), port);
    }
}

async fn throughput(c: &Case, flow: &str, label: &str) {
    let port = bulk_server().await;
    let dst = Address::Ip(([127, 0, 0, 1], port).into());
    const N: u64 = 512 * 1024 * 1024;
    // download
    let mut s = dial(c, &dst, flow).await.unwrap();
    s.write_all(&N.to_be_bytes()).await.unwrap();
    s.flush().await.unwrap();
    let t0 = Instant::now();
    let c0 = cpu_self();
    let mut buf = vec![0u8; 256 * 1024];
    let mut got = 0u64;
    while got < N {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0, "early EOF at {got}");
        got += n as u64;
    }
    let dl = N as f64 / 1048576.0 / t0.elapsed().as_secs_f64();
    let dl_cpu = (cpu_self() - c0) / (N as f64 / 1073741824.0);
    // upload
    let mut s = dial(c, &dst, flow).await.unwrap();
    s.write_all(&0u64.to_be_bytes()).await.unwrap();
    let t0 = Instant::now();
    let chunk = vec![0xa5u8; 256 * 1024];
    let mut sent = 0u64;
    while sent < N {
        s.write_all(&chunk).await.unwrap();
        sent += chunk.len() as u64;
    }
    s.flush().await.unwrap();
    s.shutdown().await.unwrap();
    let mut total = [0u8; 8];
    s.read_exact(&mut total).await.unwrap();
    let ul = N as f64 / 1048576.0 / t0.elapsed().as_secs_f64();
    assert_eq!(u64::from_be_bytes(total), N);
    println!("THROUGHPUT {label}: download {dl:.0} MB/s, upload {ul:.0} MB/s; download test-process CPU {dl_cpu:.2} s/GiB (client + bulk server)");
}

async fn run(reality: bool) {
    if mihomo_binary().is_none() {
        eprintln!("skip: no mihomo");
        return;
    }
    let flow = "xtls-rprx-vision";
    let c = setup(reality, true);
    let echo = echo_server().await;
    let dst = Address::Ip(([127, 0, 0, 1], echo).into());
    let mut s = match dial(&c, &dst, flow).await {
        Ok(s) => s,
        Err(e) => panic!("dial: {e}\n{}", c.server.log()),
    };
    echo_check(&mut s, 8, 40000).await;
    drop(s);
    let (r, w) = inner_tls_check(&c, echo, flow).await;
    assert!(r && w, "vision direct read/write: {r} {w}");
    // mihomo's server rejects command UDP with Vision ("flow does not support UDP"): XUDP only
    udp_check(&c, flow, PacketEncoding::Xudp).await;
    if reality {
        // wrong key / short id must fail with REALITY authentication failed
        let (_, other) = x25519_keypair();
        for (pk, sid) in [(other.as_str(), "0123456789abcdef"), ("", "0123456789abcdee")] {
            let Security::Reality(mut cfg) = c.security.clone() else { unreachable!() };
            if !pk.is_empty() {
                use base64::Engine;
                cfg.public_key = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(pk).unwrap().try_into().unwrap();
            }
            cfg.short_id = hex::decode(sid).unwrap().try_into().unwrap();
            let bad = Security::Reality(cfg);
            // mihomo's dest uses a self-signed certificate, so PKI fails first
            let e = match dial_with(c.port, &c.tls, &bad, &dst, flow).await {
                Ok(_) => panic!("REALITY accepted a wrong {}", if pk.is_empty() { "short-id" } else { "key" }),
                Err(e) => e,
            };
            let m = e.to_string();
            assert!(m.contains("certificate") || m.contains("REALITY authentication failed"), "{m}");
        }
    }
    throughput(&c, flow, if reality { "vless+reality+vision" } else { "vless+tls+vision" }).await;
    // the same with inner plain data but no flow (vless+reality / vless+tls)
    let c2 = setup(reality, false);
    let mut s = dial(&c2, &dst, "").await.unwrap();
    echo_check(&mut s, 4, 40000).await;
    udp_check(&c2, "", PacketEncoding::Xudp).await;
    udp_check(&c2, "", PacketEncoding::PacketAddr).await;
    udp_check(&c2, "", PacketEncoding::None).await;
    throughput(&c2, "", if reality { "vless+reality" } else { "vless+tls" }).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn vless_reality_vision() {
    run(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn vless_tls_vision() {
    run(false).await;
}

/// Go baseline: the same transfers through mihomo's own vless client (SOCKS in).
async fn go_throughput(c: &Case, proxy_extra: &str, label: &str) {
    let (m, socks) = go_client(&format!(
        "{{name: out, type: vless, server: 127.0.0.1, port: {}, uuid: {UUID}, tls: true, servername: example.com, udp: true{proxy_extra}}}",
        c.port
    ));
    let port = bulk_server().await;
    const N: u64 = 512 * 1024 * 1024;
    let mut s = socks_connect(socks, port).await.unwrap();
    s.write_all(&N.to_be_bytes()).await.unwrap();
    let t0 = Instant::now();
    let (c0, g0) = (cpu_self(), proc_cpu(m.pid()));
    let mut buf = vec![0u8; 256 * 1024];
    let mut got = 0u64;
    while got < N {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0, "go: early EOF at {got}");
        got += n as u64;
    }
    let dl = N as f64 / 1048576.0 / t0.elapsed().as_secs_f64();
    let gib = N as f64 / 1073741824.0;
    let (dl_self, dl_go) = ((cpu_self() - c0) / gib, (proc_cpu(m.pid()) - g0) / gib);
    let mut s = socks_connect(socks, port).await.unwrap();
    s.write_all(&0u64.to_be_bytes()).await.unwrap();
    let t0 = Instant::now();
    let chunk = vec![0xa5u8; 256 * 1024];
    let mut sent = 0u64;
    while sent < N {
        s.write_all(&chunk).await.unwrap();
        sent += chunk.len() as u64;
    }
    s.shutdown().await.unwrap();
    let mut total = [0u8; 8];
    s.read_exact(&mut total).await.unwrap();
    let ul = N as f64 / 1048576.0 / t0.elapsed().as_secs_f64();
    println!("THROUGHPUT (Go mihomo client) {label}: download {dl:.0} MB/s, upload {ul:.0} MB/s; download test-process CPU {dl_self:.2} s/GiB (socks reader + bulk server), mihomo client CPU {dl_go:.2} s/GiB");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn compare_with_go() {
    if mihomo_binary().is_none() {
        return;
    }
    let flow = "xtls-rprx-vision";
    for reality in [true, false] {
        let c = setup(reality, true);
        let extra = if reality {
            let Security::Reality(r) = &c.security else { unreachable!() };
            use base64::Engine;
            format!(
                ", flow: {flow}, client-fingerprint: chrome, reality-opts: {{public-key: '{}', short-id: '{}'}}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r.public_key),
                hex::encode(r.short_id)
            )
        } else {
            format!(", flow: {flow}, skip-cert-verify: true")
        };
        let label = if reality { "vless+reality+vision" } else { "vless+tls+vision" };
        throughput(&c, flow, label).await;
        go_throughput(&c, &extra, label).await;
    }
}
