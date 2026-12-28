//! ShadowTLS v1/v2/v3, JLS and Restls against mihomo trojan / shadowsocks
//! inbounds (trojan framing is done here). The camouflage server is a second
//! mihomo with a TLS HTTP inbound (self-signed example.com certificate).
//! Run: cargo test -p proxy-xtls --test interop_modes -- --ignored --nocapture

mod common;

use std::time::Instant;

use common::*;
use proxy_core::tls::TlsOptions;
use proxy_core::BoxStream;
use proxy_xtls::Security;
use sha2::Digest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const TROJAN_PW: &str = "trojan-pass";

fn trojan_header(port: u16) -> Vec<u8> {
    let mut h = hex::encode(sha2::Sha224::digest(TROJAN_PW.as_bytes())).into_bytes();
    h.extend_from_slice(b"\r\n");
    h.push(1);
    h.push(1);
    h.extend_from_slice(&[127, 0, 0, 1]);
    h.extend_from_slice(&port.to_be_bytes());
    h.extend_from_slice(b"\r\n");
    h
}

struct Env {
    _dest: Mihomo,
    server: Mihomo,
    port: u16,
}

fn env(security_yaml: &str) -> Env {
    let https_port = free_port();
    let dest = Mihomo::start(
        &[format!("{{name: dest, type: http, listen: 127.0.0.1, port: {https_port}, certificate: {{CERT}}, private-key: {{KEY}}}}")],
        "",
    );
    env_with_dest(security_yaml, https_port, dest)
}

fn env_with_dest(security_yaml: &str, https_port: u16, dest: Mihomo) -> Env {
    let port = free_port();
    let sec = security_yaml.replace("{DEST}", &format!("127.0.0.1:{https_port}"));
    let l = format!("{{name: tr, type: trojan, listen: 127.0.0.1, port: {port}, users: [{{username: u, password: {TROJAN_PW}}}], {sec}}}");
    let server = Mihomo::start(&[l], "");
    Env { _dest: dest, server, port }
}

fn node(yaml: &str) -> (Security, TlsOptions) {
    let v = proxy_core::value::parse_yaml(yaml).unwrap();
    let o = proxy_core::Opts::new(&v);
    let sec = Security::from_opts(&o).unwrap();
    let tls = TlsOptions::from_opts(&o, "sni").unwrap();
    (sec, tls)
}

async fn dial(e: &Env, sec: &Security, tls: &TlsOptions, target: u16) -> std::io::Result<BoxStream> {
    let io: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", e.port)).await?);
    let s = proxy_xtls::connect(io, "example.com", &[], tls, sec).await?;
    // the trojan header goes out with the first payload, as mihomo's outbound sends it
    Ok(Box::new(proxy_core::stream::HeaderOnWrite::new(trojan_header(target), s)))
}

async fn echo(e: &Env, sec: &Security, tls: &TlsOptions) {
    let port = echo_server().await;
    let mut s = match dial(e, sec, tls, port).await {
        Ok(s) => s,
        Err(err) => panic!("dial: {err}\n--- server log ---\n{}", e.server.log()),
    };
    let mut data = vec![0u8; 50000];
    let mut back = vec![0u8; 50000];
    for r in 0..6 {
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i * 7 + r) as u8;
        }
        s.write_all(&data).await.unwrap();
        s.flush().await.unwrap();
        if let Err(err) = s.read_exact(&mut back).await {
            panic!("read: {err}\n--- server log ---\n{}", e.server.log());
        }
        assert!(back == data, "round {r}");
    }
}

async fn throughput(e: &Env, sec: &Security, tls: &TlsOptions, label: &str) {
    let port = bulk_server().await;
    const N: u64 = 256 * 1024 * 1024;
    let mut s = dial(e, sec, tls, port).await.unwrap();
    s.write_all(&N.to_be_bytes()).await.unwrap();
    s.flush().await.unwrap();
    let t0 = Instant::now();
    let c0 = cpu_self();
    let mut buf = vec![0u8; 256 * 1024];
    let mut got = 0u64;
    while got < N {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0);
        got += n as u64;
    }
    let gib = N as f64 / 1073741824.0;
    println!(
        "THROUGHPUT {label}: download {:.0} MB/s, test-process CPU {:.2} s/GiB (client + bulk server)",
        N as f64 / 1048576.0 / t0.elapsed().as_secs_f64(),
        (cpu_self() - c0) / gib
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn shadowtls_versions() {
    if mihomo_binary().is_none() {
        return;
    }
    for v in [1, 2, 3] {
        let users = if v == 3 { ", users: [{name: su, password: stpw}]" } else { "" };
        let e = env(&format!("shadow-tls: {{enable: true, version: {v}, password: stpw{users}, handshake: {{dest: '{{DEST}}'}}}}"));
        let (sec, tls) = node(&format!("skip-cert-verify: true\nclient-fingerprint: chrome\nshadow-tls-opts: {{password: stpw, version: {v}}}"));
        echo(&e, &sec, &tls).await;
        if v == 3 {
            // without a fingerprint (Go hello)
            let (sec, tls) = node("skip-cert-verify: true\nshadow-tls-opts: {password: stpw, version: 3}");
            echo(&e, &sec, &tls).await;
            // wrong password: the server relays to the handshake server
            let (bad, tls) = node("skip-cert-verify: true\nshadow-tls-opts: {password: nope, version: 3}");
            let err = match dial(&e, &bad, &tls, 1).await {
                Ok(mut s) => {
                    let _ = s.write_all(b"x").await;
                    let mut b = [0u8; 1];
                    match tokio::time::timeout(std::time::Duration::from_secs(5), s.read(&mut b)).await {
                        Ok(Ok(0)) => "eof".to_string(),
                        Ok(Ok(_)) => String::new(),
                        Ok(Err(e)) => e.to_string(),
                        Err(_) => "timeout".to_string(),
                    }
                }
                Err(err) => err.to_string(),
            };
            assert!(!err.is_empty());
        }
        throughput(&e, &sec, &tls, &format!("trojan+shadowtls-v{v}")).await;
        println!("shadow-tls v{v} ok");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn jls() {
    if mihomo_binary().is_none() {
        return;
    }
    let e = env("jls-config: {enable: true, users: [{username: ju, password: jp}], sni: example.com, dest: '{DEST}'}");
    for fp in ["", "client-fingerprint: chrome\n", "client-fingerprint: firefox\n"] {
        let (sec, tls) = node(&format!("{fp}jls-opts: {{username: ju, password: jp}}"));
        echo(&e, &sec, &tls).await;
    }
    // wrong password: falls back to the camouflage server whose certificate is self-signed
    let (bad, tls) = node("jls-opts: {username: ju, password: wrong}");
    let err = dial(&e, &bad, &tls, 1).await.err().expect("must fail").to_string();
    assert!(err.contains("certificate") || err.contains("jls authentication failed"), "{err}");
    let (sec, tls) = node("client-fingerprint: chrome\njls-opts: {username: ju, password: jp}");
    throughput(&e, &sec, &tls, "trojan+jls").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn restls() {
    if mihomo_binary().is_none() {
        return;
    }
    for (hint, script) in [("tls13", ""), ("tls12", ""), ("tls13", "300?100<1,400~100,350~100,600~100,300~200,300~100")] {
        let s_yaml = if script.is_empty() { String::new() } else { format!(", restls-script: '{script}'") };
        let e = env(&format!("res-tls: {{enable: true, dest: '{{DEST}}', password: rpw{s_yaml}}}"));
        for fp in ["client-fingerprint: chrome\n", ""] {
            let c_script = if script.is_empty() { String::new() } else { format!(", restls-script: '{script}'") };
            let (mut sec, tls) = node(&format!("{fp}skip-cert-verify: true\nrestls-opts: {{password: rpw, version-hint: {hint}{c_script}}}"));
            // the camouflage site speaks TLS 1.3: a tls12 client must not offer it
            if let Security::Restls(c) = &mut sec {
                c.force_tls12 = hint == "tls12";
            }
            echo(&e, &sec, &tls).await;
        }
        let (mut sec, tls) = node(&format!("client-fingerprint: chrome\nskip-cert-verify: true\nrestls-opts: {{password: rpw, version-hint: {hint}}}"));
        if let Security::Restls(c) = &mut sec {
            c.force_tls12 = hint == "tls12";
        }
        // wrong password must fail
        if hint == "tls13" {
            let (bad, btls) = node("client-fingerprint: chrome\nskip-cert-verify: true\nrestls-opts: {password: nope, version-hint: tls13}");
            let err = dial(&e, &bad, &btls, 1).await.err().expect("wrong password accepted").to_string();
            assert!(err.contains("restls: server authentication failed"), "{err}");
        }
        throughput(&e, &sec, &tls, &format!("trojan+restls-{hint}")).await;
        println!("restls {hint} ok");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn restls_stress() {
    if mihomo_binary().is_none() {
        return;
    }
    let e = env("res-tls: {enable: true, dest: '{DEST}', password: rpw}");
    let (sec, tls) = node("client-fingerprint: chrome\nskip-cert-verify: true\nrestls-opts: {password: rpw, version-hint: tls13}");
    let port = bulk_server().await;
    let mut fails = 0;
    for i in 0..40 {
        let io: BoxStream = Box::new(TcpStream::connect(("127.0.0.1", e.port)).await.unwrap());
        let mut s = proxy_xtls::connect(io, "example.com", &[], &tls, &sec).await.unwrap();
        let n: u64 = 4 * 1024 * 1024;
        // header and first payload in one write, as mihomo's trojan outbound does
        let mut first = trojan_header(port);
        first.extend_from_slice(&n.to_be_bytes());
        s.write_all(&first).await.unwrap();
        s.flush().await.unwrap();
        let mut got = 0u64;
        let mut buf = vec![0u8; 65536];
        while got < n {
            match s.read(&mut buf).await {
                Ok(0) => {
                    println!("iter {i}: EOF at {got}");
                    fails += 1;
                    break;
                }
                Ok(k) => got += k as u64,
                Err(err) => {
                    println!("iter {i}: error at {got}: {err}");
                    fails += 1;
                    break;
                }
            }
        }
    }
    println!("rust client failures: {fails}/40");
}

/// The same stress through mihomo's own (Go) restls client.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn restls_stress_go_client() {
    if mihomo_binary().is_none() {
        return;
    }
    let e = env("res-tls: {enable: true, dest: '{DEST}', password: rpw}");
    let (_c, socks) = go_client(&format!(
        "{{name: out, type: trojan, server: 127.0.0.1, port: {}, password: {TROJAN_PW}, sni: example.com, skip-cert-verify: true, client-fingerprint: chrome, restls-opts: {{password: rpw, version-hint: tls13}}}}",
        e.port
    ));
    let port = bulk_server().await;
    let mut fails = 0;
    for i in 0..40 {
        let mut s = socks_connect(socks, port).await.unwrap();
        let n: u64 = 4 * 1024 * 1024;
        s.write_all(&n.to_be_bytes()).await.unwrap();
        let mut got = 0u64;
        let mut buf = vec![0u8; 65536];
        while got < n {
            match s.read(&mut buf).await {
                Ok(0) => {
                    println!("go iter {i}: EOF at {got}");
                    fails += 1;
                    break;
                }
                Ok(k) => got += k as u64,
                Err(err) => {
                    println!("go iter {i}: error at {got}: {err}");
                    fails += 1;
                    break;
                }
            }
        }
    }
    println!("go client failures: {fails}/40");
}

/// ShadowTLS v3 with a handshake server that only speaks TLS 1.2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn shadowtls_v3_tls12_handshake_server() {
    if mihomo_binary().is_none() {
        return;
    }
    let tls12 = rustls_server(&[&rustls::version::TLS12]).await;
    // a dummy mihomo stands in for the unused dest process
    let dummy = Mihomo::start(&[format!("{{name: d, type: socks, listen: 127.0.0.1, port: {}}}", free_port())], "");
    let e = env_with_dest(
        "shadow-tls: {enable: true, version: 3, users: [{name: su, password: stpw}], handshake: {dest: '{DEST}'}}",
        tls12,
        dummy,
    );
    for fp in ["", "client-fingerprint: chrome\n"] {
        let (sec, tls) = node(&format!("{fp}skip-cert-verify: true\nshadow-tls-opts: {{password: stpw, version: 3}}"));
        echo(&e, &sec, &tls).await;
    }
}

/// The Go leg is the reference measurement: both ends are mihomo, no Rust
/// protocol code is in the path. mihomo's Restls server (restls-client-go
/// v0.1.9) loses a client record when a read deadline lands between the
/// record's header and its payload: readTLSRecord drops the bytes it already
/// read, and the next read starts in the middle of the payload ("restls:
/// invalid TLS record header"), so the server closes before sending anything.
/// mihomo's tunnel sets exactly such a deadline right after dialing (it stops
/// its 200 ms Peek with SetReadDeadline(now)), and the Go client's second
/// record usually arrives at that moment. Locally that is 14 of 1000 Go
/// connections, 0 of 1000 with the server keeping the partial record, and 0
/// of 1000 for the Rust client either way. So a connection that closes before
/// any data is opened again, at most twice, and said so. A close after data
/// has arrived still fails the test.
async fn go_download(socks: u16, client_pid: u32, label: &str) {
    let port = bulk_server().await;
    const N: u64 = 256 * 1024 * 1024;
    let mut buf = vec![0u8; 256 * 1024];
    let mut attempt = 0;
    let (mut s, first) = loop {
        attempt += 1;
        let mut s = socks_connect(socks, port).await.unwrap();
        s.write_all(&N.to_be_bytes()).await.unwrap();
        let n = s.read(&mut buf).await.unwrap();
        if n > 0 {
            break (s, n as u64);
        }
        assert!(attempt < 3, "go: early EOF at 0 on {attempt} connections in a row");
        println!("go {label}: mihomo's client closed connection {attempt} before the first byte, opening another");
    };
    let t0 = Instant::now();
    let (c0, g0) = (cpu_self(), proc_cpu(client_pid));
    let mut got = first;
    while got < N {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0, "go: early EOF at {got}");
        got += n as u64;
    }
    let gib = N as f64 / 1073741824.0;
    println!(
        "THROUGHPUT (Go mihomo client) {label}: download {:.0} MB/s, test-process CPU {:.2} s/GiB (socks reader + bulk server), mihomo client CPU {:.2} s/GiB",
        N as f64 / 1048576.0 / t0.elapsed().as_secs_f64(),
        (cpu_self() - c0) / gib,
        (proc_cpu(client_pid) - g0) / gib
    );
}

/// Rust client vs mihomo's Go client through the same mihomo server.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn compare_modes_with_go() {
    if mihomo_binary().is_none() {
        return;
    }
    let cases: &[(&str, &str, &str)] = &[
        (
            "trojan+shadowtls-v3",
            "shadow-tls: {enable: true, version: 3, users: [{name: su, password: stpw}], handshake: {dest: '{DEST}'}}",
            "shadow-tls-opts: {password: stpw, version: 3}",
        ),
        (
            "trojan+shadowtls-v2",
            "shadow-tls: {enable: true, version: 2, password: stpw, handshake: {dest: '{DEST}'}}",
            "shadow-tls-opts: {password: stpw, version: 2}",
        ),
        ("trojan+restls-tls13", "res-tls: {enable: true, dest: '{DEST}', password: rpw}", "restls-opts: {password: rpw, version-hint: tls13}"),
        (
            "trojan+jls",
            "jls-config: {enable: true, users: [{username: ju, password: jp}], sni: example.com, dest: '{DEST}'}",
            "jls-opts: {username: ju, password: jp}",
        ),
    ];
    for (label, server, client) in cases {
        let e = env(server);
        let (sec, tls) = node(&format!("client-fingerprint: chrome\nskip-cert-verify: true\n{client}"));
        throughput(&e, &sec, &tls, label).await;
        let (m, socks) = go_client(&format!(
            "{{name: out, type: trojan, server: 127.0.0.1, port: {}, password: {TROJAN_PW}, sni: example.com, skip-cert-verify: true, client-fingerprint: chrome, {client}}}",
            e.port
        ));
        go_download(socks, m.pid(), label).await;
    }
}
