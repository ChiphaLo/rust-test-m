//! `ech-opts` against mihomo listeners with `ech-key`: the inner (real) SNI
//! must not appear on the wire, the outer one is the config's public name,
//! and a config for another key is rejected like Go's crypto/tls does.
//! Run: cargo test -p proxy-v2ray --test interop_ech -- --ignored

mod common;
use common::*;

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const INNER: &str = "example.com";
const PUBLIC: &str = "ech-public.test";

/// `mihomo generate ech-keypair <public name>`: (config base64, key file).
fn ech_keypair(public: &str) -> (String, String) {
    let out = std::process::Command::new(mihomo()).args(["generate", "ech-keypair", public]).output().expect("mihomo generate");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let config = text.lines().find_map(|l| l.strip_prefix("Config: ")).expect("config line").trim().to_string();
    let pem_start = text.find("-----BEGIN ECH KEYS-----").expect("pem");
    let pem_end = text.find("-----END ECH KEYS-----").expect("pem end") + "-----END ECH KEYS-----".len();
    let path = format!("/tmp/ech-key-{}-{}.pem", std::process::id(), free_port());
    std::fs::write(&path, format!("{}\n", &text[pem_start..pem_end])).unwrap();
    (config, path)
}

/// A TCP relay to `port` that records what the client sends first.
async fn sniff(port: u16) -> (u16, Arc<Mutex<Vec<u8>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((c, _)) = l.accept().await else { return };
            let seen = s2.clone();
            tokio::spawn(async move {
                let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let (mut cr, mut cw) = c.into_split();
                let (mut sr, mut sw) = s.into_split();
                let up = async move {
                    let mut buf = vec![0u8; 16384];
                    loop {
                        let n = match cr.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        {
                            let mut v = seen.lock().unwrap();
                            if v.len() < 64 * 1024 {
                                v.extend_from_slice(&buf[..n]);
                            }
                        }
                        if sw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = sw.shutdown().await;
                };
                let down = async move {
                    let _ = tokio::io::copy(&mut sr, &mut cw).await;
                    let _ = cw.shutdown().await;
                };
                tokio::join!(up, down);
            });
        }
    });
    (p, seen)
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// Echo through `node` (with `{PORT}` replaced by the relay's port) and
/// check the ClientHello: `ech` says whether the inner name must be hidden.
async fn run(listener: &str, node: &str, ech: bool) {
    eprintln!("case ech={ech} {node}");
    let (srv, port) = Server::listener(listener);
    let (relay, seen) = sniff(port).await;
    let ob = outbound(&node.replace("{PORT}", &relay.to_string()));
    for size in [1usize, 70_000, 1024 * 1024] {
        check_tcp(&ob, size).await;
    }
    let v = seen.lock().unwrap().clone();
    if ech {
        assert!(!contains(&v, INNER), "inner SNI {INNER} visible on the wire");
        assert!(contains(&v, PUBLIC), "outer SNI {PUBLIC} missing");
    } else {
        assert!(contains(&v, INNER), "control: {INNER} should be visible without ECH");
    }
    drop(srv);
}

fn tls_in(key: &str) -> String {
    format!(", certificate: {{CERT}}, private-key: {{KEY}}, ech-key: {key}")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn ech_trojan_vless_vmess() {
    let (cfg, key) = ech_keypair(PUBLIC);
    let ech = format!(", ech-opts: {{enable: true, config: {cfg}}}");
    let trojan_in = |x: &str| {
        format!("{{name: in, type: trojan, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, password: secret}}]{}{x}}}", tls_in(&key))
    };
    let trojan_out = |x: &str| {
        format!("{{name: node, type: trojan, server: 127.0.0.1, port: {{PORT}}, password: secret, sni: {INNER}, skip-cert-verify: true{x}}}")
    };
    run(&trojan_in(""), &trojan_out(""), false).await;
    run(&trojan_in(""), &trojan_out(&ech), true).await;
    run(&trojan_in(", ws-path: /echo"), &trojan_out(&format!(", network: ws, ws-opts: {{path: /echo}}{ech}")), true).await;
    run(&trojan_in(", grpc-service-name: echo"), &trojan_out(&format!(", network: grpc, grpc-opts: {{grpc-service-name: echo}}{ech}")), true).await;

    let vless_in = |x: &str| {
        format!("{{name: in, type: vless, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, uuid: {UUID}}}]{}{x}}}", tls_in(&key))
    };
    let vless_out = |x: &str| {
        format!("{{name: node, type: vless, server: 127.0.0.1, port: {{PORT}}, uuid: {UUID}, tls: true, servername: {INNER}, skip-cert-verify: true{x}}}")
    };
    run(&vless_in(""), &vless_out(&ech), true).await;
    run(&vless_in(", ws-path: /echo"), &vless_out(&format!(", network: ws, ws-opts: {{path: /echo}}{ech}")), true).await;

    let vmess_in = |x: &str| {
        format!("{{name: in, type: vmess, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, uuid: {UUID}, alterId: 0}}]{}{x}}}", tls_in(&key))
    };
    let vmess_out = |x: &str| {
        format!("{{name: node, type: vmess, server: 127.0.0.1, port: {{PORT}}, uuid: {UUID}, alterId: 0, cipher: auto, tls: true, servername: {INNER}, skip-cert-verify: true{x}}}")
    };
    run(&vmess_in(""), &vmess_out(&ech), true).await;
    run(&vmess_in(", ws-path: /echo"), &vmess_out(&format!(", network: ws, ws-opts: {{path: /echo}}{ech}")), true).await;
    let _ = std::fs::remove_file(&key);
}

/// A config for another key: the server answers with the outer handshake
/// and the client must fail (Go: ECHRejectionError), not fall back silently.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn ech_rejected_and_bad_config() {
    let (_cfg, key) = ech_keypair(PUBLIC);
    let (other, key2) = ech_keypair(PUBLIC);
    let _ = std::fs::remove_file(&key2);
    let (srv, port) = Server::listener(&format!(
        "{{name: in, type: trojan, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, password: secret}}]{}}}",
        tls_in(&key)
    ));
    let ob = outbound(&format!(
        "{{name: node, type: trojan, server: 127.0.0.1, port: {port}, password: secret, sni: {INNER}, skip-cert-verify: true, ech-opts: {{enable: true, config: {other}}}}}"
    ));
    let echo = tcp_echo().await;
    let r = ob.dial_tcp(&proxy_core::Address::parse(&format!("127.0.0.1:{echo}")).unwrap()).await;
    let mut s = match r {
        Err(e) => {
            eprintln!("rejected at dial: {e}");
            drop(srv);
            let _ = std::fs::remove_file(&key);
            return;
        }
        Ok(s) => s,
    };
    // trojan sends its request with the first write: the handshake error
    // surfaces there or on the read.
    let w = s.write_all(b"ping").await;
    let mut b = [0u8; 4];
    let rd = s.read_exact(&mut b).await;
    let err = w.err().or(rd.err()).expect("ECH rejection must fail the connection");
    eprintln!("rejected: {err}");
    assert!(err.to_string().to_lowercase().contains("ech"), "{err}");
    drop(srv);
    let _ = std::fs::remove_file(&key);

    let e = try_outbound(&format!(
        "{{name: node, type: trojan, server: 127.0.0.1, port: 1, password: secret, ech-opts: {{enable: true, config: '%%%'}}}}"
    ))
    .err()
    .unwrap();
    assert!(e.starts_with("base64 decode ech config string failed:"), "{e}");
}

/// Vision's outer TLS is this workspace's own TLS client: ECH there for the
/// Go hello and the uTLS parrots (which carry a GREASE ECH extension that
/// the real one replaces).
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn ech_vision() {
    let (cfg, key) = ech_keypair(PUBLIC);
    let ech = format!(", ech-opts: {{enable: true, config: {cfg}}}");
    let inb = format!(
        "{{name: in, type: vless, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, uuid: {UUID}, flow: xtls-rprx-vision}}]{}}}",
        tls_in(&key)
    );
    let node = |x: &str| {
        format!("{{name: node, type: vless, server: 127.0.0.1, port: {{PORT}}, uuid: {UUID}, flow: xtls-rprx-vision, tls: true, servername: {INNER}, skip-cert-verify: true{x}}}")
    };
    run(&inb, &node(""), false).await;
    run(&inb, &node(&ech), true).await;
    // (android and 360 are TLS 1.2 parrots: Vision refuses them with or without ECH)
    for fp in ["chrome", "firefox", "safari", "ios", "edge", "qq", "random", "randomized"] {
        run(&inb, &node(&format!(", client-fingerprint: {fp}{ech}")), true).await;
    }
    // another key's config: rejected
    let (other, k2) = ech_keypair(PUBLIC);
    let _ = std::fs::remove_file(&k2);
    let (srv, port) = Server::listener(&inb);
    let ob = outbound(&node(&format!(", ech-opts: {{enable: true, config: {other}}}")).replace("{PORT}", &port.to_string()));
    let echo = tcp_echo().await;
    let r = ob.dial_tcp(&proxy_core::Address::parse(&format!("127.0.0.1:{echo}")).unwrap()).await;
    let err = match r {
        Err(e) => e,
        Ok(mut s) => {
            let w = s.write_all(b"ping").await;
            let mut b = [0u8; 4];
            let rd = s.read_exact(&mut b).await;
            w.err().or(rd.err()).expect("must fail")
        }
    };
    assert!(err.to_string().contains("tls: server rejected ECH"), "{err}");
    drop(srv);
    let _ = std::fs::remove_file(&key);
}
