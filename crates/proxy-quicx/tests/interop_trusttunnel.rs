//! TrustTunnel against mihomo's trusttunnel inbound (HTTP/2 and HTTP/3).
//! Run: cargo test -p proxy-quicx --test interop_trusttunnel -- --ignored --nocapture
mod common;
use common::*;

fn inbound(port: u16) -> String {
    let (c, k) = cert();
    format!(
        "listeners:\n  - {{name: tt, type: trusttunnel, listen: 127.0.0.1, port: {port}, users: [{{username: user, password: pass}}], certificate: {c}, private-key: {k}, network: [tcp, udp]}}\n"
    )
}

async fn run(extra: &str, wait_tcp: bool) {
    let port = free_udp_port();
    let srv = Server::start(&inbound(port), if wait_tcp { Some(port) } else { None });
    let yaml = format!("{{name: t, type: trusttunnel, server: 127.0.0.1, port: {port}, username: user, password: pass, skip-cert-verify: true, udp: true{extra}}}");
    let ob = outbound(&yaml);
    let echo = tcp_echo().await;
    check_tcp(&ob, echo, 10).await;
    check_tcp(&ob, echo, 3 << 20).await;
    check_tcp_domain(&ob, echo).await;
    let uecho = udp_echo().await;
    check_udp(&ob, uecho).await;
    // concurrent streams across the pool
    let mut js = Vec::new();
    for _ in 0..12 {
        let ob = ob.clone();
        js.push(tokio::spawn(async move { check_tcp(&ob, echo, 200_000).await }));
    }
    for j in js {
        j.await.unwrap();
    }
    let _ = srv.log();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn h2_tcp_udp() {
    run("", true).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn h2_pool_and_health() {
    run(", alpn: [h2, http/1.1], max-connections: 4, health-check: true", true).await;
    run(", max-streams: 2", true).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn h3_tcp_udp() {
    run(", quic: true", true).await;
    run(", quic: true, congestion-controller: bbr, health-check: true", true).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn wrong_password() {
    let port = free_udp_port();
    let _srv = Server::start(&inbound(port), Some(port));
    for q in ["", ", quic: true"] {
        let ob = outbound(&format!("{{name: t, type: trusttunnel, server: 127.0.0.1, port: {port}, username: user, password: bad, skip-cert-verify: true{q}}}"));
        let echo = tcp_echo().await;
        let r = async {
            let mut s = ob.dial_tcp(&local(echo)).await?;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            s.write_all(b"x").await?;
            let mut b = [0u8; 1];
            s.read_exact(&mut b).await?;
            Ok::<_, std::io::Error>(())
        }
        .await;
        assert!(r.is_err(), "wrong password must fail ({q})");
        println!("wrong password{q}: {}", r.unwrap_err());
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn throughput() {
    let port = free_udp_port();
    let _srv = Server::start(&inbound(port), Some(port));
    for q in ["", ", quic: true"] {
        let y = format!("{{name: p, type: trusttunnel, server: 127.0.0.1, port: {port}, username: user, password: pass, skip-cert-verify: true, udp: true{q}}}");
        let ob = outbound(&y);
        compare_throughput(&format!("trusttunnel{q}"), &ob, &y, 300 << 20).await;
    }
}

/// `mihomo generate ech-keypair <public>`: (config base64, key file).
fn ech_keypair(public: &str) -> (String, String) {
    let out = std::process::Command::new(mihomo()).args(["generate", "ech-keypair", public]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let config = text.lines().find_map(|l| l.strip_prefix("Config: ")).unwrap().trim().to_string();
    let a = text.find("-----BEGIN ECH KEYS-----").unwrap();
    let b = text.find("-----END ECH KEYS-----").unwrap() + "-----END ECH KEYS-----".len();
    let path = format!("/tmp/ech-key-{}-{}.pem", std::process::id(), free_port());
    std::fs::write(&path, format!("{}\n", &text[a..b])).unwrap();
    (config, path)
}

/// A relay to `port` keeping the first client bytes of every connection.
async fn sniff(port: u16) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let s2 = seen.clone();
    tokio::spawn(async move {
        while let Ok((c, _)) = l.accept().await {
            let seen = s2.clone();
            tokio::spawn(async move {
                let s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let (mut cr, mut cw) = c.into_split();
                let (mut sr, mut sw) = s.into_split();
                let up = async move {
                    let mut buf = vec![0u8; 16384];
                    while let Ok(n @ 1..) = cr.read(&mut buf).await {
                        {
                            let mut v = seen.lock().unwrap();
                            if v.len() < 1 << 16 {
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
                };
                tokio::join!(up, down);
            });
        }
    });
    (p, seen)
}

fn has(hay: &[u8], n: &str) -> bool {
    hay.windows(n.len()).any(|w| w == n.as_bytes())
}

/// `ech-opts` over HTTP/2 (inner SNI hidden on the wire) and HTTP/3 (the
/// server accepts the right config and rejects another key's).
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn ech_h2_h3() {
    let (cfg, key) = ech_keypair("ech-public.test");
    let (other, k2) = ech_keypair("ech-public.test");
    let _ = std::fs::remove_file(&k2);
    let port = free_udp_port();
    let inb = inbound(port).replace("network: [tcp, udp]", &format!("network: [tcp, udp], ech-key: {key}"));
    let srv = Server::start(&inb, Some(port));
    let echo = tcp_echo().await;
    let node = |p: u16, x: &str| {
        format!("{{name: t, type: trusttunnel, server: 127.0.0.1, port: {p}, username: user, password: pass, sni: example.com, skip-cert-verify: true{x}}}")
    };
    for ech in [false, true] {
        let (relay, seen) = sniff(port).await;
        let e = if ech { format!(", ech-opts: {{enable: true, config: {cfg}}}") } else { String::new() };
        check_tcp(&outbound(&node(relay, &e)), echo, 1 << 20).await;
        let v = seen.lock().unwrap().clone();
        assert_eq!(has(&v, "example.com"), !ech, "h2 ech={ech}");
        assert_eq!(has(&v, "ech-public.test"), ech, "h2 ech={ech}");
    }
    check_tcp(&outbound(&node(port, &format!(", quic: true, ech-opts: {{enable: true, config: {cfg}}}"))), echo, 1 << 20).await;
    for q in ["", ", quic: true"] {
        let ob = outbound(&node(port, &format!("{q}, ech-opts: {{enable: true, config: {other}}}")));
        let e = ob.dial_tcp(&local(echo)).await.err().expect("rejected");
        eprintln!("rejected{q}: {e}");
        assert!(e.to_string().contains("tls: server rejected ECH"), "{e}");
    }
    drop(srv);
    let _ = std::fs::remove_file(&key);
}
