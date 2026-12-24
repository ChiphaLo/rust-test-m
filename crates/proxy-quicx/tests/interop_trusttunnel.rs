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
