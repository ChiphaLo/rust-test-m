//! tuic v4 / v5 against mihomo's tuic inbound.
//! Run: CARGO_TARGET_DIR=/home/claude/targets/proxy-quic cargo test -p proxy-quic --test interop_tuic -- --ignored --nocapture

mod common;
use common::*;

const UUID: &str = "2b0c2e3a-8c4e-4c1d-9d3e-001111111111";

fn server(port: u16, v4: bool) -> Server {
    let (c, k) = cert();
    let auth = if v4 { "token: [tuic-token]".to_string() } else { format!("users: {{'{UUID}': tuic-pass}}") };
    Server::start(
        &format!("listeners:\n  - {{name: in, type: tuic, listen: 127.0.0.1, port: {port}, {auth}, certificate: {c}, private-key: {k}, alpn: [h3]}}\n"),
        None,
    )
}

fn node(port: u16, v4: bool, extra: &str) -> String {
    let auth = if v4 { "token: tuic-token".to_string() } else { format!("uuid: {UUID}, password: tuic-pass") };
    format!("{{name: p, type: tuic, server: 127.0.0.1, port: {port}, {auth}, sni: example.com, skip-cert-verify: true, alpn: [h3], udp: true{extra}}}")
}

async fn run(v4: bool, extra: &str) {
    let port = free_udp_port();
    let _s = server(port, v4);
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    let ob = outbound(&node(port, v4, extra));
    check_tcp(&ob, echo, 200_000).await;
    check_tcp_domain(&ob, echo).await;
    check_udp(&ob, uecho).await;
    check_tcp(&ob, echo, 1000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn tuic_v5_native() {
    run(false, ", udp-relay-mode: native").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn tuic_v5_quic_bbr() {
    run(false, ", udp-relay-mode: quic, congestion-controller: bbr").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn tuic_v5_reduce_rtt_uot() {
    run(false, ", reduce-rtt: true, udp-over-stream: true, congestion-controller: new_reno").await;
    run(false, ", udp-over-stream: true, udp-over-stream-version: 2").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn tuic_v4_native() {
    run(true, ", udp-relay-mode: native").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn tuic_v4_quic_fast_open() {
    run(true, ", udp-relay-mode: quic, fast-open: true, congestion-controller: cubic").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn tuic_bad_credentials() {
    let port = free_udp_port();
    let _s = server(port, false);
    let echo = tcp_echo().await;
    let ob = outbound(&node(port, false, "").replace("tuic-pass", "nope"));
    // tuic has no connect response in v5: the server closes the connection
    let r = async {
        let mut s = ob.dial_tcp(&local(echo)).await?;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        s.write_all(b"x").await?;
        let mut b = [0u8; 1];
        s.read_exact(&mut b).await?;
        Ok::<_, std::io::Error>(())
    };
    let r = tokio::time::timeout(std::time::Duration::from_secs(10), r).await;
    assert!(matches!(r, Ok(Err(_))), "bad password accepted: {r:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn tuic_throughput() {
    let port = free_udp_port();
    let _s = server(port, false);
    let n = node(port, false, "");
    let ob = outbound(&n);
    let bytes = std::env::var("BULK_MB").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(200) << 20;
    compare_throughput("tuic-v5", &ob, &n, bytes).await;
    let nb = node(port, false, ", congestion-controller: bbr");
    let obb = outbound(&nb);
    compare_throughput("tuic-v5-bbr", &obb, &nb, bytes).await;
}
