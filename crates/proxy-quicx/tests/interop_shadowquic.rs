//! ShadowQUIC against mihomo's shadowquic inbound (JLS, v1/v2, datagram and
//! stream UDP, brutal negotiation).
//! Run: cargo test -p proxy-quicx --test interop_shadowquic -- --ignored --nocapture
mod common;
use common::*;

fn inbound(port: u16, extra: &str) -> String {
    let up = free_udp_port();
    format!(
        "listeners:\n  - {{name: sq, type: shadowquic, listen: 127.0.0.1, port: {port}, users: [{{username: su, password: spw}}], jls-upstream: {{addr: '127.0.0.1:{up}'}}{extra}}}\n"
    )
}

fn node(port: u16, extra: &str) -> String {
    format!("{{name: p, type: shadowquic, server: 127.0.0.1, port: {port}, username: su, password: spw, sni: example.com{extra}}}")
}

async fn run(server_extra: &str, client_extra: &str) {
    let port = free_udp_port();
    let srv = Server::start(&inbound(port, server_extra), None);
    let ob = outbound(&node(port, client_extra));
    let echo = tcp_echo().await;
    let r = tokio::time::timeout(std::time::Duration::from_secs(10), ob.dial_tcp(&local(echo))).await;
    if !matches!(r, Ok(Ok(_))) {
        panic!("dial failed: {:?}\n{}", r.err().map(|_| "timeout").or(None), srv.log());
    }
    eprintln!("[{client_extra}] small");
    check_tcp(&ob, echo, 10).await;
    eprintln!("[{client_extra}] 3M");
    check_tcp(&ob, echo, 3 << 20).await;
    eprintln!("[{client_extra}] rest");
    check_tcp_domain(&ob, echo).await;
    let uecho = udp_echo().await;
    check_udp(&ob, uecho).await;
    // a second association and a second destination on the same one
    let u2 = udp_echo().await;
    let d = ob.dial_udp(&local(uecho)).await.unwrap();
    for p in [uecho, u2, uecho] {
        d.send_to(b"ping", &local(p)).await.unwrap();
        let mut b = [0u8; 64];
        let (n, from) = tokio::time::timeout(std::time::Duration::from_secs(3), d.recv_from(&mut b)).await.unwrap().unwrap();
        assert_eq!(&b[..n], b"ping");
        assert_eq!(from.port(), p);
    }
    let mut js = Vec::new();
    for _ in 0..8 {
        let ob = ob.clone();
        js.push(tokio::spawn(async move { check_tcp(&ob, echo, 300_000).await }));
    }
    for j in js {
        j.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn v1_datagram() {
    run("", "").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn v1_stream() {
    run("", ", udp-over-stream: true").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn v2_datagram_and_stream() {
    run(", quic-versions: [v2]", ", quic-versions: [v2]").await;
    run(", quic-versions: [v2]", ", quic-versions: [v2, v1], udp-over-stream: true").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn options_and_brutal() {
    run("", ", congestion-controller: bbr, cwnd: 10, keep-alive-interval: 5000").await;
    run("", ", recv-window-conn: 8192, recv-window: 32768, max-open-streams: 4").await;
    run(", up: 200 Mbps, down: 200 Mbps", ", up: 100 Mbps, down: 100 Mbps").await;
    run("", ", up: 100 Mbps").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn wrong_password() {
    let port = free_udp_port();
    let _srv = Server::start(&inbound(port, ""), None);
    let ob = outbound(&format!("{{name: p, type: shadowquic, server: 127.0.0.1, port: {port}, username: su, password: bad, sni: example.com}}"));
    let r = tokio::time::timeout(std::time::Duration::from_secs(8), ob.dial_tcp(&local(9))).await;
    assert!(!matches!(r, Ok(Ok(_))), "wrong password must not connect");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn throughput() {
    let port = free_udp_port();
    let _srv = Server::start(&inbound(port, ""), None);
    let y = node(port, "");
    let ob = outbound(&y);
    compare_throughput("shadowquic", &ob, &y, 300 << 20).await;
}
