//! Mieru against mihomo's mieru listener (TCP and UDP transports).
mod common;
use base64::Engine;
use common::*;

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn server(transport: &str, port: &str) -> Server {
    let wait = if transport == "TCP" { port.split('-').next().unwrap().parse().ok() } else { None };
    Server::start(
        &format!("listeners:\n  - {{name: in, type: mieru, listen: 127.0.0.1, port: {port}, transport: {transport}, users: {{mu: mpw}}}}"),
        wait,
    )
}

fn client(transport: &str, port: u16, extra: &str) -> String {
    format!("{{name: m, type: mieru, server: 127.0.0.1, port: {port}, transport: {transport}, username: mu, password: mpw, udp: true{extra}}}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn mieru_tcp_modes() {
    let port = free_port();
    let srv = server("TCP", &port.to_string());
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    let patterns = [
        String::new(),
        format!(", traffic-pattern: {}", b64(&[0x08, 0x01, 0x10, 0x01])),
        format!(", traffic-pattern: {}", b64(&[0x32, 0x02, 0x08, 0x02])),
        format!(", traffic-pattern: {}", b64(&[0x32, 0x04, 0x08, 0x04, 0x10, 0x20])),
        format!(", traffic-pattern: {}", b64(&[0x1a, 0x04, 0x08, 0x01, 0x10, 0x02])),
        format!(", traffic-pattern: {}", b64(&[0x22, 0x0c, 0x08, 0x03, 0x2a, 0x08, b'0', b'0', b'0', b'1', b'0', b'2', b'0', b'3'])),
    ];
    let modes = ["", ", multiplexing: MULTIPLEXING_OFF", ", multiplexing: MULTIPLEXING_HIGH", ", handshake-mode: HANDSHAKE_NO_WAIT"];
    for p in &patterns {
        for m in modes {
            let ob = outbound(&client("TCP", port, &format!("{p}{m}")));
            check_tcp(&ob, echo, 300_000).await;
            check_tcp(&ob, echo, 10).await;
            check_tcp_domain(&ob, echo).await;
            check_udp(&ob, uecho).await;
            println!("mieru TCP ok:{p}{m}");
        }
    }
    let _ = srv.log();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn mieru_tcp_concurrent_and_large() {
    let port = free_port();
    let _srv = server("TCP", &port.to_string());
    let echo = tcp_echo().await;
    let ob = outbound(&client("TCP", port, ", multiplexing: MULTIPLEXING_HIGH"));
    check_tcp(&ob, echo, 8 << 20).await;
    let mut hs = Vec::new();
    for _ in 0..16 {
        let ob = ob.clone();
        hs.push(tokio::spawn(async move { check_tcp(&ob, echo, 500_000).await }));
    }
    for h in hs {
        h.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn mieru_udp_transport() {
    let port = free_udp_port();
    let srv = server("UDP", &port.to_string());
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    for extra in [
        String::new(),
        ", handshake-mode: HANDSHAKE_NO_WAIT".to_string(),
        format!(", traffic-pattern: {}", b64(&[0x32, 0x02, 0x08, 0x01])),
        format!(", traffic-pattern: {}", b64(&[0x08, 0x07, 0x10, 0x01])),
        ", multiplexing: MULTIPLEXING_OFF".to_string(),
    ] {
        let ob = outbound(&client("UDP", port, &extra));
        check_tcp(&ob, echo, 2 << 20).await;
        check_tcp(&ob, echo, 100).await;
        check_udp(&ob, uecho).await;
        println!("mieru UDP ok:{extra}");
    }
    let _ = srv.log();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn mieru_port_range() {
    let p = free_port();
    let range = format!("{}-{}", p, p + 2);
    let ok = (0..3).all(|i| std::net::TcpListener::bind(("127.0.0.1", p + i)).is_ok());
    if !ok {
        return;
    }
    let _srv = server("TCP", &range);
    std::thread::sleep(std::time::Duration::from_millis(300));
    let echo = tcp_echo().await;
    let ob = outbound(&format!(
        "{{name: m, type: mieru, server: 127.0.0.1, port-range: {range}, transport: TCP, username: mu, password: mpw, multiplexing: MULTIPLEXING_OFF}}"
    ));
    assert_eq!(ob.info().addr, format!("127.0.0.1:{p}"));
    for _ in 0..6 {
        check_tcp(&ob, echo, 1000).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn mieru_wrong_password() {
    let port = free_port();
    let _srv = server("TCP", &port.to_string());
    let echo = tcp_echo().await;
    let ob = outbound(&client("TCP", port, "").replace("mpw", "bad"));
    let r = tokio::time::timeout(std::time::Duration::from_secs(15), ob.dial_tcp(&local(echo))).await;
    assert!(!matches!(r, Ok(Ok(_))));
}

#[test]
fn mieru_option_errors() {
    let base = "{name: m, type: mieru, server: 1.2.3.4, transport: TCP, username: u, password: p";
    let e = |extra: &str| try_outbound(&format!("{base}{extra}}}")).err().unwrap_or_default();
    assert!(e("").contains("either port or port-range must be set"), "{}", e(""));
    assert!(e(", port: 1, port-range: 1-2").contains("cannot be set at the same time"));
    assert!(e(", port-range: 5-2").contains("begin port must be less than or equal to end port"));
    assert!(e(", port-range: x").contains("invalid port-range format"));
    assert!(e(", port-range: ' 1-2'").contains("unable to parse port range"));
    assert!(e(", port: 1, multiplexing: BAD").contains("invalid multiplexing level: BAD"));
    assert!(e(", port: 1, handshake-mode: BAD").contains("invalid handshake mode: BAD"));
    assert!(e(", port: 1, traffic-pattern: '!!'").contains("failed to decode traffic pattern"));
    assert!(e(", port: 1, traffic-pattern: KgMQrAI=").contains("invalid traffic pattern"));
    assert!(try_outbound(&format!("{{name: m, type: mieru, server: 1.2.3.4, port: 1, transport: QUIC, username: u, password: p}}"))
        .err()
        .unwrap()
        .contains("transport must be TCP or UDP"));
    let ob = try_outbound(&format!("{base}, port-range: 100-200}}")).unwrap();
    assert_eq!(ob.info().kind, "Mieru");
    assert_eq!(ob.info().addr, "1.2.3.4:100");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn mieru_throughput() {
    let port = free_port();
    let _srv = server("TCP", &port.to_string());
    let ob = outbound(&client("TCP", port, ""));
    let p = client("TCP", port, "").replace("{name: m,", "{name: p,");
    compare_throughput("mieru-tcp", &ob, &p, 512 << 20).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn mieru_udp_throughput() {
    let port = free_udp_port();
    let _srv = server("UDP", &port.to_string());
    let ob = outbound(&client("UDP", port, ""));
    let p = client("UDP", port, "").replace("{name: m,", "{name: p,");
    compare_throughput("mieru-udp", &ob, &p, 64 << 20).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn mieru_bulk() {
    let port = free_port();
    let srv = server("TCP", &port.to_string());
    let ob = outbound(&client("TCP", port, ""));
    let bulk = bulk_server().await;
    for _ in 0..2 {
        let mut s = ob.dial_tcp(&local(bulk)).await.unwrap();
        let r = tokio::spawn(async move { tokio::time::timeout(std::time::Duration::from_secs(20), bulk_down(&mut s, 4 << 20)).await }).await;
        if !matches!(r, Ok(Ok(_))) {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            panic!("failed {}", srv.log());
        }
        let mut s = ob.dial_tcp(&local(bulk)).await.unwrap();
        bulk_up(&mut s, 4 << 20).await;
    }
    println!("{}", srv.log());
}

