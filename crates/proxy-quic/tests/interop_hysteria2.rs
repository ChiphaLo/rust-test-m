//! hysteria2 against mihomo's hysteria2 inbound.
//! Run: CARGO_TARGET_DIR=/home/claude/targets/proxy-quic cargo test -p proxy-quic --test interop_hysteria2 -- --ignored --nocapture

mod common;
use common::*;

fn server(port: u16, extra: &str) -> Server {
    let (c, k) = cert();
    Server::start(
        &format!(
            "listeners:\n  - {{name: in, type: hysteria2, listen: 127.0.0.1, port: {port}, users: {{u: hy2-pass}}, certificate: {c}, private-key: {k}, alpn: [h3]{extra}}}\n"
        ),
        None,
    )
}

fn node(port: u16, extra: &str) -> String {
    format!("{{name: p, type: hysteria2, server: 127.0.0.1, port: {port}, password: hy2-pass, sni: example.com, skip-cert-verify: true, alpn: [h3]{extra}}}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn hy2_plain_tcp_udp() {
    let port = free_udp_port();
    let s = server(port, "");
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    let ob = outbound(&node(port, ", up: 64 Mbps, down: 100"));
    check_tcp(&ob, echo, 200_000).await;
    check_tcp_domain(&ob, echo).await;
    check_udp(&ob, uecho).await;
    // second dial reuses the connection
    check_tcp(&ob, echo, 10).await;
    // bad password is rejected
    let bad = outbound(&node(port, "").replace("hy2-pass", "nope"));
    let r = bad.dial_tcp(&local(echo)).await;
    assert!(r.is_err(), "bad password accepted");
    drop(s);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn hy2_salamander() {
    let port = free_udp_port();
    let obfs = ", obfs: salamander, obfs-password: local-salamander-key";
    let _s = server(port, obfs);
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    let ob = outbound(&node(port, obfs));
    check_tcp(&ob, echo, 300_000).await;
    check_udp(&ob, uecho).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn hy2_gecko() {
    let port = free_udp_port();
    let obfs = ", obfs: gecko, obfs-password: local-gecko-key, obfs-min-packet-size: 600, obfs-max-packet-size: 1000";
    let _s = server(port, obfs);
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    let ob = outbound(&node(port, obfs));
    check_tcp(&ob, echo, 100_000).await;
    check_udp(&ob, uecho).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn hy2_port_hopping() {
    // a DNAT-like relay with three front ports in front of one listener
    let port = free_udp_port();
    let obfs = ", obfs: salamander, obfs-password: hop-key";
    let _s = server(port, obfs);
    let (fronts, counters) = udp_hop_relay(port, 3).await;
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    let ports = fronts.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
    let ob = outbound(&format!(
        "{{name: p, type: hysteria2, server: 127.0.0.1, ports: '{ports}', hop-interval: 5, password: hy2-pass, sni: example.com, skip-cert-verify: true{obfs}}}"
    ));
    assert_eq!(ob.info().addr, "127.0.0.1:0");
    check_tcp(&ob, echo, 50_000).await;
    for _ in 0..3 {
        tokio::time::sleep(std::time::Duration::from_millis(5500)).await;
        check_tcp(&ob, echo, 50_000).await;
    }
    check_udp(&ob, uecho).await;
    let used = counters.iter().filter(|c| c.load(std::sync::atomic::Ordering::Relaxed) > 0).count();
    println!("hop front ports used: {used}/3 {:?}", counters);
    assert!(used >= 2, "client never hopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn hy2_throughput() {
    let port = free_udp_port();
    let _s = server(port, "");
    let n = node(port, "");
    let ob = outbound(&n);
    let bytes = std::env::var("BULK_MB").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(200) << 20;
    compare_throughput("hysteria2", &ob, &n, bytes).await;
    let obfs = ", obfs: salamander, obfs-password: k";
    let port2 = free_udp_port();
    let _s2 = server(port2, obfs);
    let n2 = node(port2, obfs);
    let ob2 = outbound(&n2);
    compare_throughput("hysteria2+salamander", &ob2, &n2, bytes).await;
    // Brutal: the client sends at `up` (400 Mbps = 50 MB/s)
    let n3 = node(port, ", up: 400 Mbps, down: 1000 Mbps");
    let ob3 = outbound(&n3);
    compare_throughput("hysteria2 brutal up=400Mbps", &ob3, &n3, bytes / 4).await;
}

/// Minimal STUN binding server (XOR-MAPPED-ADDRESS only).
async fn stun_server() -> u16 {
    let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let p = s.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut b = [0u8; 1500];
        loop {
            let Ok((n, from)) = s.recv_from(&mut b).await else { return };
            if n < 20 || b[0..2] != [0, 1] {
                continue;
            }
            let std::net::SocketAddr::V4(v4) = from else { continue };
            let mut r = vec![0x01, 0x01, 0, 12];
            r.extend_from_slice(&b[4..20]);
            r.extend_from_slice(&[0, 0x20, 0, 8, 0, 1]);
            r.extend_from_slice(&(v4.port() ^ 0x2112).to_be_bytes());
            let ip = v4.ip().octets();
            let key = [0x21u8, 0x12, 0xA4, 0x42];
            r.extend((0..4).map(|i| ip[i] ^ key[i]));
            let _ = s.send_to(&r, from).await;
        }
    });
    p
}

async fn realm_case(https: Option<&str>) {
    let (c, k) = cert();
    let stun = stun_server().await;
    let rport = free_port();
    let port = free_udp_port();
    let ctl_tls = https.map(|a| format!(", certificate: {c}, private-key: {k}, alpn: [{a}]")).unwrap_or_default();
    let scheme = if https.is_some() { "https" } else { "http" };
    let cli_tls = https.map(|a| format!(", sni: example.com, skip-cert-verify: true, alpn: [{a}]")).unwrap_or_default();
    let opts = format!("{{enable: true, server-url: '{scheme}://127.0.0.1:{rport}', token: realm-secret, realm-id: local-interop, stun-servers: ['127.0.0.1:{stun}']{cli_tls}}}");
    let _s = Server::start(
        &format!(
            "listeners:\n  - {{name: control, type: hysteria2-realm, listen: 127.0.0.1, port: {rport}, token: realm-secret{ctl_tls}}}\n  - {{name: in, type: hysteria2, listen: 127.0.0.1, port: {port}, users: {{u: hy2-pass}}, certificate: {c}, private-key: {k}, alpn: [h3], realm-opts: {opts}}}\n"
        ),
        Some(rport),
    );
    // let the server register with the controller
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    let ob = outbound(&format!(
        "{{name: p, type: hysteria2, server: 127.0.0.1, port: 1, ip-version: ipv4, password: hy2-pass, sni: example.com, skip-cert-verify: true, realm-opts: {opts}}}"
    ));
    check_tcp(&ob, echo, 32768).await;
    check_udp(&ob, uecho).await;
    let bad = outbound(&format!(
        "{{name: p, type: hysteria2, server: 127.0.0.1, port: 1, password: hy2-pass, skip-cert-verify: true, realm-opts: {}}}",
        opts.replace("realm-secret", "invalid-token")
    ));
    let e = bad.dial_tcp(&local(echo)).await.err().expect("invalid realm token accepted");
    assert!(e.to_string().contains("401"), "{e}");
    let err = try_outbound(&format!(
        "{{name: p, type: hysteria2, server: 127.0.0.1, ports: '443,8443', password: x, realm-opts: {opts}}}"
    ))
    .err()
    .unwrap();
    assert!(err.contains("mutually exclusive"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn hy2_realm_http() {
    realm_case(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn hy2_realm_https_h2() {
    realm_case(Some("h2")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn hy2_realm_https_h1() {
    realm_case(Some("http/1.1")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn hy2_reconnect_after_server_restart() {
    let port = free_udp_port();
    let s = server(port, "");
    let echo = tcp_echo().await;
    let ob = outbound(&node(port, ""));
    check_tcp(&ob, echo, 1000).await;
    s.stop();
    let _s2 = server(port, "");
    let t = std::time::Instant::now();
    loop {
        let r = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut st = ob.dial_tcp(&local(echo)).await?;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            st.write_all(b"again").await?;
            let mut b = [0u8; 5];
            st.read_exact(&mut b).await?;
            Ok::<_, std::io::Error>(b)
        })
        .await;
        if let Ok(Ok(b)) = r {
            assert_eq!(&b, b"again");
            break;
        }
        assert!(t.elapsed() < std::time::Duration::from_secs(45), "no reconnect: {r:?}");
    }
    println!("reconnected after {:?}", t.elapsed());
}
