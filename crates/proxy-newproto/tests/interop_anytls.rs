//! AnyTLS against mihomo's AnyTLS listener. Run with
//! `cargo test -p proxy-newproto --test interop_anytls -- --ignored --nocapture`.
mod common;
use common::*;
use std::time::Duration;

fn server(extra: &str) -> (Server, u16) {
    let (c, k) = cert();
    let port = free_port();
    let s = Server::start(
        &format!("listeners:\n  - {{name: in, type: anytls, listen: 127.0.0.1, port: {port}, users: {{u: anypw}}, certificate: {c}, private-key: {k}{extra}}}"),
        Some(port),
    );
    (s, port)
}

fn client(port: u16, extra: &str) -> String {
    format!("{{name: a, type: anytls, server: 127.0.0.1, port: {port}, password: anypw, sni: example.com, skip-cert-verify: true, udp: true{extra}}}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn anytls_tcp_udp_and_reuse() {
    let (srv, port) = server("");
    let ob = outbound(&client(port, ", client-metadata: miaospeed, alpn: [h2, http/1.1]"));
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    check_tcp(&ob, echo, 1 << 20).await;
    // sequential dials reuse the idle session (stream ids >= 2, SYNACK path)
    for _ in 0..5 {
        check_tcp(&ob, echo, 3000).await;
    }
    // concurrent streams
    let mut hs = Vec::new();
    for _ in 0..8 {
        let ob = ob.clone();
        hs.push(tokio::spawn(async move { check_tcp(&ob, echo, 200_000).await }));
    }
    for h in hs {
        h.await.unwrap();
    }
    check_tcp_domain(&ob, echo).await;
    check_udp(&ob, uecho).await;
    drop(srv);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn anytls_server_padding_scheme_and_disable_reuse() {
    let scheme = "\"stop=5\\n0=60-80\\n1=200-300\\n2=300-500,c,400-600\\n3=20-20,c,700-900\\n4=500-1000\"";
    let (_srv, port) = server(&format!(", padding-scheme: {scheme}"));
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    for extra in ["", ", disable-reuse: true", ", min-idle-session: 2, idle-session-timeout: 6, idle-session-check-interval: 6"] {
        let ob = outbound(&client(port, extra));
        for _ in 0..3 {
            check_tcp(&ob, echo, 100_000).await;
        }
        check_udp(&ob, uecho).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn anytls_wrong_password_fails() {
    let (_srv, port) = server("");
    let ob = outbound(&client(port, "").replace("anypw", "bad"));
    let echo = tcp_echo().await;
    let r = tokio::time::timeout(Duration::from_secs(5), async {
        let mut s = ob.dial_tcp(&local(echo)).await?;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        s.write_all(b"x").await?;
        let mut b = [0u8; 1];
        s.read_exact(&mut b).await?;
        Ok::<_, std::io::Error>(())
    })
    .await;
    assert!(!matches!(r, Ok(Ok(()))));
}

#[test]
fn anytls_option_errors() {
    let e = try_outbound("{name: a, type: anytls, server: 1.2.3.4, port: 1, password: p, shadow-tls-opts: {password: x, version: 3}, jls-opts: {username: u, password: y}}").err().unwrap();
    assert!(e.contains("mutually exclusive"), "{e}");
    let e = try_outbound("{name: a, type: anytls, server: 1.2.3.4, port: 1, password: p, restls-opts: {password: x, version-hint: tls13}}").err().unwrap();
    assert!(e.contains("restls-opts: pending proxy-xtls"), "{e}");
    assert!(try_outbound("{name: a, type: anytls, server: 1.2.3.4, port: 1}").is_err());
    let ob = try_outbound("{name: a, type: anytls, server: 1.2.3.4, port: 443, password: p}").unwrap();
    assert_eq!(ob.info().kind, "AnyTLS");
    assert_eq!(ob.info().addr, "1.2.3.4:443");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn anytls_throughput() {
    let (_srv, port) = server("");
    let ob = outbound(&client(port, ""));
    let p = client(port, "").replace("name: a", "name: p");
    compare_throughput("anytls", &ob, &p, 512 << 20).await;
}
