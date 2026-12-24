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
    let e = try_outbound("{name: a, type: anytls, server: 1.2.3.4, port: 1, password: p, shadow-tls-opts: {password: x, version: 3}, jls-opts: {username: u, password: yy}}").err().unwrap();
    assert!(e.contains("mutually exclusive"), "{e}");
    let e = try_outbound("{name: a, type: anytls, server: 1.2.3.4, port: 1, password: p, restls-opts: {password: x, version-hint: tls13}, shadow-tls-opts: {password: x, version: 3}}").err().unwrap();
    assert!(e.contains("security modes are mutually exclusive: ShadowTLS, Restls"), "{e}");
    assert!(try_outbound("{name: a, type: anytls, server: 1.2.3.4, port: 1, password: p, restls-opts: {password: x, version-hint: tls13}}").is_ok());
    assert!(try_outbound("{name: a, type: anytls, server: 1.2.3.4, port: 1, password: p, restls-opts: {password: x, version-hint: tls14}}").is_err());
    let e = try_outbound("{name: a, type: anytls, server: 1.2.3.4, port: 1, password: p, ech-opts: {enable: true, config: '!!'}}").err().unwrap();
    assert!(e.contains("base64 decode ech config"), "{e}");
    assert!(try_outbound("{name: a, type: anytls, server: 1.2.3.4, port: 1, password: p, ech-opts: {enable: false, config: '!!'}}").is_ok());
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

/// ShadowTLS v2/v3, Restls (TLS 1.3 / 1.2) and JLS through mihomo's anytls
/// inbound (`shadow-tls`, `res-tls`, `jls-config`), with a local HTTPS
/// listener as the camouflage handshake destination.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn anytls_security_modes() {
    let (c, k) = cert();
    let dport = free_port();
    let _dest = Server::start(
        &format!("listeners:\n  - {{name: dest, type: http, listen: 127.0.0.1, port: {dport}, certificate: {c}, private-key: {k}}}"),
        Some(dport),
    );
    // a TLS 1.2-only camouflage site for Restls tls12 (the hint must match the site)
    let d12 = tls12_site(&c, &k).await;
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    let cases = [
        (
            format!("shadow-tls: {{enable: true, version: 3, users: [{{name: su, password: stpw}}], handshake: {{dest: '127.0.0.1:{dport}'}}}}"),
            "shadow-tls-opts: {password: stpw, version: 3}, client-fingerprint: chrome".to_string(),
        ),
        (
            format!("shadow-tls: {{enable: true, version: 2, password: stpw, handshake: {{dest: '127.0.0.1:{dport}'}}}}"),
            "shadow-tls-opts: {password: stpw, version: 2}".to_string(),
        ),
        (format!("res-tls: {{enable: true, dest: '127.0.0.1:{dport}', password: rpw}}"), "restls-opts: {password: rpw, version-hint: tls13}, client-fingerprint: chrome".to_string()),
        (format!("res-tls: {{enable: true, dest: '127.0.0.1:{d12}', password: rpw}}"), "restls-opts: {password: rpw, version-hint: tls12}, client-fingerprint: firefox".to_string()),
        (
            format!("jls-config: {{enable: true, users: [{{username: ju, password: jp}}], sni: example.com, dest: '127.0.0.1:{dport}'}}"),
            "jls-opts: {username: ju, password: jp}, client-fingerprint: chrome".to_string(),
        ),
    ];
    for (srv_yaml, cli_yaml) in cases {
        let port = free_port();
        let srv = Server::start(
            &format!("listeners:\n  - {{name: in, type: anytls, listen: 127.0.0.1, port: {port}, users: {{u: anypw}}, {srv_yaml}}}"),
            Some(port),
        );
        let ob = outbound(&client(port, &format!(", {cli_yaml}")));
        check_tcp(&ob, echo, 1 << 20).await;
        for _ in 0..3 {
            check_tcp(&ob, echo, 5000).await;
        }
        let mut hs = Vec::new();
        for _ in 0..4 {
            let ob = ob.clone();
            hs.push(tokio::spawn(async move { check_tcp(&ob, echo, 100_000).await }));
        }
        for h in hs {
            h.await.unwrap();
        }
        check_udp(&ob, uecho).await;
        // a second, independent node (fresh session) must also work
        let ob2 = outbound(&client(port, &format!(", disable-reuse: true, {cli_yaml}")));
        check_tcp(&ob2, echo, 20_000).await;
        println!("anytls security ok: {cli_yaml}");
        drop(srv);
    }
}

fn open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd").map(|d| d.count()).unwrap_or(0)
}

/// Regression: a dropped node used to keep its idle sessions (and their TLS
/// connections) alive forever, because the writer task held the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn anytls_dropped_node_releases_sessions() {
    let (srv, port) = server("");
    let echo = tcp_echo().await;
    let before = open_fds();
    for _ in 0..30 {
        let ob = outbound(&client(port, ""));
        check_tcp(&ob, echo, 1000).await;
        drop(ob);
    }
    let mut after = open_fds();
    for _ in 0..50 {
        if after <= before + 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        after = open_fds();
    }
    assert!(after <= before + 5, "fds before {before}, after 30 dropped nodes {after}");
    drop(srv);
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

/// `ech-opts` against the AnyTLS listener's `ech-key`: the SNI
/// `example.com` stays inside the encrypted ClientHello.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn anytls_ech() {
    let (cfg, key) = ech_keypair("ech-public.test");
    let (srv, port) = server(&format!(", ech-key: {key}"));
    let echo = tcp_echo().await;
    for ech in [false, true] {
        let (relay, seen) = sniff(port).await;
        let e = if ech { format!(", ech-opts: {{enable: true, config: {cfg}}}") } else { String::new() };
        let ob = outbound(&client(relay, &e));
        check_tcp(&ob, echo, 1 << 20).await;
        let v = seen.lock().unwrap().clone();
        assert_eq!(has(&v, "example.com"), !ech, "ech={ech}");
        assert_eq!(has(&v, "ech-public.test"), ech, "ech={ech}");
    }
    let (other, k2) = ech_keypair("ech-public.test");
    let _ = std::fs::remove_file(&k2);
    let ob = outbound(&client(port, &format!(", ech-opts: {{enable: true, config: {other}}}")));
    let e = ob.dial_tcp(&proxy_core::Address::parse(&format!("127.0.0.1:{echo}")).unwrap()).await.err().expect("rejected");
    assert!(e.to_string().contains("tls: server rejected ECH"), "{e}");
    drop(srv);
    let _ = std::fs::remove_file(&key);
}
