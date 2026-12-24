//! Miu against the reference server built from the fork's transport/miu
//! (tests/miuserver, binary at /home/claude/bin/miuserver or $MIUSERVER).
mod common;
use common::*;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PSK: &str = "0123456789abcdef-miu";

struct Miu(Child, String);
impl Drop for Miu {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Miu {
    fn log(&self) -> String {
        std::fs::read_to_string(&self.1).unwrap_or_default()
    }
}

fn miu(args: &[&str]) -> (Miu, u16) {
    let bin = std::env::var("MIUSERVER").unwrap_or_else(|_| "/home/claude/bin/miuserver".into());
    let port = free_port();
    let logf = format!("/tmp/proxy-newproto-miu-{}-{port}.log", std::process::id());
    let child = Command::new(bin)
        .arg("-listen")
        .arg(format!("127.0.0.1:{port}"))
        .arg("-psk")
        .arg(PSK)
        .args(args)
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&logf).unwrap())
        .spawn()
        .expect("miuserver");
    let t = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(20));
    }
    (Miu(child, logf), port)
}

fn client(port: u16, extra: &str) -> String {
    format!("{{name: u, type: miu, server: 127.0.0.1, port: {port}, psk: {PSK}, sni: example.com, skip-cert-verify: true, udp: true{extra}}}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn miu_tcp_udp_reuse() {
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    for args in [vec![], vec!["-no-raw"], vec!["-padding", "stop=5;0=60-80;1=200-300;2=300-500,c,400-600;3=20-20,c,700-900;4=500-1000"]] {
        let (srv, port) = miu(&args);
        let ob = outbound(&client(port, ""));
        check_tcp(&ob, echo, 1 << 20).await;
        for _ in 0..4 {
            check_tcp(&ob, echo, 5000).await;
        }
        check_tcp_domain(&ob, echo).await;
        check_udp(&ob, uecho).await;
        let mut hs = Vec::new();
        for _ in 0..6 {
            let ob = ob.clone();
            hs.push(tokio::spawn(async move { check_tcp(&ob, echo, 200_000).await }));
        }
        for h in hs {
            h.await.unwrap();
        }
        let log = srv.log();
        println!("miu ok {args:?}: accepts={}", log.matches("ACCEPT").count());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn miu_half_close_and_abort() {
    let (srv, port) = miu(&[]);
    let ob = outbound(&client(port, ""));
    let echo = tcp_echo().await;
    // half close: END goes up, the echo comes back, then END comes down
    let mut s = ob.dial_tcp(&local(echo)).await.unwrap();
    s.write_all(b"half-close").await.unwrap();
    s.shutdown().await.unwrap();
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got)).await.unwrap().unwrap();
    assert_eq!(got, b"half-close");
    drop(s);
    // abort in the middle of a download: RESET, drain, the lane is reused
    let bulk = bulk_server().await;
    let mut s = ob.dial_tcp(&local(bulk)).await.unwrap();
    s.write_all(&((64u64 << 20) | (1 << 63)).to_be_bytes()).await.unwrap();
    let mut b = vec![0u8; 65536];
    s.read_exact(&mut b).await.unwrap();
    drop(s);
    tokio::time::sleep(Duration::from_millis(500)).await;
    check_tcp(&ob, echo, 10_000).await;
    // a server that speaks first: OPEN leaves on its own after 10 ms
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sp = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut c, _) = l.accept().await.unwrap();
        c.write_all(b"banner").await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    let mut s = ob.dial_tcp(&local(sp)).await.unwrap();
    let mut b = [0u8; 6];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut b)).await.unwrap().unwrap();
    assert_eq!(&b, b"banner");
    let log = srv.log();
    assert!(log.contains("RESET") || log.matches("CLOSE tcp").count() >= 3, "{log}");
    println!("lanes accepted: {}", log.matches("ACCEPT").count());
}

#[test]
fn miu_option_errors() {
    let e = try_outbound("{name: u, type: miu, server: 1.2.3.4, port: 1, psk: short}").err().unwrap();
    assert!(e.contains("psk too short"), "{e}");
    let e = try_outbound("{name: u, type: miu, server: 1.2.3.4, port: 1, psk: 0123456789abcdef, reality-opts: {public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA}}").err().unwrap();
    assert!(e.contains("needs client-fingerprint"), "{e}");
    assert!(try_outbound("{name: u, type: miu, server: 1.2.3.4, port: 1}").is_err());
    let ob = try_outbound("{name: u, type: miu, server: 1.2.3.4, port: 443, psk: 0123456789abcdef}").unwrap();
    assert_eq!(ob.info().kind, "Miu");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn miu_throughput() {
    let (_srv, port) = miu(&["-no-raw"]);
    let ob = outbound(&client(port, ""));
    let p = client(port, "").replace("name: u", "name: p");
    compare_throughput("miu", &ob, &p, 512 << 20).await;
}

/// Miu lanes over REALITY (`reality-opts` + `client-fingerprint`) against
/// tests/miurealityserver (binary /home/claude/bin/miurealityserver or
/// $MIUREALITYSERVER), with a local HTTPS listener as the handshake dest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn miu_reality() {
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let sk: [u8; 32] = rand::random();
    let pk = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(sk));
    let (c, k) = cert();
    let dport = free_port();
    let _dest = Server::start(
        &format!("listeners:\n  - {{name: dest, type: http, listen: 127.0.0.1, port: {dport}, certificate: {c}, private-key: {k}}}"),
        Some(dport),
    );
    let bin = std::env::var("MIUREALITYSERVER").unwrap_or_else(|_| "/home/claude/bin/miurealityserver".into());
    let port = free_port();
    let logf = format!("/tmp/proxy-newproto-miu-{}-{port}.log", std::process::id());
    let child = Command::new(bin)
        .args(["-listen", &format!("127.0.0.1:{port}"), "-psk", PSK, "-dest", &format!("127.0.0.1:{dport}")])
        .args(["-private-key", &b64(&sk), "-sni", "example.com", "-short-id", "0123abcd"])
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&logf).unwrap())
        .spawn()
        .expect("miurealityserver");
    let srv = Miu(child, logf);
    let t = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(20));
    }
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    let node = |pkey: &str, fp: &str| {
        format!(
            "{{name: u, type: miu, server: 127.0.0.1, port: {port}, psk: {PSK}, servername: example.com, udp: true, client-fingerprint: {fp}, reality-opts: {{public-key: {pkey}, short-id: 0123abcd}}}}"
        )
    };
    for fp in ["chrome", "firefox"] {
        let ob = outbound(&node(&b64(pk.as_bytes()), fp));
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
        println!("miu reality ok: {fp}");
    }
    // a wrong public key: REALITY forwards to the dest, whose certificate does not verify
    let other = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(rand::random::<[u8; 32]>()));
    let bad = outbound(&node(&b64(other.as_bytes()), "chrome"));
    let r = tokio::time::timeout(Duration::from_secs(10), async {
        let mut s = bad.dial_tcp(&local(echo)).await?;
        s.write_all(b"x").await?;
        let mut b = [0u8; 1];
        s.read_exact(&mut b).await?;
        Ok::<_, std::io::Error>(())
    })
    .await;
    assert!(!matches!(r, Ok(Ok(()))));
    assert!(srv.log().contains("ACCEPT"), "{}", srv.log());
}
