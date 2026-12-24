//! Snell against mihomo's snell listener.
//! Run: cargo test -p proxy-ss --test interop_snell -- --ignored --nocapture

mod common;
use common::*;

async fn run(version: i64, out_version: i64, udp: bool, obfs: &str, extra_out: &str, big: usize) {
    let p = free_port();
    let obfs_in = if obfs.is_empty() { String::new() } else { format!(", obfs-opts: {{mode: {obfs}, host: bing.com}}") };
    let srv = Server::start(&format!(
        "listeners:\n  - {{name: in1, type: snell, listen: 127.0.0.1, port: {p}, psk: snellpsk, udp: true, version: {version}{obfs_in}}}\n"
    ));
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    let ob = outbound(&format!(
        "{{name: t1, type: snell, server: 127.0.0.1, port: {p}, psk: snellpsk, version: {out_version}{}{obfs_in}{extra_out}}}",
        if udp { ", udp: true" } else { "" }
    ));
    eprintln!("== snell v{out_version} obfs={obfs} {extra_out}");
    let r = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        check_tcp(&ob, echo, big).await;
        // several sequential requests (exercises the reuse pool)
        for _ in 0..3 {
            check_tcp(&ob, echo, 0).await;
        }
        if udp {
            check_udp(&ob, uecho).await;
        }
    })
    .await;
    if r.is_err() {
        panic!("timeout\n{}", srv.log());
    }
}

#[tokio::test]
#[ignore]
async fn snell_v1() {
    run(1, 1, false, "", "", 2 << 20).await;
}

#[tokio::test]
#[ignore]
async fn snell_v2_reuse() {
    run(2, 2, false, "", "", 2 << 20).await;
}

#[tokio::test]
#[ignore]
async fn snell_v3_udp() {
    run(3, 3, true, "", "", 2 << 20).await;
}

#[tokio::test]
#[ignore]
async fn snell_v4_udp() {
    run(4, 4, true, "", "", 2 << 20).await;
}

#[tokio::test]
#[ignore]
async fn snell_v4_reuse() {
    run(4, 4, true, "", ", reuse: true", 1 << 20).await;
}

#[tokio::test]
#[ignore]
async fn snell_v5() {
    run(5, 5, true, "", "", 1 << 20).await;
}

#[tokio::test]
#[ignore]
async fn snell_obfs() {
    run(3, 3, false, "http", "", 1 << 20).await;
    run(4, 4, true, "tls", "", 1 << 20).await;
    run(1, 1, false, "tls", "", 1 << 20).await;
}

#[test]
fn snell_parse_errors() {
    let e = try_outbound("{name: t1, type: snell, server: 1.2.3.4, port: 1, psk: x, version: 2, udp: true}").err().unwrap();
    assert_eq!(e, "snell version 2 not support UDP");
    let e = try_outbound("{name: t1, type: snell, server: 1.2.3.4, port: 1, psk: x, version: 6}").err().unwrap();
    assert_eq!(e, "snell version error: 6");
    let e = try_outbound("{name: t1, type: snell, server: 1.2.3.4, port: 1, psk: x, obfs-opts: {mode: foo}}").err().unwrap();
    assert_eq!(e, "snell 1.2.3.4:1 obfs mode error: foo");
    assert!(try_outbound("{name: t1, type: snell, server: 1.2.3.4, port: 1}").is_err());
}

/// Reuse (v2 / v4 + reuse): a request half-closed by both sides goes back to
/// the pool and the next request runs on the same connection.
#[tokio::test]
#[ignore]
async fn snell_reuse_pool() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for (v, extra) in [(2, ""), (4, ", reuse: true")] {
        let p = free_port();
        let _srv = Server::start(&format!(
            "listeners:\n  - {{name: in1, type: snell, listen: 127.0.0.1, port: {p}, psk: snellpsk, version: {v}}}\n"
        ));
        let echo = tcp_echo().await;
        let ob = outbound(&format!("{{name: t1, type: snell, server: 127.0.0.1, port: {p}, psk: snellpsk, version: {v}{extra}}}"));
        let before = proxy_ss::snell::POOL_HITS.load(std::sync::atomic::Ordering::Relaxed);
        for i in 0..4 {
            let dst = proxy_core::Address::Ip(format!("127.0.0.1:{echo}").parse().unwrap());
            let mut s = ob.dial_tcp(&dst).await.unwrap();
            let msg = format!("request {i}");
            s.write_all(msg.as_bytes()).await.unwrap();
            s.shutdown().await.unwrap();
            let mut got = Vec::new();
            tokio::time::timeout(std::time::Duration::from_secs(10), s.read_to_end(&mut got)).await.expect("timeout").unwrap();
            assert_eq!(got, msg.as_bytes());
            drop(s);
        }
        let hits = proxy_ss::snell::POOL_HITS.load(std::sync::atomic::Ordering::Relaxed) - before;
        eprintln!("snell v{v}: {hits} pooled requests");
        assert!(hits >= 3, "expected reuse, got {hits}");
    }
}
