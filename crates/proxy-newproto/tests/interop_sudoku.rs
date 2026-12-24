//! Sudoku against mihomo's sudoku listener. Run with
//! `cargo test -p proxy-newproto --test interop_sudoku -- --ignored --nocapture --test-threads 1`.
mod common;
use common::*;
use std::time::Duration;

const KEY: &str = "sudoku-test-key";

fn server(extra: &str) -> (Server, u16) {
    let port = free_port();
    let s = Server::start(
        &format!("listeners:\n  - {{name: in, type: sudoku, listen: 127.0.0.1, port: {port}, key: {KEY}{extra}}}"),
        Some(port),
    );
    (s, port)
}

fn client(port: u16, extra: &str) -> String {
    format!("{{name: s, type: sudoku, server: 127.0.0.1, port: {port}, key: {KEY}{extra}}}")
}

/// (server extra, client extra)
const MODES: &[(&str, &str)] = &[
    ("", ""),
    (", aead-method: aes-128-gcm", ", aead-method: aes-128-gcm"),
    (", aead-method: none", ", aead-method: none"),
    (", table-type: prefer_ascii", ", table-type: prefer_ascii"),
    (", table-type: up_ascii_down_entropy", ", table-type: up_ascii_down_entropy"),
    (", table-type: up_entropy_down_ascii, custom-table: xpxvvpvv", ", table-type: up_entropy_down_ascii, custom-table: xpxvvpvv"),
    (", enable-pure-downlink: false", ", enable-pure-downlink: false"),
    (", enable-pure-downlink: false, table-type: prefer_ascii", ", enable-pure-downlink: false, table-type: prefer_ascii"),
    (", padding-min: 0, padding-max: 0", ", padding-min: 0, padding-max: 0"),
    (", padding-min: 100, padding-max: 100", ", padding-min: 100, padding-max: 100"),
    (", disable-http-mask: true", ", http-mask: false"),
    (", path-root: abc", ", path-root: abc"),
    (", custom-tables: [xpxvvpvv, vxpvxvvp, pxvxpvvv]", ", custom-tables: [xpxvvpvv, vxpvxvvp, pxvxpvvv]"),
    ("", ", multiplex: 'on'"),
    (", enable-pure-downlink: false", ", multiplex: 'on', enable-pure-downlink: false"),
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn sudoku_modes() {
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    for (sx, cx) in MODES {
        eprintln!("mode server[{sx}] client[{cx}]");
        let (srv, port) = server(sx);
        let ob = outbound(&client(port, cx));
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
        check_tcp_domain(&ob, echo).await;
        check_udp(&ob, uecho).await;
        drop(srv);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn sudoku_key_pair_and_wrong_key() {
    let echo = tcp_echo().await;
    // mihomo `generate sudoku-keypair` style: server holds the public key, client the split private key.
    let out = std::process::Command::new(mihomo()).args(["generate", "sudoku-keypair"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    eprintln!("keypair output: {text}");
    let mut priv_key = String::new();
    let mut pub_key = String::new();
    for line in text.lines() {
        let l = line.to_ascii_lowercase();
        let v = line.rsplit([':', ' ']).next().unwrap_or("").trim().to_string();
        if l.contains("private") {
            priv_key = v;
        } else if l.contains("public") {
            pub_key = v;
        }
    }
    if !priv_key.is_empty() && !pub_key.is_empty() {
        let port = free_port();
        let _s = Server::start(
            &format!("listeners:\n  - {{name: in, type: sudoku, listen: 127.0.0.1, port: {port}, key: {pub_key}}}"),
            Some(port),
        );
        let ob = outbound(&format!("{{name: s, type: sudoku, server: 127.0.0.1, port: {port}, key: {priv_key}}}"));
        check_tcp(&ob, echo, 100_000).await;
    } else {
        eprintln!("skipping key pair case: no keypair generator");
    }
    let (_srv, port) = server("");
    let ob = outbound(&client(port, "").replace(KEY, "wrong-key"));
    let r = tokio::time::timeout(Duration::from_secs(8), async {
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
fn sudoku_info() {
    let ob = try_outbound("{name: s, type: sudoku, server: 1.2.3.4, port: 443, key: k}").unwrap();
    assert_eq!(ob.info().kind, "Sudoku");
    assert_eq!(ob.info().addr, "1.2.3.4:443");
    assert!(ob.info().udp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn sudoku_throughput() {
    for (sx, cx) in [("", ""), (", enable-pure-downlink: false", ", enable-pure-downlink: false")] {
        let (_srv, port) = server(sx);
        let ob = outbound(&client(port, cx));
        let p = client(port, cx).replace("name: s,", "name: p,");
        compare_throughput(&format!("sudoku{cx}"), &ob, &p, 128 << 20).await;
    }
}

/// HTTPMask tunnel modes (stream / poll / auto / ws) against mihomo's sudoku
/// listener with the matching `http-mask-mode`, with and without the early
/// handshake (`multiplex: auto` skips it), session mux over a tunnel, and a
/// path root.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn sudoku_http_tunnels() {
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    let cases: &[(&str, &str)] = &[
        (", http-mask-mode: stream", ", http-mask-mode: stream"),
        (", http-mask-mode: poll", ", http-mask-mode: poll"),
        (", http-mask-mode: ws", ", http-mask-mode: ws"),
        (", http-mask-mode: auto", ", http-mask-mode: auto"),
        (", http-mask-mode: auto", ", http-mask-mode: poll"),
        (", http-mask-mode: auto", ", http-mask-mode: ws"),
        (", http-mask-mode: stream", ", http-mask-mode: stream, multiplex: auto"),
        (", http-mask-mode: poll", ", http-mask-mode: poll, multiplex: auto"),
        (", http-mask-mode: stream", ", http-mask-mode: stream, multiplex: 'on'"),
        (", http-mask-mode: ws", ", http-mask-mode: ws, multiplex: 'on'"),
        (", http-mask-mode: stream, path-root: pr", ", httpmask: {mode: stream, path-root: pr}"),
        (", http-mask-mode: ws, enable-pure-downlink: false", ", http-mask-mode: ws, enable-pure-downlink: false"),
        (", http-mask-mode: stream, aead-method: none, table-type: prefer_ascii", ", http-mask-mode: stream, aead-method: none, table-type: prefer_ascii"),
        (", http-mask-mode: poll, custom-tables: [xpxvvpvv, vxpvxvvp]", ", http-mask-mode: poll, custom-tables: [xpxvvpvv, vxpvxvvp]"),
    ];
    for (sx, cx) in cases {
        eprintln!("tunnel server[{sx}] client[{cx}]");
        let (srv, port) = server(sx);
        let ob = outbound(&client(port, cx));
        check_tcp(&ob, echo, 300_000).await;
        check_tcp(&ob, echo, 10).await;
        let mut hs = Vec::new();
        for _ in 0..3 {
            let ob = ob.clone();
            hs.push(tokio::spawn(async move { check_tcp(&ob, echo, 50_000).await }));
        }
        for h in hs {
            h.await.unwrap();
        }
        check_udp(&ob, uecho).await;
        println!("sudoku tunnel ok:{cx}");
        drop(srv);
    }
    // a wrong key must fail on every tunnel mode
    for m in ["stream", "poll", "ws"] {
        let (_srv, port) = server(&format!(", http-mask-mode: {m}"));
        let ob = outbound(&client(port, &format!(", http-mask-mode: {m}")).replace(KEY, "other-key"));
        let r = tokio::time::timeout(Duration::from_secs(15), async {
            let mut s = ob.dial_tcp(&local(echo)).await?;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            s.write_all(b"x").await?;
            let mut b = [0u8; 1];
            s.read_exact(&mut b).await?;
            Ok::<_, std::io::Error>(())
        })
        .await;
        assert!(!matches!(r, Ok(Ok(()))), "{m}: wrong key accepted");
    }
}

/// Loopback bulk transfer through the HTTP tunnels, ours vs mihomo as client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn sudoku_tunnel_throughput() {
    for m in ["stream", "ws", "poll"] {
        let cx = format!(", http-mask-mode: {m}, enable-pure-downlink: false");
        let (_srv, port) = server(&cx);
        let ob = outbound(&client(port, &cx));
        let p = client(port, &cx).replace("name: s,", "name: p,");
        compare_throughput(&format!("sudoku-{m}"), &ob, &p, 32 << 20).await;
    }
}
