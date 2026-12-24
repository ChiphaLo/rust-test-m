//! kcptun plugin against mihomo's shadowsocks listener with `kcp-tun`.
//! Run: cargo test -p proxy-ss --test interop_kcptun -- --ignored --nocapture

mod common;
use common::*;

async fn kcp_case(opts: &str, big: usize, udp: bool) {
    let p = free_port();
    let extra = if opts.is_empty() { String::new() } else { format!(", {opts}") };
    let srv = Server::start(&format!(
        "listeners:\n  - {{name: in1, type: shadowsocks, listen: 127.0.0.1, port: {p}, cipher: aes-128-gcm, password: pw, udp: true, kcp-tun: {{enable: true{extra}}}}}\n"
    ));
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    let ob = outbound(&format!(
        "{{name: t1, type: ss, server: 127.0.0.1, port: {p}, cipher: aes-128-gcm, password: pw, udp: true, plugin: kcptun, plugin-opts: {{{opts}}}}}"
    ));
    eprintln!("== kcptun {opts}");
    let r = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        check_tcp(&ob, echo, big).await;
        if udp {
            check_udp(&ob, uecho).await;
        }
    })
    .await;
    if r.is_err() {
        panic!("{opts}: timeout\n{}", srv.log());
    }
}

#[tokio::test]
#[ignore]
async fn kcptun_defaults() {
    kcp_case("", 3_000_000, true).await;
}

#[tokio::test]
#[ignore]
async fn kcptun_modes() {
    kcp_case("key: s3cret, mode: fast3", 1_000_000, false).await;
    kcp_case("key: s3cret, mode: normal, acknodelay: true", 1_000_000, false).await;
    kcp_case("key: s3cret, mode: fast2, sndwnd: 256, rcvwnd: 256, mtu: 1200", 1_000_000, false).await;
}

#[tokio::test]
#[ignore]
async fn kcptun_nocomp_smux2_fec() {
    kcp_case("nocomp: true", 2_000_000, false).await;
    kcp_case("smuxver: 2, framesize: 4096", 2_000_000, false).await;
    kcp_case("datashard: 5, parityshard: 2", 1_000_000, false).await;
    kcp_case("datashard: -1, parityshard: -1", 1_000_000, false).await;
}

#[tokio::test]
#[ignore]
async fn kcptun_ciphers() {
    for c in ["null", "none", "xor", "tea", "xtea", "aes-128", "aes-192", "3des", "blowfish", "cast5", "twofish", "salsa20", "aes-128-gcm", "sm4"] {
        kcp_case(&format!("crypt: {c}"), 300_000, false).await;
    }
}

#[tokio::test]
#[ignore]
async fn kcptun_debug() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let opts = std::env::var("KOPTS").unwrap_or_default();
    let p = free_port();
    let extra = if opts.is_empty() { String::new() } else { format!(", {opts}") };
    let srv = Server::start(&format!(
        "listeners:\n  - {{name: in1, type: shadowsocks, listen: 127.0.0.1, port: {p}, cipher: aes-128-gcm, password: pw, udp: true, kcp-tun: {{enable: true{extra}}}}}\n"
    ));
    let echo = tcp_echo().await;
    let ob = outbound(&format!(
        "{{name: t1, type: ss, server: 127.0.0.1, port: {p}, cipher: aes-128-gcm, password: pw, plugin: kcptun, plugin-opts: {{{opts}}}}}"
    ));
    for size in [1000usize, 10_000, 100_000, 1_000_000] {
        let t = std::time::Instant::now();
        let s = ob.dial_tcp(&proxy_core::Address::Ip(format!("127.0.0.1:{echo}").parse().unwrap())).await.unwrap();
        let data = pattern(size, 3);
        let (mut r, mut w) = tokio::io::split(s);
        let d2 = data.clone();
        tokio::spawn(async move { w.write_all(&d2).await.unwrap(); w.flush().await.unwrap(); std::future::pending::<()>().await; let _ = w; });
        let mut got = vec![0u8; size];
        let mut off = 0;
        while off < size {
            match tokio::time::timeout(std::time::Duration::from_secs(5), r.read(&mut got[off..])).await {
                Ok(Ok(0)) => panic!("eof at {off}"),
                Ok(Ok(n)) => off += n,
                Ok(Err(e)) => panic!("err {e} at {off}"),
                Err(_) => panic!("stall at {off}/{size}\n{}", srv.log()),
            }
        }
        assert!(got == data);
        eprintln!("size {size}: {:?}", t.elapsed());
    }
}

/// UDP relay dropping every 11th datagram in each direction: KCP
/// retransmission and FEC recovery must still deliver every byte.
async fn lossy_relay(server: u16) -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let front = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let back = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    back.connect(("127.0.0.1", server)).await.unwrap();
    let port = front.local_addr().unwrap().port();
    let client = Arc::new(parking_lot::Mutex::new(None::<std::net::SocketAddr>));
    let dropped = Arc::new(AtomicUsize::new(0));
    let (f1, b1, c1, d1) = (front.clone(), back.clone(), client.clone(), dropped.clone());
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        let mut n_pkt = 0usize;
        loop {
            let Ok((n, from)) = f1.recv_from(&mut buf).await else { return };
            *c1.lock() = Some(from);
            n_pkt += 1;
            if n_pkt % 11 == 0 {
                d1.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let _ = b1.send(&buf[..n]).await;
        }
    });
    let (f2, b2, c2, d2) = (front, back, client, dropped.clone());
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        let mut n_pkt = 0usize;
        loop {
            let Ok(n) = b2.recv(&mut buf).await else { return };
            n_pkt += 1;
            if n_pkt % 11 == 0 {
                d2.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let to = *c2.lock();
            if let Some(to) = to {
                let _ = f2.send_to(&buf[..n], to).await;
            }
        }
    });
    (port, dropped)
}

#[tokio::test]
#[ignore]
async fn kcptun_lossy() {
    let p = free_port();
    let srv = Server::start(&format!(
        "listeners:\n  - {{name: in1, type: shadowsocks, listen: 127.0.0.1, port: {p}, cipher: aes-128-gcm, password: pw, udp: true, kcp-tun: {{enable: true}}}}\n"
    ));
    let (rp, dropped) = lossy_relay(p).await;
    let echo = tcp_echo().await;
    let ob = outbound(&format!(
        "{{name: t1, type: ss, server: 127.0.0.1, port: {rp}, cipher: aes-128-gcm, password: pw, plugin: kcptun, plugin-opts: {{}}}}"
    ));
    let r = tokio::time::timeout(std::time::Duration::from_secs(60), check_tcp(&ob, echo, 1_000_000)).await;
    if r.is_err() {
        panic!("timeout\n{}", srv.log());
    }
    let d = dropped.load(std::sync::atomic::Ordering::Relaxed);
    eprintln!("dropped {d} datagrams");
    assert!(d > 10);
}
