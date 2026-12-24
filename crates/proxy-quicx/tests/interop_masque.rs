//! MASQUE against the reference server built from mihomo's own libraries
//! (tests/build_masqueserver.sh -> /home/claude/bin/masqueserver): HTTP/3
//! CONNECT-IP, HTTP/2 CONNECT-IP and h3-l4proxy.
//! Run: cargo test -p proxy-quicx --test interop_masque -- --ignored --nocapture
mod common;
use common::*;

use std::io::BufRead;
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use proxy_core::Address;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Masq {
    child: Child,
    pub_key: String,
    priv_key: String,
    port: u16,
}

impl Drop for Masq {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn masq() -> Masq {
    let bin = std::env::var("MASQUESERVER").unwrap_or_else(|_| "/home/claude/bin/masqueserver".into());
    let mut child = Command::new(bin).args(["-listen", "127.0.0.1:0"]).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().expect("masqueserver");
    let out = child.stdout.take().unwrap();
    let mut r = std::io::BufReader::new(out);
    let (mut pubk, mut privk, mut port) = (String::new(), String::new(), 0u16);
    let mut line = String::new();
    while port == 0 {
        line.clear();
        if r.read_line(&mut line).unwrap() == 0 {
            panic!("masqueserver exited");
        }
        let l = line.trim();
        if let Some(v) = l.strip_prefix("SERVERPUB ") {
            pubk = v.into();
        } else if let Some(v) = l.strip_prefix("CLIENTPRIV ") {
            privk = v.into();
        } else if let Some(v) = l.strip_prefix("LISTEN ") {
            port = v.parse().unwrap();
        }
    }
    std::thread::spawn(move || {
        let mut s = String::new();
        while r.read_line(&mut s).unwrap_or(0) > 0 {
            s.clear();
        }
    });
    Masq { child, pub_key: pubk, priv_key: privk, port }
}

fn node(m: &Masq, extra: &str) -> String {
    format!(
        "{{name: p, type: masque, server: 127.0.0.1, port: {}, private-key: '{}', public-key: '{}', ip: 10.88.0.2, ipv6: 'fd88::2', udp: true{extra}}}",
        m.port, m.priv_key, m.pub_key
    )
}

fn tun(ip: &str, port: u16) -> Address {
    Address::Ip(SocketAddr::new(ip.parse().unwrap(), port))
}

async fn echo_tcp(ob: &proxy_core::ArcOutbound, dst: Address, size: usize) {
    let mut s = tokio::time::timeout(Duration::from_secs(15), ob.dial_tcp(&dst)).await.expect("dial timeout").expect("dial");
    let data: Vec<u8> = (0..size).map(|i| (i * 13 + 1) as u8).collect();
    let (mut r, mut w) = tokio::io::split(&mut s);
    let d2 = data.clone();
    let wr = async move { w.write_all(&d2).await.unwrap() };
    let rd = async move {
        let mut got = vec![0u8; size];
        r.read_exact(&mut got).await.unwrap();
        got
    };
    let (_, got) = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(wr, rd) }).await.expect("echo timeout");
    assert!(got == data, "echo mismatch");
}

async fn echo_udp(ob: &proxy_core::ArcOutbound, dst: Address) {
    let d = ob.dial_udp(&dst).await.expect("udp dial");
    for size in [1usize, 100, 1000] {
        let msg: Vec<u8> = (0..size).map(|k| k as u8).collect();
        let mut ok = false;
        for _ in 0..5 {
            d.send_to(&msg, &dst).await.unwrap();
            let mut b = vec![0u8; 4096];
            if let Ok(Ok((n, from))) = tokio::time::timeout(Duration::from_secs(2), d.recv_from(&mut b)).await {
                assert_eq!(&b[..n], &msg[..]);
                assert_eq!(from, dst);
                ok = true;
                break;
            }
        }
        assert!(ok, "no udp echo for {size}");
    }
}

async fn ip_mode(extra: &str) {
    let m = masq();
    let ob = outbound(&node(&m, extra));
    eprintln!("[{extra}] tcp small");
    echo_tcp(&ob, tun("10.88.0.1", 7), 10).await;
    eprintln!("[{extra}] tcp 2M");
    echo_tcp(&ob, tun("10.88.0.1", 7), 2 << 20).await;
    eprintln!("[{extra}] tcp v6");
    echo_tcp(&ob, tun("fd88::1", 7), 100_000).await;
    eprintln!("[{extra}] udp");
    echo_udp(&ob, tun("10.88.0.1", 7)).await;
    echo_udp(&ob, tun("fd88::1", 7)).await;
    eprintln!("[{extra}] parallel");
    let mut js = Vec::new();
    for _ in 0..6 {
        let ob = ob.clone();
        js.push(tokio::spawn(async move { echo_tcp(&ob, tun("10.88.0.1", 7), 200_000).await }));
    }
    for j in js {
        j.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn h3_connect_ip() {
    ip_mode("").await;
    ip_mode(", congestion-controller: bbr, mtu: 1280, handshake-timeout: 5").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn h2_connect_ip() {
    ip_mode(", network: h2").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn h3_l4proxy() {
    let m = masq();
    let ob = outbound(&node(&m, ", network: h3-l4proxy"));
    assert!(!ob.info().udp);
    let echo = tcp_echo().await;
    check_tcp(&ob, echo, 10).await;
    check_tcp(&ob, echo, 3 << 20).await;
    check_tcp_domain(&ob, echo).await;
    assert!(ob.dial_udp(&local(echo)).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn wrong_keys() {
    let m = masq();
    let other = masq();
    // the server rejects a client key it does not know
    let ob = outbound(&format!(
        "{{name: p, type: masque, server: 127.0.0.1, port: {}, private-key: '{}', public-key: '{}', ip: 10.88.0.2}}",
        m.port, other.priv_key, m.pub_key
    ));
    let r = tokio::time::timeout(Duration::from_secs(10), ob.dial_tcp(&tun("10.88.0.1", 7))).await;
    assert!(!matches!(r, Ok(Ok(_))));
    println!("bad client key: {:?}", r.map(|x| x.err()));
    // we reject a server key we do not pin
    let ob = outbound(&format!(
        "{{name: p, type: masque, server: 127.0.0.1, port: {}, private-key: '{}', public-key: '{}', ip: 10.88.0.2}}",
        m.port, m.priv_key, other.pub_key
    ));
    let r = tokio::time::timeout(Duration::from_secs(10), ob.dial_tcp(&tun("10.88.0.1", 7))).await;
    assert!(!matches!(r, Ok(Ok(_))));
    println!("bad server key: {:?}", r.map(|x| x.err()));
    // ... unless skip-cert-verify
    let ob = outbound(&format!(
        "{{name: p, type: masque, server: 127.0.0.1, port: {}, private-key: '{}', public-key: '{}', ip: 10.88.0.2, skip-cert-verify: true}}",
        m.port, m.priv_key, other.pub_key
    ));
    echo_tcp(&ob, tun("10.88.0.1", 7), 1000).await;
}

async fn socks_to(socks: u16, ip: [u8; 4], port: u16) -> tokio::net::TcpStream {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", socks)).await.unwrap();
    s.set_nodelay(true).unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut b = [0u8; 2];
    s.read_exact(&mut b).await.unwrap();
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&ip);
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0, "socks connect failed");
    s
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn throughput() {
    let bytes: u64 = std::env::var("QX_BYTES").ok().and_then(|v| v.parse().ok()).unwrap_or(100) << 20;
    let modes: Vec<String> = std::env::var("QX_MODES").map(|m| m.split(';').map(|x| x.to_string()).collect()).unwrap_or(vec!["".into(), ", network: h2".into()]);
    let skip_go = std::env::var("QX_SKIPGO").is_ok();
    for extra in modes.iter().map(|s| s.as_str()) {
        let m = masq();
        let y = node(&m, extra);
        let ob = outbound(&y);
        let (mut rd, mut ru) = (0f64, 0f64);
        for _ in 0..2 {
            let mut s = ob.dial_tcp(&tun("10.88.0.1", 9)).await.unwrap();
            rd = rd.max(bulk_down(&mut s, bytes).await);
            let mut s = ob.dial_tcp(&tun("10.88.0.1", 9)).await.unwrap();
            ru = ru.max(bulk_up(&mut s, bytes).await);
        }
        if skip_go { println!("THROUGHPUT masque{extra}: rust down {rd:.0} MB/s up {ru:.0} MB/s"); continue; }
        let socks = free_port();
        let _cli = Server::start(&format!("socks-port: {socks}\nproxies:\n  - {y}\nrules:\n  - MATCH,p\n"), Some(socks));
        let (mut gd, mut gu) = (0f64, 0f64);
        for _ in 0..2 {
            let t = Instant::now();
            let mut s = socks_to(socks, [10, 88, 0, 1], 9).await;
            gd = gd.max(bulk_down(&mut s, bytes).await);
            let mut s = socks_to(socks, [10, 88, 0, 1], 9).await;
            gu = gu.max(bulk_up(&mut s, bytes).await);
            let _ = t;
        }
        println!("THROUGHPUT masque{extra}: rust down {rd:.0} MB/s up {ru:.0} MB/s | mihomo-client down {gd:.0} MB/s up {gu:.0} MB/s");
    }
}

