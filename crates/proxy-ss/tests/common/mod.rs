#![allow(dead_code)]
//! Interop harness: /home/claude/bin/mihomo (or $MIHOMO) is the server, local
//! echo / sink servers are the targets, the native outbound is the client.

use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use proxy_core::opts::Opts;
use proxy_core::value::parse_yaml;
use proxy_core::{Address, ArcOutbound};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

pub fn mihomo() -> PathBuf {
    std::env::var("MIHOMO").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("/home/claude/bin/mihomo"))
}

pub fn free_port() -> u16 {
    loop {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let p = l.local_addr().unwrap().port();
        drop(l);
        if std::net::UdpSocket::bind(("127.0.0.1", p)).is_ok() {
            return p;
        }
    }
}

pub struct Server {
    child: Child,
    pub dir: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::env::var("KEEP").is_err() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

impl Server {
    /// Start mihomo with `extra` config (listeners / proxies). Waits for the
    /// post-up hook (tunnel ready).
    pub fn start(extra: &str) -> Server {
        let dir = PathBuf::from(format!("/tmp/proxy-ss-mihomo-{}-{}", std::process::id(), free_port()));
        std::fs::create_dir_all(&dir).unwrap();
        let rules = if extra.contains("rules:") { "" } else { "rules:\n  - MATCH,DIRECT\n" };
        let cfg = format!("log-level: warning\nipv6: false\nmode: rule\n{rules}{extra}\n");
        std::fs::write(dir.join("config.yaml"), cfg).unwrap();
        let log = std::fs::File::create(dir.join("log.txt")).unwrap();
        let ready = dir.join("ready");
        let child = Command::new(mihomo())
            .env("SAFE_PATHS", "/tmp")
            .arg("-d")
            .arg(&dir)
            .arg("-f")
            .arg(dir.join("config.yaml"))
            .arg("-post-up")
            .arg(format!(": > '{}'", ready.display()))
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("start mihomo");
        let s = Server { child, dir };
        let t = Instant::now();
        while !ready.exists() {
            assert!(t.elapsed() < Duration::from_secs(15), "mihomo not ready: {}", s.log());
            std::thread::sleep(Duration::from_millis(30));
        }
        std::thread::sleep(Duration::from_millis(100));
        s
    }
    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log.txt")).unwrap_or_default()
    }
    pub fn pid(&self) -> u32 {
        self.child.id()
    }
}

pub fn try_outbound(yaml: &str) -> Result<ArcOutbound, String> {
    let v = parse_yaml(yaml).unwrap();
    let o = Opts::new(&v);
    let ty = o.string("type").unwrap();
    let f = proxy_ss::TYPES.iter().find(|(t, _)| *t == ty).expect("type").1;
    f(&o).map_err(|e| e.0)
}

pub fn outbound(yaml: &str) -> ArcOutbound {
    try_outbound(yaml).unwrap_or_else(|e| panic!("parse {yaml}: {e}"))
}

pub async fn tcp_echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    p
}

pub async fn udp_echo() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let p = s.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut b = vec![0u8; 65536];
        loop {
            let Ok((n, from)) = s.recv_from(&mut b).await else { return };
            let _ = s.send_to(&b[..n], from).await;
        }
    });
    p
}

/// Sink: reads 8-byte BE N; top bit set -> sends N&!top bytes, else reads N
/// bytes; then writes "ok".
pub async fn bulk_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let mut h = [0u8; 8];
                if s.read_exact(&mut h).await.is_err() {
                    return;
                }
                let n = u64::from_be_bytes(h);
                let mut buf = vec![0x5au8; 256 * 1024];
                if n >> 63 == 1 {
                    let mut left = n & !(1 << 63);
                    while left > 0 {
                        let k = left.min(buf.len() as u64) as usize;
                        if s.write_all(&buf[..k]).await.is_err() {
                            return;
                        }
                        left -= k as u64;
                    }
                } else {
                    let mut left = n;
                    while left > 0 {
                        let k = left.min(buf.len() as u64) as usize;
                        match s.read(&mut buf[..k]).await {
                            Ok(0) | Err(_) => return,
                            Ok(r) => left -= r as u64,
                        }
                    }
                }
                let _ = s.write_all(b"ok").await;
            });
        }
    });
    p
}

pub fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed).wrapping_add((i >> 8) as u8)).collect()
}

/// TCP echo round trips: small, then `big` bytes written concurrently with reading.
pub async fn check_tcp(ob: &ArcOutbound, echo: u16, big: usize) {
    let dst = Address::Domain("127.0.0.1".into(), echo);
    let mut s = tokio::time::timeout(Duration::from_secs(10), ob.dial_tcp(&dst)).await.expect("dial timeout").expect("dial");
    s.write_all(b"hello").await.unwrap();
    let mut b = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut b)).await.expect("read timeout").unwrap();
    assert_eq!(&b, b"hello");
    if big > 0 {
        let data = pattern(big, 7);
        let (mut r, mut w) = tokio::io::split(s);
        let d2 = data.clone();
        let wr = tokio::spawn(async move {
            w.write_all(&d2).await.unwrap();
            w.flush().await.unwrap();
            w
        });
        let mut got = vec![0u8; big];
        tokio::time::timeout(Duration::from_secs(30), r.read_exact(&mut got)).await.expect("bulk timeout").unwrap();
        assert!(got == data, "bulk echo mismatch");
        let _ = wr.await;
    }
    // IP destination too
    let dst = Address::Ip(format!("127.0.0.1:{echo}").parse().unwrap());
    let mut s = ob.dial_tcp(&dst).await.unwrap();
    s.write_all(b"ip-dest").await.unwrap();
    let mut b = [0u8; 7];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut b)).await.expect("read timeout").unwrap();
    assert_eq!(&b, b"ip-dest");
}

pub async fn check_udp(ob: &ArcOutbound, echo: u16) {
    let dst = Address::Ip(format!("127.0.0.1:{echo}").parse().unwrap());
    let d = tokio::time::timeout(Duration::from_secs(10), ob.dial_udp(&dst)).await.expect("udp dial timeout").expect("udp dial");
    for (i, size) in [1usize, 100, 1200, 8000].iter().enumerate() {
        let p = pattern(*size, i as u8);
        let mut ok = false;
        for _ in 0..3 {
            d.send_to(&p, &dst).await.unwrap();
            let mut b = vec![0u8; 65536];
            match tokio::time::timeout(Duration::from_secs(2), d.recv_from(&mut b)).await {
                Ok(Ok((n, from))) => {
                    assert_eq!(&b[..n], &p[..], "udp payload");
                    assert_eq!(from.port(), echo);
                    ok = true;
                    break;
                }
                Ok(Err(e)) => panic!("udp recv: {e}"),
                Err(_) => continue,
            }
        }
        assert!(ok, "udp echo timeout for size {size}");
    }
}

/// Download `n` bytes through the outbound from the bulk sink; returns MB/s.
pub async fn bulk_download(ob: &ArcOutbound, sink: u16, n: u64) -> f64 {
    let dst = Address::Ip(format!("127.0.0.1:{sink}").parse().unwrap());
    let mut s = ob.dial_tcp(&dst).await.unwrap();
    let t = Instant::now();
    s.write_all(&(n | 1 << 63).to_be_bytes()).await.unwrap();
    let mut buf = vec![0u8; 256 * 1024];
    let mut left = n + 2;
    while left > 0 {
        let k = s.read(&mut buf).await.unwrap();
        assert!(k > 0, "eof with {left} left");
        left -= k.min(left as usize) as u64;
    }
    n as f64 / t.elapsed().as_secs_f64() / 1e6
}

/// Upload `n` bytes; returns MB/s.
pub async fn bulk_upload(ob: &ArcOutbound, sink: u16, n: u64) -> f64 {
    let dst = Address::Ip(format!("127.0.0.1:{sink}").parse().unwrap());
    let mut s = ob.dial_tcp(&dst).await.unwrap();
    let t = Instant::now();
    s.write_all(&n.to_be_bytes()).await.unwrap();
    let buf = vec![0x33u8; 256 * 1024];
    let mut left = n;
    while left > 0 {
        let k = left.min(buf.len() as u64) as usize;
        s.write_all(&buf[..k]).await.unwrap();
        left -= k as u64;
    }
    s.flush().await.unwrap();
    let mut ok = [0u8; 2];
    s.read_exact(&mut ok).await.unwrap();
    assert_eq!(&ok, b"ok");
    n as f64 / t.elapsed().as_secs_f64() / 1e6
}

/// (cert path, key path) of a self-signed certificate for example.com.
pub fn cert() -> (String, String) {
    static C: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();
    C.get_or_init(|| {
        let dir = format!("/tmp/proxy-ss-cert-{}", std::process::id());
        std::fs::create_dir_all(&dir).unwrap();
        let (c, k) = (format!("{dir}/cert.pem"), format!("{dir}/key.pem"));
        let st = Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "3", "-subj", "/CN=example.com"])
            .args(["-addext", "subjectAltName=DNS:example.com", "-keyout", &k, "-out", &c])
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(st.success());
        (c, k)
    })
    .clone()
}

/// A helper process killed on drop.
pub struct Proc(pub Child);
impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn spawn(bin: &str, args: &[&str], wait_port: u16) -> Proc {
    let child = Command::new(bin)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn {bin}: {e}"));
    let p = Proc(child);
    let t = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", wait_port)).is_err() {
        assert!(t.elapsed() < Duration::from_secs(10), "{bin} did not listen");
        std::thread::sleep(Duration::from_millis(30));
    }
    p
}
