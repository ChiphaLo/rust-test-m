#![allow(dead_code)]
//! Interop harness: runs /home/claude/bin/mihomo (or $MIHOMO) as the server,
//! local echo / bulk servers as targets, and checks native outbounds against it.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use proxy_core::opts::Opts;
use proxy_core::value::parse_yaml;
use proxy_core::{Address, ArcOutbound};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub fn mihomo() -> PathBuf {
    std::env::var("MIHOMO").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("/home/claude/bin/mihomo"))
}

pub fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

pub fn free_udp_port() -> u16 {
    loop {
        let p = free_port();
        if std::net::UdpSocket::bind(("127.0.0.1", p)).is_ok() {
            return p;
        }
    }
}

/// (cert path, key path) of a self-signed certificate for example.com.
pub fn cert() -> (String, String) {
    static C: OnceLock<(String, String)> = OnceLock::new();
    C.get_or_init(|| {
        let dir = format!("/tmp/proxy-quic-cert-{}", std::process::id());
        std::fs::create_dir_all(&dir).unwrap();
        let (c, k) = (format!("{dir}/cert.pem"), format!("{dir}/key.pem"));
        let st = Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "3", "-subj", "/CN=example.com"])
            .args(["-addext", "subjectAltName=DNS:example.com", "-keyout", &k, "-out", &c])
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success());
        (c, k)
    })
    .clone()
}

pub struct Server {
    child: Child,
    pub dir: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    /// Start mihomo with the given extra config (listeners / proxies) and wait
    /// until `wait_port` (TCP) accepts, or 1.5 s for UDP-only listeners.
    pub fn start(extra: &str, wait_port: Option<u16>) -> Server {
        let dir = PathBuf::from(format!("/tmp/proxy-quic-mihomo-{}-{}", std::process::id(), free_port()));
        std::fs::create_dir_all(&dir).unwrap();
        let rules = if extra.contains("rules:") { "" } else { "rules:\n  - MATCH,DIRECT\n" };
        let lvl = std::env::var("MIHOMO_LOG").unwrap_or_else(|_| "warning".into());
        let cfg = format!("log-level: {lvl}\nipv6: false\nmode: rule\n{rules}{extra}\n");
        std::fs::write(dir.join("config.yaml"), cfg).unwrap();
        let log = std::fs::File::create(dir.join("log.txt")).unwrap();
        let child = Command::new(mihomo())
            .env("SAFE_PATHS", "/tmp")
            .arg("-d")
            .arg(&dir)
            .arg("-f")
            .arg(dir.join("config.yaml"))
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("start mihomo");
        let s = Server { child, dir };
        match wait_port {
            Some(p) => {
                let t = Instant::now();
                while std::net::TcpStream::connect(("127.0.0.1", p)).is_err() {
                    assert!(t.elapsed() < Duration::from_secs(10), "mihomo did not listen: {}", s.log());
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            None => std::thread::sleep(Duration::from_millis(1500)),
        }
        s
    }
    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log.txt")).unwrap_or_default()
    }
    /// Graceful stop (SIGTERM) and wait.
    pub fn stop(mut self) {
        unsafe {
            libc::kill(self.child.id() as i32, libc::SIGTERM);
        }
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(5) {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

pub fn outbound(yaml: &str) -> ArcOutbound {
    try_outbound(yaml).unwrap_or_else(|e| panic!("parse: {e}"))
}

pub fn try_outbound(yaml: &str) -> Result<ArcOutbound, String> {
    let v = parse_yaml(yaml).unwrap();
    let o = Opts::new(&v);
    let ty = o.string("type").unwrap();
    let f = proxy_quic::TYPES.iter().find(|(t, _)| *t == ty).expect("type").1;
    f(&o).map_err(|e| e.0)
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

/// Bulk server: reads an 8-byte big-endian count N; if N's top bit is set it
/// sends N & !top bytes, else it reads N bytes; then writes 1 byte "ok".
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
                let buf = vec![0x5au8; 256 * 1024];
                if n >> 63 == 1 {
                    let mut left = n & !(1u64 << 63);
                    while left > 0 {
                        let k = left.min(buf.len() as u64) as usize;
                        if s.write_all(&buf[..k]).await.is_err() {
                            return;
                        }
                        left -= k as u64;
                    }
                } else {
                    let mut left = n;
                    let mut rb = vec![0u8; 256 * 1024];
                    while left > 0 {
                        match s.read(&mut rb).await {
                            Ok(0) | Err(_) => return,
                            Ok(k) => left -= k as u64,
                        }
                    }
                    let _ = s.write_all(b"k").await;
                }
            });
        }
    });
    p
}

pub fn local(port: u16) -> Address {
    Address::Ip(SocketAddr::from(([127, 0, 0, 1], port)))
}

pub async fn check_tcp(ob: &ArcOutbound, echo: u16, size: usize) {
    let mut s = tokio::time::timeout(Duration::from_secs(10), ob.dial_tcp(&local(echo))).await.expect("dial timeout").expect("dial");
    let data: Vec<u8> = (0..size).map(|i| (i * 7 + i / 251) as u8).collect();
    let (mut r, mut w) = tokio::io::split(&mut s);
    let d2 = data.clone();
    let wr = async move {
        w.write_all(&d2).await.unwrap();
        w.flush().await.unwrap();
    };
    let rd = async move {
        let mut got = vec![0u8; size];
        r.read_exact(&mut got).await.unwrap();
        got
    };
    let (_, got) = tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(wr, rd) }).await.expect("echo timeout");
    assert!(got == data, "echo mismatch");
}

pub async fn check_tcp_domain(ob: &ArcOutbound, echo: u16) {
    let mut s = ob.dial_tcp(&Address::Domain("localhost".into(), echo)).await.expect("dial domain");
    s.write_all(b"hello domain").await.unwrap();
    s.flush().await.unwrap();
    let mut got = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut got)).await.unwrap().unwrap();
    assert_eq!(&got, b"hello domain");
}

pub async fn check_udp(ob: &ArcOutbound, echo: u16) {
    let dst = local(echo);
    let d = tokio::time::timeout(Duration::from_secs(10), ob.dial_udp(&dst)).await.expect("udp dial timeout").expect("udp dial");
    for (i, size) in [1usize, 100, 1200, 1000, 8].iter().enumerate() {
        let msg: Vec<u8> = (0..*size).map(|k| (k + i) as u8).collect();
        let mut ok = false;
        for _ in 0..5 {
            d.send_to(&msg, &dst).await.expect("send_to");
            let mut b = vec![0u8; 65536];
            match tokio::time::timeout(Duration::from_secs(2), d.recv_from(&mut b)).await {
                Ok(Ok((n, from))) => {
                    assert_eq!(&b[..n], &msg[..], "udp echo mismatch");
                    assert_eq!(from.port(), echo);
                    ok = true;
                    break;
                }
                Ok(Err(e)) => panic!("recv: {e}"),
                Err(_) => continue,
            }
        }
        assert!(ok, "no udp reply for size {size}");
    }
    let _ = d.close().await;
}

/// Download `bytes` through a stream; returns MB/s.
pub async fn bulk_down<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(s: &mut S, bytes: u64) -> f64 {
    let t = Instant::now();
    s.write_all(&(bytes | (1u64 << 63)).to_be_bytes()).await.unwrap();
    s.flush().await.unwrap();
    let mut b = vec![0u8; 256 * 1024];
    let mut left = bytes;
    while left > 0 {
        let n = s.read(&mut b).await.unwrap();
        assert!(n > 0, "eof during download, {left} left");
        left -= n as u64;
    }
    bytes as f64 / 1e6 / t.elapsed().as_secs_f64()
}

pub async fn bulk_up<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(s: &mut S, bytes: u64) -> f64 {
    let t = Instant::now();
    s.write_all(&bytes.to_be_bytes()).await.unwrap();
    let b = vec![0xa5u8; 256 * 1024];
    let mut left = bytes;
    while left > 0 {
        let k = left.min(b.len() as u64) as usize;
        s.write_all(&b[..k]).await.unwrap();
        left -= k as u64;
    }
    s.flush().await.unwrap();
    let mut ok = [0u8; 1];
    s.read_exact(&mut ok).await.unwrap();
    bytes as f64 / 1e6 / t.elapsed().as_secs_f64()
}

/// SOCKS5 CONNECT through a local mihomo mixed/socks port (mihomo as client).
pub async fn socks_connect(socks: u16, target: u16) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", socks)).await.unwrap();
    s.set_nodelay(true).unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut b = [0u8; 2];
    s.read_exact(&mut b).await.unwrap();
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&target.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0, "socks connect failed");
    s
}

/// Throughput of our outbound vs mihomo as the client (via a socks listener
/// in a second mihomo whose only proxy is `client_proxy_yaml`, named `p`).
pub async fn compare_throughput(label: &str, ob: &ArcOutbound, client_proxy_yaml: &str, bytes: u64) -> (f64, f64, f64, f64) {
    let bulk = bulk_server().await;
    let mut ours_down = 0f64;
    let mut ours_up = 0f64;
    for _ in 0..2 {
        let mut s = ob.dial_tcp(&local(bulk)).await.unwrap();
        ours_down = ours_down.max(bulk_down(&mut s, bytes).await);
        let mut s = ob.dial_tcp(&local(bulk)).await.unwrap();
        ours_up = ours_up.max(bulk_up(&mut s, bytes).await);
    }
    let socks = free_port();
    let cli = Server::start(
        &format!("socks-port: {socks}\nproxies:\n  - {client_proxy_yaml}\nrules:\n  - MATCH,p\n"),
        Some(socks),
    );
    let _ = &cli;
    // mihomo opens the socks port before its proxies are fully initialised
    tokio::time::sleep(Duration::from_millis(800)).await;
    let mut go_down = 0f64;
    let mut go_up = 0f64;
    for _ in 0..2 {
        let mut s = socks_connect(socks, bulk).await;
        go_down = go_down.max(bulk_down(&mut s, bytes).await);
        let mut s = socks_connect(socks, bulk).await;
        go_up = go_up.max(bulk_up(&mut s, bytes).await);
    }
    println!(
        "THROUGHPUT {label}: rust down {ours_down:.0} MB/s up {ours_up:.0} MB/s | mihomo-client down {go_down:.0} MB/s up {go_up:.0} MB/s"
    );
    (ours_down, ours_up, go_down, go_up)
}

/// A UDP "DNAT" relay: every front port forwards to `server`; one upstream
/// socket per client (so the server sees a stable source), replies go out of
/// the front port the client used last. Returns the front ports and per-port
/// packet counters.
pub async fn udp_hop_relay(server: u16, fronts: usize) -> (Vec<u16>, Vec<std::sync::Arc<std::sync::atomic::AtomicU64>>) {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    type Map = Arc<tokio::sync::Mutex<HashMap<SocketAddr, (Arc<UdpSocket>, Arc<tokio::sync::Mutex<Arc<UdpSocket>>>)>>>;
    let map: Map = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let mut ports = Vec::new();
    let mut counters = Vec::new();
    for _ in 0..fronts {
        let f = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        ports.push(f.local_addr().unwrap().port());
        let cnt = Arc::new(AtomicU64::new(0));
        counters.push(cnt.clone());
        let map = map.clone();
        tokio::spawn(async move {
            let mut b = vec![0u8; 65536];
            loop {
                let Ok((n, from)) = f.recv_from(&mut b).await else { return };
                cnt.fetch_add(1, Ordering::Relaxed);
                let mut m = map.lock().await;
                let entry = m.entry(from).or_insert_with(|| {
                    let up = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                    up.set_nonblocking(true).unwrap();
                    up.connect(("127.0.0.1", server)).unwrap();
                    let up = Arc::new(UdpSocket::from_std(up).unwrap());
                    let back = Arc::new(tokio::sync::Mutex::new(f.clone()));
                    let (u2, b2) = (up.clone(), back.clone());
                    tokio::spawn(async move {
                        let mut rb = vec![0u8; 65536];
                        loop {
                            let Ok(k) = u2.recv(&mut rb).await else { return };
                            let s = b2.lock().await.clone();
                            let _ = s.send_to(&rb[..k], from).await;
                        }
                    });
                    (up, back)
                });
                *entry.1.lock().await = f.clone();
                let _ = entry.0.send(&b[..n]).await;
            }
        });
    }
    (ports, counters)
}
