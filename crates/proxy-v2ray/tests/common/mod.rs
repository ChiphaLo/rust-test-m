#![allow(dead_code)]
//! Interop harness: /home/claude/bin/mihomo (or $MIHOMO) is the server, local
//! echo / bulk servers are the targets, the native outbound is the client.

use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use proxy_core::opts::Opts;
use proxy_core::value::parse_yaml;
use proxy_core::{Address, ArcOutbound};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

pub const CERT: &str = include_str!("cert.pem");
pub const KEY: &str = include_str!("key.pem");
pub const UUID: &str = "2b0c2e3a-8c4e-4c1d-9d3e-111111111111";

pub fn mihomo() -> PathBuf {
    std::env::var("MIHOMO").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("/home/claude/bin/mihomo"))
}

pub fn have_mihomo() -> bool {
    mihomo().exists()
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
    /// Start mihomo with `extra` config. `{CERT}` / `{KEY}` become file paths.
    pub fn start(extra: &str) -> Server {
        let dir = PathBuf::from(format!("/tmp/proxy-v2ray-mihomo-{}-{}", std::process::id(), free_port()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cert.pem"), CERT).unwrap();
        std::fs::write(dir.join("key.pem"), KEY).unwrap();
        let extra = extra.replace("{CERT}", &dir.join("cert.pem").display().to_string()).replace("{KEY}", &dir.join("key.pem").display().to_string());
        let rules = if extra.contains("rules:") { "" } else { "rules:\n  - MATCH,DIRECT\n" };
        let level = if std::env::var("DEBUG").is_ok() { "debug" } else { "warning" };
        let cfg = format!("log-level: {level}\nipv6: false\nmode: rule\n{rules}{extra}\n");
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
        std::thread::sleep(Duration::from_millis(150));
        s
    }
    /// A single listener (YAML flow mapping, `{PORT}` replaced).
    pub fn listener(l: &str) -> (Server, u16) {
        let port = free_port();
        let l = l.replace("{PORT}", &port.to_string());
        let s = Server::start(&format!("listeners:\n  - {l}\n"));
        wait_tcp(port);
        (s, port)
    }
    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log.txt")).unwrap_or_default()
    }
    pub fn pid(&self) -> u32 {
        self.child.id()
    }
}

pub fn try_outbound(yaml: &str) -> Result<ArcOutbound, String> {
    let v = parse_yaml(yaml).map_err(|e| format!("yaml: {e}"))?;
    let o = Opts::new(&v);
    let ty = o.string("type").unwrap();
    let f = proxy_v2ray::TYPES.iter().find(|(t, _)| *t == ty).expect("type").1;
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

pub static BULK_TIDS: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

fn stat_ticks(path: &str) -> u64 {
    let s = std::fs::read_to_string(path).unwrap_or_default();
    let rest = s.rsplit_once(')').map(|x| x.1).unwrap_or("");
    let f: Vec<&str> = rest.split_whitespace().collect();
    if f.len() < 13 {
        return 0;
    }
    f[11].parse::<u64>().unwrap_or(0) + f[12].parse::<u64>().unwrap_or(0)
}

/// CPU seconds of this process excluding the bulk-server threads.
pub fn self_cpu() -> f64 {
    let mut t = stat_ticks("/proc/self/stat");
    for tid in BULK_TIDS.lock().unwrap().iter() {
        t = t.saturating_sub(stat_ticks(&format!("/proc/self/task/{tid}/stat")));
    }
    t as f64 / 100.0
}

/// CPU seconds of another process.
pub fn pid_cpu(pid: u32) -> f64 {
    stat_ticks(&format!("/proc/{pid}/stat")) as f64 / 100.0
}

/// Bulk server: reads 8-byte BE N; top bit set -> sends N&!top bytes, else
/// reads N bytes; then writes "ok".
pub async fn bulk_server() -> u16 {
    let std_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_l.set_nonblocking(true).unwrap();
    let p = std_l.local_addr().unwrap().port();
    // its own runtime thread, so the target does not compete with the client
    std::thread::spawn(move || {
        if let Ok(t) = std::fs::read_link("/proc/thread-self") {
            if let Some(tid) = t.file_name().and_then(|n| n.to_str()).and_then(|n| n.parse::<u32>().ok()) {
                BULK_TIDS.lock().unwrap().push(tid);
            }
        }
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async move { bulk_loop(TcpListener::from_std(std_l).unwrap()).await });
    });
    p
}

async fn bulk_loop(l: TcpListener) {
    {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let _ = s.set_nodelay(true);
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
                    let _ = s.write_all(b"ok").await;
                } else {
                    let mut left = n;
                    while left > 0 {
                        let k = left.min(buf.len() as u64) as usize;
                        match s.read(&mut buf[..k]).await {
                            Ok(0) | Err(_) => return,
                            Ok(m) => left -= m as u64,
                        }
                    }
                    let _ = s.write_all(b"ok").await;
                }
            });
        }
    }
}

pub fn pattern(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2654435761).wrapping_add(1);
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// Echo `size` bytes through `ob` (writer and reader run concurrently).
pub async fn check_tcp(ob: &ArcOutbound, size: usize) {
    let echo = tcp_echo().await;
    let s = tokio::time::timeout(Duration::from_secs(10), ob.dial_tcp(&Address::parse(&format!("127.0.0.1:{echo}")).unwrap()))
        .await
        .expect("dial timeout")
        .expect("dial");
    let (mut r, mut w) = tokio::io::split(s);
    let data = pattern(size, size as u32);
    let d2 = data.clone();
    let wt = tokio::spawn(async move {
        for c in d2.chunks(37 * 1024 + 11) {
            w.write_all(c).await.unwrap();
        }
        w.flush().await.unwrap();
        w
    });
    let mut got = vec![0u8; size];
    tokio::time::timeout(Duration::from_secs(30), r.read_exact(&mut got)).await.expect("read timeout").expect("read");
    assert!(got == data, "echo mismatch");
    let mut w = tokio::time::timeout(Duration::from_secs(10), wt).await.expect("writer timeout").unwrap();
    let _ = w.shutdown().await;
}

/// UDP through `ob` to two echo targets (the default VMess UDP mode only
/// reaches the first one).
pub async fn check_udp(ob: &ArcOutbound, multi: bool) {
    let a = udp_echo().await;
    let b = udp_echo().await;
    let first = Address::parse(&format!("127.0.0.1:{a}")).unwrap();
    let pc = tokio::time::timeout(Duration::from_secs(10), ob.dial_udp(&first)).await.expect("udp dial timeout").expect("udp dial");
    let targets: Vec<u16> = if multi { vec![a, b, a] } else { vec![a, a] };
    for (i, t) in targets.iter().enumerate() {
        let dst = Address::parse(&format!("127.0.0.1:{t}")).unwrap();
        let msg = format!("udp-{t}-{i}").repeat(1 + i * 40);
        tokio::time::timeout(Duration::from_secs(5), pc.send_to(msg.as_bytes(), &dst)).await.expect("udp send timeout").expect("send");
        let mut buf = vec![0u8; 65536];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), pc.recv_from(&mut buf)).await.expect("udp recv timeout").expect("recv");
        assert_eq!(&buf[..n], msg.as_bytes());
        assert_eq!(from, dst);
    }
    let _ = pc.close().await;
}

/// Download `bytes` through `ob`; returns MB/s.
pub async fn download(ob: &ArcOutbound, bulk: u16, bytes: u64) -> f64 {
    let mut s = ob.dial_tcp(&Address::parse(&format!("127.0.0.1:{bulk}")).unwrap()).await.unwrap();
    let t = Instant::now();
    s.write_all(&(bytes | (1 << 63)).to_be_bytes()).await.unwrap();
    s.flush().await.unwrap();
    let mut buf = vec![0u8; 256 * 1024];
    // the data, then "ok"
    let mut left = bytes + 2;
    while left > 0 {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0, "eof with {left} left");
        left = left.saturating_sub(n as u64);
    }
    bytes as f64 / t.elapsed().as_secs_f64() / 1e6
}

/// Upload `bytes` through `ob`; returns MB/s.
pub async fn upload(ob: &ArcOutbound, bulk: u16, bytes: u64) -> f64 {
    let mut s = ob.dial_tcp(&Address::parse(&format!("127.0.0.1:{bulk}")).unwrap()).await.unwrap();
    let t = Instant::now();
    s.write_all(&bytes.to_be_bytes()).await.unwrap();
    let buf = vec![0x33u8; 256 * 1024];
    let mut left = bytes;
    while left > 0 {
        let k = left.min(buf.len() as u64) as usize;
        s.write_all(&buf[..k]).await.unwrap();
        left -= k as u64;
    }
    s.flush().await.unwrap();
    let mut ok = [0u8; 2];
    s.read_exact(&mut ok).await.unwrap();
    bytes as f64 / t.elapsed().as_secs_f64() / 1e6
}

/// A socks5 CONNECT through a local mihomo mixed port (the Go client).
pub async fn socks_connect(port: u16, dst_port: u16) -> tokio::net::TcpStream {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.set_nodelay(true).unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut b = [0u8; 2];
    s.read_exact(&mut b).await.unwrap();
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&dst_port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut r = [0u8; 10];
    s.read_exact(&mut r).await.unwrap();
    assert_eq!(r[1], 0, "socks connect failed");
    s
}

pub async fn go_download(mixed: u16, bulk: u16, bytes: u64) -> f64 {
    let mut s = socks_connect(mixed, bulk).await;
    let t = Instant::now();
    s.write_all(&(bytes | (1 << 63)).to_be_bytes()).await.unwrap();
    let mut buf = vec![0u8; 256 * 1024];
    let mut left = bytes + 2;
    while left > 0 {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0);
        left = left.saturating_sub(n as u64);
    }
    bytes as f64 / t.elapsed().as_secs_f64() / 1e6
}

pub async fn go_upload(mixed: u16, bulk: u16, bytes: u64) -> f64 {
    let mut s = socks_connect(mixed, bulk).await;
    let t = Instant::now();
    s.write_all(&bytes.to_be_bytes()).await.unwrap();
    let buf = vec![0x33u8; 256 * 1024];
    let mut left = bytes;
    while left > 0 {
        let k = left.min(buf.len() as u64) as usize;
        s.write_all(&buf[..k]).await.unwrap();
        left -= k as u64;
    }
    let mut ok = [0u8; 2];
    s.read_exact(&mut ok).await.unwrap();
    bytes as f64 / t.elapsed().as_secs_f64() / 1e6
}

pub fn x25519_keypair() -> (String, String) {
    use base64::Engine;
    let sk = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
    let pk = x25519_dalek::PublicKey::from(&sk);
    let e = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    (e.encode(sk.to_bytes()), e.encode(pk.as_bytes()))
}

/// mihomo with an HTTPS "dest" listener (REALITY / ShadowTLS handshake
/// target) and `inbound` (`{DEST}` = the dest address, `{PORT}` its port).
pub fn start_with_dest(inbound: &str) -> (Server, u16) {
    let dest = free_port();
    let port = free_port();
    let inbound = inbound.replace("{DEST}", &format!("127.0.0.1:{dest}")).replace("{PORT}", &port.to_string());
    let cfg = format!(
        "listeners:\n  - {{name: dest, type: http, listen: 127.0.0.1, port: {dest}, certificate: {{CERT}}, private-key: {{KEY}}}}\n  - {inbound}\n"
    );
    let s = Server::start(&cfg);
    wait_tcp(dest);
    wait_tcp(port);
    (s, port)
}

/// mihomo's `-post-up` can run before every listener accepts (seen on
/// GitHub runners): wait up to 5 s for a TCP listener on `port`; UDP-only
/// listeners just run out the wait.
pub fn wait_tcp(port: u16) {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(5) {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
}

/// (inbound reality-config, outbound tls+reality options)
pub fn reality_pair() -> (String, String) {
    let (sk, pk) = x25519_keypair();
    (
        format!(", reality-config: {{dest: '{{DEST}}', private-key: '{sk}', short-id: ['0123456789abcdef'], server-names: [example.com]}}"),
        format!(", tls: true, servername: example.com, client-fingerprint: chrome, reality-opts: {{public-key: '{pk}', short-id: '0123456789abcdef'}}"),
    )
}

/// TCP sizes (and UDP) through `out` against `inbound` started with a dest.
pub async fn run_case(inbound: &str, out: &str, udp: bool, multi: bool) {
    eprintln!("case {out}");
    let (srv, port) = start_with_dest(inbound);
    let ob = outbound(&out.replace("{SPORT}", &port.to_string()));
    for size in [1usize, 1000, 70_000, 3 * 1024 * 1024] {
        check_tcp(&ob, size).await;
    }
    if udp {
        check_udp(&ob, multi).await;
    }
    drop(srv);
}
