//! Interop harness: a real mihomo process as the server, our client against it.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

pub const CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBmjCCAUGgAwIBAgIUEVbj0yJCBRYCsNXdnIrwY3x7G3gwCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLZXhhbXBsZS5jb20wIBcNMjYxMjE3MTExNTMyWhgPMjEyNjEx
MjMxMTE1MzJaMBYxFDASBgNVBAMMC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEVnGI40WSWQDbu/RayQZCnI6VKXhOQW/9VNLzPYjlEWi8bDOA
4zJ6TkTv5/SuGSI5SGMhkePwjPP4AaYaLFtz8aNrMGkwHQYDVR0OBBYEFEbWAjEX
5NXnlo2d9E42uLcllWweMB8GA1UdIwQYMBaAFEbWAjEX5NXnlo2d9E42uLcllWwe
MA8GA1UdEwEB/wQFMAMBAf8wFgYDVR0RBA8wDYILZXhhbXBsZS5jb20wCgYIKoZI
zj0EAwIDRwAwRAIgBvn5lYU1N9uCQoYzbBShCm77dw02xeVlAppKOg6yOfMCIC60
RtfR2C4YZi+ktV1wrv/CcxbSTV3w4t6Af2f+7gmC
-----END CERTIFICATE-----
";
pub const KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgEp4Wh+9UUXL9UTn4
W63cpJ+ibkqL3JtVsuDwjbS0GVChRANCAARWcYjjRZJZANu79FrJBkKcjpUpeE5B
b/1U0vM9iOURaLxsM4DjMnpORO/n9K4ZIjlIYyGR4/CM8/gBphosW3Px
-----END PRIVATE KEY-----
";

pub fn mihomo_binary() -> Option<PathBuf> {
    let p = std::env::var("MIHOMO_BIN").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("/home/claude/bin/mihomo"));
    p.exists().then_some(p)
}

pub fn free_port() -> u16 {
    for _ in 0..64 {
        let t = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let p = t.local_addr().unwrap().port();
        if std::net::UdpSocket::bind(("127.0.0.1", p)).is_ok() {
            return p;
        }
    }
    panic!("no free port")
}

pub struct Mihomo {
    child: Child,
    pub dir: PathBuf,
}

impl Mihomo {
    /// Start mihomo with `listeners` (YAML flow mappings; `{CERT}`/`{KEY}` are replaced)
    /// and optional extra top-level YAML (e.g. `proxies:`).
    pub fn start(listeners: &[String], extra: &str) -> Mihomo {
        let bin = mihomo_binary().expect("mihomo binary");
        let dir = std::env::temp_dir().join(format!("proxy-xtls-mihomo-{}-{}", std::process::id(), free_port()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cert.pem"), CERT).unwrap();
        std::fs::write(dir.join("key.pem"), KEY).unwrap();
        let mut cfg = String::from("log-level: debug\nipv6: false\nallow-lan: false\n");
        cfg.push_str(extra);
        cfg.push_str("\nlisteners:\n");
        for l in listeners {
            let e = l
                .replace("{CERT}", dir.join("cert.pem").to_str().unwrap())
                .replace("{KEY}", dir.join("key.pem").to_str().unwrap());
            cfg.push_str("  - ");
            cfg.push_str(&e);
            cfg.push('\n');
        }
        if !extra.contains("rules:") {
            cfg.push_str("rules:\n  - MATCH,DIRECT\n");
        }
        std::fs::write(dir.join("config.yaml"), &cfg).unwrap();
        let log = std::fs::File::create(dir.join("mihomo.log")).unwrap();
        let ready = dir.join("ready");
        let child = Command::new(bin)
            .arg("-d")
            .arg(&dir)
            .arg("-post-up")
            .arg(format!(": > '{}'", ready.display()))
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .expect("spawn mihomo");
        let m = Mihomo { child, dir };
        for _ in 0..200 {
            if ready.exists() {
                std::thread::sleep(Duration::from_millis(100));
                return m;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("mihomo did not start:\n{}", m.log());
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("mihomo.log")).unwrap_or_default()
    }

    pub fn cert_path(&self) -> String {
        self.dir.join("cert.pem").display().to_string()
    }
}

impl Drop for Mihomo {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::env::var("KEEP_MIHOMO").is_err() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

pub fn dir_exists(p: &Path) -> bool {
    p.exists()
}

/// TCP echo server.
pub async fn echo_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    let n = match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// Server that, after reading an 8-byte big-endian count, writes that many bytes
/// (count 0: reads until EOF and replies with the 8-byte total received).
pub async fn bulk_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let mut n = [0u8; 8];
                if s.read_exact(&mut n).await.is_err() {
                    return;
                }
                let n = u64::from_be_bytes(n);
                if n == 0 {
                    let mut total = 0u64;
                    let mut buf = vec![0u8; 256 * 1024];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(k) => total += k as u64,
                        }
                    }
                    let _ = s.write_all(&total.to_be_bytes()).await;
                    return;
                }
                let buf = vec![0x5au8; 256 * 1024];
                let mut left = n;
                while left > 0 {
                    let k = left.min(buf.len() as u64) as usize;
                    if s.write_all(&buf[..k]).await.is_err() {
                        return;
                    }
                    left -= k as u64;
                }
                let _ = s.shutdown().await;
            });
        }
    });
    port
}

/// UDP echo server.
pub async fn udp_echo() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = s.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let Ok((n, from)) = s.recv_from(&mut buf).await else { return };
            let _ = s.send_to(&buf[..n], from).await;
        }
    });
    port
}

pub fn x25519_keypair() -> (String, String) {
    use base64::Engine;
    let sk = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
    let pk = x25519_dalek::PublicKey::from(&sk);
    let e = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    (e.encode(sk.to_bytes()), e.encode(pk.as_bytes()))
}

pub async fn wait_port(port: u16) {
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// SOCKS5 CONNECT to 127.0.0.1:`target` through a local SOCKS5 server on `socks_port`.
pub async fn socks_connect(socks_port: u16, target: u16) -> std::io::Result<tokio::net::TcpStream> {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", socks_port)).await?;
    s.write_all(&[5, 1, 0]).await?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await?;
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&target.to_be_bytes());
    s.write_all(&req).await?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await?;
    if rep[1] != 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::Other, format!("socks reply {}", rep[1])));
    }
    Ok(s)
}

/// A mihomo acting as the Go client: SOCKS inbound -> `proxy` (a YAML flow mapping named `out`).
pub fn go_client(proxy: &str) -> (Mihomo, u16) {
    let port = free_port();
    let extra = format!("proxies:\n  - {proxy}\nrules:\n  - MATCH,out\n");
    let m = Mihomo::start(&[format!("{{name: socks-in, type: socks, listen: 127.0.0.1, port: {port}, udp: true}}")], &extra);
    (m, port)
}

/// A rustls TLS server (self-signed example.com) limited to `versions`, that
/// completes handshakes and echoes. Returns its port.
#[allow(deprecated)]
pub async fn rustls_server(versions: &[&'static rustls::SupportedProtocolVersion]) -> u16 {
    use std::sync::Arc;
    let ck = rcgen::generate_simple_self_signed(vec!["example.com".to_string()]).unwrap();
    let key = rustls_pki_types::PrivateKeyDer::Pkcs8(ck.key_pair.serialize_der().into());
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], key)
        .unwrap();
    let acc = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            let acc = acc.clone();
            tokio::spawn(async move {
                if let Ok(mut t) = acc.accept(s).await {
                    let mut b = vec![0u8; 16384];
                    while let Ok(n) = t.read(&mut b).await {
                        if n == 0 || t.write_all(&b[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });
    port
}

/// CPU seconds (user + system) used by this process so far.
pub fn cpu_self() -> f64 {
    proc_cpu(std::process::id())
}

/// CPU seconds (user + system) of a process, from /proc/<pid>/stat.
pub fn proc_cpu(pid: u32) -> f64 {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let after = s.rsplit_once(')').map(|x| x.1).unwrap_or("");
    let f: Vec<&str> = after.split_whitespace().collect();
    let ut: f64 = f.get(11).and_then(|x| x.parse().ok()).unwrap_or(0.0);
    let st: f64 = f.get(12).and_then(|x| x.parse().ok()).unwrap_or(0.0);
    (ut + st) / 100.0
}

impl Mihomo {
    pub fn pid(&self) -> u32 {
        self.child.id()
    }
}
