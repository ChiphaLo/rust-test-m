//! Shared helpers for the interop tests: a mihomo process, echo servers,
//! a minimal SOCKS5 client and bulk-transfer measurement.
#![allow(dead_code)]

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub fn mihomo_bin() -> Option<PathBuf> {
    let p = std::env::var("MIHOMO_BIN").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("/home/claude/bin/mihomo"));
    p.exists().then_some(p)
}

pub fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    // make sure UDP is free too
    drop(l);
    p
}

pub struct Mihomo {
    child: Child,
    pub dir: PathBuf,
}

impl Mihomo {
    /// Start mihomo with `body` (YAML after the common header).
    pub fn start(body: &str) -> Mihomo {
        let bin = mihomo_bin().expect("mihomo binary");
        let dir = std::env::temp_dir().join(format!("proxy-ssr-mihomo-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = format!("log-level: info\nipv6: false\nallow-lan: false\n{body}\n");
        std::fs::write(dir.join("config.yaml"), cfg).unwrap();
        let ready = dir.join("ready");
        let log = std::fs::File::create(dir.join("mihomo.log")).unwrap();
        let child = Command::new(bin)
            .arg("-d")
            .arg(&dir)
            .arg("-post-up")
            .arg(format!(": > '{}'", ready.display()))
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let m = Mihomo { child, dir };
        for _ in 0..200 {
            if ready.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(ready.exists(), "mihomo did not start: {}", m.log());
        assert!(!m.log().contains("listen err:"), "{}", m.log());
        m
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("mihomo.log")).unwrap_or_default()
    }
}

impl Drop for Mihomo {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// TCP echo server; returns its port.
pub async fn tcp_echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((c, _)) = l.accept().await else { return };
            let _ = c.set_nodelay(true);
            tokio::spawn(async move {
                let (mut r, mut w) = c.into_split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    });
    p
}

/// TCP sink: reads everything, then answers with the byte count (u64 BE).
pub async fn tcp_sink() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let mut b = vec![0u8; 1 << 16];
                let mut want = [0u8; 8];
                if c.read_exact(&mut want).await.is_err() {
                    return;
                }
                let want = u64::from_be_bytes(want);
                let mut got = 0u64;
                while got < want {
                    match c.read(&mut b).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got += n as u64,
                    }
                }
                let _ = c.write_all(&got.to_be_bytes()).await;
            });
        }
    });
    p
}

/// TCP source: sends the number of bytes requested (u64 BE).
pub async fn tcp_source() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = l.accept().await else { return };
            let _ = c.set_nodelay(true);
            tokio::spawn(async move {
                let b = vec![0x5au8; 1 << 16];
                let mut want = [0u8; 8];
                if c.read_exact(&mut want).await.is_err() {
                    return;
                }
                let mut left = u64::from_be_bytes(want);
                while left > 0 {
                    let n = (left as usize).min(b.len());
                    if c.write_all(&b[..n]).await.is_err() {
                        return;
                    }
                    left -= n as u64;
                }
                let _ = c.shutdown().await;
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

/// Echo `size` bytes through `s` with writes of varying sizes.
pub async fn check_echo<S: AsyncRead + AsyncWrite + Unpin>(s: S, size: usize) -> io::Result<()> {
    let data: Vec<u8> = (0..size).map(|i| (i * 131 + 7) as u8).collect();
    let (mut r, mut w) = tokio::io::split(s);
    let d2 = data.clone();
    let wt = async move {
        let mut off = 0;
        let mut step = 64;
        while off < d2.len() {
            let n = step.min(d2.len() - off);
            w.write_all(&d2[off..off + n]).await?;
            off += n;
            step = (step * 5 + 17) % 40000 + 1;
        }
        w.flush().await?;
        Ok::<_, io::Error>(w)
    };
    let rt = async move {
        let mut back = vec![0u8; size];
        r.read_exact(&mut back).await?;
        Ok::<_, io::Error>(back)
    };
    let (w, back) = tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(wt, rt) })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "echo timed out"))?;
    let _w = w?;
    let back = back?;
    if back != data {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "echo mismatch"));
    }
    Ok(())
}

/// Upload `bytes` to a sink; returns MB/s.
pub async fn upload<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, bytes: u64) -> io::Result<f64> {
    let t = Instant::now();
    s.write_all(&bytes.to_be_bytes()).await?;
    let b = vec![0xa5u8; 1 << 16];
    let mut left = bytes;
    while left > 0 {
        let n = (left as usize).min(b.len());
        s.write_all(&b[..n]).await?;
        left -= n as u64;
    }
    s.flush().await?;
    let mut ack = [0u8; 8];
    s.read_exact(&mut ack).await?;
    assert_eq!(u64::from_be_bytes(ack), bytes);
    Ok(bytes as f64 / t.elapsed().as_secs_f64() / 1e6)
}

/// Download `bytes` from a source; returns MB/s.
pub async fn download<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, bytes: u64) -> io::Result<f64> {
    let t = Instant::now();
    s.write_all(&bytes.to_be_bytes()).await?;
    s.flush().await?;
    let mut b = vec![0u8; 1 << 16];
    let mut got = 0u64;
    while got < bytes {
        let n = s.read(&mut b).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        got += n as u64;
    }
    Ok(bytes as f64 / t.elapsed().as_secs_f64() / 1e6)
}

// ------------------------------------------------------------- SOCKS5

pub async fn socks_connect(proxy: u16, port: u16) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect(("127.0.0.1", proxy)).await?;
    s.set_nodelay(true)?;
    s.write_all(&[5, 1, 0]).await?;
    let mut b = [0u8; 2];
    s.read_exact(&mut b).await?;
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut h = [0u8; 10];
    s.read_exact(&mut h).await?;
    if h[1] != 0 {
        return Err(io::Error::other(format!("socks reply {}", h[1])));
    }
    Ok(s)
}

/// SOCKS5 UDP associate; echo one datagram through it.
pub async fn socks_udp_echo(proxy: u16, port: u16, payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut s = TcpStream::connect(("127.0.0.1", proxy)).await?;
    s.write_all(&[5, 1, 0]).await?;
    let mut b = [0u8; 2];
    s.read_exact(&mut b).await?;
    s.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut h = [0u8; 10];
    s.read_exact(&mut h).await?;
    let relay = SocketAddr::new(std::net::Ipv4Addr::new(127, 0, 0, 1).into(), u16::from_be_bytes([h[8], h[9]]));
    let u = UdpSocket::bind("127.0.0.1:0").await?;
    let mut pkt = vec![0, 0, 0, 1, 127, 0, 0, 1];
    pkt.extend_from_slice(&port.to_be_bytes());
    pkt.extend_from_slice(payload);
    let mut r = vec![0u8; 65536];
    for _ in 0..3 {
        u.send_to(&pkt, relay).await?;
        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), u.recv(&mut r)).await {
            drop(s);
            return Ok(r[10..n].to_vec());
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "udp echo timed out"))
}

pub fn gobench() -> Option<PathBuf> {
    let p = PathBuf::from("/home/claude/bin/proxy-ssr-gobench");
    p.exists().then_some(p)
}

/// Run mihomo's outbound in-process (see /tmp/proxy-ssr-ref/gobench).
pub fn run_gobench(g: &PathBuf, json: &str, mode: &str, port: u16, total: u64) -> String {
    let o = Command::new(g).args([json, mode, &port.to_string(), &total.to_string()]).output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
    if o.status.success() {
        out
    } else {
        format!("failed({out} {})", String::from_utf8_lossy(&o.stderr).lines().next().unwrap_or(""))
    }
}
