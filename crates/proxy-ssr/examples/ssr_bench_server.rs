//! SSR test server + sink + source for benchmarks (separate process).
//! Args: "cipher,obfs,protocol" per server. Prints "PORTS <sink> <source> <p1> ...".
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use proxy_ssr::ssr::testserver::{spawn_server, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::main(worker_threads = 2)]
async fn main() {
    let mut ports = Vec::new();
    for a in std::env::args().skip(1) {
        let p: Vec<&str> = a.split(',').collect();
        let cfg = ServerConfig {
            cipher: p[0].into(),
            password: "ssr-pass".into(),
            obfs: p[1].into(),
            protocol: p[2].into(),
            users: vec![],
        };
        ports.push(spawn_server(cfg, Arc::new(AtomicUsize::new(0))).await.unwrap().to_string());
    }
    let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
    println!("PORTS {} {} {}", sink.local_addr().unwrap().port(), source.local_addr().unwrap().port(), ports.join(" "));
    tokio::spawn(async move {
        loop {
            let (mut c, _) = sink.accept().await.unwrap();
            tokio::spawn(async move {
                let mut want = [0u8; 8];
                if c.read_exact(&mut want).await.is_err() {
                    return;
                }
                let want = u64::from_be_bytes(want);
                let mut b = vec![0u8; 1 << 16];
                let mut got = 0;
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
    tokio::spawn(async move {
        loop {
            let (mut c, _) = source.accept().await.unwrap();
            tokio::spawn(async move {
                let mut want = [0u8; 8];
                if c.read_exact(&mut want).await.is_err() {
                    return;
                }
                let mut left = u64::from_be_bytes(want);
                let b = vec![0x5au8; 1 << 16];
                while left > 0 {
                    let n = (left as usize).min(b.len());
                    if c.write_all(&b[..n]).await.is_err() {
                        return;
                    }
                    left -= n as u64;
                }
            });
        }
    });
    // exit with the parent
    let mut s = [0u8; 1];
    let _ = tokio::io::stdin().read(&mut s).await;
}
