//! Bulk transfer through one outbound of this crate, the Rust counterpart
//! of the gobench tool: `proxy_bench '<proxy map>' up|down <port> <bytes>`.
use std::time::Instant;

use proxy_core::{Address, Opts};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let v = proxy_core::value::parse_yaml(&a[1]).unwrap();
    let o = Opts::new(&v);
    let typ = o.string("type").unwrap();
    let parse = proxy_ssr::TYPES.iter().find(|(t, _)| *t == typ).unwrap().1;
    let ob = parse(&o).unwrap();
    let port: u16 = a[3].parse().unwrap();
    let n: u64 = a[4].parse().unwrap();
    let t = Instant::now();
    let mut c = ob.dial_tcp(&Address::Ip(format!("127.0.0.1:{port}").parse().unwrap())).await.unwrap();
    c.write_all(&n.to_be_bytes()).await.unwrap();
    let mut buf = vec![0u8; 1 << 16];
    if a[2] == "up" {
        let mut left = n;
        while left > 0 {
            let k = (left as usize).min(buf.len());
            c.write_all(&buf[..k]).await.unwrap();
            left -= k as u64;
        }
        c.flush().await.unwrap();
        let mut ack = [0u8; 8];
        c.read_exact(&mut ack).await.unwrap();
    } else {
        c.flush().await.unwrap();
        let mut got = 0u64;
        while got < n {
            let k = c.read(&mut buf).await.unwrap();
            assert!(k > 0, "eof");
            got += k as u64;
        }
    }
    println!("{:.1}", n as f64 / t.elapsed().as_secs_f64() / 1e6);
}
