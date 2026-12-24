//! ShadowsocksR interop. mihomo has no SSR listener, so the crate's server
//! role (`ssr::testserver`) plays the server. Each case runs twice: once
//! with mihomo's own SSR client (SOCKS5 -> mihomo listener whose `proxy:` is
//! an SSR proxy), which validates the server role against upstream, and
//! once with our SSR outbound.
//!
//! Run: cargo test -p proxy-ssr --test ssr_interop -- --ignored --nocapture

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use common::*;
use proxy_core::{Address, Opts};
use proxy_ssr::ssr::testserver::{spawn_server, ServerConfig};

#[derive(Clone)]
struct Case {
    cipher: &'static str,
    obfs: &'static str,
    protocol: &'static str,
    obfs_param: &'static str,
    protocol_param: &'static str,
    users: Vec<(u32, String)>,
}

fn yaml_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn proxy_map(c: &Case, port: u16, name: &str) -> String {
    let mut m = format!(
        "{{name: {name}, type: ssr, server: 127.0.0.1, port: {port}, cipher: {}, password: 'ssr-pass', obfs: {}, protocol: {}, udp: true",
        c.cipher, c.obfs, c.protocol
    );
    if !c.obfs_param.is_empty() {
        m += &format!(", obfs-param: {}", yaml_quote(c.obfs_param));
    }
    if !c.protocol_param.is_empty() {
        m += &format!(", protocol-param: {}", yaml_quote(c.protocol_param));
    }
    m + "}"
}

async fn run_case(c: &Case, size: usize) {
    let errors = Arc::new(AtomicUsize::new(0));
    let port = spawn_server(
        ServerConfig {
            cipher: c.cipher.into(),
            password: "ssr-pass".into(),
            obfs: c.obfs.into(),
            protocol: c.protocol.into(),
            users: c.users.clone(),
        },
        errors.clone(),
    )
    .await
    .unwrap();
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    let tag = format!("{} / {} / {}", c.protocol, c.obfs, c.cipher);

    // ours
    let v = proxy_core::value::parse_yaml(&proxy_map(c, port, "ours")).unwrap();
    let ob = proxy_ssr::ssr::parse(&Opts::new(&v)).unwrap();
    let s = ob.dial_tcp(&Address::Ip(format!("127.0.0.1:{echo}").parse().unwrap())).await.unwrap();
    check_echo(s, size).await.unwrap_or_else(|e| panic!("our client {tag}: {e}"));
    let s = ob.dial_tcp(&Address::Domain("localhost".into(), echo)).await.unwrap();
    check_echo(s, 1000).await.unwrap_or_else(|e| panic!("our client (domain) {tag}: {e}"));
    let d = ob.dial_udp(&Address::Ip(format!("127.0.0.1:{uecho}").parse().unwrap())).await.unwrap();
    let dst = Address::Ip(format!("127.0.0.1:{uecho}").parse().unwrap());
    let mut got = false;
    for _ in 0..3 {
        d.send_to(b"hello-udp", &dst).await.unwrap();
        let mut b = [0u8; 2048];
        if let Ok(Ok((n, from))) = tokio::time::timeout(std::time::Duration::from_secs(2), d.recv_from(&mut b)).await {
            assert_eq!(&b[..n], b"hello-udp", "{tag}");
            assert_eq!(from, dst);
            got = true;
            break;
        }
    }
    assert!(got, "our udp {tag}");
    assert_eq!(errors.load(Ordering::SeqCst), 0, "server errors with our client {tag}");

    // mihomo's client
    let socks = free_port();
    let m = Mihomo::start(&format!(
        "proxies:\n  - {}\nlisteners:\n  - {{name: in, type: socks, listen: 127.0.0.1, port: {socks}, udp: true, proxy: ssr1}}\n",
        proxy_map(c, port, "ssr1")
    ));
    // mihomo's random_head / tls1.2_ticket clients flush their buffered first
    // write from the reading goroutine without a lock; let the obfs
    // handshake finish before streaming, and allow one retry.
    let racy = c.obfs == "random_head" || c.obfs.starts_with("tls1.2");
    let mut ok = false;
    let mut retried = 0;
    for attempt in 0..2 {
        let s = socks_connect(socks, echo).await.unwrap();
        let r = if racy {
            let mut s = s;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            s.write_all(b"ping").await.unwrap();
            let mut p = [0u8; 4];
            let r = tokio::time::timeout(std::time::Duration::from_secs(10), s.read_exact(&mut p)).await;
            match r {
                Ok(Ok(_)) if &p == b"ping" => check_echo(s, size).await,
                _ => Err(std::io::Error::other("ping failed")),
            }
        } else {
            check_echo(s, size).await
        };
        match r {
            Ok(()) => {
                ok = true;
                break;
            }
            Err(e) => {
                eprintln!("mihomo client {tag} attempt {attempt}: {e}");
                retried += 1;
                if !racy {
                    break;
                }
            }
        }
    }
    assert!(ok, "mihomo client {tag}\n{}", m.log());
    let back = socks_udp_echo(socks, uecho, b"mihomo-udp").await.unwrap_or_else(|e| panic!("mihomo udp {tag}: {e}\n{}", m.log()));
    assert_eq!(back, b"mihomo-udp");
    assert!(errors.load(Ordering::SeqCst) <= retried, "server errors with mihomo's client {tag}");
}

const PROTOCOLS: &[&str] = &["origin", "auth_sha1_v4", "auth_aes128_md5", "auth_aes128_sha1", "auth_chain_a", "auth_chain_b"];
const OBFS: &[&str] = &["plain", "http_simple", "http_post", "random_head", "tls1.2_ticket_auth", "tls1.2_ticket_fastauth"];
const CIPHERS: &[&str] = &[
    "aes-128-ctr",
    "aes-256-cfb",
    "rc4-md5",
    "chacha20-ietf",
    "xchacha20",
    "chacha20",
    "aes-192-ctr",
    "none",
    "aes-128-cfb",
    "aes-256-ctr",
    "dummy",
    "aes-192-cfb",
];

fn case(cipher: &'static str, obfs: &'static str, protocol: &'static str) -> Case {
    Case { cipher, obfs, protocol, obfs_param: "", protocol_param: "", users: vec![] }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn ssr_matrix() {
    if mihomo_bin().is_none() {
        eprintln!("skip: no mihomo");
        return;
    }
    for (pi, p) in PROTOCOLS.iter().enumerate() {
        for (oi, o) in OBFS.iter().enumerate() {
            let c = CIPHERS[(pi * 6 + oi) % CIPHERS.len()];
            eprintln!("== {p} {o} {c}");
            run_case(&case(c, o, p), 200_000).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn ssr_all_ciphers() {
    if mihomo_bin().is_none() {
        return;
    }
    for c in CIPHERS {
        eprintln!("== cipher {c}");
        run_case(&case(c, "plain", "auth_aes128_md5"), 100_000).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn ssr_params() {
    if mihomo_bin().is_none() {
        return;
    }
    for p in ["auth_aes128_md5", "auth_aes128_sha1", "auth_chain_a", "auth_chain_b"] {
        eprintln!("== params {p}");
        let c = Case {
            cipher: "chacha20-ietf",
            obfs: "http_post",
            protocol: p,
            obfs_param: "a.example.com,b.example.com#User-Agent: test\\nAccept: */*",
            protocol_param: "1024:user-pass",
            users: vec![(1024, "user-pass".into())],
        };
        run_case(&c, 100_000).await;
    }
    let c = Case { obfs_param: "cloudflare.com,example.org", ..case("rc4-md5", "tls1.2_ticket_auth", "auth_sha1_v4") };
    run_case(&c, 100_000).await;
    let c = Case { obfs_param: "cdn.example.com", ..case("aes-128-ctr", "http_simple", "auth_chain_a") };
    run_case(&c, 100_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn ssr_large_transfer() {
    if mihomo_bin().is_none() {
        return;
    }
    run_case(&case("aes-256-ctr", "tls1.2_ticket_auth", "auth_chain_b"), 4 << 20).await;
    run_case(&case("chacha20-ietf", "plain", "auth_aes128_sha1"), 4 << 20).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn ssr_wrong_password_fails() {
    let errors = Arc::new(AtomicUsize::new(0));
    let port = spawn_server(
        ServerConfig {
            cipher: "aes-128-ctr".into(),
            password: "right".into(),
            obfs: "tls1.2_ticket_auth".into(),
            protocol: "auth_aes128_md5".into(),
            users: vec![],
        },
        errors.clone(),
    )
    .await
    .unwrap();
    let echo = tcp_echo().await;
    let v = proxy_core::value::parse_yaml(&format!(
        "{{name: x, type: ssr, server: 127.0.0.1, port: {port}, cipher: aes-128-ctr, password: wrong, obfs: tls1.2_ticket_auth, protocol: auth_aes128_md5}}"
    ))
    .unwrap();
    let ob = proxy_ssr::ssr::parse(&Opts::new(&v)).unwrap();
    let r = async {
        let s = ob.dial_tcp(&Address::Ip(format!("127.0.0.1:{echo}").parse().unwrap())).await?;
        check_echo(s, 100).await
    };
    let r = tokio::time::timeout(std::time::Duration::from_secs(5), r).await;
    assert!(!matches!(r, Ok(Ok(()))));
}

/// Loopback bulk throughput: our client vs mihomo's own SSR outbound used
/// in-process (gobench, no SOCKS hop), both against the same server running
/// on its own runtime.
#[test]
#[ignore]
fn ssr_throughput() {
    let total: u64 = std::env::var("SSR_BENCH_BYTES").ok().and_then(|s| s.parse().ok()).unwrap_or(512 << 20);
    let cases = [
        case("aes-256-ctr", "plain", "origin"),
        case("aes-128-ctr", "plain", "origin"),
        case("chacha20-ietf", "plain", "origin"),
        case("aes-128-cfb", "plain", "origin"),
        case("rc4-md5", "plain", "origin"),
        case("aes-256-ctr", "http_simple", "auth_sha1_v4"),
        case("rc4-md5", "http_simple", "auth_aes128_sha1"),
        case("aes-128-ctr", "plain", "auth_aes128_md5"),
        case("aes-256-cfb", "tls1.2_ticket_auth", "auth_chain_a"),
        case("chacha20-ietf", "tls1.2_ticket_auth", "auth_chain_b"),
    ];
    let (tx, rx) = std::sync::mpsc::channel();
    let cfgs: Vec<ServerConfig> = cases
        .iter()
        .map(|c| ServerConfig {
            cipher: c.cipher.into(),
            password: "ssr-pass".into(),
            obfs: c.obfs.into(),
            protocol: c.protocol.into(),
            users: vec![],
        })
        .collect();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async move {
            let mut ports = Vec::new();
            for c in cfgs {
                ports.push(spawn_server(c, Arc::new(AtomicUsize::new(0))).await.unwrap());
            }
            tx.send((ports, tcp_sink().await, tcp_source().await)).unwrap();
            std::future::pending::<()>().await;
        });
    });
    let (ports, sink, source) = rx.recv().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    for (c, port) in cases.iter().zip(ports) {
        let (up, down) = rt.block_on(async {
            let v = proxy_core::value::parse_yaml(&proxy_map(c, port, "ours")).unwrap();
            let ob = proxy_ssr::ssr::parse(&Opts::new(&v)).unwrap();
            let up = upload(ob.dial_tcp(&Address::Ip(format!("127.0.0.1:{sink}").parse().unwrap())).await.unwrap(), total).await.unwrap();
            let down = download(ob.dial_tcp(&Address::Ip(format!("127.0.0.1:{source}").parse().unwrap())).await.unwrap(), total)
                .await
                .unwrap();
            (up, down)
        });
        let mut line = format!("{:>14} {:>20} {:>17}: ours up {up:7.1} down {down:7.1} MB/s", c.cipher, c.obfs, c.protocol);
        if let Some(g) = gobench() {
            let j = format!(
                r#"{{"name":"g","type":"ssr","server":"127.0.0.1","port":{port},"cipher":"{}","password":"ssr-pass","obfs":"{}","protocol":"{}"}}"#,
                c.cipher, c.obfs, c.protocol
            );
            let gu = run_gobench(&g, &j, "up", sink, total);
            let gd = run_gobench(&g, &j, "down", source, total);
            line += &format!(" | mihomo up {gu} down {gd} MB/s");
        }
        println!("{line}");
    }
}
