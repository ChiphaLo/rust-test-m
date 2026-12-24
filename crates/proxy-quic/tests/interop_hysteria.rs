//! hysteria v1 against the upstream apernet/hysteria v1.3.5 server
//! (/home/claude/bin/hysteria1, built from source; mihomo has no v1 inbound).
//! Run: CARGO_TARGET_DIR=/home/claude/targets/proxy-quic cargo test -p proxy-quic --test interop_hysteria -- --ignored --nocapture

mod common;
use common::*;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

struct Hy1 {
    child: Child,
    dir: PathBuf,
    port: u16,
}

impl Drop for Hy1 {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn hy1_bin() -> PathBuf {
    std::env::var("HYSTERIA1").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("/home/claude/bin/hysteria1"))
}

impl Hy1 {
    fn start(extra: &str) -> Hy1 {
        let (c, k) = cert();
        let port = free_udp_port();
        let dir = PathBuf::from(format!("/tmp/proxy-quic-hy1-{}-{port}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = format!("{{\"listen\": \"127.0.0.1:{port}\", \"cert\": \"{c}\", \"key\": \"{k}\", {extra}}}");
        std::fs::write(dir.join("config.json"), cfg).unwrap();
        let log = std::fs::File::create(dir.join("log.txt")).unwrap();
        let child = Command::new(hy1_bin())
            .args(["--no-check", "--log-level", "debug", "-c"])
            .arg(dir.join("config.json"))
            .arg("server")
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("start hysteria1");
        let s = Hy1 { child, dir, port };
        let t = Instant::now();
        while !s.log().contains("Server up and running") {
            assert!(t.elapsed() < Duration::from_secs(10), "hysteria1 did not start: {}", s.log());
            std::thread::sleep(Duration::from_millis(50));
        }
        s
    }
    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log.txt")).unwrap_or_default()
    }
}

const AUTH: &str = r#""auth": {"mode": "password", "config": {"password": "hy1-secret"}}"#;

fn client(port: u16, extra: &str) -> String {
    format!("{{name: h, type: hysteria, server: 127.0.0.1, port: {port}, auth-str: hy1-secret, up: '50 Mbps', down: 100, sni: example.com, skip-cert-verify: true{extra}}}")
}

async fn run(server: &str, cli: &str) {
    let s = Hy1::start(server);
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    let ob = outbound(&client(s.port, cli));
    check_tcp(&ob, echo, 300_000).await;
    check_tcp_domain(&ob, echo).await;
    check_udp(&ob, uecho).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn hy1_plain() {
    run(&format!(r#"{AUTH}, "up_mbps": 100, "down_mbps": 100"#), "").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn hy1_obfs_alpn_fast_open() {
    run(&format!(r#"{AUTH}, "up_mbps": 100, "down_mbps": 100, "obfs": "obfs-pass", "alpn": "h3-test""#), ", obfs: obfs-pass, alpn: [h3-test], fast-open: true").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn hy1_wechat() {
    run(&format!(r#"{AUTH}, "protocol": "wechat-video", "up_mbps": 100, "down_mbps": 100"#), ", protocol: wechat-video").await;
    run(&format!(r#"{AUTH}, "protocol": "wechat-video", "obfs": "o2", "up_mbps": 100, "down_mbps": 100"#), ", obfs-protocol: wechat-video, obfs: o2").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn hy1_base64_auth_and_reject() {
    let s = Hy1::start(&format!(r#"{AUTH}, "up_mbps": 100, "down_mbps": 100"#));
    let echo = tcp_echo().await;
    let ob = outbound(&format!("{{name: h, type: hysteria, server: 127.0.0.1, port: {}, auth: aHkxLXNlY3JldA==, up: 20, down: 20, skip-cert-verify: true}}", s.port));
    check_tcp(&ob, echo, 1000).await;
    let bad = outbound(&client(s.port, "").replace("hy1-secret", "wrong"));
    let e = bad.dial_tcp(&local(echo)).await.err().expect("wrong auth accepted");
    assert!(e.to_string().contains("auth error"), "{e}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn hy1_port_hopping() {
    let s = Hy1::start(&format!(r#"{AUTH}, "up_mbps": 100, "down_mbps": 100, "obfs": "hop""#));
    let echo = tcp_echo().await;
    let (fronts, counters) = udp_hop_relay(s.port, 3).await;
    let ports = fronts.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
    let ob = outbound(&client(s.port, &format!(", ports: '{ports}', hop-interval: 1, obfs: hop")));
    check_tcp(&ob, echo, 1000).await;
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(1200)).await;
        check_tcp(&ob, echo, 100_000).await;
    }
    let used = counters.iter().filter(|c| c.load(std::sync::atomic::Ordering::Relaxed) > 0).count();
    println!("hop front ports used: {used}/3");
    assert!(used >= 2, "client never hopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn hy1_throughput() {
    let s = Hy1::start(&format!(r#"{AUTH}, "up_mbps": 2000, "down_mbps": 2000"#));
    let n = client(s.port, "").replace("'50 Mbps'", "1000").replace("down: 100", "down: 1000").replace("name: h", "name: p");
    let ob = outbound(&n);
    let bytes = std::env::var("BULK_MB").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(100) << 20;
    compare_throughput("hysteria1 (brutal 1000 Mbps)", &ob, &n, bytes).await;
}
