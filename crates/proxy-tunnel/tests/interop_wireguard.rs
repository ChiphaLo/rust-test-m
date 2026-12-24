//! WireGuard / AmneziaWG interop against wireguard-go / amneziawg-go on a
//! gVisor netstack (tests/wgserver, built to /home/claude/bin/wgserver by
//!   cd tests/wgserver && go build -o /home/claude/bin/wgserver .
//! or set WGSERVER=/path). Inside the tunnel the server answers TCP and UDP
//! echo on port 7 of 10.77.0.1 and fd77::1, and DNS for echo.test on
//! 10.77.0.1:53.
//!
//!   cargo test -p proxy-tunnel --test interop_wireguard -- --ignored --test-threads=1

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use proxy_core::{Address, ArcOutbound, Opts};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn wgserver_bin() -> String {
    std::env::var("WGSERVER").unwrap_or_else(|_| "/home/claude/bin/wgserver".into())
}

struct WgServer {
    child: Child,
    vals: HashMap<String, String>,
}

impl WgServer {
    fn start(args: &[&str]) -> WgServer {
        let mut child = Command::new(wgserver_bin())
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start wgserver (build tests/wgserver first)");
        let out = child.stdout.take().unwrap();
        let mut rd = BufReader::new(out);
        let mut vals = HashMap::new();
        let mut line = String::new();
        while rd.read_line(&mut line).unwrap() > 0 {
            if let Some((k, v)) = line.trim().split_once(' ') {
                vals.insert(k.to_string(), v.to_string());
            }
            if line.starts_with("LISTEN") {
                break;
            }
            line.clear();
        }
        assert!(vals.contains_key("LISTEN"), "wgserver did not start");
        // keep draining (wireguard-go logs to stdout)
        std::thread::spawn(move || {
            let mut l = String::new();
            while rd.read_line(&mut l).map(|n| n > 0).unwrap_or(false) {
                if std::env::var("WG_DEBUG").is_ok() {
                    eprint!("{l}");
                }
                l.clear();
            }
        });
        WgServer { child, vals }
    }
    fn get(&self, k: &str) -> &str {
        &self.vals[k]
    }
    fn client(&self, extra: &str) -> String {
        format!(
            "{{name: w, type: wireguard, server: 127.0.0.1, port: {}, ip: 10.77.0.2, private-key: '{}', public-key: '{}', udp: true{}{}}}",
            self.get("LISTEN"),
            self.get("CLIENTPRIV"),
            self.get("SERVERPUB"),
            if extra.is_empty() { "" } else { ", " },
            extra
        )
    }
}

impl Drop for WgServer {
    fn drop(&mut self) {
        // SIGTERM first (lets a tracing server dump its log), then SIGKILL
        let _ = Command::new("kill").arg(self.child.id().to_string()).status();
        for _ in 0..50 {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct L;
static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
impl log::Log for L {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, r: &log::Record) {
        let m = r.args().to_string();
        if m.contains("wireguard") || m.contains("retrans") || m.contains("fast") || m.contains("timeout") || m.contains("duplicate") || m.contains("not inside window") {
            eprintln!("{:>8.3} {m}", START.get_or_init(Instant::now).elapsed().as_secs_f64());
        }
    }
    fn flush(&self) {}
}

fn init_log() {
    if std::env::var("NS_LOG").is_ok() {
        let _ = log::set_logger(&L);
        log::set_max_level(log::LevelFilter::Debug);
    }
}

fn make(yaml: &str) -> ArcOutbound {
    init_log();
    let v = proxy_core::value::parse_yaml(yaml).unwrap();
    match proxy_tunnel::wireguard::parse(&Opts::new(&v)) {
        Ok(o) => o,
        Err(e) => panic!("parse: {e}"),
    }
}

async fn tcp_echo(ob: &ArcOutbound, host: &str, size: usize) -> f64 {
    let dst = Address::from_host_port(host, 7);
    let td = Instant::now();
    let s = tokio::time::timeout(Duration::from_secs(20), ob.dial_tcp(&dst)).await.expect("dial timeout").expect("dial");
    if std::env::var("NS_LOG").is_ok() { eprintln!("{:>8.3} echo dial took {:?}", START.get_or_init(Instant::now).elapsed().as_secs_f64(), td.elapsed()); }
    let (mut r, mut w) = tokio::io::split(s);
    let data: Vec<u8> = (0..size).map(|i| (i * 131 + 7) as u8).collect();
    let d2 = data.clone();
    let t0 = Instant::now();
    let writer = tokio::spawn(async move {
        for c in d2.chunks(32 * 1024) {
            w.write_all(c).await.unwrap();
        }
        w
    });
    let mut back = vec![0u8; size];
    tokio::time::timeout(Duration::from_secs(60), r.read_exact(&mut back)).await.expect("echo timeout").expect("read");
    let secs = t0.elapsed().as_secs_f64();
    if std::env::var("NS_LOG").is_ok() { eprintln!("{:>8.3} echo of {size} took {secs:.3}s", START.get_or_init(Instant::now).elapsed().as_secs_f64()); }
    let _w = writer.await.unwrap();
    assert!(back == data, "echoed data differs");
    size as f64 / secs / 1e6
}

async fn udp_echo(ob: &ArcOutbound, host: &str, size: usize) {
    let dst = Address::from_host_port(host, 7);
    let pc = tokio::time::timeout(Duration::from_secs(20), ob.dial_udp(&dst)).await.unwrap().expect("listen packet");
    for round in 0..3 {
        let mut msg = format!("wg-udp-{round}").into_bytes();
        msg.resize(size, b'u');
        let mut ok = false;
        for _ in 0..5 {
            pc.send_to(&msg, &dst).await.expect("send");
            let mut buf = vec![0u8; 65536];
            if let Ok(Ok((n, from))) = tokio::time::timeout(Duration::from_millis(1500), pc.recv_from(&mut buf)).await {
                assert_eq!(from.port(), 7);
                if buf[..n] == msg[..] {
                    ok = true;
                    break;
                }
            }
        }
        assert!(ok, "no UDP echo in round {round}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn tcp_and_udp() {
    let srv = WgServer::start(&[]);
    let ob = make(&srv.client(""));
    assert_eq!(ob.info().kind, "WireGuard");
    assert!(ob.info().udp);
    assert_eq!(ob.info().addr, format!("127.0.0.1:{}", srv.get("LISTEN")));
    let mbps = tcp_echo(&ob, "10.77.0.1", 4_000_000).await;
    println!("tcp echo 4MB: {mbps:.1} MB/s");
    udp_echo(&ob, "10.77.0.1", 800).await;
    tcp_echo(&ob, "10.77.0.1", 100_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn ipv6_inside_tunnel() {
    let srv = WgServer::start(&[]);
    let ob = make(&srv.client("ipv6: 'fd77::2/128'"));
    tcp_echo(&ob, "fd77::1", 1_000_000).await;
    udp_echo(&ob, "fd77::1", 800).await;
    tcp_echo(&ob, "10.77.0.1", 100_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn pre_shared_key() {
    let srv = WgServer::start(&["-psk"]);
    let ob = make(&srv.client(&format!("pre-shared-key: '{}'", srv.get("PSK"))));
    tcp_echo(&ob, "10.77.0.1", 500_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn reserved_bytes() {
    let srv = WgServer::start(&["-reserved", "1,2,3"]);
    let ob = make(&srv.client("reserved: [1, 2, 3]"));
    tcp_echo(&ob, "10.77.0.1", 300_000).await;
    udp_echo(&ob, "10.77.0.1", 800).await;
    let ob = make(&srv.client("reserved: AQID"));
    tcp_echo(&ob, "10.77.0.1", 100_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn small_mtu_and_large_datagrams() {
    let srv = WgServer::start(&["-mtu", "1280"]);
    let ob = make(&srv.client("mtu: 1280"));
    tcp_echo(&ob, "10.77.0.1", 1_000_000).await;
    // larger than the MTU: IP fragments inside the tunnel
    udp_echo(&ob, "10.77.0.1", 3000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn remote_dns_resolve() {
    let srv = WgServer::start(&[]);
    let ob = make(&srv.client("ipv6: 'fd77::2', remote-dns-resolve: true, dns: [10.77.0.1]"));
    tcp_echo(&ob, "echo.test", 200_000).await;
    udp_echo(&ob, "echo.test", 800).await;
    let ob = make(&srv.client("remote-dns-resolve: true, dns: ['tcp://10.77.0.1']"));
    // the test server answers DNS over UDP only
    assert!(tokio::time::timeout(Duration::from_secs(10), ob.dial_tcp(&Address::from_host_port("echo.test", 7))).await.unwrap().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn peers_list() {
    let srv = WgServer::start(&[]);
    let ob = make(&format!(
        "{{name: w, type: wireguard, ip: 10.77.0.2, private-key: '{}', udp: true, peers: [{{server: 127.0.0.1, port: {}, public-key: '{}', allowed-ips: ['10.77.0.0/24']}}]}}",
        srv.get("CLIENTPRIV"),
        srv.get("LISTEN"),
        srv.get("SERVERPUB")
    ));
    assert_eq!(ob.info().addr, ":0");
    tcp_echo(&ob, "10.77.0.1", 300_000).await;
    let r = tokio::time::timeout(Duration::from_secs(3), ob.dial_tcp(&Address::from_host_port("192.0.2.1", 7))).await;
    assert!(matches!(r, Ok(Err(_)) | Err(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn parallel_streams() {
    let srv = WgServer::start(&[]);
    let ob = make(&srv.client(""));
    let mut hs = Vec::new();
    let t0 = Instant::now();
    let par: usize = std::env::var("WG_ECHO_PAR").ok().and_then(|v| v.parse().ok()).unwrap_or(8);
    for _ in 0..par {
        let ob = ob.clone();
        hs.push(tokio::spawn(async move { tcp_echo(&ob, "10.77.0.1", 2_000_000).await }));
    }
    for h in hs {
        h.await.unwrap();
    }
    println!("{par} parallel echo streams x 2MB: {:.1} MB/s", par as f64 * 2e6 / t0.elapsed().as_secs_f64() / 1e6);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn wrong_key_fails() {
    let srv = WgServer::start(&[]);
    let stranger = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    let ob = make(&format!(
        "{{name: w, type: wireguard, server: 127.0.0.1, port: {}, ip: 10.77.0.2, private-key: '{stranger}', public-key: '{}'}}",
        srv.get("LISTEN"),
        srv.get("SERVERPUB")
    ));
    let r = tokio::time::timeout(Duration::from_secs(3), ob.dial_tcp(&Address::from_host_port("10.77.0.1", 7))).await;
    assert!(matches!(r, Ok(Err(_)) | Err(_)));
}

/// Upload: client -> server discard (port 9). Returns MB/s.
async fn upload(ob: &ArcOutbound, host: &str, size: usize) -> f64 {
    let t00 = Instant::now();
    let mut s = ob.dial_tcp(&Address::from_host_port(host, 9)).await.expect("dial");
    let lg = std::env::var("NS_LOG").is_ok();
    if lg { eprintln!("{:>8.3} dial took {:?}", START.get_or_init(Instant::now).elapsed().as_secs_f64(), t00.elapsed()); }
    let buf = vec![0x5au8; 64 * 1024];
    let t0 = Instant::now();
    let mut left = size;
    while left > 0 {
        let k = left.min(buf.len());
        s.write_all(&buf[..k]).await.unwrap();
        left -= k;
    }
    if lg { eprintln!("{:>8.3} written", START.get_or_init(Instant::now).elapsed().as_secs_f64()); }
    s.shutdown().await.unwrap();
    let mut b = [0u8; 8];
    s.read_exact(&mut b).await.unwrap();
    if lg { eprintln!("{:>8.3} count received", START.get_or_init(Instant::now).elapsed().as_secs_f64()); }
    assert_eq!(u64::from_be_bytes(b) as usize, size);
    size as f64 / t0.elapsed().as_secs_f64() / 1e6
}

/// Download: server source (port 19) -> client. Returns MB/s.
async fn download(ob: &ArcOutbound, host: &str, size: usize) -> f64 {
    let mut s = ob.dial_tcp(&Address::from_host_port(host, 19)).await.expect("dial");
    let t0 = Instant::now();
    s.write_all(&(size as u64).to_be_bytes()).await.unwrap();
    let mut buf = vec![0u8; 256 * 1024];
    let mut got = 0;
    while got < size {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0, "eof after {got}");
        got += n;
    }
    size as f64 / t0.elapsed().as_secs_f64() / 1e6
}

/// Loopback throughput through wireguard-go (single TCP stream).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn throughput() {
    let srv = WgServer::start(&[]);
    let ob = make(&srv.client(""));
    let n: usize = std::env::var("WG_BENCH_MB").ok().and_then(|v| v.parse().ok()).unwrap_or(256) * 1_000_000;
    let mode = std::env::var("WG_BENCH").unwrap_or_default();
    let par: usize = std::env::var("WG_BENCH_PAR").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    if par > 1 {
        for dir in ["down", "up"] {
            let t0 = Instant::now();
            let mut hs = Vec::new();
            for _ in 0..par {
                let ob = ob.clone();
                let dir = dir.to_string();
                hs.push(tokio::spawn(async move {
                    if dir == "down" {
                        download(&ob, "10.77.0.1", n / par).await
                    } else {
                        upload(&ob, "10.77.0.1", n / par).await
                    }
                }));
            }
            for h in hs {
                h.await.unwrap();
            }
            println!("{par} parallel {dir}: {:.1} MB/s", n as f64 / t0.elapsed().as_secs_f64() / 1e6);
        }
        return;
    }
    for _ in 0..3 {
        if mode != "up" {
            let d = download(&ob, "10.77.0.1", n).await;
            println!("download {d:.1} MB/s");
        }
        if mode != "down" {
            let u = upload(&ob, "10.77.0.1", n).await;
            println!("upload {u:.1} MB/s");
        }
    }
}

// ------------------------------------------------------------ AmneziaWG

fn awg(kv: &[&str]) -> Vec<String> {
    kv.iter().flat_map(|x| ["-awg".to_string(), x.to_string()]).collect()
}

fn start_awg(kv: &[&str], v3: bool) -> WgServer {
    let mut a = awg(kv);
    if v3 {
        a.push("-awg-version".into());
        a.push("3".into());
    }
    let refs: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
    WgServer::start(&refs)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn awg_v1_junk_and_magic_headers() {
    let srv = start_awg(&["jc=4", "jmin=40", "jmax=70", "s1=15", "s2=18", "h1=1012345", "h2=2012345", "h3=3012345", "h4=4012345"], false);
    let ob = make(&srv.client("amnezia-wg-option: {jc: 4, jmin: 40, jmax: 70, s1: 15, s2: 18, h1: 1012345, h2: 2012345, h3: 3012345, h4: 4012345}"));
    tcp_echo(&ob, "10.77.0.1", 1_000_000).await;
    udp_echo(&ob, "10.77.0.1", 800).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn awg_v15_signature_packets_and_transport_padding() {
    let srv = start_awg(&["jc=2", "jmin=10", "jmax=10", "s1=20", "s2=30", "s3=40", "s4=16", "h1=11111", "h2=22222", "h3=33333", "h4=44444"], false);
    let ob = make(&srv.client(
        "amnezia-wg-option: {jc: 2, jmin: 10, jmax: 10, s1: 20, s2: 30, s3: 40, s4: 16, h1: '11111', h2: '22222', h3: '33333', h4: '44444', \
         i1: '<b 0xc0ffee><r 16><t>', i2: '<rc 8><rd 4><c>', j1: '<b 0x01><r 4>', itime: 60}",
    ));
    tcp_echo(&ob, "10.77.0.1", 2_000_000).await;
    udp_echo(&ob, "10.77.0.1", 1200).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn awg_v2_magic_header_ranges() {
    let srv = start_awg(
        &["jc=3", "jmin=50", "jmax=100", "s1=24", "s2=32", "s3=12", "s4=8", "h1=100000-100999", "h2=200000-209999", "h3=300000-300009", "h4=400000-499999"],
        false,
    );
    let ob = make(&srv.client(
        "ipv6: 'fd77::2/128', amnezia-wg-option: {version: 2, jc: 3, jmin: 50, jmax: 100, s1: 24, s2: 32, s3: 12, s4: 8, \
         h1: '100000-100999', h2: '200000-209999', h3: '300000-300009', h4: '400000-499999', i1: '<b 0x0102><wt 200><r 32>'}",
    ));
    tcp_echo(&ob, "10.77.0.1", 2_000_000).await;
    tcp_echo(&ob, "fd77::1", 300_000).await;
    udp_echo(&ob, "fd77::1", 800).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn awg_empty_options_ignore_reserved() {
    let srv = WgServer::start(&["-awg-version", "1"]);
    let ob = make(&srv.client("reserved: [1, 2, 3], amnezia-wg-option: {}"));
    tcp_echo(&ob, "10.77.0.1", 300_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn awg_mismatched_headers_fail() {
    let srv = start_awg(&["s1=15", "s2=18", "h1=1012345", "h2=2012345", "h3=3012345", "h4=4012345"], false);
    let ob = make(&srv.client("amnezia-wg-option: {s1: 15, s2: 18, h1: 1012346, h2: 2012345, h3: 3012345, h4: 4012345}"));
    let r = tokio::time::timeout(Duration::from_secs(3), ob.dial_tcp(&Address::from_host_port("10.77.0.1", 7))).await;
    assert!(matches!(r, Ok(Err(_)) | Err(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn awg_invalid_options_fail_at_dial() {
    // parses (mihomo validates these in IpcSet, on the first dial)
    let ob = make("{name: w, type: wireguard, server: 127.0.0.1, port: 1, ip: 10.77.0.2, private-key: 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=', \
                   public-key: 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=', amnezia-wg-option: {version: 3, j1: '<r 2>'}}");
    let e = ob.dial_tcp(&Address::from_host_port("10.77.0.1", 7)).await.err().unwrap();
    assert!(e.to_string().contains("invalid UAPI device key"), "{e}");
}

const HP_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const HP_HEX: &str = "header_protection_key=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn awg_v3_header_protection() {
    let srv = start_awg(&["jc=3", "jmin=20", "jmax=60", "s1=16", "s2=20", "s3=24", "s4=12", "h1=1000-1999", "h2=2000-2999", "h3=3000", "h4=4000-49999", HP_HEX], true);
    let ob = make(&srv.client(&format!(
        "ipv6: 'fd77::2/128', amnezia-wg-option: {{version: 3, jc: 3, jmin: 20, jmax: 60, s1: 16, s2: 20, s3: 24, s4: 12, h1: '1000-1999', \
         h2: '2000-2999', h3: '3000', h4: '4000-49999', header-protection-key: '{HP_B64}', i1: '<b 0x1122><t><r 8><rc 6><rd 4><dz 2>', i3: '<b 0xff>'}}"
    )));
    tcp_echo(&ob, "10.77.0.1", 2_000_000).await;
    tcp_echo(&ob, "fd77::1", 200_000).await;
    udp_echo(&ob, "10.77.0.1", 1200).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn awg_v3_trailers_padding_and_timings() {
    let srv = start_awg(&["s1=12", "s2=12", "s3=12", "s4=12", "h1=7", "h2=8", "h3=9", "h4=10", "random_trailers=true", HP_HEX], true);
    let ob = make(&srv.client(&format!(
        "amnezia-wg-option: {{version: 3, s1: 12, s2: 12, s3: 12, s4: 12, h1: 7, h2: 8, h3: 9, h4: 10, random-trailers: true, \
         rekey-timeout: '1-2', keepalive-timeout: '5-8', max-handshake-attempts: 4, header-protection-key: '{HP_B64}'}}"
    )));
    tcp_echo(&ob, "10.77.0.1", 1_500_000).await;
    udp_echo(&ob, "10.77.0.1", 300).await;
    let ob = make(&srv.client(&format!(
        "amnezia-wg-option: {{version: 3, s1: 12, s2: 12, s3: 12, s4: 12, h1: 7, h2: 8, h3: 9, h4: 10, random-trailers: true, \
         content-padding-addition: '16-200', header-protection-key: '{HP_B64}'}}"
    )));
    tcp_echo(&ob, "10.77.0.1", 1_000_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn dbg_frag() {
    let srv = WgServer::start(&["-mtu", "1280"]);
    let ob = make(&srv.client("mtu: 1280"));
    for sz in [1000usize, 1300, 2000, 3000] {
        let dst = Address::from_host_port("10.77.0.1", 7);
        let pc = ob.dial_udp(&dst).await.unwrap();
        let msg = vec![b'x'; sz];
        pc.send_to(&msg, &dst).await.unwrap();
        let mut buf = vec![0u8; 65536];
        let r = tokio::time::timeout(Duration::from_millis(1500), pc.recv_from(&mut buf)).await;
        println!("size {sz}: {:?}", r.map(|x| x.map(|(n, _)| n)));
    }
}

// ------------------------------------------------------- lossy link

/// A UDP relay (tests/lossyrelay, built to /home/claude/bin/lossyrelay or
/// LOSSYRELAY) between the client and the server that drops a share of the
/// datagrams in each direction and delays the rest, to see how the
/// userspace TCP recovers from loss.
struct Relay(Child);

impl Relay {
    fn start(server_port: &str, loss_pct: f64, delay_ms: u64) -> (Relay, u16) {
        let port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let bin = std::env::var("LOSSYRELAY").unwrap_or_else(|_| "/home/claude/bin/lossyrelay".into());
        let mut child = Command::new(bin)
            .args([port.to_string(), server_port.to_string(), loss_pct.to_string(), delay_ms.to_string()])
            .stdout(Stdio::piped())
            .spawn()
            .expect("start lossyrelay (cd tests/lossyrelay && go build -o /home/claude/bin/lossyrelay .)");
        let mut l = String::new();
        BufReader::new(child.stdout.take().unwrap()).read_line(&mut l).unwrap();
        assert!(l.starts_with("READY"));
        (Relay(child), port)
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Throughput over a lossy, delayed link (WG_LOSS percent per direction,
/// WG_DELAY_MS one way; defaults 0.1 % and 10 ms).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn lossy_throughput() {
    let loss: f64 = std::env::var("WG_LOSS").ok().and_then(|v| v.parse().ok()).unwrap_or(0.1);
    let delay: u64 = std::env::var("WG_DELAY_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(10);
    let srv = WgServer::start(&[]);
    let (_relay, port) = Relay::start(srv.get("LISTEN"), loss, delay);
    let yaml = srv.client("").replace(&format!("port: {}", srv.get("LISTEN")), &format!("port: {port}"));
    let ob = make(&yaml);
    let n: usize = std::env::var("WG_BENCH_MB").ok().and_then(|v| v.parse().ok()).unwrap_or(40) * 1_000_000;
    for _ in 0..3 {
        let d = download(&ob, "10.77.0.1", n).await;
        let u = upload(&ob, "10.77.0.1", n).await;
        println!("lossy ({loss}% loss, {delay} ms one way): download {d:.1} MB/s upload {u:.1} MB/s");
    }
}
