//! Loopback bulk throughput through a mihomo shadowsocks / snell server:
//! the native Rust outbound (in-process, the way miaospeed-rs uses it) vs
//! mihomo's own outbound used as a library (tests/gobench, the way
//! miaospeed-go uses it). The sink is a separate process so each client's
//! CPU time is measured on its own.
//! Build: tests/gobench/build.sh
//! Run: cargo test --release -p proxy-ss --test bench -- --ignored --nocapture --test-threads=1
//! Env: BENCH_MB (default 1024), BENCH_ROUNDS (default 3)

mod common;
use common::*;

use std::process::Command;

fn mb() -> u64 {
    std::env::var("BENCH_MB").ok().and_then(|s| s.parse().ok()).unwrap_or(1024)
}
fn rounds() -> usize {
    std::env::var("BENCH_ROUNDS").ok().and_then(|s| s.parse().ok()).unwrap_or(3)
}

const GOBENCH: &str = "/home/claude/bin/proxy-ss-gobench";

/// BENCH_PIN=1: clients on CPU 0, servers and sink on CPUs 1-3 (a
/// client-CPU-bound setup, like miaospeed on a small box).
fn pinned() -> bool {
    std::env::var("BENCH_PIN").is_ok()
}

/// Pinned runs use a single-threaded runtime (the Go client then gets
/// GOMAXPROCS=1 from its affinity mask, so both sides use one CPU).
fn rt() -> tokio::runtime::Runtime {
    if pinned() {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
    } else {
        tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap()
    }
}

fn pin_self(cpu: usize) {
    for t in std::fs::read_dir("/proc/self/task").unwrap() {
        let tid: i32 = t.unwrap().file_name().to_string_lossy().parse().unwrap();
        unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_SET(cpu, &mut set);
            libc::sched_setaffinity(tid, std::mem::size_of::<libc::cpu_set_t>(), &set);
        }
    }
}

fn pin_pid(pid: u32, cpus: &str) {
    if pinned() {
        let _ = Command::new("taskset").args(["-a", "-p", "-c", cpus, &pid.to_string()]).output();
    }
}

fn self_cpu() -> f64 {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let t = |v: libc::timeval| v.tv_sec as f64 + v.tv_usec as f64 / 1e6;
    t(ru.ru_utime) + t(ru.ru_stime)
}

/// YAML value -> JSON.
fn json_of(v: &proxy_core::Value) -> String {
    match v {
        proxy_core::Value::Int(i) => i.to_string(),
        proxy_core::Value::Bool(b) => b.to_string(),
        proxy_core::Value::Str(s) => format!("{s:?}"),
        proxy_core::Value::Map(m) => {
            let parts: Vec<String> = m.iter().map(|(k, v)| format!("{:?}:{}", k.as_str().unwrap(), json_of(v))).collect();
            format!("{{{}}}", parts.join(","))
        }
        other => panic!("unsupported {other:?}"),
    }
}

fn to_json(yaml: &str) -> String {
    json_of(&proxy_core::value::parse_yaml(yaml).unwrap())
}

fn go_run(json: &str, mode: &str, sink: u16, n: u64) -> (f64, f64) {
    let ns = n.to_string();
    let ss = sink.to_string();
    let mut args = vec![json, mode, ss.as_str(), ns.as_str()];
    let mut cmd = if pinned() {
        args.splice(0..0, ["-c", "0", GOBENCH]);
        Command::new("taskset")
    } else {
        Command::new(GOBENCH)
    };
    let out = cmd.args(&args).output().expect("gobench");
    let s = String::from_utf8_lossy(&out.stdout);
    let mut it = s.split_whitespace();
    let mbps: f64 = it.next().and_then(|x| x.parse().ok()).unwrap_or_else(|| panic!("gobench: {s} {}", String::from_utf8_lossy(&out.stderr)));
    let cpu: f64 = it.next().unwrap().parse().unwrap();
    (mbps, cpu)
}

struct Case {
    label: &'static str,
    listener: String,
    outbound: String,
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

async fn bench(c: Case) {
    let n = mb() << 20;
    let sp = free_port();
    let (cert, key) = cert();
    let listener = c
        .listener
        .replace("{PORT}", &sp.to_string())
        .replace("{DEST}", &free_port().to_string())
        .replace("{CERT}", &cert)
        .replace("{KEY}", &key);
    let srv = Server::start(&format!("listeners:\n  - {listener}\n"));
    pin_pid(srv.pid(), "1-3");
    let out = c.outbound.replace("{PORT}", &sp.to_string());
    let sink = free_port();
    let sk = spawn(GOBENCH, &["sink", &sink.to_string()], sink);
    pin_pid(sk.0.id(), "1-3");
    if pinned() {
        pin_self(0);
    }
    let ob = outbound(&out);
    let json = to_json(&out);
    let (mut rd, mut ru, mut gd, mut gu) = (vec![], vec![], vec![], vec![]);
    let (mut rdc, mut ruc, mut gdc, mut guc) = (vec![], vec![], vec![], vec![]);
    for _ in 0..rounds() {
        let c0 = self_cpu();
        rd.push(bulk_download(&ob, sink, n).await);
        let c1 = self_cpu();
        ru.push(bulk_upload(&ob, sink, n).await);
        let c2 = self_cpu();
        rdc.push(c1 - c0);
        ruc.push(c2 - c1);
        let (m, c) = go_run(&json, "down", sink, n);
        gd.push(m);
        gdc.push(c);
        let (m, c) = go_run(&json, "up", sink, n);
        gu.push(m);
        guc.push(c);
    }
    let per_gib = |c: f64| c / (n as f64 / (1u64 << 30) as f64);
    println!(
        "BENCH {:<30} down: rust {:>5.0} MB/s {:.2} cpu-s/GiB | mihomo {:>5.0} MB/s {:.2} cpu-s/GiB",
        c.label,
        median(rd),
        per_gib(median(rdc)),
        median(gd),
        per_gib(median(gdc))
    );
    println!(
        "BENCH {:<30} up:   rust {:>5.0} MB/s {:.2} cpu-s/GiB | mihomo {:>5.0} MB/s {:.2} cpu-s/GiB",
        c.label,
        median(ru),
        per_gib(median(ruc)),
        median(gu),
        per_gib(median(guc))
    );
}

fn ss(cipher: &'static str, pw: &str, label: &'static str, plugin_in: &str, plugin_out: &str) -> Case {
    Case {
        label,
        listener: format!("{{name: in1, type: shadowsocks, listen: 127.0.0.1, port: {{PORT}}, cipher: {cipher}, password: '{pw}'{plugin_in}}}"),
        outbound: format!("{{name: t1, type: ss, server: 127.0.0.1, port: {{PORT}}, cipher: {cipher}, password: '{pw}'{plugin_out}}}"),
    }
}

macro_rules! bench_case {
    ($name:ident, $case:expr) => {
        #[test]
        #[ignore]
        fn $name() {
            rt().block_on(bench($case));
        }
    };
}

bench_case!(bench_ss_aes128gcm, ss("aes-128-gcm", "pw", "ss aes-128-gcm", "", ""));
bench_case!(bench_ss_aes256gcm, ss("aes-256-gcm", "pw", "ss aes-256-gcm", "", ""));
bench_case!(bench_ss_chacha, ss("chacha20-ietf-poly1305", "pw", "ss chacha20-ietf-poly1305", "", ""));
bench_case!(bench_ss_2022_aes128, ss("2022-blake3-aes-128-gcm", "AAECAwQFBgcICQoLDA0ODw==", "ss 2022-blake3-aes-128-gcm", "", ""));
bench_case!(
    bench_ss_2022_aes256,
    ss("2022-blake3-aes-256-gcm", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", "ss 2022-blake3-aes-256-gcm", "", "")
);
bench_case!(
    bench_ss_2022_chacha,
    ss("2022-blake3-chacha20-poly1305", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", "ss 2022-blake3-chacha20-poly1305", "", "")
);
bench_case!(bench_ss_none, ss("none", "pw", "ss none", "", ""));
bench_case!(bench_ss_aes128cfb, ss("aes-128-cfb", "pw", "ss aes-128-cfb", "", ""));
bench_case!(
    bench_ss_obfs_tls,
    ss("aes-128-gcm", "pw", "ss aes-128-gcm + obfs tls", ", simple-obfs: {enable: true, mode: tls}", ", plugin: obfs, plugin-opts: {mode: tls, host: bing.com}")
);
bench_case!(bench_snell_v4, Case {
    label: "snell v4",
    listener: "{name: in1, type: snell, listen: 127.0.0.1, port: {PORT}, psk: snellpsk, version: 4}".into(),
    outbound: "{name: t1, type: snell, server: 127.0.0.1, port: {PORT}, psk: snellpsk, version: 4}".into(),
});
bench_case!(bench_snell_v3, Case {
    label: "snell v3",
    listener: "{name: in1, type: snell, listen: 127.0.0.1, port: {PORT}, psk: snellpsk, version: 3}".into(),
    outbound: "{name: t1, type: snell, server: 127.0.0.1, port: {PORT}, psk: snellpsk, version: 3}".into(),
});

/// A camouflage TLS server (`{DEST}`) next to the shadowsocks listener.
fn ss_xtls(label: &'static str, security: &str, plugin_out: &str) -> Case {
    let dest = "{name: dest, type: http, listen: 127.0.0.1, port: {DEST}, certificate: {CERT}, private-key: {KEY}}";
    let security = security.replace("{D}", "127.0.0.1:{DEST}");
    Case {
        label,
        listener: format!("{{name: in1, type: shadowsocks, listen: 127.0.0.1, port: {{PORT}}, cipher: aes-128-gcm, password: pw, {security}}}\n  - {dest}"),
        outbound: format!("{{name: t1, type: ss, server: 127.0.0.1, port: {{PORT}}, cipher: aes-128-gcm, password: pw, {plugin_out}}}"),
    }
}

bench_case!(
    bench_ss_shadowtls_v3,
    ss_xtls(
        "ss aes-128-gcm + shadow-tls v3",
        "shadow-tls: {enable: true, version: 3, users: [{name: su, password: stpw}], handshake: {dest: '{D}'}}",
        "plugin: shadow-tls, plugin-opts: {host: example.com, password: stpw, version: 3, skip-cert-verify: true}, client-fingerprint: chrome"
    )
);
bench_case!(
    bench_ss_shadowtls_v2,
    ss_xtls(
        "ss aes-128-gcm + shadow-tls v2",
        "shadow-tls: {enable: true, version: 2, password: stpw, handshake: {dest: '{D}'}}",
        "plugin: shadow-tls, plugin-opts: {host: example.com, password: stpw, version: 2, skip-cert-verify: true}"
    )
);
bench_case!(
    bench_ss_restls,
    ss_xtls(
        "ss aes-128-gcm + restls tls13",
        "res-tls: {enable: true, dest: '{D}', password: rpw}",
        "plugin: restls, plugin-opts: {host: example.com, password: rpw, version-hint: tls13, skip-cert-verify: true}, client-fingerprint: chrome"
    )
);
bench_case!(
    bench_ss_jls,
    ss_xtls(
        "ss aes-128-gcm + jls",
        "jls-config: {enable: true, users: [{username: ju, password: jp}], sni: example.com, dest: '{D}'}",
        "plugin: jls, plugin-opts: {host: example.com, username: ju, password: jp}, client-fingerprint: chrome"
    )
);

// ---------------------------------------------------------------------
// A native Rust Shadowsocks AEAD server (legacy AEAD is symmetric: the
// server side is the same chunk stream with an empty request header), run
// in a child process so both clients are measured against a server that is
// not the bottleneck.

/// Child-process entry: `BENCH_SS_SERVER=port:cipher:password`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn rust_ss_server_main() {
    let Ok(spec) = std::env::var("BENCH_SS_SERVER") else { return };
    let mut it = spec.splitn(3, ':');
    let port: u16 = it.next().unwrap().parse().unwrap();
    let cipher = it.next().unwrap().to_string();
    let pw = it.next().unwrap().to_string();
    let proxy_ss::method::Method::Aead(cfg) = proxy_ss::method::Method::create(&cipher, &pw).unwrap() else { panic!("legacy aead only") };
    let l = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    loop {
        let (c, _) = l.accept().await.unwrap();
        c.set_nodelay(true).unwrap();
        let cfg = cfg.clone();
        tokio::spawn(async move {
            let mut s = proxy_ss::aead_stream::AeadStream::new(c, cfg, Vec::new());
            let Ok(dst) = proxy_core::Address::read_socks_from(&mut s).await else { return };
            let Ok(mut t) = tokio::net::TcpStream::connect(dst.to_string()).await else { return };
            t.set_nodelay(true).unwrap();
            let _ = tokio::io::copy_bidirectional_with_sizes(&mut s, &mut t, 128 * 1024, 128 * 1024).await;
        });
    }
}

async fn bench_rust_server(cipher: &'static str, label: &'static str) {
    let n = mb() << 20;
    let sp = free_port();
    let exe = std::env::current_exe().unwrap();
    let child = std::process::Command::new(exe)
        .args(["--ignored", "--exact", "rust_ss_server_main", "--nocapture"])
        .env("BENCH_SS_SERVER", format!("{sp}:{cipher}:pw"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let _srv = Proc(child);
    pin_pid(_srv.0.id(), "1-3");
    let t = std::time::Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", sp)).is_err() {
        assert!(t.elapsed() < std::time::Duration::from_secs(10));
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let sink = free_port();
    let sk = spawn(GOBENCH, &["sink", &sink.to_string()], sink);
    pin_pid(sk.0.id(), "1-3");
    if pinned() {
        pin_self(0);
    }
    let out = format!("{{name: t1, type: ss, server: 127.0.0.1, port: {sp}, cipher: {cipher}, password: pw}}");
    let ob = outbound(&out);
    let json = to_json(&out);
    let (mut rd, mut ru, mut gd, mut gu) = (vec![], vec![], vec![], vec![]);
    let (mut rdc, mut ruc, mut gdc, mut guc) = (vec![], vec![], vec![], vec![]);
    for _ in 0..rounds() {
        let c0 = self_cpu();
        rd.push(bulk_download(&ob, sink, n).await);
        let c1 = self_cpu();
        ru.push(bulk_upload(&ob, sink, n).await);
        let c2 = self_cpu();
        rdc.push(c1 - c0);
        ruc.push(c2 - c1);
        let (m, c) = go_run(&json, "down", sink, n);
        gd.push(m);
        gdc.push(c);
        let (m, c) = go_run(&json, "up", sink, n);
        gu.push(m);
        guc.push(c);
    }
    let per_gib = |c: f64| c / (n as f64 / (1u64 << 30) as f64);
    println!(
        "BENCH {:<30} down: rust {:>5.0} MB/s {:.2} cpu-s/GiB | mihomo {:>5.0} MB/s {:.2} cpu-s/GiB",
        label, median(rd), per_gib(median(rdc)), median(gd), per_gib(median(gdc))
    );
    println!(
        "BENCH {:<30} up:   rust {:>5.0} MB/s {:.2} cpu-s/GiB | mihomo {:>5.0} MB/s {:.2} cpu-s/GiB",
        label, median(ru), per_gib(median(ruc)), median(gu), per_gib(median(guc))
    );
}

#[test]
#[ignore]
fn bench_rustserver_aes128gcm() {
    rt().block_on(bench_rust_server("aes-128-gcm", "aes-128-gcm @rust-server"));
}
#[test]
#[ignore]
fn bench_rustserver_chacha() {
    rt().block_on(bench_rust_server("chacha20-ietf-poly1305", "chacha20-poly1305 @rust-server"));
}
#[tokio::test(flavor = "current_thread")]
#[ignore]
async fn bench_rustserver_aes128gcm_ct() {
    bench_rust_server("aes-128-gcm", "aes-128-gcm @rust-server (ct)").await;
}
