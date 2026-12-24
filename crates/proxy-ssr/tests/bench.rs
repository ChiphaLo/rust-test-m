//! Client-side throughput and CPU cost: the Rust outbound (examples/proxy_bench)
//! vs mihomo's own outbound (gobench, /tmp/proxy-ssr-ref/gobench), each in its
//! own process against the same server process.
//!
//! cargo build --release -p proxy-ssr --examples && \
//!   cargo test --release -p proxy-ssr --test bench -- --ignored --nocapture --test-threads=1

mod common;

use std::io::BufRead;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn example(name: &str) -> PathBuf {
    // target/<profile>/deps/bench-xxxx -> target/<profile>/examples/<name>
    let exe = std::env::current_exe().unwrap();
    exe.parent().unwrap().parent().unwrap().join("examples").join(name)
}

/// Run a client; returns (MB/s, CPU seconds user+sys).
fn run(bin: &PathBuf, json: &str, mode: &str, port: u16, total: u64) -> (String, f64) {
    #[allow(clippy::zombie_processes)]
    let child = Command::new(bin)
        .args([json, mode, &port.to_string(), &total.to_string()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id() as libc::pid_t;
    let mut status = 0;
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    let out = {
        let mut s = String::new();
        let mut so = child.stdout.unwrap();
        // wait4 reaps; read stdout first (the tool prints one short line)
        use std::io::Read;
        so.read_to_string(&mut s).unwrap();
        unsafe { libc::wait4(pid, &mut status, 0, &mut ru) };
        s
    };
    let cpu = ru.ru_utime.tv_sec as f64 + ru.ru_utime.tv_usec as f64 / 1e6 + ru.ru_stime.tv_sec as f64 + ru.ru_stime.tv_usec as f64 / 1e6;
    let r = out.trim().to_string();
    (if r.is_empty() { "fail".into() } else { r }, cpu)
}

fn report(label: &str, json: &str, sink: u16, source: u16, total: u64) {
    let rs = example("proxy_bench");
    let gb = common::gobench();
    let gb_bytes = total as f64 / 1e9;
    let mut line = format!("{label:>52}:");
    for (mode, port) in [("up", sink), ("down", source)] {
        let (r, rc) = run(&rs, json, mode, port, total);
        line += &format!(" {mode} rust {r:>7} MB/s {:5.2} cpu-s/GB", rc / gb_bytes);
        if let Some(g) = &gb {
            let (m, mc) = run(g, json, mode, port, total);
            line += &format!(" | mihomo {m:>7} MB/s {:5.2} cpu-s/GB;", mc / gb_bytes);
        }
    }
    println!("{line}");
}

#[test]
#[ignore]
fn bench_ssr() {
    let total: u64 = std::env::var("BENCH_BYTES").ok().and_then(|s| s.parse().ok()).unwrap_or(1 << 30);
    let cases = [
        ("aes-128-ctr", "plain", "origin"),
        ("aes-256-ctr", "plain", "origin"),
        ("chacha20-ietf", "plain", "origin"),
        ("aes-128-cfb", "plain", "origin"),
        ("rc4-md5", "plain", "origin"),
        ("aes-256-ctr", "http_simple", "auth_sha1_v4"),
        ("aes-128-ctr", "plain", "auth_aes128_md5"),
        ("chacha20-ietf", "random_head", "auth_aes128_sha1"),
        ("aes-256-cfb", "tls1.2_ticket_auth", "auth_chain_a"),
        ("chacha20-ietf", "tls1.2_ticket_auth", "auth_chain_b"),
    ];
    let mut srv = Command::new(example("ssr_bench_server"))
        .args(cases.iter().map(|(c, o, p)| format!("{c},{o},{p}")))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut l = String::new();
    std::io::BufReader::new(srv.stdout.take().unwrap()).read_line(&mut l).unwrap();
    let ports: Vec<u16> = l.split_whitespace().skip(1).map(|p| p.parse().unwrap()).collect();
    let (sink, source) = (ports[0], ports[1]);
    for ((c, o, p), port) in cases.iter().zip(&ports[2..]) {
        let j = format!(
            r#"{{"name":"b","type":"ssr","server":"127.0.0.1","port":{port},"cipher":"{c}","password":"ssr-pass","obfs":"{o}","protocol":"{p}"}}"#
        );
        report(&format!("ssr {c} {o} {p}"), &j, sink, source, total);
    }
    let _ = srv.kill();
    let _ = srv.wait();
}

#[test]
#[ignore]
fn bench_ssh() {
    let total: u64 = std::env::var("BENCH_BYTES").ok().and_then(|s| s.parse().ok()).unwrap_or(1 << 30);
    let sshd = PathBuf::from("/home/claude/bin/proxy-ssr-sshd");
    if !sshd.exists() {
        return;
    }
    // sink/source from the SSR bench server binary (no SSR servers)
    let mut srv = Command::new(example("ssr_bench_server")).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut l = String::new();
    std::io::BufReader::new(srv.stdout.take().unwrap()).read_line(&mut l).unwrap();
    let ports: Vec<u16> = l.split_whitespace().skip(1).map(|p| p.parse().unwrap()).collect();
    for cipher in ["aes128-gcm@openssh.com", "chacha20-poly1305@openssh.com", "aes128-ctr"] {
        let mut d = Command::new(&sshd)
            .args(["-hostkeys", "ed25519", "-password", "pw", "-ciphers", cipher])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut r = std::io::BufReader::new(d.stdout.take().unwrap());
        let port: u16 = loop {
            let mut l = String::new();
            r.read_line(&mut l).unwrap();
            if let Some(p) = l.strip_prefix("LISTEN ") {
                break p.trim().parse().unwrap();
            }
        };
        let j = format!(r#"{{"name":"s","type":"ssh","server":"127.0.0.1","port":{port},"username":"tester","password":"pw"}}"#);
        report(&format!("ssh {cipher}"), &j, ports[0], ports[1], total);
        let _ = d.kill();
        let _ = d.wait();
    }
    let _ = srv.kill();
    let _ = srv.wait();
}
