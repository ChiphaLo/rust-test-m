//! SSH interop against a golang.org/x/crypto/ssh server (the library
//! mihomo's SSH outbound forks), built from the C++ port's
//! tests/interop/sshd into /home/claude/bin/proxy-ssr-sshd.
//!
//! Run: cargo test -p proxy-ssr --test ssh_interop -- --ignored --nocapture

mod common;

use std::io::BufRead;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use common::*;
use proxy_core::{Address, ArcOutbound, Opts};

fn sshd_bin() -> Option<PathBuf> {
    let p = std::env::var("SSHD_BIN").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("/home/claude/bin/proxy-ssr-sshd"));
    p.exists().then_some(p)
}

struct Sshd {
    child: Child,
    port: u16,
    host_keys: Vec<String>,
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn sshd(args: &[&str]) -> Sshd {
    let mut child = Command::new(sshd_bin().unwrap())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let out = child.stdout.take().unwrap();
    let mut r = std::io::BufReader::new(out);
    let mut host_keys = Vec::new();
    let port = loop {
        let mut l = String::new();
        if r.read_line(&mut l).unwrap() == 0 {
            panic!("sshd exited");
        }
        if let Some(k) = l.strip_prefix("HOSTKEY ") {
            host_keys.push(k.trim().to_string());
        } else if let Some(p) = l.strip_prefix("LISTEN ") {
            break p.trim().parse().unwrap();
        }
    };
    Sshd { child, port, host_keys }
}

/// (private key PEM, authorized_keys line)
fn genkey(kind: &str, format: &str, pass: &str) -> (String, String) {
    let mut c = Command::new(sshd_bin().unwrap());
    c.args(["-genkey", kind, "-format", format]);
    if !pass.is_empty() {
        c.args(["-passphrase", pass]);
    }
    let out = c.output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let s = String::from_utf8(out.stdout).unwrap();
    let i = s.find("PUB ").unwrap();
    (s[..i].to_string(), s[i + 4..].trim().to_string())
}

/// YAML double-quoted scalar (keeps newlines, unlike a folded single-quoted one).
fn yq(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n"))
}

fn outbound(yaml: &str) -> Result<ArcOutbound, String> {
    let v = proxy_core::value::parse_yaml(yaml).unwrap();
    proxy_ssr::ssh::parse(&Opts::new(&v)).map_err(|e| e.0)
}

fn base(port: u16) -> String {
    format!("name: s, type: ssh, server: 127.0.0.1, port: {port}, username: tester")
}

async fn echo_ok(ob: &ArcOutbound, echo: u16, size: usize) -> std::io::Result<()> {
    let s = ob.dial_tcp(&Address::Ip(format!("127.0.0.1:{echo}").parse().unwrap())).await?;
    check_echo(s, size).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn ssh_password_and_reuse() {
    if sshd_bin().is_none() {
        return;
    }
    let d = sshd(&["-hostkeys", "ed25519,ecdsa256,rsa", "-password", "pw"]);
    let echo = tcp_echo().await;
    let ob = outbound(&format!("{{{}, password: pw}}", base(d.port))).unwrap();
    assert_eq!(ob.info().kind, "Ssh");
    assert!(!ob.info().udp);
    echo_ok(&ob, echo, 1 << 20).await.unwrap();
    // many dials over the cached connection, some concurrently
    let mut tasks = Vec::new();
    for i in 0..16 {
        let ob = ob.clone();
        tasks.push(tokio::spawn(async move { echo_ok(&ob, echo, 1000 + i * 5000).await }));
    }
    for t in tasks {
        t.await.unwrap().unwrap();
    }
    // a domain target goes to the server unresolved
    let s = ob.dial_tcp(&Address::Domain("localhost".into(), echo)).await.unwrap();
    check_echo(s, 1000).await.unwrap();
    assert!(ob.dial_udp(&Address::Ip("127.0.0.1:53".parse().unwrap())).await.is_err());
    // closed port: channel open is rejected
    let closed = free_port();
    assert!(ob.dial_tcp(&Address::Ip(format!("127.0.0.1:{closed}").parse().unwrap())).await.is_err());
    // the connection is still usable after a rejected channel
    echo_ok(&ob, echo, 1000).await.unwrap();

    let bad = outbound(&format!("{{{}, password: nope}}", base(d.port))).unwrap();
    let e = echo_ok(&bad, echo, 10).await.unwrap_err().to_string();
    assert!(e.contains("unable to authenticate"), "{e}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn ssh_private_keys() {
    if sshd_bin().is_none() {
        return;
    }
    let echo = tcp_echo().await;
    let cases: &[(&str, &str, &str)] = &[
        ("ed25519", "openssh", ""),
        ("ed25519", "openssh", "secret"),
        ("ed25519", "pkcs8", ""),
        ("rsa", "openssh", ""),
        ("rsa", "openssh", "secret"),
        ("rsa", "pkcs1", ""),
        ("rsa", "pkcs1", "secret"),
        ("rsa", "pkcs8", ""),
        ("ecdsa256", "openssh", ""),
        ("ecdsa256", "sec1", ""),
        ("ecdsa256", "sec1", "secret"),
        ("ecdsa384", "pkcs8", ""),
        ("ecdsa521", "openssh", "secret"),
    ];
    for (kind, fmt, pass) in cases {
        let (pem, public) = genkey(kind, fmt, pass);
        let dir = std::env::temp_dir().join(format!("proxy-ssr-sshkeys-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let auth = dir.join("authorized");
        std::fs::write(&auth, format!("{public}\n")).unwrap();
        let d = sshd(&["-hostkeys", "ed25519", "-authorized", auth.to_str().unwrap()]);
        let mut y = format!("{{{}, private-key: {}", base(d.port), yq(&pem));
        if !pass.is_empty() {
            y += &format!(", private-key-passphrase: {pass}");
        }
        y += "}";
        let ob = outbound(&y).unwrap_or_else(|e| panic!("{kind}/{fmt}/{pass}: {e}"));
        echo_ok(&ob, echo, 100_000).await.unwrap_or_else(|e| panic!("{kind}/{fmt}/{pass}: {e}"));
        eprintln!("key ok: {kind} {fmt} pass={}", !pass.is_empty());

        if !pass.is_empty() {
            let e = outbound(&format!("{{{}, private-key: {}}}", base(d.port), yq(&pem))).err().unwrap();
            assert_eq!(e, "ssh: this private key is passphrase protected", "{kind}/{fmt}");
            let e = outbound(&format!("{{{}, private-key: {}, private-key-passphrase: wrong}}", base(d.port), yq(&pem))).err().unwrap();
            assert!(e.contains("password incorrect") || e.contains("decrypt"), "{kind}/{fmt}: {e}");
        } else if *fmt != "openssh" {
            let e = outbound(&format!("{{{}, private-key: {}, private-key-passphrase: x}}", base(d.port), yq(&pem))).err().unwrap();
            assert_eq!(e, "ssh: not an encrypted key", "{kind}/{fmt}");
        } else {
            let e = outbound(&format!("{{{}, private-key: {}, private-key-passphrase: x}}", base(d.port), yq(&pem))).err().unwrap();
            assert_eq!(e, "ssh: key is not password protected", "{kind}/{fmt}");
        }

        // from a file: only inside the home directory or SAFE_PATHS
        if *kind == "ed25519" && pass.is_empty() && *fmt == "openssh" {
            let kf = dir.join("id_test");
            std::fs::write(&kf, &pem).unwrap();
            let y = format!("{{{}, private-key: {}}}", base(d.port), yq(kf.to_str().unwrap()));
            let e = outbound(&y).err().unwrap();
            assert!(e.starts_with("path is not subpath of home directory or SAFE_PATHS: "), "{e}");
            std::env::set_var("SAFE_PATHS", dir.to_str().unwrap());
            let ob = outbound(&y).unwrap();
            std::env::remove_var("SAFE_PATHS");
            echo_ok(&ob, echo, 1000).await.unwrap();
        }
    }
    // key and password together: key first, password as fallback
    let (pem, _) = genkey("ed25519", "openssh", "");
    let d = sshd(&["-hostkeys", "ed25519", "-password", "pw"]);
    let ob = outbound(&format!("{{{}, password: pw, private-key: {}}}", base(d.port), yq(&pem))).unwrap();
    echo_ok(&ob, echo, 1000).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn ssh_host_keys_and_algorithms() {
    if sshd_bin().is_none() {
        return;
    }
    let echo = tcp_echo().await;
    let d = sshd(&["-hostkeys", "ed25519,ecdsa256,rsa", "-password", "pw"]);
    let (ed, ec, rsa) = (d.host_keys[0].clone(), d.host_keys[1].clone(), d.host_keys[2].clone());
    let with = |extra: &str| outbound(&format!("{{{}, password: pw{extra}}}", base(d.port))).unwrap();

    // x/crypto's default order prefers ECDSA over Ed25519 and RSA
    echo_ok(&with(&format!(", host-key: [{}]", yq(&ec))), echo, 1000).await.unwrap();
    let e = echo_ok(&with(&format!(", host-key: [{}]", yq(&ed))), echo, 10).await.unwrap_err().to_string();
    assert!(e.contains("host key mismatch, server send :ecdsa-sha2-nistp256 "), "{e}");
    echo_ok(&with(&format!(", host-key: [{}, {}]", yq(&ed), yq(&ec))), echo, 1000).await.unwrap();
    // restricting the algorithms selects the pinned key's type
    echo_ok(&with(&format!(", host-key: [{}], host-key-algorithms: [ssh-ed25519]", yq(&ed))), echo, 1000).await.unwrap();
    for a in ["rsa-sha2-256", "rsa-sha2-512", "ssh-rsa"] {
        echo_ok(&with(&format!(", host-key: [{}], host-key-algorithms: [{a}]", yq(&rsa))), echo, 1000)
            .await
            .unwrap_or_else(|e| panic!("{a}: {e}"));
    }
    let e = echo_ok(&with(", host-key-algorithms: [nonexistent-hostkey-algo]"), echo, 10).await.unwrap_err().to_string();
    assert!(e.contains("no common algorithm"), "{e}");
    // an unparsable host key is a parse error, as in mihomo
    let e = outbound(&format!("{{{}, password: pw, host-key: ['not a key']}}", base(d.port))).err().unwrap();
    assert_eq!(e, "parse host key :%!s(<nil>)");
    // username is required
    assert!(outbound("{name: s, type: ssh, server: 127.0.0.1, port: 22, password: x}").is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn ssh_negotiation_variants() {
    if sshd_bin().is_none() {
        return;
    }
    let echo = tcp_echo().await;
    let variants: &[&[&str]] = &[
        &["-kex", "curve25519-sha256"],
        &["-kex", "ecdh-sha2-nistp256"],
        &["-kex", "ecdh-sha2-nistp384"],
        &["-kex", "ecdh-sha2-nistp521"],
        &["-kex", "diffie-hellman-group14-sha256"],
        &["-kex", "diffie-hellman-group14-sha1"],
        &["-ciphers", "aes128-gcm@openssh.com"],
        &["-ciphers", "aes256-gcm@openssh.com"],
        &["-ciphers", "chacha20-poly1305@openssh.com"],
        &["-ciphers", "aes128-ctr", "-macs", "hmac-sha2-256-etm@openssh.com"],
        &["-ciphers", "aes192-ctr", "-macs", "hmac-sha2-512-etm@openssh.com"],
        &["-ciphers", "aes256-ctr", "-macs", "hmac-sha2-256"],
        &["-ciphers", "aes256-ctr", "-macs", "hmac-sha2-512"],
        &["-ciphers", "aes128-ctr", "-macs", "hmac-sha1"],
        &["-rekey", "262144"],
    ];
    for v in variants {
        let mut args = vec!["-hostkeys", "ed25519", "-password", "pw"];
        args.extend_from_slice(v);
        let d = sshd(&args);
        let ob = outbound(&format!("{{{}, password: pw}}", base(d.port))).unwrap();
        let size = if v[0] == "-rekey" { 4 << 20 } else { 200_000 };
        echo_ok(&ob, echo, size).await.unwrap_or_else(|e| panic!("{v:?}: {e}"));
        eprintln!("ok {v:?}");
    }
}

/// Loopback throughput through the SSH server; compared with mihomo's own
/// SSH outbound (gobench, in-process) when /home/claude/bin/proxy-ssr-gobench exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn ssh_throughput() {
    if sshd_bin().is_none() {
        return;
    }
    let total: u64 = std::env::var("SSH_BENCH_BYTES").ok().and_then(|s| s.parse().ok()).unwrap_or(512 << 20);
    let sink = tcp_sink().await;
    let source = tcp_source().await;
    for cipher in ["aes128-gcm@openssh.com", "chacha20-poly1305@openssh.com", "aes128-ctr"] {
        let d = sshd(&["-hostkeys", "ed25519", "-password", "pw", "-ciphers", cipher]);
        let ob = outbound(&format!("{{{}, password: pw}}", base(d.port))).unwrap();
        let up = upload(ob.dial_tcp(&Address::Ip(format!("127.0.0.1:{sink}").parse().unwrap())).await.unwrap(), total).await.unwrap();
        let down =
            download(ob.dial_tcp(&Address::Ip(format!("127.0.0.1:{source}").parse().unwrap())).await.unwrap(), total).await.unwrap();
        let mut line = format!("{cipher:>32}: ours up {up:8.1} MB/s down {down:8.1} MB/s");
        if let Some(g) = gobench() {
            let j = format!(
                r#"{{"name":"s","type":"ssh","server":"127.0.0.1","port":{},"username":"tester","password":"pw"}}"#,
                d.port
            );
            let gu = run_gobench(&g, &j, "up", sink, total);
            let gd = run_gobench(&g, &j, "down", source, total);
            line += &format!(" | mihomo up {gu} MB/s down {gd} MB/s");
        }
        println!("{line}");
    }
}

