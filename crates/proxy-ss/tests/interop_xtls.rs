//! Shadowsocks and Snell with the shadow-tls / restls / jls plugins (TLS
//! layers from proxy-xtls) against mihomo shadowsocks / snell inbounds with
//! `shadow-tls`, `res-tls` and `jls-config`. The camouflage (handshake)
//! server is a mihomo HTTPS inbound with a self-signed example.com cert.
//! Run: cargo test -p proxy-ss --test interop_xtls -- --ignored --nocapture

mod common;
use common::*;

/// mihomo with a TLS camouflage listener and one shadowsocks/snell
/// listener carrying `security` (`{DEST}` = the camouflage address).
fn env(kind: &str, security: &str) -> (Server, u16) {
    let (c, k) = cert();
    let dest = free_port();
    let p = free_port();
    let sec = security.replace("{DEST}", &format!("127.0.0.1:{dest}"));
    let inbound = match kind {
        "ss" => format!("{{name: in1, type: shadowsocks, listen: 127.0.0.1, port: {p}, cipher: aes-128-gcm, password: pw, udp: true, {sec}}}"),
        _ => format!("{{name: in1, type: snell, listen: 127.0.0.1, port: {p}, psk: snellpsk, version: 3, {sec}}}"),
    };
    let srv = Server::start(&format!(
        "listeners:\n  - {{name: dest, type: http, listen: 127.0.0.1, port: {dest}, certificate: {c}, private-key: {k}}}\n  - {inbound}\n"
    ));
    (srv, p)
}

fn ss_node(port: u16, plugin: &str, opts: &str, extra: &str) -> String {
    format!("{{name: t1, type: ss, server: 127.0.0.1, port: {port}, cipher: aes-128-gcm, password: pw, plugin: {plugin}, plugin-opts: {{{opts}}}{extra}}}")
}

fn snell_node(port: u16, opts: &str, extra: &str) -> String {
    format!("{{name: t1, type: snell, server: 127.0.0.1, port: {port}, psk: snellpsk, version: 3, obfs-opts: {{{opts}}}{extra}}}")
}

async fn run(srv: &Server, yaml: &str, big: usize, udp: bool) {
    let echo = tcp_echo().await;
    let ob = outbound(yaml);
    eprintln!("== {yaml}");
    let r = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        check_tcp(&ob, echo, big).await;
        for _ in 0..3 {
            check_tcp(&ob, echo, 0).await;
        }
        if udp {
            check_udp(&ob, udp_echo().await).await;
        }
    })
    .await;
    if r.is_err() {
        panic!("timeout\n--- server log ---\n{}", srv.log());
    }
}

async fn must_fail(yaml: &str) -> String {
    let echo = tcp_echo().await;
    let ob = outbound(yaml);
    let dst = proxy_core::Address::Ip(format!("127.0.0.1:{echo}").parse().unwrap());
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let r = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let mut s = ob.dial_tcp(&dst).await?;
        s.write_all(b"hello").await?;
        let mut b = [0u8; 5];
        s.read_exact(&mut b).await?;
        Ok::<_, std::io::Error>(b)
    })
    .await;
    match r {
        Ok(Ok(b)) => panic!("wrong credentials accepted: {b:?}"),
        Ok(Err(e)) => e.to_string(),
        Err(_) => "timeout".into(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn ss_shadow_tls() {
    for v in [1, 2, 3] {
        let users = if v == 3 { ", users: [{name: su, password: stpw}]" } else { "" };
        let (srv, p) = env("ss", &format!("shadow-tls: {{enable: true, version: {v}, password: stpw{users}, handshake: {{dest: '{{DEST}}'}}}}"));
        let opts = format!("host: example.com, password: stpw, version: {v}, skip-cert-verify: true");
        run(&srv, &ss_node(p, "shadow-tls", &opts, ""), 2 << 20, false).await;
        run(&srv, &ss_node(p, "shadow-tls", &opts, ", client-fingerprint: chrome"), 1 << 20, false).await;
        // udp-over-tcp through the plugin
        run(&srv, &ss_node(p, "shadow-tls", &opts, ", udp-over-tcp: true, udp-over-tcp-version: 2"), 0, true).await;
        if v == 3 {
            let bad = ss_node(p, "shadow-tls", "host: example.com, password: nope, version: 3, skip-cert-verify: true", "");
            eprintln!("bad password -> {}", must_fail(&bad).await);
        }
        eprintln!("ss + shadow-tls v{v} ok");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn ss_restls() {
    for (hint, script) in [("tls13", ""), ("tls12", ""), ("tls13", "300?100<1,400~100,350~100,600~100,300~200,300~100")] {
        let s_yaml = if script.is_empty() { String::new() } else { format!(", restls-script: '{script}'") };
        let (srv, p) = env("ss", &format!("res-tls: {{enable: true, dest: '{{DEST}}', password: rpw{s_yaml}}}"));
        // the camouflage site speaks TLS 1.3, so a tls12 client must not offer it
        let force = if hint == "tls12" { ", force-tls12: true" } else { "" };
        let opts = format!("host: example.com, password: rpw, version-hint: {hint}, skip-cert-verify: true{force}{s_yaml}");
        for fp in ["", ", client-fingerprint: chrome", ", client-fingerprint: firefox"] {
            run(&srv, &ss_node(p, "restls", &opts, fp), 2 << 20, false).await;
        }
        run(&srv, &ss_node(p, "restls", &opts, ", udp-over-tcp: true"), 0, true).await;
        if hint == "tls13" && script.is_empty() {
            let bad = ss_node(p, "restls", "host: example.com, password: nope, version-hint: tls13, skip-cert-verify: true", "");
            let e = must_fail(&bad).await;
            assert!(e.contains("(restls) connect error"), "{e}");
            eprintln!("bad password -> {e}");
        }
        eprintln!("ss + restls {hint} {script} ok");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn ss_jls() {
    let (srv, p) = env("ss", "jls-config: {enable: true, users: [{username: ju, password: jp}], sni: example.com, dest: '{DEST}'}");
    let opts = "host: example.com, username: ju, password: jp";
    for fp in ["", ", client-fingerprint: chrome", ", client-fingerprint: firefox"] {
        run(&srv, &ss_node(p, "jls", opts, fp), 2 << 20, false).await;
    }
    run(&srv, &ss_node(p, "jls", opts, ", udp-over-tcp: true"), 0, true).await;
    let e = must_fail(&ss_node(p, "jls", "host: example.com, username: ju, password: wrong", "")).await;
    eprintln!("bad password -> {e}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn snell_xtls_plugins() {
    let (srv, p) = env("snell", "shadow-tls: {enable: true, version: 3, users: [{name: su, password: stpw}], handshake: {dest: '{DEST}'}}");
    run(&srv, &snell_node(p, "mode: shadow-tls, host: example.com, password: stpw, version: 3, skip-cert-verify: true", ", udp: true"), 2 << 20, true).await;
    drop(srv);
    let (srv, p) = env("snell", "shadow-tls: {enable: true, version: 2, password: stpw, handshake: {dest: '{DEST}'}}");
    run(&srv, &snell_node(p, "mode: shadow-tls, host: example.com, password: stpw, skip-cert-verify: true", ""), 1 << 20, false).await;
    drop(srv);
    let (srv, p) = env("snell", "res-tls: {enable: true, dest: '{DEST}', password: rpw}");
    run(
        &srv,
        &snell_node(p, "mode: restls, host: example.com, password: rpw, version-hint: tls13, skip-cert-verify: true", ", client-fingerprint: chrome, udp: true"),
        2 << 20,
        true,
    )
    .await;
    drop(srv);
    let (srv, p) = env("snell", "jls-config: {enable: true, users: [{username: ju, password: jp}], sni: example.com, dest: '{DEST}'}");
    run(&srv, &snell_node(p, "mode: jls, host: example.com, username: ju, password: jp", ", udp: true"), 2 << 20, true).await;
}

#[test]
fn xtls_plugin_parse() {
    let base = "{name: t1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: pw";
    let e = try_outbound(&format!("{base}, plugin: restls, plugin-opts: {{host: a}}}}")).err().unwrap();
    assert_eq!(e, "ss 1.2.3.4:8388 initialize restls-plugin error: '' has unset fields: password, version-hint");
    let e = try_outbound(&format!("{base}, plugin: restls, plugin-opts: {{host: a, password: b, version-hint: tls14}}}}")).err().unwrap();
    assert_eq!(e, "ss 1.2.3.4:8388 initialize restls-plugin error: invalid version hint: should be either tls12 or tls13");
    let e = try_outbound(&format!("{base}, plugin: restls}}")).err().unwrap();
    assert!(e.starts_with("ss 1.2.3.4:8388 initialize restls-plugin error: invalid version hint"), "{e}");
    let e = try_outbound(&format!("{base}, plugin: jls}}")).err().unwrap();
    assert_eq!(e, "ss 1.2.3.4:8388 initialize jls-plugin error: jls: server name is required");
    let e = try_outbound(&format!("{base}, plugin: jls, plugin-opts: {{host: a, password: b}}}}")).err().unwrap();
    assert_eq!(e, "ss 1.2.3.4:8388 initialize jls-plugin error: '' has unset fields: username");
    // shadow-tls: a nil option map decodes without error; the version is checked at dial time
    assert!(try_outbound(&format!("{base}, plugin: shadow-tls}}")).is_ok());
    assert!(try_outbound(&format!("{base}, plugin: shadow-tls, plugin-opts: {{host: a, version: 9}}}}")).is_ok());
    let sb = "{name: t1, type: snell, server: 1.2.3.4, port: 1, psk: x";
    let e = try_outbound(&format!("{sb}, obfs-opts: {{mode: restls, host: a, password: b}}}}")).err().unwrap();
    assert_eq!(e, "snell 1.2.3.4:1 initialize restls-plugin error: '' has unset fields: version-hint");
    let e = try_outbound(&format!("{sb}, obfs-opts: {{mode: shadow-tls}}}}")).err().unwrap();
    assert_eq!(e, "snell 1.2.3.4:1 initialize shadow-tls-plugin error: '' has unset fields: host");
    assert!(try_outbound(&format!("{sb}, obfs-opts: {{mode: jls, host: a, username: u, password: p}}}}")).is_ok());
}

#[tokio::test]
async fn shadow_tls_bad_version_at_dial() {
    let ob = outbound("{name: t1, type: ss, server: 127.0.0.1, port: 1, cipher: aes-128-gcm, password: pw, plugin: shadow-tls, plugin-opts: {host: a, version: 9}}");
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    drop(ob);
    let ob = outbound(&format!(
        "{{name: t1, type: ss, server: 127.0.0.1, port: {port}, cipher: aes-128-gcm, password: pw, plugin: shadow-tls, plugin-opts: {{host: a, version: 9}}}}"
    ));
    let dst = proxy_core::Address::Domain("example.com".into(), 80);
    let e = ob.dial_tcp(&dst).await.err().unwrap().to_string();
    assert_eq!(e, "shadow-tls: unknown protocol version: 9");
}
