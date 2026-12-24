//! Shadowsocks against mihomo's shadowsocks listener.
//! Run: cargo test -p proxy-ss --test interop_ss -- --ignored --nocapture

mod common;
use common::*;

const K16: &str = "AAECAwQFBgcICQoLDA0ODw==";
const K32: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

fn password(cipher: &str) -> &'static str {
    if cipher.starts_with("2022-") {
        if cipher.contains("128") {
            K16
        } else {
            K32
        }
    } else {
        "ss-test-password"
    }
}

async fn run_ciphers(ciphers: &[&str], extra_in: &str, extra_out: &str, big: usize, udp: bool) {
    let mut listeners = String::from("listeners:\n");
    let mut ports = Vec::new();
    for (i, c) in ciphers.iter().enumerate() {
        let p = free_port();
        ports.push(p);
        listeners.push_str(&format!(
            "  - {{name: in{i}, type: shadowsocks, listen: 127.0.0.1, port: {p}, cipher: {c}, password: '{}', udp: true{extra_in}}}\n",
            password(c)
        ));
    }
    let srv = Server::start(&listeners);
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    for (c, p) in ciphers.iter().zip(&ports) {
        let ob = outbound(&format!(
            "{{name: t1, type: ss, server: 127.0.0.1, port: {p}, cipher: {c}, password: '{}', udp: true{extra_out}}}",
            password(c)
        ));
        eprintln!("== {c}{extra_out}");
        let r = tokio::time::timeout(std::time::Duration::from_secs(60), async {
            check_tcp(&ob, echo, big).await;
            if udp {
                check_udp(&ob, uecho).await;
            }
        })
        .await;
        if r.is_err() {
            panic!("{c}: timeout\n{}", srv.log());
        }
    }
}

#[tokio::test]
#[ignore]
async fn ss_aead() {
    run_ciphers(
        &["aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305"],
        "",
        "",
        3 << 20,
        true,
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn ss_aead_extra() {
    run_ciphers(
        &[
            "chacha8-ietf-poly1305",
            "xchacha8-ietf-poly1305",
            "aes-128-ccm",
            "aes-192-ccm",
            "aes-256-ccm",
            "aes-128-gcm-siv",
            "aes-256-gcm-siv",
        ],
        "",
        "",
        1 << 20,
        true,
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn ss_2022() {
    run_ciphers(
        &[
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305",
            "2022-blake3-chacha8-poly1305",
            "2022-blake3-aes-128-ccm",
            "2022-blake3-aes-256-ccm",
        ],
        "",
        "",
        3 << 20,
        true,
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn ss_none() {
    run_ciphers(&["none"], "", "", 1 << 20, true).await;
}

#[tokio::test]
#[ignore]
async fn ss_stream_ciphers() {
    run_ciphers(
        &["aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "rc4-md5", "chacha20-ietf", "xchacha20", "chacha20"],
        "",
        "",
        1 << 20,
        true,
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn ss_uot() {
    for v in [1, 2] {
        run_ciphers(
            &["aes-128-gcm", "2022-blake3-aes-128-gcm", "none"],
            "",
            &format!(", udp-over-tcp: true, udp-over-tcp-version: {v}"),
            0,
            true,
        )
        .await;
    }
}

#[tokio::test]
#[ignore]
async fn ss_simple_obfs() {
    for mode in ["http", "tls"] {
        run_ciphers(
            &["aes-128-gcm", "2022-blake3-aes-128-gcm"],
            &format!(", simple-obfs: {{enable: true, mode: {mode}}}"),
            &format!(", plugin: obfs, plugin-opts: {{mode: {mode}, host: bing.com}}"),
            2 << 20,
            false,
        )
        .await;
    }
}

#[tokio::test]
#[ignore]
async fn ss_aead_exotic() {
    run_ciphers(
        &[
            "rabbit128-poly1305",
            "aegis-128l",
            "aegis-256",
            "deoxys-ii-256-128",
            "lea-128-gcm",
            "lea-192-gcm",
            "lea-256-gcm",
            "ascon128",
            "ascon128a",
            "aez-384",
        ],
        "",
        "",
        1 << 20,
        true,
    )
    .await;
}

/// Shadowsocks 2022 multi-user (EIH: `iPSK:uPSK`) against a sing-shadowsocks
/// MultiService server (tests/ss2022eih/build.sh).
#[tokio::test]
#[ignore]
async fn ss_2022_eih() {
    let ipsk16 = "AAECAwQFBgcICQoLDA0ODw==";
    let upsk16 = "EBESExQVFhcYGRobHB0eHw==";
    let ipsk32 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    let upsk32 = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    for (m, i, u) in [
        ("2022-blake3-aes-128-gcm", ipsk16, upsk16),
        ("2022-blake3-aes-256-gcm", ipsk32, upsk32),
        ("2022-blake3-aes-128-ccm", ipsk16, upsk16),
    ] {
        let p = free_port();
        let listen = format!("127.0.0.1:{p}");
        let users = format!("{u},{}", if i == ipsk16 { "MDEyMzQ1Njc4OWFiY2RlZg==" } else { "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=" });
        let _srv = spawn("/home/claude/bin/ss2022eih", &["-listen", &listen, "-method", m, "-ipsk", i, "-upsk", &users], p);
        let ob = outbound(&format!("{{name: t1, type: ss, server: 127.0.0.1, port: {p}, cipher: {m}, password: '{i}:{u}', udp: true}}"));
        eprintln!("== eih {m}");
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            check_tcp(&ob, echo, 1 << 20).await;
            check_udp(&ob, uecho).await;
        })
        .await
        .expect("timeout");
    }
}
