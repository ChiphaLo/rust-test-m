//! `ech-opts` for hysteria2 and tuic against mihomo listeners with
//! `ech-key`. The QUIC Initial is not plaintext, so ECH use is shown by the
//! server: the right config connects, a config for another key is rejected.
//! Run: cargo test -p proxy-quic --test interop_ech -- --ignored

mod common;
use common::*;

const UUID: &str = "2b0c2e3a-8c4e-4c1d-9d3e-111111111111";

fn ech_keypair(public: &str) -> (String, String) {
    let out = std::process::Command::new(mihomo()).args(["generate", "ech-keypair", public]).output().expect("mihomo generate");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let config = text.lines().find_map(|l| l.strip_prefix("Config: ")).expect("config line").trim().to_string();
    let a = text.find("-----BEGIN ECH KEYS-----").unwrap();
    let b = text.find("-----END ECH KEYS-----").unwrap() + "-----END ECH KEYS-----".len();
    let path = format!("/tmp/ech-key-{}-{}.pem", std::process::id(), free_port());
    std::fs::write(&path, format!("{}\n", &text[a..b])).unwrap();
    (config, path)
}

async fn case(listener: &str, node: &str, good: &str, bad: &str) {
    let port = free_udp_port();
    let s = Server::start(&format!("listeners:\n  - {}\n", listener.replace("{PORT}", &port.to_string())), None);
    let echo = tcp_echo().await;
    let ob = outbound(&node.replace("{PORT}", &port.to_string()).replace("{ECH}", good));
    check_tcp(&ob, echo, 300_000).await;
    let ob = outbound(&node.replace("{PORT}", &port.to_string()).replace("{ECH}", bad));
    let r = tokio::time::timeout(std::time::Duration::from_secs(15), ob.dial_tcp(&local(echo))).await.expect("timeout");
    let e = match r {
        Err(e) => e.to_string(),
        Ok(mut st) => {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let w = st.write_all(b"ping").await;
            let mut b = [0u8; 4];
            let rd = st.read_exact(&mut b).await;
            w.err().or(rd.err()).expect("a config for another key must not connect").to_string()
        }
    };
    eprintln!("rejected: {e}");
    assert!(e.to_lowercase().contains("ech"), "{e}");
    drop(s);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn ech_hysteria2_tuic() {
    let (c, k) = cert();
    let (good, key) = ech_keypair("ech-public.test");
    let (bad, key2) = ech_keypair("ech-public.test");
    let _ = std::fs::remove_file(&key2);
    let good = format!(", ech-opts: {{enable: true, config: {good}}}");
    let bad = format!(", ech-opts: {{enable: true, config: {bad}}}");
    case(
        &format!("{{name: in, type: hysteria2, listen: 127.0.0.1, port: {{PORT}}, users: {{u: hy2-pass}}, certificate: {c}, private-key: {k}, alpn: [h3], ech-key: {key}}}"),
        "{name: p, type: hysteria2, server: 127.0.0.1, port: {PORT}, password: hy2-pass, sni: example.com, skip-cert-verify: true, alpn: [h3]{ECH}}",
        &good,
        &bad,
    )
    .await;
    case(
        &format!("{{name: in, type: tuic, listen: 127.0.0.1, port: {{PORT}}, users: {{'{UUID}': tuic-pass}}, certificate: {c}, private-key: {k}, alpn: [h3], ech-key: {key}}}"),
        &format!("{{name: p, type: tuic, server: 127.0.0.1, port: {{PORT}}, uuid: {UUID}, password: tuic-pass, sni: example.com, skip-cert-verify: true, alpn: [h3]{{ECH}}}}"),
        &good,
        &bad,
    )
    .await;
    let _ = std::fs::remove_file(&key);
}
