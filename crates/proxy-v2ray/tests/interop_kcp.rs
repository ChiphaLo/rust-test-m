//! VMess over mKCP (seed / headers / TLS) against mihomo's vmess listener.
//! Run: cargo test -p proxy-v2ray --test interop_kcp -- --ignored

mod common;
use common::*;

async fn case(cfg: &str, out: &str) {
    eprintln!("kcp case {out}");
    let inb = format!("{{name: in, type: vmess, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, uuid: {UUID}, alterId: 0}}], mkcp-config: {{enable: true{cfg}}}}}");
    let (srv, port) = Server::listener(&inb);
    let ob = outbound(&format!("{{name: node, type: vmess, server: 127.0.0.1, port: {port}, uuid: {UUID}, alterId: 0, cipher: auto, udp: true, network: mkcp{out}}}"));
    for size in [1usize, 1000, 70_000, 2 * 1024 * 1024] {
        check_tcp(&ob, size).await;
    }
    check_udp(&ob, false).await;
    drop(srv);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn vmess_mkcp() {
    case("", "").await;
    case(", seed: kcpseed", ", mkcp-opts: {seed: kcpseed}").await;
    for h in ["srtp", "utp", "wechat-video", "dtls", "wireguard"] {
        case(&format!(", header: {h}"), &format!(", mkcp-opts: {{header: {h}}}")).await;
    }
    case(", seed: s2, header: dtls, mtu: 1200, tti: 20, uplink-capacity: 50, downlink-capacity: 100, congestion: true", ", mkcp-opts: {seed: s2, header: dtls, mtu: 1200, tti: 20, uplink-capacity: 50, downlink-capacity: 100, congestion: true}").await;
}

#[test]
fn mkcp_parse_errors() {
    let e = try_outbound(&format!("{{name: x1, type: vmess, server: a, port: 1, uuid: {UUID}, alterId: 0, cipher: auto, tls: true, network: mkcp, shadow-tls-opts: {{password: p, version: 3}}}}")).err().unwrap();
    assert_eq!(e, "ShadowTLS only supports TCP transports");
}

const KCP: &str = "kcp: {mtu: 1350, tti: 15, uplink-capacity: 40, downlink-capacity: 2000, write-buffer: 67108864, read-buffer: 67108864}";

async fn mekya_case(tls_in: &str, out: &str) {
    eprintln!("mekya case {out}");
    let inb = format!(
        "{{name: in, type: vmess, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, uuid: {UUID}, alterId: 0}}]{tls_in}, mekya-config: {{enable: true, max-write-size: 10485760, max-write-duration-ms: 500, max-simultaneous-write-connection: 128, packet-writing-buffer: 65536, {KCP}}}}}"
    );
    let (srv, port) = Server::listener(&inb);
    let ob = outbound(&format!(
        "{{name: node, type: vmess, server: 127.0.0.1, port: {port}, uuid: {UUID}, alterId: 0, cipher: auto, udp: true, network: mekya{out}, mekya-opts: {{url: 'https://127.0.0.1:{port}/mekya', max-write-delay: 80, max-request-size: 96000, polling-interval-initial: 200, h2-pool-size: 8, {KCP}}}}}"
    ));
    for size in [1usize, 1000, 70_000, 1024 * 1024] {
        check_tcp(&ob, size).await;
    }
    check_udp(&ob, false).await;
    drop(srv);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn vmess_mekya() {
    mekya_case(", certificate: {CERT}, private-key: {KEY}", ", tls: true, servername: example.com, skip-cert-verify: true").await;
    mekya_case(", certificate: {CERT}, private-key: {KEY}", ", tls: true, servername: example.com, skip-cert-verify: true, alpn: [http/1.1]").await;
}
