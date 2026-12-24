//! VMess against mihomo's vmess listener (sing-vmess service).
//! Run: cargo test -p proxy-v2ray --test interop_vmess -- --ignored

mod common;
use common::*;

fn vin(extra: &str) -> String {
    format!("{{name: in, type: vmess, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, uuid: {UUID}, alterId: 0}}]{extra}}}")
}

fn vout(port: u16, extra: &str) -> String {
    format!("{{name: node, type: vmess, server: 127.0.0.1, port: {port}, uuid: {UUID}, alterId: 0, udp: true{extra}}}")
}

const TLS_IN: &str = ", certificate: {CERT}, private-key: {KEY}";
const TLS_OUT: &str = ", tls: true, servername: example.com, skip-cert-verify: true";

async fn case(inb: &str, outx: &str, udp_multi: Option<bool>) {
    eprintln!("case {outx}");
    let (srv, port) = Server::listener(inb);
    let ob = outbound(&vout(port, outx));
    for size in [1usize, 1000, 70_000, 2 * 1024 * 1024] {
        check_tcp(&ob, size).await;
    }
    if let Some(m) = udp_multi {
        check_udp(&ob, m).await;
    }
    drop(srv);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn vmess_ciphers() {
    for c in ["auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero", "aes-128-cfb"] {
        eprintln!("cipher {c}");
        case(&vin(""), &format!(", cipher: {c}"), Some(false)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn vmess_padding_authlen() {
    for c in ["aes-128-gcm", "chacha20-poly1305"] {
        for extra in [", global-padding: true", ", authenticated-length: true", ", global-padding: true, authenticated-length: true"] {
            eprintln!("cipher {c} {extra}");
            case(&vin(""), &format!(", cipher: {c}{extra}"), Some(false)).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn vmess_legacy_alterid() {
    let inb = format!("{{name: in, type: vmess, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, uuid: {UUID}, alterId: 4}}]}}");
    for c in ["aes-128-gcm", "chacha20-poly1305", "none", "aes-128-cfb"] {
        eprintln!("legacy cipher {c}");
        let (srv, port) = Server::listener(&inb);
        let ob = outbound(&format!("{{name: node, type: vmess, server: 127.0.0.1, port: {port}, uuid: {UUID}, alterId: 4, cipher: {c}}}"));
        for size in [10usize, 300_000] {
            check_tcp(&ob, size).await;
        }
        check_udp(&ob, false).await;
        drop(srv);
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn vmess_udp_modes() {
    case(&vin(""), ", cipher: auto, packet-encoding: xudp", Some(true)).await;
    case(&vin(""), ", cipher: auto, xudp: true", Some(true)).await;
    case(&vin(""), ", cipher: auto, packet-encoding: packetaddr", Some(true)).await;
    case(&vin(""), ", cipher: none, packet-encoding: xudp", Some(true)).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn vmess_tls() {
    case(&vin(TLS_IN), &format!(", cipher: auto{TLS_OUT}"), Some(true).filter(|_| false)).await;
    case(&vin(TLS_IN), &format!(", cipher: auto{TLS_OUT}, alpn: [h2, http/1.1]"), Some(false)).await;
    // fingerprint pinning instead of skip-cert-verify
    case(
        &vin(TLS_IN),
        ", cipher: auto, tls: true, servername: example.com, fingerprint: c11f960c877693b8c49942af4e448489277aa72b0e140f683d6151a2d7c2a278",
        Some(false),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn vmess_ws() {
    let ws_in = ", ws-path: /echo";
    case(&vin(ws_in), ", cipher: auto, network: ws, ws-opts: {path: /echo}", Some(false)).await;
    case(&vin(ws_in), ", cipher: auto, network: ws, ws-opts: {path: /echo, headers: {Host: example.com}}", Some(true).filter(|_| false)).await;
    case(&vin(ws_in), ", cipher: auto, network: ws, ws-opts: {path: /echo, max-early-data: 2048, early-data-header-name: Sec-WebSocket-Protocol}", Some(false)).await;
    case(&vin(ws_in), ", cipher: auto, network: ws, ws-opts: {path: '/echo?ed=2048'}", Some(false)).await;
    case(&vin(ws_in), ", cipher: auto, network: ws, ws-opts: {path: /echo, v2ray-http-upgrade: true}", Some(false)).await;
    case(&vin(ws_in), ", cipher: auto, network: ws, ws-opts: {path: /echo, v2ray-http-upgrade: true, v2ray-http-upgrade-fast-open: true}", Some(false)).await;
    case(&vin(ws_in), ", cipher: auto, network: ws, ws-opts: {path: /echo, v2ray-http-upgrade: true, max-early-data: 1024, early-data-header-name: Sec-WebSocket-Protocol}", Some(false)).await;
    case(&vin(&format!("{ws_in}{TLS_IN}")), &format!(", cipher: auto, network: ws, ws-opts: {{path: /echo}}{TLS_OUT}"), Some(false)).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn vmess_grpc() {
    let g_in = format!(", grpc-service-name: echo{TLS_IN}");
    case(&vin(&g_in), &format!(", cipher: auto, network: grpc, grpc-opts: {{grpc-service-name: echo}}{TLS_OUT}"), Some(false)).await;
    case(&vin(&g_in), &format!(", cipher: auto, packet-encoding: xudp, network: grpc, grpc-opts: {{grpc-service-name: echo}}{TLS_OUT}"), Some(true)).await;
    case(&vin(&g_in), &format!(", cipher: aes-128-gcm, network: grpc, grpc-opts: {{grpc-service-name: echo, max-connections: 2, min-streams: 2}}{TLS_OUT}"), Some(false)).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn vmess_grpc_concurrent_streams() {
    let g_in = format!(", grpc-service-name: echo{TLS_IN}");
    let (srv, port) = Server::listener(&vin(&g_in));
    let ob = outbound(&vout(port, &format!(", cipher: auto, network: grpc, grpc-opts: {{grpc-service-name: echo}}{TLS_OUT}")));
    let mut hs = Vec::new();
    for i in 0..8 {
        let ob = ob.clone();
        hs.push(tokio::spawn(async move { check_tcp(&ob, 100_000 + i * 1000).await }));
    }
    for h in hs {
        h.await.unwrap();
    }
    drop(srv);
}
