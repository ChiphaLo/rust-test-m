//! VLESS and Trojan against mihomo's listeners.
//! Run: cargo test -p proxy-v2ray --test interop_vless_trojan -- --ignored

mod common;
use common::*;

const TLS_IN: &str = ", certificate: {CERT}, private-key: {KEY}";
const TLS_OUT: &str = ", tls: true, servername: example.com, skip-cert-verify: true";

fn vless_in(extra: &str) -> String {
    format!("{{name: in, type: vless, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, uuid: {UUID}}}]{extra}}}")
}

fn vless_out(port: u16, extra: &str) -> String {
    format!("{{name: node, type: vless, server: 127.0.0.1, port: {port}, uuid: {UUID}, udp: true{extra}}}")
}

async fn vcase(inb: &str, outx: &str, udp: bool) {
    eprintln!("vless case {outx}");
    let (srv, port) = Server::listener(inb);
    let ob = outbound(&vless_out(port, outx));
    for size in [1usize, 1000, 70_000, 2 * 1024 * 1024] {
        check_tcp(&ob, size).await;
    }
    if udp {
        check_udp(&ob, true).await;
    }
    drop(srv);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn vless_tcp_tls() {
    vcase(&vless_in(", allow-insecure: true"), "", true).await;
    vcase(&vless_in(", allow-insecure: true"), ", packet-encoding: packetaddr", true).await;
    vcase(&vless_in(TLS_IN), TLS_OUT, true).await;
    vcase(&vless_in(TLS_IN), &format!("{TLS_OUT}, packet-encoding: packet"), true).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn vless_ws_grpc() {
    vcase(&vless_in(", allow-insecure: true, ws-path: /echo"), ", network: ws, ws-opts: {path: /echo}", true).await;
    vcase(&vless_in(", allow-insecure: true, ws-path: /echo"), ", network: ws, ws-opts: {path: /echo, max-early-data: 2048, early-data-header-name: Sec-WebSocket-Protocol}", true).await;
    vcase(&vless_in(&format!(", ws-path: /echo{TLS_IN}")), &format!(", network: ws, ws-opts: {{path: /echo, v2ray-http-upgrade: true}}{TLS_OUT}"), true).await;
    vcase(&vless_in(&format!(", grpc-service-name: echo{TLS_IN}")), &format!(", network: grpc, grpc-opts: {{grpc-service-name: echo}}{TLS_OUT}"), true).await;
}

fn trojan_in(extra: &str) -> String {
    format!("{{name: in, type: trojan, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, password: secret}}]{TLS_IN}{extra}}}")
}

fn trojan_out(port: u16, extra: &str) -> String {
    format!("{{name: node, type: trojan, server: 127.0.0.1, port: {port}, password: secret, sni: example.com, skip-cert-verify: true, udp: true{extra}}}")
}

async fn tcase(inb: &str, outx: &str) {
    eprintln!("trojan case {outx}");
    let (srv, port) = Server::listener(inb);
    let ob = outbound(&trojan_out(port, outx));
    for size in [1usize, 1000, 70_000, 2 * 1024 * 1024] {
        check_tcp(&ob, size).await;
    }
    check_udp(&ob, true).await;
    drop(srv);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn trojan_all() {
    tcase(&trojan_in(""), "").await;
    tcase(&trojan_in(""), ", alpn: [http/1.1]").await;
    tcase(&trojan_in(", ws-path: /echo"), ", network: ws, ws-opts: {path: /echo}").await;
    tcase(&trojan_in(", ws-path: /echo"), ", network: ws, ws-opts: {path: /echo, max-early-data: 2048, early-data-header-name: Sec-WebSocket-Protocol}").await;
    tcase(&trojan_in(", grpc-service-name: echo"), ", network: grpc, grpc-opts: {grpc-service-name: echo}").await;
    // Note: the mihomo trojan listener with `ss-option` drops roughly 2% of
    // 2 MiB echo connections before reading the trojan key; mihomo's own
    // trojan client fails the same way against it, so an occasional
    // "early eof" here comes from the server side, not this client.
    for m in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
        tcase(
            &trojan_in(&format!(", ss-option: {{enabled: true, method: {m}, password: sspass}}")),
            &format!(", ss-opts: {{enabled: true, method: {m}, password: sspass}}"),
        )
        .await;
    }
}

