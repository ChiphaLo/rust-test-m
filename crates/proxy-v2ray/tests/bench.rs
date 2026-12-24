//! Loopback throughput: Rust outbound vs the Go mihomo client (a second
//! mihomo with a mixed inbound chained to the same server).
//! Run: cargo test --release -p proxy-v2ray --test bench -- --ignored --nocapture --test-threads=1

mod common;
use common::*;

const TLS_IN: &str = ", certificate: {CERT}, private-key: {KEY}";
const TLS_OUT: &str = ", tls: true, servername: example.com, skip-cert-verify: true";

fn mb() -> u64 {
    std::env::var("BENCH_MB").ok().and_then(|v| v.parse().ok()).unwrap_or(256)
}

async fn bench(label: &str, listener: &str, proxy: &str) {
    if let Ok(only) = std::env::var("BENCH_ONLY") {
        if !label.contains(&only) {
            return;
        }
    }
    let (srv, port) = Server::listener(listener);
    let proxy = proxy.replace("{SPORT}", &port.to_string());
    let bulk = bulk_server().await;
    let bytes = mb() << 20;
    let ob = outbound(&proxy);
    // warm-up
    download(&ob, bulk, 8 << 20).await;
    let mixed = free_port();
    let cli = Server::start(&format!("mixed-port: {mixed}\nproxies:\n  - {proxy}\nrules:\n  - MATCH,node\n"));
    go_download(mixed, bulk, 8 << 20).await;
    let mut r = (0f64, 0f64, 0f64, 0f64);
    let (mut rc, mut gc) = (0f64, 0f64);
    for _ in 0..2 {
        let c0 = self_cpu();
        r.0 = r.0.max(download(&ob, bulk, bytes).await);
        r.1 = r.1.max(upload(&ob, bulk, bytes).await);
        let c1 = self_cpu();
        let g0 = pid_cpu(cli.pid());
        r.2 = r.2.max(go_download(mixed, bulk, bytes).await);
        r.3 = r.3.max(go_upload(mixed, bulk, bytes).await);
        let c2 = self_cpu();
        let g1 = pid_cpu(cli.pid());
        rc += c1 - c0;
        gc += (g1 - g0) + (c2 - c1);
    }
    let gb = (bytes * 4) as f64 / (1u64 << 30) as f64;
    println!(
        "BENCH {label:<26} rust down {:>5.0} up {:>5.0} MB/s cpu {:>4.2} s/GB | mihomo down {:>5.0} up {:>5.0} MB/s cpu {:>4.2} s/GB",
        r.0, r.1, rc / gb, r.2, r.3, gc / gb
    );
    drop(cli);
    drop(srv);
}

fn vmess_in(extra: &str) -> String {
    format!("{{name: in, type: vmess, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, uuid: {UUID}, alterId: 0}}]{extra}}}")
}
fn vmess_out(extra: &str) -> String {
    format!("{{name: node, type: vmess, server: 127.0.0.1, port: {{SPORT}}, uuid: {UUID}, alterId: 0{extra}}}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn bench_all() {
    bench("vmess tcp aes-128-gcm", &vmess_in(""), &vmess_out(", cipher: aes-128-gcm")).await;
    bench("vmess tcp chacha20", &vmess_in(""), &vmess_out(", cipher: chacha20-poly1305")).await;
    bench("vmess ws+tls", &vmess_in(&format!(", ws-path: /ws{TLS_IN}")), &vmess_out(&format!(", cipher: auto, network: ws, ws-opts: {{path: /ws}}{TLS_OUT}"))).await;
    bench("vmess grpc+tls", &vmess_in(&format!(", grpc-service-name: g{TLS_IN}")), &vmess_out(&format!(", cipher: auto, network: grpc, grpc-opts: {{grpc-service-name: g}}{TLS_OUT}"))).await;
    let vin = format!("{{name: in, type: vless, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, uuid: {UUID}}}]{TLS_IN}}}");
    bench("vless tls", &vin, &format!("{{name: node, type: vless, server: 127.0.0.1, port: {{SPORT}}, uuid: {UUID}{TLS_OUT}}}")).await;
    let vgin = format!("{{name: in, type: vless, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, uuid: {UUID}}}], grpc-service-name: g{TLS_IN}}}");
    bench("vless grpc+tls", &vgin, &format!("{{name: node, type: vless, server: 127.0.0.1, port: {{SPORT}}, uuid: {UUID}, network: grpc, grpc-opts: {{grpc-service-name: g}}{TLS_OUT}}}")).await;
    let tin = format!("{{name: in, type: trojan, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, password: pw}}]{TLS_IN}}}");
    bench("trojan tls", &tin, "{name: node, type: trojan, server: 127.0.0.1, port: {SPORT}, password: pw, sni: example.com, skip-cert-verify: true}").await;
    if std::env::var("BENCH_XHTTP").is_ok() {
        let xin = format!("{{name: in, type: vless, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, uuid: {UUID}}}], xhttp-config: {{path: /x, mode: stream-one}}{TLS_IN}}}");
        bench("vless xhttp stream-one+tls", &xin, &format!("{{name: node, type: vless, server: 127.0.0.1, port: {{SPORT}}, uuid: {UUID}, network: xhttp, xhttp-opts: {{path: /x, mode: stream-one}}{TLS_OUT}}}")).await;
    }
}
