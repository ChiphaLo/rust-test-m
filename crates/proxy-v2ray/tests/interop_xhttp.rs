//! VLESS over xhttp (stream-one / stream-up / packet-up, h2 / http1.1 /
//! h2c, XMUX, download-settings, placements) against mihomo's xhttp listener.
//! Run: cargo test -p proxy-v2ray --test interop_xhttp -- --ignored

mod common;
use common::*;

const TLS_IN: &str = ", certificate: {CERT}, private-key: {KEY}";
const TLS_OUT: &str = ", tls: true, servername: example.com, skip-cert-verify: true";

fn xin(cfg: &str, extra: &str) -> String {
    format!("{{name: in, type: vless, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, uuid: {UUID}}}], xhttp-config: {{path: /x{cfg}}}{extra}}}")
}
fn xout(opts: &str, extra: &str) -> String {
    format!("{{name: node, type: vless, server: 127.0.0.1, port: {{SPORT}}, uuid: {UUID}, udp: true, network: xhttp, xhttp-opts: {{path: /x{opts}}}{extra}}}")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn xhttp_modes_tls() {
    for mode in ["stream-one", "stream-up", "packet-up"] {
        run_case(&xin("", TLS_IN), &xout(&format!(", mode: {mode}"), TLS_OUT), true, true).await;
    }
    // auto without REALITY = packet-up
    run_case(&xin("", TLS_IN), &xout("", TLS_OUT), true, true).await;
    // HTTP/1.1
    for mode in ["stream-one", "packet-up", "stream-up"] {
        run_case(&xin("", TLS_IN), &xout(&format!(", mode: {mode}"), &format!("{TLS_OUT}, alpn: [http/1.1]")), false, false).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn xhttp_h2c_and_options() {
    // h2c (no TLS)
    run_case(&xin("", ", allow-insecure: true"), &xout(", mode: stream-one", ""), true, true).await;
    run_case(&xin("", ", allow-insecure: true"), &xout(", mode: packet-up", ""), true, true).await;
    // XMUX reuse
    run_case(&xin("", TLS_IN), &xout(", mode: packet-up, reuse-settings: {max-connections: '2', h-max-request-times: '50-60'}", TLS_OUT), true, true).await;
    run_case(&xin("", TLS_IN), &xout(", mode: stream-up, reuse-settings: {max-concurrency: '4'}", TLS_OUT), true, true).await;
    // placements
    let p = ", session-placement: query, seq-placement: header, uplink-data-placement: header, uplink-data-key: X-Data, sc-max-each-post-bytes: 16384, sc-min-posts-interval-ms: 1";
    run_case(&xin(p, TLS_IN), &xout(&format!(", mode: packet-up{p}"), TLS_OUT), false, false).await;
    let p = ", session-placement: cookie, seq-placement: cookie, uplink-data-placement: cookie, uplink-data-key: xd, sc-max-each-post-bytes: 16384, sc-min-posts-interval-ms: 1";
    run_case(&xin(p, TLS_IN), &xout(&format!(", mode: packet-up{p}, uplink-chunk-size: '1000-2000'"), TLS_OUT), false, false).await;
    let p = ", x-padding-obfs-mode: true, x-padding-key: pad, x-padding-header: X-Pad, x-padding-placement: header, x-padding-method: tokenish";
    run_case(&xin(p, TLS_IN), &xout(&format!(", mode: stream-up{p}"), TLS_OUT), false, false).await;
    run_case(&xin(", uplink-http-method: PUT", TLS_IN), &xout(", mode: packet-up, uplink-http-method: PUT, session-table: Base62, session-length: '20'", TLS_OUT), false, false).await;
    // download-settings: download over a second (h2c) dial of the same server
    run_case(
        &xin("", TLS_IN),
        &xout(", mode: stream-up, download-settings: {path: /x, server: 127.0.0.1}", TLS_OUT),
        true,
        true,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn xhttp_reality() {
    let (rin, rout) = reality_pair();
    // auto with REALITY = stream-one
    run_case(&xin("", &rin), &xout("", &rout), true, true).await;
    run_case(&xin("", &rin), &xout(", mode: packet-up", &rout), true, true).await;
}

#[test]
fn xhttp_parse_errors() {
    let e = try_outbound("{name: x1, type: vless, server: a, port: 1, uuid: u, network: xhttp, xhttp-opts: {mode: stream-one, download-settings: {}}}").err().unwrap();
    assert_eq!(e, r#"xhttp mode "stream-one" cannot be used with download-settings"#);
    let e = try_outbound("{name: x1, type: vless, server: a, port: 1, uuid: u, network: xhttp, xhttp-opts: {mode: foo}}").err().unwrap();
    assert_eq!(e, "xhttp mode foo is not implemented yet");
    let e = try_outbound("{name: x1, type: x365, server: a, port: 1, uuid: u, xhttp-opts: {mode: packet-up}}").err().unwrap();
    assert_eq!(e, "x365 only supports xhttp mode stream-one, not packet-up");
    let ob = try_outbound("{name: x1, type: x365, server: a, port: 1, uuid: u}").unwrap();
    assert_eq!(ob.info().kind, "X365");
    assert!(!ob.info().udp);
}
