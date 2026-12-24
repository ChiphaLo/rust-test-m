//! REALITY / XTLS Vision / ShadowTLS / Restls / JLS (proxy-xtls) under the
//! vmess / vless / trojan outbounds, against mihomo's listeners.
//! Run: cargo test -p proxy-v2ray --test interop_xtls -- --ignored

mod common;
use common::*;

const TLS_IN: &str = ", certificate: {CERT}, private-key: {KEY}";

async fn run(inbound: &str, out: &str, udp: bool, multi: bool) {
    run_case(inbound, out, udp, multi).await
}
fn vless_in(flow: &str, extra: &str) -> String {
    format!("{{name: in, type: vless, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, uuid: {UUID}{flow}}}]{extra}}}")
}
fn vless_out(extra: &str) -> String {
    format!("{{name: node, type: vless, server: 127.0.0.1, port: {{SPORT}}, uuid: {UUID}, udp: true{extra}}}")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn vless_reality_vision() {
    let (rin, rout) = reality_pair();
    let vf = ", flow: xtls-rprx-vision";
    run(&vless_in(vf, &rin), &vless_out(&format!("{rout}{vf}")), true, true).await;
    // (mihomo's vless inbound refuses command UDP with a vision flow, so
    // packetaddr is checked without one)
    run(&vless_in("", &rin), &vless_out(&format!("{rout}, packet-encoding: packetaddr")), true, true).await;
    // REALITY without a flow, over tcp and grpc
    run(&vless_in("", &rin), &vless_out(&rout), true, true).await;
    run(&vless_in("", &format!("{rin}, grpc-service-name: g")), &vless_out(&format!("{rout}, network: grpc, grpc-opts: {{grpc-service-name: g}}")), true, true).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn vless_tls_vision() {
    let vf = ", flow: xtls-rprx-vision";
    let tout = ", tls: true, servername: example.com, skip-cert-verify: true";
    run(&vless_in(vf, TLS_IN), &vless_out(&format!("{tout}{vf}")), true, true).await;
    run(&vless_in(vf, TLS_IN), &vless_out(&format!("{tout}{vf}, client-fingerprint: chrome")), true, true).await;
    // vision needs a TLS connection right below it
    let (srv, port) = start_with_dest(&vless_in(vf, &format!(", ws-path: /ws{TLS_IN}")));
    let ob = outbound(&vless_out(&format!("{tout}{vf}, network: ws, ws-opts: {{path: /ws}}")).replace("{SPORT}", &port.to_string()));
    let e = ob.dial_tcp(&proxy_core::Address::parse("127.0.0.1:1").unwrap()).await.err().expect("vision over ws must fail");
    assert!(e.to_string().contains("failed to use vision"), "{e}");
    drop(srv);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn trojan_reality() {
    let (rin, rout) = reality_pair();
    let tin = format!("{{name: in, type: trojan, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, password: pw}}]{rin}}}");
    let rout = rout.replace(", tls: true, servername: example.com", ", sni: example.com");
    run(&tin, &format!("{{name: node, type: trojan, server: 127.0.0.1, port: {{SPORT}}, password: pw, udp: true{rout}}}"), true, true).await;
    let tin = format!("{{name: in, type: trojan, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, password: pw}}], grpc-service-name: g{rin}}}");
    run(&tin, &format!("{{name: node, type: trojan, server: 127.0.0.1, port: {{SPORT}}, password: pw, udp: true, network: grpc, grpc-opts: {{grpc-service-name: g}}{rout}}}"), true, true).await;
}

fn vmess_in(extra: &str) -> String {
    format!("{{name: in, type: vmess, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, uuid: {UUID}, alterId: 0}}]{extra}}}")
}
fn vmess_out(extra: &str) -> String {
    format!("{{name: node, type: vmess, server: 127.0.0.1, port: {{SPORT}}, uuid: {UUID}, alterId: 0, cipher: auto, udp: true{extra}}}")
}

const ST_IN: &str = ", shadow-tls: {enable: true, version: 3, users: [{name: su, password: stpw}], handshake: {dest: '{DEST}'}}";

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn shadowtls_modes() {
    for v in [2, 3] {
        let st_in = if v == 3 { ST_IN.to_string() } else { ", shadow-tls: {enable: true, version: 2, password: stpw, handshake: {dest: '{DEST}'}}".to_string() };
        let st_out = format!(", servername: example.com, skip-cert-verify: true, shadow-tls-opts: {{password: stpw, version: {v}}}");
        run(&vmess_in(&st_in), &vmess_out(&format!(", tls: true{st_out}")), true, false).await;
        run(&vmess_in(&st_in), &vmess_out(&format!(", tls: true, client-fingerprint: chrome{st_out}")), true, false).await;
        let tin = format!("{{name: in, type: trojan, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, password: pw}}]{st_in}}}");
        let tout = st_out.replace("servername", "sni");
        run(&tin, &format!("{{name: node, type: trojan, server: 127.0.0.1, port: {{SPORT}}, password: pw, udp: true{tout}}}"), true, true).await;
        run(&vless_in("", &st_in), &vless_out(&format!(", tls: true{st_out}")), true, true).await;
    }
    // ws over shadow-tls
    run(&vmess_in(&format!("{ST_IN}, ws-path: /ws")), &vmess_out(", tls: true, network: ws, ws-opts: {path: /ws}, servername: example.com, skip-cert-verify: true, shadow-tls-opts: {password: stpw, version: 3}"), true, false).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn restls_jls_modes() {
    let rin = ", res-tls: {enable: true, dest: '{DEST}', password: rpw}";
    let rout = ", tls: true, servername: example.com, client-fingerprint: chrome, skip-cert-verify: true, restls-opts: {password: rpw, version-hint: tls13}";
    run(&vmess_in(rin), &vmess_out(rout), true, false).await;
    let jin = ", jls-config: {enable: true, users: [{username: ju, password: jp}], sni: example.com, dest: '{DEST}'}";
    let jout = ", tls: true, servername: example.com, client-fingerprint: chrome, jls-opts: {username: ju, password: jp}";
    run(&vmess_in(jin), &vmess_out(jout), true, false).await;
    run(&vless_in("", jin), &vless_out(jout), true, true).await;
}

#[test]
fn security_parse_errors() {
    let e = try_outbound("{name: x1, type: vmess, server: a, port: 1, uuid: x, alterId: 0, cipher: auto, reality-opts: {public-key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'}}").err().unwrap();
    assert_eq!(e, "REALITY requires TLS");
    let e = try_outbound("{name: x1, type: vless, server: a, port: 1, uuid: x, tls: true, shadow-tls-opts: {password: p, version: 3}, jls-opts: {username: a, password: b}}").err().unwrap();
    assert_eq!(e, "security modes are mutually exclusive: ShadowTLS, JLS");
    let e = try_outbound("{name: x1, type: vless, server: a, port: 1, uuid: x, flow: xtls-rprx-visionXX}").map(|_| ()).err();
    assert!(e.is_none(), "{e:?}");
    let e = try_outbound("{name: x1, type: vless, server: a, port: 1, uuid: x, flow: xtls-rprx-direct-xx}").err().unwrap();
    assert_eq!(e, "unsupported xtls flow type: xtls-rprx-direct");
}
