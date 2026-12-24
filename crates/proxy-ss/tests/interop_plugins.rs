//! v2ray-plugin (real shadowsocks/v2ray-plugin server) and gost-plugin
//! (gorilla/websocket + xtaci/smux reference server), in front of mihomo's
//! shadowsocks listener. Build the servers with tests/gostwsserver/build.sh.
//! Run: cargo test -p proxy-ss --test interop_plugins -- --ignored --nocapture

mod common;
use common::*;

fn ss_server() -> (Server, u16) {
    let p = free_port();
    let srv = Server::start(&format!(
        "listeners:\n  - {{name: in1, type: shadowsocks, listen: 127.0.0.1, port: {p}, cipher: aes-128-gcm, password: pw}}\n"
    ));
    (srv, p)
}

async fn run(port: u16, plugin: &str, opts: &str) {
    let echo = tcp_echo().await;
    let ob = outbound(&format!(
        "{{name: t1, type: ss, server: 127.0.0.1, port: {port}, cipher: aes-128-gcm, password: pw, plugin: {plugin}, plugin-opts: {{{opts}}}}}"
    ));
    eprintln!("== {plugin} {opts}");
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        check_tcp(&ob, echo, 2 << 20).await;
        for _ in 0..3 {
            check_tcp(&ob, echo, 0).await;
        }
    })
    .await
    .expect("timeout");
}

fn v2ray_plugin(ss: u16, mux: bool, tls: bool) -> (Proc, u16) {
    let w = free_port();
    let (c, k) = cert();
    let (ws, ss) = (w.to_string(), ss.to_string());
    let mut args = vec!["-server", "-localAddr", "127.0.0.1", "-localPort", &ws, "-remoteAddr", "127.0.0.1", "-remotePort", &ss, "-host", "example.com", "-path", "/ws", "-loglevel", "none"];
    if !mux {
        args.extend(["-mux", "0"]);
    }
    if tls {
        args.extend(["-tls", "-cert", &c, "-key", &k]);
    }
    (spawn("/home/claude/bin/v2ray-plugin", &args, w), w)
}

#[tokio::test]
#[ignore]
async fn v2ray_plugin_ws() {
    let (_srv, ss) = ss_server();
    let (_p, w) = v2ray_plugin(ss, true, false);
    run(w, "v2ray-plugin", "mode: websocket, host: example.com, path: /ws").await;
    let (_p2, w2) = v2ray_plugin(ss, false, false);
    run(w2, "v2ray-plugin", "mode: websocket, host: example.com, path: /ws, mux: false").await;
}

#[tokio::test]
#[ignore]
async fn v2ray_plugin_tls() {
    let (_srv, ss) = ss_server();
    let (_p, w) = v2ray_plugin(ss, true, true);
    run(w, "v2ray-plugin", "mode: websocket, host: example.com, path: /ws, tls: true, skip-cert-verify: true").await;
    run(w, "v2ray-plugin", "mode: websocket, host: example.com, path: /ws, tls: true, skip-cert-verify: true, headers: {X-Test: a}").await;
}

fn gost_server(ss: u16, mux: bool, tls: bool) -> (Proc, u16) {
    let w = free_port();
    let (c, k) = cert();
    let listen = format!("127.0.0.1:{w}");
    let fwd = format!("127.0.0.1:{ss}");
    let kp = format!("{c},{k}");
    let mut args = vec!["-listen", listen.as_str(), "-forward", fwd.as_str(), "-path", "/ws"];
    if mux {
        args.push("-mux");
    }
    if tls {
        args.extend(["-tls", kp.as_str()]);
    }
    (spawn("/home/claude/bin/gostwsserver", &args, w), w)
}

#[tokio::test]
#[ignore]
async fn gost_plugin() {
    let (_srv, ss) = ss_server();
    let (_p, w) = gost_server(ss, true, false);
    run(w, "gost-plugin", "mode: websocket, host: example.com, path: /ws").await;
    let (_p2, w2) = gost_server(ss, false, false);
    run(w2, "gost-plugin", "mode: websocket, host: example.com, path: /ws, mux: false").await;
    let (_p3, w3) = gost_server(ss, true, true);
    run(w3, "gost-plugin", "mode: websocket, host: example.com, path: /ws, tls: true, skip-cert-verify: true").await;
}

#[test]
fn plugin_parse_errors() {
    let base = "{name: t1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: pw";
    let e = try_outbound(&format!("{base}, plugin: v2ray-plugin, plugin-opts: {{host: a}}}}")).err().unwrap();
    assert_eq!(e, "ss 1.2.3.4:8388 initialize v2ray-plugin error: '' has unset fields: mode");
    let e = try_outbound(&format!("{base}, plugin: v2ray-plugin}}")).err().unwrap();
    assert_eq!(e, "ss 1.2.3.4:8388 obfs mode error: ");
    let e = try_outbound(&format!("{base}, plugin: obfs, plugin-opts: {{mode: x}}}}")).err().unwrap();
    assert_eq!(e, "ss 1.2.3.4:8388 obfs mode error: x");
    let e = try_outbound(&format!("{base}, plugin: gost-plugin, plugin-opts: {{mode: grpc}}}}")).err().unwrap();
    assert_eq!(e, "ss 1.2.3.4:8388 obfs mode error: grpc");
    let e = try_outbound(&format!("{base}, udp-over-tcp-version: 3}}")).err().unwrap();
    assert_eq!(e, "ss 1.2.3.4:8388 unknown udp over tcp protocol version: 3");
    let e = try_outbound(&format!("{base}, plugin: shadow-tls, plugin-opts: {{password: x}}}}")).err().unwrap();
    assert_eq!(e, "ss 1.2.3.4:8388 initialize shadow-tls-plugin error: '' has unset fields: host");
    let e = try_outbound("{name: t1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: ''}").err().unwrap();
    assert_eq!(e, "ss 1.2.3.4:8388 cipher: aes-128-gcm initialize error: missing password");
    // an unknown plugin name is ignored by mihomo
    assert!(try_outbound(&format!("{base}, plugin: foo}}")).is_ok());
    // tls build errors (bad fingerprint) surface at dial time, not parse time
    assert!(try_outbound(&format!("{base}, plugin: v2ray-plugin, plugin-opts: {{mode: websocket, tls: true, fingerprint: zz}}}}")).is_ok());
}
