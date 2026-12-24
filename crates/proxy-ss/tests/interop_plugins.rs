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

/// `mihomo generate ech-keypair <public>`: (config base64, key file).
fn ech_keypair(public: &str) -> (String, String) {
    let out = std::process::Command::new(mihomo()).args(["generate", "ech-keypair", public]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let config = text.lines().find_map(|l| l.strip_prefix("Config: ")).unwrap().trim().to_string();
    let a = text.find("-----BEGIN ECH KEYS-----").unwrap();
    let b = text.find("-----END ECH KEYS-----").unwrap() + "-----END ECH KEYS-----".len();
    let path = format!("/tmp/ech-key-{}-{}.pem", std::process::id(), free_port());
    std::fs::write(&path, format!("{}\n", &text[a..b])).unwrap();
    (config, path)
}

/// A relay to `port` keeping the first client bytes of every connection.
async fn sniff(port: u16) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let s2 = seen.clone();
    tokio::spawn(async move {
        while let Ok((c, _)) = l.accept().await {
            let seen = s2.clone();
            tokio::spawn(async move {
                let s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let (mut cr, mut cw) = c.into_split();
                let (mut sr, mut sw) = s.into_split();
                let up = async move {
                    let mut buf = vec![0u8; 16384];
                    while let Ok(n @ 1..) = cr.read(&mut buf).await {
                        {
                            let mut v = seen.lock().unwrap();
                            if v.len() < 1 << 16 {
                                v.extend_from_slice(&buf[..n]);
                            }
                        }
                        if sw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = sw.shutdown().await;
                };
                let down = async move {
                    let _ = tokio::io::copy(&mut sr, &mut cw).await;
                };
                tokio::join!(up, down);
            });
        }
    });
    (p, seen)
}

fn has(hay: &[u8], n: &str) -> bool {
    hay.windows(n.len()).any(|w| w == n.as_bytes())
}

/// ECH for both websocket plugins, against a Go crypto/tls server holding
/// the ECH keys: `example.com` (the inner SNI, from `host`) must not be on
/// the wire, the public name must.
#[tokio::test]
#[ignore]
async fn ws_plugins_ech() {
    let (_srv, ss) = ss_server();
    let (cfg, key) = ech_keypair("ech-public.test");
    for mux in [true, false] {
        let w = free_port();
        let (c, k) = cert();
        let (listen, fwd, kp) = (format!("127.0.0.1:{w}"), format!("127.0.0.1:{ss}"), format!("{c},{k}"));
        let mut args = vec!["-listen", listen.as_str(), "-forward", fwd.as_str(), "-path", "/ws", "-tls", kp.as_str(), "-ech", key.as_str()];
        if mux {
            args.push("-mux");
        }
        let _p = spawn("/home/claude/bin/gostwsserver", &args, w);
        let plugins: &[&str] = if mux { &["gost-plugin"] } else { &["gost-plugin", "v2ray-plugin"] };
        for plugin in plugins {
            for ech in [false, true] {
                let (relay, seen) = sniff(w).await;
                let e = if ech { format!(", ech-opts: {{enable: true, config: {cfg}}}") } else { String::new() };
                let m = if mux { "" } else { ", mux: false" };
                run(relay, plugin, &format!("mode: websocket, host: example.com, path: /ws, tls: true, skip-cert-verify: true{m}{e}")).await;
                let v = seen.lock().unwrap().clone();
                assert_eq!(has(&v, "example.com"), !ech, "{plugin} ech={ech}: inner name on the wire");
                assert_eq!(has(&v, "ech-public.test"), ech, "{plugin} ech={ech}: public name");
            }
        }
    }
    let _ = std::fs::remove_file(&key);
    let base = "{name: s, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: pw";
    let e = try_outbound(&format!("{base}, plugin: gost-plugin, plugin-opts: {{mode: websocket, tls: true, ech-opts: {{enable: true, config: '%'}}}}}}")).err().unwrap();
    assert!(e.starts_with("ss 1.2.3.4:8388 initialize gost-plugin error: base64 decode ech config string failed:"), "{e}");
    // without tls the options are not parsed, as in NewShadowSocks
    assert!(try_outbound(&format!("{base}, plugin: gost-plugin, plugin-opts: {{mode: websocket, ech-opts: {{enable: true, config: '%'}}}}}}")).is_ok());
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
