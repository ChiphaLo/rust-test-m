//! OpenVPN interop against the real OpenVPN 2.6 server (needs /dev/net/tun
//! and CAP_NET_ADMIN). The server binary is /home/claude/bin/openvpn or
//! OPENVPN; each test starts one on its own tunnel subnet. The targets are
//! TCP echo, UDP echo and DNS servers in this process on the wildcard
//! address, reached through the server's own tunnel address.
//!
//!   cargo test -p proxy-tunnel --test interop_openvpn -- --ignored --test-threads=1

use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use proxy_core::{Address, ArcOutbound, Opts};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn openvpn_bin() -> String {
    std::env::var("OPENVPN").unwrap_or_else(|_| "/home/claude/bin/openvpn".into())
}

fn data(f: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/data/openvpn/{f}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn data_path(f: &str) -> String {
    format!("{}/tests/data/openvpn/{f}", env!("CARGO_MANIFEST_DIR"))
}

fn free_port() -> u16 {
    let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let t = std::net::TcpListener::bind(("127.0.0.1", u.local_addr().unwrap().port()));
    match t {
        Ok(_) => u.local_addr().unwrap().port(),
        Err(_) => free_port(),
    }
}

// ----------------------------------------------------------------- targets

struct Targets {
    tcp: u16,
    udp: u16,
    dns: u16,
    sink: u16,
    source: u16,
    answer: Arc<parking_lot::Mutex<String>>,
}

fn has_ipv6() -> bool {
    socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).is_ok()
}

/// On the IPv6 wildcard with IPv4 mapped, or IPv4 only without IPv6.
fn dual_stack(ty: socket2::Type) -> socket2::Socket {
    let s = match socket2::Socket::new(socket2::Domain::IPV6, ty, None) {
        Ok(s) => {
            s.set_only_v6(false).unwrap();
            s.set_reuse_address(true).unwrap();
            s.bind(&"[::]:0".parse::<SocketAddr>().unwrap().into()).unwrap();
            s
        }
        Err(_) => {
            let s = socket2::Socket::new(socket2::Domain::IPV4, ty, None).unwrap();
            s.set_reuse_address(true).unwrap();
            s.bind(&"0.0.0.0:0".parse::<SocketAddr>().unwrap().into()).unwrap();
            s
        }
    };
    s.set_nonblocking(true).unwrap();
    s
}

fn tcp_listener() -> tokio::net::TcpListener {
    let s = dual_stack(socket2::Type::STREAM);
    s.listen(128).unwrap();
    tokio::net::TcpListener::from_std(s.into()).unwrap()
}

fn udp_socket() -> tokio::net::UdpSocket {
    tokio::net::UdpSocket::from_std(dual_stack(socket2::Type::DGRAM).into()).unwrap()
}

fn dns_answer(q: &[u8], ip: &str) -> Option<Vec<u8>> {
    if q.len() < 12 {
        return None;
    }
    let mut off = 12;
    while off < q.len() && q[off] != 0 {
        off += 1 + q[off] as usize;
    }
    if off + 5 > q.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([q[off + 1], q[off + 2]]);
    let mut r = q[..off + 5].to_vec();
    r[2] = 0x81;
    r[3] = 0x80;
    let a = qtype == 1 && !ip.is_empty();
    r[6] = 0;
    r[7] = a as u8;
    r[8..12].fill(0);
    if a {
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0x3c, 0, 4]);
        r.extend_from_slice(&ip.parse::<std::net::Ipv4Addr>().unwrap().octets());
    }
    Some(r)
}

impl Targets {
    async fn start() -> Targets {
        let tcp = tcp_listener();
        let tcp_port = tcp.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = tcp.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = c.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        // discard: answers the byte count at EOF
        let sink = tcp_listener();
        let sink_port = sink.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = sink.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 256 * 1024];
                    let mut n = 0u64;
                    loop {
                        match c.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(k) => n += k as u64,
                        }
                    }
                    let _ = c.write_all(&n.to_be_bytes()).await;
                });
            }
        });
        // source: reads a length and sends that many bytes
        let source = tcp_listener();
        let source_port = source.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = source.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 8];
                    if c.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    let mut left = u64::from_be_bytes(b) as usize;
                    let buf = vec![0x33u8; 128 * 1024];
                    while left > 0 {
                        let k = left.min(buf.len());
                        if c.write_all(&buf[..k]).await.is_err() {
                            return;
                        }
                        left -= k;
                    }
                });
            }
        });
        let udp = Arc::new(udp_socket());
        let udp_port = udp.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                let _ = udp.send_to(&buf[..n], from).await;
            }
        });
        let dns = Arc::new(udp_socket());
        let dns_port = dns.local_addr().unwrap().port();
        let answer = Arc::new(parking_lot::Mutex::new(String::new()));
        let a2 = answer.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, from)) = dns.recv_from(&mut buf).await {
                let ip = a2.lock().clone();
                if let Some(r) = dns_answer(&buf[..n], &ip) {
                    let _ = dns.send_to(&r, from).await;
                }
            }
        });
        Targets { tcp: tcp_port, udp: udp_port, dns: dns_port, sink: sink_port, source: source_port, answer }
    }
}

// ------------------------------------------------------------------ server

#[derive(Clone)]
struct ServerOptions {
    proto: &'static str,
    wrap: &'static str,
    data_ciphers: String,
    auth: &'static str,
    user_pass: bool,
    lzo: bool,
    ipv6: bool,
    extra: String,
    cert: &'static str,
}

impl Default for ServerOptions {
    fn default() -> Self {
        ServerOptions {
            proto: "udp",
            wrap: "",
            data_ciphers: "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305".into(),
            auth: "",
            user_pass: false,
            lzo: false,
            ipv6: false,
            extra: String::new(),
            cert: "server",
        }
    }
}

struct OvpnServer {
    child: Option<Child>,
    dir: PathBuf,
    port: u16,
    net: String,
    v6: String,
    o: ServerOptions,
}

impl OvpnServer {
    fn start(o: &ServerOptions) -> OvpnServer {
        let port = free_port();
        let r: u32 = rand::random();
        let net = format!("10.{}.{}", 64 + r % 128, (r >> 8) % 250 + 1);
        let v6 = format!("fd{}:{}", 10 + (r >> 16) % 89, 1000 + (r >> 4) % 8999);
        let dir = std::env::temp_dir().join(format!("proxy-tunnel-ovpn-{port}-{r}"));
        std::fs::create_dir_all(&dir).unwrap();
        let mut conf = format!(
            "dev tun\ntopology subnet\nlocal 127.0.0.1\nport {port}\nproto {}\nserver {net}.0 255.255.255.0\nca {}\ncert {}\nkey {}\n\
             dh none\nkeepalive 10 60\nduplicate-cn\nverb 4\ndata-ciphers {}\nsndbuf 4194304\nrcvbuf 4194304\n",
            if o.proto == "tcp" { "tcp-server" } else { "udp" },
            data_path("ca.crt"),
            data_path(&format!("{}.crt", o.cert)),
            data_path(&format!("{}.key", o.cert)),
            o.data_ciphers
        );
        if !o.auth.is_empty() {
            conf += &format!("auth {}\n", o.auth);
        }
        match o.wrap {
            "tls-auth" => conf += &format!("tls-auth {} 0\n", data_path("ta.key")),
            "tls-crypt" => conf += &format!("tls-crypt {}\n", data_path("ta.key")),
            "tls-crypt-v2" => conf += &format!("tls-crypt-v2 {}\n", data_path("v2-server.key")),
            _ => {}
        }
        if o.user_pass {
            let script = dir.join("check.sh");
            std::fs::write(&script, "#!/bin/sh\n{ read u; read p; } < \"$1\"\n[ \"$u\" = alice ] && [ \"$p\" = 'secret pass' ]\n").unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            conf += &format!("verify-client-cert none\nscript-security 2\nauth-user-pass-verify {} via-file\nusername-as-common-name\n", script.display());
        }
        if o.lzo {
            conf += "comp-lzo yes\nallow-compression yes\n";
        }
        if o.ipv6 {
            conf += &format!("server-ipv6 {v6}::/64\n");
        }
        conf += &o.extra;
        std::fs::write(dir.join("server.conf"), conf).unwrap();
        let log = std::fs::File::create(dir.join("log.txt")).unwrap();
        let child = Command::new(openvpn_bin())
            .arg("--config")
            .arg(dir.join("server.conf"))
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .expect("start openvpn");
        let mut s = OvpnServer { child: Some(child), dir, port, net, v6, o: o.clone() };
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(10) {
            if s.log().contains("Initialization Sequence Completed") {
                return s;
            }
            if let Ok(Some(_)) = s.child.as_mut().unwrap().try_wait() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("openvpn did not start:\n{}", s.log());
    }

    fn log(&self) -> String {
        let mut s = String::new();
        if let Ok(mut f) = std::fs::File::open(self.dir.join("log.txt")) {
            let _ = f.read_to_string(&mut s);
        }
        s
    }

    fn gateway(&self) -> String {
        format!("{}.1", self.net)
    }

    fn gateway6(&self) -> String {
        format!("{}::1", self.v6)
    }

    /// Client options for this server; `extra` adds or overrides keys.
    fn client(&self, extra: &str) -> String {
        let mut m: Vec<(String, String)> = vec![
            ("name".into(), "o".into()),
            ("type".into(), "openvpn".into()),
            ("server".into(), "127.0.0.1".into()),
            ("port".into(), self.port.to_string()),
            ("proto".into(), self.o.proto.into()),
            ("ca".into(), yaml_str(&data("ca.crt"))),
            ("udp".into(), "true".into()),
        ];
        if self.o.user_pass {
            m.push(("username".into(), "alice".into()));
            m.push(("password".into(), "'secret pass'".into()));
        } else {
            m.push(("cert".into(), yaml_str(&data("client.crt"))));
            m.push(("key".into(), yaml_str(&data("client.key"))));
        }
        if !self.o.auth.is_empty() {
            m.push(("auth".into(), self.o.auth.into()));
        }
        match self.o.wrap {
            "tls-auth" => {
                m.push(("tls-auth".into(), yaml_str(&data("ta.key"))));
                m.push(("key-direction".into(), "'1'".into()));
            }
            "tls-crypt" => m.push(("tls-crypt".into(), yaml_str(&data("ta.key")))),
            "tls-crypt-v2" => m.push(("tls-crypt-v2".into(), yaml_str(&data("v2-client.key")))),
            _ => {}
        }
        if self.o.lzo {
            m.push(("comp-lzo".into(), "'yes'".into()));
        }
        for kv in extra.split(";;").filter(|s| !s.trim().is_empty()) {
            let (k, v) = kv.split_once(':').unwrap();
            let (k, v) = (k.trim().to_string(), v.trim().to_string());
            m.retain(|(x, _)| *x != k);
            if !v.is_empty() {
                m.push((k, v));
            }
        }
        format!("{{{}}}", m.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join(", "))
    }
}

impl Drop for OvpnServer {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = Command::new("kill").arg(c.id().to_string()).status();
            for _ in 0..100 {
                if let Ok(Some(_)) = c.try_wait() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let _ = c.kill();
            let _ = c.wait();
        }
        if std::env::var("OVPN_KEEP").is_err() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

fn yaml_str(s: &str) -> String {
    format!("{:?}", s)
}

fn make(yaml: &str) -> ArcOutbound {
    let v = proxy_core::value::parse_yaml(yaml).unwrap();
    match proxy_tunnel::openvpn::parse(&Opts::new(&v)) {
        Ok(o) => o,
        Err(e) => panic!("parse: {e}"),
    }
}

fn pattern(size: usize, compressible: bool) -> Vec<u8> {
    if compressible {
        (0..size).map(|i| b"abcdabcdabcd0000"[i % 16]).collect()
    } else {
        (0..size).map(|i| ((i * 131 + 7 + i / 977) & 0xff) as u8).collect()
    }
}

async fn tcp_echo_p(ob: &ArcOutbound, host: &str, port: u16, size: usize, compressible: bool) {
    let s = tokio::time::timeout(Duration::from_secs(30), ob.dial_tcp(&Address::from_host_port(host, port))).await.expect("dial timeout").expect("dial");
    let (mut r, mut w) = tokio::io::split(s);
    let data = pattern(size, compressible);
    let d2 = data.clone();
    let writer = tokio::spawn(async move {
        for c in d2.chunks(16000) {
            w.write_all(c).await.unwrap();
        }
        w
    });
    let mut back = vec![0u8; size];
    tokio::time::timeout(Duration::from_secs(60), r.read_exact(&mut back)).await.expect("echo timeout").expect("echo read");
    let _ = writer.await.unwrap();
    assert!(back == data, "echoed data differs");
}

async fn tcp_echo(ob: &ArcOutbound, host: &str, port: u16, size: usize) {
    tcp_echo_p(ob, host, port, size, false).await
}

async fn udp_echo(ob: &ArcOutbound, host: &str, port: u16) {
    let dst = Address::from_host_port(host, port);
    let pc = tokio::time::timeout(Duration::from_secs(15), ob.dial_udp(&dst)).await.unwrap().expect("listen packet");
    for round in 0..3 {
        let mut msg = format!("ovpn-udp-{round}").into_bytes();
        msg.resize(800, b'u');
        let mut ok = false;
        for _ in 0..5 {
            pc.send_to(&msg, &dst).await.expect("send");
            let mut buf = vec![0u8; 65536];
            if let Ok(Ok((n, from))) = tokio::time::timeout(Duration::from_millis(1500), pc.recv_from(&mut buf)).await {
                assert_eq!(from.port(), port);
                if buf[..n] == msg[..] {
                    ok = true;
                    break;
                }
            }
        }
        assert!(ok, "no UDP echo in round {round}");
    }
}

async fn basic(o: &ServerOptions, extra: &str, size: usize) {
    let t = Targets::start().await;
    let srv = OvpnServer::start(o);
    let ob = make(&srv.client(extra));
    assert_eq!(ob.info().kind, "OpenVPN");
    tcp_echo(&ob, &srv.gateway(), t.tcp, size).await;
    udp_echo(&ob, &srv.gateway(), t.udp).await;
    // a second connection reuses the session
    tcp_echo(&ob, &srv.gateway(), t.tcp, 100_000).await;
}

macro_rules! ovpn_test {
    ($name:ident, $body:block) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        #[ignore]
        async fn $name() $body
    };
}

ovpn_test!(udp_with_client_certificate, { basic(&ServerOptions::default(), "", 2_000_000).await });

ovpn_test!(tcp, { basic(&ServerOptions { proto: "tcp", ..Default::default() }, "", 2_000_000).await });

ovpn_test!(tls_auth, {
    // the tls-auth HMAC follows --auth (SHA1 by default on the server,
    // SHA256 in mihomo): both sides name it
    basic(&ServerOptions { wrap: "tls-auth", auth: "SHA256", ..Default::default() }, "", 500_000).await;
    basic(&ServerOptions { wrap: "tls-auth", auth: "SHA512", proto: "tcp", ..Default::default() }, "", 300_000).await;
    basic(&ServerOptions { wrap: "tls-auth", auth: "SHA1", ..Default::default() }, "", 300_000).await;
});

ovpn_test!(tls_crypt, { basic(&ServerOptions { wrap: "tls-crypt", ..Default::default() }, "", 500_000).await });

ovpn_test!(tls_crypt_v2, {
    basic(&ServerOptions { wrap: "tls-crypt-v2", ..Default::default() }, "", 500_000).await;
    basic(&ServerOptions { wrap: "tls-crypt-v2", proto: "tcp", ..Default::default() }, "", 300_000).await;
});

ovpn_test!(username_password, { basic(&ServerOptions { user_pass: true, ..Default::default() }, "", 300_000).await });

ovpn_test!(wrong_password_is_rejected, {
    let srv = OvpnServer::start(&ServerOptions { user_pass: true, ..Default::default() });
    let ob = make(&srv.client("password: wrong"));
    let e = tokio::time::timeout(Duration::from_secs(20), ob.dial_tcp(&Address::from_host_port(&srv.gateway(), 7))).await.unwrap().err().expect("dial succeeded");
    assert!(e.to_string().contains("AUTH_FAILED"), "{e}");
});

ovpn_test!(chacha20_aes128_aes192, {
    for c in ["CHACHA20-POLY1305", "AES-128-GCM", "AES-192-GCM"] {
        basic(&ServerOptions { data_ciphers: c.into(), ..Default::default() }, &format!("cipher: {c}"), 300_000).await;
    }
});

ovpn_test!(data_cipher_negotiation, {
    let t = Targets::start().await;
    let srv = OvpnServer::start(&ServerOptions { data_ciphers: "AES-128-GCM:CHACHA20-POLY1305".into(), ..Default::default() });
    let ob = make(&srv.client("data-ciphers: [CHACHA20-POLY1305, AES-256-GCM]"));
    tcp_echo(&ob, &srv.gateway(), t.tcp, 300_000).await;
    assert!(srv.log().contains("CHACHA20-POLY1305"), "{}", srv.log());
});

ovpn_test!(cbc_with_hmac, {
    for auth in ["SHA1", "SHA256", "SHA512", "MD5"] {
        for c in ["AES-256-CBC", "AES-128-CBC"] {
            basic(&ServerOptions { data_ciphers: c.into(), auth, ..Default::default() }, &format!("cipher: {c}"), 300_000).await;
        }
    }
});

ovpn_test!(comp_lzo, {
    let t = Targets::start().await;
    let srv = OvpnServer::start(&ServerOptions { lzo: true, ..Default::default() });
    let ob = make(&srv.client(""));
    // compressible data makes the server send LZO-compressed packets
    tcp_echo_p(&ob, &srv.gateway(), t.tcp, 2_000_000, true).await;
    tcp_echo(&ob, &srv.gateway(), t.tcp, 500_000).await;
    udp_echo(&ob, &srv.gateway(), t.udp).await;
});

ovpn_test!(ipv6_inside_the_tunnel, {
    if !has_ipv6() {
        eprintln!("no IPv6 in this kernel: skipped");
        return;
    }
    let t = Targets::start().await;
    let srv = OvpnServer::start(&ServerOptions { ipv6: true, ..Default::default() });
    let ob = make(&srv.client(""));
    tcp_echo(&ob, &srv.gateway6(), t.tcp, 1_000_000).await;
    udp_echo(&ob, &srv.gateway6(), t.udp).await;
    tcp_echo(&ob, &srv.gateway(), t.tcp, 100_000).await;
});

ovpn_test!(server_renegotiation, {
    // over UDP the server renegotiates every second, so the key ids (1 to
    // 7) wrap around while older keys are still retiring
    for (proto, secs) in [("udp", 1u64), ("tcp", 3)] {
        let t = Targets::start().await;
        let srv = OvpnServer::start(&ServerOptions { proto, extra: format!("reneg-sec {secs}\n"), ..Default::default() });
        let ob = make(&srv.client(""));
        let end = Instant::now() + Duration::from_secs(if secs == 1 { 12 } else { 7 });
        let mut rounds = 0;
        while Instant::now() < end {
            tcp_echo(&ob, &srv.gateway(), t.tcp, 200_000).await;
            rounds += 1;
        }
        udp_echo(&ob, &srv.gateway(), t.udp).await;
        assert!(rounds > 3);
        let log = srv.log();
        assert!(log.matches("TLS: soft reset").count() >= 2, "the server never renegotiated:\n{log}");
    }
});

ovpn_test!(keepalive_pings, {
    let t = Targets::start().await;
    let srv = OvpnServer::start(&ServerOptions { extra: "keepalive 1 3\n".into(), ..Default::default() });
    // mihomo pings only with its own `ping` option (not the pushed one)
    let ob = make(&srv.client("ping: 1"));
    tcp_echo(&ob, &srv.gateway(), t.tcp, 10_000).await;
    // the server drops a client that is silent for 6 seconds
    tokio::time::sleep(Duration::from_secs(8)).await;
    tcp_echo(&ob, &srv.gateway(), t.tcp, 10_000).await;
    assert!(!srv.log().contains("Inactivity timeout"));
});

ovpn_test!(ping_restart_ends_a_silent_session, {
    let t = Targets::start().await;
    // the server sends nothing for 30 s when idle
    let srv = OvpnServer::start(&ServerOptions { extra: "keepalive 30 120\n".into(), ..Default::default() });
    let ob = make(&srv.client("ping-restart: 2"));
    tcp_echo(&ob, &srv.gateway(), t.tcp, 10_000).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    // the old session ended; the next dial makes a new one
    tcp_echo(&ob, &srv.gateway(), t.tcp, 10_000).await;
    assert!(srv.log().matches("Peer Connection Initiated").count() >= 2, "{}", srv.log());
});

ovpn_test!(remote_dns_through_the_tunnel, {
    let t = Targets::start().await;
    let srv = OvpnServer::start(&ServerOptions::default());
    *t.answer.lock() = srv.gateway();
    let ob = make(&srv.client(&format!("remote-dns-resolve: true;; dns: ['{}:{}']", srv.gateway(), t.dns)));
    tcp_echo(&ob, "echo.test", t.tcp, 50_000).await;
    udp_echo(&ob, "echo.test", t.udp).await;
});

ovpn_test!(untrusted_server_certificate, {
    let srv = OvpnServer::start(&ServerOptions::default());
    let ob = make(&srv.client(&format!("ca: {}", yaml_str(&data("other-ca.crt")))));
    let e = tokio::time::timeout(Duration::from_secs(20), ob.dial_tcp(&Address::from_host_port(&srv.gateway(), 7))).await.unwrap().err().expect("dial succeeded");
    assert!(e.to_string().contains("certificate verify failed") && e.to_string().contains("unknown authority"), "{e}");
});

ovpn_test!(server_certificate_without_server_auth, {
    let srv = OvpnServer::start(&ServerOptions { cert: "clientcert-as-server", ..Default::default() });
    let ob = make(&srv.client(""));
    let e = tokio::time::timeout(Duration::from_secs(20), ob.dial_tcp(&Address::from_host_port(&srv.gateway(), 7))).await.unwrap().err().expect("dial succeeded");
    assert!(e.to_string().contains("certificate verify failed"), "{e}");
});

ovpn_test!(handshake_timeout_without_server, {
    let srv = OvpnServer::start(&ServerOptions::default());
    let y = srv.client(&format!("port: {};; handshake-timeout: 2", free_port()));
    drop(srv);
    let ob = make(&y);
    let t0 = Instant::now();
    let r = ob.dial_tcp(&Address::from_host_port("10.0.0.1", 7)).await;
    assert!(r.is_err());
    assert!(t0.elapsed() < Duration::from_secs(10));
});

// ------------------------------------------------------------------ bench

async fn download(ob: &ArcOutbound, host: &str, port: u16, size: usize) -> f64 {
    let mut s = ob.dial_tcp(&Address::from_host_port(host, port)).await.expect("dial");
    let t0 = Instant::now();
    s.write_all(&(size as u64).to_be_bytes()).await.unwrap();
    let mut buf = vec![0u8; 256 * 1024];
    let mut got = 0;
    while got < size {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0, "eof after {got}");
        got += n;
    }
    size as f64 / t0.elapsed().as_secs_f64() / 1e6
}

async fn upload(ob: &ArcOutbound, host: &str, port: u16, size: usize) -> f64 {
    let mut s = ob.dial_tcp(&Address::from_host_port(host, port)).await.expect("dial");
    let buf = vec![0x5au8; 64 * 1024];
    let t0 = Instant::now();
    let mut left = size;
    while left > 0 {
        let k = left.min(buf.len());
        s.write_all(&buf[..k]).await.unwrap();
        left -= k;
    }
    s.shutdown().await.unwrap();
    let mut b = [0u8; 8];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(u64::from_be_bytes(b) as usize, size);
    size as f64 / t0.elapsed().as_secs_f64() / 1e6
}

/// Loopback throughput through the OpenVPN server (OVPN_PROTO, OVPN_CIPHER,
/// OVPN_MB). With OVPN_HOLD set the server and targets stay up for an
/// external client (for comparison runs), printing the client YAML.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn throughput() {
    let proto: &'static str = if std::env::var("OVPN_PROTO").as_deref() == Ok("tcp") { "tcp" } else { "udp" };
    let cipher = std::env::var("OVPN_CIPHER").unwrap_or_else(|_| "AES-256-GCM".into());
    let n: usize = std::env::var("OVPN_MB").ok().and_then(|v| v.parse().ok()).unwrap_or(200) * 1_000_000;
    let t = Targets::start().await;
    let srv = OvpnServer::start(&ServerOptions { proto, data_ciphers: cipher.clone(), ..Default::default() });
    if std::env::var("OVPN_HOLD").is_ok() {
        println!("CLIENT {}", srv.client(&format!("cipher: {cipher}")));
        println!("TARGET {} source {} sink {}", srv.gateway(), t.source, t.sink);
        tokio::time::sleep(Duration::from_secs(std::env::var("OVPN_HOLD").unwrap().parse().unwrap_or(120))).await;
        return;
    }
    let ob = make(&srv.client(&format!("cipher: {cipher}")));
    for _ in 0..3 {
        let d = download(&ob, &srv.gateway(), t.source, n).await;
        let u = upload(&ob, &srv.gateway(), t.sink, n).await;
        println!("openvpn {proto} {cipher}: download {d:.1} MB/s upload {u:.1} MB/s");
    }
}
