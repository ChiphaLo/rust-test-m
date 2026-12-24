//! GostRelay against a reference server built from go-gost/relay + smux
//! (tests/gostserver, binary at /home/claude/bin/gostserver or $GOSTSERVER).
mod common;
use common::*;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Gost(Child);
impl Drop for Gost {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn gost(args: &[&str]) -> (Gost, u16) {
    let bin = std::env::var("GOSTSERVER").unwrap_or_else(|_| "/home/claude/bin/gostserver".into());
    let port = free_port();
    let child = Command::new(bin)
        .arg("-listen")
        .arg(format!("127.0.0.1:{port}"))
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("gostserver");
    let t = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(20));
    }
    (Gost(child), port)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn gost_modes() {
    let (c, k) = cert();
    let tlsarg = format!("{c},{k}");
    let echo = tcp_echo().await;
    let uecho = udp_echo().await;
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec![], ""),
        (vec!["-user", "u", "-pass", "p"], ", username: u, password: p"),
        (vec!["-mux"], ", mux: true"),
        (vec!["-tls", &tlsarg], ", tls: true, sni: example.com, skip-cert-verify: true"),
        (vec!["-tls", &tlsarg, "-mux", "-user", "u", "-pass", "p"], ", tls: true, mux: true, skip-cert-verify: true, username: u, password: p"),
    ];
    for (args, extra) in cases {
        let (_g, port) = gost(&args);
        let ob = outbound(&format!("{{name: g, type: gost-relay, server: 127.0.0.1, port: {port}{extra}}}"));
        check_tcp(&ob, echo, 300_000).await;
        check_tcp_domain(&ob, echo).await;
        check_udp(&ob, uecho).await;
        println!("gost ok: {args:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn gost_forward_and_auth_failure() {
    let echo = tcp_echo().await;
    let fwd = format!("127.0.0.1:{echo}");
    let (_g, port) = gost(&["-forward", &fwd]);
    let ob = outbound(&format!("{{name: g, type: gost-relay, server: 127.0.0.1, port: {port}, forward: true}}"));
    // forward mode sends no address; the server picks its own target
    check_tcp(&ob, 1, 10_000).await;
    let (_g2, port2) = gost(&["-user", "u", "-pass", "p"]);
    let ob = outbound(&format!("{{name: g, type: gost-relay, server: 127.0.0.1, port: {port2}, username: u, password: bad}}"));
    let e = ob.dial_tcp(&local(echo)).await.err().expect("must fail");
    assert!(e.to_string().contains("unauthorized"), "{e}");
}
