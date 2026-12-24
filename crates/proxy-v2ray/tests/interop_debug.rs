mod common;
use common::*;
use proxy_core::Address;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn dbg_ws_early() {
    let inb = format!("{{name: in, type: vmess, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, uuid: {UUID}, alterId: 0}}], ws-path: /echo}}");
    let (srv, port) = Server::listener(&inb);
    let ob = outbound(&format!("{{name: node, type: vmess, server: 127.0.0.1, port: {port}, uuid: {UUID}, alterId: 0, cipher: auto, network: ws, ws-opts: {{path: /echo, max-early-data: 2048, early-data-header-name: Sec-WebSocket-Protocol}}}}"));
    let echo = tcp_echo().await;
    let mut s = ob.dial_tcp(&Address::parse(&format!("127.0.0.1:{echo}")).unwrap()).await.unwrap();
    for n in [10usize, 5000, 40000] {
        let d = pattern(n, 1);
        if let Err(e) = s.write_all(&d).await { eprintln!("write err {e}"); break; }
        let mut g = vec![0u8; n];
        let r = tokio::time::timeout(std::time::Duration::from_secs(3), s.read_exact(&mut g)).await;
        eprintln!("n={n} r={:?} eq={}", r.as_ref().map(|x| x.is_ok()), g == d);
        if g != d { let p = g.iter().zip(d.iter()).position(|(a,b)| a!=b).unwrap(); eprintln!("diff at {p}: got {:?} want {:?}; want-pos-of-got {:?}", &g[p..p+8], &d[p..p+8], d.windows(8).position(|w| w == &g[p..p+8])); }
        if r.is_err() { break; }
    }
    eprintln!("{}", srv.log());
}
