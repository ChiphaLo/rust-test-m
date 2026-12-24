//! In-memory client <-> server round trips for every SSR protocol, obfs and
//! cipher (the server role checks every MAC/checksum the client sends).

use std::sync::Arc;

use proxy_core::Address;
use proxy_ssr::ssr::testserver::{Server, ServerConfig};
use proxy_ssr::ssr::{build_core, open_packet, seal_packet, stream_conn};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PROTOCOLS: &[&str] = &["origin", "auth_sha1_v4", "auth_aes128_md5", "auth_aes128_sha1", "auth_chain_a", "auth_chain_b"];
const OBFS: &[&str] = &["plain", "http_simple", "http_post", "random_head", "tls1.2_ticket_auth", "tls1.2_ticket_fastauth"];
const CIPHERS: &[&str] = &[
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "rc4-md5",
    "chacha20",
    "chacha20-ietf",
    "xchacha20",
    "none",
    "dummy",
];

async fn roundtrip(cipher: &str, obfs: &str, proto: &str, oparam: &str, pparam: &str, users: Vec<(u32, String)>, size: usize) {
    let core = Arc::new(build_core("127.0.0.1", 8388, cipher, "pw-123", obfs, oparam, proto, pparam).unwrap());
    let srv = Server::new(&ServerConfig {
        cipher: cipher.into(),
        password: "pw-123".into(),
        obfs: obfs.into(),
        protocol: proto.into(),
        users,
    })
    .unwrap();
    let (a, b) = tokio::io::duplex(1 << 18);
    let st = tokio::spawn(async move {
        let (mut rd, mut wr, addr) = srv.accept(b).await.expect("server accept");
        assert_eq!(addr, Address::Domain("example.com".into(), 443));
        let mut total = 0;
        let mut v = Vec::new();
        loop {
            v.clear();
            let n = rd.read(&mut v).await.expect("server read");
            if n == 0 {
                break;
            }
            total += n;
            wr.write(&v).await.unwrap();
            if total >= size {
                break;
            }
        }
        total
    });
    let dst = Address::Domain("example.com".into(), 443);
    let mut c = stream_conn(a, core.clone(), &dst).await.unwrap();
    let data: Vec<u8> = (0..size).map(|i| (i * 131 + 7) as u8).collect();
    let (mut r, mut w) = tokio::io::split(&mut c);
    let d2 = data.clone();
    let wt = async move {
        let mut off = 0;
        let mut step = 1;
        while off < d2.len() {
            let n = step.min(d2.len() - off);
            w.write_all(&d2[off..off + n]).await.unwrap();
            off += n;
            step = (step * 7 + 13) % 70000 + 1;
        }
        w.flush().await.unwrap();
    };
    let rt = async move {
        let mut back = vec![0u8; size];
        r.read_exact(&mut back).await.unwrap();
        back
    };
    let ((), back) = tokio::join!(wt, rt);
    assert!(back == data, "echo mismatch {cipher} {obfs} {proto}");
    assert_eq!(st.await.unwrap(), size);

    // UDP
    let target = Address::Ip("127.0.0.1:5353".parse().unwrap());
    let srv = Server::new(&ServerConfig {
        cipher: cipher.into(),
        password: "pw-123".into(),
        obfs: obfs.into(),
        protocol: proto.into(),
        users: vec![(1024, "user-pass".into())],
    })
    .unwrap();
    for len in [0usize, 1, 100, 1400] {
        let payload: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let pkt = seal_packet(&core, &target, &payload).unwrap();
        let (uk, plain) = srv.open_packet(&pkt).expect("server opens client packet");
        let (a2, al) = Address::read_socks(&plain).unwrap();
        assert_eq!(a2, target);
        assert_eq!(&plain[al..], &payload[..]);
        let mut back = srv.seal_packet(&uk, &plain).unwrap();
        let (src, range) = open_packet(&core, &mut back).expect("client opens server packet");
        assert_eq!(src, target);
        assert_eq!(&back[range], &payload[..]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn matrix() {
    let mut i = 0;
    for p in PROTOCOLS {
        for o in OBFS {
            let c = CIPHERS[i % CIPHERS.len()];
            i += 1;
            roundtrip(c, o, p, "", "", vec![], 300_000).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_ciphers() {
    for c in CIPHERS {
        roundtrip(c, "plain", "auth_chain_b", "", "", vec![], 50_000).await;
        roundtrip(c, "http_simple", "origin", "", "", vec![], 50_000).await;
        roundtrip(c, "tls1.2_ticket_auth", "auth_aes128_sha1", "", "", vec![], 50_000).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_params() {
    for p in ["auth_aes128_md5", "auth_aes128_sha1", "auth_chain_a", "auth_chain_b"] {
        roundtrip(
            "chacha20-ietf",
            "http_post",
            p,
            "a.example.com,b.example.com#User-Agent: test\\nAccept: */*",
            "1024:user-pass",
            vec![(1024, "user-pass".into())],
            100_000,
        )
        .await;
    }
    roundtrip("rc4-md5", "tls1.2_ticket_auth", "auth_sha1_v4", "cloudflare.com,example.org", "", vec![], 100_000).await;
}

#[test]
fn parse_errors() {
    let e = |c: &str, o: &str, p: &str| build_core("a", 1, c, "p", o, "", p, "").err().unwrap();
    assert_eq!(e("aes-128-gcm", "plain", "origin"), "aes-128-gcm is not none or a supported stream cipher in ssr");
    assert_eq!(e("chacha20-ietf-poly1305", "plain", "origin"), "chacha20-ietf-poly1305 is not none or a supported stream cipher in ssr");
    assert_eq!(e("DUMMY", "plain", "origin"), "DUMMY is not none or a supported stream cipher in ssr");
    assert_eq!(e("NONE", "plain", "origin"), "ssr a:1 cipher: NONE initialize error: cipher not supported");
    assert_eq!(e("bf-cfb", "plain", "origin"), "ssr a:1 cipher: bf-cfb initialize error: cipher not supported");
    assert_eq!(e("rc4-md5", "nope", "origin"), "ssr a:1 initialize obfs error: Obfs nope not supported");
    assert_eq!(e("rc4-md5", "http_simple_compatible", "origin"), "ssr a:1 initialize obfs error: Obfs http_simple_compatible not supported");
    assert_eq!(e("rc4-md5", "plain", "auth_chain_z"), "ssr a:1 initialize protocol error: protocol auth_chain_z not supported");
    assert!(build_core("a", 1, "AES-128-CTR", "p", "plain", "", "origin", "").is_ok());
    assert!(build_core("a", 1, "none", "p", "plain", "", "origin", "").is_ok());
}

#[test]
fn yaml_parse() {
    let v = proxy_core::value::parse_yaml(
        "{name: s, type: ssr, server: 1.2.3.4, port: 443, cipher: aes-256-cfb, password: x, obfs: tls1.2_ticket_auth, protocol: auth_chain_a, udp: true}",
    )
    .unwrap();
    let o = proxy_core::Opts::new(&v);
    let ob = proxy_ssr::ssr::parse(&o).unwrap();
    assert_eq!(ob.info().kind, "ShadowsocksR");
    assert_eq!(ob.info().addr, "1.2.3.4:443");
    assert!(ob.info().udp);
    let v = proxy_core::value::parse_yaml("{name: s, type: ssr, server: 1.2.3.4, port: 443, cipher: aes-256-cfb, password: x, protocol: origin}").unwrap();
    assert!(proxy_ssr::ssr::parse(&proxy_core::Opts::new(&v)).is_err());
}
