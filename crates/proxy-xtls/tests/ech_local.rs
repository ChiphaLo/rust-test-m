//! ECH in this crate's TLS client against Go's crypto/tls server
//! (tests/echserver, built into /home/claude/bin/echserver): the Go hello
//! and the uTLS parrots, with and without a HelloRetryRequest (server limited
//! to P-256 while the client's key shares are X25519 / X25519MLKEM768).
//! Run: cargo test -p proxy-xtls --test ech_local -- --ignored --nocapture

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

use proxy_xtls::tls::{self, CertPolicy, ClientOptions, Fingerprint, HelloOptions, NoHooks};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// An ECHConfigList and the matching "ECH KEYS" PEM, made here.
fn keypair(public: &str) -> (Vec<u8>, String) {
    let hpke = proxy_core::ech::hpke_for(0x20, 1, 1).unwrap();
    let (pk, sk) = rustls::crypto::hpke::Hpke::generate_key_pair(hpke).unwrap();
    let mut c = vec![7u8]; // config_id
    c.extend_from_slice(&0x20u16.to_be_bytes());
    c.extend_from_slice(&(pk.0.len() as u16).to_be_bytes());
    c.extend_from_slice(&pk.0);
    c.extend_from_slice(&12u16.to_be_bytes());
    for a in [1u16, 2, 3] {
        c.extend_from_slice(&1u16.to_be_bytes());
        c.extend_from_slice(&a.to_be_bytes());
    }
    c.push(0); // maximum_name_length
    c.push(public.len() as u8);
    c.extend_from_slice(public.as_bytes());
    c.extend_from_slice(&[0, 0]); // extensions
    let mut config = 0xfe0du16.to_be_bytes().to_vec();
    config.extend_from_slice(&(c.len() as u16).to_be_bytes());
    config.extend_from_slice(&c);
    let mut list = (config.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(&config);
    let mut keys = (sk.secret_bytes().len() as u16).to_be_bytes().to_vec();
    keys.extend_from_slice(sk.secret_bytes());
    keys.extend_from_slice(&(config.len() as u16).to_be_bytes());
    keys.extend_from_slice(&config);
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&keys);
    let pem = format!("-----BEGIN ECH KEYS-----\n{b64}\n-----END ECH KEYS-----\n");
    (list, pem)
}

struct Srv(std::process::Child);
impl Drop for Srv {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(dir: &str, curves: &str) -> (Srv, String) {
    let mut args = vec!["-ech".to_string(), format!("{dir}/ech.pem"), "-cert".into(), format!("{dir}/c.pem"), "-key".into(), format!("{dir}/k.pem")];
    if !curves.is_empty() {
        args.extend(["-curves".to_string(), curves.to_string()]);
    }
    let mut ch = Command::new("/home/claude/bin/echserver").args(&args).stdout(Stdio::piped()).spawn().expect("echserver");
    let mut line = String::new();
    BufReader::new(ch.stdout.take().unwrap()).read_line(&mut line).unwrap();
    (Srv(ch), line.trim().to_string())
}

async fn session(addr: &str, fp: Fingerprint, ech: Option<&[u8]>) -> std::io::Result<(u8, bool)> {
    let io = TcpStream::connect(addr).await?;
    let mut hello = HelloOptions::new(fp, "example.com");
    hello.alpn = vec!["http/1.1".into()];
    hello.tls13_only = ech.is_some();
    let ech = match ech {
        Some(l) => Some(tls::ech::pick(l)?),
        None => None,
    };
    let opts = ClientOptions { hello, policy: CertPolicy::skip(), verify_name: "example.com".into(), client_cert: None, allow_tls12: false, ech };
    let mut t = tls::handshake(io, &opts, &mut NoHooks).await?;
    let mut flag = [0u8; 1];
    t.read_exact(&mut flag).await?;
    let data: Vec<u8> = (0..100_000u32).map(|i| (i * 13) as u8).collect();
    t.write_all(&data).await?;
    let mut back = vec![0u8; data.len()];
    t.read_exact(&mut back).await?;
    assert!(back == data, "echo mismatch");
    Ok((flag[0], t.info.hrr))
}

#[tokio::test]
#[ignore]
async fn ech_with_go_server() {
    let dir = format!("/tmp/ech-local-{}", std::process::id());
    std::fs::create_dir_all(&dir).unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["example.com".to_string(), "ech-public.test".to_string()]).unwrap();
    std::fs::write(format!("{dir}/c.pem"), ck.cert.pem()).unwrap();
    std::fs::write(format!("{dir}/k.pem"), ck.key_pair.serialize_pem()).unwrap();
    let (list, pem) = keypair("ech-public.test");
    std::fs::write(format!("{dir}/ech.pem"), pem).unwrap();
    let (other, _) = keypair("ech-public.test");
    let fps: Vec<(&str, Fingerprint)> = std::iter::once(("go", Fingerprint::Go))
        .chain(["chrome", "firefox", "safari", "ios", "edge", "qq", "random", "randomized"].iter().map(|n| (*n, tls::get_fingerprint(n).unwrap())))
        .collect();
    for curves in ["", "p256"] {
        let (_srv, addr) = start(&dir, curves);
        for (name, fp) in &fps {
            let (flag, hrr) = session(&addr, *fp, Some(&list)).await.unwrap_or_else(|e| panic!("{name} curves={curves}: {e}"));
            eprintln!("{name:10} curves={curves:5} ech_accepted={flag} hrr={hrr}");
            assert_eq!(flag, 1, "{name}: server did not accept ECH");
            // the parrots that send no P-256 share get a HelloRetryRequest
            if curves == "p256" && matches!(*name, "go" | "chrome" | "edge") {
                assert!(hrr, "{name}: expected a HelloRetryRequest");
            }
            // without ECH the same server sees a plain hello
            let (flag, _) = session(&addr, *fp, None).await.unwrap_or_else(|e| panic!("{name} no ech: {e}"));
            assert_eq!(flag, 0);
            // another key: rejected, not silently downgraded
            let e = session(&addr, *fp, Some(&other)).await.err().expect("other key must fail");
            assert_eq!(e.to_string(), "tls: server rejected ECH", "{name}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
