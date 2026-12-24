//! The TLS 1.3 client against a local rustls server.

use std::sync::Arc;

use proxy_xtls::tls::{self, CertPolicy, ClientOptions, Fingerprint, HelloOptions, NoHooks};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn server_config(groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>) -> (Arc<rustls::ServerConfig>, Vec<u8>) {
    server_config_v(groups, &[&rustls::version::TLS13])
}

#[allow(deprecated)]
pub fn server_config_v(
    groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> (Arc<rustls::ServerConfig>, Vec<u8>) {
    let ck = rcgen::generate_simple_self_signed(vec!["example.com".to_string()]).unwrap();
    let der = ck.cert.der().to_vec();
    let key = rustls_pki_types::PrivateKeyDer::Pkcs8(ck.key_pair.serialize_der().into());
    let mut provider = rustls::crypto::ring::default_provider();
    if let Some(g) = groups {
        provider.kx_groups = g;
    }
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![rustls_pki_types::CertificateDer::from(der.clone())], key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    (Arc::new(cfg), der)
}

async fn echo_server(cfg: Arc<rustls::ServerConfig>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let acc = tokio_rustls::TlsAcceptor::from(cfg);
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let acc = acc.clone();
            tokio::spawn(async move {
                let Ok(mut t) = acc.accept(s).await else { return };
                let mut buf = vec![0u8; 65536];
                loop {
                    let n = match t.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if t.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

async fn roundtrip(port: u16, fp: Fingerprint, policy: CertPolicy) -> std::io::Result<Option<String>> {
    let io = TcpStream::connect(("127.0.0.1", port)).await?;
    let mut hello = HelloOptions::new(fp, "example.com");
    hello.alpn = vec!["http/1.1".into()];
    let opts = ClientOptions { hello, policy, verify_name: "example.com".into(), client_cert: None, allow_tls12: true, ech: None };
    let mut t = tls::handshake(io, &opts, &mut NoHooks).await?;
    let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7) as u8).collect();
    let (mut r, mut w) = tokio::io::split(&mut t);
    let d2 = data.clone();
    let wr = async move {
        w.write_all(&d2).await.unwrap();
        w.flush().await.unwrap();
    };
    let rd = async move {
        let mut back = vec![0u8; data.len()];
        r.read_exact(&mut back).await.unwrap();
        assert!(back == data);
    };
    tokio::join!(wr, rd);
    Ok(t.info.alpn.clone())
}

#[tokio::test]
async fn fingerprints_against_rustls() {
    let (cfg, _) = server_config(None);
    let port = echo_server(cfg).await;
    for name in ["chrome", "firefox", "safari", "ios", "edge", "qq", "chrome120", "chrome_psk", "chrome_pq"] {
        let fp = tls::get_fingerprint(name).unwrap();
        let alpn = roundtrip(port, fp, CertPolicy::skip()).await.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(alpn.as_deref(), Some("h2"), "{name}");
    }
    let alpn = roundtrip(port, Fingerprint::Go, CertPolicy::skip()).await.unwrap();
    assert_eq!(alpn.as_deref(), Some("http/1.1"));
}

#[tokio::test]
async fn hello_retry_request_p256() {
    let (cfg, _) = server_config(Some(vec![rustls::crypto::ring::kx_group::SECP256R1]));
    let port = echo_server(cfg).await;
    roundtrip(port, tls::get_fingerprint("chrome").unwrap(), CertPolicy::skip()).await.unwrap();
    // firefox sends a P-256 share directly
    roundtrip(port, tls::get_fingerprint("firefox").unwrap(), CertPolicy::skip()).await.unwrap();
}

#[tokio::test]
async fn certificate_policies() {
    let (cfg, der) = server_config(None);
    let port = echo_server(cfg).await;
    // self-signed: PKI must fail
    let err = roundtrip(port, Fingerprint::Go, CertPolicy::pki()).await.unwrap_err();
    assert!(err.to_string().contains("certificate"), "{err}");
    // pinned
    let fp = hex::encode(sha2::Sha256::digest(&der));
    let o = proxy_core::tls::TlsOptions { fingerprint: fp, ..Default::default() };
    roundtrip(port, Fingerprint::Go, CertPolicy::from_tls_options(&o).unwrap()).await.unwrap();
    let o = proxy_core::tls::TlsOptions { fingerprint: "00".repeat(32), ..Default::default() };
    assert!(roundtrip(port, Fingerprint::Go, CertPolicy::from_tls_options(&o).unwrap()).await.is_err());
}

use sha2::Digest;

#[tokio::test]
async fn tls12_fallback() {
    for groups in [None, Some(vec![rustls::crypto::ring::kx_group::SECP256R1]), Some(vec![rustls::crypto::ring::kx_group::SECP384R1])] {
        let (cfg, _) = server_config_v(groups, &[&rustls::version::TLS12]);
        let port = echo_server(cfg).await;
        for fp in [Fingerprint::Go, tls::get_fingerprint("chrome").unwrap(), tls::get_fingerprint("firefox").unwrap()] {
            let alpn = roundtrip(port, fp, CertPolicy::skip()).await.unwrap();
            assert!(alpn.is_some());
        }
    }
}
