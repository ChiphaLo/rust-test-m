//! VLESS `encryption` (mlkem768x25519plus) against mihomo's `decryption`.
//! Run: cargo test -p proxy-v2ray --test interop_vless_enc -- --ignored

#![allow(deprecated)]

mod common;
use base64::Engine;
use common::*;
use ml_kem::KeyExport;

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// (server private, client public) for X25519
fn x25519_key() -> (String, String) {
    let mut sk = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut sk);
    sk[0] &= 248;
    sk[31] &= 127;
    sk[31] |= 64;
    let s = x25519_dalek::StaticSecret::from(sk);
    (b64(&sk), b64(x25519_dalek::PublicKey::from(&s).as_bytes()))
}

/// (server seed, client encapsulation key) for ML-KEM-768
fn mlkem_key() -> (String, String) {
    let mut seed = [0u8; 64];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
    let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem768>::from_seed(ml_kem::Seed::from(seed));
    (b64(&seed), b64(dk.encapsulation_key().to_bytes().as_slice()))
}

async fn case(dec: &str, enc: &str, net_in: &str, net_out: &str) {
    eprintln!("enc case {enc} {net_out}");
    let inb = format!("{{name: in, type: vless, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, uuid: {UUID}}}], decryption: '{dec}'{net_in}}}");
    let (srv, port) = Server::listener(&inb);
    let ob = outbound(&format!("{{name: node, type: vless, server: 127.0.0.1, port: {port}, uuid: {UUID}, udp: true, encryption: '{enc}'{net_out}}}"));
    // several dials: the 0-RTT ticket is used from the second one on
    for size in [1usize, 1000, 70_000, 3 * 1024 * 1024, 5] {
        check_tcp(&ob, size).await;
    }
    check_udp(&ob, true).await;
    drop(srv);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn vless_encryption() {
    let (xs, xp) = x25519_key();
    let (ms, mp) = mlkem_key();
    for (xor, rtt) in [("native", "1rtt"), ("xorpub", "0rtt"), ("random", "0rtt"), ("random", "1rtt")] {
        case(&format!("mlkem768x25519plus.{xor}.600s.{xs}"), &format!("mlkem768x25519plus.{xor}.{rtt}.{xp}"), ", allow-insecure: true", "").await;
    }
    case(&format!("mlkem768x25519plus.native.600s.{ms}"), &format!("mlkem768x25519plus.native.0rtt.{mp}"), ", allow-insecure: true", "").await;
    // a chain of keys and a custom padding
    case(
        &format!("mlkem768x25519plus.random.600s.{xs}.{ms}"),
        &format!("mlkem768x25519plus.random.0rtt.100-200-400.10-0-20.50-0-100.{xp}.{mp}"),
        ", allow-insecure: true",
        "",
    )
    .await;
    // over ws
    case(&format!("mlkem768x25519plus.xorpub.600s.{xs}"), &format!("mlkem768x25519plus.xorpub.0rtt.{xp}"), ", allow-insecure: true, ws-path: /ws", ", network: ws, ws-opts: {path: /ws}").await;
}

/// A TLS 1.3 echo server (the common test certificate), so the traffic inside
/// VLESS is TLS and Vision switches to direct copy.
async fn tls_echo() -> u16 {
    use rustls::pki_types::pem::PemObject;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let certs: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(CERT.as_bytes()).map(|c| c.unwrap()).collect();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acc = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            let acc = acc.clone();
            tokio::spawn(async move {
                if let Ok(mut t) = acc.accept(s).await {
                    let mut b = vec![0u8; 16384];
                    while let Ok(n) = t.read(&mut b).await {
                        if n == 0 || t.write_all(&b[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });
    port
}

async fn tls_roundtrip(ob: &proxy_core::ArcOutbound, port: u16, size: usize) {
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[derive(Debug)]
    struct Any;
    impl rustls::client::danger::ServerCertVerifier for Any {
        fn verify_server_cert(&self, _: &rustls::pki_types::CertificateDer<'_>, _: &[rustls::pki_types::CertificateDer<'_>], _: &rustls::pki_types::ServerName<'_>, _: &[u8], _: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(&self, _: &[u8], _: &rustls::pki_types::CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(&self, _: &[u8], _: &rustls::pki_types::CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
        }
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Any))
        .with_no_client_auth();
    let s = ob.dial_tcp(&proxy_core::Address::parse(&format!("127.0.0.1:{port}")).unwrap()).await.unwrap();
    let mut t = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(rustls::pki_types::ServerName::try_from("example.com").unwrap(), s)
        .await
        .expect("inner TLS handshake");
    let data = pattern(size, 7);
    let (mut r, mut w) = tokio::io::split(t);
    #[allow(unused_assignments)]
    let d2 = data.clone();
    let wt = tokio::spawn(async move {
        for c in d2.chunks(20_000) {
            w.write_all(c).await.unwrap();
        }
        w.flush().await.unwrap();
        w
    });
    let mut got = vec![0u8; size];
    tokio::time::timeout(std::time::Duration::from_secs(30), r.read_exact(&mut got)).await.expect("timeout").expect("read");
    assert!(got == data, "inner TLS echo mismatch");
    let w = wt.await.unwrap();
    t = r.unsplit(w);
    let _ = t.shutdown().await;
}

/// Encryption together with the Vision flow: Vision pads over the
/// encryption's CommonConn and, once the inner TLS 1.3 handshake is done,
/// copies directly (xorpub keeps masking record headers).
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn vless_encryption_vision() {
    let (xs, xp) = x25519_key();
    let echo = tls_echo().await;
    for (xor, rtt, net_in, net_out) in [
        ("native", "1rtt", "", ""),
        ("xorpub", "0rtt", "", ""),
        ("random", "1rtt", "", ""),
        ("native", "0rtt", ", ws-path: /ws", ", network: ws, ws-opts: {path: /ws}"),
    ] {
        eprintln!("enc+vision {xor} {rtt} {net_out}");
        let dec = format!("mlkem768x25519plus.{xor}.600s.{xs}");
        let enc = format!("mlkem768x25519plus.{xor}.{rtt}.{xp}");
        let inb = format!("{{name: in, type: vless, listen: 127.0.0.1, port: {{PORT}}, users: [{{username: u, uuid: {UUID}, flow: xtls-rprx-vision}}], decryption: '{dec}', allow-insecure: true{net_in}}}");
        let (srv, port) = Server::listener(&inb);
        let ob = outbound(&format!("{{name: node, type: vless, server: 127.0.0.1, port: {port}, uuid: {UUID}, udp: true, flow: xtls-rprx-vision, encryption: '{enc}'{net_out}}}"));
        for size in [1usize, 70_000, 2 * 1024 * 1024] {
            check_tcp(&ob, size).await;
            tls_roundtrip(&ob, echo, size).await;
        }
        drop(srv);
    }
}
