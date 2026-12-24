//! VLESS `encryption` (mlkem768x25519plus) against mihomo's `decryption`.
//! Run: cargo test -p proxy-v2ray --test interop_vless_enc -- --ignored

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
