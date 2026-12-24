//! REALITY client (mihomo `component/tls/reality.go`).
//!
//! The uTLS ClientHello carries an encrypted session ID: version 1.8.2, the
//! Unix time and the short ID, sealed with AES-256-GCM under a key derived
//! from X25519(client key share, server public key) with the hello as AAD.
//! The server proves knowledge of that key with a temporary Ed25519
//! certificate whose signature is HMAC-SHA512(auth key, public key). Any
//! other certificate must be valid for the server name, and then the
//! connection is not REALITY: mihomo sends a camouflage HTTP/2 request on
//! it and fails the dial.

use std::io;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use hmac::{Hmac, Mac};
use proxy_core::opts::{OptError, OptResult, Opts};
use proxy_core::BoxStream;
use rand::Rng;
use sha2::{Sha256, Sha512};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use x25519_dalek::PublicKey;

use crate::tls::client::{handshake, tls_err, ClientOptions, Hooks, TlsStream};
use crate::tls::{der, CertPolicy, Fingerprint, Hello, HelloOptions};

pub const MAX_SHORT_ID_LEN: usize = 8;

#[derive(Clone, Debug)]
pub struct RealityConfig {
    pub public_key: [u8; 32],
    pub short_id: [u8; MAX_SHORT_ID_LEN],
    pub support_x25519mlkem768: bool,
}

impl RealityConfig {
    /// `reality-opts` (`RealityOptions.Parse`): `None` when no public key.
    pub fn from_opts(o: &Opts<'_>) -> OptResult<Option<RealityConfig>> {
        if !o.has("public-key") {
            return Err(OptError("'reality-opts' has unset fields: public-key".into()));
        }
        let pk = o.string("public-key")?;
        let sid = o.string("short-id")?;
        let mlkem = o.flag("support-x25519mlkem768")?;
        if pk.is_empty() {
            return Ok(None);
        }
        let key = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(pk.as_bytes())
            .ok()
            .filter(|k| k.len() == 32)
            .ok_or_else(|| OptError("invalid REALITY public key".into()))?;
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&key);
        if sid.len() / 2 > MAX_SHORT_ID_LEN {
            return Err(OptError("invalid REALITY short id".into()));
        }
        let decoded = hex::decode(&sid).map_err(|_| OptError("invalid REALITY short ID".into()))?;
        let mut short_id = [0u8; MAX_SHORT_ID_LEN];
        short_id[..decoded.len()].copy_from_slice(&decoded);
        Ok(Some(RealityConfig { public_key, short_id, support_x25519mlkem768: mlkem }))
    }
}

struct RealityHooks<'a> {
    cfg: &'a RealityConfig,
    auth_key: Option<[u8; 32]>,
    verified: bool,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Seal the REALITY session ID into the hello; returns the auth key.
pub fn seal_session_id(hello: &mut Hello, cfg: &RealityConfig, now: u64) -> io::Result<[u8; 32]> {
    let ecdhe = hello.keys.auth_x25519().ok_or_else(|| tls_err("nil ecdheKey"))?;
    let shared = ecdhe.diffie_hellman(&PublicKey::from(cfg.public_key));
    if shared.as_bytes().iter().all(|&b| b == 0) {
        return Err(tls_err("nil auth_key"));
    }
    let mut auth_key = [0u8; 32];
    hkdf::Hkdf::<Sha256>::new(Some(&hello.random[..20]), shared.as_bytes())
        .expand(b"REALITY", &mut auth_key)
        .map_err(|_| tls_err("hkdf"))?;
    // the AAD is the hello with an all-zero session ID
    hello.session_id = vec![0u8; 32];
    let raw = hello.encode();
    let mut plain = [0u8; 16];
    plain[..8].copy_from_slice(&now.to_be_bytes());
    plain[8..16].copy_from_slice(&cfg.short_id);
    plain[0] = 1;
    plain[1] = 8;
    plain[2] = 2;
    let aead = Aes256Gcm::new_from_slice(&auth_key).map_err(|_| tls_err("aes"))?;
    let mut buf = plain.to_vec();
    aead.encrypt_in_place(Nonce::from_slice(&hello.random[20..32]), &raw, &mut buf)
        .map_err(|_| tls_err("aes-gcm seal"))?;
    hello.session_id = buf;
    Ok(auth_key)
}

impl Hooks for RealityHooks<'_> {
    fn on_client_hello(&mut self, hello: &mut Hello) -> io::Result<()> {
        if hello.session_id.len() != 32 {
            return Err(tls_err("REALITY: unexpected session ID length"));
        }
        self.auth_key = Some(seal_session_id(hello, self.cfg, unix_now())?);
        Ok(())
    }

    fn verify_certificate(&mut self, chain: &[Vec<u8>], name: &str, _policy: &CertPolicy) -> io::Result<()> {
        if let (Some(key), Some((pubkey, sig))) = (self.auth_key, der::cert_ed25519_parts(&chain[0])) {
            let mut m = <Hmac<Sha512> as Mac>::new_from_slice(&key).expect("hmac");
            m.update(pubkey);
            if m.verify_slice(sig).is_ok() {
                self.verified = true;
                return Ok(());
            }
        }
        // not REALITY: must be a valid certificate for the name
        CertPolicy::pki().verify(chain, name)
    }
}

/// Outer REALITY connection over `io` (requires a uTLS fingerprint).
pub async fn connect_stream(
    io: BoxStream,
    server_name: &str,
    fingerprint: Option<Fingerprint>,
    cfg: &RealityConfig,
) -> io::Result<TlsStream<BoxStream>> {
    let fp = match fingerprint {
        Some(f @ Fingerprint::Utls(_)) => f,
        _ => return Err(tls_err("REALITY is based on uTLS, please set a client-fingerprint")),
    };
    let mut hello = HelloOptions::new(fp, server_name);
    // X25519MLKEM768 does not work properly with the old reality server
    hello.remove_mlkem = !cfg.support_x25519mlkem768;
    let opts = ClientOptions {
        hello,
        policy: CertPolicy::skip(),
        verify_name: server_name.to_string(),
        client_cert: None,
        allow_tls12: false,
        ech: None,
    };
    let mut hooks = RealityHooks { cfg, auth_key: None, verified: false };
    let stream = handshake(io, &opts, &mut hooks).await?;
    if !hooks.verified {
        let ua = fp.client_name().to_string();
        let name = server_name.to_string();
        tokio::spawn(fallback(stream, name, ua));
        return Err(tls_err("REALITY authentication failed"));
    }
    Ok(stream)
}

/// `realityClientFallback`: an HTTP/2 GET on the established connection,
/// held open for 5-15 s, so that the probe looks like a browser.
pub(crate) async fn fallback(mut s: TlsStream<BoxStream>, server_name: String, user_agent: String) {
    let pad = {
        let mut r = rand::thread_rng();
        "0".repeat(r.gen_range(0..32) + 30)
    };
    let mut req = Vec::with_capacity(256);
    req.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    // SETTINGS (empty), WINDOW_UPDATE
    req.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    // HEADERS, END_STREAM|END_HEADERS, stream 1; HPACK without Huffman
    let mut h = Vec::new();
    h.push(0x82); // :method GET
    h.push(0x87); // :scheme https
    h.push(0x84); // :path /
    let lit = |h: &mut Vec<u8>, idx_prefix: &[u8], v: &str| {
        h.extend_from_slice(idx_prefix);
        let l = v.len();
        if l < 127 {
            h.push(l as u8);
        } else {
            h.push(127);
            let mut rest = l - 127;
            while rest >= 128 {
                h.push((rest as u8 & 0x7f) | 0x80);
                rest >>= 7;
            }
            h.push(rest as u8);
        }
        h.extend_from_slice(v.as_bytes());
    };
    lit(&mut h, &[0x01], &server_name); // :authority (literal, indexed name 1)
    lit(&mut h, &[0x0f, 0x2b], &user_agent); // user-agent (index 58)
    lit(&mut h, &[0x0f, 0x11], &format!("padding={pad}")); // cookie (index 32)
    let l = h.len();
    req.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8, 1, 0x05, 0, 0, 0, 1]);
    req.extend_from_slice(&h);
    if s.write_all(&req).await.is_err() || s.flush().await.is_err() {
        return;
    }
    let wait = Duration::from_secs(5 + rand::thread_rng().gen_range(0..10));
    let _ = tokio::time::timeout(wait, async {
        let mut buf = vec![0u8; 16384];
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
    let _ = s.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_core::value::parse_yaml;

    #[test]
    fn parse_options() {
        let v = parse_yaml("public-key: 'SiT_Dkt9fmNP2UA3h-gx5KKwxKxoDl7XNl8e4CNc23E'\nshort-id: '0123'\n").unwrap();
        let c = RealityConfig::from_opts(&Opts::new(&v)).unwrap().unwrap();
        assert_eq!(&c.short_id[..2], &[0x01, 0x23]);
        let v = parse_yaml("public-key: 'abc'\n").unwrap();
        assert!(RealityConfig::from_opts(&Opts::new(&v)).is_err());
        let v = parse_yaml("public-key: ''\n").unwrap();
        assert!(RealityConfig::from_opts(&Opts::new(&v)).unwrap().is_none());
        let v = parse_yaml("short-id: '01'\n").unwrap();
        assert!(RealityConfig::from_opts(&Opts::new(&v)).is_err());
        let v = parse_yaml("public-key: 'SiT_Dkt9fmNP2UA3h-gx5KKwxKxoDl7XNl8e4CNc23E'\nshort-id: '0123456789abcdef01'\n").unwrap();
        assert!(RealityConfig::from_opts(&Opts::new(&v)).is_err());
        let v = parse_yaml("public-key: 'SiT_Dkt9fmNP2UA3h-gx5KKwxKxoDl7XNl8e4CNc23E'\nshort-id: '012'\n").unwrap();
        assert!(RealityConfig::from_opts(&Opts::new(&v)).is_err());
    }
}
