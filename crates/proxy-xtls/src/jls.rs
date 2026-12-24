//! JLS client (mihomo `transport/jls`, jls-tls / uTLS path).
//!
//! The ClientHello random is AES-256-GCM(key = SHA-256(password || hello),
//! nonce = SHA-256(username || hello)) over a 16-byte seed, where `hello` is
//! the serialized ClientHello with a zero random. The server answers the same
//! way in its ServerHello random; then the (camouflage) certificate is not
//! checked. A server that does not authenticate must present a valid
//! certificate, and the dial fails with "tls: jls authentication failed".

use std::io;

use aes_gcm::aead::consts::U32;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::aes::Aes256;
use aes_gcm::AesGcm;
use proxy_core::opts::{OptError, OptResult, Opts};
use proxy_core::tls::TlsOptions;
use proxy_core::BoxStream;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::tls::client::{handshake, tls_err, ClientOptions, Hooks, ServerHelloInfo};
use crate::tls::{get_fingerprint, CertPolicy, Fingerprint, Hello, HelloOptions, UtlsAlpn};

pub const MODE: &str = "jls";
pub const DEFAULT_ALPN: &[&str] = &["h2", "http/1.1"];

type JlsAead = AesGcm<Aes256, U32>;

#[derive(Clone, Debug)]
pub struct JlsPlugin {
    pub host: String,
    /// `alpn` as given; `None` when unset.
    pub alpn: Option<Vec<String>>,
}

#[derive(Clone, Debug)]
pub struct JlsConfig {
    pub username: String,
    pub password: String,
    pub plugin: Option<JlsPlugin>,
}

fn new_config(username: String, password: String) -> OptResult<JlsConfig> {
    if username.is_empty() {
        return Err(OptError("jls: username is required".into()));
    }
    if password.is_empty() {
        return Err(OptError("jls: password is required".into()));
    }
    Ok(JlsConfig { username, password, plugin: None })
}

fn required(o: &Opts<'_>, section: &str, keys: &[&str]) -> OptResult<()> {
    let missing: Vec<&str> = keys.iter().copied().filter(|k| !o.has(k)).collect();
    if !missing.is_empty() {
        let mut m = missing;
        m.sort();
        return Err(OptError(format!("'{section}' has unset fields: {}", m.join(", "))));
    }
    Ok(())
}

impl JlsConfig {
    /// `jls-opts` (`JLSOptions.Parse`): `None` when both fields are empty.
    pub fn from_opts(o: &Opts<'_>) -> OptResult<Option<JlsConfig>> {
        required(o, "jls-opts", &["password", "username"])?;
        let (u, p) = (o.string("username")?, o.string("password")?);
        if u.is_empty() && p.is_empty() {
            return Ok(None);
        }
        new_config(u, p).map(Some)
    }

    /// Shadowsocks `plugin: jls` with `plugin-opts` (`host`, `username`, `password`, `alpn`).
    pub fn from_plugin_opts(o: &Opts<'_>) -> OptResult<JlsConfig> {
        required(o, "plugin-opts", &["host", "password", "username"])?;
        let host = o.string("host")?;
        if host.is_empty() {
            return Err(OptError("jls: server name is required".into()));
        }
        let mut c = new_config(o.string("username")?, o.string("password")?)?;
        let alpn = if o.get("alpn").is_some() { Some(o.str_list("alpn")?) } else { None };
        c.plugin = Some(JlsPlugin { host, alpn });
        Ok(c)
    }
}

fn hash2(a: &str, data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(a.as_bytes());
    h.update(data);
    h.finalize().into()
}

fn forbidden_suffix(r: &[u8]) -> bool {
    let t = &r[r.len() - 8..];
    t == b"DOWNGRD\x01" || t == b"DOWNGRD\x00" || t == [0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c]
}

/// The JLS fake random for `seed` over `auth_data` (hello with zero random).
pub fn build_fake_random(user: &str, password: &str, seed: &[u8; 16], auth_data: &[u8]) -> [u8; 32] {
    let nonce = hash2(user, auth_data);
    let key = hash2(password, auth_data);
    let aead = JlsAead::new_from_slice(&key).expect("key");
    let mut s = *seed;
    loop {
        let out = aead.encrypt(aes_gcm::Nonce::<U32>::from_slice(&nonce), &s[..]).expect("seal");
        if !forbidden_suffix(&out) {
            let mut r = [0u8; 32];
            r.copy_from_slice(&out);
            return r;
        }
        rand::thread_rng().fill_bytes(&mut s);
    }
}

pub fn check_fake_random(user: &str, password: &str, random: &[u8], auth_data: &[u8]) -> bool {
    if random.len() != 32 {
        return false;
    }
    let nonce = hash2(user, auth_data);
    let key = hash2(password, auth_data);
    let aead = JlsAead::new_from_slice(&key).expect("key");
    matches!(aead.decrypt(aes_gcm::Nonce::<U32>::from_slice(&nonce), random), Ok(p) if p.len() == 16)
}

struct JlsHooks<'a> {
    cfg: &'a JlsConfig,
    authenticated: bool,
}

impl Hooks for JlsHooks<'_> {
    fn on_client_hello(&mut self, hello: &mut Hello) -> io::Result<()> {
        let mut seed = [0u8; 16];
        seed.copy_from_slice(&hello.random[..16]);
        hello.random = [0u8; 32];
        let auth = hello.encode();
        hello.random = build_fake_random(&self.cfg.username, &self.cfg.password, &seed, &auth);
        Ok(())
    }
    fn on_server_hello(&mut self, sh: &ServerHelloInfo<'_>) -> io::Result<()> {
        // JLS does not allow a HelloRetryRequest
        if sh.hrr || sh.raw.len() < 38 {
            return Ok(());
        }
        let mut auth = sh.raw.to_vec();
        auth[Hello::RANDOM_OFFSET..Hello::RANDOM_OFFSET + 32].fill(0);
        self.authenticated = check_fake_random(&self.cfg.username, &self.cfg.password, &sh.random, &auth);
        Ok(())
    }
    fn verify_certificate(&mut self, chain: &[Vec<u8>], name: &str, _policy: &CertPolicy) -> io::Result<()> {
        if self.authenticated {
            return Ok(());
        }
        CertPolicy::pki().verify(chain, name)
    }
}

/// The JLS client layer (`jls.NewClient`). `server_name` is the SNI and
/// `alpn` the ALPN (empty: default h2/http1.1, or the parrot's own ALPN).
pub async fn connect(
    io: BoxStream,
    server_name: &str,
    alpn: &[&str],
    tls: &TlsOptions,
    cfg: &JlsConfig,
) -> io::Result<BoxStream> {
    let (name, alpn): (String, Option<Vec<String>>) = match &cfg.plugin {
        Some(p) => (p.host.clone(), p.alpn.clone()),
        None => (
            server_name.to_string(),
            if alpn.is_empty() { None } else { Some(alpn.iter().map(|s| s.to_string()).collect()) },
        ),
    };
    if name.is_empty() {
        return Err(tls_err("jls: server name is required"));
    }
    let fp = get_fingerprint(&tls.client_fingerprint);
    let mut hello = HelloOptions::new(fp.unwrap_or(Fingerprint::Go), &name);
    match fp {
        Some(_) => {
            if let Some(a) = &alpn {
                hello.utls_alpn = UtlsAlpn::Override(a.clone());
            }
        }
        None => {
            hello.alpn = alpn.unwrap_or_else(|| DEFAULT_ALPN.iter().map(|s| s.to_string()).collect());
        }
    }
    let opts = ClientOptions { hello, policy: CertPolicy::pki(), verify_name: name.clone(), client_cert: None, allow_tls12: false, ech: None };
    let mut hooks = JlsHooks { cfg, authenticated: false };
    let stream = handshake(io, &opts, &mut hooks).await?;
    if !hooks.authenticated {
        if fp.is_some() {
            let ua = fp.map(|f| f.client_name()).unwrap_or("Chrome").to_string();
            // synchronous in mihomo (the caller closes the conn on return)
            crate::reality::fallback(stream, name, ua).await;
        }
        return Err(tls_err("tls: jls authentication failed"));
    }
    Ok(Box::new(stream))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_core::value::parse_yaml;

    #[test]
    fn fake_random_roundtrip() {
        let auth = b"hello with zero random".to_vec();
        let r = build_fake_random("u", "p", &[3u8; 16], &auth);
        assert!(check_fake_random("u", "p", &r, &auth));
        assert!(!check_fake_random("u", "q", &r, &auth));
    }

    #[test]
    fn options() {
        let v = parse_yaml("username: a").unwrap();
        assert_eq!(JlsConfig::from_opts(&Opts::new(&v)).unwrap_err().0, "'jls-opts' has unset fields: password");
        let v = parse_yaml("username: ''\npassword: ''").unwrap();
        assert!(JlsConfig::from_opts(&Opts::new(&v)).unwrap().is_none());
        let v = parse_yaml("username: a\npassword: ''").unwrap();
        assert_eq!(JlsConfig::from_opts(&Opts::new(&v)).unwrap_err().0, "jls: password is required");
        let v = parse_yaml("host: x.com\nusername: a\npassword: b").unwrap();
        assert!(JlsConfig::from_plugin_opts(&Opts::new(&v)).unwrap().plugin.is_some());
    }
}
