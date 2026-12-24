//! SSH outbound (mihomo `adapter/outbound/ssh.go`, built on
//! golang.org/x/crypto/ssh via metacubex/ssh): one SSH connection per
//! outbound, cached and shared, with a `direct-tcpip` channel per dial.
//! UDP is unsupported, like mihomo.

pub mod keys;

use std::borrow::Cow;
use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use proxy_core::addr::join_host_port;
use proxy_core::dialer::{connect_tcp, DialOpts};
use proxy_core::outbound::io_err;
use proxy_core::{Address, ArcOutbound, BoxStream, OptError, OptResult, Opts, Outbound, OutboundInfo};
use russh::client::{self, AuthResult, Handle};
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{cipher, kex, mac, Preferred, SshId};
use tokio::sync::Mutex;

pub struct Ssh {
    info: OutboundInfo,
    server: String,
    port: u16,
    user: String,
    password: String,
    key: Option<Arc<PrivateKey>>,
    pins: Arc<Vec<Vec<u8>>>,
    config: Arc<client::Config>,
    dial: DialOpts,
    client: Mutex<Option<Arc<Handle<Checker>>>>,
}

/// `HostKeyCallback`: `InsecureIgnoreHostKey`, or the pinned `host-key` list.
pub struct Checker {
    pins: Arc<Vec<Vec<u8>>>,
}

#[derive(Debug)]
pub enum SshError {
    Russh(russh::Error),
    HostKey(String),
}

impl From<russh::Error> for SshError {
    fn from(e: russh::Error) -> Self {
        SshError::Russh(e)
    }
}

impl std::fmt::Display for SshError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SshError::Russh(e) => write!(f, "ssh: handshake failed: {e}"),
            SshError::HostKey(m) => write!(f, "ssh: handshake failed: {m}"),
        }
    }
}

impl client::Handler for Checker {
    type Error = SshError;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        if self.pins.is_empty() {
            return Ok(true);
        }
        let (typ, blob) = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                (key.algorithm().as_str().to_string(), key.to_bytes().map_err(|e| SshError::HostKey(e.to_string()))?)
            }
            PublicKeyOrCertificate::Certificate(c) => {
                (c.algorithm().to_certificate_type(), c.to_bytes().map_err(|e| SshError::HostKey(e.to_string()))?)
            }
        };
        if self.pins.contains(&blob) {
            return Ok(true);
        }
        Err(SshError::HostKey(format!(
            "host key mismatch, server send :{typ} {}",
            base64::engine::general_purpose::STANDARD.encode(&blob)
        )))
    }
}

/// x/crypto `defaultKexAlgos` (+ the extension pseudo-algorithms it sends).
const KEX: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::DH_G14_SHA256,
    kex::DH_G14_SHA1,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];

/// x/crypto `defaultCiphers`.
const CIPHERS: &[cipher::Name] = &[
    cipher::AES_128_GCM,
    cipher::AES_256_GCM,
    cipher::CHACHA20_POLY1305,
    cipher::AES_128_CTR,
    cipher::AES_192_CTR,
    cipher::AES_256_CTR,
];

/// x/crypto `defaultMACs` (hmac-sha1-96 is not implemented by russh).
const MACS: &[mac::Name] = &[mac::HMAC_SHA256_ETM, mac::HMAC_SHA512_ETM, mac::HMAC_SHA256, mac::HMAC_SHA512, mac::HMAC_SHA1];

/// Map a host key algorithm name to russh's; `None` for names russh does not
/// implement (x/crypto would still offer them, and the server ignores them).
fn host_key_algo(name: &str) -> Option<Algorithm> {
    Some(match name {
        "ssh-ed25519" => Algorithm::Ed25519,
        "ecdsa-sha2-nistp256" => Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 },
        "ecdsa-sha2-nistp384" => Algorithm::Ecdsa { curve: EcdsaCurve::NistP384 },
        "ecdsa-sha2-nistp521" => Algorithm::Ecdsa { curve: EcdsaCurve::NistP521 },
        "rsa-sha2-256" => Algorithm::Rsa { hash: Some(HashAlg::Sha256) },
        "rsa-sha2-512" => Algorithm::Rsa { hash: Some(HashAlg::Sha512) },
        "ssh-rsa" => Algorithm::Rsa { hash: None },
        _ => return None,
    })
}

/// x/crypto `defaultHostKeyAlgos` without certificate and DSA entries.
const DEFAULT_HOST_KEY_ALGOS: &[&str] = &[
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-256",
    "rsa-sha2-512",
    "ssh-rsa",
    "ssh-ed25519",
];

fn cert_algo(name: &str) -> Option<Algorithm> {
    let base = match name {
        "rsa-sha2-256-cert-v01@openssh.com" => "rsa-sha2-256",
        "rsa-sha2-512-cert-v01@openssh.com" => "rsa-sha2-512",
        "ssh-rsa-cert-v01@openssh.com" => "ssh-rsa",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com" => "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com" => "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521-cert-v01@openssh.com" => "ecdsa-sha2-nistp521",
        "ssh-ed25519-cert-v01@openssh.com" => "ssh-ed25519",
        _ => return None,
    };
    host_key_algo(base)
}

/// Go `ssh.ParseAuthorizedKey`: the wire blob of the first key in `text`.
pub fn parse_authorized_key(text: &str) -> Option<Vec<u8>> {
    let b64 = base64::engine::general_purpose::STANDARD;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        // "type base64 [comment]" or "options type base64 [comment]"
        for start in [1usize, 2] {
            if let Some(f) = fields.get(start) {
                if let Ok(blob) = b64.decode(f) {
                    if russh::keys::PublicKey::from_bytes(&blob).is_ok() {
                        return Some(blob);
                    }
                }
            }
        }
    }
    None
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let name = o.req_str("name")?;
    let server = o.req_str("server")?;
    let port = o.req_port("port")?;
    let user = o.req_str("username")?;
    let password = o.string("password")?;
    let private_key = o.string("private-key")?;
    let passphrase = o.string("private-key-passphrase")?;
    let host_keys = o.str_list("host-key")?;
    let host_key_algorithms = o.str_list("host-key-algorithms")?;
    let dial = DialOpts::from_opts(o)?;
    let addr = join_host_port(&server, port);

    let key = if private_key.is_empty() {
        None
    } else {
        let text = if private_key.contains("PRIVATE KEY") {
            private_key.clone()
        } else {
            keys::read_key_file(&private_key).map_err(OptError)?
        };
        Some(Arc::new(keys::parse_private_key(text.as_bytes(), &passphrase).map_err(OptError)?))
    };

    let mut pins = Vec::new();
    for hk in &host_keys {
        match parse_authorized_key(hk) {
            Some(b) => pins.push(b),
            // fmt.Errorf("parse host key :%s", key) with a nil key
            None => return Err(OptError("parse host key :%!s(<nil>)".into())),
        }
    }

    let mut preferred = Preferred {
        kex: Cow::Borrowed(KEX),
        cipher: Cow::Borrowed(CIPHERS),
        mac: Cow::Borrowed(MACS),
        compression: Cow::Borrowed(&[russh::compression::NONE]),
        ..Default::default()
    };
    if host_key_algorithms.is_empty() {
        preferred.key = Cow::Owned(DEFAULT_HOST_KEY_ALGOS.iter().filter_map(|n| host_key_algo(n)).collect());
        preferred.host_key_certificates = Cow::Owned(Vec::new());
    } else {
        preferred.key = Cow::Owned(host_key_algorithms.iter().filter_map(|n| host_key_algo(n)).collect());
        preferred.host_key_certificates = Cow::Owned(host_key_algorithms.iter().filter_map(|n| cert_algo(n)).collect());
    }

    // config.ClientVersion: a random OpenSSH 7.x / 8.x banner
    let version = if rand::random::<bool>() {
        format!("SSH-2.0-OpenSSH_7.{}", rand::random::<u32>() % 10)
    } else {
        format!("SSH-2.0-OpenSSH_8.{}", rand::random::<u32>() % 9)
    };
    let mut config = client::Config::default();
    config.client_id = SshId::Standard(Cow::Owned(version));
    config.preferred = preferred;
    // larger than x/crypto's 2 MiB so long fat links are not window bound
    config.window_size = 8 << 20;
    config.maximum_packet_size = 32768;
    config.channel_buffer_size = 256;
    config.inactivity_timeout = None;
    config.keepalive_interval = None;
    config.nodelay = true;

    Ok(Arc::new(Ssh {
        info: OutboundInfo { name, addr, kind: "Ssh", udp: false },
        server,
        port,
        user,
        password,
        key,
        pins: Arc::new(pins),
        config: Arc::new(config),
        dial,
        client: Mutex::new(None),
    }))
}

impl Ssh {
    async fn connect(&self) -> io::Result<Arc<Handle<Checker>>> {
        let mut guard = self.client.lock().await;
        if let Some(h) = guard.as_ref() {
            if !h.is_closed() {
                return Ok(h.clone());
            }
            *guard = None;
        }
        if self.config.preferred.key.is_empty() && self.config.preferred.host_key_certificates.is_empty() {
            return Err(io_err("ssh: handshake failed: ssh: no common algorithm for host key"));
        }
        let tcp = connect_tcp(&self.server, self.port, &self.dial).await?;
        let _ = tcp.set_nodelay(true);
        let checker = Checker { pins: self.pins.clone() };
        let mut h = client::connect_stream(self.config.clone(), tcp, checker).await.map_err(|e| io_err(e.to_string()))?;
        self.authenticate(&mut h).await?;
        let h = Arc::new(h);
        *guard = Some(h.clone());
        Ok(h)
    }

    /// `config.Auth`: public key first, then password (in mihomo's order).
    async fn authenticate(&self, h: &mut Handle<Checker>) -> io::Result<()> {
        let fail = |e: russh::Error| io_err(format!("ssh: handshake failed: {e}"));
        let mut attempted = vec!["none"];
        if let Some(key) = &self.key {
            attempted.push("publickey");
            let hash = if key.algorithm().is_rsa() { h.best_supported_rsa_hash().await.map_err(fail)?.flatten() } else { None };
            let r = h.authenticate_publickey(self.user.clone(), PrivateKeyWithHashAlg::new(key.clone(), hash)).await.map_err(fail)?;
            if matches!(r, AuthResult::Success) {
                return Ok(());
            }
        }
        if !self.password.is_empty() {
            attempted.push("password");
            let r = h.authenticate_password(self.user.clone(), self.password.clone()).await.map_err(fail)?;
            if matches!(r, AuthResult::Success) {
                return Ok(());
            }
        }
        if self.key.is_none() && self.password.is_empty() {
            let r = h.authenticate_none(self.user.clone()).await.map_err(fail)?;
            if matches!(r, AuthResult::Success) {
                return Ok(());
            }
        }
        Err(io_err(format!(
            "ssh: handshake failed: ssh: unable to authenticate, attempted methods [{}], no supported methods remain",
            attempted.join(" ")
        )))
    }
}

#[async_trait]
impl Outbound for Ssh {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        let (host, port) = (dst.host(), dst.port() as u32);
        for attempt in 0..2 {
            let h = self.connect().await?;
            match h.channel_open_direct_tcpip(host.clone(), port, "0.0.0.0", 0).await {
                Ok(ch) => return Ok(Box::new(ch.into_stream())),
                Err(e) => {
                    // a cached connection that died since: reconnect once
                    if attempt == 0 && h.is_closed() {
                        continue;
                    }
                    return Err(match e {
                        russh::Error::ChannelOpenFailure(r) => {
                            io_err(format!("ssh: rejected: {} ({:?})", reason_code(&r), r))
                        }
                        other => io_err(other.to_string()),
                    });
                }
            }
        }
        Err(io_err("ssh: connection closed"))
    }
}

fn reason_code(r: &russh::ChannelOpenFailure) -> &'static str {
    match r {
        russh::ChannelOpenFailure::AdministrativelyProhibited => "administratively prohibited",
        russh::ChannelOpenFailure::ConnectFailed => "connect failed",
        russh::ChannelOpenFailure::UnknownChannelType => "unknown channel type",
        russh::ChannelOpenFailure::ResourceShortage => "resource shortage",
        _ => "unknown reason",
    }
}
