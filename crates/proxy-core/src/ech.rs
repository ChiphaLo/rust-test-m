//! Encrypted Client Hello for outbound TLS and QUIC (mihomo `ech-opts`,
//! adapter/outbound/ech.go + component/ech).
//!
//! * `ech-opts.config`: a base64 ECHConfigList used as is.
//! * otherwise the list is taken from the `ech` SvcParam of the HTTPS
//!   record of the TLS server name (or `query-server-name`), asked of the
//!   system DNS servers like mihomo's `resolver.SystemResolver` (the
//!   nameservers of /etc/resolv.conf, else 114.114.114.114 and 8.8.8.8),
//!   for every handshake, with the answer cached for its TTL.
//!
//! rustls drives ECH itself; the HPKE suites it needs are provided here
//! (DHKEM(X25519, HKDF-SHA256) with HKDF-SHA256 and AES-128-GCM,
//! AES-256-GCM or ChaCha20-Poly1305, the suites Go's crypto/tls offers).

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use base64::Engine;
use rustls::client::{EchConfig, EchMode};
use rustls::crypto::hpke::{
    EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer, HpkeSuite,
};
use rustls::internal::msgs::enums::{HpkeAead, HpkeKdf, HpkeKem};
use rustls::internal::msgs::handshake::HpkeSymmetricCipherSuite;
use rustls::pki_types::EchConfigListBytes;
use sha2::Sha256;

use crate::opts::{OptError, OptResult, Opts};

// ------------------------------------------------------------ options

/// Where the ECHConfigList comes from.
#[derive(Clone, Debug)]
pub enum EchSource {
    Static(Vec<u8>),
    Dns { query_server_name: String },
}

/// Parsed `ech-opts` (only present when `enable` is set).
#[derive(Clone, Debug)]
pub struct Ech {
    pub source: Arc<EchSource>,
}

/// mihomo `ECHOptions.Parse`.
pub fn parse(o: &Opts<'_>) -> OptResult<Option<Ech>> {
    let e = o.map_or_empty("ech-opts")?;
    parse_map(&e)
}

/// The same, for an `ech-opts` map already in hand.
pub fn parse_map(e: &Opts<'_>) -> OptResult<Option<Ech>> {
    let enable = e.flag("enable")?;
    let config = e.string("config")?;
    let qsn = e.string("query-server-name")?;
    if !enable {
        return Ok(None);
    }
    let source = if config.is_empty() {
        EchSource::Dns { query_server_name: qsn }
    } else {
        EchSource::Static(
            base64::engine::general_purpose::STANDARD
                .decode(config.as_bytes())
                .map_err(|err| OptError(format!("base64 decode ech config string failed: {err}")))?,
        )
    };
    Ok(Some(Ech { source: Arc::new(source) }))
}

impl Ech {
    /// `GetEncryptedClientHelloConfigList(ctx, serverName)`.
    pub async fn config_list(&self, server_name: &str) -> io::Result<Vec<u8>> {
        match &*self.source {
            EchSource::Static(b) => Ok(b.clone()),
            EchSource::Dns { query_server_name } => {
                let host = if query_server_name.is_empty() { server_name } else { query_server_name };
                resolve_ech(host).await
            }
        }
    }

    /// The list, wrapped like mihomo's `ClientHandle` error.
    pub async fn config_list_for_dial(&self, server_name: &str) -> io::Result<Vec<u8>> {
        self.config_list(server_name)
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("resolve ECH config error: {e}")))
    }
}

/// An `EchMode` for rustls from an ECHConfigList.
pub fn ech_mode(list: &[u8]) -> io::Result<EchMode> {
    EchConfig::new(EchConfigListBytes::from(list.to_vec()), SUITES)
        .map(EchMode::Enable)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("tls: {e}")))
}

/// Go's wording for a rejected ECH (`tls: server rejected ECH`, the
/// `ECHRejectionError` text) in place of rustls'.
pub fn go_error_text(msg: &str) -> Option<String> {
    let i = msg.find("peer is incompatible: ServerRejectedEncryptedClientHello")?;
    let rest = &msg[i..];
    let end = rest.find(')').map(|j| i + j + 1).unwrap_or(msg.len());
    Some(format!("{}tls: server rejected ECH{}", &msg[..i], &msg[end..]))
}

/// The same for an io::Error.
pub fn map_io_error(e: io::Error) -> io::Error {
    match go_error_text(&e.to_string()) {
        Some(t) => io::Error::new(e.kind(), t),
        None => e,
    }
}

/// A one-entry cache of the last config built for an ECHConfigList; DNS
/// answers rarely change, so this keeps the per-dial rebuild off the hot path.
pub struct EchCache<T> {
    last: parking_lot::Mutex<Option<(Vec<u8>, Arc<T>)>>,
}

impl<T> Default for EchCache<T> {
    fn default() -> Self {
        EchCache { last: parking_lot::Mutex::new(None) }
    }
}

impl<T> EchCache<T> {
    pub fn get_or_build(&self, list: &[u8], build: impl FnOnce(&[u8]) -> io::Result<T>) -> io::Result<Arc<T>> {
        if let Some((l, v)) = &*self.last.lock() {
            if l == list {
                return Ok(v.clone());
            }
        }
        let v = Arc::new(build(list)?);
        *self.last.lock() = Some((list.to_vec(), v.clone()));
        Ok(v)
    }
}

impl<T> fmt::Debug for EchCache<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EchCache")
    }
}

// ------------------------------------------------------------ HPKE (RFC 9180)

/// The HPKE suites offered to rustls.
pub static SUITES: &[&'static dyn Hpke] = &[&X25519_AES128, &X25519_AES256, &X25519_CHACHA];

/// The suite for (kem, kdf, aead) IANA ids, if offered.
pub fn hpke_for(kem: u16, kdf: u16, aead: u16) -> Option<&'static dyn Hpke> {
    if kem != KEM_ID || kdf != KDF_ID {
        return None;
    }
    match aead {
        1 => Some(&X25519_AES128),
        2 => Some(&X25519_AES256),
        3 => Some(&X25519_CHACHA),
        _ => None,
    }
}

static X25519_AES128: DhkemX25519 = DhkemX25519 { aead: AeadKind::Aes128Gcm };
static X25519_AES256: DhkemX25519 = DhkemX25519 { aead: AeadKind::Aes256Gcm };
static X25519_CHACHA: DhkemX25519 = DhkemX25519 { aead: AeadKind::ChaCha20Poly1305 };

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AeadKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl AeadKind {
    fn id(self) -> u16 {
        match self {
            AeadKind::Aes128Gcm => 1,
            AeadKind::Aes256Gcm => 2,
            AeadKind::ChaCha20Poly1305 => 3,
        }
    }
    fn rustls_id(self) -> HpkeAead {
        match self {
            AeadKind::Aes128Gcm => HpkeAead::AES_128_GCM,
            AeadKind::Aes256Gcm => HpkeAead::AES_256_GCM,
            AeadKind::ChaCha20Poly1305 => HpkeAead::CHACHA20_POLY_1305,
        }
    }
    fn key_len(self) -> usize {
        match self {
            AeadKind::Aes128Gcm => 16,
            _ => 32,
        }
    }
}

const KEM_ID: u16 = 0x0020;
const KDF_ID: u16 = 0x0001;
const N_SECRET: usize = 32;
const N_NONCE: usize = 12;

fn hmac_sha256(key: &[u8], data: &[&[u8]]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
    for d in data {
        m.update(d);
    }
    m.finalize().into_bytes().into()
}

/// LabeledExtract(salt, label, ikm).
fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, &[b"HPKE-v1", suite_id, label, ikm])
}

/// LabeledExpand(prk, label, info, L).
fn labeled_expand(suite_id: &[u8], prk: &[u8; 32], label: &[u8], info: &[u8], out: &mut [u8]) {
    let hk = hkdf::Hkdf::<Sha256>::from_prk(prk).expect("prk length");
    let l = (out.len() as u16).to_be_bytes();
    let mut full = Vec::with_capacity(2 + 7 + suite_id.len() + label.len() + info.len());
    full.extend_from_slice(&l);
    full.extend_from_slice(b"HPKE-v1");
    full.extend_from_slice(suite_id);
    full.extend_from_slice(label);
    full.extend_from_slice(info);
    hk.expand(&full, out).expect("hkdf length");
}

fn kem_suite_id() -> [u8; 5] {
    let k = KEM_ID.to_be_bytes();
    [b'K', b'E', b'M', k[0], k[1]]
}

fn hpke_suite_id(aead: AeadKind) -> [u8; 10] {
    let k = KEM_ID.to_be_bytes();
    let f = KDF_ID.to_be_bytes();
    let a = aead.id().to_be_bytes();
    [b'H', b'P', b'K', b'E', k[0], k[1], f[0], f[1], a[0], a[1]]
}

/// DHKEM ExtractAndExpand.
fn kem_shared_secret(dh: &[u8], enc: &[u8], pk_r: &[u8]) -> [u8; N_SECRET] {
    let sid = kem_suite_id();
    let eae_prk = labeled_extract(&sid, b"", b"eae_prk", dh);
    let mut ctx = Vec::with_capacity(enc.len() + pk_r.len());
    ctx.extend_from_slice(enc);
    ctx.extend_from_slice(pk_r);
    let mut ss = [0u8; N_SECRET];
    labeled_expand(&sid, &eae_prk, b"shared_secret", &ctx, &mut ss);
    ss
}

fn x25519_public(b: &[u8]) -> Result<x25519_dalek::PublicKey, rustls::Error> {
    let a: [u8; 32] = b.try_into().map_err(|_| rustls::Error::General("hpke: bad X25519 public key".into()))?;
    Ok(x25519_dalek::PublicKey::from(a))
}

fn x25519_dh(sk: &x25519_dalek::StaticSecret, pk: &x25519_dalek::PublicKey) -> Result<[u8; 32], rustls::Error> {
    let dh = sk.diffie_hellman(pk);
    if !dh.was_contributory() {
        return Err(rustls::Error::General("hpke: X25519 produced the all-zero value".into()));
    }
    Ok(dh.to_bytes())
}

/// Encap(pkR) with a given ephemeral key (deterministic for tests).
fn encap_with(sk_e: &x25519_dalek::StaticSecret, pk_r: &[u8]) -> Result<(Vec<u8>, [u8; N_SECRET]), rustls::Error> {
    let pk_r_key = x25519_public(pk_r)?;
    let enc = x25519_dalek::PublicKey::from(sk_e).to_bytes().to_vec();
    let dh = x25519_dh(sk_e, &pk_r_key)?;
    Ok((enc.clone(), kem_shared_secret(&dh, &enc, pk_r)))
}

fn decap(enc: &[u8], sk_r: &[u8]) -> Result<[u8; N_SECRET], rustls::Error> {
    let sk: [u8; 32] = sk_r.try_into().map_err(|_| rustls::Error::General("hpke: bad X25519 private key".into()))?;
    let sk = x25519_dalek::StaticSecret::from(sk);
    let pk_e = x25519_public(enc)?;
    let dh = x25519_dh(&sk, &pk_e)?;
    let pk_r = x25519_dalek::PublicKey::from(&sk).to_bytes();
    Ok(kem_shared_secret(&dh, enc, &pk_r))
}

/// The base-mode key schedule: (key, base_nonce).
fn key_schedule(aead: AeadKind, shared_secret: &[u8; N_SECRET], info: &[u8]) -> Context {
    let sid = hpke_suite_id(aead);
    let psk_id_hash = labeled_extract(&sid, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(&sid, b"", b"info_hash", info);
    let mut ksc = Vec::with_capacity(65);
    ksc.push(0u8); // mode_base
    ksc.extend_from_slice(&psk_id_hash);
    ksc.extend_from_slice(&info_hash);
    let secret = labeled_extract(&sid, shared_secret, b"secret", b"");
    let mut key = vec![0u8; aead.key_len()];
    labeled_expand(&sid, &secret, b"key", &ksc, &mut key);
    let mut base_nonce = [0u8; N_NONCE];
    labeled_expand(&sid, &secret, b"base_nonce", &ksc, &mut base_nonce);
    Context { aead, key, base_nonce, seq: 0 }
}

struct Context {
    aead: AeadKind,
    key: Vec<u8>,
    base_nonce: [u8; N_NONCE],
    seq: u64,
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HpkeContext").field("aead", &self.aead).field("seq", &self.seq).finish()
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        for b in self.key.iter_mut() {
            *b = 0;
        }
    }
}

impl Context {
    fn nonce(&mut self) -> Result<[u8; N_NONCE], rustls::Error> {
        if self.seq == u64::MAX {
            return Err(rustls::Error::General("hpke: message limit reached".into()));
        }
        let mut n = self.base_nonce;
        for (i, b) in self.seq.to_be_bytes().iter().enumerate() {
            n[N_NONCE - 8 + i] ^= b;
        }
        self.seq += 1;
        Ok(n)
    }

    fn seal(&mut self, aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let n = self.nonce()?;
        let p = Payload { msg: pt, aad };
        let r = match self.aead {
            AeadKind::Aes128Gcm => aes_gcm::Aes128Gcm::new_from_slice(&self.key).unwrap().encrypt(&n.into(), p),
            AeadKind::Aes256Gcm => aes_gcm::Aes256Gcm::new_from_slice(&self.key).unwrap().encrypt(&n.into(), p),
            AeadKind::ChaCha20Poly1305 => {
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key).unwrap().encrypt(&n.into(), p)
            }
        };
        r.map_err(|_| rustls::Error::General("hpke: seal failed".into()))
    }

    fn open(&mut self, aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let n = self.nonce()?;
        let p = Payload { msg: ct, aad };
        let r = match self.aead {
            AeadKind::Aes128Gcm => aes_gcm::Aes128Gcm::new_from_slice(&self.key).unwrap().decrypt(&n.into(), p),
            AeadKind::Aes256Gcm => aes_gcm::Aes256Gcm::new_from_slice(&self.key).unwrap().decrypt(&n.into(), p),
            AeadKind::ChaCha20Poly1305 => {
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key).unwrap().decrypt(&n.into(), p)
            }
        };
        r.map_err(|_| rustls::Error::DecryptError)
    }
}

impl HpkeSealer for Context {
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        Context::seal(self, aad, plaintext)
    }
}

impl HpkeOpener for Context {
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        Context::open(self, aad, ciphertext)
    }
}

#[derive(Debug)]
struct DhkemX25519 {
    aead: AeadKind,
}

fn random_secret() -> x25519_dalek::StaticSecret {
    let mut b = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    x25519_dalek::StaticSecret::from(b)
}

impl Hpke for DhkemX25519 {
    fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Vec<u8>), rustls::Error> {
        let (enc, mut ctx) = self.setup_sealer_inner(info, pub_key)?;
        let ct = ctx.seal(aad, plaintext)?;
        Ok((enc, ct))
    }

    fn setup_sealer(
        &self,
        info: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer + 'static>), rustls::Error> {
        let (enc, ctx) = self.setup_sealer_inner(info, pub_key)?;
        Ok((enc, Box::new(ctx)))
    }

    fn open(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> Result<Vec<u8>, rustls::Error> {
        let ss = decap(&enc.0, secret_key.secret_bytes())?;
        key_schedule(self.aead, &ss, info).open(aad, ciphertext)
    }

    fn setup_opener(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> Result<Box<dyn HpkeOpener + 'static>, rustls::Error> {
        let ss = decap(&enc.0, secret_key.secret_bytes())?;
        Ok(Box::new(key_schedule(self.aead, &ss, info)))
    }

    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), rustls::Error> {
        let sk = random_secret();
        let pk = x25519_dalek::PublicKey::from(&sk).to_bytes().to_vec();
        Ok((HpkePublicKey(pk), HpkePrivateKey::from(sk.to_bytes().to_vec())))
    }

    fn suite(&self) -> HpkeSuite {
        HpkeSuite {
            kem: HpkeKem::DHKEM_X25519_HKDF_SHA256,
            sym: HpkeSymmetricCipherSuite { kdf_id: HpkeKdf::HKDF_SHA256, aead_id: self.aead.rustls_id() },
        }
    }
}

impl DhkemX25519 {
    fn setup_sealer_inner(&self, info: &[u8], pk: &HpkePublicKey) -> Result<(EncapsulatedSecret, Context), rustls::Error> {
        let (enc, ss) = encap_with(&random_secret(), &pk.0)?;
        Ok((EncapsulatedSecret(enc), key_schedule(self.aead, &ss, info)))
    }
}

// ------------------------------------------------------------ DNS (HTTPS RR)

const TYPE_HTTPS: u16 = 65;
const SVC_ECH: u16 = 5;
const DNS_TIMEOUT: Duration = Duration::from_secs(5); // resolver.DefaultDNSTimeout

struct Cached {
    list: Vec<u8>,
    expire: Instant,
}

fn cache() -> &'static parking_lot::Mutex<HashMap<String, Cached>> {
    static C: OnceLock<parking_lot::Mutex<HashMap<String, Cached>>> = OnceLock::new();
    C.get_or_init(Default::default)
}

/// `SystemResolver.ResolveECH`: the HTTPS record's `ech` value for `host`.
pub async fn resolve_ech(host: &str) -> io::Result<Vec<u8>> {
    let key = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some(c) = cache().lock().get(&key) {
        if c.expire > Instant::now() {
            return Ok(c.list.clone());
        }
    }
    let servers = system_nameservers();
    let (list, ttl) = tokio::time::timeout(DNS_TIMEOUT, query_any(&servers, &key))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "all DNS requests failed, first error: context deadline exceeded"))??;
    cache().lock().insert(key, Cached { list: list.clone(), expire: Instant::now() + Duration::from_secs(ttl.max(1) as u64) });
    Ok(list)
}

/// Nameservers of /etc/resolv.conf (dns/system_posix.go), else mihomo's
/// `defaultNS`.
pub fn system_nameservers() -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Ok(s) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in s.lines() {
            if line.starts_with(';') || line.starts_with('#') {
                continue;
            }
            let mut f = line.split_whitespace();
            if f.next() == Some("nameserver") {
                if let Some(a) = f.next() {
                    let a = a.split('%').next().unwrap_or(a);
                    if let Ok(ip) = a.parse::<IpAddr>() {
                        out.push(SocketAddr::new(ip, 53));
                    }
                }
            }
        }
    }
    if out.is_empty() {
        out.push("114.114.114.114:53".parse().unwrap());
        out.push("8.8.8.8:53".parse().unwrap());
    }
    out
}

/// `batchExchange`: ask every server at once, take the first good answer.
async fn query_any(servers: &[SocketAddr], host: &str) -> io::Result<(Vec<u8>, u32)> {
    let mut set = tokio::task::JoinSet::new();
    for &s in servers {
        let host = host.to_string();
        set.spawn(async move { query_one(s, &host).await });
    }
    let mut first: Option<io::Error> = None;
    while let Some(r) = set.join_next().await {
        match r {
            Ok(Ok(msg)) => match parse_https_ech(&msg) {
                Ok(v) => return Ok(v),
                Err(e) => return Err(e),
            },
            Ok(Err(e)) => {
                first.get_or_insert(e);
            }
            Err(e) => {
                first.get_or_insert(io::Error::other(e.to_string()));
            }
        }
    }
    let e = first.map(|e| e.to_string()).unwrap_or_default();
    Err(io::Error::other(format!("all DNS requests failed, first error: {e}")))
}

fn build_query(host: &str, id: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in host.split('.') {
        if label.is_empty() {
            continue;
        }
        let l = label.as_bytes();
        q.push(l.len().min(63) as u8);
        q.extend_from_slice(&l[..l.len().min(63)]);
    }
    q.push(0);
    q.extend_from_slice(&TYPE_HTTPS.to_be_bytes());
    q.extend_from_slice(&[0, 1]);
    q
}

async fn query_one(server: SocketAddr, host: &str) -> io::Result<Vec<u8>> {
    let id: u16 = rand::random();
    let q = build_query(host, id);
    let bind: SocketAddr = if server.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let sock = tokio::net::UdpSocket::bind(bind).await?;
    sock.connect(server).await?;
    sock.send(&q).await?;
    let mut buf = vec![0u8; 65535];
    let msg = loop {
        let n = sock.recv(&mut buf).await?;
        if n >= 12 && buf[0..2] == id.to_be_bytes() {
            break buf[..n].to_vec();
        }
    };
    let msg = if msg[2] & 0x02 != 0 {
        // Truncated: ask again over TCP.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut t = tokio::net::TcpStream::connect(server).await?;
        let mut req = (q.len() as u16).to_be_bytes().to_vec();
        req.extend_from_slice(&q);
        t.write_all(&req).await?;
        let mut l = [0u8; 2];
        t.read_exact(&mut l).await?;
        let mut m = vec![0u8; u16::from_be_bytes(l) as usize];
        t.read_exact(&mut m).await?;
        m
    } else {
        msg
    };
    let rcode = msg[3] & 0x0f;
    if rcode == 2 || rcode == 5 {
        return Err(io::Error::other(format!(
            "server failure: {}",
            if rcode == 2 { "SERVFAIL" } else { "REFUSED" }
        )));
    }
    Ok(msg)
}

fn skip_name(b: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let l = *b.get(i)? as usize;
        if l == 0 {
            return Some(i + 1);
        }
        if l & 0xc0 == 0xc0 {
            return Some(i + 2);
        }
        i += 1 + l;
    }
}

/// The first `ech` SvcParam of the HTTPS answers, with the record's TTL.
pub fn parse_https_ech(b: &[u8]) -> io::Result<(Vec<u8>, u32)> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "dns: bad response");
    if b.len() < 12 {
        return Err(bad());
    }
    let qd = u16::from_be_bytes([b[4], b[5]]) as usize;
    let an = u16::from_be_bytes([b[6], b[7]]) as usize;
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(b, i).ok_or_else(bad)? + 4;
    }
    for _ in 0..an {
        i = skip_name(b, i).ok_or_else(bad)?;
        let h = b.get(i..i + 10).ok_or_else(bad)?;
        let t = u16::from_be_bytes([h[0], h[1]]);
        let ttl = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
        let rdlen = u16::from_be_bytes([h[8], h[9]]) as usize;
        i += 10;
        let rd = b.get(i..i + rdlen).ok_or_else(bad)?;
        i += rdlen;
        if t != TYPE_HTTPS || rd.len() < 3 {
            continue;
        }
        // SvcPriority, TargetName (uncompressed), SvcParams.
        let mut j = 2;
        loop {
            let l = *rd.get(j).ok_or_else(bad)? as usize;
            j += 1;
            if l == 0 {
                break;
            }
            if l & 0xc0 == 0xc0 {
                j += 1;
                break;
            }
            j += l;
        }
        while j + 4 <= rd.len() {
            let key = u16::from_be_bytes([rd[j], rd[j + 1]]);
            let len = u16::from_be_bytes([rd[j + 2], rd[j + 3]]) as usize;
            j += 4;
            let v = rd.get(j..j + len).ok_or_else(bad)?;
            j += len;
            if key == SVC_ECH {
                return Ok((v.to_vec(), ttl));
            }
        }
    }
    Err(io::Error::new(io::ErrorKind::NotFound, "no ECH config found in DNS records"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    /// RFC 9180 A.1.1 (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, base mode).
    #[test]
    fn rfc9180_a1_base() {
        let info = unhex("4f6465206f6e2061204772656369616e2055726e");
        let sk_e: [u8; 32] = unhex("52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736").try_into().unwrap();
        let pk_r = unhex("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d");
        let sk_r = unhex("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8");
        let (enc, ss) = encap_with(&x25519_dalek::StaticSecret::from(sk_e), &pk_r).unwrap();
        assert_eq!(enc, unhex("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431"));
        assert_eq!(ss.to_vec(), unhex("fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc"));
        let mut ctx = key_schedule(AeadKind::Aes128Gcm, &ss, &info);
        assert_eq!(ctx.key, unhex("4531685d41d65f03dc48f6b8302c05b0"));
        assert_eq!(ctx.base_nonce.to_vec(), unhex("56d890e5accaaf011cff4b7d"));
        let pt = unhex("4265617574792069732074727574682c20747275746820626561757479");
        let aad0 = unhex("436f756e742d30");
        let ct0 = ctx.seal(&aad0, &pt).unwrap();
        assert_eq!(
            ct0,
            unhex("f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a")
        );
        let aad1 = unhex("436f756e742d31");
        let ct1 = ctx.seal(&aad1, &pt).unwrap();
        assert_eq!(
            ct1,
            unhex("af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84")
        );
        // Receiver side.
        let ss2 = decap(&enc, &sk_r).unwrap();
        assert_eq!(ss2, ss);
        let mut o = key_schedule(AeadKind::Aes128Gcm, &ss2, &info);
        assert_eq!(o.open(&aad0, &ct0).unwrap(), pt);
        assert_eq!(o.open(&aad1, &ct1).unwrap(), pt);
    }

    /// The DNS path end to end: a local server answering the HTTPS query
    /// (one SERVFAIL server beside it, as batchExchange skips those).
    #[tokio::test]
    async fn dns_https_query() {
        async fn fake(rcode: u8) -> SocketAddr {
            let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let a = s.local_addr().unwrap();
            tokio::spawn(async move {
                let mut b = [0u8; 512];
                loop {
                    let (n, from) = s.recv_from(&mut b).await.unwrap();
                    let q = &b[..n];
                    assert_eq!(&q[n - 4..], &[0, 65, 0, 1], "HTTPS IN query");
                    let mut m = q.to_vec();
                    m[2] = 0x81;
                    m[3] = 0x80 | rcode;
                    if rcode == 0 {
                        m[7] = 1;
                        m.extend_from_slice(&[0xc0, 0x0c, 0, 65, 0, 1, 0, 0, 1, 44]);
                        let rd = [&[0u8, 1, 0][..], &[0, 5, 0, 4, 9, 8, 7, 6]].concat();
                        m.extend_from_slice(&(rd.len() as u16).to_be_bytes());
                        m.extend_from_slice(&rd);
                    }
                    s.send_to(&m, from).await.unwrap();
                }
            });
            a
        }
        let bad = fake(2).await;
        let good = fake(0).await;
        let (list, ttl) = query_any(&[bad, good], "ech.example").await.unwrap();
        assert_eq!((list, ttl), (vec![9, 8, 7, 6], 300));
        let e = query_any(&[bad], "ech.example").await.unwrap_err().to_string();
        assert!(e.starts_with("all DNS requests failed, first error: server failure: SERVFAIL"), "{e}");
    }

    #[test]
    fn rejection_text() {
        assert_eq!(
            go_error_text("x: peer is incompatible: ServerRejectedEncryptedClientHello(None) y").unwrap(),
            "x: tls: server rejected ECH y"
        );
        assert!(go_error_text("other").is_none());
    }

    #[test]
    fn suites_roundtrip() {
        for s in SUITES {
            let (pk, sk) = s.generate_key_pair().unwrap();
            let (enc, ct) = s.seal(b"info", b"aad", b"hello", &pk).unwrap();
            assert_eq!(s.open(&enc, b"info", b"aad", &ct, &sk).unwrap(), b"hello");
            assert!(s.open(&enc, b"info", b"aaX", &ct, &sk).is_err());
        }
    }

    #[test]
    fn mihomo_generated_config_is_accepted() {
        // `mihomo generate ech-keypair cloudflare-ech.com`
        let list = base64::engine::general_purpose::STANDARD
            .decode("AE3+DQBJAAAgACC5X7gTbxfB4GTukajRKyRAS0Md5yoKR1BO5d9EojU2QwAMAAEAAQABAAIAAQADABJjbG91ZGZsYXJlLWVjaC5jb20AAA==")
            .unwrap();
        ech_mode(&list).unwrap();
        assert!(ech_mode(b"\x00\x01\x00").is_err());
    }

    #[test]
    fn https_record_ech_param() {
        // Answer: example.com HTTPS 1 . alpn=h2 ech=AQID
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        let q = build_query("example.com", 0x1234);
        m.extend_from_slice(&q[12..]);
        m.extend_from_slice(&[0xc0, 0x0c, 0, 65, 0, 1, 0, 0, 0, 60]);
        let rd = [&[0u8, 1, 0][..], &[0, 1, 0, 3, 2, b'h', b'2'], &[0, 5, 0, 3, 1, 2, 3]].concat();
        m.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        m.extend_from_slice(&rd);
        assert_eq!(parse_https_ech(&m).unwrap(), (vec![1, 2, 3], 60));
        m[7] = 0;
        assert_eq!(parse_https_ech(&m).unwrap_err().to_string(), "no ECH config found in DNS records");
    }
}
