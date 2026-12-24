//! TLS client configuration built from mihomo options (`sni`/`servername`,
//! `skip-cert-verify`, `fingerprint`, `name-cert-verify`, `alpn`,
//! `certificate`/`private-key`), backed by rustls. Root store: system CAs plus
//! the embedded Mozilla bundle, as mihomo's `component/ca` does.

use std::io;
use std::sync::{Arc, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::opts::{OptError, OptResult, Opts};

pub static EMBEDDED_CA: &[u8] = include_bytes!("../../../resources/ca-certificates.crt");

#[allow(deprecated)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    static P: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    P.get_or_init(|| {
        let p = Arc::new(rustls::crypto::ring::default_provider());
        let _ = rustls::crypto::ring::default_provider().install_default();
        p
    })
    .clone()
}

fn load_pem_certs(pem: &[u8]) -> Vec<CertificateDer<'static>> {
    let mut rd = std::io::BufReader::new(pem);
    rustls_pemfile::certs(&mut rd).filter_map(|c| c.ok()).collect()
}

/// System CAs (common file locations) + the embedded bundle.
pub fn global_roots() -> Arc<RootCertStore> {
    static R: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    R.get_or_init(|| {
        let mut store = RootCertStore::empty();
        let disable_system = std::env::var("DISABLE_SYSTEM_CA").map(|v| v == "1" || v == "true").unwrap_or(false);
        if !disable_system {
            for path in [
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/ca-bundle.pem",
                "/etc/pki/tls/cacert.pem",
                "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
                "/etc/ssl/cert.pem",
            ] {
                if let Ok(data) = std::fs::read(path) {
                    for c in load_pem_certs(&data) {
                        let _ = store.add(c);
                    }
                    break;
                }
            }
        }
        for c in load_pem_certs(EMBEDDED_CA) {
            let _ = store.add(c);
        }
        if store.is_empty() {
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        Arc::new(store)
    })
    .clone()
}

/// Roots made only of the embedded bundle (miaospeed's `MiaokoRootCAPrepare`).
pub fn embedded_roots() -> Arc<RootCertStore> {
    static R: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    R.get_or_init(|| {
        let mut store = RootCertStore::empty();
        for c in load_pem_certs(EMBEDDED_CA) {
            let _ = store.add(c);
        }
        Arc::new(store)
    })
    .clone()
}

#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &provider().signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &provider().signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider().signature_verification_algorithms.supported_schemes()
    }
}

/// Certificate pinning (`fingerprint:`) with an optional name override.
#[derive(Debug)]
struct PinVerify {
    fp: [u8; 32],
    name: Option<String>,
    roots: Arc<RootCertStore>,
}

impl ServerCertVerifier for PinVerify {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let all: Vec<&CertificateDer<'_>> = std::iter::once(end_entity).chain(intermediates.iter()).collect();
        for (i, c) in all.iter().enumerate() {
            let h: [u8; 32] = Sha256::digest(c.as_ref()).into();
            if h == self.fp {
                if i == 0 {
                    return Ok(ServerCertVerified::assertion());
                }
                // verify the chain against the pinned certificate as root
                let mut store = RootCertStore::empty();
                let _ = store.add((*c).clone().into_owned());
                let v = rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider())
                    .build()
                    .map_err(|e| rustls::Error::General(e.to_string()))?;
                let name = match &self.name {
                    Some(n) => ServerName::try_from(n.clone()).map_err(|_| rustls::Error::General("bad name".into()))?,
                    None => server_name.to_owned(),
                };
                return v.verify_server_cert(end_entity, &intermediates[..i], &name, ocsp, now);
            }
        }
        let _ = &self.roots;
        Err(rustls::Error::General("certificate fingerprints do not match".into()))
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        NoVerify.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        NoVerify.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        NoVerify.supported_verify_schemes()
    }
}

/// Verify the chain normally but against a fixed name (`name-cert-verify`).
#[derive(Debug)]
struct NameVerify {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    name: ServerName<'static>,
}

impl ServerCertVerifier for NameVerify {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner.verify_server_cert(end_entity, intermediates, &self.name, ocsp, now)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Parsed TLS client options.
#[derive(Clone, Debug, Default)]
pub struct TlsOptions {
    /// SNI / verification name; empty means "use the server host".
    pub server_name: String,
    pub skip_cert_verify: bool,
    pub fingerprint: String,
    pub name_cert_verify: String,
    pub alpn: Vec<String>,
    pub certificate: String,
    pub private_key: String,
    pub client_fingerprint: String,
    /// `ech-opts` (read by the protocols that support it, not by `from_opts`).
    pub ech: Option<crate::ech::Ech>,
}

impl TlsOptions {
    /// Read the standard keys. `sni_key` is the protocol's SNI key name
    /// (`sni` for trojan/hysteria, `servername` for vmess/vless).
    pub fn from_opts(o: &Opts<'_>, sni_key: &str) -> OptResult<TlsOptions> {
        Ok(TlsOptions {
            server_name: o.string(sni_key)?,
            skip_cert_verify: o.flag("skip-cert-verify")?,
            fingerprint: o.string("fingerprint")?,
            name_cert_verify: o.string("name-cert-verify")?,
            alpn: o.str_list("alpn")?,
            certificate: o.string("certificate")?,
            private_key: o.string("private-key")?,
            client_fingerprint: o.string("client-fingerprint")?,
            ech: None,
        })
    }

    /// Also read `ech-opts` from `o`.
    pub fn with_ech_opts(mut self, o: &Opts<'_>) -> OptResult<TlsOptions> {
        self.ech = crate::ech::parse(o)?;
        Ok(self)
    }

    pub fn build(&self) -> OptResult<TlsClient> {
        self.build_with_roots(global_roots())
    }

    pub fn build_with_roots(&self, roots: Arc<RootCertStore>) -> OptResult<TlsClient> {
        let cfg = self.client_config(&roots, None)?;
        let ech = match &self.ech {
            None => None,
            Some(e) => {
                // Validate everything else now; the ECH config list itself is
                // fetched at dial time (mihomo `ClientHandle`).
                Some(Arc::new(EchClient { ech: e.clone(), opts: self.clone(), roots, cache: Default::default() }))
            }
        };
        Ok(TlsClient { config: Arc::new(cfg), server_name: self.server_name.clone(), ech })
    }

    /// The rustls config, with ECH in `ech` mode when given (ECH implies
    /// TLS 1.3 only, as mihomo raises MinVersion/MaxVersion).
    pub fn client_config(&self, roots: &Arc<RootCertStore>, ech: Option<rustls::client::EchMode>) -> OptResult<ClientConfig> {
        let base = ClientConfig::builder_with_provider(provider());
        let builder = match ech {
            Some(mode) => base.with_ech(mode).map_err(|e| OptError(e.to_string()))?,
            None => base
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .map_err(|e| OptError(e.to_string()))?,
        };
        let verifier: Arc<dyn ServerCertVerifier> = if !self.fingerprint.is_empty() {
            let fp = parse_fingerprint(&self.fingerprint)?;
            Arc::new(PinVerify {
                fp,
                name: if self.name_cert_verify.is_empty() { None } else { Some(self.name_cert_verify.clone()) },
                roots: roots.clone(),
            })
        } else if self.skip_cert_verify {
            Arc::new(NoVerify)
        } else {
            let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(roots.clone(), provider())
                .build()
                .map_err(|e| OptError(e.to_string()))?;
            if !self.name_cert_verify.is_empty() {
                let name = ServerName::try_from(self.name_cert_verify.clone())
                    .map_err(|_| OptError(format!("invalid name-cert-verify {}", self.name_cert_verify)))?;
                Arc::new(NameVerify { inner, name })
            } else {
                inner
            }
        };
        let builder = builder.dangerous().with_custom_certificate_verifier(verifier);
        let mut cfg = if !self.certificate.is_empty() || !self.private_key.is_empty() {
            let (certs, key) = load_key_pair(&self.certificate, &self.private_key)?;
            builder.with_client_auth_cert(certs, key).map_err(|e| OptError(e.to_string()))?
        } else {
            builder.with_no_client_auth()
        };
        cfg.alpn_protocols = self.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
        cfg.enable_sni = true;
        Ok(cfg)
    }
}

/// ECH state of a `TlsClient`: rebuilds the config for each ECHConfigList.
pub struct EchClient {
    pub ech: crate::ech::Ech,
    opts: TlsOptions,
    roots: Arc<RootCertStore>,
    cache: crate::ech::EchCache<ClientConfig>,
}

impl std::fmt::Debug for EchClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EchClient").field("ech", &self.ech).finish()
    }
}

impl EchClient {
    /// The config for a handshake with SNI `name`, `adjust` applied once per
    /// distinct ECHConfigList (callers pass the same adjustment each time).
    pub async fn config_for(&self, name: &str, adjust: impl FnOnce(&mut ClientConfig)) -> io::Result<Arc<ClientConfig>> {
        let list = self.ech.config_list_for_dial(name).await?;
        self.cache.get_or_build(&list, |l| {
            let mode = crate::ech::ech_mode(l)?;
            let mut cfg = self.opts.client_config(&self.roots, Some(mode)).map_err(io::Error::from)?;
            adjust(&mut cfg);
            Ok(cfg)
        })
    }

    /// The same, for configs that are adjusted after the cache.
    pub async fn base_config_for(&self, name: &str) -> io::Result<Arc<ClientConfig>> {
        self.config_for(name, |_| {}).await
    }

    /// A fresh config with ECH for `list` (no caching).
    pub fn build(&self, list: &[u8]) -> io::Result<ClientConfig> {
        let mode = crate::ech::ech_mode(list)?;
        self.opts.client_config(&self.roots, Some(mode)).map_err(io::Error::from)
    }
}

fn parse_fingerprint(fp: &str) -> OptResult<[u8; 32]> {
    match fp {
        "chrome" | "firefox" | "safari" | "ios" | "android" | "edge" | "360" | "qq" | "random" | "randomized" => {
            return Err(OptError("`fingerprint` is used for TLS certificate pinning. If you need to specify the browser fingerprint, use `client-fingerprint`".into()))
        }
        _ => {}
    }
    let clean = fp.replace(':', "");
    let b = hex::decode(clean.trim()).map_err(|e| OptError(format!("fingerprint string decode error: {e}")))?;
    if b.len() != 32 {
        return Err(OptError("fingerprint string length error,need sha256 fingerprint".into()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&b);
    Ok(out)
}

fn read_pem_or_file(s: &str) -> Vec<u8> {
    if s.contains("-----BEGIN") {
        s.as_bytes().to_vec()
    } else {
        std::fs::read(s).unwrap_or_else(|_| s.as_bytes().to_vec())
    }
}

pub fn load_key_pair(cert: &str, key: &str) -> OptResult<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cpem = read_pem_or_file(cert);
    let kpem = read_pem_or_file(key);
    let certs = load_pem_certs(&cpem);
    if certs.is_empty() {
        return Err(OptError("tls: failed to find any PEM data in certificate input".into()));
    }
    let mut rd = std::io::BufReader::new(&kpem[..]);
    let key = rustls_pemfile::private_key(&mut rd)
        .map_err(|e| OptError(e.to_string()))?
        .ok_or_else(|| OptError("tls: failed to find any PEM data in key input".into()))?;
    Ok((certs, key))
}

/// A ready TLS client for one outbound.
#[derive(Clone)]
pub struct TlsClient {
    pub config: Arc<ClientConfig>,
    pub server_name: String,
    /// Set when `ech-opts` is enabled: `config` is then only the template
    /// without ECH, and every handshake goes through `EchClient`.
    pub ech: Option<Arc<EchClient>>,
}

impl TlsClient {
    /// Effective SNI: the configured name, or the server host.
    pub fn name_for<'a>(&'a self, host: &'a str) -> &'a str {
        if self.server_name.is_empty() {
            host
        } else {
            &self.server_name
        }
    }

    /// The config for one handshake with SNI `name` (with ECH when enabled).
    pub async fn config_for(&self, name: &str) -> io::Result<Arc<ClientConfig>> {
        match &self.ech {
            None => Ok(self.config.clone()),
            Some(e) => e.base_config_for(name).await,
        }
    }

    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(&self, host: &str, io: S) -> io::Result<TlsStream<S>> {
        self.connect_with_alpn(host, io, None).await
    }

    pub async fn connect_with_alpn<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        host: &str,
        io: S,
        alpn: Option<&[&str]>,
    ) -> io::Result<TlsStream<S>> {
        let name = self.name_for(host);
        let sn = server_name(name)?;
        let base = self.config_for(name).await?;
        let connector = match alpn {
            Some(list) => {
                let mut cfg = (*base).clone();
                cfg.alpn_protocols = list.iter().map(|a| a.as_bytes().to_vec()).collect();
                TlsConnector::from(Arc::new(cfg))
            }
            None => TlsConnector::from(base),
        };
        let r = connector.connect(sn, io).await;
        if self.ech.is_some() {
            return r.map_err(crate::ech::map_io_error);
        }
        r
    }
}

/// Convert a host into a rustls `ServerName` (IP literals send no SNI).
pub fn server_name(name: &str) -> io::Result<ServerName<'static>> {
    let n = name.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = n.parse::<std::net::IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(n.to_string()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid server name {n}")))
}

/// A default-verification client config (Go `&tls.Config{}`), with optional
/// minimum TLS 1.3 and roots override.
pub fn default_client_config(min_tls13: bool, roots: Arc<RootCertStore>, alpn: &[&str]) -> Arc<ClientConfig> {
    let versions: &[&'static rustls::SupportedProtocolVersion] =
        if min_tls13 { &[&rustls::version::TLS13] } else { &[&rustls::version::TLS13, &rustls::version::TLS12] };
    let mut cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    Arc::new(cfg)
}

/// An insecure client config (skip verification).
pub fn insecure_client_config(alpn: &[&str]) -> Arc<ClientConfig> {
    let mut cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("tls versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    Arc::new(cfg)
}

pub fn no_verify() -> Arc<dyn ServerCertVerifier> {
    Arc::new(NoVerify)
}
