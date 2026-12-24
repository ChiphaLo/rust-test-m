//! `openvpn` options: mihomo's OpenVPNOption with ClientConfig.Prepare's
//! normalization and checks, cipher negotiation, the options / peer-info
//! strings of key method 2, and the TLS client configuration.

use std::sync::Arc;
use std::time::Duration;

use proxy_core::{OptError, OptResult, Opts};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};

use super::proto::{self, Digest};

pub const SUPPORTED_CIPHERS: [&str; 7] = ["AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "AES-128-CBC", "AES-192-CBC", "AES-256-CBC", "CHACHA20-POLY1305"];

#[derive(Clone, Debug, Default)]
pub struct Config {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub proto: String,
    pub dev: String,
    pub cipher: String,
    pub data_ciphers: Vec<String>,
    pub fallback_cipher: String,
    pub auth: String,
    pub comp_lzo: String,
    pub ca: String,
    pub cert: String,
    pub key: String,
    pub tls_auth: String,
    pub key_direction: String,
    pub tls_crypt: String,
    pub tls_crypt_v2: String,
    pub username: String,
    pub password: String,
    /// Sorted by key.
    pub peer_info: Vec<(String, String)>,
    pub ping: Duration,
    pub ping_restart: Duration,
    pub transition_window: Option<Duration>,
    pub handshake_timeout: Duration,
    pub mtu: usize,
    pub remote_dns: bool,
    pub dns: Vec<String>,
    /// ip-stack congestion-controller (lower case).
    pub congestion: String,

    // filled by prepare()
    pub tls_auth_key: Vec<u8>,
    pub tls_crypt_key: Vec<u8>,
    pub tls_crypt_v2_key: Vec<u8>,
    pub tls_crypt_v2_wrapped: Vec<u8>,
}

fn err(s: impl Into<String>) -> OptError {
    OptError(s.into())
}

pub fn normalize_cipher(c: &str) -> String {
    let u = c.trim().to_ascii_uppercase();
    match u.as_str() {
        "" => "AES-128-GCM".into(),
        "AES-CBC" => "AES-128-CBC".into(),
        _ => u,
    }
}

pub fn normalize_auth(a: &str) -> String {
    let u = a.trim().to_ascii_uppercase();
    match u.as_str() {
        "" => "SHA256".into(),
        "SHA-1" => "SHA1".into(),
        _ => u,
    }
}

fn supported_cipher(c: &str) -> bool {
    SUPPORTED_CIPHERS.contains(&c)
}

/// mihomo NewOpenVPN + ClientConfig.Prepare.
pub fn parse(o: &Opts<'_>) -> OptResult<Config> {
    let mut c = Config {
        name: o.req_str("name")?,
        server: o.req_str("server")?,
        proto: o.string("proto")?,
        dev: o.string("dev")?,
        cipher: o.string("cipher")?,
        data_ciphers: o.str_list("data-ciphers")?,
        fallback_cipher: o.string("data-ciphers-fallback")?,
        auth: o.string("auth")?,
        comp_lzo: o.string("comp-lzo")?,
        ca: o.req_str("ca")?,
        cert: o.string("cert")?,
        key: o.string("key")?,
        tls_auth: o.string("tls-auth")?,
        key_direction: o.string("key-direction")?,
        tls_crypt: o.string("tls-crypt")?,
        tls_crypt_v2: o.string("tls-crypt-v2")?,
        username: o.string("username")?,
        password: o.string("password")?,
        remote_dns: o.flag("remote-dns-resolve")?,
        dns: o.str_list("dns")?,
        ..Default::default()
    };
    let port = o.req_int("port")?;
    let mut pi = o.string_map("peer-info")?;
    pi.sort();
    c.peer_info = pi;
    let ping = o.int_or("ping", 0)?;
    let ping_restart = o.int_or("ping-restart", 0)?;
    let handshake = o.int_or("handshake-timeout", 0)?;
    let mtu = o.int_or("mtu", 0)?;
    let _udp = o.flag("udp")?;
    if handshake < 0 {
        return Err(err("openvpn handshake timeout must be non-negative"));
    }
    c.handshake_timeout = Duration::from_secs(handshake as u64);
    if o.get("tran-window").is_some() {
        let tw = o.int_or("tran-window", 0)?;
        if tw < 0 {
            return Err(err("openvpn tran-window must be non-negative"));
        }
        if tw > i64::MAX / 1_000_000_000 {
            return Err(err("openvpn tran-window is too large"));
        }
        c.transition_window = Some(Duration::from_secs(tw as u64));
    }
    let ipstack = o.map_or_empty("ip-stack")?;
    let mode = ipstack.string("mode")?.to_ascii_lowercase();
    match mode.as_str() {
        "" | "auto" | "mips" => {}
        "gvisor" => return Err(err("gVisor IP stack requires the with_gvisor build tag")),
        m => return Err(err(format!("invalid IP stack mode {m:?}; expected auto, gvisor, or mips"))),
    }
    let congestion = ipstack.string("congestion-controller")?.to_ascii_lowercase();
    match congestion.as_str() {
        "" | "cubic" | "reno" | "bbr" | "bbr3" => {}
        x => return Err(err(format!("invalid IP stack congestion controller {x:?}; expected cubic, reno, bbr, or bbr3"))),
    }
    c.congestion = congestion;
    // Go converts with uint16(option.Port) and time.Duration(n) * time.Second
    c.port = port as u16;
    c.ping = if ping < 0 { Duration::ZERO } else { Duration::from_secs(ping as u64) };
    c.ping_restart = if ping_restart < 0 { Duration::ZERO } else { Duration::from_secs(ping_restart as u64) };
    c.mtu = if mtu == 0 { 1500 } else { (mtu.clamp(576, 65535)) as usize };
    prepare(&mut c, ping < 0, ping_restart < 0)?;
    Ok(c)
}

fn is_pem(s: &str) -> bool {
    proto::pem_decode(s).is_some()
}

fn prepare(c: &mut Config, ping_negative: bool, restart_negative: bool) -> OptResult<()> {
    c.server = c.server.trim().to_string();
    let p = c.proto.trim().to_ascii_lowercase();
    c.proto = match p.as_str() {
        "" | "udp" | "udp4" => "udp".into(),
        "tcp" | "tcp-client" | "tcp4" | "tcp4-client" => "tcp".into(),
        _ => p,
    };
    if c.dev.is_empty() {
        c.dev = "tun".into();
    }
    c.dev = c.dev.trim().to_ascii_lowercase();
    c.cipher = normalize_cipher(&c.cipher);
    c.auth = normalize_auth(&c.auth);
    let lz = c.comp_lzo.trim().to_ascii_lowercase();
    c.comp_lzo = if lz == "yes" || lz == "adaptive" { "yes".into() } else { lz };

    if c.server.is_empty() || c.port == 0 {
        return Err(err("openvpn config requires remote host and port"));
    }
    if c.dev != "tun" {
        return Err(err(format!("unsupported openvpn dev {:?}: only dev tun is supported", c.dev)));
    }
    if c.proto != "udp" && c.proto != "tcp" {
        return Err(err(format!("unsupported openvpn proto {:?}: only udp and tcp are supported", c.proto)));
    }
    if !supported_cipher(&c.cipher) {
        return Err(err(format!(
            "unsupported openvpn cipher {:?}: only AES-128-GCM, AES-192-GCM, AES-256-GCM, AES-128-CBC, AES-192-CBC, AES-256-CBC and CHACHA20-POLY1305 are supported",
            c.cipher
        )));
    }
    if Digest::from_auth(&c.auth).is_none() {
        return Err(err(format!("unsupported openvpn auth {:?}: only MD5, SHA1, SHA256, SHA384 and SHA512 are supported", c.auth)));
    }
    if !matches!(c.key_direction.as_str(), "" | "0" | "1") {
        return Err(err(format!("unsupported openvpn key-direction {:?}: only '1' and '0' are supported", c.key_direction)));
    }
    let has_auth = !c.tls_auth.trim().is_empty();
    let has_crypt = !c.tls_crypt.trim().is_empty();
    let has_v2 = !c.tls_crypt_v2.trim().is_empty();
    if has_auth && has_crypt {
        return Err(err("openvpn tls-auth and tls-crypt are mutually exclusive"));
    }
    if has_v2 && (has_auth || has_crypt) {
        return Err(err("openvpn tls-crypt-v2 is mutually exclusive with tls-auth and tls-crypt"));
    }
    if c.ca.trim().is_empty() {
        return Err(err("openvpn config requires inline <ca> block"));
    }
    if !is_pem(&c.ca) {
        return Err(err("inline <ca> block is not PEM"));
    }
    let has_cert = !c.cert.trim().is_empty() || !c.key.trim().is_empty();
    if has_cert {
        if c.cert.trim().is_empty() || c.key.trim().is_empty() {
            return Err(err("openvpn cert and key must both be set when using client certificate auth"));
        }
        if !is_pem(&c.cert) {
            return Err(err("inline <cert> block is not PEM"));
        }
        if !is_pem(&c.key) {
            return Err(err("inline <key> block is not PEM"));
        }
    } else if c.username.trim().is_empty() {
        return Err(err("openvpn requires either cert+key or username (auth-user-pass)"));
    }
    if ping_negative {
        return Err(err("openvpn ping interval must be positive"));
    }
    if restart_negative {
        return Err(err("openvpn ping restart must be positive"));
    }
    if has_auth {
        c.tls_auth_key = proto::decode_static_key(&c.tls_auth).map_err(|e| err(format!("parse tls-auth key: {e}")))?;
    }
    if has_crypt {
        c.tls_crypt_key = proto::decode_static_key(&c.tls_crypt).map_err(|e| err(format!("parse tls-crypt key: {e}")))?;
    }
    if has_v2 {
        let (k, w) = proto::decode_tls_crypt_v2(&c.tls_crypt_v2).map_err(|e| err(format!("parse tls-crypt-v2 client key: {e}")))?;
        c.tls_crypt_v2_key = k;
        c.tls_crypt_v2_wrapped = w;
    }
    Ok(())
}

impl Config {
    pub fn digest(&self) -> Digest {
        Digest::from_auth(&self.auth).unwrap_or(Digest::Sha256)
    }

    /// The cipher announced in the options string and peer info.
    pub fn primary_cipher(&self) -> String {
        match self.data_ciphers.first() {
            Some(c) => normalize_cipher(c),
            None => self.cipher.clone(),
        }
    }

    pub fn transition_window(&self) -> Duration {
        self.transition_window.unwrap_or(Duration::from_secs(3600))
    }

    /// mihomo ClientConfig.NegotiateCipher.
    pub fn negotiate(&self, pushed: &[String], pushed_cipher: &str) -> Result<String, String> {
        if pushed.is_empty() && pushed_cipher.is_empty() {
            return Ok(self.cipher.clone());
        }
        if !self.data_ciphers.is_empty() {
            let server: Vec<String> = if pushed.is_empty() { vec![pushed_cipher.to_string()] } else { pushed.to_vec() };
            for s in &server {
                let n = normalize_cipher(s);
                if self.data_ciphers.iter().any(|l| normalize_cipher(l) == n) {
                    return Ok(n);
                }
            }
            if !self.fallback_cipher.is_empty() {
                return Ok(normalize_cipher(&self.fallback_cipher));
            }
            return Err(format!("no common data cipher between client [{}] and server [{}]", self.data_ciphers.join(" "), server.join(" ")));
        }
        if !pushed_cipher.is_empty() {
            let n = normalize_cipher(pushed_cipher);
            if n == self.cipher {
                return Ok(n);
            }
            if !self.fallback_cipher.is_empty() {
                return Ok(normalize_cipher(&self.fallback_cipher));
            }
            if supported_cipher(&n) {
                return Ok(n);
            }
            return Err(format!("server pushed unsupported cipher {pushed_cipher:?}"));
        }
        for s in pushed {
            let n = normalize_cipher(s);
            if supported_cipher(&n) {
                if !self.fallback_cipher.is_empty() {
                    return Ok(normalize_cipher(&self.fallback_cipher));
                }
                return Ok(n);
            }
        }
        Ok(self.cipher.clone())
    }

    /// mihomo InstallScriptOptionsString.
    pub fn options_string(&self, cipher: &str) -> String {
        let proto = if self.proto == "tcp" { "TCPv4_CLIENT" } else { "UDPv4" };
        let keysize = if matches!(cipher, "AES-256-GCM" | "AES-256-CBC" | "CHACHA20-POLY1305") { "256" } else { "128" };
        let (mtu, comp) = if self.comp_lzo == "yes" { ("1544", "comp-lzo,") } else { ("1550", "") };
        format!("V4,dev-type tun,link-mtu {mtu},tun-mtu 1500,proto {proto},{comp}cipher {cipher},auth {},keysize {keysize},key-method 2,tls-client", self.auth)
    }

    /// mihomo InstallScriptPeerInfo.
    pub fn peer_info_string(&self, cipher: &str) -> String {
        let ver = self.peer_info.iter().find(|(k, _)| k == "IV_VER").map(|(_, v)| v.as_str()).unwrap_or("mihomo-openvpn");
        let lzo = self.comp_lzo == "yes";
        let ciphers = if self.data_ciphers.is_empty() {
            cipher.to_string()
        } else {
            self.data_ciphers.iter().map(|c| normalize_cipher(c)).collect::<Vec<_>>().join(":")
        };
        // IV_PROTO: DATA_V2 (2), REQUEST_PUSH (4), AUTH_PENDING_KW (16)
        let mut out = format!("IV_VER={ver}\nIV_PROTO=22\n{}IV_CIPHERS={ciphers}\n", if lzo { "IV_LZO=1\n" } else { "" });
        for (k, v) in &self.peer_info {
            match k.as_str() {
                "IV_VER" | "IV_PROTO" | "IV_CIPHERS" => continue,
                "IV_LZO" if lzo => continue,
                _ => {}
            }
            out.push_str(&format!("{k}={v}\n"));
        }
        out
    }

    /// The TLS configuration of the control channel: the chain must reach
    /// `ca` and allow server auth (no host name check), with the client
    /// certificate when one is set.
    pub fn tls_config(&self) -> Result<Arc<rustls::ClientConfig>, String> {
        let provider = proxy_core::tls::provider();
        let mut roots = rustls::RootCertStore::empty();
        let mut n = 0;
        for c in rustls_pemfile::certs(&mut self.ca.as_bytes()).flatten() {
            if roots.add(c).is_ok() {
                n += 1;
            }
        }
        if n == 0 {
            return Err("parse openvpn ca certificate".into());
        }
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| format!("parse openvpn ca certificate: {e}"))?;
        let verifier = Arc::new(CaVerifier { inner, provider: provider.clone() });
        let b = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(verifier);
        let mut cfg = if !self.cert.trim().is_empty() && !self.key.trim().is_empty() {
            let chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut self.cert.as_bytes()).flatten().collect();
            if chain.is_empty() {
                return Err("parse client certificate/key: tls: failed to find any PEM data in certificate input".into());
            }
            let key = rustls_pemfile::private_key(&mut self.key.as_bytes())
                .map_err(|e| format!("parse client certificate/key: {e}"))?
                .ok_or("parse client certificate/key: tls: failed to find any PEM data in key input")?;
            b.with_client_auth_cert(chain, key).map_err(|e| format!("parse client certificate/key: {e}"))?
        } else {
            b.with_no_client_auth()
        };
        cfg.enable_sni = false;
        Ok(Arc::new(cfg))
    }
}

/// Go x509 Verify with the CA pool and ExtKeyUsageServerAuth, without a
/// host name.
#[derive(Debug)]
struct CaVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for CaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // webpki checks the chain and key usage before the name
        match self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now) {
            Ok(v) => Ok(v),
            Err(rustls::Error::InvalidCertificate(CertificateError::NotValidForName))
            | Err(rustls::Error::InvalidCertificate(CertificateError::NotValidForNameContext { .. })) => Ok(ServerCertVerified::assertion()),
            Err(rustls::Error::InvalidCertificate(e)) => {
                let why = match e {
                    CertificateError::UnknownIssuer => "x509: certificate signed by unknown authority".to_string(),
                    CertificateError::Expired | CertificateError::ExpiredContext { .. } | CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                        "x509: certificate has expired or is not yet valid".to_string()
                    }
                    CertificateError::InvalidPurpose | CertificateError::InvalidPurposeContext { .. } => {
                        "x509: certificate specifies an incompatible key usage".to_string()
                    }
                    other => format!("x509: {other:?}"),
                };
                Err(rustls::Error::General(format!("tls: failed to verify certificate: {why} (certificate verify failed)")))
            }
            Err(e) => Err(e),
        }
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(extra: &str) -> OptResult<Config> {
        let y = format!(
            "{{name: o, type: openvpn, server: 1.2.3.4, port: 1194, ca: \"-----BEGIN CERTIFICATE-----\\nAAEC\\n-----END CERTIFICATE-----\\n\", username: u{}{extra}}}",
            if extra.is_empty() { "" } else { ", " }
        );
        let v = proxy_core::value::parse_yaml(&y).unwrap();
        parse(&Opts::new(&v))
    }

    #[test]
    fn defaults_and_checks() {
        let c = cfg("").unwrap();
        assert_eq!((c.proto.as_str(), c.cipher.as_str(), c.auth.as_str(), c.mtu), ("udp", "AES-128-GCM", "SHA256", 1500));
        assert_eq!(c.options_string("AES-128-GCM"), "V4,dev-type tun,link-mtu 1550,tun-mtu 1500,proto UDPv4,cipher AES-128-GCM,auth SHA256,keysize 128,key-method 2,tls-client");
        assert_eq!(c.peer_info_string("AES-128-GCM"), "IV_VER=mihomo-openvpn\nIV_PROTO=22\nIV_CIPHERS=AES-128-GCM\n");
        assert!(cfg("dev: tap").unwrap_err().0.contains("only dev tun"));
        assert!(cfg("proto: sctp").is_err());
        assert!(cfg("cipher: BF-CBC").is_err());
        assert!(cfg("auth: SHA3").is_err());
        assert!(cfg("tran-window: -1").is_err());
        assert!(cfg("handshake-timeout: -1").is_err());
        assert!(cfg("ping: -1").unwrap_err().0.contains("ping interval"));
        let e = cfg("tls-auth: a1, tls-crypt: b2").unwrap_err().0;
        assert!(e.contains("mutually exclusive"), "{e}");
        assert!(cfg("tls-auth: zz").unwrap_err().0.starts_with("parse tls-auth key"));
        assert!(cfg("cert: x").unwrap_err().0.contains("both be set"));
        let c = cfg("proto: TCP4-client, cipher: aes-cbc, comp-lzo: adaptive, peer-info: {IV_HWADDR: aa, IV_VER: '9'}, data-ciphers: [chacha20-poly1305, AES-256-GCM]").unwrap();
        assert_eq!((c.proto.as_str(), c.cipher.as_str(), c.comp_lzo.as_str()), ("tcp", "AES-128-CBC", "yes"));
        assert_eq!(c.primary_cipher(), "CHACHA20-POLY1305");
        assert_eq!(c.peer_info_string("CHACHA20-POLY1305"), "IV_VER=9\nIV_PROTO=22\nIV_LZO=1\nIV_CIPHERS=CHACHA20-POLY1305:AES-256-GCM\nIV_HWADDR=aa\n");
        assert!(c.options_string("CHACHA20-POLY1305").contains("link-mtu 1544,tun-mtu 1500,proto TCPv4_CLIENT,comp-lzo,cipher CHACHA20-POLY1305,auth SHA256,keysize 256"));
        let missing = proxy_core::value::parse_yaml("{name: o, type: openvpn, server: a, port: 1, username: u}").unwrap();
        assert!(parse(&Opts::new(&missing)).is_err());
    }

    #[test]
    fn negotiation() {
        let mut c = cfg("").unwrap();
        assert_eq!(c.negotiate(&[], "").unwrap(), "AES-128-GCM");
        assert_eq!(c.negotiate(&[], "AES-256-GCM").unwrap(), "AES-256-GCM");
        assert!(c.negotiate(&[], "BF-CBC").is_err());
        assert_eq!(c.negotiate(&["BF-CBC".into(), "AES-256-GCM".into()], "").unwrap(), "AES-256-GCM");
        c.data_ciphers = vec!["CHACHA20-POLY1305".into(), "AES-256-GCM".into()];
        assert_eq!(c.negotiate(&["AES-128-GCM".into(), "CHACHA20-POLY1305".into()], "").unwrap(), "CHACHA20-POLY1305");
        assert!(c.negotiate(&["AES-128-GCM".into()], "").is_err());
        c.fallback_cipher = "aes-128-cbc".into();
        assert_eq!(c.negotiate(&["AES-128-GCM".into()], "").unwrap(), "AES-128-CBC");
    }
}
