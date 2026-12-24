//! Certificate checks with mihomo's semantics (`ca.GetTLSConfig`):
//! `fingerprint` pinning (a non-leaf match becomes the only trust anchor),
//! `skip-cert-verify`, `name-cert-verify`, else PKI against the SNI with the
//! system + embedded roots. Chain building is rustls' webpki verifier; the
//! handshake signatures are checked with ring on the parsed leaf key.

use std::io;
use std::sync::Arc;

use proxy_core::opts::{OptError, OptResult};
use proxy_core::tls::TlsOptions;
use ring::signature;
use rustls::client::danger::ServerCertVerifier;
use rustls::client::WebPkiServerVerifier;
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};

use super::der;

fn verr(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

#[derive(Clone)]
enum Mode {
    Skip,
    Pki { name: Option<String> },
    Pin { fp: [u8; 32], name: Option<String> },
}

/// How to check a server's certificate chain.
#[derive(Clone)]
pub struct CertPolicy {
    mode: Mode,
    roots: Arc<RootCertStore>,
}

impl std::fmt::Debug for CertPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.mode {
            Mode::Skip => "CertPolicy(skip)",
            Mode::Pki { .. } => "CertPolicy(pki)",
            Mode::Pin { .. } => "CertPolicy(pin)",
        })
    }
}

pub fn parse_fingerprint(fp: &str) -> OptResult<[u8; 32]> {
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

impl CertPolicy {
    /// Normal PKI verification against the handshake's server name.
    pub fn pki() -> CertPolicy {
        CertPolicy { mode: Mode::Pki { name: None }, roots: proxy_core::tls::global_roots() }
    }

    pub fn skip() -> CertPolicy {
        CertPolicy { mode: Mode::Skip, roots: proxy_core::tls::global_roots() }
    }

    /// From the standard TLS options (`fingerprint` > `skip-cert-verify` > `name-cert-verify`).
    pub fn from_tls_options(o: &TlsOptions) -> OptResult<CertPolicy> {
        let name = if o.name_cert_verify.is_empty() { None } else { Some(o.name_cert_verify.clone()) };
        let mode = if !o.fingerprint.is_empty() {
            Mode::Pin { fp: parse_fingerprint(&o.fingerprint)?, name }
        } else if o.skip_cert_verify {
            Mode::Skip
        } else {
            Mode::Pki { name }
        };
        Ok(CertPolicy { mode, roots: proxy_core::tls::global_roots() })
    }

    pub fn is_skip(&self) -> bool {
        matches!(self.mode, Mode::Skip)
    }

    /// Check `chain` (leaf first, DER) for `server_name`.
    pub fn verify(&self, chain: &[Vec<u8>], server_name: &str) -> io::Result<()> {
        if chain.is_empty() {
            return Err(verr("tls: server sent no certificates"));
        }
        match &self.mode {
            Mode::Skip => Ok(()),
            Mode::Pki { name } => verify_chain(&self.roots, chain, name.as_deref().unwrap_or(server_name)),
            Mode::Pin { fp, name } => {
                for (i, c) in chain.iter().enumerate() {
                    let h: [u8; 32] = Sha256::digest(c).into();
                    if &h == fp {
                        if i == 0 {
                            return Ok(());
                        }
                        let mut store = RootCertStore::empty();
                        store
                            .add(CertificateDer::from(c.clone()))
                            .map_err(|e| verr(format!("tls: failed to verify certificate: {e}")))?;
                        return verify_chain(&Arc::new(store), &chain[..i], name.as_deref().unwrap_or(server_name));
                    }
                }
                Err(verr("certificate fingerprints do not match"))
            }
        }
    }
}

/// PKI verification of `chain` against `roots` for `name` (DNS name or IP).
pub fn verify_chain(roots: &Arc<RootCertStore>, chain: &[Vec<u8>], name: &str) -> io::Result<()> {
    let v = WebPkiServerVerifier::builder_with_provider(roots.clone(), proxy_core::tls::provider())
        .build()
        .map_err(|e| verr(format!("tls: {e}")))?;
    let sn = proxy_core::tls::server_name(name)
        .or_else(|_| ServerName::try_from("invalid.invalid".to_string()).map_err(|_| verr("bad name")))?;
    let leaf = CertificateDer::from(chain[0].clone());
    let inter: Vec<CertificateDer<'static>> = chain[1..].iter().map(|c| CertificateDer::from(c.clone())).collect();
    v.verify_server_cert(&leaf, &inter, &sn, &[], UnixTime::now())
        .map(|_| ())
        .map_err(|e| verr(format!("tls: failed to verify certificate: {e}")))
}

/// Verify a handshake signature (`scheme`) over `msg` by the leaf certificate's key.
pub fn verify_signature(leaf: &[u8], scheme: u16, msg: &[u8], sig: &[u8], tls12: bool) -> io::Result<()> {
    let spki = der::cert_spki(leaf).ok_or_else(|| verr("tls: failed to parse certificate from server"))?;
    let alg: &'static dyn signature::VerificationAlgorithm = match scheme {
        0x0403 => &signature::ECDSA_P256_SHA256_ASN1,
        0x0503 => &signature::ECDSA_P384_SHA384_ASN1,
        0x0804 | 0x0809 => &signature::RSA_PSS_2048_8192_SHA256,
        0x0805 | 0x080a => &signature::RSA_PSS_2048_8192_SHA384,
        0x0806 | 0x080b => &signature::RSA_PSS_2048_8192_SHA512,
        0x0807 => &signature::ED25519,
        0x0401 if tls12 => &signature::RSA_PKCS1_2048_8192_SHA256,
        0x0501 if tls12 => &signature::RSA_PKCS1_2048_8192_SHA384,
        0x0601 if tls12 => &signature::RSA_PKCS1_2048_8192_SHA512,
        0x0201 if tls12 => &signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
        _ => return Err(verr(format!("tls: unsupported signature algorithm {scheme:#06x}"))),
    };
    // key type must match the scheme
    let ok_type = match scheme {
        0x0403 => spki.alg == der::KeyAlg::EcP256,
        0x0503 => spki.alg == der::KeyAlg::EcP384,
        0x0807 => spki.alg == der::KeyAlg::Ed25519,
        _ => spki.alg == der::KeyAlg::Rsa,
    };
    if !ok_type {
        return Err(verr("tls: certificate key does not match the signature algorithm"));
    }
    signature::UnparsedPublicKey::new(alg, spki.key)
        .verify(msg, sig)
        .map_err(|_| verr(if tls12 { "tls: invalid signature by the server certificate" } else { "tls: invalid signature by the server certificate: crypto/rsa: verification error" }))
}

/// A client certificate for CertificateRequest (`certificate` / `private-key`).
pub struct ClientCert {
    pub chain: Vec<Vec<u8>>,
    pub key: Arc<dyn rustls::sign::SigningKey>,
}

impl ClientCert {
    pub fn from_tls_options(o: &TlsOptions) -> OptResult<Option<ClientCert>> {
        if o.certificate.is_empty() && o.private_key.is_empty() {
            return Ok(None);
        }
        let (certs, key) = proxy_core::tls::load_key_pair(&o.certificate, &o.private_key)?;
        let key = proxy_core::tls::provider()
            .key_provider
            .load_private_key(key)
            .map_err(|e| OptError(format!("tls: {e}")))?;
        Ok(Some(ClientCert { chain: certs.iter().map(|c| c.as_ref().to_vec()).collect(), key }))
    }

    /// Sign `msg` with a scheme from `offered`.
    pub fn sign(&self, offered: &[u16], msg: &[u8]) -> io::Result<(u16, Vec<u8>)> {
        let schemes: Vec<rustls::SignatureScheme> = offered
            .iter()
            .map(|&s| rustls::SignatureScheme::from(s))
            // TLS 1.3 forbids PKCS#1 v1.5 for CertificateVerify
            .filter(|s| !matches!(s, rustls::SignatureScheme::RSA_PKCS1_SHA256 | rustls::SignatureScheme::RSA_PKCS1_SHA384 | rustls::SignatureScheme::RSA_PKCS1_SHA512 | rustls::SignatureScheme::RSA_PKCS1_SHA1 | rustls::SignatureScheme::ECDSA_SHA1_Legacy))
            .collect();
        let signer = self
            .key
            .choose_scheme(&schemes)
            .ok_or_else(|| verr("tls: client certificate key supports none of the server's signature algorithms"))?;
        let scheme = u16::from(signer.scheme());
        let sig = signer.sign(msg).map_err(|e| verr(format!("tls: {e}")))?;
        Ok((scheme, sig))
    }
}
