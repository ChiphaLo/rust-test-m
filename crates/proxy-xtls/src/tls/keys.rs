//! Key shares for the ClientHello: X25519, P-256, P-384 (ring) and the
//! X25519MLKEM768 hybrid (RustCrypto ml-kem).

use std::io;

use ml_kem::{Decapsulate, KeyExport, MlKem768};
use rand::RngCore;
use ring::agreement;
use x25519_dalek::{PublicKey, StaticSecret};

pub const GROUP_X25519: u16 = 0x001d;
pub const GROUP_P256: u16 = 0x0017;
pub const GROUP_P384: u16 = 0x0018;
pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;
pub const GROUP_X25519_KYBER768_DRAFT: u16 = 0x6399;

type DecapKey = ml_kem::DecapsulationKey<MlKem768>;

/// A fresh ML-KEM-768 key from a 64-byte seed (as Go's `mlkem.NewDecapsulationKey768`).
fn mlkem_generate() -> DecapKey {
    let mut seed = [0u8; 64];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    DecapKey::from_seed(ml_kem::Seed::from(seed))
}

/// The private halves of the key shares a hello offers. Mirrors uTLS'
/// `KeySharePrivateKeys`: `x25519` is the plain X25519 share (`Ecdhe`) and
/// `mlkem` holds the hybrid's ML-KEM key with its own X25519 key
/// (`Mlkem` + `MlkemEcdhe`). Go's own client reuses one X25519 key for both.
#[derive(Default)]
pub struct KeyShareKeys {
    pub x25519: Option<StaticSecret>,
    pub mlkem: Option<(Box<DecapKey>, StaticSecret)>,
    pub p256: Option<agreement::EphemeralPrivateKey>,
    pub p384: Option<agreement::EphemeralPrivateKey>,
}

fn rng_err<E>(_: E) -> io::Error {
    io::Error::new(io::ErrorKind::Other, "tls: key generation failed")
}

fn new_x25519() -> StaticSecret {
    StaticSecret::random_from_rng(rand::rngs::OsRng)
}

fn mlkem_share(dk: DecapKey, x: &StaticSecret) -> (Vec<u8>, Box<DecapKey>) {
    let mut share = Vec::with_capacity(1184 + 32);
    share.extend_from_slice(dk.encapsulation_key().to_bytes().as_slice());
    share.extend_from_slice(PublicKey::from(x).as_bytes());
    (share, Box::new(dk))
}

impl KeyShareKeys {
    /// uTLS: generate a share for `group`.
    pub fn generate_utls(&mut self, group: u16) -> io::Result<Vec<u8>> {
        match group {
            GROUP_X25519 => {
                let k = new_x25519();
                let p = PublicKey::from(&k).as_bytes().to_vec();
                if self.x25519.is_none() {
                    self.x25519 = Some(k);
                }
                Ok(p)
            }
            GROUP_X25519_MLKEM768 => {
                let x = new_x25519();
                let (share, dk) = mlkem_share(mlkem_generate(), &x);
                self.mlkem = Some((dk, x));
                Ok(share)
            }
            GROUP_X25519_KYBER768_DRAFT => {
                // uTLS: X25519 public key followed by the (ML-KEM) encapsulation key.
                // Agreement for this draft group is not supported.
                let x = new_x25519();
                let dk = mlkem_generate();
                let mut share = PublicKey::from(&x).as_bytes().to_vec();
                share.extend_from_slice(dk.encapsulation_key().to_bytes().as_slice());
                Ok(share)
            }
            GROUP_P256 | GROUP_P384 => {
                let alg = if group == GROUP_P256 { &agreement::ECDH_P256 } else { &agreement::ECDH_P384 };
                let rng = ring::rand::SystemRandom::new();
                let k = agreement::EphemeralPrivateKey::generate(alg, &rng).map_err(rng_err)?;
                let p = k.compute_public_key().map_err(rng_err)?.as_ref().to_vec();
                if group == GROUP_P256 {
                    self.p256 = Some(k);
                } else {
                    self.p384 = Some(k);
                }
                Ok(p)
            }
            g => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported Curve in KeyShareExtension: {g}.To mimic it, fill the Data(key) field manually"),
            )),
        }
    }

    /// Go crypto/tls: X25519MLKEM768 share plus the X25519 fallback share,
    /// both with the same X25519 key. Returns the key_share extension body.
    pub fn generate_go() -> io::Result<(KeyShareKeys, Vec<u8>)> {
        let x = new_x25519();
        let (hybrid, dk) = mlkem_share(mlkem_generate(), &x);
        let xp = PublicKey::from(&x);
        let mut body = Vec::with_capacity(hybrid.len() + 48);
        let inner = 4 + hybrid.len() + 4 + 32;
        body.extend_from_slice(&(inner as u16).to_be_bytes());
        body.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
        body.extend_from_slice(&(hybrid.len() as u16).to_be_bytes());
        body.extend_from_slice(&hybrid);
        body.extend_from_slice(&GROUP_X25519.to_be_bytes());
        body.extend_from_slice(&32u16.to_be_bytes());
        body.extend_from_slice(xp.as_bytes());
        let keys = KeyShareKeys { x25519: Some(x.clone()), mlkem: Some((dk, x)), p256: None, p384: None };
        Ok((keys, body))
    }

    /// New key for a HelloRetryRequest.
    pub fn regenerate_for(&mut self, group: u16) -> io::Result<Vec<u8>> {
        *self = KeyShareKeys::default();
        self.generate_utls(group)
    }

    /// The X25519 key REALITY authenticates with (uTLS `Ecdhe`, else `MlkemEcdhe`).
    pub fn auth_x25519(&self) -> Option<&StaticSecret> {
        self.x25519.as_ref().or(self.mlkem.as_ref().map(|(_, x)| x))
    }

    pub fn has(&self, group: u16) -> bool {
        match group {
            GROUP_X25519 => self.x25519.is_some(),
            GROUP_X25519_MLKEM768 => self.mlkem.is_some(),
            GROUP_P256 => self.p256.is_some(),
            GROUP_P384 => self.p384.is_some(),
            _ => false,
        }
    }

    /// The public key of the share for `group` (P-256/P-384/X25519).
    pub fn public_of(&self, group: u16) -> Option<Vec<u8>> {
        match group {
            GROUP_X25519 => self.x25519.as_ref().map(|k| PublicKey::from(k).as_bytes().to_vec()),
            GROUP_P256 => self.p256.as_ref().and_then(|k| k.compute_public_key().ok()).map(|p| p.as_ref().to_vec()),
            GROUP_P384 => self.p384.as_ref().and_then(|k| k.compute_public_key().ok()).map(|p| p.as_ref().to_vec()),
            _ => None,
        }
    }

    /// The shared secret with the server's share for `group`.
    pub fn agree(&mut self, group: u16, peer: &[u8]) -> io::Result<Vec<u8>> {
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "tls: invalid server key share");
        match group {
            GROUP_X25519 => {
                let k = self.x25519.as_ref().ok_or_else(bad)?;
                x25519(k, peer).ok_or_else(bad)
            }
            GROUP_X25519_MLKEM768 => {
                let (dk, x) = self.mlkem.as_ref().ok_or_else(bad)?;
                if peer.len() != 1088 + 32 {
                    return Err(bad());
                }
                let ct = ml_kem::Ciphertext::<MlKem768>::try_from(&peer[..1088]).map_err(|_| bad())?;
                let ss = dk.decapsulate(&ct);
                let xs = x25519(x, &peer[1088..]).ok_or_else(bad)?;
                let mut out = Vec::with_capacity(64);
                out.extend_from_slice(ss.as_slice());
                out.extend_from_slice(&xs);
                Ok(out)
            }
            GROUP_P256 | GROUP_P384 => {
                let (k, alg) = if group == GROUP_P256 {
                    (self.p256.take(), &agreement::ECDH_P256)
                } else {
                    (self.p384.take(), &agreement::ECDH_P384)
                };
                let k = k.ok_or_else(bad)?;
                agreement::agree_ephemeral(k, &agreement::UnparsedPublicKey::new(alg, peer), |s| s.to_vec())
                    .map_err(|_| bad())
            }
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "tls: server selected unsupported group")),
        }
    }
}

/// X25519 with the all-zero output check Go performs.
pub fn x25519(k: &StaticSecret, peer: &[u8]) -> Option<Vec<u8>> {
    let p: [u8; 32] = peer.try_into().ok()?;
    let s = k.diffie_hellman(&PublicKey::from(p));
    if s.as_bytes().iter().all(|&b| b == 0) {
        return None;
    }
    Some(s.as_bytes().to_vec())
}
