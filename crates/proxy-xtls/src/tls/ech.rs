//! Encrypted Client Hello for this crate's TLS client (crypto/tls `ech.go`
//! and the ECH parts of handshake_client.go / handshake_client_tls13.go),
//! used by Vision's outer TLS when `ech-opts` is enabled. HPKE comes from
//! proxy-core's suites (DHKEM(X25519), HKDF-SHA256, AES-GCM / ChaCha20).

use std::io;

use rustls::crypto::hpke::{Hpke, HpkePublicKey, HpkeSealer};

use super::client::tls_err;

pub const EXT_ECH: u16 = 0xfe0d;
const ECH_VERSION: u16 = 0xfe0d;

/// The ECHConfig picked from a list (Go `pickECHConfig`).
#[derive(Clone)]
pub struct EchConfig {
    /// The whole ECHConfig (version, length, contents): the HPKE info suffix.
    pub raw: Vec<u8>,
    pub config_id: u8,
    pub kdf: u16,
    pub aead: u16,
    pub public_key: Vec<u8>,
    pub max_name_len: u8,
    pub public_name: String,
    suite: &'static dyn Hpke,
}

impl std::fmt::Debug for EchConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EchConfig").field("config_id", &self.config_id).field("public_name", &self.public_name).finish()
    }
}

struct Rd<'a>(&'a [u8]);
impl<'a> Rd<'a> {
    fn u8(&mut self) -> Option<u8> {
        let (a, b) = self.0.split_first()?;
        self.0 = b;
        Some(*a)
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
}

/// Go `validDNSName` for the public name.
fn valid_dns_name(n: &str) -> bool {
    if n.is_empty() || n.len() > 253 || n.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    n.trim_end_matches('.').split('.').all(|l| {
        !l.is_empty() && l.len() <= 63 && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    })
}

/// Parse an ECHConfigList and pick the first usable config and suite.
pub fn pick(list: &[u8]) -> io::Result<EchConfig> {
    let bad = || tls_err("tls: malformed EncryptedClientHelloConfigList");
    let mut r = Rd(list);
    let body = r.vec16().ok_or_else(bad)?;
    if !r.0.is_empty() {
        return Err(bad());
    }
    let mut l = Rd(body);
    while !l.0.is_empty() {
        let start = l.0;
        let version = l.u16().ok_or_else(bad)?;
        let contents = l.vec16().ok_or_else(bad)?;
        let raw = start[..4 + contents.len()].to_vec();
        if version != ECH_VERSION {
            continue;
        }
        let mut c = Rd(contents);
        let config_id = c.u8().ok_or_else(bad)?;
        let kem = c.u16().ok_or_else(bad)?;
        let public_key = c.vec16().ok_or_else(bad)?.to_vec();
        let suites = c.vec16().ok_or_else(bad)?;
        let max_name_len = c.u8().ok_or_else(bad)?;
        let public_name = String::from_utf8_lossy(c.vec8().ok_or_else(bad)?).to_string();
        let exts = c.vec16().ok_or_else(bad)?;
        // mandatory extensions (high bit set) are not understood
        let mut e = Rd(exts);
        let mut mandatory = false;
        while !e.0.is_empty() {
            let t = e.u16().ok_or_else(bad)?;
            e.vec16().ok_or_else(bad)?;
            if t & 0x8000 != 0 {
                mandatory = true;
            }
        }
        if mandatory || !valid_dns_name(&public_name) {
            continue;
        }
        let mut s = Rd(suites);
        while s.0.len() >= 4 {
            let kdf = s.u16().unwrap();
            let aead = s.u16().unwrap();
            if let Some(suite) = proxy_core::ech::hpke_for(kem, kdf, aead) {
                return Ok(EchConfig { raw, config_id, kdf, aead, public_key, max_name_len, public_name, suite });
            }
        }
    }
    Err(tls_err("tls: EncryptedClientHelloConfigList contains no valid configs"))
}

/// Client ECH state across the (possibly two) ClientHellos.
pub struct EchState {
    pub config: EchConfig,
    sealer: Box<dyn HpkeSealer>,
    /// The encapsulated key (sent in the first outer hello only).
    enc: Vec<u8>,
    pub outer_random: [u8; 32],
}

impl EchState {
    pub fn new(config: EchConfig) -> io::Result<EchState> {
        let mut info = b"tls ech\0".to_vec();
        info.extend_from_slice(&config.raw);
        let (enc, sealer) = config
            .suite
            .setup_sealer(&info, &HpkePublicKey(config.public_key.clone()))
            .map_err(|e| tls_err(format!("tls: ECH setup failed: {e}")))?;
        let mut outer_random = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut outer_random);
        Ok(EchState { config, sealer, enc: enc.0, outer_random })
    }

    /// EncodedClientHelloInner padding (draft-ietf-tls-esni §6.1.3).
    pub fn pad_inner(&self, mut encoded: Vec<u8>, inner_name: Option<&str>) -> Vec<u8> {
        let max = self.config.max_name_len as usize;
        let name_pad = match inner_name {
            Some(n) => max.saturating_sub(n.len()),
            None => max + 9,
        };
        let l = encoded.len() + name_pad;
        let pad = name_pad + 31 - ((l + 31) % 32);
        encoded.resize(encoded.len() + pad, 0);
        encoded
    }

    /// The outer ECH extension body with `payload` (zeros for the AAD). The
    /// encapsulated key goes only into the first hello.
    pub fn outer_ext(&self, payload: &[u8], first: bool) -> Vec<u8> {
        let enc: &[u8] = if first { &self.enc } else { &[] };
        let mut b = Vec::with_capacity(10 + enc.len() + payload.len());
        b.push(0); // outer
        b.extend_from_slice(&self.config.kdf.to_be_bytes());
        b.extend_from_slice(&self.config.aead.to_be_bytes());
        b.push(self.config.config_id);
        b.extend_from_slice(&(enc.len() as u16).to_be_bytes());
        b.extend_from_slice(enc);
        b.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        b.extend_from_slice(payload);
        b
    }

    pub fn seal(&mut self, aad: &[u8], inner: &[u8]) -> io::Result<Vec<u8>> {
        self.sealer.seal(aad, inner).map_err(|e| tls_err(format!("tls: ECH seal failed: {e}")))
    }

    pub fn payload_len(&self, inner_len: usize) -> usize {
        inner_len + 16
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn pick_mihomo_config() {
        let list = base64::engine::general_purpose::STANDARD
            .decode("AE3+DQBJAAAgACC5X7gTbxfB4GTukajRKyRAS0Md5yoKR1BO5d9EojU2QwAMAAEAAQABAAIAAQADABJjbG91ZGZsYXJlLWVjaC5jb20AAA==")
            .unwrap();
        let c = pick(&list).unwrap();
        assert_eq!(c.public_name, "cloudflare-ech.com");
        assert_eq!((c.kdf, c.aead), (1, 1));
        assert_eq!(c.raw.len() + 2, list.len());
        assert!(pick(&[0, 0]).is_err());
    }

    #[test]
    fn padding_is_32_aligned() {
        let list = base64::engine::general_purpose::STANDARD
            .decode("AE3+DQBJAAAgACC5X7gTbxfB4GTukajRKyRAS0Md5yoKR1BO5d9EojU2QwAMAAEAAQABAAIAAQADABJjbG91ZGZsYXJlLWVjaC5jb20AAA==")
            .unwrap();
        let st = EchState::new(pick(&list).unwrap()).unwrap();
        for n in [1usize, 31, 32, 33, 200, 511] {
            assert_eq!(st.pad_inner(vec![1; n], Some("example.com")).len() % 32, 0);
            assert_eq!(st.pad_inner(vec![1; n], None).len() % 32, 0);
        }
    }
}

/// Build ClientHelloOuter for the current state of `hello` (the inner one):
/// the AAD is the outer hello with a zero payload, then the real payload.
/// Returns (ClientHelloInner as the server reconstructs it, for the
/// transcript; ClientHelloOuter to send). The inner hello is taken from its
/// encoding without session ID with the session ID put back, so that a
/// length-dependent padding extension matches the server's reconstruction.
pub fn outer_hello(
    hello: &mut super::spec::Hello,
    st: &mut EchState,
    inner_name: Option<&str>,
    first: bool,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let enc = hello.encode_inner_for_ech();
    let sid = hello.session_id.clone();
    let mut body = Vec::with_capacity(enc.len() + sid.len());
    body.extend_from_slice(&enc[..34]);
    body.push(sid.len() as u8);
    body.extend_from_slice(&sid);
    body.extend_from_slice(&enc[35..]);
    let mut inner_msg = vec![1, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
    inner_msg.extend_from_slice(&body);
    let inner = st.pad_inner(enc, inner_name);
    let zero = vec![0u8; st.payload_len(inner.len())];
    let public = st.config.public_name.clone();
    let random = st.outer_random;
    let aad_msg = hello.encode_outer(&random, &public, st.outer_ext(&zero, first));
    let payload = st.seal(&aad_msg[4..], &inner)?;
    debug_assert_eq!(payload.len(), zero.len());
    Ok((inner_msg, hello.encode_outer(&random, &public, st.outer_ext(&payload, first))))
}

/// `HKDF-Expand-Label(HKDF-Extract(0, ClientHelloInner.random), label,
/// Transcript-Hash(transcript), 8)`.
pub fn confirmation(h: super::crypto::HashAlg, inner_random: &[u8; 32], label: &str, transcript: &[u8]) -> Vec<u8> {
    let prk = h.extract(&[], inner_random);
    h.expand_label(&prk, label, &h.hash(transcript), 8)
}

pub fn rejected() -> io::Error {
    tls_err("tls: server rejected ECH")
}
