//! Minimal DER handling for MASQUE's pinned ECDSA keys: SEC1 private keys,
//! PKIX public keys, the subject key of a certificate, and the self-signed
//! client certificate mihomo builds (transport/masque GenerateCert).

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING};

const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
pub const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
pub const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_P224: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x21];
const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

fn bad(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.to_string())
}

/// One DER TLV: (tag, content, rest).
pub fn tlv(b: &[u8]) -> io::Result<(u8, &[u8], &[u8])> {
    if b.len() < 2 {
        return Err(bad("asn1: truncated"));
    }
    let tag = b[0];
    let (len, hl) = if b[1] < 0x80 {
        (b[1] as usize, 2)
    } else {
        let n = (b[1] & 0x7f) as usize;
        if n == 0 || n > 4 || b.len() < 2 + n {
            return Err(bad("asn1: bad length"));
        }
        let mut l = 0usize;
        for &c in &b[2..2 + n] {
            l = (l << 8) | c as usize;
        }
        (l, 2 + n)
    };
    if b.len() < hl + len {
        return Err(bad("asn1: truncated"));
    }
    Ok((tag, &b[hl..hl + len], &b[hl + len..]))
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let l = content.len();
    if l < 0x80 {
        v.push(l as u8);
    } else if l < 0x100 {
        v.extend_from_slice(&[0x81, l as u8]);
    } else if l < 0x10000 {
        v.extend_from_slice(&[0x82, (l >> 8) as u8, l as u8]);
    } else {
        v.extend_from_slice(&[0x83, (l >> 16) as u8, (l >> 8) as u8, l as u8]);
    }
    v.extend_from_slice(content);
    v
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    der(0x30, &parts.concat())
}

/// An EC public key: curve OID and uncompressed point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcPublic {
    pub curve: Vec<u8>,
    pub point: Vec<u8>,
}

/// Parse a SubjectPublicKeyInfo; Ok(None) when it is not an EC key.
pub fn parse_spki(b: &[u8]) -> io::Result<Option<EcPublic>> {
    let (t, spki, _) = tlv(b)?;
    if t != 0x30 {
        return Err(bad("x509: malformed public key"));
    }
    let (t, alg, rest) = tlv(spki)?;
    if t != 0x30 {
        return Err(bad("x509: malformed public key algorithm identifier"));
    }
    let (t, oid, params) = tlv(alg)?;
    if t != 0x06 {
        return Err(bad("x509: malformed public key algorithm identifier"));
    }
    if oid != OID_EC_PUBLIC_KEY {
        return Ok(None);
    }
    let (t, curve, _) = tlv(params)?;
    if t != 0x06 {
        return Err(bad("x509: failed to parse ECDSA parameters as named curve"));
    }
    let (t, bits, _) = tlv(rest)?;
    if t != 0x03 || bits.is_empty() {
        return Err(bad("x509: malformed subject public key"));
    }
    Ok(Some(EcPublic { curve: curve.to_vec(), point: bits[1..].to_vec() }))
}

/// The SubjectPublicKeyInfo of a certificate, as raw DER.
pub fn cert_spki(cert: &[u8]) -> io::Result<&[u8]> {
    let (_, c, _) = tlv(cert)?;
    let (_, tbs, _) = tlv(c)?;
    let mut p = tbs;
    // optional [0] version
    let (t, _, rest) = tlv(p)?;
    if t == 0xa0 {
        p = rest;
    }
    // serial, signature, issuer, validity, subject
    for _ in 0..5 {
        let (_, _, rest) = tlv(p)?;
        p = rest;
    }
    let total = p.len();
    let (_, _, rest) = tlv(p)?;
    Ok(&p[..total - rest.len()])
}

/// A SEC1 ECPrivateKey (x509.ParseECPrivateKey input).
pub struct EcPrivate {
    pub curve: Vec<u8>,
    pub scalar: Vec<u8>,
    pub point: Vec<u8>,
    pub sec1: Vec<u8>,
}

pub fn parse_sec1(b: &[u8]) -> io::Result<EcPrivate> {
    let err = || bad("x509: failed to parse EC private key");
    let (t, s, _) = tlv(b).map_err(|_| err())?;
    if t != 0x30 {
        return Err(err());
    }
    let (t, ver, rest) = tlv(s).map_err(|_| err())?;
    if t != 0x02 || ver != [1] {
        return Err(bad("x509: unknown EC private key version 0"));
    }
    let (t, scalar, mut rest) = tlv(rest).map_err(|_| err())?;
    if t != 0x04 {
        return Err(err());
    }
    let mut curve = None;
    let mut point = None;
    while !rest.is_empty() {
        let (t, c, r) = tlv(rest).map_err(|_| err())?;
        rest = r;
        match t {
            0xa0 => {
                let (t, oid, _) = tlv(c).map_err(|_| err())?;
                if t == 0x06 {
                    curve = Some(oid.to_vec());
                }
            }
            0xa1 => {
                let (t, bits, _) = tlv(c).map_err(|_| err())?;
                if t == 0x03 && !bits.is_empty() {
                    point = Some(bits[1..].to_vec());
                }
            }
            _ => {}
        }
    }
    let curve = curve.ok_or_else(|| bad("x509: failed to parse EC private key: missing curve"))?;
    if curve != OID_P256 && curve != OID_P384 && curve != OID_P224 && curve != OID_P521 {
        return Err(bad("x509: unknown elliptic curve"));
    }
    let point = point.ok_or_else(|| bad("x509: EC private key without a public key is not supported"))?;
    Ok(EcPrivate { curve, scalar: scalar.to_vec(), point, sec1: b.to_vec() })
}

/// Go x509.MarshalPKIXPublicKey for an EC key.
pub fn spki_der(curve: &[u8], point: &[u8]) -> Vec<u8> {
    let alg = seq(&[&der(0x06, OID_EC_PUBLIC_KEY), &der(0x06, curve)]);
    let mut bits = vec![0u8];
    bits.extend_from_slice(point);
    seq(&[&alg, &der(0x03, &bits)])
}

fn utc_time(t: SystemTime) -> Vec<u8> {
    let secs = t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let days = secs.div_euclid(86400);
    let sod = secs.rem_euclid(86400);
    // civil from days (H. Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let s = format!("{:02}{:02}{:02}{:02}{:02}{:02}Z", y % 100, m, d, sod / 3600, (sod / 60) % 60, sod % 60);
    der(0x17, s.as_bytes())
}

/// transport/masque GenerateCert: serial 0, valid for a day from now,
/// empty subject and issuer, signed by the key itself.
pub fn self_signed(key: &EcPrivate) -> io::Result<Vec<u8>> {
    let (alg, sig_oid) = if key.curve == OID_P256 {
        (&ECDSA_P256_SHA256_ASN1_SIGNING, OID_ECDSA_SHA256)
    } else if key.curve == OID_P384 {
        (&ECDSA_P384_SHA384_ASN1_SIGNING, OID_ECDSA_SHA384)
    } else {
        return Err(bad("failed to generate cert: unsupported curve"));
    };
    let rng = ring::rand::SystemRandom::new();
    let kp = EcdsaKeyPair::from_private_key_and_public_key(alg, &key.scalar, &key.point, &rng)
        .map_err(|e| bad(&format!("failed to generate cert: {e}")))?;
    let now = SystemTime::now();
    let sig_alg = seq(&[&der(0x06, sig_oid)]);
    let version = der(0xa0, &der(0x02, &[2]));
    let validity = seq(&[&utc_time(now), &utc_time(now + std::time::Duration::from_secs(86400))]);
    let empty_name = seq(&[]);
    let spki = spki_der(&key.curve, kp.public_key().as_ref());
    let tbs = seq(&[&version, &der(0x02, &[0]), &sig_alg, &empty_name, &validity, &empty_name, &spki]);
    let sig = kp.sign(&rng, &tbs).map_err(|_| bad("failed to generate cert: sign"))?;
    let mut bits = vec![0u8];
    bits.extend_from_slice(sig.as_ref());
    Ok(seq(&[&tbs, &sig_alg, &der(0x03, &bits)]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_and_parse() {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        // PKCS#8 wraps the SEC1 key in an OCTET STRING: dig it out
        let (_, p8, _) = tlv(pkcs8.as_ref()).unwrap();
        let (_, _, r) = tlv(p8).unwrap(); // version
        let (_, _, r) = tlv(r).unwrap(); // algorithm
        let (_, sec1, _) = tlv(r).unwrap();
        let mut k = parse_sec1(sec1).unwrap_or_else(|_| {
            // ring omits the curve parameters inside SEC1; add them back
            let (_, body, _) = tlv(sec1).unwrap();
            let mut extra = body.to_vec();
            extra.extend_from_slice(&der(0xa0, &der(0x06, OID_P256)));
            parse_sec1(&der(0x30, &extra)).unwrap()
        });
        k.sec1.clear();
        let cert = self_signed(&k).unwrap();
        let spki = cert_spki(&cert).unwrap();
        let pubk = parse_spki(spki).unwrap().unwrap();
        assert_eq!(pubk.curve, OID_P256);
        assert_eq!(pubk.point, k.point);
        // rustls/webpki must accept it as an end-entity certificate
        let c = rustls_pki_types::CertificateDer::from(cert.clone());
        assert!(rustls::server::ParsedCertificate::try_from(&c).is_ok());
    }
}
