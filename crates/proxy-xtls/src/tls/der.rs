//! Just enough DER to pull the public key and the signature out of an X.509
//! certificate (CertificateVerify checks and REALITY's temporary certificate).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlg {
    Rsa,
    EcP256,
    EcP384,
    EcOther,
    Ed25519,
    Other,
}

pub struct Spki<'a> {
    pub alg: KeyAlg,
    /// RSA: the DER RSAPublicKey; EC: the uncompressed point; Ed25519: 32 bytes.
    pub key: &'a [u8],
}

/// Read one TLV: returns (tag, content, rest).
pub fn tlv(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if d.len() < 2 {
        return None;
    }
    let tag = d[0];
    let (len, hdr) = match d[1] {
        l if l < 0x80 => (l as usize, 2),
        0x81 => (*d.get(2)? as usize, 3),
        0x82 => (((*d.get(2)? as usize) << 8) | *d.get(3)? as usize, 4),
        0x83 => (((*d.get(2)? as usize) << 16) | ((*d.get(3)? as usize) << 8) | *d.get(4)? as usize, 5),
        _ => return None,
    };
    if d.len() < hdr + len {
        return None;
    }
    Some((tag, &d[hdr..hdr + len], &d[hdr + len..]))
}

const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

fn parts(cert: &[u8]) -> Option<(&[u8], &[u8])> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (t, c, _) = tlv(cert)?;
    if t != 0x30 {
        return None;
    }
    let (t, tbs, rest) = tlv(c)?;
    if t != 0x30 {
        return None;
    }
    let (_, _sigalg, rest) = tlv(rest)?;
    let (t, sig, _) = tlv(rest)?;
    if t != 0x03 || sig.is_empty() {
        return None;
    }
    Some((tbs, &sig[1..]))
}

/// The certificate's SubjectPublicKeyInfo key.
pub fn cert_spki(cert: &[u8]) -> Option<Spki<'_>> {
    let (tbs, _) = parts(cert)?;
    let mut rest = tbs;
    // optional [0] version
    if rest.first() == Some(&0xa0) {
        rest = tlv(rest)?.2;
    }
    // serialNumber, signature, issuer, validity, subject
    for _ in 0..5 {
        rest = tlv(rest)?.2;
    }
    let (t, spki, _) = tlv(rest)?;
    if t != 0x30 {
        return None;
    }
    let (t, alg, rest) = tlv(spki)?;
    if t != 0x30 {
        return None;
    }
    let (t, key, _) = tlv(rest)?;
    if t != 0x03 || key.is_empty() {
        return None;
    }
    let key = &key[1..];
    let (t, oid, params) = tlv(alg)?;
    if t != 0x06 {
        return None;
    }
    let kalg = if oid == OID_RSA {
        KeyAlg::Rsa
    } else if oid == OID_ED25519 {
        KeyAlg::Ed25519
    } else if oid == OID_EC {
        match tlv(params) {
            Some((0x06, c, _)) if c == OID_P256 => KeyAlg::EcP256,
            Some((0x06, c, _)) if c == OID_P384 => KeyAlg::EcP384,
            _ => KeyAlg::EcOther,
        }
    } else {
        KeyAlg::Other
    };
    Some(Spki { alg: kalg, key })
}

/// REALITY: the Ed25519 public key and the raw signature value of a certificate.
pub fn cert_ed25519_parts(cert: &[u8]) -> Option<(&[u8], &[u8])> {
    let spki = cert_spki(cert)?;
    if spki.alg != KeyAlg::Ed25519 {
        return None;
    }
    let (_, sig) = parts(cert)?;
    Some((spki.key, sig))
}
