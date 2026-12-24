//! A TLS 1.2 ECDHE + AEAD client handshake (AES-GCM, ChaCha20-Poly1305)
//! with the same ClientHello control as the TLS 1.3 client. Used by Restls
//! with `version-hint: tls12`, which needs its own ECDHE keys and access to
//! the record keys afterwards.

use std::io;

use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::client::{alert_text, tls_err, CT_ALERT, CT_CCS, CT_HANDSHAKE};
use super::crypto::HashAlg;
use super::keys::KeyShareKeys;
use super::verify::{verify_signature, CertPolicy};

#[derive(Clone, Copy, Debug)]
pub struct Suite12 {
    pub id: u16,
    pub hash: HashAlg,
    pub key_len: usize,
    pub gcm: bool,
    alg: &'static aead::Algorithm,
}

pub const TLS12_SUITES: &[Suite12] = &[
    Suite12 { id: 0xc02b, hash: HashAlg::Sha256, key_len: 16, gcm: true, alg: &aead::AES_128_GCM },
    Suite12 { id: 0xc02f, hash: HashAlg::Sha256, key_len: 16, gcm: true, alg: &aead::AES_128_GCM },
    Suite12 { id: 0xc02c, hash: HashAlg::Sha384, key_len: 32, gcm: true, alg: &aead::AES_256_GCM },
    Suite12 { id: 0xc030, hash: HashAlg::Sha384, key_len: 32, gcm: true, alg: &aead::AES_256_GCM },
    Suite12 { id: 0xcca9, hash: HashAlg::Sha256, key_len: 32, gcm: false, alg: &aead::CHACHA20_POLY1305 },
    Suite12 { id: 0xcca8, hash: HashAlg::Sha256, key_len: 32, gcm: false, alg: &aead::CHACHA20_POLY1305 },
];

/// TLS 1.2 PRF (P_hash).
pub fn prf(h: HashAlg, secret: &[u8], label: &str, seed: &[u8], len: usize) -> Vec<u8> {
    let mut ls = label.as_bytes().to_vec();
    ls.extend_from_slice(seed);
    let mut out = Vec::with_capacity(len + h.len());
    let mut a = ls.clone();
    while out.len() < len {
        a = h.hmac(secret, &[&a]);
        out.extend_from_slice(&h.hmac(secret, &[&a, &ls]));
    }
    out.truncate(len);
    out
}

/// One direction of TLS 1.2 AEAD record protection.
pub struct Aead12 {
    key: LessSafeKey,
    iv: Vec<u8>,
    pub gcm: bool,
    pub seq: u64,
}

impl Aead12 {
    fn new(s: &Suite12, key: &[u8], iv: &[u8]) -> Aead12 {
        Aead12 { key: LessSafeKey::new(UnboundKey::new(s.alg, key).expect("key")), iv: iv.to_vec(), gcm: s.gcm, seq: 0 }
    }
    fn nonce(&self, explicit: &[u8]) -> Nonce {
        let mut n = [0u8; 12];
        if self.gcm {
            n[..4].copy_from_slice(&self.iv[..4]);
            n[4..].copy_from_slice(&explicit[..8]);
        } else {
            n.copy_from_slice(&self.iv[..12]);
            let s = self.seq.to_be_bytes();
            for i in 0..8 {
                n[4 + i] ^= s[i];
            }
        }
        Nonce::assume_unique_for_key(n)
    }
    fn aad(&self, typ: u8, len: usize) -> [u8; 13] {
        let mut a = [0u8; 13];
        a[..8].copy_from_slice(&self.seq.to_be_bytes());
        a[8] = typ;
        a[9] = 3;
        a[10] = 3;
        a[11] = (len >> 8) as u8;
        a[12] = len as u8;
        a
    }
    /// Append one protected record of `typ` (explicit nonce = sequence number, as Go does).
    pub fn seal(&mut self, typ: u8, data: &[u8], out: &mut Vec<u8>) {
        let expl = self.seq.to_be_bytes();
        let body_len = if self.gcm { 8 } else { 0 } + data.len() + 16;
        out.extend_from_slice(&[typ, 3, 3, (body_len >> 8) as u8, body_len as u8]);
        if self.gcm {
            out.extend_from_slice(&expl);
        }
        let start = out.len();
        out.extend_from_slice(data);
        let nonce = self.nonce(&expl);
        let aad = self.aad(typ, data.len());
        let tag = self.key.seal_in_place_separate_tag(nonce, Aad::from(aad), &mut out[start..]).expect("seal");
        out.extend_from_slice(tag.as_ref());
        self.seq += 1;
    }
    /// Open a record body in place: (plaintext start, length) within `body`.
    pub fn open_in_place(&mut self, hdr: &[u8], body: &mut [u8]) -> Option<(usize, usize)> {
        let typ = hdr[0];
        let (start, explicit) = if self.gcm {
            if body.len() < 8 + 16 {
                return None;
            }
            let mut e = [0u8; 8];
            e.copy_from_slice(&body[..8]);
            (8, Some(e))
        } else {
            if body.len() < 16 {
                return None;
            }
            (0, None)
        };
        let ct_len = body.len() - start;
        let nonce = self.nonce(explicit.as_ref().map(|e| &e[..]).unwrap_or(&[]));
        let aad = self.aad(typ, ct_len - 16);
        let plain = self.key.open_in_place(nonce, Aad::from(aad), &mut body[start..]).ok()?;
        let n = plain.len();
        self.seq += 1;
        Some((start, n))
    }

    /// Open a whole record (header included); `None` when it does not authenticate.
    pub fn open(&mut self, rec: &[u8]) -> Option<Vec<u8>> {
        if rec.len() < 5 {
            return None;
        }
        let typ = rec[0];
        let body = &rec[5..];
        let (expl, ct) = if self.gcm {
            if body.len() < 8 + 16 {
                return None;
            }
            (&body[..8], &body[8..])
        } else {
            if body.len() < 16 {
                return None;
            }
            (&[][..], body)
        };
        let mut buf = ct.to_vec();
        let nonce = self.nonce(expl);
        let aad = self.aad(typ, ct.len() - 16);
        let plain = self.key.open_in_place(nonce, Aad::from(aad), &mut buf).ok()?;
        let n = plain.len();
        buf.truncate(n);
        self.seq += 1;
        Some(buf)
    }
}

/// Result of a TLS 1.2 handshake.
pub struct Tls12Session {
    pub suite: Suite12,
    pub server_random: [u8; 32],
    pub client_random: [u8; 32],
    pub read: Aead12,
    pub write: Aead12,
    pub client_finished_record: Vec<u8>,
    /// the server's Finished record arrived masked and was unmasked
    pub server_ctr_disabled: bool,
    pub alpn: Option<String>,
    /// raw bytes read past the server Finished
    pub leftover: Vec<u8>,
}


struct Rd<'a, S> {
    io: &'a mut S,
    buf: Vec<u8>,
    hs: Vec<u8>,
}

impl<S: AsyncRead + Unpin> Rd<'_, S> {
    async fn record(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if self.buf.len() >= 5 {
                let len = u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
                if len > 16384 + 2048 {
                    return Err(tls_err("tls: oversized record received"));
                }
                if self.buf.len() >= 5 + len {
                    return Ok(self.buf.drain(..5 + len).collect());
                }
            }
            let mut tmp = [0u8; 16384];
            let n = self.io.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF"));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }
    async fn message(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if self.hs.len() >= 4 {
                let len = ((self.hs[1] as usize) << 16) | ((self.hs[2] as usize) << 8) | self.hs[3] as usize;
                if self.hs.len() >= 4 + len {
                    return Ok(self.hs.drain(..4 + len).collect());
                }
            }
            let r = self.record().await?;
            match r[0] {
                CT_HANDSHAKE => self.hs.extend_from_slice(&r[5..]),
                CT_ALERT => {
                    return Err(tls_err(format!("remote error: tls: {}", alert_text(r.get(6).copied().unwrap_or(0)))))
                }
                t => return Err(tls_err(format!("tls: unexpected record type {t} during the TLS 1.2 handshake"))),
            }
        }
    }
}

fn u24(b: &[u8]) -> usize {
    ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize
}

fn hs_msg(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![typ, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
    m.extend_from_slice(body);
    m
}

/// Run a TLS 1.2 handshake: send `client_hello` (the encoded message),
/// use `keys` for the curve the server picks (X25519, P-256, P-384).
/// `finished_mask` gives, from the server random, the 16-byte mask the
/// server XORs into its Finished record (Restls), or `None`.
#[allow(clippy::too_many_arguments)]
pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    client_hello: &[u8],
    client_random: [u8; 32],
    keys: &mut KeyShareKeys,
    policy: &CertPolicy,
    verify_name: &str,
    offered_alpn: &[String],
    finished_mask: impl FnOnce(&[u8; 32]) -> Option<[u8; 16]>,
) -> io::Result<Tls12Session> {
    let mut out = Vec::with_capacity(client_hello.len() + 5);
    out.extend_from_slice(&[CT_HANDSHAKE, 3, 1, (client_hello.len() >> 8) as u8, client_hello.len() as u8]);
    out.extend_from_slice(client_hello);
    io.write_all(&out).await?;
    let mut rd = Rd { io, buf: Vec::new(), hs: Vec::new() };
    let sh = rd.message().await?;
    after_server_hello(rd, client_hello.to_vec(), sh, client_random, keys, policy, verify_name, offered_alpn, finished_mask)
        .await
}

/// Continue a handshake whose ServerHello (`sh`, a handshake message)
/// selected TLS 1.2. `raw` and `hs` are bytes already read past it (raw
/// records and buffered handshake data); `transcript` holds the ClientHello.
#[allow(clippy::too_many_arguments)]
pub async fn continue_from_server_hello<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    raw: Vec<u8>,
    hs: Vec<u8>,
    transcript: Vec<u8>,
    sh: Vec<u8>,
    client_random: [u8; 32],
    keys: &mut KeyShareKeys,
    policy: &CertPolicy,
    verify_name: &str,
    offered_alpn: &[String],
) -> io::Result<Tls12Session> {
    let rd = Rd { io, buf: raw, hs };
    after_server_hello(rd, transcript, sh, client_random, keys, policy, verify_name, offered_alpn, |_| None).await
}

#[allow(clippy::too_many_arguments)]
async fn after_server_hello<S: AsyncRead + AsyncWrite + Unpin>(
    mut rd: Rd<'_, S>,
    mut transcript: Vec<u8>,
    sh: Vec<u8>,
    client_random: [u8; 32],
    keys: &mut KeyShareKeys,
    policy: &CertPolicy,
    verify_name: &str,
    offered_alpn: &[String],
    finished_mask: impl FnOnce(&[u8; 32]) -> Option<[u8; 16]>,
) -> io::Result<Tls12Session> {
    let bad = |m: &str| tls_err(format!("tls: {m}"));
    if sh[0] != 2 {
        return Err(bad("unexpected message (want ServerHello)"));
    }
    let b = &sh[4..];
    if b.len() < 38 || b[0] != 3 || b[1] != 3 {
        return Err(bad("server does not speak TLS 1.2"));
    }
    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(&b[2..34]);
    let sl = b[34] as usize;
    let mut p = 35 + sl;
    let cipher = u16::from_be_bytes([*b.get(p).ok_or_else(|| bad("bad ServerHello"))?, b[p + 1]]);
    p += 2;
    if b.get(p) != Some(&0) {
        return Err(bad("server selected unsupported compression format"));
    }
    p += 1;
    let (mut ems, mut ticket, mut alpn) = (false, false, None);
    if b.len() >= p + 2 {
        let el = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
        let mut e = b.get(p + 2..p + 2 + el).ok_or_else(|| bad("bad ServerHello"))?;
        while e.len() >= 4 {
            let t = u16::from_be_bytes([e[0], e[1]]);
            let l = u16::from_be_bytes([e[2], e[3]]) as usize;
            let d = e.get(4..4 + l).ok_or_else(|| bad("bad ServerHello"))?;
            match t {
                43 if d.len() == 2 && d == [3, 4] => return Err(bad("server selected TLS 1.3")),
                23 => ems = true,
                35 => ticket = true,
                16 if d.len() >= 3 => alpn = Some(String::from_utf8_lossy(&d[3..3 + (d[2] as usize).min(d.len() - 3)]).into_owned()),
                _ => {}
            }
            e = &e[4 + l..];
        }
    }
    if let Some(a) = &alpn {
        if !offered_alpn.iter().any(|x| x == a) {
            return Err(bad("server selected unadvertised ALPN protocol"));
        }
    }
    let finished_mask = finished_mask(&server_random);
    let suite = *TLS12_SUITES.iter().find(|s| s.id == cipher).ok_or_else(|| bad("server chose an unconfigured cipher suite"))?;
    let h = suite.hash;
    transcript.extend_from_slice(&sh);

    let mut chain: Vec<Vec<u8>> = Vec::new();
    let mut curve = 0u16;
    let mut server_pub = Vec::new();
    let mut cert_requested = false;
    loop {
        let m = rd.message().await?;
        let body = &m[4..];
        match m[0] {
            11 => {
                let l = u24(body.get(..3).ok_or_else(|| bad("bad certificate"))?);
                let mut list = body.get(3..3 + l).ok_or_else(|| bad("bad certificate"))?;
                while list.len() >= 3 {
                    let cl = u24(list);
                    chain.push(list.get(3..3 + cl).ok_or_else(|| bad("bad certificate"))?.to_vec());
                    list = &list[3 + cl..];
                }
            }
            22 => {} // CertificateStatus
            12 => {
                if body.len() < 4 || body[0] != 3 {
                    return Err(bad("server selected unsupported curve"));
                }
                curve = u16::from_be_bytes([body[1], body[2]]);
                let pl = body[3] as usize;
                server_pub = body.get(4..4 + pl).ok_or_else(|| bad("bad ServerKeyExchange"))?.to_vec();
                let params = &body[..4 + pl];
                let rest = &body[4 + pl..];
                if rest.len() < 4 || chain.is_empty() {
                    return Err(bad("bad ServerKeyExchange"));
                }
                let scheme = u16::from_be_bytes([rest[0], rest[1]]);
                let sigl = u16::from_be_bytes([rest[2], rest[3]]) as usize;
                let sig = rest.get(4..4 + sigl).ok_or_else(|| bad("bad ServerKeyExchange"))?;
                let mut signed = Vec::with_capacity(64 + params.len());
                signed.extend_from_slice(&client_random);
                signed.extend_from_slice(&server_random);
                signed.extend_from_slice(params);
                verify_signature(&chain[0], scheme, &signed, sig, true)?;
            }
            13 => cert_requested = true,
            14 => {
                transcript.extend_from_slice(&m);
                break;
            }
            t => return Err(bad(&format!("unexpected handshake message {t}"))),
        }
        transcript.extend_from_slice(&m);
    }
    if curve == 0 {
        return Err(bad("server did not send a key exchange (only ECDHE suites are supported)"));
    }
    policy.verify(&chain, verify_name)?;
    if !keys.has(curve) {
        // Go generates the ECDHE key once the server picked the curve
        keys.generate_utls(curve)?;
    }
    let my_pub = match curve {
        0x001d => keys.x25519.as_ref().map(|k| x25519_dalek::PublicKey::from(k).as_bytes().to_vec()),
        _ => None,
    };
    // P-256/P-384 public keys must be recorded before agreement consumes the key
    let my_pub = match my_pub {
        Some(p) => p,
        None => keys.public_of(curve).ok_or_else(|| bad("server selected unsupported curve"))?,
    };
    let pms = keys.agree(curve, &server_pub)?;

    let mut flight = Vec::new();
    if cert_requested {
        let m = hs_msg(11, &[0, 0, 0]);
        flight.extend_from_slice(&[CT_HANDSHAKE, 3, 3, 0, m.len() as u8]);
        flight.extend_from_slice(&m);
        transcript.extend_from_slice(&m);
    }
    let mut ckx_body = vec![my_pub.len() as u8];
    ckx_body.extend_from_slice(&my_pub);
    let ckx = hs_msg(16, &ckx_body);
    flight.extend_from_slice(&[CT_HANDSHAKE, 3, 3, (ckx.len() >> 8) as u8, ckx.len() as u8]);
    flight.extend_from_slice(&ckx);
    transcript.extend_from_slice(&ckx);
    let master = if ems {
        prf(h, &pms, "extended master secret", &h.hash(&transcript), 48)
    } else {
        let mut seed = client_random.to_vec();
        seed.extend_from_slice(&server_random);
        prf(h, &pms, "master secret", &seed, 48)
    };
    let iv_len = if suite.gcm { 4 } else { 12 };
    let mut seed = server_random.to_vec();
    seed.extend_from_slice(&client_random);
    let kb = prf(h, &master, "key expansion", &seed, 2 * suite.key_len + 2 * iv_len);
    let (ck, rest) = kb.split_at(suite.key_len);
    let (sk, rest) = rest.split_at(suite.key_len);
    let (civ, siv) = rest.split_at(iv_len);
    let mut write = Aead12::new(&suite, ck, civ);
    let mut read = Aead12::new(&suite, sk, siv);
    let vd = prf(h, &master, "client finished", &h.hash(&transcript), 12);
    let fin = hs_msg(20, &vd);
    transcript.extend_from_slice(&fin);
    flight.extend_from_slice(&[CT_CCS, 3, 3, 0, 1, 1]);
    let fstart = flight.len();
    write.seal(CT_HANDSHAKE, &fin, &mut flight);
    let client_finished_record = flight[fstart..].to_vec();
    rd.io.write_all(&flight).await?;
    rd.io.flush().await?;

    // [NewSessionTicket], ChangeCipherSpec, Finished
    let mut ccs = false;
    let mut server_ctr_disabled = false;
    loop {
        let rec = rd.record().await?;
        match rec[0] {
            CT_ALERT => {
                return Err(tls_err(format!("remote error: tls: {}", alert_text(rec.get(6).copied().unwrap_or(0)))))
            }
            CT_HANDSHAKE if !ccs => {
                rd.hs.extend_from_slice(&rec[5..]);
                while rd.hs.len() >= 4 {
                    let l = u24(&rd.hs[1..4]);
                    if rd.hs.len() < 4 + l {
                        break;
                    }
                    let m: Vec<u8> = rd.hs.drain(..4 + l).collect();
                    if m[0] != 4 || !ticket {
                        return Err(bad("unexpected handshake message before ChangeCipherSpec"));
                    }
                    transcript.extend_from_slice(&m);
                }
            }
            CT_CCS if !ccs => {
                if !rd.hs.is_empty() {
                    return Err(bad("partial handshake message before ChangeCipherSpec"));
                }
                ccs = true;
            }
            CT_HANDSHAKE => {
                let mut unmasked = rec.clone();
                if let Some(mask) = finished_mask {
                    let mut off = 5;
                    if suite.gcm && rec.len() >= 13 && rec[5..13] == [0u8; 8] {
                        off += 8;
                    } else {
                        server_ctr_disabled = true;
                    }
                    for i in 0..16 {
                        if off + i < unmasked.len() {
                            unmasked[off + i] ^= mask[i];
                        }
                    }
                }
                let seq0 = read.seq;
                let plain = match read.open(&unmasked) {
                    Some(p) => p,
                    None => {
                        read.seq = seq0;
                        if finished_mask.is_some() && read.open(&rec).is_some() {
                            return Err(tls_err(
                                "restls: server authentication failed (not a Restls server, or a wrong password)",
                            ));
                        }
                        return Err(tls_err("tls: bad record MAC"));
                    }
                };
                let want = hs_msg(20, &prf(h, &master, "server finished", &h.hash(&transcript), 12));
                if plain != want {
                    return Err(bad("server's Finished message was incorrect"));
                }
                break;
            }
            t => return Err(bad(&format!("unexpected record type {t}"))),
        }
    }
    let leftover = std::mem::take(&mut rd.buf);
    Ok(Tls12Session {
        suite,
        server_random,
        client_random,
        read,
        write,
        client_finished_record,
        server_ctr_disabled,
        alpn,
        leftover,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 5246 test vector (TLS 1.2 PRF with SHA-256) from the IETF list.
    #[test]
    fn prf_sha256() {
        let secret = hex::decode("9bbe436ba940f017b17652849a71db35").unwrap();
        let seed = hex::decode("a0ba9f936cda311827a6f796ffd5198c").unwrap();
        let out = prf(HashAlg::Sha256, &secret, "test label", &seed, 100);
        assert_eq!(
            hex::encode(&out[..16]),
            "e3f229ba727be17b8d122620557cd453"
        );
    }

    #[test]
    fn aead12_roundtrip() {
        for s in TLS12_SUITES {
            let key = vec![1u8; s.key_len];
            let iv = vec![2u8; if s.gcm { 4 } else { 12 }];
            let mut w = Aead12::new(s, &key, &iv);
            let mut r = Aead12::new(s, &key, &iv);
            let mut out = Vec::new();
            w.seal(23, b"abc", &mut out);
            assert_eq!(r.open(&out).unwrap(), b"abc");
        }
    }
}
