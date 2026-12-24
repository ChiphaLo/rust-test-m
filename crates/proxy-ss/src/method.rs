//! Shadowsocks method registry (sing-shadowsocks2 `CreateMethod`) and the
//! UDP packet codecs of each method family.

use std::io;
use std::sync::Arc;

use base64::Engine;
use parking_lot::Mutex;
use proxy_core::Address;
use rand::Rng;

use crate::aead_stream::{unix_now, AeadConfig, Eih, Kdf, LEGACY_MAX_PAYLOAD, SS2022_MAX_PAYLOAD};
use crate::crypto::{evp_bytes_to_key, fill_random, hkdf_sha1, session_key_2022, Aead, AeadKind, AesBlock, StreamKind, TAG_LEN};
use crate::simple_stream::StreamCfg;

pub enum Method {
    None,
    Aead(Arc<AeadConfig>),
    Ss2022(Arc<Ss2022>),
    Stream(Arc<StreamCfg>),
}

pub struct Ss2022 {
    pub tcp: Arc<AeadConfig>,
    pub kind: AeadKind,
    pub key_len: usize,
    pub psks: Vec<Vec<u8>>,
    pub hashes: Vec<[u8; 16]>,
    /// AES variants: header block ciphers (encrypt with psk[0], decrypt with psk[last])
    pub block_enc: Option<AesBlock>,
    pub block_dec: Option<AesBlock>,
    /// ChaCha variants: XChaCha AEAD keyed with psk[0]
    pub udp_aead: Option<Aead>,
}

fn legacy_aead(name: &str) -> Option<AeadKind> {
    Some(match name {
        "aes-128-gcm" => AeadKind::Aes128Gcm,
        "aes-192-gcm" => AeadKind::Aes192Gcm,
        "aes-256-gcm" => AeadKind::Aes256Gcm,
        "chacha20-ietf-poly1305" => AeadKind::ChaCha20Poly1305,
        "xchacha20-ietf-poly1305" => AeadKind::XChaCha20Poly1305,
        "chacha8-ietf-poly1305" => AeadKind::ChaCha8Poly1305,
        "xchacha8-ietf-poly1305" => AeadKind::XChaCha8Poly1305,
        "aes-128-ccm" => AeadKind::Aes128Ccm,
        "aes-192-ccm" => AeadKind::Aes192Ccm,
        "aes-256-ccm" => AeadKind::Aes256Ccm,
        "aes-128-gcm-siv" => AeadKind::Aes128GcmSiv,
        "aes-256-gcm-siv" => AeadKind::Aes256GcmSiv,
        "rabbit128-poly1305" => AeadKind::Rabbit128Poly1305,
        "aegis-128l" => AeadKind::Aegis128L,
        "aegis-256" => AeadKind::Aegis256,
        "deoxys-ii-256-128" => AeadKind::DeoxysII256,
        "lea-128-gcm" => AeadKind::Lea128Gcm,
        "lea-192-gcm" => AeadKind::Lea192Gcm,
        "lea-256-gcm" => AeadKind::Lea256Gcm,
        "ascon128" => AeadKind::Ascon128,
        "ascon128a" => AeadKind::Ascon128a,
        "aez-384" => AeadKind::Aez384,
        _ => return None,
    })
}

/// Legacy AEAD methods registered by sing-shadowsocks2 that are not
/// implemented natively (yet).
const LEGACY_AEAD_UNIMPLEMENTED: &[&str] = &[];

fn ss2022_aead(name: &str) -> Option<AeadKind> {
    Some(match name {
        "2022-blake3-aes-128-gcm" => AeadKind::Aes128Gcm,
        "2022-blake3-aes-256-gcm" => AeadKind::Aes256Gcm,
        "2022-blake3-chacha20-poly1305" => AeadKind::ChaCha20Poly1305,
        "2022-blake3-chacha8-poly1305" => AeadKind::ChaCha8Poly1305,
        "2022-blake3-aes-128-ccm" => AeadKind::Aes128Ccm,
        "2022-blake3-aes-256-ccm" => AeadKind::Aes256Ccm,
        _ => return None,
    })
}

fn stream_kind(name: &str) -> Option<StreamKind> {
    Some(match name {
        "aes-128-ctr" => StreamKind::Aes128Ctr,
        "aes-192-ctr" => StreamKind::Aes192Ctr,
        "aes-256-ctr" => StreamKind::Aes256Ctr,
        "aes-128-cfb" => StreamKind::Aes128Cfb,
        "aes-192-cfb" => StreamKind::Aes192Cfb,
        "aes-256-cfb" => StreamKind::Aes256Cfb,
        "rc4-md5" => StreamKind::Rc4Md5,
        "chacha20-ietf" => StreamKind::ChaCha20Ietf,
        "xchacha20" => StreamKind::XChaCha20,
        "chacha20" => StreamKind::ChaCha20,
        _ => return None,
    })
}

/// Go `base64.StdEncoding.DecodeString` (padding required, lenient trailing bits).
fn go_std_b64(s: &str) -> Result<Vec<u8>, String> {
    let eng = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireCanonical),
    );
    let clean: String = s.chars().filter(|c| *c != '\r' && *c != '\n').collect();
    eng.decode(clean.as_bytes()).map_err(|e| match e {
        base64::DecodeError::InvalidByte(off, _) => format!("illegal base64 data at input byte {off}"),
        base64::DecodeError::InvalidLength(n) => format!("illegal base64 data at input byte {n}"),
        base64::DecodeError::InvalidLastSymbol(off, _) => format!("illegal base64 data at input byte {off}"),
        base64::DecodeError::InvalidPadding => format!("illegal base64 data at input byte {}", clean.len()),
    })
}

impl Method {
    /// `shadowsocks.CreateMethod(name, {Password})`; the error text is the
    /// inner error mihomo wraps.
    pub fn create(name: &str, password: &str) -> Result<Method, String> {
        if name == "none" {
            return Ok(Method::None);
        }
        if let Some(kind) = legacy_aead(name) {
            if password.is_empty() {
                return Err("missing password".into());
            }
            let kl = kind.key_len();
            let master = evp_bytes_to_key(password.as_bytes(), kl);
            return Ok(Method::Aead(Arc::new(AeadConfig {
                kind,
                salt_len: kl,
                kdf: Kdf::Hkdf(master),
                ss2022: false,
                eih: None,
                max_payload: LEGACY_MAX_PAYLOAD,
                snell: false,
            })));
        }
        if LEGACY_AEAD_UNIMPLEMENTED.contains(&name) {
            return Err(format!("unsupported method: {name} (not implemented natively)"));
        }
        if let Some(kind) = ss2022_aead(name) {
            let mut psks = Vec::new();
            if !password.is_empty() {
                for part in password.split(':') {
                    psks.push(go_std_b64(part).map_err(|e| format!("decode key: {e}"))?);
                }
            }
            let is_chacha = matches!(kind, AeadKind::ChaCha20Poly1305 | AeadKind::ChaCha8Poly1305);
            if is_chacha && psks.len() > 1 {
                return Err("Shadowsocks 2022 EIH support only available in AES ciphers".into());
            }
            let kl = kind.key_len();
            if psks.is_empty() {
                return Err("missing password".into());
            }
            for k in &psks {
                if k.len() != kl {
                    return Err(format!("bad key length, required {kl}, got {}", k.len()));
                }
            }
            let mut hashes = Vec::new();
            for k in psks.iter().skip(1) {
                let h = blake3::hash(k);
                let mut x = [0u8; 16];
                // Sum512: the first 16 bytes equal the 256-bit hash prefix
                x.copy_from_slice(&h.as_bytes()[..16]);
                hashes.push(x);
            }
            let last = psks.last().unwrap().clone();
            let eih = if psks.len() > 1 {
                Some(Eih { ipsks: psks[..psks.len() - 1].to_vec(), hashes: hashes.clone() })
            } else {
                None
            };
            let tcp = Arc::new(AeadConfig {
                kind,
                salt_len: kl,
                kdf: Kdf::Blake3(last.clone()),
                ss2022: true,
                eih,
                max_payload: SS2022_MAX_PAYLOAD,
                snell: false,
            });
            let (block_enc, block_dec, udp_aead) = if is_chacha {
                let xk = if kind == AeadKind::ChaCha20Poly1305 { AeadKind::XChaCha20Poly1305 } else { AeadKind::XChaCha8Poly1305 };
                (None, None, Some(Aead::new(xk, &psks[0]).map_err(|e| e.to_string())?))
            } else {
                (
                    Some(AesBlock::new(&psks[0]).map_err(|e| e.to_string())?),
                    Some(AesBlock::new(&last).map_err(|e| e.to_string())?),
                    None,
                )
            };
            return Ok(Method::Ss2022(Arc::new(Ss2022 {
                tcp,
                kind,
                key_len: kl,
                psks,
                hashes,
                block_enc,
                block_dec,
                udp_aead,
            })));
        }
        if let Some(kind) = stream_kind(name) {
            if password.is_empty() {
                return Err("missing password".into());
            }
            let key = evp_bytes_to_key(password.as_bytes(), kind.key_len());
            return Ok(Method::Stream(Arc::new(StreamCfg { kind, key })));
        }
        Err(format!("unknown method: {name}"))
    }
}

// ------------------------------------------------------------------ UDP

/// sing `M.SocksaddrSerializer` for a destination (IPv4-mapped unwrapped).
pub fn socks_addr(dst: &Address) -> Vec<u8> {
    let a = match dst {
        Address::Ip(sa) => match sa.ip() {
            std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Address::Ip(std::net::SocketAddr::new(v4.into(), sa.port())),
                None => dst.clone(),
            },
            _ => dst.clone(),
        },
        _ => dst.clone(),
    };
    a.socks_bytes()
}

fn short() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "packet too short")
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

/// Sliding replay window (sing-shadowsocks2 `SlidingWindow`).
#[derive(Clone)]
pub struct SlidingWindow {
    last: u64,
    ring: [u64; 128],
}

impl Default for SlidingWindow {
    fn default() -> Self {
        SlidingWindow { last: 0, ring: [0; 128] }
    }
}

impl SlidingWindow {
    const SIZE: u64 = 127 * 64;
    pub fn check(&self, c: u64) -> bool {
        if c > self.last {
            return true;
        }
        if self.last - c > Self::SIZE {
            return false;
        }
        let bi = (c >> 6) & 127;
        (self.ring[bi as usize] >> (c & 63)) & 1 == 0
    }
    pub fn add(&mut self, c: u64) {
        let block = c >> 6;
        if c > self.last {
            let mut lbi = self.last >> 6;
            let diff = (block - lbi).min(128);
            for _ in 0..diff {
                lbi = (lbi + 1) & 127;
                self.ring[lbi as usize] = 0;
            }
            self.last = c;
        }
        self.ring[(block & 127) as usize] |= 1 << (c & 63);
    }
}

#[derive(Default)]
struct RemoteState {
    remote_id: u64,
    remote_cipher: Option<Arc<Aead>>,
    window: SlidingWindow,
    last_remote_id: u64,
    last_cipher: Option<Arc<Aead>>,
    last_window: SlidingWindow,
    last_seen: i64,
}

/// Client UDP session for Shadowsocks 2022.
pub struct Session2022 {
    pub id: u64,
    packet_id: std::sync::atomic::AtomicU64,
    cipher: Option<Aead>,
    remote: Mutex<RemoteState>,
}

impl Session2022 {
    pub fn new(m: &Ss2022) -> io::Result<Session2022> {
        let id: u64 = rand::thread_rng().gen();
        let cipher = if m.udp_aead.is_none() {
            let key = session_key_2022(m.psks.last().unwrap(), &id.to_be_bytes(), m.key_len);
            Some(Aead::new(m.kind, &key)?)
        } else {
            None
        };
        Ok(Session2022 { id, packet_id: std::sync::atomic::AtomicU64::new(0), cipher, remote: Mutex::new(RemoteState::default()) })
    }
    fn next_packet_id(&self) -> u64 {
        self.packet_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }
}

/// Per-association UDP codec.
pub enum UdpCodec {
    None,
    Aead(Arc<AeadConfig>),
    Stream(Arc<StreamCfg>),
    Ss2022(Arc<Ss2022>, Session2022),
}

impl UdpCodec {
    pub fn new(m: &Method) -> io::Result<UdpCodec> {
        Ok(match m {
            Method::None => UdpCodec::None,
            Method::Aead(c) => UdpCodec::Aead(c.clone()),
            Method::Stream(c) => UdpCodec::Stream(c.clone()),
            Method::Ss2022(c) => UdpCodec::Ss2022(c.clone(), Session2022::new(c)?),
        })
    }

    /// Build one encrypted packet for `dst`.
    pub fn encode(&self, payload: &[u8], dst: &Address) -> io::Result<Vec<u8>> {
        let addr = socks_addr(dst);
        match self {
            UdpCodec::None => {
                let mut v = Vec::with_capacity(addr.len() + payload.len());
                v.extend_from_slice(&addr);
                v.extend_from_slice(payload);
                Ok(v)
            }
            UdpCodec::Aead(cfg) => {
                let sl = cfg.salt_len;
                let mut v = vec![0u8; sl + addr.len() + payload.len() + TAG_LEN];
                fill_random(&mut v[..sl]);
                let aead = cfg.derive(&v[..sl].to_vec())?;
                v[sl..sl + addr.len()].copy_from_slice(&addr);
                v[sl + addr.len()..sl + addr.len() + payload.len()].copy_from_slice(payload);
                let pl = addr.len() + payload.len();
                aead.seal(&[0u8; 32], &mut v[sl..], pl);
                Ok(v)
            }
            UdpCodec::Stream(cfg) => {
                let il = cfg.kind.iv_len();
                let mut v = vec![0u8; il + addr.len() + payload.len()];
                fill_random(&mut v[..il]);
                v[il..il + addr.len()].copy_from_slice(&addr);
                v[il + addr.len()..].copy_from_slice(payload);
                let iv = v[..il].to_vec();
                crate::crypto::StreamCipherState::new(cfg.kind, &cfg.key, &iv, true).apply(&mut v[il..]);
                Ok(v)
            }
            UdpCodec::Ss2022(m, s) => {
                let padding = if dst.port() == 53 && payload.len() < 900 {
                    rand::thread_rng().gen_range(0..900 - payload.len()) + 1
                } else {
                    0
                };
                let mut v = Vec::with_capacity(24 + 16 + 16 * m.hashes.len() + 11 + padding + addr.len() + payload.len() + TAG_LEN);
                if let Some(aead) = &m.udp_aead {
                    let mut nonce = [0u8; 24];
                    fill_random(&mut nonce);
                    v.extend_from_slice(&nonce);
                    v.extend_from_slice(&s.id.to_be_bytes());
                    v.extend_from_slice(&s.next_packet_id().to_be_bytes());
                    v.push(0);
                    v.extend_from_slice(&unix_now().to_be_bytes());
                    v.extend_from_slice(&(padding as u16).to_be_bytes());
                    v.resize(v.len() + padding, 0);
                    v.extend_from_slice(&addr);
                    v.extend_from_slice(payload);
                    let pl = v.len() - 24;
                    v.resize(v.len() + TAG_LEN, 0);
                    aead.seal(&nonce, &mut v[24..], pl);
                    return Ok(v);
                }
                v.extend_from_slice(&s.id.to_be_bytes());
                v.extend_from_slice(&s.next_packet_id().to_be_bytes());
                // EIH: AES(psk_i).encrypt(hash_i XOR packet_header)
                for (i, h) in m.hashes.iter().enumerate() {
                    let mut blk = [0u8; 16];
                    for j in 0..16 {
                        blk[j] = h[j] ^ v[j];
                    }
                    AesBlock::new(&m.psks[i])?.encrypt(&mut blk);
                    v.extend_from_slice(&blk);
                }
                let data_index = v.len();
                v.push(0);
                v.extend_from_slice(&unix_now().to_be_bytes());
                v.extend_from_slice(&(padding as u16).to_be_bytes());
                v.resize(v.len() + padding, 0);
                v.extend_from_slice(&addr);
                v.extend_from_slice(payload);
                let pl = v.len() - data_index;
                v.resize(v.len() + TAG_LEN, 0);
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&v[4..16]);
                s.cipher.as_ref().unwrap().seal(&nonce, &mut v[data_index..], pl);
                m.block_enc.as_ref().unwrap().encrypt(&mut v[..16]);
                Ok(v)
            }
        }
    }

    /// Decode a received packet in place: the payload is moved to the front
    /// of `buf`; returns (payload length, source address).
    pub fn decode(&self, buf: &mut [u8], n: usize) -> io::Result<(usize, Address)> {
        let (start, end) = match self {
            UdpCodec::None => (0, n),
            UdpCodec::Aead(cfg) => {
                let sl = cfg.salt_len;
                if n < sl {
                    return Err(short());
                }
                let mut key = vec![0u8; cfg.kind.key_len()];
                if let Kdf::Hkdf(master) = &cfg.kdf {
                    hkdf_sha1(master, &buf[..sl], &mut key);
                }
                let aead = Aead::new(cfg.kind, &key)?;
                let pl = aead.open(&[0u8; 32], &mut buf[sl..n])?;
                (sl, sl + pl)
            }
            UdpCodec::Stream(cfg) => {
                let il = cfg.kind.iv_len();
                if n < il {
                    return Err(short());
                }
                let iv = buf[..il].to_vec();
                crate::crypto::StreamCipherState::new(cfg.kind, &cfg.key, &iv, false).apply(&mut buf[il..n]);
                (il, n)
            }
            UdpCodec::Ss2022(m, s) => return decode_2022(m, s, buf, n),
        };
        let (addr, al) = Address::read_socks(&buf[start..end])?;
        let plen = end - start - al;
        buf.copy_within(start + al..end, 0);
        Ok((plen, unwrap_addr(addr)))
    }
}

fn unwrap_addr(a: Address) -> Address {
    match a {
        Address::Ip(sa) => match sa.ip() {
            std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Address::Ip(std::net::SocketAddr::new(v4.into(), sa.port())),
                None => Address::Ip(sa),
            },
            _ => Address::Ip(sa),
        },
        d => d,
    }
}

fn decode_2022(m: &Ss2022, s: &Session2022, buf: &mut [u8], n: usize) -> io::Result<(usize, Address)> {
    let (mut p, end);
    let session_id;
    let packet_id;
    let mut new_cipher: Option<Arc<Aead>> = None;
    if let Some(aead) = &m.udp_aead {
        if n < 24 + 30 {
            return Err(short());
        }
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&buf[..24]);
        let pl = aead.open(&nonce, &mut buf[24..n]).map_err(|_| bad("decrypt packet: cipher: message authentication failed"))?;
        p = 24;
        end = 24 + pl;
        session_id = u64::from_be_bytes(buf[p..p + 8].try_into().unwrap());
        packet_id = u64::from_be_bytes(buf[p + 8..p + 16].try_into().unwrap());
        let st = s.remote.lock();
        if session_id == st.remote_id && !st.window.check(packet_id)
            || session_id == st.last_remote_id && !st.last_window.check(packet_id)
        {
            return Err(bad("packet id not unique"));
        }
        p += 16;
    } else {
        if n < 30 {
            return Err(short());
        }
        m.block_dec.as_ref().unwrap().decrypt(&mut buf[..16]);
        session_id = u64::from_be_bytes(buf[..8].try_into().unwrap());
        packet_id = u64::from_be_bytes(buf[8..16].try_into().unwrap());
        let cipher = {
            let st = s.remote.lock();
            if session_id == st.remote_id && !st.window.check(packet_id)
                || session_id == st.last_remote_id && !st.last_window.check(packet_id)
            {
                return Err(bad("packet id not unique"));
            }
            if session_id == st.remote_id && st.remote_cipher.is_some() {
                st.remote_cipher.clone().unwrap()
            } else if session_id == st.last_remote_id && st.last_cipher.is_some() {
                st.last_cipher.clone().unwrap()
            } else {
                let key = session_key_2022(m.psks.last().unwrap(), &buf[..8], m.key_len);
                let c = Arc::new(Aead::new(m.kind, &key)?);
                new_cipher = Some(c.clone());
                c
            }
        };
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&buf[4..16]);
        let pl = cipher.open(&nonce, &mut buf[16..n]).map_err(|_| bad("decrypt packet: cipher: message authentication failed"))?;
        p = 16;
        end = 16 + pl;
    }
    if end - p < 1 + 8 + 8 + 2 {
        return Err(short());
    }
    if buf[p] != 1 {
        return Err(bad(&format!("bad header type: expected 1, got {}", buf[p])));
    }
    let epoch = u64::from_be_bytes(buf[p + 1..p + 9].try_into().unwrap());
    let now = unix_now() as i64;
    let diff = (now - epoch as i64).abs();
    if diff > 30 {
        return Err(bad(&format!("bad timestamp: received {epoch}, diff {diff}s")));
    }
    {
        let mut st = s.remote.lock();
        if session_id == st.remote_id {
            st.window.add(packet_id);
        } else if session_id == st.last_remote_id {
            st.last_window.add(packet_id);
            st.last_seen = now;
        } else {
            if st.remote_id != 0 {
                if now - st.last_seen < 60 {
                    return Err(bad("server session changed more than once during the last minute"));
                }
                st.last_remote_id = st.remote_id;
                st.last_window = st.window.clone();
                st.last_seen = now;
                st.last_cipher = st.remote_cipher.take();
                st.window = SlidingWindow::default();
            }
            st.remote_id = session_id;
            st.remote_cipher = new_cipher;
            st.window.add(packet_id);
        }
    }
    p += 9;
    let client_id = u64::from_be_bytes(buf[p..p + 8].try_into().unwrap());
    if client_id != s.id {
        return Err(bad("bad client session id"));
    }
    p += 8;
    let pad = u16::from_be_bytes([buf[p], buf[p + 1]]) as usize;
    p += 2 + pad;
    if p > end {
        return Err(short());
    }
    let (addr, al) = Address::read_socks(&buf[p..end])?;
    let plen = end - p - al;
    buf.copy_within(p + al..end, 0);
    Ok((plen, unwrap_addr(addr)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_errors() {
        assert!(matches!(Method::create("aes-128-gcm", ""), Err(e) if e == "missing password"));
        assert!(matches!(Method::create("foo", "x"), Err(e) if e == "unknown method: foo"));
        assert!(matches!(Method::create("plain", "x"), Err(e) if e == "unknown method: plain"));
        let e = Method::create("2022-blake3-aes-128-gcm", "AAAA").err().unwrap();
        assert_eq!(e, "bad key length, required 16, got 3");
        let k = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        let e = Method::create("2022-blake3-chacha20-poly1305", &format!("{k}:{k}")).err().unwrap();
        assert!(e.contains("EIH"));
        assert!(Method::create("2022-blake3-aes-256-gcm", &format!("{k}:{k}")).is_ok());
    }

    #[test]
    fn window() {
        let mut w = SlidingWindow::default();
        assert!(w.check(0));
        w.add(0);
        w.add(5);
        assert!(!w.check(5));
        assert!(w.check(4));
        w.add(100000);
        assert!(!w.check(10));
    }
}
