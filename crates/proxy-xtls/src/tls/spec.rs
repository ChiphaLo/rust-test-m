//! ClientHello specifications (uTLS parrots) and the hello builder.
//!
//! The parrot tables in `specs.rs` are generated from uTLS v1.8.8, the
//! version mihomo links, so the extension set, order and values match what
//! mihomo sends for each `client-fingerprint`. Dynamic parts (GREASE values,
//! Chrome's extension shuffle, key shares, GREASE ECH, padding) are filled in
//! here the way uTLS' `ApplyPreset` and `MarshalClientHello` do it.

use std::io;
use std::sync::OnceLock;

use rand::{Rng, RngCore};

use super::keys::{KeyShareKeys, GROUP_P256, GROUP_P384, GROUP_X25519, GROUP_X25519_MLKEM768};
use super::specs;

pub const GREASE: u16 = 0x0a0a;

pub fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && (v >> 8) == (v & 0xff)
}

/// One extension of a parrot spec.
#[derive(Debug)]
pub enum Ext {
    /// GREASE extension (first: empty body, second: one zero byte).
    Grease,
    /// server_name from the config.
    Sni,
    /// Fixed extension: type and body.
    Raw(u16, &'static [u8]),
    /// supported_groups (GREASE placeholders allowed).
    Groups(&'static [u16]),
    /// key_share for these groups (GREASE gets a one-byte share).
    KeyShare(&'static [u16]),
    /// supported_versions.
    Versions(&'static [u16]),
    /// ALPN with the spec's protocols.
    Alpn(&'static [&'static str]),
    /// ALPS (application_settings) with codepoint 0x4469 or 0x44cd.
    Alps(u16, &'static [&'static str]),
    /// BoringSSL-style padding.
    Padding,
    /// Fixed padding length.
    PaddingFixed(usize),
    /// GREASE ECH: candidate (kdf, aead) suites and payload lengths.
    EchGrease(&'static [(u16, u16)], &'static [u16]),
    /// pre_shared_key: omitted (session tickets are disabled).
    Psk,
}

#[derive(Debug)]
pub struct Spec {
    pub name: &'static str,
    pub vers_min: u16,
    pub vers_max: u16,
    /// Chrome-style extension shuffle on every hello.
    pub shuffle: bool,
    pub ciphers: &'static [u16],
    pub compression: &'static [u8],
    pub exts: &'static [Ext],
}

/// The ClientHello flavour: Go's crypto/tls default (no `client-fingerprint`)
/// or a uTLS parrot.
#[derive(Clone, Copy, Debug)]
pub enum Fingerprint {
    Go,
    Utls(&'static Spec),
}

impl Fingerprint {
    pub fn is_utls(&self) -> bool {
        matches!(self, Fingerprint::Utls(_))
    }
    /// The browser name used for the fallback request's User-Agent (uTLS `ClientHelloID.Client`).
    pub fn client_name(&self) -> &'static str {
        match self {
            Fingerprint::Go => "Go-http-client/1.1",
            Fingerprint::Utls(s) => s.name.split('_').next().unwrap_or("Chrome"),
        }
    }
}

/// mihomo `tlsC.GetFingerprint`: `None` when empty, "none" or unknown.
pub fn get_fingerprint(name: &str) -> Option<Fingerprint> {
    let spec: &'static Spec = match name {
        "" | "none" => return None,
        "random" => return Some(random_fingerprint()),
        "chrome" => &specs::CHROME_133,
        "firefox" | "firefox120" => &specs::FIREFOX_120,
        "safari" | "safari16" => &specs::SAFARI_16_0,
        "ios" => &specs::IOS_14,
        "android" => &specs::ANDROID_11_OKHTTP,
        "edge" => &specs::EDGE_85,
        "360" => &specs::S360_7_5,
        "qq" => &specs::QQ_11_1,
        "chrome120" => &specs::CHROME_120,
        "chrome_psk" => &specs::CHROME_100_PSK,
        "chrome_psk_shuffle" => &specs::CHROME_106_SHUFFLE,
        "chrome_padding_psk_shuffle" => &specs::CHROME_114_PADDING_PSK_SHUF,
        "chrome_pq" => &specs::CHROME_115_PQ,
        "chrome_pq_psk" => &specs::CHROME_115_PQ_PSK,
        // uTLS HelloRandomized with a per-process seed: approximated by a
        // per-process random choice among the TLS 1.3 parrots.
        "randomized" => return Some(randomized_fingerprint()),
        _ => {
            log::warn!("wrong clientFingerprint:{name}");
            return None;
        }
    };
    Some(Fingerprint::Utls(spec))
}

/// mihomo picks "random" once per process: chrome 6, safari 3, ios 2, firefox 1.
fn random_fingerprint() -> Fingerprint {
    static F: OnceLock<&'static Spec> = OnceLock::new();
    Fingerprint::Utls(F.get_or_init(|| {
        let n = rand::thread_rng().gen_range(0..12);
        match n {
            0..=5 => &specs::CHROME_133,
            6..=8 => &specs::SAFARI_16_0,
            9..=10 => &specs::IOS_14,
            _ => &specs::FIREFOX_120,
        }
    }))
}

fn randomized_fingerprint() -> Fingerprint {
    static F: OnceLock<&'static Spec> = OnceLock::new();
    Fingerprint::Utls(F.get_or_init(|| {
        let all: [&'static Spec; 5] =
            [&specs::CHROME_133, &specs::CHROME_120, &specs::FIREFOX_120, &specs::SAFARI_16_0, &specs::EDGE_85];
        all[rand::thread_rng().gen_range(0..all.len())]
    }))
}

/// How the uTLS ALPN extension is set.
#[derive(Clone, Debug, Default)]
pub enum UtlsAlpn {
    /// Keep the parrot's ALPN (uTLS ignores `NextProtos`).
    #[default]
    Spec,
    /// `BuildWebsocketHandshakeState`: ALPN is exactly http/1.1 (appended if absent).
    Websocket,
    /// JLS `overrideUTLSALPN`: replace the protocols (drop ALPN when empty),
    /// keep ALPS only when h2 stays advertised.
    Override(Vec<String>),
}

#[derive(Clone, Debug)]
pub struct HelloOptions {
    pub fingerprint: Fingerprint,
    /// SNI; IP literals and empty names send no server_name.
    pub server_name: String,
    /// ALPN for the Go hello (`NextProtos`).
    pub alpn: Vec<String>,
    /// ALPN handling for uTLS parrots.
    pub utls_alpn: UtlsAlpn,
    /// `BuildRemovedX25519MLKEM768HandshakeState`.
    pub remove_mlkem: bool,
    /// Go hello offers TLS 1.3 only (MinVersion TLS 1.3).
    pub tls13_only: bool,
}

impl HelloOptions {
    pub fn new(fingerprint: Fingerprint, server_name: &str) -> HelloOptions {
        HelloOptions {
            fingerprint,
            server_name: server_name.to_string(),
            alpn: Vec::new(),
            utls_alpn: UtlsAlpn::Spec,
            remove_mlkem: false,
            tls13_only: false,
        }
    }
}

/// A built ClientHello. `exts` keeps the final order so that the hello can
/// be re-encoded after changing the random, the session ID or (for a
/// HelloRetryRequest) the key share.
pub struct Hello {
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub ciphers: Vec<u16>,
    pub compression: Vec<u8>,
    pub exts: Vec<(u16, Vec<u8>)>,
    /// Index of a BoringSSL-style padding extension (recomputed on encode).
    padding: Option<PaddingKind>,
    pub keys: KeyShareKeys,
    pub supports_tls13: bool,
    pub alpn: Vec<String>,
    /// ECH: the parrot's supported_versions for ClientHelloOuter (the inner
    /// hello offers TLS 1.3 only, as crypto/tls requires).
    outer_versions: Option<Vec<u8>>,
}

#[derive(Clone, Copy)]
enum PaddingKind {
    Boring(usize),
    Fixed,
}

pub const EXT_SERVER_NAME: u16 = 0;
pub const EXT_ALPN: u16 = 16;
pub const EXT_KEY_SHARE: u16 = 51;
pub const EXT_SUPPORTED_VERSIONS: u16 = 43;
pub const EXT_SUPPORTED_GROUPS: u16 = 10;
pub const EXT_COOKIE: u16 = 44;
pub const EXT_PADDING: u16 = 21;
pub const EXT_PSK_MODES: u16 = 45;

fn is_ip(name: &str) -> bool {
    let n = name.trim_start_matches('[').trim_end_matches(']');
    n.parse::<std::net::IpAddr>().is_ok()
}

/// Go `hostnameInSNI`: strip brackets/trailing dot, no IPs.
pub(crate) fn sni_name(name: &str) -> Option<String> {
    if name.is_empty() || is_ip(name) {
        return None;
    }
    let n = name.trim_end_matches('.');
    if n.is_empty() {
        return None;
    }
    Some(n.to_string())
}

fn put16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_be_bytes());
}

fn sni_body(name: &str) -> Vec<u8> {
    let mut b = Vec::with_capacity(name.len() + 5);
    put16(&mut b, (name.len() + 3) as u16);
    b.push(0);
    put16(&mut b, name.len() as u16);
    b.extend_from_slice(name.as_bytes());
    b
}

fn alpn_body(protos: &[String]) -> io::Result<Vec<u8>> {
    let mut list = Vec::new();
    for p in protos {
        if p.is_empty() || p.len() > 255 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "tls: invalid NextProtos value"));
        }
        list.push(p.len() as u8);
        list.extend_from_slice(p.as_bytes());
    }
    let mut b = Vec::with_capacity(list.len() + 2);
    put16(&mut b, list.len() as u16);
    b.extend_from_slice(&list);
    Ok(b)
}

fn u16_list_body(v: &[u16], len8: bool) -> Vec<u8> {
    let mut b = Vec::with_capacity(v.len() * 2 + 2);
    if len8 {
        b.push((v.len() * 2) as u8);
    } else {
        put16(&mut b, (v.len() * 2) as u16);
    }
    for x in v {
        put16(&mut b, *x);
    }
    b
}

/// BoringSSL GREASE value from a random seed (`GetBoringGREASEValue`).
fn grease_value(seed: u16) -> u16 {
    let r = (seed & 0xf0) | 0x0a;
    r | (r << 8)
}

impl Hello {
    /// Build a hello for the options (keys are generated here).
    pub fn build(opts: &HelloOptions) -> io::Result<Hello> {
        match opts.fingerprint {
            Fingerprint::Go => Self::build_go(opts),
            Fingerprint::Utls(spec) => Self::build_utls(spec, opts),
        }
    }

    fn build_go(opts: &HelloOptions) -> io::Result<Hello> {
        let mut rng = rand::thread_rng();
        let mut random = [0u8; 32];
        rng.fill_bytes(&mut random);
        let mut sid = vec![0u8; 32];
        rng.fill_bytes(&mut sid);
        // Go 1.26 with AES-GCM hardware; TLS 1.2 suites first, then TLS 1.3.
        let mut ciphers: Vec<u16> = if opts.tls13_only {
            Vec::new()
        } else {
            vec![0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014]
        };
        ciphers.extend_from_slice(&[0x1301, 0x1302, 0x1303]);
        let groups: &[u16] = &[0x11ec, 0x11eb, 0x11ed, 0x001d, 0x0017, 0x0018, 0x0019];
        let (keys, shares) = KeyShareKeys::generate_go()?;
        let mut exts: Vec<(u16, Vec<u8>)> = Vec::new();
        if let Some(n) = sni_name(&opts.server_name) {
            exts.push((EXT_SERVER_NAME, sni_body(&n)));
        }
        exts.push((11, vec![1, 0])); // ec_point_formats
        exts.push((35, Vec::new())); // session_ticket (tickets enabled by default)
        exts.push((0xff01, vec![0])); // renegotiation_info
        exts.push((23, Vec::new())); // extended_master_secret
        exts.push((18, Vec::new())); // signed_certificate_timestamp
        exts.push((5, vec![1, 0, 0, 0, 0])); // status_request
        exts.push((EXT_SUPPORTED_GROUPS, u16_list_body(groups, false)));
        let sigalgs: &[u16] = &[0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0503, 0x0603];
        exts.push((13, u16_list_body(sigalgs, false)));
        let sigalgs_cert: &[u16] =
            &[0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0503, 0x0603, 0x0201, 0x0203];
        exts.push((50, u16_list_body(sigalgs_cert, false)));
        if !opts.alpn.is_empty() {
            exts.push((EXT_ALPN, alpn_body(&opts.alpn)?));
        }
        let versions: &[u16] = if opts.tls13_only { &[0x0304] } else { &[0x0304, 0x0303] };
        exts.push((EXT_SUPPORTED_VERSIONS, u16_list_body(versions, true)));
        exts.push((EXT_KEY_SHARE, shares));
        exts.push((EXT_PSK_MODES, vec![1, 1]));
        Ok(Hello {
            random,
            session_id: sid,
            ciphers,
            compression: vec![0],
            exts,
            padding: None,
            keys,
            supports_tls13: true,
            alpn: opts.alpn.clone(),
            outer_versions: None,
        })
    }

    fn build_utls(spec: &'static Spec, opts: &HelloOptions) -> io::Result<Hello> {
        let mut rng = rand::thread_rng();
        let mut random = [0u8; 32];
        rng.fill_bytes(&mut random);
        let mut sid = vec![0u8; 32];
        rng.fill_bytes(&mut sid);
        // grease seeds: cipher, group, ext1, ext2, version
        let mut seeds = [0u16; 7];
        for s in seeds.iter_mut() {
            *s = rng.gen();
        }
        if grease_value(seeds[2]) == grease_value(seeds[3]) {
            seeds[3] ^= 0x1010;
        }
        let g_cipher = grease_value(seeds[0]);
        let g_group = grease_value(seeds[1]);
        let g_ext1 = grease_value(seeds[2]);
        let g_ext2 = grease_value(seeds[3]);
        let g_version = grease_value(seeds[4]);

        let ciphers: Vec<u16> = spec.ciphers.iter().map(|&c| if is_grease(c) { g_cipher } else { c }).collect();

        // extension order, with Chrome's shuffle (GREASE, padding and PSK stay put)
        let mut order: Vec<&'static Ext> = spec.exts.iter().collect();
        if spec.shuffle {
            let fixed = |e: &Ext| matches!(e, Ext::Grease | Ext::Padding | Ext::PaddingFixed(_) | Ext::Psk);
            let n = order.len();
            for i in (1..n).rev() {
                let j = rng.gen_range(0..=i);
                if fixed(order[i]) || fixed(order[j]) {
                    continue;
                }
                order.swap(i, j);
            }
        }

        let mut keys = KeyShareKeys::default();
        let mut exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(order.len() + 1);
        let mut padding = None;
        let mut grease_seen = 0;
        let mut supports_tls13 = false;
        let mut alpn_final: Vec<String> = Vec::new();
        let mut has_alpn = false;
        let mut has_h2 = false;
        if let UtlsAlpn::Override(list) = &opts.utls_alpn {
            has_h2 = list.iter().any(|p| p == "h2");
        }
        for e in order {
            match e {
                Ext::Grease => {
                    if grease_seen == 0 {
                        exts.push((g_ext1, Vec::new()));
                    } else {
                        exts.push((g_ext2, vec![0]));
                    }
                    grease_seen += 1;
                }
                Ext::Sni => {
                    if let Some(n) = sni_name(&opts.server_name) {
                        exts.push((EXT_SERVER_NAME, sni_body(&n)));
                    }
                }
                Ext::Raw(t, body) => exts.push((*t, body.to_vec())),
                Ext::Groups(list) => {
                    let v: Vec<u16> = list
                        .iter()
                        .map(|&g| if is_grease(g) { g_group } else { g })
                        .filter(|&g| !(opts.remove_mlkem && g == GROUP_X25519_MLKEM768))
                        .collect();
                    exts.push((EXT_SUPPORTED_GROUPS, u16_list_body(&v, false)));
                }
                Ext::KeyShare(list) => {
                    let mut body = Vec::new();
                    for &g in list.iter() {
                        if is_grease(g) {
                            put16(&mut body, g_group);
                            put16(&mut body, 1);
                            body.push(0);
                            continue;
                        }
                        if opts.remove_mlkem && g == GROUP_X25519_MLKEM768 {
                            continue;
                        }
                        let share = keys.generate_utls(g)?;
                        put16(&mut body, g);
                        put16(&mut body, share.len() as u16);
                        body.extend_from_slice(&share);
                    }
                    let mut b = Vec::with_capacity(body.len() + 2);
                    put16(&mut b, body.len() as u16);
                    b.extend_from_slice(&body);
                    exts.push((EXT_KEY_SHARE, b));
                }
                Ext::Versions(list) => {
                    let v: Vec<u16> = list.iter().map(|&x| if is_grease(x) { g_version } else { x }).collect();
                    supports_tls13 |= v.contains(&0x0304);
                    exts.push((EXT_SUPPORTED_VERSIONS, u16_list_body(&v, true)));
                }
                Ext::Alpn(list) => {
                    let protos: Vec<String> = match &opts.utls_alpn {
                        UtlsAlpn::Spec => list.iter().map(|s| s.to_string()).collect(),
                        UtlsAlpn::Websocket => vec!["http/1.1".to_string()],
                        UtlsAlpn::Override(p) => {
                            if p.is_empty() {
                                continue;
                            }
                            p.clone()
                        }
                    };
                    has_alpn = true;
                    exts.push((EXT_ALPN, alpn_body(&protos)?));
                    alpn_final = protos;
                }
                Ext::Alps(cp, list) => {
                    if let UtlsAlpn::Override(_) = &opts.utls_alpn {
                        if !has_h2 {
                            continue;
                        }
                    }
                    let mut inner = Vec::new();
                    for p in list.iter() {
                        inner.push(p.len() as u8);
                        inner.extend_from_slice(p.as_bytes());
                    }
                    let mut b = Vec::new();
                    put16(&mut b, inner.len() as u16);
                    b.extend_from_slice(&inner);
                    exts.push((*cp, b));
                }
                Ext::Padding => {
                    padding = Some(PaddingKind::Boring(exts.len()));
                    exts.push((EXT_PADDING, Vec::new()));
                }
                Ext::PaddingFixed(n) => {
                    padding = Some(PaddingKind::Fixed);
                    exts.push((EXT_PADDING, vec![0; *n]));
                }
                Ext::EchGrease(suites, lens) => {
                    let (kdf, aead) = suites[rng.gen_range(0..suites.len())];
                    let config_id: u8 = rng.gen();
                    let mut enc = [0u8; 32];
                    rng.fill_bytes(&mut enc);
                    let plen = lens[rng.gen_range(0..lens.len())] as usize + 16;
                    let mut payload = vec![0u8; plen];
                    rng.fill_bytes(&mut payload);
                    let mut b = Vec::with_capacity(10 + 32 + plen);
                    b.push(0); // outer
                    put16(&mut b, kdf);
                    put16(&mut b, aead);
                    b.push(config_id);
                    put16(&mut b, 32);
                    b.extend_from_slice(&enc);
                    put16(&mut b, plen as u16);
                    b.extend_from_slice(&payload);
                    exts.push((0xfe0d, b));
                }
                Ext::Psk => {}
            }
        }
        match &opts.utls_alpn {
            UtlsAlpn::Websocket if !has_alpn => {
                exts.push((EXT_ALPN, alpn_body(&["http/1.1".to_string()])?));
                alpn_final = vec!["http/1.1".into()];
            }
            UtlsAlpn::Override(p) if !has_alpn && !p.is_empty() => {
                exts.push((EXT_ALPN, alpn_body(p)?));
                alpn_final = p.clone();
            }
            _ => {}
        }
        if spec.vers_max != 0 && spec.vers_max < 0x0304 {
            supports_tls13 = false;
        }
        Ok(Hello {
            random,
            session_id: sid,
            ciphers,
            compression: spec.compression.to_vec(),
            exts,
            padding,
            keys,
            supports_tls13,
            alpn: alpn_final,
            outer_versions: None,
        })
    }

    /// Offset of the 32-byte session ID inside the encoded handshake message.
    pub const SESSION_ID_OFFSET: usize = 4 + 2 + 32 + 1;
    /// Offset of the random inside the encoded handshake message.
    pub const RANDOM_OFFSET: usize = 4 + 2;

    /// Encode the full handshake message (type, u24 length, body).
    pub fn encode(&mut self) -> Vec<u8> {
        let header_len = 2 + 32 + 1 + self.session_id.len() + 2 + self.ciphers.len() * 2 + 1 + self.compression.len();
        if let Some(PaddingKind::Boring(idx)) = self.padding {
            let others: usize =
                self.exts.iter().enumerate().filter(|(i, _)| *i != idx).map(|(_, (_, b))| 4 + b.len()).sum();
            let unpadded = header_len + 4 + others + 2;
            // BoringPaddingStyle
            if unpadded > 0xff && unpadded < 0x200 {
                let mut p = 0x200 - unpadded;
                if p >= 5 {
                    p -= 4;
                } else {
                    p = 1;
                }
                self.exts[idx].1 = vec![0u8; p];
                self.exts[idx].0 = EXT_PADDING;
            } else {
                self.exts[idx].1.clear();
                self.exts[idx].0 = 0xffff; // marker: omitted
            }
        }
        let ext_len: usize = self.exts.iter().filter(|(t, _)| *t != 0xffff).map(|(_, b)| 4 + b.len()).sum();
        let body_len = header_len + if self.exts.is_empty() { 0 } else { 2 + ext_len };
        let mut m = Vec::with_capacity(4 + body_len);
        m.push(1);
        m.extend_from_slice(&[(body_len >> 16) as u8, (body_len >> 8) as u8, body_len as u8]);
        m.extend_from_slice(&[3, 3]);
        m.extend_from_slice(&self.random);
        m.push(self.session_id.len() as u8);
        m.extend_from_slice(&self.session_id);
        put16(&mut m, (self.ciphers.len() * 2) as u16);
        for c in &self.ciphers {
            put16(&mut m, *c);
        }
        m.push(self.compression.len() as u8);
        m.extend_from_slice(&self.compression);
        if !self.exts.is_empty() {
            put16(&mut m, ext_len as u16);
            for (t, b) in &self.exts {
                if *t == 0xffff {
                    continue;
                }
                put16(&mut m, *t);
                put16(&mut m, b.len() as u16);
                m.extend_from_slice(b);
            }
        }
        m
    }

    /// ECH: mark this hello as ClientHelloInner (an `encrypted_client_hello`
    /// extension of type inner, in place of a GREASE one if the parrot has it).
    pub fn set_ech_inner(&mut self) {
        match self.exts.iter_mut().find(|(t, _)| *t == super::ech::EXT_ECH) {
            Some(e) => e.1 = vec![1],
            None => self.exts.push((super::ech::EXT_ECH, vec![1])),
        }
        if let Some(e) = self.exts.iter_mut().find(|(t, _)| *t == EXT_SUPPORTED_VERSIONS) {
            let keep: Vec<u16> = e.1[1.min(e.1.len())..]
                .chunks(2)
                .filter(|c| c.len() == 2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .filter(|v| is_grease(*v) || *v >= 0x0304)
                .collect();
            let trimmed = u16_list_body(&keep, true);
            if trimmed != e.1 {
                self.outer_versions = Some(std::mem::replace(&mut e.1, trimmed));
            }
        }
    }

    /// The hello as EncodedClientHelloInner (no header, empty session ID).
    pub fn encode_inner_for_ech(&mut self) -> Vec<u8> {
        let sid = std::mem::take(&mut self.session_id);
        let m = self.encode();
        self.session_id = sid;
        m[4..].to_vec()
    }

    /// The same hello as ClientHelloOuter: another random, the public name
    /// as SNI and `ech` as the ECH extension body. The hello is unchanged.
    pub fn encode_outer(&mut self, random: &[u8; 32], public_name: &str, ech: Vec<u8>) -> Vec<u8> {
        let saved_random = std::mem::replace(&mut self.random, *random);
        let saved_exts = self.exts.clone();
        let saved_padding = self.padding;
        let sni = sni_body(public_name);
        match self.exts.iter_mut().find(|(t, _)| *t == EXT_SERVER_NAME) {
            Some(e) => e.1 = sni,
            None => {
                self.exts.insert(0, (EXT_SERVER_NAME, sni));
                if let Some(PaddingKind::Boring(i)) = self.padding {
                    self.padding = Some(PaddingKind::Boring(i + 1));
                }
            }
        }
        if let Some(e) = self.exts.iter_mut().find(|(t, _)| *t == super::ech::EXT_ECH) {
            e.1 = ech;
        }
        if let Some(v) = &self.outer_versions {
            if let Some(e) = self.exts.iter_mut().find(|(t, _)| *t == EXT_SUPPORTED_VERSIONS) {
                e.1 = v.clone();
            }
        }
        let m = self.encode();
        self.random = saved_random;
        self.exts = saved_exts;
        self.padding = saved_padding;
        m
    }

    /// Prepare the second hello after a HelloRetryRequest: one key share for
    /// `group` and the server's cookie.
    pub fn retry(&mut self, group: u16, cookie: Option<&[u8]>) -> io::Result<()> {
        let share = self.keys.regenerate_for(group)?;
        let mut ks = Vec::new();
        put16(&mut ks, (4 + share.len()) as u16);
        put16(&mut ks, group);
        put16(&mut ks, share.len() as u16);
        ks.extend_from_slice(&share);
        let mut pos = None;
        for (i, (t, b)) in self.exts.iter_mut().enumerate() {
            if *t == EXT_KEY_SHARE {
                *b = ks.clone();
                pos = Some(i);
            }
        }
        let Some(pos) = pos else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "tls: server sent an unnecessary HelloRetryRequest"));
        };
        // remove grease ECH (BoringSSL keeps it, but its payload must not change; keep as is)
        if let Some(c) = cookie {
            let mut b = Vec::new();
            put16(&mut b, c.len() as u16);
            b.extend_from_slice(c);
            self.exts.insert(pos + 1, (EXT_COOKIE, b));
            if let Some(PaddingKind::Boring(idx)) = self.padding {
                if idx > pos {
                    self.padding = Some(PaddingKind::Boring(idx + 1));
                }
            }
        }
        Ok(())
    }

    pub fn offers_group(&self, group: u16) -> bool {
        for (t, b) in &self.exts {
            if *t == EXT_SUPPORTED_GROUPS && b.len() >= 2 {
                return b[2..].chunks(2).any(|c| c.len() == 2 && u16::from_be_bytes([c[0], c[1]]) == group);
            }
        }
        false
    }
}

pub fn supported_group(g: u16) -> bool {
    matches!(g, GROUP_X25519 | GROUP_X25519_MLKEM768 | GROUP_P256 | GROUP_P384)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chrome_hello_shape() {
        let opts = HelloOptions::new(get_fingerprint("chrome").unwrap(), "example.com");
        let mut h = Hello::build(&opts).unwrap();
        let m = h.encode();
        assert_eq!(m[0], 1);
        let len = ((m[1] as usize) << 16) | ((m[2] as usize) << 8) | m[3] as usize;
        assert_eq!(len + 4, m.len());
        assert!(h.supports_tls13);
        assert!(h.keys.x25519.is_some());
        assert!(h.keys.mlkem.is_some());
        // first and last extensions are GREASE
        assert!(is_grease(h.exts[0].0));
        assert!(is_grease(h.exts.last().unwrap().0));
        let opts2 = HelloOptions { remove_mlkem: true, ..opts };
        let h2 = Hello::build(&opts2).unwrap();
        assert!(h2.keys.mlkem.is_none());
        assert!(!h2.offers_group(GROUP_X25519_MLKEM768));
    }

    #[test]
    fn padding_boring() {
        // chrome_psk (100) uses padding: total hello must be >= 512 when padded
        let opts = HelloOptions::new(get_fingerprint("chrome_padding_psk_shuffle").unwrap(), "a.example.com");
        let mut h = Hello::build(&opts).unwrap();
        let m = h.encode();
        assert!(m.len() >= 508 || m.len() < 0x100, "len {}", m.len());
        assert!(h.exts.iter().any(|(t, _)| *t == EXT_PADDING));
    }

    #[test]
    fn all_fingerprints_build() {
        for n in [
            "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "chrome120", "firefox120",
            "safari16", "chrome_psk", "chrome_psk_shuffle", "chrome_padding_psk_shuffle", "chrome_pq", "chrome_pq_psk",
            "randomized",
        ] {
            let fp = get_fingerprint(n).unwrap_or_else(|| panic!("{n}"));
            let mut h = Hello::build(&HelloOptions::new(fp, "example.com")).unwrap_or_else(|e| panic!("{n}: {e}"));
            let _ = h.encode();
        }
        let mut g = Hello::build(&HelloOptions::new(Fingerprint::Go, "example.com")).unwrap();
        let _ = g.encode();
        assert!(get_fingerprint("none").is_none());
        assert!(get_fingerprint("").is_none());
    }
}
