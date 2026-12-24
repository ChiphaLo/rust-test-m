//! VLESS `encryption: mlkem768x25519plus.<xor>.<rtt>.<keys/paddings>`
//! (mihomo transport/vless/encryption: factory.go, client.go, common.go,
//! xor.go), client side.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};

use aes::cipher::{KeyIvInit, StreamCipher};
use base64::Engine;
use bytes::{Buf, BytesMut};
use ml_kem::{Decapsulate, KeyExport, MlKem768};
use parking_lot::RwLock;
use rand::{Rng, RngCore};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use proxy_core::{BoxStream, OptError, OptResult};

type Ctr = ctr::Ctr128BE<aes::Aes256>;
type EncapKey = ml_kem::EncapsulationKey<MlKem768>;
type DecapKey = ml_kem::DecapsulationKey<MlKem768>;

const X25519_PASSWORD_SIZE: usize = 32;
const MLKEM768_CLIENT_LENGTH: usize = 1184;
const MAX_NONCE: [u8; 12] = [0xff; 12];
const MAX_CHUNK: usize = 8192;

/// `blake3.DeriveKey(out, string(ctx), key)`: Go passes arbitrary bytes as
/// the context string.
fn derive_key(ctx: &[u8], key: &[u8]) -> [u8; 32] {
    // SAFETY: blake3 only reads the context's bytes (`as_bytes`); it never
    // relies on them being UTF-8.
    let s = unsafe { std::str::from_utf8_unchecked(ctx) };
    blake3::derive_key(s, key)
}

/// `NewCTR(key, iv)`: AES-256-CTR keyed by `DeriveKey("VLESS", key)`.
fn new_ctr(key: &[u8], iv: &[u8]) -> Ctr {
    let k = blake3::derive_key("VLESS", key);
    Ctr::new(&k.into(), iv.into())
}

/// `HasAESGCMHardwareSupport`
fn has_aes_gcm_hw() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("ssse3")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes") && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// `encryption.AEAD`: AES-256-GCM or ChaCha20-Poly1305 keyed by
/// `DeriveKey(ctx, key)`, with an incrementing big-endian nonce.
struct Aead {
    key: LessSafeKey,
    nonce: [u8; 12],
}

impl Aead {
    fn new(ctx: &[u8], key: &[u8], aes: bool) -> Aead {
        let k = derive_key(ctx, key);
        let alg = if aes { &aead::AES_256_GCM } else { &aead::CHACHA20_POLY1305 };
        Aead { key: LessSafeKey::new(UnboundKey::new(alg, &k).unwrap()), nonce: [0; 12] }
    }
    fn next(&mut self) -> [u8; 12] {
        for i in 0..12 {
            self.nonce[11 - i] = self.nonce[11 - i].wrapping_add(1);
            if self.nonce[11 - i] != 0 {
                break;
            }
        }
        self.nonce
    }
    /// Seal `data` in place (tag appended) with the next nonce.
    fn seal(&mut self, data: &mut Vec<u8>, aad: &[u8]) {
        let n = self.next();
        self.key.seal_in_place_append_tag(Nonce::assume_unique_for_key(n), Aad::from(aad), data).unwrap();
    }
    fn seal_vec(&mut self, plain: &[u8]) -> Vec<u8> {
        let mut v = plain.to_vec();
        self.seal(&mut v, &[]);
        v
    }
    /// Open `data` (ciphertext + tag) in place; returns the plaintext length.
    fn open_with(&mut self, nonce: Option<[u8; 12]>, data: &mut [u8], aad: &[u8]) -> io::Result<usize> {
        let n = nonce.unwrap_or_else(|| self.next());
        self.key
            .open_in_place(Nonce::assume_unique_for_key(n), Aad::from(aad), data)
            .map(|p| p.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "cipher: message authentication failed"))
    }
}

fn encode_length(l: usize) -> [u8; 2] {
    [(l >> 8) as u8, l as u8]
}

fn decode_length(b: &[u8]) -> usize {
    (b[0] as usize) << 8 | b[1] as usize
}

/// `DecodeHeader`: (length, valid)
fn decode_header(h: &[u8]) -> (usize, bool) {
    let mut l = (h[3] as usize) << 8 | h[4] as usize;
    if h[0] != 23 || h[1] != 3 || h[2] != 3 {
        l = 0;
    }
    (l, (17..=17000).contains(&l))
}

enum NfsKey {
    X25519(x25519_dalek::PublicKey),
    Mlkem(Box<EncapKey>),
}

struct Ticket {
    expire: Option<Instant>,
    pfs_key: Vec<u8>,
    ticket: Vec<u8>,
}

/// `encryption.ClientInstance` (shared by the node's connections: it keeps
/// the 0-RTT ticket).
pub struct ClientInstance {
    keys: Vec<NfsKey>,
    keys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_len: usize,
    xor_mode: u32,
    seconds: u32,
    padding_lens: Vec<[i64; 3]>,
    padding_gaps: Vec<[i64; 3]>,
    ticket: RwLock<Ticket>,
}

/// `encryption.NewClient`
pub fn new_client(encryption: &str) -> OptResult<Option<ClientInstance>> {
    if encryption.is_empty() || encryption == "none" {
        return Ok(None);
    }
    let bad = || OptError(format!("invaild vless encryption value: {encryption}"));
    let s: Vec<&str> = encryption.split('.').collect();
    if s.len() < 4 || s[0] != "mlkem768x25519plus" {
        return Err(bad());
    }
    let xor_mode = match s[1] {
        "native" => 0,
        "xorpub" => 1,
        "random" => 2,
        _ => return Err(bad()),
    };
    let seconds = match s[2] {
        "1rtt" => 0,
        "0rtt" => 1,
        _ => return Err(bad()),
    };
    let mut keys_bytes = Vec::new();
    let mut paddings = Vec::new();
    for r in &s[3..] {
        if r.len() < 20 {
            paddings.push(*r);
            continue;
        }
        let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(r).map_err(|_| bad())?;
        if b.len() != X25519_PASSWORD_SIZE && b.len() != MLKEM768_CLIENT_LENGTH {
            return Err(bad());
        }
        keys_bytes.push(b);
    }
    let padding = paddings.join(".");
    ClientInstance::init(keys_bytes, xor_mode, seconds, &padding)
        .map(Some)
        .map_err(|e| OptError(format!("failed to use encryption: {e}")))
}

fn atoi(s: &str) -> Result<i64, String> {
    crate::common::atoi(s).ok_or_else(|| format!("strconv.Atoi: parsing {s:?}: invalid syntax"))
}

/// `ParsePadding`
fn parse_padding(padding: &str) -> Result<(Vec<[i64; 3]>, Vec<[i64; 3]>), String> {
    let (mut lens, mut gaps) = (Vec::new(), Vec::new());
    if padding.is_empty() {
        return Ok((lens, gaps));
    }
    let mut max_len = 0;
    for (i, s) in padding.split('.').enumerate() {
        let x: Vec<&str> = s.split('-').collect();
        if x.len() < 3 || x[0].is_empty() || x[1].is_empty() || x[2].is_empty() {
            return Err(format!("invalid padding lenth/gap parameter: {s}"));
        }
        let y = [atoi(x[0])?, atoi(x[1])?, atoi(x[2])?];
        if i == 0 && (y[0] < 100 || y[1] < 18 + 17 || y[2] < 18 + 17) {
            return Err("first padding length must not be smaller than 35".into());
        }
        if i % 2 == 0 {
            lens.push(y);
            max_len += y[1].max(y[2]);
        } else {
            gaps.push(y);
        }
    }
    if max_len > 18 + 65535 {
        return Err("total padding length must not be larger than 65553".into());
    }
    Ok((lens, gaps))
}

/// `randBetween`: [from, to)
fn rand_between(from: i64, to: i64) -> i64 {
    if from == to {
        return from;
    }
    let (a, b) = if to < from { (to, from) } else { (from, to) };
    a + rand::thread_rng().gen_range(0..b - a)
}

/// `CreatPadding`
fn create_padding(lens: &[[i64; 3]], gaps: &[[i64; 3]]) -> (usize, Vec<usize>, Vec<Duration>) {
    let dl = [[100, 111, 1111], [50, 0, 3333]];
    let dg = [[75, 0, 111]];
    let (lens, gaps): (&[[i64; 3]], &[[i64; 3]]) = if lens.is_empty() { (&dl, &dg) } else { (lens, gaps) };
    let mut total = 0;
    let mut out_l = Vec::new();
    for y in lens {
        let mut l = 0;
        if y[0] >= rand_between(0, 100) {
            l = rand_between(y[1], y[2]).max(0) as usize;
        }
        out_l.push(l);
        total += l;
    }
    let mut out_g = Vec::new();
    for y in gaps {
        let mut g = 0;
        if y[0] >= rand_between(0, 100) {
            g = rand_between(y[1], y[2]).max(0) as u64;
        }
        out_g.push(Duration::from_millis(g));
    }
    (total, out_l, out_g)
}

fn x25519_shared(sk: &x25519_dalek::StaticSecret, pk: &x25519_dalek::PublicKey) -> io::Result<[u8; 32]> {
    let s = sk.diffie_hellman(pk);
    if !s.was_contributory() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "crypto/ecdh: bad X25519 remote ECDH input: low order point"));
    }
    Ok(s.to_bytes())
}

impl ClientInstance {
    fn init(keys_bytes: Vec<Vec<u8>>, xor_mode: u32, seconds: u32, padding: &str) -> Result<ClientInstance, String> {
        if keys_bytes.is_empty() {
            return Err("empty nfsPKeysBytes".into());
        }
        let mut keys = Vec::new();
        let mut hash32s = Vec::new();
        let mut relays_len = 0usize;
        for k in &keys_bytes {
            if k.len() == 32 {
                let mut a = [0u8; 32];
                a.copy_from_slice(k);
                keys.push(NfsKey::X25519(x25519_dalek::PublicKey::from(a)));
                relays_len += 32 + 32;
            } else {
                let arr = ml_kem::array::Array::try_from(k.as_slice()).map_err(|_| "mlkem: invalid encapsulation key".to_string())?;
                let ek = EncapKey::new(&arr).map_err(|_| "mlkem: invalid encapsulation key".to_string())?;
                keys.push(NfsKey::Mlkem(Box::new(ek)));
                relays_len += 1088 + 32;
            }
            hash32s.push(*blake3::hash(k).as_bytes());
        }
        relays_len -= 32;
        let (padding_lens, padding_gaps) = parse_padding(padding)?;
        Ok(ClientInstance {
            keys,
            keys_bytes,
            hash32s,
            relays_len,
            xor_mode,
            seconds,
            padding_lens,
            padding_gaps,
            ticket: RwLock::new(Ticket { expire: None, pfs_key: Vec::new(), ticket: Vec::new() }),
        })
    }

    /// The `relays` part of the client hello: one X25519 public key or
    /// ML-KEM-768 ciphertext per key, chained; returns the last NFS key.
    fn relays(&self, iv: &[u8; 16], mut relays: &mut [u8]) -> io::Result<Vec<u8>> {
        let mut rng = rand::thread_rng();
        let mut nfs_key: Vec<u8> = Vec::new();
        let mut last_ctr: Option<Ctr> = None;
        let n = self.keys.len();
        for (j, k) in self.keys.iter().enumerate() {
            let mut index = 32;
            match k {
                NfsKey::X25519(pk) => {
                    let sk = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
                    relays[..32].copy_from_slice(x25519_dalek::PublicKey::from(&sk).as_bytes());
                    nfs_key = x25519_shared(&sk, pk)?.to_vec();
                }
                NfsKey::Mlkem(ek) => {
                    let mut m = [0u8; 32];
                    rng.fill_bytes(&mut m);
                    let (ct, ss) = ek.encapsulate_deterministic(&m.into());
                    relays[..1088].copy_from_slice(ct.as_slice());
                    nfs_key = ss.as_slice().to_vec();
                    index = 1088;
                }
            }
            if self.xor_mode > 0 {
                new_ctr(&self.keys_bytes[j], iv).apply_keystream(&mut relays[..index]);
            }
            if let Some(c) = last_ctr.as_mut() {
                c.apply_keystream(&mut relays[..32]);
            }
            if j == n - 1 {
                break;
            }
            let mut c = new_ctr(&nfs_key, iv);
            let mut h = self.hash32s[j + 1];
            c.apply_keystream(&mut h);
            relays[index..index + 32].copy_from_slice(&h);
            last_ctr = Some(c);
            relays = &mut relays[index + 32..];
        }
        Ok(nfs_key)
    }

    /// `ClientInstance.Handshake`
    pub async fn handshake(self: &Arc<Self>, conn: BoxStream) -> io::Result<BoxStream> {
        Ok(Box::new(self.handshake_common(conn).await?))
    }

    /// [`Self::handshake`] with the concrete connection (Vision needs it).
    pub async fn handshake_common(self: &Arc<Self>, mut conn: BoxStream) -> io::Result<CommonConn> {
        let use_aes = has_aes_gcm_hw();
        let ivr = 16 + self.relays_len;
        let pfs_len = 18 + 1184 + 32 + 16;
        let (padding_len, mut padding_lens, padding_gaps) = create_padding(&self.padding_lens, &self.padding_gaps);
        let mut hello = vec![0u8; ivr + pfs_len + padding_len];
        let mut iv = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut iv);
        hello[..16].copy_from_slice(&iv);
        let nfs_key = self.relays(&iv, &mut hello[16..ivr])?;
        let mut nfs_aead = Aead::new(&iv, &nfs_key, use_aes);

        if self.seconds > 0 {
            let t = self.ticket.read();
            if t.expire.is_some_and(|e| Instant::now() < e) {
                let mut united = t.pfs_key.clone();
                united.extend_from_slice(&nfs_key);
                let len_ct = nfs_aead.seal_vec(&encode_length(32));
                let ticket_ct = nfs_aead.seal_vec(&t.ticket);
                drop(t);
                let mut pre = hello[..ivr].to_vec();
                pre.extend_from_slice(&len_ct);
                pre.extend_from_slice(&ticket_ct);
                let aead = Aead::new(&ticket_ct, &united, use_aes);
                let (xor, peer_xor) =
                    if self.xor_mode == 2 { (Some(XorState::new(Some(new_ctr(&united, &iv)), pre.len())), Some(XorState::new(None, 16))) } else { (None, None) };
                let st = CommonConn::new(conn, use_aes, united, aead, None, RStage::ServerRandom, pre, BytesMut::new(), xor, peer_xor, Some(self.clone()));
                return Ok(st);
            }
        }

        // 1-RTT
        let len_ct = nfs_aead.seal_vec(&encode_length(pfs_len - 18));
        hello[ivr..ivr + 18].copy_from_slice(&len_ct);
        let mut seed = [0u8; 64];
        rand::thread_rng().fill_bytes(&mut seed);
        let dk = DecapKey::from_seed(ml_kem::Seed::from(seed));
        let xsk = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
        let mut pfs_public = dk.encapsulation_key().to_bytes().as_slice().to_vec();
        pfs_public.extend_from_slice(x25519_dalek::PublicKey::from(&xsk).as_bytes());
        let ct = nfs_aead.seal_vec(&pfs_public);
        hello[ivr + 18..ivr + pfs_len].copy_from_slice(&ct);
        let p = ivr + pfs_len;
        let len_ct = nfs_aead.seal_vec(&encode_length(padding_len - 18));
        hello[p..p + 18].copy_from_slice(&len_ct);
        let ct = nfs_aead.seal_vec(&hello[p + 18..p + padding_len - 16]);
        hello[p + 18..p + padding_len].copy_from_slice(&ct);

        // sent in fragments with gaps
        padding_lens[0] += ivr + pfs_len;
        let mut rest = &hello[..];
        for (i, l) in padding_lens.iter().enumerate() {
            if *l > 0 {
                conn.write_all(&rest[..*l]).await?;
                conn.flush().await?;
                rest = &rest[*l..];
            }
            if let Some(g) = padding_gaps.get(i) {
                if !g.is_zero() {
                    tokio::time::sleep(*g).await;
                }
            }
        }

        let mut rd = HsReader { conn, buf: BytesMut::with_capacity(4096) };
        let mut epk = rd.read_exact(1088 + 32 + 16).await?;
        let _ = nfs_aead.open_with(Some(MAX_NONCE), &mut epk, &[]);
        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(&epk[..1088])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "mlkem: invalid ciphertext"))?;
        let mlkem_key = dk.decapsulate(&ct);
        let mut peer = [0u8; 32];
        peer.copy_from_slice(&epk[1088..1120]);
        let x_key = x25519_shared(&xsk, &x25519_dalek::PublicKey::from(peer))?;
        let mut pfs_key = mlkem_key.as_slice().to_vec();
        pfs_key.extend_from_slice(&x_key);
        let mut united = pfs_key.clone();
        united.extend_from_slice(&nfs_key);
        let aead = Aead::new(&pfs_public, &united, use_aes);
        let mut peer_aead = Aead::new(&epk[..1120], &united, use_aes);

        let mut ticket = rd.read_exact(32).await?;
        peer_aead.open_with(None, &mut ticket, &[])?;
        let seconds = decode_length(&ticket);
        if self.seconds > 0 && seconds > 0 {
            let mut t = self.ticket.write();
            t.expire = Some(Instant::now() + Duration::from_secs(seconds as u64));
            t.pfs_key = pfs_key.clone();
            t.ticket = ticket[..16].to_vec();
        }
        let mut elen = rd.read_exact(18).await?;
        peer_aead.open_with(None, &mut elen, &[])?;
        let length = decode_length(&elen[..2]);
        let (xor, peer_xor) = if self.xor_mode == 2 {
            (Some(XorState::new(Some(new_ctr(&united, &iv)), 0)), Some(XorState::new(Some(new_ctr(&united, &ticket[..16])), length)))
        } else {
            (None, None)
        };
        let HsReader { conn, buf } = rd;
        let st = CommonConn::new(conn, use_aes, united, aead, Some(peer_aead), RStage::Padding(length), Vec::new(), buf, xor, peer_xor, None);
        Ok(st)
    }
}

struct HsReader {
    conn: BoxStream,
    buf: BytesMut,
}

impl HsReader {
    async fn read_exact(&mut self, n: usize) -> io::Result<Vec<u8>> {
        while self.buf.len() < n {
            self.buf.reserve(8192);
            if self.conn.read_buf(&mut self.buf).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        Ok(self.buf.split_to(n).to_vec())
    }
}

/// `XorConn` for one direction: XORs the 5-byte record headers with the
/// CTR stream, skipping record bodies (and an initial `skip`).
struct XorState {
    ctr: Option<Ctr>,
    skip: usize,
    header: Vec<u8>,
}

impl XorState {
    /// `ctr: None` for the peer side of a 0-RTT connection (set after the
    /// server random).
    fn new(ctr: Option<Ctr>, skip: usize) -> XorState {
        XorState { ctr, skip, header: Vec::with_capacity(5) }
    }
    /// `XorConn.Write`: headers are read before they are XORed.
    fn process_out(&mut self, mut p: &mut [u8]) {
        let ctr = self.ctr.as_mut().unwrap();
        loop {
            if p.len() <= self.skip {
                self.skip -= p.len();
                return;
            }
            p = &mut p[self.skip..];
            self.skip = 0;
            let need = 5 - self.header.len();
            if p.len() < need {
                self.header.extend_from_slice(p);
                ctr.apply_keystream(p);
                return;
            }
            self.header.extend_from_slice(&p[..need]);
            self.skip = decode_header(&self.header).0;
            self.header.clear();
            ctr.apply_keystream(&mut p[..need]);
            p = &mut p[need..];
        }
    }
    /// `XorConn.Read`: headers are XORed, then read.
    fn process_in(&mut self, mut p: &mut [u8]) {
        let ctr = self.ctr.as_mut().unwrap();
        loop {
            if p.len() <= self.skip {
                self.skip -= p.len();
                return;
            }
            p = &mut p[self.skip..];
            self.skip = 0;
            let need = 5 - self.header.len();
            if p.len() < need {
                ctr.apply_keystream(p);
                self.header.extend_from_slice(p);
                return;
            }
            ctr.apply_keystream(&mut p[..need]);
            self.header.extend_from_slice(&p[..need]);
            self.skip = decode_header(&self.header).0;
            self.header.clear();
            p = &mut p[need..];
        }
    }
}

enum RStage {
    /// 0-RTT: the 16-byte server random comes first
    ServerRandom,
    /// 1-RTT: the server's sealed padding of this length
    Padding(usize),
    Records,
}

/// `encryption.CommonConn`: TLS-record-like AEAD framing.
pub struct CommonConn {
    inner: BoxStream,
    use_aes: bool,
    united: Vec<u8>,
    aead: Aead,
    peer_aead: Option<Aead>,
    /// set until the first valid record of a 0-RTT connection
    client: Option<Arc<ClientInstance>>,
    xor: Option<XorState>,
    peer_xor: Option<XorState>,
    // read side
    rbuf: BytesMut,
    /// bytes at the front of `rbuf` already passed through `peer_xor`
    xored: usize,
    stage: RStage,
    /// decrypted plaintext in `rbuf[.0..1]`; `.2` bytes to drop when done
    plain: Option<(usize, usize, usize)>,
    // write side
    wbuf: Vec<u8>,
    wpos: usize,
    /// the 0-RTT pre-write is still at the front of `wbuf`
    pre_pending: bool,
    /// bytes accepted by a write still being drained
    wlen: usize,
    rec: Vec<u8>,
    /// Vision direct copy: past this point reads and writes skip the AEAD
    /// (the XorConn header masking of xorpub still applies, as in mihomo
    /// where Vision's raw conn is the XorConn)
    direct_read: bool,
    direct_write: bool,
}

impl CommonConn {
    #[allow(clippy::too_many_arguments)]
    fn new(
        inner: BoxStream,
        use_aes: bool,
        united: Vec<u8>,
        aead: Aead,
        peer_aead: Option<Aead>,
        stage: RStage,
        pre_write: Vec<u8>,
        rbuf: BytesMut,
        xor: Option<XorState>,
        peer_xor: Option<XorState>,
        client: Option<Arc<ClientInstance>>,
    ) -> CommonConn {
        let pre_pending = !pre_write.is_empty();
        let mut c = CommonConn {
            inner,
            use_aes,
            united,
            aead,
            peer_aead,
            client,
            xor,
            peer_xor,
            rbuf,
            xored: 0,
            stage,
            plain: None,
            wbuf: pre_write,
            wpos: 0,
            pre_pending,
            wlen: 0,
            rec: Vec::with_capacity(MAX_CHUNK + 16),
            direct_read: false,
            direct_write: false,
        };
        c.apply_peer_xor();
        c
    }

    fn apply_peer_xor(&mut self) {
        if let Some(x) = self.peer_xor.as_mut() {
            if x.ctr.is_some() && self.xored < self.rbuf.len() {
                let st = self.xored;
                x.process_in(&mut self.rbuf[st..]);
                self.xored = self.rbuf.len();
            }
        }
    }

    fn consume(&mut self, n: usize) {
        self.rbuf.advance(n);
        self.xored = self.xored.saturating_sub(n);
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>, need: usize) -> Poll<io::Result<()>> {
        while self.rbuf.len() < need {
            if self.rbuf.capacity() - self.rbuf.len() < 16 * 1024 {
                self.rbuf.reserve(64 * 1024);
            }
            let dst = self.rbuf.spare_capacity_mut();
            let mut rb = ReadBuf::uninit(dst);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            unsafe { self.rbuf.set_len(self.rbuf.len() + n) };
            self.apply_peer_xor();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.wpos < self.wbuf.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.wbuf[self.wpos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.wpos += n;
        }
        self.wbuf.clear();
        self.wpos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for CommonConn {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if let Some((s, e, total)) = this.plain {
                let n = (e - s).min(buf.remaining());
                buf.put_slice(&this.rbuf[s..s + n]);
                if s + n == e {
                    this.plain = None;
                    this.consume(total);
                } else {
                    this.plain = Some((s + n, e, total));
                }
                return Poll::Ready(Ok(()));
            }
            if this.direct_read {
                if !this.rbuf.is_empty() {
                    // read ahead of the last record: raw bytes, already unmasked
                    let n = this.rbuf.len().min(buf.remaining());
                    buf.put_slice(&this.rbuf[..n]);
                    this.consume(n);
                    return Poll::Ready(Ok(()));
                }
                let before = buf.filled().len();
                ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
                if let Some(x) = this.peer_xor.as_mut() {
                    if x.ctr.is_some() {
                        x.process_in(&mut buf.filled_mut()[before..]);
                    }
                }
                return Poll::Ready(Ok(()));
            }
            match this.stage {
                RStage::ServerRandom => {
                    ready!(this.poll_fill(cx, 16))?;
                    let sr = this.rbuf[..16].to_vec();
                    this.peer_aead = Some(Aead::new(&sr, &this.united, this.use_aes));
                    this.consume(16);
                    if let Some(x) = this.peer_xor.as_mut() {
                        // the server random was the skipped prefix
                        x.skip = 0;
                        x.ctr = Some(new_ctr(&this.united, &sr));
                        this.xored = 0;
                    }
                    this.apply_peer_xor();
                    this.stage = RStage::Records;
                }
                RStage::Padding(l) => {
                    ready!(this.poll_fill(cx, l))?;
                    let pa = this.peer_aead.as_mut().unwrap();
                    pa.open_with(None, &mut this.rbuf[..l], &[])?;
                    this.consume(l);
                    this.stage = RStage::Records;
                }
                RStage::Records => {
                    ready!(this.poll_fill(cx, 5))?;
                    let mut hdr = [0u8; 5];
                    hdr.copy_from_slice(&this.rbuf[..5]);
                    let (l, ok) = decode_header(&hdr);
                    if !ok {
                        if let Some(c) = this.client.as_ref() {
                            let mut t = c.ticket.write();
                            if this.united.starts_with(&t.pfs_key) {
                                t.expire = Some(Instant::now());
                            }
                            return Poll::Ready(Err(io::Error::other("new handshake needed")));
                        }
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, format!("invalid header: {hdr:?}"))));
                    }
                    this.client = None;
                    ready!(this.poll_fill(cx, 5 + l))?;
                    let pa = this.peer_aead.as_mut().unwrap();
                    let rekey = if pa.nonce == MAX_NONCE { Some(this.rbuf[..5 + l].to_vec()) } else { None };
                    let r = pa.open_with(None, &mut this.rbuf[5..5 + l], &hdr);
                    if let Some(ctx) = rekey {
                        this.peer_aead = Some(Aead::new(&ctx, &this.united, this.use_aes));
                    }
                    let n = r?;
                    if n == 0 {
                        this.consume(5 + l);
                        continue;
                    }
                    this.plain = Some((5, 5 + n, 5 + l));
                }
            }
        }
    }
}

impl AsyncWrite for CommonConn {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.wlen > 0 {
            ready!(this.poll_drain(cx))?;
            let n = this.wlen;
            this.wlen = 0;
            return Poll::Ready(Ok(n));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.direct_write {
            let take = buf.len().min(8 * MAX_CHUNK);
            let start = this.wbuf.len();
            this.wbuf.extend_from_slice(&buf[..take]);
            if let Some(x) = this.xor.as_mut() {
                x.process_out(&mut this.wbuf[start..]);
            }
            this.wlen = take;
            ready!(this.poll_drain(cx))?;
            this.wlen = 0;
            return Poll::Ready(Ok(take));
        }
        let take = buf.len().min(8 * MAX_CHUNK);
        let start = if this.pre_pending { 0 } else { this.wbuf.len() };
        this.pre_pending = false;
        this.wbuf.reserve(take + (take / MAX_CHUNK + 1) * 21);
        for chunk in buf[..take].chunks(MAX_CHUNK) {
            let l = chunk.len() + 16;
            let hdr = [23u8, 3, 3, (l >> 8) as u8, l as u8];
            let max = this.aead.nonce == MAX_NONCE;
            this.rec.clear();
            this.rec.extend_from_slice(chunk);
            this.aead.seal(&mut this.rec, &hdr);
            let rs = this.wbuf.len();
            this.wbuf.extend_from_slice(&hdr);
            this.wbuf.extend_from_slice(&this.rec);
            if max {
                let ctx = this.wbuf[rs..].to_vec();
                this.aead = Aead::new(&ctx, &this.united, this.use_aes);
            }
        }
        if let Some(x) = this.xor.as_mut() {
            x.process_out(&mut this.wbuf[start..]);
        }
        this.wlen = take;
        ready!(this.poll_drain(cx))?;
        this.wlen = 0;
        Poll::Ready(Ok(take))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl proxy_xtls::vision::DirectIo for CommonConn {
    fn set_read_direct(&mut self) {
        self.direct_read = true;
    }
    fn set_write_direct(&mut self) {
        self.direct_write = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_values() {
        assert!(new_client("").unwrap().is_none());
        assert!(new_client("none").unwrap().is_none());
        assert_eq!(new_client("aes-128-gcm").err().unwrap().0, "invaild vless encryption value: aes-128-gcm");
        let pk = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9u8; 32]);
        assert!(new_client(&format!("mlkem768x25519plus.native.0rtt.{pk}")).unwrap().is_some());
        assert!(new_client(&format!("mlkem768x25519plus.xorpub.1rtt.100-111-1111.75-0-111.50-0-3333.{pk}")).unwrap().is_some());
        assert_eq!(
            new_client(&format!("mlkem768x25519plus.random.1rtt.50-40-40.{pk}")).err().unwrap().0,
            "failed to use encryption: first padding length must not be smaller than 35"
        );
        assert!(new_client(&format!("mlkem768x25519plus.foo.1rtt.{pk}")).is_err());
        assert_eq!(new_client("mlkem768x25519plus.native.1rtt.12").err().unwrap().0, "failed to use encryption: empty nfsPKeysBytes");
    }

    #[test]
    fn xor_headers() {
        // out then in with the same key stream restores the bytes
        let key = [1u8; 32];
        let iv = [2u8; 16];
        let mut data = vec![0xAAu8; 3];
        data.extend_from_slice(&[23, 3, 3, 0, 20]);
        data.extend_from_slice(&[0x55; 20]);
        data.extend_from_slice(&[23, 3, 3, 0, 17]);
        data.extend_from_slice(&[0x66; 17]);
        let orig = data.clone();
        let mut o = XorState::new(Some(new_ctr(&key, &iv)), 3);
        o.process_out(&mut data[..10]);
        o.process_out(&mut data[10..]);
        assert_eq!(&data[..3], &orig[..3]);
        assert_ne!(&data[3..8], &orig[3..8]);
        assert_eq!(&data[8..28], &orig[8..28]);
        let mut i = XorState::new(Some(new_ctr(&key, &iv)), 3);
        for c in data.chunks_mut(4) {
            i.process_in(c);
        }
        assert_eq!(data, orig);
    }
}
