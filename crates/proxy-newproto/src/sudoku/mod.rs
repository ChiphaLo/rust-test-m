//! Sudoku outbound (mihomo `adapter/outbound/sudoku.go` + `transport/sudoku`).

pub mod codec;
pub mod conn;
pub mod gorand;
pub mod mux;
pub mod table;
pub mod tunnel;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use hkdf::Hkdf;
use proxy_core::dialer::{connect_tcp, resolve_udp, DialOpts};
use proxy_core::opts::{OptResult, Opts};
use proxy_core::outbound::{ArcOutbound, Outbound};
use proxy_core::{Address, BoxDatagram, BoxStream, Datagram, OutboundInfo};
use rand::Rng;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::common::{info, opt_err};
use conn::{Method, SudokuStream};
use table::Table;

const KIP_CLIENT_HELLO: u8 = 0x01;
const KIP_SERVER_HELLO: u8 = 0x02;
const KIP_OPEN_TCP: u8 = 0x10;
const KIP_START_MUX: u8 = 0x11;
const KIP_START_UOT: u8 = 0x12;
const KIP_FEAT_ALL: u32 = 1 | 2 | 4 | 16;

fn hex_point_or_none(b: &[u8]) -> Option<String> {
    let arr: [u8; 32] = b.try_into().ok()?;
    CompressedEdwardsY(arr).decompress().map(|p| hex::encode(p.compress().to_bytes()))
}

fn canonical_scalar(b: &[u8]) -> Option<Scalar> {
    let arr: [u8; 32] = b.try_into().ok()?;
    Option::from(Scalar::from_canonical_bytes(arr))
}

/// `crypto.RecoverPublicKey` + `EncodePoint`.
fn recover_public(b: &[u8]) -> Option<String> {
    let s = match b.len() {
        32 => canonical_scalar(b)?,
        64 => canonical_scalar(&b[..32])? + canonical_scalar(&b[32..])?,
        _ => return None,
    };
    Some(hex::encode(EdwardsPoint::mul_base(&s).compress().to_bytes()))
}

/// `ClientAEADSeed`.
pub fn client_aead_seed(key: &str) -> String {
    let key = key.trim();
    if key.is_empty() {
        return String::new();
    }
    let Ok(b) = hex::decode(key) else { return key.to_string() };
    if b.len() == 32 {
        if let Some(p) = hex_point_or_none(&b) {
            return p;
        }
    }
    if b.len() != 64 && b.len() != 32 {
        return key.to_string();
    }
    recover_public(&b).unwrap_or_else(|| key.to_string())
}

/// `kipUserHashFromKey`.
fn user_hash(psk: &str) -> [u8; 8] {
    let psk = psk.trim();
    let mut out = [0u8; 8];
    if psk.is_empty() {
        return out;
    }
    let sum = match hex::decode(psk) {
        Ok(b) if !b.is_empty() => Sha256::digest(&b),
        _ => Sha256::digest(psk.as_bytes()),
    };
    out.copy_from_slice(&sum[..8]);
    out
}

/// `derivePSKDirectionalBases`.
fn psk_bases(psk: &str) -> ([u8; 32], [u8; 32]) {
    let sum = Sha256::digest(psk.as_bytes());
    let h = Hkdf::<Sha256>::from_prk(&sum).expect("prk");
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    h.expand(b"sudoku-psk-c2s", &mut a).expect("hkdf");
    h.expand(b"sudoku-psk-s2c", &mut b).expect("hkdf");
    (a, b)
}

/// `deriveSessionDirectionalBases`.
fn session_bases(psk: &str, shared: &[u8], nonce: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
    let sum = Sha256::digest(psk.as_bytes());
    let mut ikm = shared.to_vec();
    ikm.extend_from_slice(nonce);
    let h = Hkdf::<Sha256>::new(Some(&sum), &ikm);
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    h.expand(b"sudoku-session-c2s", &mut a).expect("hkdf");
    h.expand(b"sudoku-session-s2c", &mut b).expect("hkdf");
    (a, b)
}

/// `EncodeAddress`.
pub fn encode_address(a: &Address) -> Vec<u8> {
    let mut buf = Vec::with_capacity(32);
    let ip_port = |buf: &mut Vec<u8>, ip: IpAddr, port: u16| {
        match ip {
            IpAddr::V4(v4) => {
                buf.push(1);
                buf.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    buf.push(1);
                    buf.extend_from_slice(&v4.octets());
                } else {
                    buf.push(4);
                    buf.extend_from_slice(&v6.octets());
                }
            }
        }
        buf.extend_from_slice(&port.to_be_bytes());
    };
    match a {
        Address::Ip(sa) => ip_port(&mut buf, sa.ip(), sa.port()),
        Address::Domain(d, p) => {
            let h = d.split('%').next().unwrap_or("");
            if let Ok(ip) = h.parse::<IpAddr>() {
                ip_port(&mut buf, ip, *p);
            } else {
                let b = &h.as_bytes()[..h.len().min(255)];
                buf.push(3);
                buf.push(b.len() as u8);
                buf.extend_from_slice(b);
                buf.extend_from_slice(&p.to_be_bytes());
            }
        }
    }
    buf
}

/// `DecodeAddress` (from a full buffer); None for unknown types or truncation.
fn decode_address(b: &[u8]) -> Result<Address, String> {
    let short = || "unexpected EOF".to_string();
    let t = *b.first().ok_or_else(short)?;
    match t {
        1 => {
            let r = b.get(1..7).ok_or_else(short)?;
            Ok(Address::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(r[0], r[1], r[2], r[3])),
                u16::from_be_bytes([r[4], r[5]]),
            )))
        }
        4 => {
            let r = b.get(1..19).ok_or_else(short)?;
            let o: [u8; 16] = r[..16].try_into().unwrap();
            Ok(Address::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(o)), u16::from_be_bytes([r[16], r[17]]))))
        }
        3 => {
            let l = *b.get(1).ok_or_else(short)? as usize;
            let r = b.get(2..4 + l).ok_or_else(short)?;
            Ok(Address::Domain(String::from_utf8_lossy(&r[..l]).into_owned(), u16::from_be_bytes([r[l], r[l + 1]])))
        }
        _ => Err(format!("unknown address type: {t}")),
    }
}

async fn write_kip<W: AsyncWrite + Unpin>(w: &mut W, t: u8, payload: &[u8]) -> io::Result<()> {
    let mut m = Vec::with_capacity(6 + payload.len());
    m.extend_from_slice(b"kip");
    m.push(t);
    m.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    m.extend_from_slice(payload);
    w.write_all(&m).await?;
    w.flush().await
}

async fn read_kip<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut h = [0u8; 6];
    r.read_exact(&mut h).await?;
    if &h[..3] != b"kip" {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "kip protocol error: bad magic"));
    }
    let n = u16::from_be_bytes([h[4], h[5]]) as usize;
    let mut p = vec![0u8; n];
    r.read_exact(&mut p).await?;
    Ok((h[3], p))
}

// ---------------------------------------------------------------------------
// HTTP mask (legacy)

const USER_AGENTS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Mobile Safari/537.36",
];
const ACCEPTS: &[&str] = &[
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "application/json, text/plain, */*",
    "application/octet-stream",
    "*/*",
];
const LANGS: &[&str] = &[
    "en-US,en;q=0.9",
    "en-GB,en;q=0.9",
    "zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7",
    "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7",
    "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7",
];
const ENCODINGS: &[&str] = &["gzip, deflate, br", "gzip, deflate", "br, gzip, deflate"];
const PATHS: &[&str] = &[
    "/api/v1/upload",
    "/data/sync",
    "/uploads/raw",
    "/api/report",
    "/feed/update",
    "/v2/events",
    "/v1/telemetry",
    "/session",
    "/stream",
    "/ws",
];
const CTYPES: &[&str] = &["application/octet-stream", "application/x-protobuf", "application/json"];

fn normalize_path_root(root: &str) -> String {
    let r = root.trim().trim_matches('/');
    if r.is_empty() || !r.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-') {
        return String::new();
    }
    format!("/{r}")
}

fn trim_port(host: &str) -> String {
    match proxy_core::addr::split_host_port(host) {
        Ok((h, _)) if !h.is_empty() => h,
        _ => host.to_string(),
    }
}

/// `WriteRandomRequestHeaderWithPathRoot`.
fn random_request_header(host: &str, path_root: &str) -> Vec<u8> {
    let mut r = rand::thread_rng();
    let pick = |r: &mut rand::rngs::ThreadRng, l: &[&'static str]| l[r.gen_range(0..l.len())];
    let root = normalize_path_root(path_root);
    let path = format!("{root}{}", pick(&mut r, PATHS));
    let ctype = pick(&mut r, CTYPES);
    let mut b = String::with_capacity(1024);
    let common = |b: &mut String, r: &mut rand::rngs::ThreadRng| {
        b.push_str(&format!(
            "Host: {host}\r\nUser-Agent: {}\r\nAccept: {}\r\nAccept-Language: {}\r\nAccept-Encoding: {}\r\nConnection: keep-alive\r\nCache-Control: no-cache\r\nPragma: no-cache\r\n",
            pick(r, USER_AGENTS),
            pick(r, ACCEPTS),
            pick(r, LANGS),
            pick(r, ENCODINGS)
        ));
    };
    if r.gen_range(0..10) < 2 {
        let key: [u8; 16] = r.gen();
        use base64::Engine;
        let ws = base64::engine::general_purpose::STANDARD.encode(key);
        b.push_str(&format!("GET {path} HTTP/1.1\r\n"));
        common(&mut b, &mut r);
        b.push_str(&format!(
            "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {ws}\r\nOrigin: https://{}\r\n\r\n",
            trim_port(host)
        ));
    } else {
        let cl: i64 = r.gen_range(4 * 1024..=10 * 1024 * 1024);
        b.push_str(&format!("POST {path} HTTP/1.1\r\n"));
        common(&mut b, &mut r);
        b.push_str(&format!("Content-Type: {ctype}\r\nContent-Length: {cl}"));
        if r.gen_range(0..2) == 0 {
            b.push_str("\r\nX-Requested-With: XMLHttpRequest");
        }
        if r.gen_range(0..3) == 0 {
            b.push_str(&format!("\r\nReferer: https://{}/", trim_port(host)));
        }
        b.push_str("\r\n\r\n");
    }
    b.into_bytes()
}

// ---------------------------------------------------------------------------

struct Cfg {
    server_address: String,
    key: String,
    seed: String,
    method: Method,
    tables: Vec<Arc<Table>>,
    pmin: i64,
    pmax: i64,
    pure_down: bool,
    disable_mask: bool,
    path_root: String,
    mux_on: bool,
    /// `multiplex: auto` (HTTP tunnel client reuse: no early handshake).
    mux_auto: bool,
    /// The HTTP tunnel (`http-mask-mode` stream/poll/auto/ws, mask enabled).
    tunnel: Option<(tunnel::Mode, Arc<tunnel::Target>)>,
}

pub struct Sudoku {
    info: OutboundInfo,
    dial: DialOpts,
    server: String,
    port: u16,
    cfg: Arc<Cfg>,
    mux: Option<mux::MuxDialer>,
}

type Stream = SudokuStream<BoxStream>;

/// In-memory conn for the early handshake (`earlyMemoryConn`).
struct MemIo {
    r: bytes::Bytes,
    w: Vec<u8>,
}

impl AsyncRead for MemIo {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<io::Result<()>> {
        let n = self.r.len().min(buf.remaining());
        buf.put_slice(&self.r[..n]);
        bytes::Buf::advance(&mut self.r, n);
        std::task::Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MemIo {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>, b: &[u8]) -> std::task::Poll<io::Result<usize>> {
        self.w.extend_from_slice(b);
        std::task::Poll::Ready(Ok(b.len()))
    }
    fn poll_flush(self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl Sudoku {
    /// `pickClientTable`.
    fn pick_table(&self) -> (Arc<Table>, Option<u32>) {
        let cfg = &*self.cfg;
        if cfg.tables.len() == 1 {
            (cfg.tables[0].clone(), None)
        } else {
            let idx = rand::random::<u8>() as usize % cfg.tables.len();
            (cfg.tables[idx].clone(), Some(cfg.tables[idx].hint))
        }
    }

    /// The KIP client hello: (secret, nonce, payload).
    fn client_hello(&self, hint: Option<u32>) -> (x25519_dalek::EphemeralSecret, [u8; 16], Vec<u8>) {
        let secret = x25519_dalek::EphemeralSecret::random_from_rng(rand::rngs::OsRng);
        let public = x25519_dalek::PublicKey::from(&secret);
        let nonce: [u8; 16] = rand::random();
        let ts = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let mut hello = Vec::with_capacity(72);
        hello.extend_from_slice(&ts.to_be_bytes());
        hello.extend_from_slice(&user_hash(&self.cfg.key));
        hello.extend_from_slice(&nonce);
        hello.extend_from_slice(public.as_bytes());
        hello.extend_from_slice(&KIP_FEAT_ALL.to_be_bytes());
        if let Some(h) = hint {
            hello.extend_from_slice(&h.to_be_bytes());
        }
        (secret, nonce, hello)
    }

    /// Server hello check + session keys (`DecodeKIPServerHelloPayload`, ECDH, HKDF).
    fn finish_hello(
        &self,
        t: u8,
        p: &[u8],
        nonce: &[u8; 16],
        secret: x25519_dalek::EphemeralSecret,
        early: bool,
    ) -> io::Result<([u8; 32], [u8; 32])> {
        let pre = if early { "early " } else { "" };
        let bad = |m: String| io::Error::new(io::ErrorKind::InvalidData, m);
        if t != KIP_SERVER_HELLO {
            return Err(bad(format!("unexpected {pre}handshake message: {t}")));
        }
        if p.len() != 52 {
            return Err(bad(format!("decode {pre}server hello failed: kip protocol error: server hello bad len: {}", p.len())));
        }
        if p[..16] != nonce[..] {
            return Err(bad(format!("{pre}handshake nonce mismatch")));
        }
        let spub: [u8; 32] = p[16..48].try_into().unwrap();
        let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(spub));
        if !shared.was_contributory() {
            return Err(bad("ecdh failed: ecdh: bad X25519 remote ECDH input: low order point".into()));
        }
        Ok(session_bases(&self.cfg.seed, shared.as_bytes(), nonce))
    }

    /// `ClientHandshake` over an established raw conn.
    async fn handshake_over(&self, io: BoxStream) -> io::Result<Stream> {
        let cfg = &*self.cfg;
        let (table, hint) = self.pick_table();
        let (c2s, s2c) = psk_bases(&cfg.seed);
        let mut s = SudokuStream::new(io, &table, cfg.pmin, cfg.pmax, cfg.pure_down, cfg.method, &c2s, &s2c);
        let (secret, nonce, hello) = self.client_hello(hint);
        write_kip(&mut s, KIP_CLIENT_HELLO, &hello)
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("write client hello failed: {e}")))?;
        let (t, p) =
            read_kip(&mut s).await.map_err(|e| io::Error::new(e.kind(), format!("read server hello failed: {e}")))?;
        let (sc2s, ss2c) = self.finish_hello(t, &p, &nonce, secret, false)?;
        s.rekey(&sc2s, &ss2c);
        Ok(s)
    }

    /// The HTTP tunnel path of `dialAndHandshake`: the early handshake rides
    /// in the session authorization (one-shot tunnels), or the ordinary
    /// handshake runs over the tunnel (`multiplex: auto`, and when the server
    /// answers no early payload).
    async fn dial_tunnel(&self, mode: tunnel::Mode, target: &Arc<tunnel::Target>) -> io::Result<(Stream, Option<Arc<tunnel::Ready>>)> {
        let cfg = &*self.cfg;
        if cfg.mux_auto && mode != tunnel::Mode::Ws {
            let (c, r) = tunnel::dial(target.clone(), mode, &cfg.seed, None).await?;
            return Ok((self.handshake_over(c).await?, r));
        }
        // NewEarlyClientState
        let (table, hint) = self.pick_table();
        let (secret, nonce, hello) = self.client_hello(hint);
        let (c2s, s2c) = psk_bases(&cfg.seed);
        let mut mem = SudokuStream::new(MemIo { r: bytes::Bytes::new(), w: Vec::new() }, &table, cfg.pmin, cfg.pmax, cfg.pure_down, cfg.method, &c2s, &s2c);
        write_kip(&mut mem, KIP_CLIENT_HELLO, &hello)
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("write early client hello failed: {e}")))?;
        let mut early = tunnel::Early { request: std::mem::take(&mut mem.get_mut().w), response: None };
        let (conn, ready) = tunnel::dial(target.clone(), mode, &cfg.seed, Some(&mut early)).await?;
        let Some(resp) = early.response else {
            return Ok((self.handshake_over(conn).await?, ready));
        };
        // ProcessResponse
        let mut mem = SudokuStream::new(MemIo { r: bytes::Bytes::from(resp), w: Vec::new() }, &table, cfg.pmin, cfg.pmax, cfg.pure_down, cfg.method, &c2s, &s2c);
        let (t, p) = read_kip(&mut mem)
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("read early server hello failed: {e}")))?;
        let (sc2s, ss2c) = self.finish_hello(t, &p, &nonce, secret, true)?;
        // WrapConn: a fresh obfuscation layer with the session keys
        Ok((SudokuStream::new(conn, &table, cfg.pmin, cfg.pmax, cfg.pure_down, cfg.method, &sc2s, &ss2c), ready))
    }

    /// `dialAndHandshake` + `ClientHandshake`.
    async fn dial_and_handshake(&self) -> io::Result<(Stream, Option<Arc<tunnel::Ready>>)> {
        let cfg = &*self.cfg;
        if let Some((mode, target)) = &cfg.tunnel {
            return self
                .dial_tunnel(*mode, target)
                .await
                .map_err(|e| io::Error::new(e.kind(), format!("{} connect error: {e}", self.info.addr)));
        }
        let mut tcp = connect_tcp(&self.server, self.port, &self.dial)
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("{} connect error: {e}", self.info.addr)))?;
        let _ = tcp.set_nodelay(true);
        if !cfg.disable_mask {
            tcp.write_all(&random_request_header(&cfg.server_address, &cfg.path_root))
                .await
                .map_err(|e| io::Error::new(e.kind(), format!("write http mask failed: {e}")))?;
        }
        Ok((self.handshake_over(Box::new(tcp)).await?, None))
    }
}

#[async_trait]
impl Outbound for Sudoku {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }
    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        let addr = encode_address(dst);
        if let Some(m) = &self.mux {
            let st = m
                .dial(
                    || async {
                        let (mut c, ready) = self.dial_and_handshake().await?;
                        write_kip(&mut c, KIP_START_MUX, &[])
                            .await
                            .map_err(|e| io::Error::new(e.kind(), format!("write mux start failed: {e}")))?;
                        if let Some(r) = ready {
                            tokio::time::timeout(std::time::Duration::from_secs(30), r.wait())
                                .await
                                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "warm mux tunnel failed: context deadline exceeded"))?
                                .map_err(|e| io::Error::new(e.kind(), format!("warm mux tunnel failed: {e}")))?;
                        }
                        Ok(Box::new(c) as BoxStream)
                    },
                    addr,
                )
                .await?;
            return Ok(Box::new(st));
        }
        let (mut c, _) = self.dial_and_handshake().await?;
        write_kip(&mut c, KIP_OPEN_TCP, &addr)
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("send target address failed: {e}")))?;
        Ok(Box::new(c))
    }
    async fn dial_udp(&self, dst: &Address) -> io::Result<BoxDatagram> {
        resolve_udp(dst, &self.dial).await?;
        let (mut c, _) = self.dial_and_handshake().await?;
        write_kip(&mut c, KIP_START_UOT, &[])
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("start uot failed: {e}")))?;
        let (r, w) = tokio::io::split(c);
        Ok(Box::new(UotPacket { r: Mutex::new(r), w: Mutex::new(w), dial: self.dial.clone() }))
    }
}

/// `UoTPacketConn`.
struct UotPacket {
    r: Mutex<ReadHalf<Stream>>,
    w: Mutex<WriteHalf<Stream>>,
    dial: DialOpts,
}

#[async_trait]
impl Datagram for UotPacket {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        if buf.len() > 64 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("payload too large: {}", buf.len())));
        }
        let to = match dst {
            Address::Ip(sa) => *sa,
            _ => resolve_udp(dst, &self.dial).await?,
        };
        let a = encode_address(&Address::Ip(to));
        let mut out = Vec::with_capacity(4 + a.len() + buf.len());
        out.extend_from_slice(&(a.len() as u16).to_be_bytes());
        out.extend_from_slice(&(buf.len() as u16).to_be_bytes());
        out.extend_from_slice(&a);
        out.extend_from_slice(buf);
        let mut w = self.w.lock().await;
        w.write_all(&out).await?;
        w.flush().await?;
        Ok(buf.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut r = self.r.lock().await;
        loop {
            let mut h = [0u8; 4];
            r.read_exact(&mut h).await?;
            let al = u16::from_be_bytes([h[0], h[1]]) as usize;
            let pl = u16::from_be_bytes([h[2], h[3]]) as usize;
            if al == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!("invalid address length: {al}")));
            }
            let mut ab = vec![0u8; al];
            r.read_exact(&mut ab).await?;
            let addr = decode_address(&ab)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("decode address: {e}")))?;
            let mut p = vec![0u8; pl];
            r.read_exact(&mut p).await?;
            let Address::Ip(sa) = addr else { continue };
            let sa = match sa {
                SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
                    Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
                    None => SocketAddr::V6(v6),
                },
                v4 => v4,
            };
            let n = pl.min(buf.len());
            buf[..n].copy_from_slice(&p[..n]);
            return Ok((n, Address::Ip(sa)));
        }
    }
    async fn close(&self) -> io::Result<()> {
        let _ = self.w.lock().await.shutdown().await;
        Ok(())
    }
}

// ---------------------------------------------------------------------------

fn normalize_mux(m: &str) -> Result<&'static str, String> {
    match m.trim().to_ascii_lowercase().as_str() {
        "" | "off" => Ok("off"),
        "auto" => Ok("auto"),
        "on" => Ok("on"),
        _ => Err(format!("{m:?}, must be one of: off, auto, on")),
    }
}

/// `ProtocolConfig.Validate` (the parts that can fail for a client).
fn validate(method: &str, pmin: i64, pmax: i64, mode: &str, path_root: &str, mux: &str) -> Result<(), String> {
    if !matches!(method, "aes-128-gcm" | "chacha20-poly1305" | "none") {
        return Err(format!("invalid aead-method: {method}, must be one of: aes-128-gcm, chacha20-poly1305, none"));
    }
    if !(0..=100).contains(&pmin) {
        return Err(format!("padding-min must be between 0 and 100, got {pmin}"));
    }
    if !(0..=100).contains(&pmax) {
        return Err(format!("padding-max must be between 0 and 100, got {pmax}"));
    }
    if pmax < pmin {
        return Err(format!("padding-max ({pmax}) must be >= padding-min ({pmin})"));
    }
    match mode.trim().to_ascii_lowercase().as_str() {
        "" | "legacy" | "stream" | "poll" | "auto" | "ws" => {}
        _ => return Err(format!("invalid http-mask-mode: {mode}, must be one of: legacy, stream, poll, auto, ws")),
    }
    let v = path_root.trim();
    if !v.is_empty() {
        let v = v.trim_matches('/');
        if v.is_empty() || v.contains('/') {
            return Err("invalid http-mask-path-root: must be a single path segment".into());
        }
        if let Some(c) = v.chars().find(|c| !(c.is_ascii_alphanumeric() || *c == '_' || *c == '-')) {
            return Err(format!("invalid http-mask-path-root: contains invalid character {}", go_quote_byte(c)));
        }
    }
    normalize_mux(mux).map_err(|e| format!("invalid multiplex: {e}"))?;
    Ok(())
}

fn go_quote_byte(c: char) -> String {
    // %q of a byte formats it as a quoted rune of its first UTF-8 byte.
    let b = c.to_string().as_bytes()[0];
    if b.is_ascii_graphic() || b == b' ' {
        if b == b'\'' {
            return "'\\''".into();
        }
        if b == b'\\' {
            return "'\\\\'".into();
        }
        return format!("'{}'", b as char);
    }
    if b < 0x80 {
        return format!("'\\x{b:02x}'");
    }
    format!("'{}'", char::from_u32(b as u32).unwrap())
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let server = o.string("server")?;
    let port = o.int("port")?.unwrap_or(0);
    let key = o.string("key")?;
    if server.is_empty() {
        return Err(opt_err("server is required"));
    }
    if port <= 0 || port > 65535 {
        return Err(opt_err(format!("invalid port: {port}")));
    }
    if key.is_empty() {
        return Err(opt_err("key is required"));
    }
    let table_type = table::parse_ascii_mode(&o.string("table-type")?)
        .map_err(|_| {
            opt_err("table-type must be prefer_ascii, prefer_entropy, up_ascii_down_entropy, or up_entropy_down_ascii")
        })?
        .canonical();
    // ResolvePadding
    let (min_o, max_o) = (o.int("padding-min")?, o.int("padding-max")?);
    let (mut pmin, mut pmax) = (min_o.unwrap_or(10), max_o.unwrap_or(30));
    if min_o.is_none() && max_o.is_some() && pmax < pmin {
        pmin = pmax;
    } else if max_o.is_none() && min_o.is_some() && pmax < pmin {
        pmax = pmin;
    }
    let pure_down = o.bool("enable-pure-downlink")?.unwrap_or(true);
    let mut disable_mask = o.bool("http-mask")?.map(|v| !v).unwrap_or(false);
    let mut mask_mode = o.string("http-mask-mode")?;
    if mask_mode.is_empty() {
        mask_mode = "legacy".into();
    }
    let mut mask_tls = o.flag("http-mask-tls")?;
    let mut mask_host = o.string("http-mask-host")?;
    let mut path_root = o.string("path-root")?.trim().to_string();
    let mut multiplex = "off".to_string();
    let m = o.string("multiplex")?;
    if !m.trim().is_empty() {
        multiplex = m.trim().to_string();
    }
    let m = o.string("http-mask-multiplex")?;
    if !m.trim().is_empty() {
        multiplex = m.trim().to_string();
    }
    if let Some(hm) = o.map("httpmask")? {
        disable_mask = hm.flag("disable")?;
        let md = hm.string("mode")?;
        if !md.is_empty() {
            mask_mode = md;
        }
        mask_tls = hm.flag("tls")?;
        mask_host = hm.string("host")?;
        let pr = hm.string("path-root")?;
        if !pr.trim().is_empty() {
            path_root = pr.trim().to_string();
        }
        let mx = hm.string("multiplex")?;
        if !mx.trim().is_empty() {
            multiplex = mx.trim().to_string();
        }
    }
    let seed = client_aead_seed(&key);
    let tables = table::client_tables(&seed, &table_type, &o.string("custom-table")?, &o.str_list("custom-tables")?)
        .map_err(|e| opt_err(format!("build table(s) failed: {e}")))?;
    let mut method = "chacha20-poly1305".to_string();
    let m = o.string("aead-method")?;
    if !m.is_empty() {
        method = m;
    }
    if key.is_empty() {
        return Err(opt_err("key cannot be empty"));
    }
    validate(&method, pmin, pmax, &mask_mode, &path_root, &multiplex).map_err(opt_err)?;
    let mux_mode = normalize_mux(&multiplex).unwrap_or("off");
    let mux_on = mux_mode == "on";
    let port = port as u16;
    let dial = DialOpts::from_opts(o)?;
    let tunnel = match tunnel::Mode::parse(&mask_mode) {
        Some(m) if !disable_mask => {
            let t = tunnel::Target::new(&server, port, mask_tls, mask_host.trim(), &path_root, dial.clone(), m == tunnel::Mode::Ws)
                .map_err(|e| opt_err(e.to_string()))?;
            Some((m, Arc::new(t)))
        }
        _ => None,
    };
    let mut inf = info(o, "Sudoku", &server, port)?;
    inf.udp = true;
    let cfg = Cfg {
        server_address: proxy_core::addr::join_host_port(&server, port),
        key,
        seed,
        method: Method::parse(&method).unwrap(),
        tables,
        pmin,
        pmax,
        pure_down,
        disable_mask,
        path_root,
        mux_on,
        mux_auto: mux_mode == "auto",
        tunnel,
    };
    Ok(Arc::new(Sudoku {
        info: inf,
        dial,
        server,
        port,
        mux: if cfg.mux_on { Some(mux::MuxDialer::new()) } else { None },
        cfg: Arc::new(cfg),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_and_hashes() {
        assert_eq!(client_aead_seed("  plainkey "), "plainkey");
        // 64-byte split key → r + k, and the matching public key maps to itself.
        let r = Scalar::from(5u64);
        let k = Scalar::from(7u64);
        let split = format!("{}{}", hex::encode(r.to_bytes()), hex::encode(k.to_bytes()));
        let pubhex = hex::encode(EdwardsPoint::mul_base(&Scalar::from(12u64)).compress().to_bytes());
        assert_eq!(client_aead_seed(&split), pubhex);
        assert_eq!(client_aead_seed(&pubhex), pubhex);
        assert_eq!(user_hash("abcd"), Sha256::digest([0xab, 0xcd])[..8]);
        assert_eq!(encode_address(&Address::Domain("a.b".into(), 80)), vec![3, 3, b'a', b'.', b'b', 0, 80]);
        assert_eq!(encode_address(&Address::Ip("[::ffff:1.2.3.4]:5".parse().unwrap())), vec![1, 1, 2, 3, 4, 0, 5]);
        let h = String::from_utf8(random_request_header("h:1", "/root/")).unwrap();
        assert!(h.contains("/root/") && h.ends_with("\r\n\r\n"));
    }

    #[test]
    fn option_errors() {
        let e = |y: &str| {
            let v = proxy_core::value::parse_yaml(y).unwrap();
            parse(&Opts::new(&v)).err().map(|e| e.0).unwrap_or_default()
        };
        assert_eq!(e("{name: s, type: sudoku, port: 1, key: k}"), "server is required");
        assert_eq!(e("{name: s, type: sudoku, server: h, port: 0, key: k}"), "invalid port: 0");
        assert_eq!(e("{name: s, type: sudoku, server: h, port: 1}"), "key is required");
        assert!(e("{name: s, type: sudoku, server: h, port: 1, key: k, table-type: x}").starts_with("table-type must"));
        assert!(e("{name: s, type: sudoku, server: h, port: 1, key: k, aead-method: x}").starts_with("invalid aead-method"));
        assert!(e("{name: s, type: sudoku, server: h, port: 1, key: k, padding-min: 50}").is_empty());
        assert!(e("{name: s, type: sudoku, server: h, port: 1, key: k, custom-table: xx}").starts_with("build table(s) failed"));
        assert!(e("{name: s, type: sudoku, server: h, port: 1, key: k, multiplex: x}").starts_with("invalid multiplex"));
    }
}
