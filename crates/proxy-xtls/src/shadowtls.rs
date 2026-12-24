//! ShadowTLS v1/v2/v3 client (mihomo `transport/shadowtls`).
//!
//! * v1: a TLS 1.2 handshake with the camouflage server, then the raw stream.
//! * v2: the handshake through a reader that HMACs everything received; the
//!   first write carries the 8-byte hash, data travels in application-data
//!   records.
//! * v3: the ClientHello session ID is HMAC-tagged; the server's records are
//!   unwrapped during the handshake; afterwards data records carry a 4-byte
//!   chained HMAC in each direction.
//!
//! v1/v2 handshakes run on rustls (they need TLS 1.2 support and no
//! ClientHello control); v3 runs on this crate's TLS 1.3 client.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll};

use hmac::{Hmac, Mac};
use proxy_core::opts::{OptError, OptResult, Opts};
use proxy_core::tls::TlsOptions;
use proxy_core::BoxStream;
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::rec::RecReader;
use crate::tls::client::{handshake, tls_err, ClientOptions, Hooks, ServerHelloInfo};
use crate::tls::{get_fingerprint, CertPolicy, ClientCert, Fingerprint, Hello, HelloOptions, UtlsAlpn};

pub const MODE: &str = "shadow-tls";
pub const DEFAULT_ALPN: &[&str] = &["h2", "http/1.1"];

type HmacSha1 = Hmac<Sha1>;

const HEADER: usize = 5;
const HMAC_SIZE: usize = 4;
const MAX_TLS_PLAINTEXT: usize = 16384;
const SERVER_RANDOM_INDEX: usize = HEADER + 1 + 3 + 2;

/// Plugin-form TLS settings (`plugin-opts` of `plugin: shadow-tls`).
#[derive(Clone, Debug)]
pub struct PluginTls {
    pub host: String,
    pub tls: TlsOptions,
    /// `alpn` as given (present-but-empty means no ALPN); `None`: default.
    pub alpn: Option<Vec<String>>,
}

#[derive(Clone, Debug)]
pub struct ShadowTlsConfig {
    pub password: String,
    pub version: i64,
    /// Set for the Shadowsocks plugin form.
    pub plugin: Option<PluginTls>,
}

impl ShadowTlsConfig {
    /// `shadow-tls-opts` (`ShadowTLSOptions.Parse`): `None` when both
    /// password and version are unset; version 0 means 2.
    pub fn from_opts(o: &Opts<'_>) -> OptResult<Option<ShadowTlsConfig>> {
        let password = o.string("password")?;
        let version = o.int_or("version", 0)?;
        if password.is_empty() && version == 0 {
            return Ok(None);
        }
        let version = if version == 0 { 2 } else { version };
        check_version(version).map_err(|e| OptError(e.to_string()))?;
        Ok(Some(ShadowTlsConfig { password, version, plugin: None }))
    }

    /// Shadowsocks `plugin: shadow-tls` with its `plugin-opts` (`host` is
    /// required; `version` defaults to 2 and is checked at dial time).
    pub fn from_plugin_opts(o: &Opts<'_>) -> OptResult<ShadowTlsConfig> {
        let host = o.req_str("host")?;
        let tls = TlsOptions {
            server_name: host.clone(),
            skip_cert_verify: o.flag("skip-cert-verify")?,
            fingerprint: o.string("fingerprint")?,
            name_cert_verify: o.string("name-cert-verify")?,
            certificate: o.string("certificate")?,
            private_key: o.string("private-key")?,
            ..Default::default()
        };
        let alpn = if o.get("alpn").is_some() { Some(o.str_list("alpn")?) } else { None };
        Ok(ShadowTlsConfig {
            password: o.string("password")?,
            version: o.int_or("version", 2)?,
            plugin: Some(PluginTls { host, tls, alpn }),
        })
    }
}

fn check_version(v: i64) -> io::Result<()> {
    if !(1..=3).contains(&v) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("shadow-tls: unknown protocol version: {v}")));
    }
    Ok(())
}

/// rustls verifier with mihomo's certificate policy.
#[derive(Debug)]
struct PolicyVerifier {
    policy: CertPolicy,
    name: String,
}

impl ServerCertVerifier for PolicyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut chain = vec![end_entity.as_ref().to_vec()];
        chain.extend(intermediates.iter().map(|c| c.as_ref().to_vec()));
        self.policy
            .verify(&chain, &self.name)
            .map(|_| ServerCertVerified::assertion())
            .map_err(|e| rustls::Error::General(e.to_string()))
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &proxy_core::tls::provider().signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &proxy_core::tls::provider().signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        proxy_core::tls::provider().signature_verification_algorithms.supported_schemes()
    }
}

fn rustls_config(policy: CertPolicy, name: &str, alpn: &[String], tls12_only: bool, tls: &TlsOptions) -> io::Result<Arc<rustls::ClientConfig>> {
    let versions: &[&'static rustls::SupportedProtocolVersion] =
        if tls12_only { &[&rustls::version::TLS12] } else { &[&rustls::version::TLS13, &rustls::version::TLS12] };
    let b = rustls::ClientConfig::builder_with_provider(proxy_core::tls::provider())
        .with_protocol_versions(versions)
        .map_err(|e| tls_err(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PolicyVerifier { policy, name: name.to_string() }));
    let mut cfg = if !tls.certificate.is_empty() || !tls.private_key.is_empty() {
        let (certs, key) = proxy_core::tls::load_key_pair(&tls.certificate, &tls.private_key).map_err(io::Error::from)?;
        b.with_client_auth_cert(certs, key).map_err(|e| tls_err(e.to_string()))?
    } else {
        b.with_no_client_auth()
    };
    cfg.alpn_protocols = alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(cfg))
}

/// The ShadowTLS client layer over `io`.
pub async fn connect(
    io: BoxStream,
    server_name: &str,
    alpn: &[&str],
    tls: &TlsOptions,
    cfg: &ShadowTlsConfig,
) -> io::Result<BoxStream> {
    check_version(cfg.version)?;
    let (host, opts, alpn): (String, TlsOptions, Vec<String>) = match &cfg.plugin {
        Some(p) => {
            let mut t = p.tls.clone();
            t.client_fingerprint = tls.client_fingerprint.clone();
            let a = match &p.alpn {
                Some(a) => a.clone(),
                None => DEFAULT_ALPN.iter().map(|s| s.to_string()).collect(),
            };
            (p.host.clone(), t, a)
        }
        None => {
            let a = if alpn.is_empty() { DEFAULT_ALPN.to_vec() } else { alpn.to_vec() };
            (server_name.to_string(), tls.clone(), a.iter().map(|s| s.to_string()).collect())
        }
    };
    let policy = CertPolicy::from_tls_options(&opts).map_err(io::Error::from)?;
    match cfg.version {
        1 => {
            let c = rustls_config(policy, &host, &alpn, true, &opts)?;
            let sn = proxy_core::tls::server_name(&host)?;
            let s = tokio_rustls::TlsConnector::from(c).connect(sn, io).await?;
            let (io, _) = s.into_inner();
            Ok(io)
        }
        2 => {
            let c = rustls_config(policy, &host, &alpn, false, &opts)?;
            let sn = proxy_core::tls::server_name(&host)?;
            let hr = HashRead::new(io, &cfg.password);
            let s = tokio_rustls::TlsConnector::from(c).connect(sn, hr).await?;
            let (hr, _) = s.into_inner();
            let sum = hr.sum();
            Ok(Box::new(V2Conn::new(hr.io, sum)))
        }
        _ => connect_v3(io, &host, &alpn, &opts, policy, &cfg.password).await,
    }
}

// ---------------------------------------------------------------- v2

/// Reader that HMAC-SHA1s everything read (`hashReadConn`).
struct HashRead {
    io: BoxStream,
    mac: HmacSha1,
}

impl HashRead {
    fn new(io: BoxStream, password: &str) -> HashRead {
        HashRead { io, mac: <HmacSha1 as Mac>::new_from_slice(password.as_bytes()).expect("hmac") }
    }
    fn sum(&self) -> [u8; 8] {
        let r = self.mac.clone().finalize().into_bytes();
        let mut o = [0u8; 8];
        o.copy_from_slice(&r[..8]);
        o
    }
}

impl AsyncRead for HashRead {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
        let new = &buf.filled()[before..];
        if !new.is_empty() {
            let n = new.to_vec();
            self.mac.update(&n);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for HashRead {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Records of application data (`shadowConn`); v2 prefixes the first write with the hash.
struct V2Conn {
    io: BoxStream,
    prefix: Option<[u8; 8]>,
    rd: RecReader,
    ppos: usize,
    pend: usize,
    // write state
    out: Vec<u8>,
    out_pos: usize,
    waiters: proxy_core::wakers::Waiters,
}

impl V2Conn {
    fn new(io: BoxStream, sum: [u8; 8]) -> V2Conn {
        V2Conn { io, prefix: Some(sum), rd: RecReader::new(&[]), ppos: 0, pend: 0, out: Vec::new(), out_pos: 0, waiters: Default::default() }
    }
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = self.poll_drain_inner(cx);
        self.waiters.track(cx, result)
    }

    fn poll_drain_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.out[self.out_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_pos += n;
        }
        self.out.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

fn push_records(out: &mut Vec<u8>, data: &[u8]) {
    for chunk in data.chunks(MAX_TLS_PLAINTEXT) {
        out.extend_from_slice(&[23, 3, 3, (chunk.len() >> 8) as u8, chunk.len() as u8]);
        out.extend_from_slice(chunk);
    }
}

impl AsyncRead for V2Conn {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.out_pos < this.out.len() {
            if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
                return Poll::Ready(Err(e));
            }
        }
        loop {
            if this.ppos < this.pend {
                let n = (this.pend - this.ppos).min(buf.remaining());
                buf.put_slice(&this.rd.buf()[this.ppos..this.ppos + n]);
                this.ppos += n;
                return Poll::Ready(Ok(()));
            }
            let Some((start, len)) = ready!(this.rd.poll_record(&mut this.io, cx))? else {
                return Poll::Ready(Ok(()));
            };
            let t = this.rd.buf()[start];
            if t != 23 {
                return Poll::Ready(Err(tls_err(format!("shadow-tls: unexpected TLS record type: {t}"))));
            }
            this.ppos = start + HEADER;
            this.pend = start + len;
        }
    }
}

impl AsyncWrite for V2Conn {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        let n = buf.len().min(4 * MAX_TLS_PLAINTEXT);
        if let Some(p) = this.prefix.take() {
            let mut d = Vec::with_capacity(8 + n);
            d.extend_from_slice(&p);
            d.extend_from_slice(&buf[..n]);
            push_records(&mut this.out, &d);
        } else if n == 0 {
            this.out.extend_from_slice(&[23, 3, 3, 0, 0]);
        } else {
            push_records(&mut this.out, &buf[..n]);
        }
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------- v3

fn kdf(password: &str, server_random: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(password.as_bytes());
    h.update(server_random);
    h.finalize().into()
}

fn hmac_new(password: &str) -> HmacSha1 {
    <HmacSha1 as Mac>::new_from_slice(password.as_bytes()).expect("hmac")
}

fn sum4(m: &HmacSha1) -> [u8; 4] {
    let r = m.clone().finalize().into_bytes();
    [r[0], r[1], r[2], r[3]]
}

/// The v3 session ID: 28 random bytes and HMAC(password, hello with the tag zeroed)[:4].
pub fn generate_session_id(hello: &mut Hello, password: &str) {
    let mut sid = vec![0u8; 32];
    rand::thread_rng().fill_bytes(&mut sid[..28]);
    hello.session_id = sid;
    let raw = hello.encode();
    let mut m = hmac_new(password);
    m.update(&raw);
    let tag = sum4(&m);
    hello.session_id[28..32].copy_from_slice(&tag);
}

#[derive(Default)]
struct V3State {
    server_random: Option<[u8; 32]>,
    read_hmac: Option<HmacSha1>,
    read_key: [u8; 32],
    is_tls13: bool,
    authorized: bool,
}

/// `streamWrapper`: unwraps the server's HMAC-tagged records during the handshake.
struct StreamWrapper {
    io: BoxStream,
    password: String,
    state: Arc<Mutex<V3State>>,
    frame: Vec<u8>,
    frame_have: usize,
    pending: Vec<u8>,
    pending_pos: usize,
}

fn server_hello_tls13(frame: &[u8]) -> bool {
    let idx = HEADER + 1 + 3 + 2 + 32;
    if frame.len() <= idx || frame[0] != 22 || frame[HEADER] != 2 {
        return false;
    }
    let mut off = idx;
    let sid = frame[off] as usize;
    off += 1;
    if off + sid + 3 + 2 > frame.len() {
        return false;
    }
    off += sid + 3;
    let elen = u16::from_be_bytes([frame[off], frame[off + 1]]) as usize;
    off += 2;
    if off + elen > frame.len() {
        return false;
    }
    let mut e = &frame[off..off + elen];
    while e.len() >= 4 {
        let t = u16::from_be_bytes([e[0], e[1]]);
        let l = u16::from_be_bytes([e[2], e[3]]) as usize;
        e = &e[4..];
        if l > e.len() {
            return false;
        }
        if t == 43 {
            return l == 2 && u16::from_be_bytes([e[0], e[1]]) == 0x0304;
        }
        e = &e[l..];
    }
    false
}

impl StreamWrapper {
    fn process(&mut self) -> io::Result<()> {
        let mut frame = std::mem::take(&mut self.frame);
        let mut st = self.state.lock().unwrap();
        match frame[0] {
            22 => {
                if frame.len() >= SERVER_RANDOM_INDEX + 32 && frame[HEADER] == 2 && st.read_hmac.is_none() {
                    let mut sr = [0u8; 32];
                    sr.copy_from_slice(&frame[SERVER_RANDOM_INDEX..SERVER_RANDOM_INDEX + 32]);
                    let mut m = hmac_new(&self.password);
                    m.update(&sr);
                    st.read_hmac = Some(m);
                    st.read_key = kdf(&self.password, &sr);
                    st.server_random = Some(sr);
                    st.is_tls13 = server_hello_tls13(&frame);
                    st.authorized = !st.is_tls13;
                }
            }
            23 => {
                st.authorized = false;
                if frame.len() > HEADER + HMAC_SIZE {
                    if let Some(m) = st.read_hmac.as_mut() {
                        m.update(&frame[HEADER + HMAC_SIZE..]);
                        let tag = sum4(m);
                        if tag[..] != frame[HEADER..HEADER + HMAC_SIZE] {
                            return Err(tls_err("shadow-tls v3: HMAC mismatch, possible data corruption"));
                        }
                        let key = st.read_key;
                        for (i, b) in frame[HEADER + HMAC_SIZE..].iter_mut().enumerate() {
                            *b ^= key[i % 32];
                        }
                        let mut hdr = [0u8; HEADER];
                        hdr.copy_from_slice(&frame[..HEADER]);
                        frame.drain(..HMAC_SIZE);
                        frame[..HEADER].copy_from_slice(&hdr);
                        let l = frame.len() - HEADER;
                        frame[3] = (l >> 8) as u8;
                        frame[4] = l as u8;
                        st.authorized = true;
                    }
                }
            }
            _ => {}
        }
        drop(st);
        self.pending = frame;
        self.pending_pos = 0;
        Ok(())
    }
}

impl AsyncRead for StreamWrapper {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.pending_pos < this.pending.len() {
                let n = (this.pending.len() - this.pending_pos).min(buf.remaining());
                buf.put_slice(&this.pending[this.pending_pos..this.pending_pos + n]);
                this.pending_pos += n;
                return Poll::Ready(Ok(()));
            }
            // read one whole frame
            let need = if this.frame_have < HEADER {
                HEADER
            } else {
                HEADER + u16::from_be_bytes([this.frame[3], this.frame[4]]) as usize
            };
            if this.frame.len() < need {
                this.frame.resize(need, 0);
            }
            if this.frame_have < need {
                let mut rb = ReadBuf::new(&mut this.frame[this.frame_have..need]);
                ready!(Pin::new(&mut this.io).poll_read(cx, &mut rb))?;
                let n = rb.filled().len();
                if n == 0 {
                    if this.frame_have == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF")));
                }
                this.frame_have += n;
                continue;
            }
            if need == HEADER && this.frame_have == HEADER && u16::from_be_bytes([this.frame[3], this.frame[4]]) != 0 {
                continue; // header done, now the body
            }
            this.frame_have = 0;
            this.process()?;
        }
    }
}

impl AsyncWrite for StreamWrapper {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

struct V3Hooks {
    password: String,
}

impl Hooks for V3Hooks {
    fn on_client_hello(&mut self, hello: &mut Hello) -> io::Result<()> {
        generate_session_id(hello, &self.password);
        Ok(())
    }
    fn on_server_hello(&mut self, _sh: &ServerHelloInfo<'_>) -> io::Result<()> {
        Ok(())
    }
}

async fn connect_v3(
    io: BoxStream,
    host: &str,
    alpn: &[String],
    opts: &TlsOptions,
    policy: CertPolicy,
    password: &str,
) -> io::Result<BoxStream> {
    let state = Arc::new(Mutex::new(V3State::default()));
    let w = StreamWrapper {
        io,
        password: password.to_string(),
        state: state.clone(),
        frame: Vec::with_capacity(HEADER + 16640),
        frame_have: 0,
        pending: Vec::new(),
        pending_pos: 0,
    };
    let fp = get_fingerprint(&opts.client_fingerprint);
    let mut hello = HelloOptions::new(fp.unwrap_or(Fingerprint::Go), host);
    hello.alpn = alpn.to_vec();
    if alpn.len() == 1 && alpn[0] == "http/1.1" {
        hello.utls_alpn = UtlsAlpn::Websocket;
    }
    let client_cert = ClientCert::from_tls_options(opts).map_err(io::Error::from)?.map(Arc::new);
    let copts = ClientOptions { hello, policy, verify_name: host.to_string(), client_cert, allow_tls12: true, ech: None };
    let mut hooks = V3Hooks { password: password.to_string() };
    let t = handshake(w, &copts, &mut hooks).await?;
    let (w, _leftover) = t.into_raw();
    let st = std::mem::take(&mut *state.lock().unwrap());
    if !st.authorized {
        return Err(tls_err("shadow-tls: traffic hijacked"));
    }
    let sr = st.server_random.ok_or_else(|| tls_err("shadow-tls: traffic hijacked"))?;
    let mut add = hmac_new(password);
    add.update(&sr);
    add.update(b"C");
    let mut verify = hmac_new(password);
    verify.update(&sr);
    verify.update(b"S");
    Ok(Box::new(VerifiedConn {
        io: w.io,
        add,
        verify,
        ignore: st.read_hmac,
        rd: RecReader::new(&[]),
        ppos: 0,
        pend: 0,
        out: Vec::new(),
        out_pos: 0,
        waiters: Default::default(),
        eof: false,
    }))
}

/// v3 data records with chained 4-byte HMACs (`verifiedConn`).
struct VerifiedConn {
    io: BoxStream,
    add: HmacSha1,
    verify: HmacSha1,
    ignore: Option<HmacSha1>,
    rd: RecReader,
    ppos: usize,
    pend: usize,
    out: Vec<u8>,
    out_pos: usize,
    waiters: proxy_core::wakers::Waiters,
    eof: bool,
}

fn verify_appdata(frame: &[u8], h: &mut HmacSha1, update: bool) -> bool {
    if frame.len() < HEADER + HMAC_SIZE || frame[0] != 23 || frame[1] != 3 || frame[2] != 3 {
        return false;
    }
    let mut probe = h.clone();
    probe.update(&frame[HEADER + HMAC_SIZE..]);
    let tag = sum4(&probe);
    if update {
        probe.update(&tag);
    }
    let ok = tag[..] == frame[HEADER..HEADER + HMAC_SIZE];
    // Go writes into the hash whether or not it matches
    *h = probe;
    ok
}

fn alert_record() -> [u8; 31] {
    let mut r = [0u8; 31];
    r[0] = 21;
    r[1] = 3;
    r[2] = 3;
    r[4] = 26;
    rand::thread_rng().fill_bytes(&mut r[5..]);
    r
}

impl VerifiedConn {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = self.poll_drain_inner(cx);
        self.waiters.track(cx, result)
    }

    fn poll_drain_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.out[self.out_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_pos += n;
        }
        self.out.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
    fn fail(&mut self, cx: &mut Context<'_>, e: io::Error) -> Poll<io::Result<()>> {
        self.out.extend_from_slice(&alert_record());
        let _ = self.poll_drain(cx);
        self.eof = true;
        Poll::Ready(Err(e))
    }
}

impl AsyncRead for VerifiedConn {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.out_pos < this.out.len() {
            if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
                return Poll::Ready(Err(e));
            }
        }
        loop {
            if this.ppos < this.pend {
                let n = (this.pend - this.ppos).min(buf.remaining());
                buf.put_slice(&this.rd.buf()[this.ppos..this.ppos + n]);
                this.ppos += n;
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            let (start, len) = match this.rd.poll_record(&mut this.io, cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(Some(r))) => r,
                Poll::Ready(Ok(None)) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(e)) => return this.fail(cx, e),
            };
            let frame_type = this.rd.buf()[start];
            match frame_type {
                21 => {
                    this.eof = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "shadow-tls: remote alert: use of closed network connection",
                    )));
                }
                23 => {
                    let frame = &this.rd.buf()[start..start + len];
                    if let Some(mut ig) = this.ignore.take() {
                        if verify_appdata(frame, &mut ig, false) {
                            this.ignore = Some(ig);
                            continue;
                        }
                    }
                    if !verify_appdata(frame, &mut this.verify, true) {
                        return this.fail(cx, tls_err("shadow-tls: application data verification failed"));
                    }
                    this.ppos = start + HEADER + HMAC_SIZE;
                    this.pend = start + len;
                }
                t => {
                    return this.fail(cx, tls_err(format!("shadow-tls: unexpected TLS record type: {t}")));
                }
            }
        }
    }
}

impl AsyncWrite for VerifiedConn {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        let n = buf.len().min(4 * MAX_TLS_PLAINTEXT);
        for chunk in buf[..n].chunks(MAX_TLS_PLAINTEXT) {
            this.add.update(chunk);
            let tag = sum4(&this.add);
            this.add.update(&tag);
            let l = chunk.len() + HMAC_SIZE;
            this.out.extend_from_slice(&[23, 3, 3, (l >> 8) as u8, l as u8]);
            this.out.extend_from_slice(&tag);
            this.out.extend_from_slice(chunk);
        }
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_core::value::parse_yaml;

    #[test]
    fn reader_draining_a_record_wakes_blocked_writer() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::{Wake, Waker};

        #[derive(Default)]
        struct Signal(AtomicBool);
        impl Wake for Signal {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        // The first record (5 header + 8 prefix + 4 data) exceeds capacity by one.
        let (io, mut peer) = tokio::io::duplex(16);
        let mut stream = V2Conn::new(Box::new(io), [0; 8]);
        let mut s = Pin::new(&mut stream);
        let writer = Arc::new(Signal::default());
        let waker = Waker::from(writer.clone());
        let mut wc = Context::from_waker(&waker);
        let mut rc = Context::from_waker(Waker::noop());
        assert!(matches!(s.as_mut().poll_write(&mut wc, b"data"), Poll::Ready(Ok(4))));
        assert!(s.as_mut().poll_flush(&mut wc).is_pending());

        // A split reader also polls the blocked write, replacing the socket's waker.
        let mut buf = [0; 16];
        assert!(s.as_mut().poll_read(&mut rc, &mut ReadBuf::new(&mut buf)).is_pending());
        assert!(matches!(Pin::new(&mut peer).poll_read(&mut rc, &mut ReadBuf::new(&mut buf)), Poll::Ready(Ok(()))));
        assert!(s.as_mut().poll_read(&mut rc, &mut ReadBuf::new(&mut buf)).is_pending());
        assert!(writer.0.load(Ordering::SeqCst), "writer lost its wakeup");
        assert!(matches!(s.poll_flush(&mut wc), Poll::Ready(Ok(()))));
    }


    #[test]
    fn options() {
        let v = parse_yaml("{}").unwrap();
        assert!(ShadowTlsConfig::from_opts(&Opts::new(&v)).unwrap().is_none());
        let v = parse_yaml("password: x").unwrap();
        assert_eq!(ShadowTlsConfig::from_opts(&Opts::new(&v)).unwrap().unwrap().version, 2);
        let v = parse_yaml("password: x\nversion: 4").unwrap();
        assert_eq!(ShadowTlsConfig::from_opts(&Opts::new(&v)).unwrap_err().0, "shadow-tls: unknown protocol version: 4");
        let v = parse_yaml("password: x").unwrap();
        assert!(ShadowTlsConfig::from_plugin_opts(&Opts::new(&v)).is_err());
        let v = parse_yaml("host: a.com\npassword: x\nalpn: []").unwrap();
        let c = ShadowTlsConfig::from_plugin_opts(&Opts::new(&v)).unwrap();
        assert_eq!(c.version, 2);
        assert_eq!(c.plugin.unwrap().alpn, Some(vec![]));
    }

    #[test]
    fn session_id_tag() {
        let mut h = Hello::build(&HelloOptions::new(Fingerprint::Go, "example.com")).unwrap();
        generate_session_id(&mut h, "pw");
        let raw = h.encode();
        // server-side check (verifyClientHello)
        let hmac_index = Hello::SESSION_ID_OFFSET + 28;
        let mut m = hmac_new("pw");
        m.update(&raw[..hmac_index]);
        m.update(&[0, 0, 0, 0]);
        m.update(&raw[hmac_index + 4..]);
        assert_eq!(&raw[hmac_index..hmac_index + 4], &sum4(&m));
    }
}
