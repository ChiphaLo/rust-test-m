//! Restls client (mihomo `transport/restls`, restls-client-go v0.1.9).
//!
//! A real TLS handshake with the server's camouflage site is relayed by the
//! Restls server; both ends authenticate inside it with a key derived from
//! the password (BLAKE3 `derive_key("restls-traffic-key", password)`):
//! * TLS 1.3: the first 16 session-ID bytes are a keyed BLAKE3 over the key
//!   shares; the server XORs a MAC of its random into the first 16 bytes of
//!   its first encrypted record;
//! * TLS 1.2: the session ID carries MACs of three eagerly generated ECDHE
//!   public keys (X25519, P-256, P-384), one of which goes into the
//!   ClientKeyExchange; the server masks its Finished the same way.
//! Afterwards data travels in "Restls records" that look like application
//! data: an 8-byte MAC, a masked length and command, the data and random
//! padding, shaped by the `restls-script`. Records that fail the Restls MAC
//! (relayed post-handshake records of the camouflage site) are opened with
//! the TLS keys and dropped. A server that does not authenticate itself
//! fails the dial (restls-client-go would carry on as plain TLS to the
//! camouflage site, which cannot carry the inner protocol either).

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use proxy_core::opts::{OptError, OptResult, Opts};
use proxy_core::tls::TlsOptions;
use proxy_core::BoxStream;
use rand::{Rng, RngCore};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::rec::RecReader;
use crate::tls::client::{handshake, tls_err, ClientOptions, Hooks, RecordOpener, CT_ALERT, CT_APPDATA};
use crate::tls::spec::{EXT_KEY_SHARE, EXT_SUPPORTED_VERSIONS};
use crate::tls::tls12::{self, Aead12};
use crate::tls::{specs, CertPolicy, Fingerprint, Hello, HelloOptions};

pub const MODE: &str = "restls";
pub const DEFAULT_SCRIPT: &str = "250?100<1,350~100<1,600~100,300~200,300~100";

const HEADER: usize = 5;
const MAC_LEN: usize = 8;
const AUTH_LEN: usize = MAC_LEN + 4;
const MAX_PLAINTEXT: usize = 16384;
const LAYOUT3: [usize; 4] = [0, 11, 22, 32];

/// One `restls-script` line: target length `base + rand(range)`, and an
/// optional number of responses the server owes (`<n`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line {
    pub base: i32,
    pub range: i32,
    pub response: Option<u8>,
}

impl Line {
    fn len(&self) -> usize {
        if self.range != 0 {
            (self.base + rand::thread_rng().gen_range(0..self.range)) as usize
        } else {
            self.base as usize
        }
    }
}

fn get_integer(s: &mut &[u8]) -> Result<i32, String> {
    let mut res: i32 = 0;
    let mut i = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        res = res * 10 + (s[i] - b'0') as i32;
        i += 1;
        if res > 32768 {
            return Err("target len > 32768".into());
        }
    }
    *s = &s[i..];
    Ok(res)
}

/// `parseRecordScript`.
pub fn parse_script(script: &str) -> Result<Vec<Line>, String> {
    let cleaned = script.replace(' ', "");
    let mut lines = Vec::new();
    for raw in cleaned.split(',') {
        if raw.is_empty() {
            continue;
        }
        let q = |e: String| format!("invalid script {raw:?}: {e}");
        let mut b = raw.as_bytes();
        let target = get_integer(&mut b).map_err(q)?;
        if target > 32767 {
            return Err(format!("invalid script {raw:?}: target len > 32767"));
        }
        let mut line = Line { base: target, range: 0, response: None };
        if !b.is_empty() && (b[0] == b'~' || b[0] == b'?') {
            let t = b[0];
            b = &b[1..];
            let r = get_integer(&mut b).map_err(q)?;
            if r > 32767 {
                return Err(format!("invalid script {raw:?}: random target range > 32767"));
            }
            if r + target > 32768 {
                return Err(format!("invalid script {raw:?}: random target len > 32768"));
            }
            line.range = r;
            if t == b'?' {
                line.base = line.len() as i32;
                line.range = 0;
            }
        }
        if !b.is_empty() {
            if b[0] != b'<' {
                return Err(format!("invalid script {raw:?}: unexpected content {:?}", String::from_utf8_lossy(b)));
            }
            b = &b[1..];
            let n = get_integer(&mut b).map_err(q)?;
            if !b.is_empty() {
                return Err(format!("invalid script {raw:?}: unexpected content {:?}", String::from_utf8_lossy(b)));
            }
            if n >= 255 {
                return Err(format!(
                    "invalid script {raw:?}: too many response in restls script, expect < 255, actual {n}"
                ));
            }
            line.response = Some(n as u8);
        }
        lines.push(line);
    }
    Ok(lines)
}

#[derive(Clone, Debug)]
pub struct RestlsPlugin {
    pub host: String,
    /// skip-cert-verify / fingerprint / name-cert-verify of the plugin
    pub tls: TlsOptions,
}

#[derive(Clone, Debug)]
pub struct RestlsConfig {
    pub secret: [u8; 32],
    pub tls12: bool,
    pub script: Vec<Line>,
    /// `force-tls12` (plugin option "for test"): offer TLS 1.2 only
    pub force_tls12: bool,
    pub plugin: Option<RestlsPlugin>,
}

fn new_config(password: &str, version_hint: &str, script: &str) -> OptResult<RestlsConfig> {
    let secret = blake3::derive_key("restls-traffic-key", password.as_bytes());
    let tls12 = match version_hint.to_ascii_lowercase().as_str() {
        "tls12" => true,
        "tls13" => false,
        _ => return Err(OptError("invalid version hint: should be either tls12 or tls13".into())),
    };
    let script = parse_script(if script.is_empty() { DEFAULT_SCRIPT } else { script }).map_err(OptError)?;
    Ok(RestlsConfig { secret, tls12, script, force_tls12: false, plugin: None })
}

impl RestlsConfig {
    /// `restls-opts` (`RestlsOptions.Parse`): `None` when all three options
    /// are empty. The SNI and the fingerprint (`client-fingerprint`: chrome,
    /// firefox, safari or ios; anything else is chrome) are taken at dial time.
    pub fn from_opts(o: &Opts<'_>, _server_name: &str, _client_fingerprint: &str) -> OptResult<Option<RestlsConfig>> {
        let pw = o.string("password")?;
        let vh = o.string("version-hint")?;
        let sc = o.string("restls-script")?;
        if pw.is_empty() && vh.is_empty() && sc.is_empty() {
            return Ok(None);
        }
        new_config(&pw, &vh, &sc).map(Some)
    }

    /// Shadowsocks `plugin: restls` with `plugin-opts` (`password`, `host`,
    /// `version-hint` required; `restls-script`, `fingerprint`,
    /// `skip-cert-verify`, `name-cert-verify`, `force-tls12`).
    pub fn from_plugin_opts(o: &Opts<'_>) -> OptResult<RestlsConfig> {
        let mut missing: Vec<&str> = ["host", "password", "version-hint"].into_iter().filter(|k| !o.has(k)).collect();
        if !missing.is_empty() {
            missing.sort();
            return Err(OptError(format!("'plugin-opts' has unset fields: {}", missing.join(", "))));
        }
        let host = o.string("host")?;
        let mut c = new_config(&o.string("password")?, &o.string("version-hint")?, &o.string("restls-script")?)?;
        let tls = TlsOptions {
            server_name: host.clone(),
            skip_cert_verify: o.flag("skip-cert-verify")?,
            fingerprint: o.string("fingerprint")?,
            name_cert_verify: o.string("name-cert-verify")?,
            ..Default::default()
        };
        if !tls.fingerprint.is_empty() {
            crate::tls::verify::parse_fingerprint(&tls.fingerprint)?;
        }
        c.force_tls12 = o.flag("force-tls12")?;
        c.plugin = Some(RestlsPlugin { host, tls });
        Ok(c)
    }
}

/// restls-client-go's `clientIDMap` over its own uTLS parrots (Chrome 106 shuffle by default).
fn client_spec(name: &str) -> &'static crate::tls::spec::Spec {
    match name {
        "firefox" => &specs::FIREFOX_120,
        "safari" => &specs::SAFARI_16_0,
        "ios" => &specs::IOS_14,
        _ => &specs::CHROME_106_SHUFFLE,
    }
}

fn keyed(secret: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(secret);
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}

fn server_mask(secret: &[u8; 32], server_random: &[u8; 32]) -> [u8; 16] {
    let m = keyed(secret, &[server_random]);
    let mut o = [0u8; 16];
    o.copy_from_slice(&m[..16]);
    o
}

struct Tls13Hooks {
    secret: [u8; 32],
}

impl Hooks for Tls13Hooks {
    fn on_client_hello(&mut self, hello: &mut Hello) -> io::Result<()> {
        // MAC over the key shares (group || data)
        let mut h = blake3::Hasher::new_keyed(&self.secret);
        if let Some((_, b)) = hello.exts.iter().find(|(t, _)| *t == EXT_KEY_SHARE) {
            let mut l = &b[2.min(b.len())..];
            while l.len() >= 4 {
                let kl = u16::from_be_bytes([l[2], l[3]]) as usize;
                h.update(&l[..2]);
                h.update(&l[4..4 + kl]);
                l = &l[4 + kl..];
            }
        }
        let mac = h.finalize();
        hello.session_id[..16].copy_from_slice(&mac.as_bytes()[..16]);
        Ok(())
    }
    fn on_first_encrypted_record(&mut self, server_random: &[u8; 32], body: &mut [u8]) {
        let mask = server_mask(&self.secret, server_random);
        for (b, m) in body.iter_mut().zip(mask.iter()) {
            *b ^= m;
        }
    }
}

/// The Restls client layer (`restls.NewRestls`).
pub async fn connect(
    mut io: BoxStream,
    server_name: &str,
    _alpn: &[&str],
    tls: &TlsOptions,
    cfg: &RestlsConfig,
) -> io::Result<BoxStream> {
    let (name, topts) = match &cfg.plugin {
        Some(p) => (p.host.clone(), p.tls.clone()),
        None => (server_name.to_string(), tls.clone()),
    };
    let policy = CertPolicy::from_tls_options(&topts).map_err(io::Error::from)?;
    let spec = client_spec(&tls.client_fingerprint);
    let hello_opts = HelloOptions::new(Fingerprint::Utls(spec), &name);
    if !cfg.tls12 && !cfg.force_tls12 {
        let opts = ClientOptions { hello: hello_opts, policy, verify_name: name.clone(), client_cert: None, allow_tls12: false, ech: None };
        let mut hooks = Tls13Hooks { secret: cfg.secret };
        let t = match handshake(io, &opts, &mut hooks).await {
            Ok(t) => t,
            Err(e) if e.to_string().contains("bad record MAC") => {
                return Err(tls_err("restls: server authentication failed (not a Restls server, or a wrong password)"))
            }
            Err(e) => return Err(e),
        };
        let info = t.info.clone();
        let (io, leftover, opener) = t.into_parts();
        return Ok(Box::new(RestlsConn::new(
            io,
            leftover,
            Params {
                secret: cfg.secret,
                server_random: info.server_random,
                client_finished: Some(info.client_finished_record),
                script: cfg.script.clone(),
                gcm12: false,
                server_ctr_disabled: false,
            },
            Opener::Tls13(opener),
        )));
    }
    // TLS 1.2: eager ECDHE keys whose MACs fill the session ID
    let mut hello = Hello::build(&hello_opts)?;
    if cfg.force_tls12 {
        for (t, b) in hello.exts.iter_mut() {
            if *t == EXT_SUPPORTED_VERSIONS {
                let v: Vec<u16> = b[1..]
                    .chunks(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .filter(|&v| crate::tls::spec::is_grease(v) || v <= 0x0303)
                    .collect();
                let mut nb = vec![(v.len() * 2) as u8];
                for x in v {
                    nb.extend_from_slice(&x.to_be_bytes());
                }
                *b = nb;
            }
        }
    }
    let mut eager = crate::tls::keys::KeyShareKeys::default();
    let mut pubs = Vec::new();
    for g in [0x001d, 0x0017, 0x0018] {
        pubs.push(eager.generate_utls(g)?);
    }
    for (i, p) in pubs.iter().enumerate() {
        let mac = keyed(&cfg.secret, &[p]);
        let (a, b) = (LAYOUT3[i], LAYOUT3[i + 1]);
        hello.session_id[a..b].copy_from_slice(&mac[..b - a]);
    }
    let ch = hello.encode();
    let secret = cfg.secret;
    let session = tls12::handshake(&mut io, &ch, hello.random, &mut eager, &policy, &name, &hello.alpn, |sr| {
        Some(server_mask(&secret, sr))
    })
    .await?;
    Ok(Box::new(RestlsConn::new(
        io,
        session.leftover,
        Params {
            secret: cfg.secret,
            server_random: session.server_random,
            // a full TLS 1.2 handshake sends the client Finished first: not part of the MAC
            client_finished: None,
            script: cfg.script.clone(),
            gcm12: session.suite.gcm,
            server_ctr_disabled: session.server_ctr_disabled,
        },
        Opener::Tls12(session.read),
    )))
}

struct Params {
    secret: [u8; 32],
    server_random: [u8; 32],
    client_finished: Option<Vec<u8>>,
    script: Vec<Line>,
    gcm12: bool,
    server_ctr_disabled: bool,
}

enum Opener {
    Tls13(RecordOpener),
    Tls12(Aead12),
}

/// Restls records over the raw connection.
pub struct RestlsConn {
    io: BoxStream,
    p: Params,
    rd: RecReader,
    ppos: usize,
    pend: usize,
    to_client: u64,
    to_server: u64,
    real_ctr: u64,
    pending: bool,
    send_buf: Vec<u8>,
    out: Vec<u8>,
    out_pos: usize,
    waiters: proxy_core::wakers::Waiters,
    opener: Opener,
    eof: bool,
}

impl RestlsConn {
    fn new(io: BoxStream, leftover: Vec<u8>, p: Params, opener: Opener) -> RestlsConn {
        RestlsConn {
            io,
            p,
            rd: RecReader::new(&leftover),
            ppos: 0,
            pend: 0,
            to_client: 0,
            to_server: 0,
            real_ctr: 0,
            pending: false,
            send_buf: Vec::new(),
            out: Vec::new(),
            out_pos: 0,
            waiters: Default::default(),
            opener,
            eof: false,
        }
    }

    fn prefix(&self, to_client: bool) -> blake3::Hasher {
        let mut h = blake3::Hasher::new_keyed(&self.p.secret);
        h.update(&self.p.server_random);
        if to_client {
            h.update(b"server-to-client");
            h.update(&self.to_client.to_be_bytes());
        } else {
            h.update(b"client-to-server");
            h.update(&self.to_server.to_be_bytes());
        }
        h
    }

    /// `extractRestlsAppData`: (data offset and length within `rec`,
    /// response count) when the record authenticates.
    fn parse(&self, rec: &[u8]) -> Option<(usize, usize, Option<u8>)> {
        let mut off = HEADER;
        if self.p.gcm12 && !self.p.server_ctr_disabled {
            if rec.len() < HEADER + 8 + AUTH_LEN {
                return None;
            }
            let n = u64::from_be_bytes(rec[HEADER..HEADER + 8].try_into().unwrap());
            if n != self.to_client + 1 {
                return None;
            }
            off += 8;
        }
        if rec.len() < off + AUTH_LEN {
            return None;
        }
        let payload = &rec[off..];
        let mut h = self.prefix(true);
        h.update(&rec[..off]);
        h.update(&payload[MAC_LEN..]);
        let mac = h.finalize();
        if !crate::tls::crypto::ct_eq(&mac.as_bytes()[..MAC_LEN], &payload[..MAC_LEN]) {
            return None;
        }
        let sample = (payload.len() - AUTH_LEN).min(32);
        let mut hm = self.prefix(true);
        hm.update(&payload[AUTH_LEN..AUTH_LEN + sample]);
        let mask = hm.finalize();
        let mut lc = [0u8; 4];
        for i in 0..4 {
            lc[i] = payload[MAC_LEN + i] ^ mask.as_bytes()[i];
        }
        let len = u16::from_be_bytes([lc[0], lc[1]]) as usize;
        let response = match lc[2] {
            0 => None,
            1 => Some(lc[3]),
            _ => return None,
        };
        if len > payload.len() - AUTH_LEN {
            return None;
        }
        Some((off + AUTH_LEN, len, response))
    }

    /// `writeRestlsApplicationRecord`: encode `fresh` (or one fake response) into `out`.
    fn write_records(&mut self, fresh: &[u8], mut fake: bool) {
        if fake {
            self.pending = false;
        }
        if self.pending {
            self.send_buf.extend_from_slice(fresh);
            return;
        }
        let mut data = std::mem::take(&mut self.send_buf);
        data.extend_from_slice(fresh);
        let mut pos = 0;
        let mut rng = rand::thread_rng();
        while pos < data.len() || fake {
            let avail = data.len() - pos;
            let line = self.p.script.get(self.to_server as usize).copied();
            let mut data_len = match &line {
                Some(l) => l.len(),
                None => avail,
            };
            let mut pad = 0usize;
            if data_len == 0 {
                pad = 19 + rng.gen_range(0..100);
            }
            if avail < data_len {
                pad = data_len - avail;
                data_len = avail;
            }
            let hdr = AUTH_LEN + if self.p.gcm12 { 8 } else { 0 };
            let mut payload = data_len + pad + hdr;
            if payload > MAX_PLAINTEXT {
                payload = MAX_PLAINTEXT;
            }
            data_len = payload.saturating_sub(hdr + pad);
            let interrupt = line.and_then(|l| l.response);
            let start = self.out.len();
            self.out.extend_from_slice(&[CT_APPDATA, 3, 3, (payload >> 8) as u8, payload as u8]);
            if self.p.gcm12 {
                self.out.extend_from_slice(&(self.to_server + 1).to_be_bytes());
            }
            let off = self.out.len();
            self.out.resize(off + AUTH_LEN, 0);
            self.out.extend_from_slice(&data[pos..pos + data_len]);
            let ps = self.out.len();
            self.out.resize(ps + pad, 0);
            rng.fill_bytes(&mut self.out[ps..]);
            let body = data_len + pad;
            let mut hm = self.prefix(false);
            hm.update(&self.out[off + AUTH_LEN..off + AUTH_LEN + body.min(32)]);
            let mask = hm.finalize();
            let mut lc = [0u8; 4];
            lc[..2].copy_from_slice(&(data_len as u16).to_be_bytes());
            if let Some(n) = interrupt {
                lc[2] = 1;
                lc[3] = n;
            }
            for i in 0..4 {
                self.out[off + MAC_LEN + i] = lc[i] ^ mask.as_bytes()[i];
            }
            let mut ha = self.prefix(false);
            if let Some(cf) = self.p.client_finished.take() {
                ha.update(&cf);
            }
            ha.update(&self.out[start..off]);
            ha.update(&self.out[off + MAC_LEN..]);
            let mac = ha.finalize();
            self.out[off..off + MAC_LEN].copy_from_slice(&mac.as_bytes()[..MAC_LEN]);
            self.to_server += 1;
            pos += data_len;
            if interrupt.is_some() && !fake {
                self.pending = true;
                break;
            }
            fake = false;
        }
        self.send_buf = data.split_off(pos);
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

impl AsyncRead for RestlsConn {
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
            let Some((start, len)) = ready!(this.rd.poll_record(&mut this.io, cx))? else {
                this.eof = true;
                return Poll::Ready(Ok(()));
            };
            let typ = this.rd.buf()[start];
            if typ == CT_ALERT {
                this.eof = true;
                return Poll::Ready(Err(tls_err("remote error: tls: bad record MAC")));
            }
            if typ == CT_APPDATA {
                if let Some((doff, dlen, response)) = this.parse(&this.rd.buf()[start..start + len]) {
                    if this.pending {
                        this.pending = false;
                        this.write_records(&[], false);
                    }
                    this.to_client += 1;
                    for _ in 0..response.unwrap_or(0) {
                        this.write_records(&[], true);
                    }
                    if this.out_pos < this.out.len() {
                        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
                            return Poll::Ready(Err(e));
                        }
                    }
                    this.ppos = start + doff;
                    this.pend = start + doff + dlen;
                    continue;
                }
            }
            // a record of the camouflage site: open it with the TLS keys and drop it
            let gcm_ctr = this.p.gcm12 && !this.p.server_ctr_disabled && len >= HEADER + 8;
            if gcm_ctr {
                this.real_ctr += 1;
                let c = this.real_ctr.to_be_bytes();
                this.rd.buf_mut()[start + HEADER..start + HEADER + 8].copy_from_slice(&c);
            }
            let rec = &mut this.rd.buf_mut()[start..start + len];
            let (typ, body) = match &mut this.opener {
                Opener::Tls13(o) => o.open(rec)?,
                Opener::Tls12(a) => (rec[0], a.open(rec).ok_or_else(|| tls_err("tls: bad record MAC"))?),
            };
            this.to_client += 1;
            if typ == CT_ALERT {
                this.eof = true;
                if body.get(1) == Some(&0) {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(tls_err(format!(
                    "remote error: tls: {}",
                    crate::tls::client::alert_text(body.get(1).copied().unwrap_or(0))
                ))));
            }
        }
    }
}

impl AsyncWrite for RestlsConn {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(4 * MAX_PLAINTEXT);
        this.write_records(&buf[..n], false);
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
    fn script_parsing() {
        let l = parse_script(DEFAULT_SCRIPT).unwrap();
        assert_eq!(l.len(), 5);
        assert!(l[0].base >= 250 && l[0].base < 350 && l[0].range == 0 && l[0].response == Some(1));
        assert_eq!(l[1], Line { base: 350, range: 100, response: Some(1) });
        assert_eq!(l[2], Line { base: 600, range: 100, response: None });
        assert!(parse_script("40000").is_err());
        assert!(parse_script("100x").unwrap_err().contains("unexpected content"));
        assert!(parse_script("100<255").unwrap_err().contains("too many response"));
        assert_eq!(parse_script(" , 10 ,").unwrap(), vec![Line { base: 10, range: 0, response: None }]);
    }

    #[test]
    fn options() {
        let v = parse_yaml("{}").unwrap();
        assert!(RestlsConfig::from_opts(&Opts::new(&v), "", "").unwrap().is_none());
        let v = parse_yaml("password: x\nversion-hint: tls14").unwrap();
        assert_eq!(
            RestlsConfig::from_opts(&Opts::new(&v), "", "").unwrap_err().0,
            "invalid version hint: should be either tls12 or tls13"
        );
        let v = parse_yaml("password: x\nversion-hint: TLS12").unwrap();
        assert!(RestlsConfig::from_opts(&Opts::new(&v), "", "").unwrap().unwrap().tls12);
        let v = parse_yaml("password: x\nhost: a").unwrap();
        assert!(RestlsConfig::from_plugin_opts(&Opts::new(&v)).unwrap_err().0.contains("version-hint"));
    }
}
