//! VLESS with XTLS Vision (`xtls-rprx-vision`, mihomo `transport/vless`
//! and `transport/vless/vision`, same logic as Xray-core's proxy.go).
//!
//! The outer connection is TLS 1.3 (plain TLS or REALITY) from this crate's
//! TLS client. Until the inner traffic is identified, every write is a
//! Vision frame (`[uuid] cmd len16 padlen16 data padding`) and every read is
//! parsed from them. When the inner traffic is TLS 1.3 with a usable suite,
//! both sides switch to "direct": the inner TLS records are copied to and
//! from the TCP socket without the outer TLS layer.
//!
//! UDP (`dial_vless_udp`): mihomo wraps the UDP stream in Vision too; the
//! datagrams use XUDP (sing-vmess `XUDPConn`, the default packet encoding),
//! `packetaddr`, or plain length-prefixed VLESS UDP.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use async_trait::async_trait;
use proxy_core::opts::{OptError, OptResult};
use proxy_core::tls::TlsOptions;
use proxy_core::{Address, BoxDatagram, BoxStream, Datagram};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex;

use crate::tls::client::{handshake, tls_err, ClientOptions, NoHooks, TlsStream};
use crate::tls::{get_fingerprint, CertPolicy, ClientCert, Fingerprint, HelloOptions};
use crate::Security;

pub const XRV: &str = "xtls-rprx-vision";

const CMD_CONTINUE: u8 = 0;
const CMD_END: u8 = 1;
const CMD_DIRECT: u8 = 2;
const PADDING_HEADER_LEN: usize = 16 + 1 + 2 + 2;
const XRAY_BUF_SIZE: usize = 8192;

const TLS13_SUPPORTED_VERSIONS: &[u8] = &[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
const TLS_CLIENT_HANDSHAKE_START: &[u8] = &[0x16, 0x03];
const TLS_SERVER_HANDSHAKE_START: &[u8] = &[0x16, 0x03, 0x03];
const TLS_APPLICATION_DATA_START: &[u8] = &[0x17, 0x03, 0x03];

/// `NewVless` flow check: flows of 16+ characters are cut to 16 and must
/// be `xtls-rprx-vision` (so `xtls-rprx-vision-udp443` behaves the same on
/// the client). Shorter flows mean no flow.
pub fn check_flow(flow: &str) -> OptResult<Option<&'static str>> {
    if flow.len() >= 16 {
        if &flow.as_bytes()[..16] != XRV.as_bytes() {
            return Err(OptError(format!("unsupported xtls flow type: {}", String::from_utf8_lossy(&flow.as_bytes()[..16]))));
        }
        return Ok(Some(XRV));
    }
    Ok(None)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}
fn rfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).rposition(|w| w == needle)
}

/// Traffic classification shared by both directions (`FilterTLS`).
#[derive(Debug)]
struct Filter {
    packets_to_filter: i32,
    is_tls: bool,
    is_tls12_or_above: bool,
    enable_xtls: bool,
    cipher: u16,
    remaining_server_hello: i32,
}

impl Filter {
    fn new() -> Filter {
        Filter {
            packets_to_filter: 8,
            is_tls: false,
            is_tls12_or_above: false,
            enable_xtls: false,
            cipher: 0,
            remaining_server_hello: 0,
        }
    }

    fn filter(&mut self, b: &[u8]) {
        if self.packets_to_filter <= 0 {
            return;
        }
        let len = b.len();
        self.packets_to_filter -= 1;
        let mut index: isize = -1;
        if let Some(i) = find(b, TLS_SERVER_HANDSHAKE_START) {
            index = i as isize;
            if len > i + 5 && b[0] == 22 && b[1] == 3 && b[2] == 3 {
                self.is_tls = true;
                if b[5] == 2 {
                    self.remaining_server_hello = u16::from_be_bytes([b[i + 3], b[i + 4]]) as i32 + 5;
                    self.is_tls12_or_above = true;
                    if len - i >= 79 && self.remaining_server_hello >= 79 {
                        let sid_len = b[i + 43] as usize;
                        let off = i + 43 + sid_len + 1;
                        if off + 2 <= len {
                            self.cipher = u16::from_be_bytes([b[off], b[off + 1]]);
                        }
                    }
                }
            }
        } else if let Some(i) = find(b, TLS_CLIENT_HANDSHAKE_START) {
            index = i as isize;
            if len > i + 5 && b[i + 5] == 1 {
                self.is_tls = true;
            }
        }
        if self.remaining_server_hello > 0 {
            let mut end = self.remaining_server_hello as usize;
            let i = if index < 0 { 0 } else { index as usize };
            if i + end > len {
                end = len;
                self.remaining_server_hello -= (end - i) as i32;
            } else {
                self.remaining_server_hello -= end as i32;
                end += i;
            }
            if i <= end && find(&b[i..end], TLS13_SUPPORTED_VERSIONS).is_some() {
                // TLS 1.3: direct mode unless the suite is unknown or CCM_8
                if matches!(self.cipher, 0x1301 | 0x1302 | 0x1303 | 0x1304) {
                    self.enable_xtls = true;
                }
                self.packets_to_filter = 0;
                return;
            } else if self.remaining_server_hello <= 0 {
                self.packets_to_filter = 0;
            }
        }
    }
}

/// `ApplyPadding`: append one Vision frame for `data` to `out`.
fn apply_padding(out: &mut Vec<u8>, data: &[u8], cmd: u8, uuid: &mut Option<[u8; 16]>, padding_tls: bool) {
    let content_len = data.len();
    let mut rng = rand::thread_rng();
    let padding_len = if content_len < 900 {
        if padding_tls {
            rng.gen_range(0..500) + 900 - content_len
        } else {
            rng.gen_range(0..256)
        }
    } else {
        0
    };
    if let Some(u) = uuid.take() {
        out.extend_from_slice(&u);
    }
    out.push(cmd);
    out.extend_from_slice(&(content_len as u16).to_be_bytes());
    out.extend_from_slice(&(padding_len as u16).to_be_bytes());
    out.extend_from_slice(data);
    let start = out.len();
    out.resize(start + padding_len, 0);
    rng.fill(&mut out[start..]);
}

/// `ReshapeBuffer`: split long buffers so each frame stays under Xray's buffer size.
fn reshape(mut data: &[u8]) -> Vec<&[u8]> {
    const LIMIT: usize = XRAY_BUF_SIZE - PADDING_HEADER_LEN;
    let mut out = Vec::new();
    if data.len() < LIMIT {
        out.push(data);
        return out;
    }
    while data.len() >= LIMIT {
        let mut cut = rfind(data, TLS_APPLICATION_DATA_START).unwrap_or(0);
        if cut < 21 || cut > LIMIT {
            cut = XRAY_BUF_SIZE / 2;
        }
        out.push(&data[..cut]);
        data = &data[cut..];
    }
    out.push(data);
    out
}

/// VLESS destination as carried in the request.
#[derive(Clone, Debug)]
pub enum VlessTarget {
    Tcp(Address),
    Udp(Address),
    /// XUDP (command Mux, no address)
    Mux,
}

/// The VLESS request header (`Conn.sendRequest` without the payload).
pub fn request_header(uuid: &[u8; 16], flow: Option<&str>, target: &VlessTarget) -> Vec<u8> {
    let mut b = Vec::with_capacity(64);
    b.push(0);
    b.extend_from_slice(uuid);
    match flow {
        Some(f) => {
            let mut addons = vec![0x0a];
            addons.push(f.len() as u8);
            addons.extend_from_slice(f.as_bytes());
            b.push(addons.len() as u8);
            b.extend_from_slice(&addons);
        }
        None => b.push(0),
    }
    let (cmd, addr) = match target {
        VlessTarget::Tcp(a) => (1u8, Some(a)),
        VlessTarget::Udp(a) => (2u8, Some(a)),
        VlessTarget::Mux => (3u8, None),
    };
    b.push(cmd);
    if let Some(a) = addr {
        b.extend_from_slice(&a.port().to_be_bytes());
        match a {
            Address::Ip(std::net::SocketAddr::V4(v4)) => {
                b.push(1);
                b.extend_from_slice(&v4.ip().octets());
            }
            Address::Ip(std::net::SocketAddr::V6(v6)) => {
                b.push(3);
                b.extend_from_slice(&v6.ip().octets());
            }
            Address::Domain(d, _) => {
                let d = &d.as_bytes()[..d.len().min(255)];
                b.push(2);
                b.push(d.len() as u8);
                b.extend_from_slice(d);
            }
        }
    }
    b
}

enum ReadState {
    /// reading the 2-byte VLESS response header (then `skip` addon bytes)
    Response { have: usize, hdr: [u8; 2], skip: usize },
    /// Vision framing
    Frames,
    /// plain pass-through (after End or Direct, or without Vision)
    Plain,
}

/// The connection Vision pads over and, in direct mode, bypasses: the outer
/// TLS, or VLESS encryption's CommonConn (mihomo `vision.NewConn` accepts
/// either).
pub trait DirectIo: AsyncRead + AsyncWrite + Unpin + Send {
    /// Later reads return the decrypted bytes already buffered, then the raw
    /// connection.
    fn set_read_direct(&mut self);
    /// Later writes go to the raw connection.
    fn set_write_direct(&mut self);
}

impl DirectIo for TlsStream<BoxStream> {
    fn set_read_direct(&mut self) {
        TlsStream::set_read_direct(self)
    }
    fn set_write_direct(&mut self) {
        TlsStream::set_write_direct(self)
    }
}

/// A VLESS stream over this crate's TLS, with or without Vision.
pub struct VlessStream {
    inner: Box<dyn DirectIo>,
    uuid: [u8; 16],
    vision: bool,
    filter: Filter,
    // write side
    request: Option<Vec<u8>>,
    write_filter: bool,
    write_uuid: Option<[u8; 16]>,
    out_tls: Vec<u8>,
    out_tls_pos: usize,
    waiters: proxy_core::wakers::Waiters,
    switch_direct_after_tls: bool,
    out_raw: Vec<u8>,
    out_raw_pos: usize,
    // read side
    rstate: ReadState,
    read_filter_uuid: bool,
    last_cmd: u8,
    remaining_content: usize,
    remaining_padding: usize,
    fhdr: [u8; PADDING_HEADER_LEN],
    fhdr_have: usize,
    direct_read: bool,
    direct_write: bool,
}

impl VlessStream {
    pub fn new(inner: impl DirectIo + 'static, uuid: [u8; 16], vision: bool, target: &VlessTarget) -> VlessStream {
        let header = request_header(&uuid, if vision { Some(XRV) } else { None }, target);
        VlessStream {
            inner: Box::new(inner),
            uuid,
            vision,
            filter: Filter::new(),
            request: Some(header),
            write_filter: vision,
            write_uuid: Some(uuid),
            out_tls: Vec::new(),
            out_tls_pos: 0,
            waiters: Default::default(),
            switch_direct_after_tls: false,
            out_raw: Vec::new(),
            out_raw_pos: 0,
            rstate: ReadState::Response { have: 0, hdr: [0; 2], skip: 0 },
            read_filter_uuid: true,
            last_cmd: CMD_CONTINUE,
            remaining_content: 0,
            remaining_padding: 0,
            fhdr: [0; PADDING_HEADER_LEN],
            fhdr_have: 0,
            direct_read: false,
            direct_write: false,
        }
    }

    /// Reads bypass the outer TLS (Vision direct mode).
    pub fn is_direct_read(&self) -> bool {
        self.direct_read
    }
    /// Writes bypass the outer TLS (Vision direct mode).
    pub fn is_direct_write(&self) -> bool {
        self.direct_write
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = self.poll_drain_inner(cx);
        self.waiters.track(cx, result)
    }

    fn poll_drain_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_tls_pos < self.out_tls.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.out_tls[self.out_tls_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_tls_pos += n;
        }
        if !self.out_tls.is_empty() {
            self.out_tls.clear();
            self.out_tls_pos = 0;
        }
        if self.switch_direct_after_tls {
            // the frame with the Direct command must leave through TLS first
            ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
            self.switch_direct_after_tls = false;
            self.inner.set_write_direct();
            self.direct_write = true;
        }
        while self.out_raw_pos < self.out_raw.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.out_raw[self.out_raw_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_raw_pos += n;
        }
        if !self.out_raw.is_empty() {
            self.out_raw.clear();
            self.out_raw_pos = 0;
        }
        Poll::Ready(Ok(()))
    }

    /// Vision `WriteBuffer` while filtering: build frames into the queues.
    fn queue_vision(&mut self, data: &[u8]) {
        self.filter.filter(data);
        let mut frames = self.request.take().unwrap_or_default();
        let mut raw_tail: Option<usize> = None;
        let mut apply = true;
        let pieces = reshape(data);
        let mut offset = 0;
        for piece in pieces.iter() {
            if !apply {
                raw_tail.get_or_insert(offset);
                offset += piece.len();
                continue;
            }
            let mut cmd = CMD_CONTINUE;
            if self.filter.is_tls && piece.len() > 6 && piece.starts_with(TLS_APPLICATION_DATA_START) {
                cmd = CMD_END;
                if self.filter.enable_xtls {
                    cmd = CMD_DIRECT;
                }
                self.write_filter = false;
                apply = false;
            } else if !self.filter.is_tls12_or_above && self.filter.packets_to_filter <= 1 {
                cmd = CMD_END;
                self.write_filter = false;
                apply = false;
            }
            apply_padding(&mut frames, piece, cmd, &mut self.write_uuid, self.filter.is_tls);
            if cmd == CMD_DIRECT {
                self.switch_direct_after_tls = true;
            }
            offset += piece.len();
        }
        self.out_tls = frames;
        self.out_tls_pos = 0;
        if let Some(t) = raw_tail {
            // after End the rest goes through TLS unpadded; after Direct, raw
            if self.switch_direct_after_tls {
                self.out_raw = data[t..].to_vec();
            } else {
                self.out_tls.extend_from_slice(&data[t..]);
            }
            self.out_raw_pos = 0;
        }
    }
}

impl AsyncWrite for VlessStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_filter {
            let n = buf.len().min(64 * 1024);
            this.queue_vision(&buf[..n]);
            if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(n));
        }
        if let Some(mut h) = this.request.take() {
            // VLESS without Vision: header coalesced with the first payload
            let n = buf.len().min(64 * 1024);
            h.extend_from_slice(&buf[..n]);
            this.out_tls = h;
            this.out_tls_pos = 0;
            if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(n));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if !self.write_filter && self.request.is_none() && self.out_tls.is_empty() && self.out_raw.is_empty() && !self.switch_direct_after_tls {
            return Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        }
        let first = bufs.iter().find(|b| !b.is_empty()).map(|b| &**b).unwrap_or(&[]);
        self.poll_write(cx, first)
    }

    fn is_write_vectored(&self) -> bool {
        true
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

impl AsyncRead for VlessStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // queued frames keep moving while the caller waits for the reply
        if !this.out_tls.is_empty() || !this.out_raw.is_empty() || this.switch_direct_after_tls {
            if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
                return Poll::Ready(Err(e));
            }
        }
        loop {
            match &mut this.rstate {
                ReadState::Response { have, hdr, skip } => {
                    if *have < 2 {
                        let mut rb = ReadBuf::new(&mut hdr[*have..]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF")));
                        }
                        *have += n;
                        if *have == 2 {
                            if hdr[0] != 0 {
                                return Poll::Ready(Err(tls_err("unexpected response version")));
                            }
                            *skip = hdr[1] as usize;
                        }
                        continue;
                    }
                    if *skip > 0 {
                        let mut tmp = [0u8; 255];
                        let want = *skip;
                        let mut rb = ReadBuf::new(&mut tmp[..want]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF")));
                        }
                        *skip -= n;
                        continue;
                    }
                    this.rstate = if this.vision { ReadState::Frames } else { ReadState::Plain };
                }
                ReadState::Plain => return Pin::new(&mut this.inner).poll_read(cx, buf),
                ReadState::Frames => {
                    if this.remaining_content > 0 {
                        let want = this.remaining_content.min(buf.remaining());
                        let before = buf.filled().len();
                        let n = {
                            let dst = buf.initialize_unfilled_to(want);
                            let mut sub = ReadBuf::new(dst);
                            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut sub))?;
                            sub.filled().len()
                        };
                        buf.advance(n);
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF")));
                        }
                        this.remaining_content -= n;
                        let filled = &buf.filled()[before..];
                        this.filter.filter(filled);
                        return Poll::Ready(Ok(()));
                    }
                    if this.remaining_padding > 0 {
                        let mut tmp = [0u8; 2048];
                        let want = this.remaining_padding.min(tmp.len());
                        let mut rb = ReadBuf::new(&mut tmp[..want]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF")));
                        }
                        this.remaining_padding -= n;
                        continue;
                    }
                    match this.last_cmd {
                        CMD_CONTINUE => {
                            let need = if this.read_filter_uuid { PADDING_HEADER_LEN } else { PADDING_HEADER_LEN - 16 };
                            if this.fhdr_have < need {
                                let mut rb = ReadBuf::new(&mut this.fhdr[this.fhdr_have..need]);
                                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF")));
                                }
                                this.fhdr_have += n;
                                continue;
                            }
                            let mut h = &this.fhdr[..need];
                            if this.read_filter_uuid {
                                this.read_filter_uuid = false;
                                if h[..16] != this.uuid {
                                    return Poll::Ready(Err(tls_err(format!(
                                        "XTLS Vision server responded unknown UUID: {}",
                                        hex::encode(&h[..16])
                                    ))));
                                }
                                h = &h[16..];
                            }
                            this.last_cmd = h[0];
                            this.remaining_content = u16::from_be_bytes([h[1], h[2]]) as usize;
                            this.remaining_padding = u16::from_be_bytes([h[3], h[4]]) as usize;
                            this.fhdr_have = 0;
                        }
                        CMD_END => {
                            this.rstate = ReadState::Plain;
                        }
                        CMD_DIRECT => {
                            this.inner.set_read_direct();
                            this.direct_read = true;
                            this.rstate = ReadState::Plain;
                        }
                        c => return Poll::Ready(Err(tls_err(format!("XTLS Vision read unknown command: {c}")))),
                    }
                }
            }
        }
    }
}

/// The outer TLS 1.3 connection for VLESS (`streamTLSConn` with
/// `tls: true`): REALITY, or TLS with an optional uTLS fingerprint.
pub async fn outer_tls(
    io: BoxStream,
    server_name: &str,
    alpn: &[&str],
    tls: &TlsOptions,
    security: &Security,
) -> io::Result<TlsStream<BoxStream>> {
    let fp = get_fingerprint(&tls.client_fingerprint);
    match security {
        Security::Reality(cfg) => crate::reality::connect_stream(io, server_name, fp, cfg).await,
        Security::None => {
            let policy = CertPolicy::from_tls_options(tls).map_err(io::Error::from)?;
            let client_cert = ClientCert::from_tls_options(tls).map_err(io::Error::from)?.map(Arc::new);
            let mut hello = HelloOptions::new(fp.unwrap_or(Fingerprint::Go), server_name);
            hello.alpn = alpn.iter().map(|s| s.to_string()).collect();
            // `ech-opts` (ech.Config.ClientHandle/ClientHandleUTLS): the list
            // for this server name, TLS 1.3 only.
            let ech = match &tls.ech {
                Some(e) => {
                    let list = e.config_list_for_dial(server_name).await?;
                    hello.tls13_only = true;
                    Some(crate::tls::ech::pick(&list)?)
                }
                None => None,
            };
            let allow_tls12 = ech.is_none();
            let opts = ClientOptions { hello, policy, verify_name: server_name.to_string(), client_cert, allow_tls12, ech };
            let t = handshake(io, &opts, &mut NoHooks).await?;
            if t.version() != 0x0304 {
                return Err(tls_err("XTLS Vision based on TLS 1.3 outer connection"));
            }
            Ok(t)
        }
        _ => Err(tls_err(r#"failed to use vision, maybe "tls" is not enable and "encryption" is empty"#)),
    }
}

/// Dial VLESS over a raw TCP connection to the server: outer TLS (plain TLS
/// 1.3 or REALITY), the request with the flow addon (sent with the first
/// write, as mihomo does), Vision padding and direct copy. `flow` is the
/// node's `flow` (checked with [`check_flow`]); empty means plain VLESS
/// over this TLS. `udp` selects command UDP for `dst` (plain VLESS UDP
/// framing is then up to the caller); for datagrams use [`dial_vless_udp`].
#[allow(clippy::too_many_arguments)]
pub async fn dial_vless(
    io: BoxStream,
    server_name: &str,
    alpn: &[&str],
    tls: &TlsOptions,
    security: &Security,
    uuid: [u8; 16],
    flow: &str,
    dst: &Address,
    udp: bool,
) -> io::Result<BoxStream> {
    Ok(Box::new(dial_vless_stream(io, server_name, alpn, tls, security, uuid, flow, dst, udp).await?))
}

/// [`dial_vless`] with the concrete stream type (exposes the Vision state).
#[allow(clippy::too_many_arguments)]
pub async fn dial_vless_stream(
    io: BoxStream,
    server_name: &str,
    alpn: &[&str],
    tls: &TlsOptions,
    security: &Security,
    uuid: [u8; 16],
    flow: &str,
    dst: &Address,
    udp: bool,
) -> io::Result<VlessStream> {
    let vision = check_flow(flow).map_err(io::Error::from)?.is_some();
    let t = outer_tls(io, server_name, alpn, tls, security).await?;
    let target = if udp { VlessTarget::Udp(dst.clone()) } else { VlessTarget::Tcp(dst.clone()) };
    Ok(VlessStream::new(t, uuid, vision, &target))
}

/// UDP packet encoding (`packet-encoding` / `xudp` / `packet-addr`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketEncoding {
    /// plain VLESS UDP: u16 length + payload, one destination
    None,
    /// v2fly packetaddr over `sp.packet-addr.v2fly.arpa:443`
    PacketAddr,
    /// XUDP (mihomo's default)
    Xudp,
}

impl PacketEncoding {
    /// mihomo `NewVless`: `packet-encoding: packetaddr|packet` → PacketAddr,
    /// otherwise XUDP unless `packet-addr: true`; `xudp` wins over `packet-addr`.
    pub fn from_options(packet_encoding: &str, packet_addr: bool, xudp: bool) -> PacketEncoding {
        let (mut pa, mut xu) = (packet_addr, xudp);
        match packet_encoding {
            "packetaddr" | "packet" => {
                pa = true;
                xu = false;
            }
            _ => {
                if !pa {
                    xu = true;
                }
            }
        }
        if xu {
            pa = false;
        }
        if xu {
            PacketEncoding::Xudp
        } else if pa {
            PacketEncoding::PacketAddr
        } else {
            PacketEncoding::None
        }
    }
}

const PACKET_ADDR_MAGIC: &str = "sp.packet-addr.v2fly.arpa";

/// Dial a VLESS UDP association (with Vision when `flow` says so) — mihomo
/// `ListenPacketContext`. `dst` is the first destination; for
/// `PacketEncoding::None` it is the only one and should be an IP (mihomo
/// resolves it first and sends only the IP).
#[allow(clippy::too_many_arguments)]
pub async fn dial_vless_udp(
    io: BoxStream,
    server_name: &str,
    alpn: &[&str],
    tls: &TlsOptions,
    security: &Security,
    uuid: [u8; 16],
    flow: &str,
    dst: &Address,
    encoding: PacketEncoding,
) -> io::Result<BoxDatagram> {
    let vision = check_flow(flow).map_err(io::Error::from)?.is_some();
    let t = outer_tls(io, server_name, alpn, tls, security).await?;
    let target = match encoding {
        PacketEncoding::Xudp => VlessTarget::Mux,
        PacketEncoding::PacketAddr => VlessTarget::Udp(Address::Domain(PACKET_ADDR_MAGIC.into(), 443)),
        PacketEncoding::None => VlessTarget::Udp(dst.clone()),
    };
    let s: BoxStream = Box::new(VlessStream::new(t, uuid, vision, &target));
    Ok(Box::new(VlessPacketConn::new(s, encoding, dst.clone())))
}

/// The VLESS target for a UDP association in `encoding`.
pub fn udp_target(encoding: PacketEncoding, dst: &Address) -> VlessTarget {
    match encoding {
        PacketEncoding::Xudp => VlessTarget::Mux,
        PacketEncoding::PacketAddr => VlessTarget::Udp(Address::Domain(PACKET_ADDR_MAGIC.into(), 443)),
        PacketEncoding::None => VlessTarget::Udp(dst.clone()),
    }
}

/// VLESS UDP over a stream, in one of the three encodings.
pub struct VlessPacketConn {
    r: Mutex<tokio::io::ReadHalf<BoxStream>>,
    w: Mutex<(tokio::io::WriteHalf<BoxStream>, bool)>,
    encoding: PacketEncoding,
    dst: Address,
}

impl VlessPacketConn {
    pub fn new(s: BoxStream, encoding: PacketEncoding, dst: Address) -> VlessPacketConn {
        let (r, w) = tokio::io::split(s);
        VlessPacketConn { r: Mutex::new(r), w: Mutex::new((w, false)), encoding, dst }
    }
}

/// sing `M.SocksaddrSerializer` with vmess families (port first: XUDP) or
/// packetaddr families (address first, no FQDN).
fn put_vmess_addr(b: &mut Vec<u8>, a: &Address) {
    b.extend_from_slice(&a.port().to_be_bytes());
    match a {
        Address::Ip(std::net::SocketAddr::V4(v4)) => {
            b.push(1);
            b.extend_from_slice(&v4.ip().octets());
        }
        Address::Ip(std::net::SocketAddr::V6(v6)) => {
            b.push(3);
            b.extend_from_slice(&v6.ip().octets());
        }
        Address::Domain(d, _) => {
            b.push(2);
            b.push(d.len() as u8);
            b.extend_from_slice(d.as_bytes());
        }
    }
}

fn read_vmess_addr(b: &[u8]) -> io::Result<(Address, usize)> {
    let bad = || tls_err("xudp: bad address");
    if b.len() < 3 {
        return Err(bad());
    }
    let port = u16::from_be_bytes([b[0], b[1]]);
    match b[2] {
        1 if b.len() >= 7 => {
            let ip = std::net::Ipv4Addr::new(b[3], b[4], b[5], b[6]);
            Ok((Address::Ip((ip, port).into()), 7))
        }
        3 if b.len() >= 19 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[3..19]);
            Ok((Address::Ip((std::net::Ipv6Addr::from(o), port).into()), 19))
        }
        2 if b.len() >= 4 && b.len() >= 4 + b[3] as usize => {
            let l = b[3] as usize;
            let d = String::from_utf8_lossy(&b[4..4 + l]).into_owned();
            Ok((Address::Domain(d, port).normalize(), 4 + l))
        }
        _ => Err(bad()),
    }
}

trait Normalize {
    fn normalize(self) -> Address;
}
impl Normalize for Address {
    /// sing `Socksaddr.Unwrap`: a domain that is an IP literal becomes an IP.
    fn normalize(self) -> Address {
        match self {
            Address::Domain(d, p) => Address::from_host_port(&d, p),
            a => a,
        }
    }
}

fn put_packetaddr(b: &mut Vec<u8>, a: &Address) -> io::Result<()> {
    match a {
        Address::Ip(std::net::SocketAddr::V4(v4)) => {
            b.push(1);
            b.extend_from_slice(&v4.ip().octets());
            b.extend_from_slice(&v4.port().to_be_bytes());
        }
        Address::Ip(std::net::SocketAddr::V6(v6)) => {
            b.push(2);
            b.extend_from_slice(&v6.ip().octets());
            b.extend_from_slice(&v6.port().to_be_bytes());
        }
        Address::Domain(d, _) => {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("packetaddr: fqdn unsupported: {d}")))
        }
    }
    Ok(())
}

#[async_trait]
impl Datagram for VlessPacketConn {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        let mut g = self.w.lock().await;
        let (w, started) = &mut *g;
        let mut frame = Vec::with_capacity(buf.len() + 64);
        match self.encoding {
            PacketEncoding::None => {
                frame.extend_from_slice(&(buf.len() as u16).to_be_bytes());
                frame.extend_from_slice(buf);
            }
            PacketEncoding::PacketAddr => {
                let mut p = Vec::with_capacity(buf.len() + 19);
                put_packetaddr(&mut p, dst)?;
                p.extend_from_slice(buf);
                frame.extend_from_slice(&(p.len() as u16).to_be_bytes());
                frame.extend_from_slice(&p);
            }
            PacketEncoding::Xudp => {
                let mut a = Vec::with_capacity(32);
                put_vmess_addr(&mut a, dst);
                frame.extend_from_slice(&((5 + a.len()) as u16).to_be_bytes());
                frame.extend_from_slice(&[0, 0]);
                frame.push(if *started { 2 } else { 1 }); // keep / new
                frame.push(1); // option data
                frame.push(2); // network UDP
                frame.extend_from_slice(&a);
                frame.extend_from_slice(&(buf.len() as u16).to_be_bytes());
                frame.extend_from_slice(buf);
            }
        }
        *started = true;
        w.write_all(&frame).await?;
        w.flush().await?;
        Ok(buf.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut r = self.r.lock().await;
        match self.encoding {
            PacketEncoding::None | PacketEncoding::PacketAddr => {
                let len = r.read_u16().await? as usize;
                let mut p = vec![0u8; len];
                r.read_exact(&mut p).await?;
                if self.encoding == PacketEncoding::None {
                    if buf.len() < len {
                        return Err(io::Error::new(io::ErrorKind::InvalidInput, "short buffer"));
                    }
                    buf[..len].copy_from_slice(&p);
                    return Ok((len, self.dst.clone()));
                }
                let (addr, off) = match p.first() {
                    Some(1) if p.len() >= 7 => {
                        (Address::Ip((std::net::Ipv4Addr::new(p[1], p[2], p[3], p[4]), u16::from_be_bytes([p[5], p[6]])).into()), 7)
                    }
                    Some(2) if p.len() >= 19 => {
                        let mut o = [0u8; 16];
                        o.copy_from_slice(&p[1..17]);
                        (Address::Ip((std::net::Ipv6Addr::from(o), u16::from_be_bytes([p[17], p[18]])).into()), 19)
                    }
                    _ => return Err(tls_err("packetaddr: bad address")),
                };
                let n = (p.len() - off).min(buf.len());
                buf[..n].copy_from_slice(&p[off..off + n]);
                Ok((n, addr))
            }
            PacketEncoding::Xudp => loop {
                let mut h = [0u8; 6];
                r.read_exact(&mut h).await?;
                let len = u16::from_be_bytes([h[0], h[1]]) as usize;
                let status = h[4];
                let option = h[5];
                let mut dest = self.dst.clone();
                match status {
                    1 => return Err(tls_err("unexpected frame new")),
                    2 => {
                        if len > 4 {
                            let mut a = vec![0u8; len - 4];
                            r.read_exact(&mut a).await?;
                            // network byte, then the address
                            let (ad, _) = read_vmess_addr(&a[1..])?;
                            dest = ad;
                        }
                    }
                    3 => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF")),
                    4 => {
                        if len > 4 {
                            let mut a = vec![0u8; len - 4];
                            r.read_exact(&mut a).await?;
                        }
                    }
                    s => return Err(tls_err(format!("unexpected frame: {s}"))),
                }
                if option & 2 == 2 {
                    return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "remote closed"));
                }
                if option & 1 != 1 {
                    continue;
                }
                let dl = r.read_u16().await? as usize;
                let mut p = vec![0u8; dl];
                r.read_exact(&mut p).await?;
                if status == 4 {
                    continue;
                }
                let n = dl.min(buf.len());
                buf[..n].copy_from_slice(&p[..n]);
                return Ok((n, dest));
            },
        }
    }

    async fn close(&self) -> io::Result<()> {
        let mut g = self.w.lock().await;
        let _ = g.0.shutdown().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_check() {
        assert_eq!(check_flow("").unwrap(), None);
        assert_eq!(check_flow("xtls-rprx-vision").unwrap(), Some(XRV));
        assert_eq!(check_flow("xtls-rprx-vision-udp443").unwrap(), Some(XRV));
        assert!(check_flow("xtls-rprx-direct-x").is_err());
        assert_eq!(check_flow("xtls-rprx-direct").unwrap_err().0, "unsupported xtls flow type: xtls-rprx-direct");
    }

    #[test]
    fn header_layout() {
        let u = [7u8; 16];
        let h = request_header(&u, Some(XRV), &VlessTarget::Tcp(Address::Domain("example.com".into(), 443)));
        assert_eq!(h[0], 0);
        assert_eq!(&h[1..17], &u);
        assert_eq!(h[17], 18);
        assert_eq!(&h[18..20], &[0x0a, 16]);
        assert_eq!(&h[20..36], XRV.as_bytes());
        assert_eq!(h[36], 1);
        assert_eq!(&h[37..39], &443u16.to_be_bytes());
        assert_eq!(h[39], 2);
        assert_eq!(h[40], 11);
        let m = request_header(&u, Some(XRV), &VlessTarget::Mux);
        assert_eq!(m.len(), 37);
        assert_eq!(m[36], 3);
    }

    #[test]
    fn filter_detects_tls13() {
        // a TLS 1.3 ServerHello with AES-128-GCM and supported_versions
        let mut sh = vec![0x16, 3, 3, 0, 0, 2, 0, 0, 0, 3, 3];
        sh.extend_from_slice(&[0u8; 32]);
        sh.push(32);
        sh.extend_from_slice(&[0u8; 32]);
        sh.extend_from_slice(&[0x13, 0x01, 0]);
        let ext = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x24, 0, 0x1d, 0, 0x20];
        sh.extend_from_slice(&(ext.len() as u16 + 32).to_be_bytes());
        sh.extend_from_slice(&ext);
        sh.extend_from_slice(&[9u8; 32]);
        let l = sh.len() - 5;
        sh[3] = (l >> 8) as u8;
        sh[4] = l as u8;
        let mut f = Filter::new();
        f.filter(&sh);
        assert!(f.is_tls && f.is_tls12_or_above && f.enable_xtls, "{f:?}");
        assert_eq!(f.packets_to_filter, 0);
    }

    #[test]
    fn reshape_splits() {
        let mut d = vec![1u8; 20000];
        d[9000..9003].copy_from_slice(TLS_APPLICATION_DATA_START);
        let p = reshape(&d);
        assert!(p.iter().all(|x| x.len() < XRAY_BUF_SIZE));
        assert_eq!(p.iter().map(|x| x.len()).sum::<usize>(), 20000);
        assert_eq!(reshape(&[0u8; 100]).len(), 1);
    }

    #[test]
    fn packet_encoding_rules() {
        assert_eq!(PacketEncoding::from_options("", false, false), PacketEncoding::Xudp);
        assert_eq!(PacketEncoding::from_options("packetaddr", false, true), PacketEncoding::PacketAddr);
        assert_eq!(PacketEncoding::from_options("", true, false), PacketEncoding::PacketAddr);
        assert_eq!(PacketEncoding::from_options("", true, true), PacketEncoding::Xudp);
        assert_eq!(PacketEncoding::from_options("xudp", false, false), PacketEncoding::Xudp);
    }
}
