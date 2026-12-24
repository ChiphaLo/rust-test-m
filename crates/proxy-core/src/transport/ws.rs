//! v2ray-style WebSocket transport (mihomo `transport/vmess/websocket.go`):
//! binary frames, `?ed=` / `max-early-data` 0-RTT early data via a header,
//! and `v2ray-http-upgrade` (raw stream after the HTTP upgrade).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use base64::Engine;
use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::outbound::BoxStream;
use crate::stream::PrefixedStream;

#[derive(Clone, Debug, Default)]
pub struct WsConfig {
    /// Host header value / URL host.
    pub host: String,
    pub port: u16,
    /// path (may include a query)
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub max_early_data: usize,
    pub early_data_header_name: String,
    pub v2ray_http_upgrade: bool,
    pub v2ray_http_upgrade_fast_open: bool,
}

impl WsConfig {
    /// Apply mihomo's `?ed=N` path convention.
    pub fn normalize(&mut self) {
        if let Some(qpos) = self.path.find('?') {
            let (p, q) = self.path.split_at(qpos);
            let q = &q[1..];
            let mut kept = Vec::new();
            let mut ed = None;
            for kv in q.split('&') {
                if let Some(v) = kv.strip_prefix("ed=") {
                    if let Ok(n) = v.parse::<usize>() {
                        ed = Some(n);
                        continue;
                    }
                }
                if !kv.is_empty() {
                    kept.push(kv.to_string());
                }
            }
            if let Some(n) = ed {
                self.max_early_data = n;
                self.early_data_header_name = "Sec-WebSocket-Protocol".into();
                kept.sort();
                self.path = if kept.is_empty() { p.to_string() } else { format!("{}?{}", p, kept.join("&")) };
            }
        }
    }
}

fn build_request(cfg: &WsConfig, sec_key: Option<&str>, early: Option<&str>) -> String {
    let mut path = if cfg.path.is_empty() { "/".to_string() } else { cfg.path.clone() };
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    let mut host = crate::addr::join_host_port(&cfg.host, cfg.port);
    let mut extra = String::new();
    for (k, v) in &cfg.headers {
        if k.eq_ignore_ascii_case("host") {
            host = v.clone();
            continue;
        }
        extra.push_str(&format!("{}: {}\r\n", canonical_header(k), v));
    }
    if let Some(e) = early {
        if cfg.early_data_header_name.is_empty() {
            // appended to the path
            if let Some(q) = path.find('?') {
                path.insert_str(q, e);
            } else {
                path.push_str(e);
            }
        } else {
            extra.push_str(&format!("{}: {}\r\n", canonical_header(&cfg.early_data_header_name), e));
        }
    }
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n");
    req.push_str("Connection: Upgrade\r\nUpgrade: websocket\r\n");
    if let Some(k) = sec_key {
        req.push_str("Sec-WebSocket-Version: 13\r\n");
        req.push_str(&format!("Sec-WebSocket-Key: {k}\r\n"));
    }
    if !cfg.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("user-agent")) {
        req.push_str("User-Agent: Go-http-client/1.1\r\n");
    }
    req.push_str(&extra);
    req.push_str("\r\n");
    req
}

/// Go `http.CanonicalHeaderKey`.
pub fn canonical_header(k: &str) -> String {
    let mut out = String::with_capacity(k.len());
    let mut upper = true;
    for c in k.chars() {
        if upper {
            out.extend(c.to_uppercase());
        } else {
            out.extend(c.to_lowercase());
        }
        upper = c == '-';
    }
    out
}

/// Read an HTTP response head; returns (status, headers, leftover bytes).
pub async fn read_http_head<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<(u16, Vec<(String, String)>, BytesMut)> {
    let mut buf = BytesMut::with_capacity(1024);
    loop {
        if let Some(end) = find_head_end(&buf) {
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            let rest = buf.split_off(end + 4);
            let mut lines = head.split("\r\n");
            let status_line = lines.next().unwrap_or("");
            let mut parts = status_line.splitn(3, ' ');
            let _proto = parts.next();
            let code: u16 = parts
                .next()
                .and_then(|c| c.parse().ok())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("malformed HTTP response {status_line:?}")))?;
            let headers = lines
                .filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string())))
                .collect();
            return Ok((code, headers, rest));
        }
        if buf.len() > 64 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "http header too long"));
        }
        let n = s.read_buf(&mut buf).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF reading http response"));
        }
    }
}

fn find_head_end(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n")
}

pub fn header_get<'a>(h: &'a [(String, String)], k: &str) -> Option<&'a str> {
    h.iter().find(|(hk, _)| hk.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str())
}

async fn handshake(mut s: BoxStream, cfg: &WsConfig, early: Option<&[u8]>) -> io::Result<BoxStream> {
    let key = if cfg.v2ray_http_upgrade {
        None
    } else {
        let k: [u8; 16] = rand::random();
        Some(base64::engine::general_purpose::STANDARD.encode(k))
    };
    let (early_hdr, rest) = match early {
        Some(e) => {
            let take = e.len().min(cfg.max_early_data);
            (Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&e[..take])), &e[take..])
        }
        None => (None, &[][..]),
    };
    let req = build_request(cfg, key.as_deref(), early_hdr.as_deref());
    s.write_all(req.as_bytes()).await?;
    let fast = cfg.v2ray_http_upgrade && cfg.v2ray_http_upgrade_fast_open;
    if fast {
        // write first, verify the response lazily
        let s = LazyUpgradeCheck { inner: s, state: Some(BytesMut::new()) };
        return Ok(Box::new(s));
    }
    let (code, headers, left) = read_http_head(&mut s).await?;
    check_upgrade(code, &headers)?;
    let s: BoxStream = if left.is_empty() { s } else { Box::new(PrefixedStream::new(left.freeze(), s)) };
    let mut out: BoxStream = if cfg.v2ray_http_upgrade { s } else { Box::new(WsStream::client(s)) };
    if !rest.is_empty() {
        out.write_all(rest).await?;
    }
    Ok(out)
}

fn check_upgrade(code: u16, headers: &[(String, String)]) -> io::Result<()> {
    if code != 101
        || !header_get(headers, "Connection").map(|v| v.eq_ignore_ascii_case("upgrade")).unwrap_or(false)
        || !header_get(headers, "Upgrade").map(|v| v.eq_ignore_ascii_case("websocket")).unwrap_or(false)
    {
        return Err(io::Error::new(io::ErrorKind::Other, format!("unexpected status: {code}")));
    }
    Ok(())
}

/// Establish a WebSocket (or http-upgrade) tunnel over `s`.
pub async fn connect(s: BoxStream, cfg: &WsConfig) -> io::Result<BoxStream> {
    if cfg.max_early_data > 0 {
        return Ok(Box::new(EarlyDataStream::new(s, cfg.clone())));
    }
    handshake(s, cfg, None).await
}

type DialFut = Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send>>;

enum EarlyState {
    Pending(Option<(BoxStream, WsConfig)>),
    Dialing(DialFut, usize),
    Ready(BoxStream),
    Failed,
}

/// Delays the handshake until the first write so its bytes can ride in the
/// upgrade request.
pub struct EarlyDataStream {
    state: EarlyState,
}

impl EarlyDataStream {
    fn new(s: BoxStream, cfg: WsConfig) -> Self {
        EarlyDataStream { state: EarlyState::Pending(Some((s, cfg))) }
    }
}

impl AsyncWrite for EarlyDataStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        loop {
            match &mut self.state {
                EarlyState::Pending(p) => {
                    let (s, cfg) = p.take().unwrap();
                    let data = buf.to_vec();
                    let n = data.len();
                    let fut: DialFut = Box::pin(async move { handshake(s, &cfg, Some(&data)).await });
                    self.state = EarlyState::Dialing(fut, n);
                }
                EarlyState::Dialing(f, n) => {
                    let n = *n;
                    match ready!(f.as_mut().poll(cx)) {
                        Ok(s) => {
                            self.state = EarlyState::Ready(s);
                            return Poll::Ready(Ok(n));
                        }
                        Err(e) => {
                            self.state = EarlyState::Failed;
                            return Poll::Ready(Err(e));
                        }
                    }
                }
                EarlyState::Ready(s) => return Pin::new(s).poll_write(cx, buf),
                EarlyState::Failed => return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "websocket dial failed"))),
            }
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.state {
            EarlyState::Ready(s) => Pin::new(s).poll_flush(cx),
            EarlyState::Dialing(..) => {
                // drive the dial through a zero-length "write"
                match ready!(self.as_mut().poll_write(cx, &[])) {
                    Ok(_) => self.poll_flush(cx),
                    Err(e) => Poll::Ready(Err(e)),
                }
            }
            _ => Poll::Ready(Ok(())),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.state {
            EarlyState::Ready(s) => Pin::new(s).poll_shutdown(cx),
            _ => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncRead for EarlyDataStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.state {
                EarlyState::Ready(s) => return Pin::new(s).poll_read(cx, buf),
                EarlyState::Pending(_) => {
                    // reading before writing: dial without early data
                    match ready!(self.as_mut().poll_write(cx, &[])) {
                        Ok(_) => continue,
                        Err(e) => return Poll::Ready(Err(e)),
                    }
                }
                EarlyState::Dialing(..) => match ready!(self.as_mut().poll_write(cx, &[])) {
                    Ok(_) => continue,
                    Err(e) => return Poll::Ready(Err(e)),
                },
                EarlyState::Failed => return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "websocket dial failed"))),
            }
        }
    }
}

/// `v2ray-http-upgrade-fast-open`: response is checked on first read.
struct LazyUpgradeCheck {
    inner: BoxStream,
    state: Option<BytesMut>,
}

impl AsyncRead for LazyUpgradeCheck {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some(acc) = this.state.as_mut() {
            loop {
                if let Some(end) = find_head_end(acc) {
                    let head = String::from_utf8_lossy(&acc[..end]).into_owned();
                    let code: u16 = head.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
                    let headers: Vec<(String, String)> = head
                        .split("\r\n")
                        .skip(1)
                        .filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string())))
                        .collect();
                    check_upgrade(code, &headers)?;
                    let left = acc.split_off(end + 4);
                    this.state = None;
                    if !left.is_empty() {
                        let n = left.len().min(buf.remaining());
                        buf.put_slice(&left[..n]);
                        if n < left.len() {
                            let rest = left.freeze().slice(n..);
                            let inner = std::mem::replace(&mut this.inner, Box::new(tokio::io::empty()));
                            this.inner = Box::new(PrefixedStream::new(rest, inner));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    break;
                }
                let mut tmp = [0u8; 2048];
                let mut rb = ReadBuf::new(&mut tmp);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                if rb.filled().is_empty() {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                acc.extend_from_slice(rb.filled());
            }
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for LazyUpgradeCheck {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// XOR `data` with a 4-byte mask starting at `offset` within the mask.
pub fn apply_mask(data: &mut [u8], mask: [u8; 4], offset: usize) {
    let m = u32::from_ne_bytes([mask[offset % 4], mask[(offset + 1) % 4], mask[(offset + 2) % 4], mask[(offset + 3) % 4]]);
    let m64 = (m as u64) | ((m as u64) << 32);
    let (head, mid, tail) = unsafe { data.align_to_mut::<u64>() };
    let mut i = 0usize;
    let mb = m.to_ne_bytes();
    for b in head.iter_mut() {
        *b ^= mb[i % 4];
        i += 1;
    }
    let shift = (i % 4) as u32 * 8;
    let rot = if cfg!(target_endian = "little") { m64.rotate_right(shift) } else { m64.rotate_left(shift) };
    for w in mid.iter_mut() {
        *w ^= rot;
    }
    let mut j = i;
    for b in tail.iter_mut() {
        *b ^= mb[j % 4];
        j += 1;
    }
}

/// WebSocket framing over a byte stream. Client side masks its frames.
pub struct WsStream {
    inner: BoxStream,
    client: bool,
    // read side
    rbuf: BytesMut,
    frame_left: u64,
    frame_mask: Option<[u8; 4]>,
    mask_off: usize,
    eof: bool,
    pending_pong: Option<Vec<u8>>,
    // write side
    wbuf: BytesMut,
    wpending: usize,
}

impl WsStream {
    pub fn client(inner: BoxStream) -> WsStream {
        WsStream::new(inner, true)
    }
    pub fn server(inner: BoxStream) -> WsStream {
        WsStream::new(inner, false)
    }
    fn new(inner: BoxStream, client: bool) -> WsStream {
        WsStream {
            inner,
            client,
            rbuf: BytesMut::with_capacity(16 * 1024),
            frame_left: 0,
            frame_mask: None,
            mask_off: 0,
            eof: false,
            pending_pong: None,
            wbuf: BytesMut::new(),
            wpending: 0,
        }
    }

    fn encode_frame(&self, opcode: u8, payload: &[u8], out: &mut BytesMut) {
        out.reserve(payload.len() + 14);
        out.extend_from_slice(&[0x80 | opcode]);
        let mbit = if self.client { 0x80 } else { 0 };
        let l = payload.len();
        if l < 126 {
            out.extend_from_slice(&[mbit | l as u8]);
        } else if l < 65536 {
            out.extend_from_slice(&[mbit | 126]);
            out.extend_from_slice(&(l as u16).to_be_bytes());
        } else {
            out.extend_from_slice(&[mbit | 127]);
            out.extend_from_slice(&(l as u64).to_be_bytes());
        }
        if self.client {
            let mask: [u8; 4] = rand::random();
            out.extend_from_slice(&mask);
            let st = out.len();
            out.extend_from_slice(payload);
            apply_mask(&mut out[st..], mask, 0);
        } else {
            out.extend_from_slice(payload);
        }
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        if self.rbuf.capacity() - self.rbuf.len() < 4096 {
            self.rbuf.reserve(16 * 1024);
        }
        let dst = self.rbuf.spare_capacity_mut();
        let mut rb = ReadBuf::uninit(dst);
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb))?;
        let n = rb.filled().len();
        unsafe { self.rbuf.set_len(self.rbuf.len() + n) };
        Poll::Ready(Ok(n))
    }

    fn poll_flush_wbuf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.wbuf.is_empty() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.wbuf))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.wbuf.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for WsStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if let Some(p) = this.pending_pong.take() {
                let mut out = BytesMut::new();
                this.encode_frame(0xA, &p, &mut out);
                this.wbuf.extend_from_slice(&out);
                let _ = this.poll_flush_wbuf(cx);
            }
            if this.frame_left > 0 {
                if this.rbuf.is_empty() {
                    // read directly into caller buffer when possible
                    let want = (this.frame_left as usize).min(buf.remaining());
                    let st = buf.filled().len();
                    {
                        let mut sub = buf.take(want);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut sub))?;
                        let n = sub.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        unsafe { buf.assume_init(n) };
                        buf.advance(n);
                    }
                    let n = buf.filled().len() - st;
                    if let Some(m) = this.frame_mask {
                        apply_mask(&mut buf.filled_mut()[st..], m, this.mask_off);
                        this.mask_off += n;
                    }
                    this.frame_left -= n as u64;
                    return Poll::Ready(Ok(()));
                }
                let n = (this.frame_left as usize).min(buf.remaining()).min(this.rbuf.len());
                let mut chunk = this.rbuf.split_to(n);
                if let Some(m) = this.frame_mask {
                    apply_mask(&mut chunk, m, this.mask_off);
                    this.mask_off += n;
                }
                buf.put_slice(&chunk);
                this.frame_left -= n as u64;
                return Poll::Ready(Ok(()));
            }
            // parse the next frame header
            let b = &this.rbuf;
            if b.len() >= 2 {
                let opcode = b[0] & 0x0f;
                let masked = b[1] & 0x80 != 0;
                let len7 = (b[1] & 0x7f) as u64;
                let mut hl = 2;
                let len = if len7 == 126 {
                    hl += 2;
                    if b.len() < hl {
                        0
                    } else {
                        u16::from_be_bytes([b[2], b[3]]) as u64
                    }
                } else if len7 == 127 {
                    hl += 8;
                    if b.len() < hl {
                        0
                    } else {
                        u64::from_be_bytes(b[2..10].try_into().unwrap())
                    }
                } else {
                    len7
                };
                let mhl = hl + if masked { 4 } else { 0 };
                if b.len() >= mhl {
                    let mask = if masked { Some([b[hl], b[hl + 1], b[hl + 2], b[hl + 3]]) } else { None };
                    if opcode >= 0x8 {
                        // control frame: need whole payload
                        let total = mhl + len as usize;
                        if this.rbuf.len() >= total {
                            this.rbuf.advance(mhl);
                            let mut payload = this.rbuf.split_to(len as usize).to_vec();
                            if let Some(m) = mask {
                                apply_mask(&mut payload, m, 0);
                            }
                            match opcode {
                                0x8 => {
                                    this.eof = true;
                                    return Poll::Ready(Ok(()));
                                }
                                0x9 => this.pending_pong = Some(payload),
                                _ => {}
                            }
                            continue;
                        }
                    } else {
                        this.rbuf.advance(mhl);
                        this.frame_left = len;
                        this.frame_mask = mask;
                        this.mask_off = 0;
                        continue;
                    }
                }
            }
            let n = ready!(this.poll_fill(cx))?;
            if n == 0 {
                this.eof = true;
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.wpending == 0 {
            ready!(this.poll_flush_wbuf(cx))?;
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(256 * 1024);
            let mut out = std::mem::take(&mut this.wbuf);
            this.encode_frame(0x2, &buf[..take], &mut out);
            this.wbuf = out;
            this.wpending = take;
        }
        // the frame is committed: report it written once flushed or buffered
        match this.poll_flush_wbuf(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            _ => {
                let n = this.wpending;
                this.wpending = 0;
                Poll::Ready(Ok(n))
            }
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_flush_wbuf(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_flush_wbuf(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_matches_naive() {
        for off in 0..4 {
            for len in [0usize, 1, 3, 7, 8, 9, 31, 64, 100] {
                let mask = [1u8, 2, 3, 4];
                let mut a: Vec<u8> = (0..len as u8).collect();
                let mut b = a.clone();
                apply_mask(&mut a[..], mask, off);
                for (i, x) in b.iter_mut().enumerate() {
                    *x ^= mask[(i + off) % 4];
                }
                assert_eq!(a, b, "off={off} len={len}");
            }
        }
    }

    #[tokio::test]
    async fn ws_roundtrip() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let mut c = WsStream::client(Box::new(a));
        let mut s = WsStream::server(Box::new(b));
        let data: Vec<u8> = (0..70000u32).map(|i| i as u8).collect();
        let d2 = data.clone();
        let w = tokio::spawn(async move {
            c.write_all(&d2).await.unwrap();
            c.flush().await.unwrap();
            c
        });
        let mut got = vec![0u8; data.len()];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(got, data);
        w.await.unwrap();
    }
}
