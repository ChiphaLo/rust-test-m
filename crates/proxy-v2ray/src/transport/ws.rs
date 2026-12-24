//! WebSocket / HTTPUpgrade transport (mihomo transport/vmess/websocket.go).
//! The handshake request follows Go's `http.Request.Write` byte for byte;
//! framing reuses proxy-core's `WsStream`.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use base64::Engine;
use bytes::BytesMut;
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use proxy_core::stream::PrefixedStream;
use proxy_core::transport::ws::{header_get, read_http_head, WsStream};
use proxy_core::BoxStream;

use crate::common::{encode_query, parse_path_query, parse_query, request_uri, Header, WsOptions};

#[derive(Clone, Debug)]
pub struct WsConfig {
    /// `Request.Host` (server host or trojan SNI), overridden by a Host header
    pub host: String,
    pub headers: Header,
    /// decoded path / raw query, or the url.Parse error
    pub path: Result<(String, String), String>,
    pub raw_path: String,
    pub max_early_data: usize,
    pub early_data_header_name: String,
    pub http_upgrade: bool,
    pub fast_open: bool,
    /// VLESS without TLS: random Host header and browser UA per connection
    pub random_host: bool,
}

impl WsConfig {
    /// `StreamWebsocketConn`'s handling of `?ed=` plus option mapping.
    pub fn new(host: &str, o: &WsOptions) -> WsConfig {
        let mut headers = Header::new();
        for (k, v) in &o.headers {
            headers.add(k, v);
        }
        let mut cfg = WsConfig {
            host: host.to_string(),
            headers,
            path: Ok((String::new(), String::new())),
            raw_path: o.path.clone(),
            max_early_data: o.max_early_data,
            early_data_header_name: o.early_data_header_name.clone(),
            http_upgrade: o.v2ray_http_upgrade,
            fast_open: o.v2ray_http_upgrade_fast_open,
            random_host: false,
        };
        match parse_path_query(&o.path) {
            Ok((p, q)) => {
                let mut vals = parse_query(&q);
                let mut raw_q = q.clone();
                if let Some((_, ed)) = vals.iter().find(|(k, _)| k == "ed") {
                    if !ed.is_empty() {
                        if let Some(n) = crate::common::atoi(ed) {
                            cfg.max_early_data = n.max(0) as usize;
                            cfg.early_data_header_name = "Sec-WebSocket-Protocol".into();
                            vals.retain(|(k, _)| k != "ed");
                            raw_q = encode_query(&vals);
                        }
                    }
                }
                cfg.path = Ok((p, raw_q));
            }
            Err(e) => cfg.path = Err(format!("parse url {} error: {e}", o.path)),
        }
        cfg
    }

    fn build_request(&self, sec_key: Option<&str>, early: Option<&str>) -> io::Result<String> {
        let (path, query) = self.path.clone().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut h = self.headers.clone();
        if self.random_host && h.get("Host").map(|v| v.is_empty()).unwrap_or(true) {
            h.set("Host", &rand_host());
            if h.get("User-Agent").map(|v| v.is_empty()).unwrap_or(true) {
                let ua = crate::convert_data::USER_AGENTS;
                h.set("User-Agent", ua[rand::thread_rng().gen_range(0..ua.len())]);
            }
        }
        h.set("Connection", "Upgrade");
        h.set("Upgrade", "websocket");
        let mut host = self.host.clone();
        if let Some(v) = h.get("Host") {
            if !v.is_empty() {
                host = v.to_string();
            }
        }
        h.del("Host");
        if let Some(k) = sec_key {
            h.set("Sec-WebSocket-Version", "13");
            h.set("Sec-WebSocket-Key", k);
        }
        let mut path = path;
        if let Some(e) = early {
            if self.early_data_header_name.is_empty() {
                path.push_str(e);
            } else {
                h.set(&self.early_data_header_name, e);
            }
        }
        let mut req = String::with_capacity(256);
        req.push_str("GET ");
        req.push_str(&request_uri(&path, &query));
        req.push_str(" HTTP/1.1\r\nHost: ");
        req.push_str(&clean_host(&host));
        req.push_str("\r\n");
        if let Some(ua) = h.user_agent_h1("Go-http-client/1.1") {
            req.push_str("User-Agent: ");
            req.push_str(&ua);
            req.push_str("\r\n");
        }
        h.write_h1(&mut req);
        req.push_str("\r\n");
        Ok(req)
    }
}

/// Go `cleanHost`: cut at the first '/' or ' '.
fn clean_host(h: &str) -> String {
    match h.find(['/', ' ']) {
        Some(i) => h[..i].to_string(),
        None => h.to_string(),
    }
}

/// mihomo `convert.RandHost`.
pub fn rand_host() -> String {
    let mut u: [u8; 16] = rand::random();
    u[6] = (u[6] & 0x0f) | 0x40;
    u[8] = (u[8] & 0x3f) | 0x80;
    let base = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(u).to_lowercase().replace(['-', '_'], "");
    let b = base.as_bytes();
    let mut s = String::new();
    s.push_str(&base[..3]);
    s.push_str("---");
    s.push_str(&base[6..8]);
    s.push('-');
    s.push_str(std::str::from_utf8(&b[b.len() - 8..]).unwrap());
    let suf = crate::convert_data::HOSTS_SUFFIX;
    s.push_str(suf[rand::thread_rng().gen_range(0..suf.len())]);
    s
}

fn check_upgrade(code: u16, reason: &str, headers: &[(String, String)]) -> io::Result<()> {
    if code != 101
        || !header_get(headers, "Connection").map(|v| v.eq_ignore_ascii_case("upgrade")).unwrap_or(false)
        || !header_get(headers, "Upgrade").map(|v| v.eq_ignore_ascii_case("websocket")).unwrap_or(false)
    {
        return Err(io::Error::new(io::ErrorKind::Other, format!("unexpected status: {code} {reason}")));
    }
    Ok(())
}

async fn handshake(mut s: BoxStream, cfg: &WsConfig, early: Option<&[u8]>) -> io::Result<BoxStream> {
    let key = if cfg.http_upgrade {
        None
    } else {
        let k: [u8; 16] = rand::random();
        Some(base64::engine::general_purpose::STANDARD.encode(k))
    };
    let (early_str, rest) = match early {
        Some(e) => {
            let take = e.len().min(cfg.max_early_data);
            (Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&e[..take])), &e[take..])
        }
        None => (None, &[][..]),
    };
    let req = cfg.build_request(key.as_deref(), early_str.as_deref())?;
    s.write_all(req.as_bytes()).await?;
    if cfg.http_upgrade && cfg.fast_open {
        let mut out: BoxStream = Box::new(LazyUpgrade { inner: s, acc: Some(BytesMut::new()) });
        if !rest.is_empty() {
            out.write_all(rest).await?;
        }
        return Ok(out);
    }
    let (code, headers, left) = read_http_head(&mut s).await?;
    let reason = reason_of(code);
    check_upgrade(code, reason, &headers)?;
    let s: BoxStream = if left.is_empty() { s } else { Box::new(PrefixedStream::new(left.freeze(), s)) };
    let mut out: BoxStream = if cfg.http_upgrade { s } else { Box::new(WsStream::client(s)) };
    if !rest.is_empty() {
        out.write_all(rest).await?;
    }
    Ok(out)
}

fn reason_of(code: u16) -> &'static str {
    match code {
        101 => "Switching Protocols",
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}

/// Establish the WebSocket (or HTTPUpgrade) tunnel over `s`.
pub async fn connect(s: BoxStream, cfg: &std::sync::Arc<WsConfig>) -> io::Result<BoxStream> {
    if cfg.max_early_data > 0 {
        return Ok(Box::new(EarlyData { state: State::Pending(Some((s, cfg.clone()))), readers: Default::default(), done_write: None }));
    }
    handshake(s, cfg, None).await
}

type DialFut = Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send>>;

enum State {
    Pending(Option<(BoxStream, std::sync::Arc<WsConfig>)>),
    Dialing(DialFut, usize),
    Ready(BoxStream),
    Failed,
}

/// Defers the handshake to the first write so its bytes ride in the request.
pub struct EarlyData {
    state: State,
    /// readers waiting for the dial (it is driven by writes only, like
    /// mihomo's websocketWithEarlyDataConn whose Read waits for the dial)
    readers: crate::wakers::Waiters,
    /// a dial finished by poll_flush: the pending write's length
    done_write: Option<usize>,
}

impl EarlyData {
    fn poll_dial(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        loop {
            match &mut self.state {
                State::Pending(p) => {
                    let (s, cfg) = p.take().unwrap();
                    let data = data.to_vec();
                    let n = data.len();
                    let early = if n > 0 { Some(data) } else { None };
                    let fut: DialFut = Box::pin(async move { handshake(s, &cfg, early.as_deref()).await });
                    self.state = State::Dialing(fut, n);
                }
                State::Dialing(f, n) => {
                    let n = *n;
                    let r = ready!(f.as_mut().poll(cx));
                    self.readers.wake_all();
                    return match r {
                        Ok(s) => {
                            self.state = State::Ready(s);
                            Poll::Ready(Ok(n))
                        }
                        Err(e) => {
                            self.state = State::Failed;
                            Poll::Ready(Err(io::Error::new(e.kind(), format!("failed to dial WebSocket: {e}"))))
                        }
                    };
                }
                State::Ready(_) => return Poll::Ready(Ok(0)),
                State::Failed => return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "websocket dial failed"))),
            }
        }
    }
}

impl AsyncWrite for EarlyData {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if let Some(n) = self.done_write.take() {
            return Poll::Ready(Ok(n.min(buf.len())));
        }
        if let State::Ready(s) = &mut self.state {
            return Pin::new(s).poll_write(cx, buf);
        }
        self.poll_dial(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.state {
            State::Ready(s) => Pin::new(s).poll_flush(cx),
            State::Dialing(..) => {
                // flushing a write still in its dial: finish the dial
                let n = ready!(self.poll_dial(cx, &[]))?;
                self.done_write = Some(n);
                self.poll_flush(cx)
            }
            _ => Poll::Ready(Ok(())),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.state {
            State::Ready(s) => Pin::new(s).poll_shutdown(cx),
            _ => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncRead for EarlyData {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match &mut self.state {
            State::Ready(s) => Pin::new(s).poll_read(cx, buf),
            State::Failed => Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "websocket dial failed"))),
            _ => {
                self.readers.register(cx.waker());
                Poll::Pending
            }
        }
    }
}

/// `v2ray-http-upgrade-fast-open`: the response is checked on first read.
struct LazyUpgrade {
    inner: BoxStream,
    acc: Option<BytesMut>,
}

impl AsyncRead for LazyUpgrade {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some(acc) = this.acc.as_mut() {
            loop {
                if let Some(end) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&acc[..end]).into_owned();
                    let mut lines = head.split("\r\n");
                    let status = lines.next().unwrap_or("");
                    let code: u16 = status.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
                    let reason = status.splitn(3, ' ').nth(2).unwrap_or("").to_string();
                    let headers: Vec<(String, String)> =
                        lines.filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))).collect();
                    check_upgrade(code, &reason, &headers)?;
                    let left = acc.split_off(end + 4);
                    this.acc = None;
                    if !left.is_empty() {
                        let inner = std::mem::replace(&mut this.inner, Box::new(tokio::io::empty()));
                        this.inner = Box::new(PrefixedStream::new(left.freeze(), inner));
                    }
                    break;
                }
                let mut tmp = [0u8; 4096];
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

impl AsyncWrite for LazyUpgrade {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_matches_go() {
        let o = WsOptions {
            path: "/ws?ed=2048&b=1".into(),
            headers: vec![("host".into(), "cdn.example.com".into()), ("x-custom".into(), "v".into())],
            ..Default::default()
        };
        let cfg = WsConfig::new("1.2.3.4", &o);
        assert_eq!(cfg.max_early_data, 2048);
        let r = cfg.build_request(Some("KEY"), Some("EARLY")).unwrap();
        assert_eq!(
            r,
            "GET /ws?b=1 HTTP/1.1\r\nHost: cdn.example.com\r\nUser-Agent: Go-http-client/1.1\r\nConnection: Upgrade\r\nSec-Websocket-Key: KEY\r\nSec-Websocket-Protocol: EARLY\r\nSec-Websocket-Version: 13\r\nUpgrade: websocket\r\nX-Custom: v\r\n\r\n"
        );
        let up = WsConfig::new("h", &WsOptions { path: "p q".into(), v2ray_http_upgrade: true, ..Default::default() });
        assert_eq!(up.build_request(None, None).unwrap(), "GET /p%20q HTTP/1.1\r\nHost: h\r\nUser-Agent: Go-http-client/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
    }
}
