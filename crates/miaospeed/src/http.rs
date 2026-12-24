//! An HTTP/1.1 client with Go `net/http` client semantics, dialing through a
//! vendor (vendors/commons.go `RequestUnsafe`, `Request`, `RequestWithRetry`, `NetCat`).

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf, BytesMut};
use parking_lot::Mutex;
use proxy_core::BoxStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};

use crate::vendors::{ArcVendor, Network, Status};

pub const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug)]
pub struct ReqOpts {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub cookies: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub no_redir: bool,
    pub network: Network,
    pub sni: String,
}

impl Default for ReqOpts {
    fn default() -> Self {
        ReqOpts {
            method: String::new(),
            url: String::new(),
            headers: Vec::new(),
            cookies: Vec::new(),
            body: None,
            no_redir: false,
            network: Network::Tcp,
            sni: String::new(),
        }
    }
}

pub struct Response {
    pub code: u16,
    /// Go `resp.Status`, e.g. "200 OK"
    pub status: String,
    pub proto: String,
    /// canonical key -> values, in first-seen order
    pub headers: Vec<(String, Vec<String>)>,
    pub body: Box<dyn AsyncRead + Send + Unpin>,
}

impl Response {
    pub fn header(&self, k: &str) -> Option<&str> {
        self.headers.iter().find(|(hk, _)| hk.eq_ignore_ascii_case(k)).and_then(|(_, v)| v.first()).map(|s| s.as_str())
    }
}

/// Go `http.CanonicalHeaderKey`
pub fn canonical_key(k: &str) -> String {
    if k.bytes().any(|c| c == b' ' || c == b'\t' || !(c.is_ascii_graphic())) {
        return k.to_string();
    }
    let mut out = String::with_capacity(k.len());
    let mut upper = true;
    for c in k.chars() {
        if upper {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push(c.to_ascii_lowercase());
        }
        upper = c == '-';
    }
    out
}

// ---------------------------------------------------------------- connection pool

struct Conn {
    io: BoxStream,
    rbuf: BytesMut,
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct PoolKey {
    vendor: usize,
    network: Network,
    sni: String,
    https: bool,
    addr: String,
}

struct Pool {
    idle: HashMap<PoolKey, Vec<(Instant, Conn)>>,
}

fn pool() -> &'static Mutex<Pool> {
    static P: OnceLock<Mutex<Pool>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(Pool { idle: HashMap::new() }))
}

const IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_IDLE_PER_HOST: usize = 100;

fn pool_get(k: &PoolKey) -> Option<Conn> {
    let mut p = pool().lock();
    let list = p.idle.get_mut(k)?;
    while let Some((t, c)) = list.pop() {
        if t.elapsed() < IDLE_TIMEOUT {
            return Some(c);
        }
    }
    None
}

fn pool_put(k: PoolKey, c: Conn) {
    let mut p = pool().lock();
    if p.idle.len() > 512 {
        p.idle.retain(|_, l| {
            l.retain(|(t, _)| t.elapsed() < IDLE_TIMEOUT);
            !l.is_empty()
        });
    }
    let l = p.idle.entry(k).or_default();
    if l.len() < MAX_IDLE_PER_HOST {
        l.push((Instant::now(), c));
    }
}

pub fn tls_config() -> Arc<rustls::ClientConfig> {
    static C: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    C.get_or_init(|| proxy_core::tls::default_client_config(false, proxy_core::tls::global_roots(), &[])).clone()
}

async fn dial(vendor: Option<&ArcVendor>, host: &str, port: u16, network: Network) -> io::Result<BoxStream> {
    let addr = proxy_core::addr::join_host_port(host, port);
    match vendor {
        Some(v) => v.dial_tcp(&format!("http://{addr}"), network).await,
        None => Ok(Box::new(crate::net::dial(host, port, network).await?)),
    }
}

async fn connect(vendor: Option<&ArcVendor>, u: &crate::gourl::Url, network: Network, sni: &str) -> io::Result<Conn> {
    let https = u.scheme == "https";
    let host = u.hostname();
    let port: u16 = match u.port().as_str() {
        "" => {
            if https {
                443
            } else {
                80
            }
        }
        p => p.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?,
    };
    let raw = dial(vendor, &host, port, network).await?;
    let io: BoxStream = if https {
        let name = if sni.is_empty() { host.as_str() } else { sni };
        let sn = proxy_core::tls::server_name(name)?;
        let fut = tokio_rustls::TlsConnector::from(tls_config()).connect(sn, raw);
        let s = tokio::time::timeout(Duration::from_secs(5), fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "net/http: TLS handshake timeout"))??;
        Box::new(s)
    } else {
        raw
    };
    Ok(Conn { io, rbuf: BytesMut::with_capacity(16 * 1024) })
}

// ---------------------------------------------------------------- request writing

pub enum ReqBody<'a> {
    None,
    Bytes(&'a [u8]),
}

fn request_target(u: &crate::gourl::Url) -> String {
    let mut p = if u.opaque.is_empty() { u.escaped_path() } else { u.opaque.clone() };
    if p.is_empty() {
        p = "/".into();
    }
    if !u.raw_query.is_empty() || u.force_query {
        p.push('?');
        p.push_str(&u.raw_query);
    }
    p
}

fn build_head(method: &str, u: &crate::gourl::Url, headers: &[(String, String)], body_len: Option<usize>, gzip: bool) -> String {
    let mut s = format!("{} {} HTTP/1.1\r\n", method, request_target(u));
    let mut host = u.host.clone();
    if let Some((_, h)) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("host")) {
        host = h.clone();
    }
    s.push_str(&format!("Host: {}\r\n", host.trim_end_matches(':')));
    let ua = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("user-agent")).map(|(_, v)| v.clone());
    match ua {
        Some(v) if v.is_empty() => {}
        Some(v) => s.push_str(&format!("User-Agent: {v}\r\n")),
        None => s.push_str("User-Agent: Go-http-client/1.1\r\n"),
    }
    match body_len {
        Some(n) if n > 0 || method == "POST" || method == "PUT" || method == "PATCH" => s.push_str(&format!("Content-Length: {n}\r\n")),
        _ => {}
    }
    let mut hs: Vec<(String, String)> = headers
        .iter()
        .filter(|(k, _)| {
            let l = k.to_ascii_lowercase();
            !matches!(l.as_str(), "host" | "user-agent" | "content-length" | "transfer-encoding" | "trailer")
        })
        .map(|(k, v)| (canonical_key(k), v.replace(['\r', '\n'], " ")))
        .collect();
    hs.sort_by(|a, b| a.0.cmp(&b.0));
    for (k, v) in hs {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    if gzip {
        s.push_str("Accept-Encoding: gzip\r\n");
    }
    s.push_str("\r\n");
    s
}

// ---------------------------------------------------------------- response reading

async fn read_head(c: &mut Conn) -> io::Result<(u16, String, String, Vec<(String, Vec<String>)>)> {
    loop {
        loop {
            if let Some(end) = c.rbuf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&c.rbuf[..end]).into_owned();
                c.rbuf.advance(end + 4);
                let mut lines = head.split("\r\n");
                let sl = lines.next().unwrap_or("");
                let (proto, rest) = sl.split_once(' ').ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("malformed HTTP response {:?}", sl)))?;
                let (code_s, reason) = rest.split_once(' ').unwrap_or((rest, ""));
                let code: u16 = code_s
                    .parse()
                    .ok()
                    .filter(|c: &u16| code_s.len() == 3 && *c >= 100)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("malformed HTTP status code {:?}", code_s)))?;
                if !proto.starts_with("HTTP/") {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, format!("malformed HTTP version {:?}", proto)));
                }
                let mut headers: Vec<(String, Vec<String>)> = Vec::new();
                for l in lines {
                    if let Some((k, v)) = l.split_once(':') {
                        let k = canonical_key(k.trim());
                        let v = v.trim().to_string();
                        if let Some(e) = headers.iter_mut().find(|(hk, _)| *hk == k) {
                            e.1.push(v);
                        } else {
                            headers.push((k, vec![v]));
                        }
                    }
                }
                let status = if reason.is_empty() { code_s.to_string() } else { format!("{code_s} {reason}") };
                if (100..200).contains(&code) && code != 101 {
                    break; // skip informational responses
                }
                return Ok((code, status, proto.to_string(), headers));
            }
            if c.rbuf.len() > 1 << 20 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "header too long"));
            }
            let n = c.io.read_buf(&mut c.rbuf).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF"));
            }
        }
    }
}

enum Framing {
    Length(u64),
    Chunked(ChunkState),
    Close,
}

#[derive(PartialEq)]
enum ChunkState {
    Size,
    Data(u64),
    DataEnd,
    Trailer,
    Done,
}

pub struct Body {
    conn: Option<Conn>,
    framing: Framing,
    key: Option<PoolKey>,
    reusable: bool,
}

impl Body {
    fn finish(&mut self) {
        if let (Some(c), Some(k)) = (self.conn.take(), self.key.take()) {
            if self.reusable {
                pool_put(k, c);
            }
        }
    }

    fn poll_fill(c: &mut Conn, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        if c.rbuf.capacity() - c.rbuf.len() < 4096 {
            c.rbuf.reserve(32 * 1024);
        }
        let dst = c.rbuf.spare_capacity_mut();
        let mut rb = ReadBuf::uninit(dst);
        ready!(Pin::new(&mut c.io).poll_read(cx, &mut rb))?;
        let n = rb.filled().len();
        unsafe { c.rbuf.set_len(c.rbuf.len() + n) };
        Poll::Ready(Ok(n))
    }
}

fn read_line(b: &mut BytesMut) -> Option<String> {
    let p = b.windows(2).position(|w| w == b"\r\n")?;
    let l = String::from_utf8_lossy(&b[..p]).into_owned();
    b.advance(p + 2);
    Some(l)
}

impl AsyncRead for Body {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            let Some(c) = this.conn.as_mut() else { return Poll::Ready(Ok(())) };
            match &mut this.framing {
                Framing::Length(left) => {
                    if *left == 0 {
                        this.finish();
                        return Poll::Ready(Ok(()));
                    }
                    if !c.rbuf.is_empty() {
                        let n = (*left as usize).min(c.rbuf.len()).min(buf.remaining());
                        buf.put_slice(&c.rbuf[..n]);
                        c.rbuf.advance(n);
                        *left -= n as u64;
                        if *left == 0 {
                            this.finish();
                        }
                        return Poll::Ready(Ok(()));
                    }
                    let want = (*left as usize).min(buf.remaining());
                    let before = buf.filled().len();
                    {
                        let mut sub = buf.take(want);
                        ready!(Pin::new(&mut c.io).poll_read(cx, &mut sub))?;
                        let n = sub.filled().len();
                        if n == 0 {
                            this.conn = None;
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF")));
                        }
                        unsafe { buf.assume_init(n) };
                        buf.advance(n);
                    }
                    let n = buf.filled().len() - before;
                    *left -= n as u64;
                    if *left == 0 {
                        this.finish();
                    }
                    return Poll::Ready(Ok(()));
                }
                Framing::Close => {
                    if !c.rbuf.is_empty() {
                        let n = c.rbuf.len().min(buf.remaining());
                        buf.put_slice(&c.rbuf[..n]);
                        c.rbuf.advance(n);
                        return Poll::Ready(Ok(()));
                    }
                    let before = buf.filled().len();
                    ready!(Pin::new(&mut c.io).poll_read(cx, buf))?;
                    if buf.filled().len() == before {
                        this.conn = None;
                    }
                    return Poll::Ready(Ok(()));
                }
                Framing::Chunked(st) => match st {
                    ChunkState::Done => {
                        this.finish();
                        return Poll::Ready(Ok(()));
                    }
                    ChunkState::Size => {
                        if let Some(line) = read_line(&mut c.rbuf) {
                            let hexs = line.split(';').next().unwrap_or("").trim();
                            let n = u64::from_str_radix(hexs, 16).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid byte in chunk length"))?;
                            *st = if n == 0 { ChunkState::Trailer } else { ChunkState::Data(n) };
                            continue;
                        }
                    }
                    ChunkState::Data(left) => {
                        if !c.rbuf.is_empty() {
                            let n = (*left as usize).min(c.rbuf.len()).min(buf.remaining());
                            buf.put_slice(&c.rbuf[..n]);
                            c.rbuf.advance(n);
                            *left -= n as u64;
                            if *left == 0 {
                                *st = ChunkState::DataEnd;
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                    ChunkState::DataEnd => {
                        if c.rbuf.len() >= 2 {
                            if &c.rbuf[..2] != b"\r\n" {
                                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "malformed chunked encoding")));
                            }
                            c.rbuf.advance(2);
                            *st = ChunkState::Size;
                            continue;
                        }
                    }
                    ChunkState::Trailer => {
                        if let Some(line) = read_line(&mut c.rbuf) {
                            if line.is_empty() {
                                *st = ChunkState::Done;
                            }
                            continue;
                        }
                    }
                },
            }
            // need more bytes
            let c = this.conn.as_mut().unwrap();
            let n = ready!(Body::poll_fill(c, cx))?;
            if n == 0 {
                this.conn = None;
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF")));
            }
        }
    }
}

/// Reader with an absolute deadline.
pub struct Deadline<R> {
    inner: R,
    sleep: Pin<Box<tokio::time::Sleep>>,
}

impl<R> Deadline<R> {
    pub fn new(inner: R, until: Instant) -> Self {
        Deadline { inner, sleep: Box::pin(tokio::time::sleep_until(until.into())) }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Deadline<R> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "context deadline exceeded")));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

fn no_body(method: &str, code: u16) -> bool {
    method == "HEAD" || code == 204 || code == 304 || (100..200).contains(&code)
}

/// One request/response exchange on a pooled or new connection.
async fn round_trip(
    vendor: Option<&ArcVendor>,
    method: &str,
    u: &crate::gourl::Url,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    network: Network,
    sni: &str,
) -> io::Result<Response> {
    let gzip = method != "HEAD"
        && !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding") || k.eq_ignore_ascii_case("range"));
    let head = build_head(method, u, headers, body.map(|b| b.len()), gzip);
    let https = u.scheme == "https";
    let key = PoolKey {
        vendor: vendor.map(|v| v.id()).unwrap_or(0),
        network,
        sni: sni.to_string(),
        https,
        addr: u.host.clone(),
    };
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (mut c, reused) = match pool_get(&key) {
            Some(c) => (c, true),
            None => (connect(vendor, u, network, sni).await?, false),
        };
        let mut msg = head.clone().into_bytes();
        if let Some(b) = body {
            msg.extend_from_slice(b);
        }
        let res = async {
            c.io.write_all(&msg).await?;
            c.io.flush().await?;
            read_head(&mut c).await
        }
        .await;
        let (code, status, proto, mut hdrs) = match res {
            Ok(x) => x,
            Err(e) if reused && attempt < 3 => {
                let _ = e;
                continue;
            }
            Err(e) => return Err(e),
        };
        let conn_close = hdrs
            .iter()
            .any(|(k, v)| k == "Connection" && v.iter().any(|x| x.eq_ignore_ascii_case("close")))
            || proto == "HTTP/1.0";
        let te_chunked = hdrs.iter().any(|(k, v)| k == "Transfer-Encoding" && v.iter().any(|x| x.eq_ignore_ascii_case("chunked")));
        let framing = if no_body(method, code) {
            Framing::Length(0)
        } else if te_chunked {
            Framing::Chunked(ChunkState::Size)
        } else if let Some(l) = hdrs.iter().find(|(k, _)| k == "Content-Length").and_then(|(_, v)| v.first()).and_then(|v| v.trim().parse::<u64>().ok()) {
            Framing::Length(l)
        } else {
            Framing::Close
        };
        let reusable = !conn_close && !matches!(framing, Framing::Close);
        let gz = gzip
            && hdrs
                .iter()
                .any(|(k, v)| k == "Content-Encoding" && v.iter().any(|x| x.eq_ignore_ascii_case("gzip")));
        let mut b = Body { conn: Some(c), framing, key: Some(key.clone()), reusable };
        if matches!(b.framing, Framing::Length(0)) {
            b.finish();
        }
        let body: Box<dyn AsyncRead + Send + Unpin> = if gz {
            hdrs.retain(|(k, _)| k != "Content-Encoding" && k != "Content-Length");
            Box::new(async_compression::tokio::bufread::GzipDecoder::new(tokio::io::BufReader::new(b)))
        } else {
            Box::new(b)
        };
        return Ok(Response { code, status, proto, headers: hdrs, body });
    }
}

fn resolve_location(base: &crate::gourl::Url, loc: &str) -> Result<crate::gourl::Url, String> {
    let l = crate::gourl::parse(loc)?;
    if !l.scheme.is_empty() {
        return Ok(l);
    }
    let mut out = base.clone();
    out.fragment = l.fragment.clone();
    if loc.starts_with("//") {
        out.host = l.host.clone();
        out.raw_path = l.raw_path.clone();
        out.raw_query = l.raw_query.clone();
        return Ok(out);
    }
    if l.raw_path.is_empty() {
        if !l.raw_query.is_empty() || l.force_query {
            out.raw_query = l.raw_query.clone();
        }
        return Ok(out);
    }
    let path = if l.raw_path.starts_with('/') {
        l.raw_path.clone()
    } else {
        let bp = &base.raw_path;
        let dir = match bp.rfind('/') {
            Some(i) => &bp[..=i],
            None => "/",
        };
        format!("{dir}{}", l.raw_path)
    };
    // remove dot segments
    let mut segs: Vec<&str> = Vec::new();
    let trailing = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    for s in path.split('/') {
        match s {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            x => segs.push(x),
        }
    }
    let mut p = format!("/{}", segs.join("/"));
    if trailing && !p.ends_with('/') {
        p.push('/');
    }
    out.raw_path = p;
    out.raw_query = l.raw_query.clone();
    out.force_query = l.force_query;
    Ok(out)
}

fn same_or_sub_domain(initial: &str, dest: &str) -> bool {
    let i = initial.to_ascii_lowercase();
    let d = dest.to_ascii_lowercase();
    if i == d {
        return true;
    }
    d.ends_with(&format!(".{i}"))
}

/// `vendors.RequestUnsafe`: follows redirects like Go's http.Client with the
/// miaospeed CheckRedirect. Returns the response and redirect Locations.
pub async fn request_unsafe(vendor: Option<&ArcVendor>, opts: &ReqOpts) -> io::Result<(Response, Vec<String>)> {
    if let Some(v) = vendor {
        if v.status() == Status::NotReady {
            return Err(io::Error::new(io::ErrorKind::Other, "proxy is not ready"));
        }
    }
    let mut method = if opts.method.is_empty() { "GET".to_string() } else { opts.method.clone() };
    let mut u = crate::gourl::parse(&opts.url).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if u.scheme != "http" && u.scheme != "https" {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("unsupported protocol scheme {:?}", u.scheme)));
    }
    if u.host.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "http: no Host in request URL"));
    }
    let mut headers: Vec<(String, String)> = opts.headers.clone();
    if !opts.cookies.is_empty() {
        let c = opts.cookies.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ");
        if let Some(e) = headers.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case("cookie")) {
            e.1 = format!("{}; {}", e.1, c);
        } else {
            headers.push(("Cookie".into(), c));
        }
    }
    let initial_host = u.hostname();
    let mut body: Option<Vec<u8>> = opts.body.clone().filter(|b| !b.is_empty());
    let mut redirects: Vec<String> = Vec::new();
    loop {
        let resp = round_trip(vendor, &method, &u, &headers, body.as_deref(), opts.network, &opts.sni).await?;
        let code = resp.code;
        if !matches!(code, 301 | 302 | 303 | 307 | 308) {
            return Ok((resp, redirects));
        }
        let Some(loc) = resp.header("Location").map(|s| s.to_string()) else { return Ok((resp, redirects)) };
        let (new_method, keep_body) = match code {
            301 | 302 => (if method == "POST" { "GET".to_string() } else { method.clone() }, false),
            303 => (if method != "GET" && method != "HEAD" { "GET".to_string() } else { method.clone() }, false),
            _ => (method.clone(), true),
        };
        let next = match resolve_location(&u, &loc) {
            Ok(n) => n,
            Err(e) => return Err(io::Error::new(io::ErrorKind::Other, format!("failed to parse Location header {:?}: {e}", loc))),
        };
        if opts.no_redir || redirects.len() > 64 {
            return Ok((resp, redirects));
        }
        redirects.push(loc);
        // drain a little so the connection can be reused
        let mut b = resp.body;
        let mut sink = [0u8; 2048];
        let _ = tokio::time::timeout(Duration::from_millis(50), b.read(&mut sink)).await;
        drop(b);
        if !keep_body {
            body = None;
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-type") && !k.eq_ignore_ascii_case("content-length"));
        }
        if !same_or_sub_domain(&initial_host, &next.hostname()) {
            headers.retain(|(k, _)| {
                let l = k.to_ascii_lowercase();
                !matches!(l.as_str(), "authorization" | "www-authenticate" | "cookie" | "cookie2")
            });
        }
        // Referer like Go's refererForURL
        if !(u.scheme == "https" && next.scheme == "http") {
            let mut r = u.clone();
            r.user = None;
            r.fragment.clear();
            let refv = r.to_go_string();
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case("referer"));
            headers.push(("Referer".into(), refv));
        }
        method = new_method;
        u = next;
    }
}

/// `vendors.Request`: request + read the whole body. Returns
/// (duration ms, body, response head, redirects); `None` resp on error.
pub async fn request(vendor: Option<&ArcVendor>, opts: &ReqOpts, deadline: Instant) -> (u16, Option<Vec<u8>>, Option<Response>, Vec<String>) {
    let start = Instant::now();
    let fut = request_unsafe(vendor, opts);
    let r = match tokio::time::timeout_at(deadline.into(), fut).await {
        Ok(Ok(r)) => r,
        _ => return (0, None, None, Vec::new()),
    };
    let (mut resp, redirs) = r;
    let mut body = Vec::new();
    let mut rd = Deadline::new(std::mem::replace(&mut resp.body, Box::new(tokio::io::empty())), deadline.min(start + CLIENT_TIMEOUT));
    match rd.read_to_end(&mut body).await {
        Ok(_) => {
            let d = start.elapsed().as_millis().min(65535) as u16;
            (d, Some(body), Some(resp), redirs)
        }
        Err(_) => (0, Some(body), Some(resp), redirs),
    }
}

/// `vendors.RequestWithRetry`
pub async fn request_with_retry(vendor: Option<&ArcVendor>, retry: i64, timeout_ms: i64, opts: &ReqOpts) -> (Option<Vec<u8>>, Option<Response>, Vec<String>) {
    let n = retry.clamp(1, 10);
    let mut out = (None, None, Vec::new());
    for _ in 0..n {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(0) as u64);
        let (_, body, resp, redirs) = request(vendor, opts, deadline).await;
        if resp.is_some() {
            return (body, resp, redirs);
        }
        out = (body, None, redirs);
    }
    out
}

/// Convenience used by DNS-over-HTTPS: status code and body.
pub async fn request_bytes(vendor: Option<&ArcVendor>, opts: &ReqOpts) -> io::Result<(u16, Vec<u8>)> {
    let (mut resp, _) = request_unsafe(vendor, opts).await?;
    let mut b = Vec::new();
    resp.body.read_to_end(&mut b).await?;
    Ok((resp.code, b))
}

// ---------------------------------------------------------------- netcat

/// `vendors.NetCat`
pub async fn netcat(vendor: Option<&ArcVendor>, addr: &str, data: &[u8], network: Network, deadline: Instant) -> io::Result<Vec<u8>> {
    let fut = async {
        match vendor {
            Some(v) => {
                if v.status() != Status::Operational {
                    return Err(io::Error::new(io::ErrorKind::Other, "proxy is not ready"));
                }
                v.dial_tcp(addr, network).await
            }
            None => Ok(Box::new(crate::net::dial_addr(addr, network).await?) as BoxStream),
        }
    };
    let mut conn = match tokio::time::timeout_at(deadline.into(), fut).await {
        Ok(r) => r?,
        Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "dial tcp: i/o timeout")),
    };
    match tokio::time::timeout_at(deadline.into(), conn.write_all(data)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "write timeout: i/o timeout")),
    }
    let mut buf = Vec::new();
    let mut tmp = vec![0u8; 16 * 1024];
    loop {
        match tokio::time::timeout_at(deadline.into(), conn.read(&mut tmp)).await {
            Err(_) => return Ok(buf),
            Ok(Ok(0)) => return Ok(buf),
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(e)) => {
                if !buf.is_empty() {
                    return Ok(buf);
                }
                return Err(e);
            }
        }
    }
}

/// `vendors.NetCatWithRetry`
pub async fn netcat_with_retry(vendor: Option<&ArcVendor>, retry: i64, timeout_ms: i64, addr: &str, data: &[u8], network: Network) -> (Vec<u8>, Option<String>) {
    let n = retry.clamp(1, 10);
    let mut err = Some("request not send".to_string());
    let mut ret = Vec::new();
    for _ in 0..n {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(0) as u64);
        match netcat(vendor, addr, data, network, deadline).await {
            Ok(b) => {
                return (b, None);
            }
            Err(e) => {
                ret = Vec::new();
                err = Some(e.to_string());
            }
        }
    }
    (ret, err)
}

// ---------------------------------------------------------------- cookies

#[derive(Clone, Debug, Default)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub quoted: bool,
    pub path: String,
    pub domain: String,
    pub raw_expires: String,
    pub max_age: i64,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: i64,
    pub partitioned: bool,
    pub raw: String,
    pub unparsed: Vec<String>,
}

/// Go `readSetCookies` (simplified).
pub fn parse_set_cookies(headers: &[(String, Vec<String>)]) -> Vec<Cookie> {
    let mut out = Vec::new();
    for (k, vals) in headers {
        if k != "Set-Cookie" {
            continue;
        }
        for line in vals {
            let mut parts = line.trim().split(';');
            let Some(first) = parts.next() else { continue };
            let Some((name, value)) = first.split_once('=') else { continue };
            let name = name.trim();
            if name.is_empty() {
                continue;
            }
            let mut v = value.trim().to_string();
            let mut quoted = false;
            if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
                v = v[1..v.len() - 1].to_string();
                quoted = true;
            }
            let mut c = Cookie { name: name.into(), value: v, quoted, raw: line.clone(), ..Default::default() };
            for p in parts {
                let p = p.trim();
                if p.is_empty() {
                    continue;
                }
                let (a, val) = p.split_once('=').unwrap_or((p, ""));
                let lower = a.trim().to_ascii_lowercase();
                let val = val.trim();
                match lower.as_str() {
                    "samesite" => {
                        c.same_site = match val.to_ascii_lowercase().as_str() {
                            "lax" => 2,
                            "strict" => 3,
                            "none" => 4,
                            _ => 1,
                        }
                    }
                    "secure" => c.secure = true,
                    "httponly" => c.http_only = true,
                    "partitioned" => c.partitioned = true,
                    "domain" => c.domain = val.into(),
                    "max-age" => {
                        if let Ok(n) = val.parse::<i64>() {
                            c.max_age = if n <= 0 { -1 } else { n };
                        } else {
                            c.unparsed.push(p.into());
                        }
                    }
                    "expires" => c.raw_expires = val.into(),
                    "path" => c.path = val.into(),
                    _ => c.unparsed.push(p.into()),
                }
            }
            out.push(c);
        }
    }
    out
}

// ---------------------------------------------------------------- upload

/// Streamed chunked POST used by the upload speed test: writes `pattern`
/// every 10ms, counting accepted bytes, until `deadline`.
pub async fn upload_chunked(
    vendor: &ArcVendor,
    url: &str,
    counter: &std::sync::atomic::AtomicU64,
    pattern: &[u8],
    deadline: Instant,
    stop: &std::sync::atomic::AtomicBool,
) -> io::Result<()> {
    use std::sync::atomic::Ordering;
    let u = crate::gourl::parse(url).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut c = tokio::time::timeout_at(deadline.into(), connect(Some(vendor), &u, Network::Tcp, ""))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "context deadline exceeded"))??;
    let mut head = build_head(
        "POST",
        &u,
        &[("Content-Type".into(), "application/octet-stream".into())],
        None,
        true,
    );
    head.truncate(head.len() - 2);
    head.push_str("Transfer-Encoding: chunked\r\n\r\n");
    // Go writes Transfer-Encoding before the other headers; servers don't care.
    let mut chunk = Vec::with_capacity(pattern.len() + 16);
    chunk.extend_from_slice(format!("{:x}\r\n", pattern.len()).as_bytes());
    chunk.extend_from_slice(pattern);
    chunk.extend_from_slice(b"\r\n");
    let (mut rd, mut wr) = tokio::io::split(&mut c.io);
    let w = async {
        wr.write_all(head.as_bytes()).await?;
        // time.NewTicker: the first chunk goes out after one period
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + Duration::from_millis(10), Duration::from_millis(10));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if stop.load(Ordering::Relaxed) {
                return Ok::<(), io::Error>(());
            }
            wr.write_all(&chunk).await?;
            counter.fetch_add(pattern.len() as u64, Ordering::Relaxed);
        }
    };
    // Go's RoundTrip returns as soon as the server answers (an early 403, a
    // 413 ...) and the caller then closes the body pipe, so nothing more is
    // sent or counted on this request.
    let r = async {
        let mut buf = [0u8; 4096];
        let mut seen: Vec<u8> = Vec::new();
        loop {
            let n = rd.read(&mut buf).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF"));
            }
            seen.extend_from_slice(&buf[..n]);
            while let Some(end) = seen.windows(4).position(|x| x == b"\r\n\r\n") {
                // interim 1xx responses are skipped, as net/http does
                let interim = seen.len() >= 10 && seen.starts_with(b"HTTP/") && seen[9] == b'1' && !seen[9..].starts_with(b"101");
                if !interim {
                    return Ok::<(), io::Error>(());
                }
                seen.drain(..end + 4);
            }
            if seen.len() > 64 * 1024 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP response"));
            }
        }
    };
    let both = async {
        tokio::select! {
            r = w => r,
            r = r => r,
        }
    };
    match tokio::time::timeout_at(deadline.into(), both).await {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "context deadline exceeded")),
    }
}
