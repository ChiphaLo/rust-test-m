//! mekya (mihomo transport/mekya: client.go, bundle.go): mKCP packets
//! carried in HTTP POST bodies (polling), vmess `network: mekya`.

use std::io;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use bytes::{BufMut, Bytes, BytesMut};
use parking_lot::Mutex;
use rand::RngCore;
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

use proxy_core::{BoxStream, OptError, OptResult, Opts};

use super::h2conn::StatusCheck;
use super::mkcp::{self, PacketLink};
use super::xhttp::config::Req;
use super::xhttp::http::{Body, DialFn, HttpTransport, HttpVersion};
use super::{ServerDialer, TlsLayer};

/// `mekya-opts` (`MekyaOptions`)
#[derive(Clone, Debug, Default)]
pub struct Config {
    pub kcp: mkcp::Config,
    pub url: String,
    pub h2_pool_size: i64,
    pub max_write_delay: i64,
    pub max_request_size: i64,
    pub polling_interval_initial: i64,
}

impl Config {
    pub fn parse(m: &Opts<'_>) -> OptResult<Config> {
        // server-side only, but part of the option struct
        for k in ["max-write-size", "max-write-duration-ms", "max-simultaneous-write-connection", "packet-writing-buffer"] {
            let _ = m.int_or(k, 0)?;
        }
        Ok(Config {
            kcp: mkcp::Config::parse(&m.map_or_empty("kcp")?)?,
            url: m.string("url")?,
            h2_pool_size: m.int_or("h2-pool-size", 0)?,
            max_write_delay: m.int_or("max-write-delay", 0)?,
            max_request_size: m.int_or("max-request-size", 0)?,
            polling_interval_initial: m.int_or("polling-interval-initial", 0)?,
        })
    }
}

/// `normalizeURL`: (host[:port], path, raw query)
fn normalize_url(raw: &str) -> Result<(String, String, String), String> {
    if raw.is_empty() {
        return Err("mekya: empty url".into());
    }
    let (scheme, rest) = match raw.find("://") {
        Some(i) => (raw[..i].to_ascii_lowercase(), &raw[i + 3..]),
        None => match raw.strip_prefix("//") {
            Some(r) => (String::new(), r),
            // no authority: the whole string is a path
            None => (String::new(), ""),
        },
    };
    let scheme = if scheme.is_empty() { "https".to_string() } else { scheme };
    if scheme != "https" {
        return Err(format!("mekya: unsupported url scheme {scheme:?}"));
    }
    let rest = rest.split('#').next().unwrap_or("");
    let (hostpart, pq) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let host = hostpart.rsplit('@').next().unwrap_or("");
    if host.is_empty() {
        return Err("mekya: empty url host".into());
    }
    let (p, q) = match pq.split_once('?') {
        Some((p, q)) => (p, q),
        None => (pq, ""),
    };
    let path = crate::common::unescape(p, false).map_err(|e| e.to_string())?;
    Ok((host.to_string(), path, q.to_string()))
}

const MODE_UNKNOWN: u8 = 0;
const MODE_H2: u8 = 1;
const MODE_H1: u8 = 2;

/// `alpnAwareRoundTripper` with its h2 pool (`h2-pool-size`) and the
/// HTTP/1.1 fallback, chosen by the ALPN of the first connection.
struct RoundTripper {
    mode: AtomicU8,
    pending: Arc<Mutex<Option<BoxStream>>>,
    h2: Vec<Arc<HttpTransport>>,
    h1: Arc<HttpTransport>,
    next: AtomicUsize,
    dialer: Arc<ServerDialer>,
    tls: Option<TlsLayer>,
    probe: tokio::sync::Mutex<()>,
}

impl RoundTripper {
    fn new(dialer: Arc<ServerDialer>, tls: Option<TlsLayer>, pool: i64) -> RoundTripper {
        let pending: Arc<Mutex<Option<BoxStream>>> = Arc::new(Mutex::new(None));
        let (d2, t2, p2) = (dialer.clone(), tls.clone(), pending.clone());
        let dial: DialFn = Arc::new(move |_h2: bool| {
            let (d, t, p) = (d2.clone(), t2.clone(), p2.clone());
            Box::pin(async move {
                if let Some(c) = p.lock().take() {
                    return Ok(c);
                }
                let raw = d.tcp().await?;
                match t {
                    Some(t) => Ok(t.handshake(raw).await?.0),
                    None => Ok(raw),
                }
            })
        });
        let n = if pool >= 2 { pool as usize } else { 1 };
        let h2 = (0..n).map(|_| HttpTransport::new_with(HttpVersion::H2, dial.clone(), false)).collect();
        let h1 = HttpTransport::new_with(HttpVersion::H1, dial, false);
        RoundTripper { mode: AtomicU8::new(MODE_UNKNOWN), pending, h2, h1, next: AtomicUsize::new(0), dialer, tls, probe: tokio::sync::Mutex::new(()) }
    }

    async fn transport(&self) -> io::Result<Arc<HttpTransport>> {
        if self.mode.load(Ordering::Acquire) == MODE_UNKNOWN {
            let _g = self.probe.lock().await;
            if self.mode.load(Ordering::Acquire) == MODE_UNKNOWN {
                let raw = self.dialer.tcp().await?;
                let (s, alpn) = match &self.tls {
                    Some(t) => t.handshake(raw).await?,
                    None => (raw, None),
                };
                // no TLS state (plain or a security mode): HTTP/2
                let h1 = matches!(&alpn, Some(a) if a.as_slice() != b"h2");
                *self.pending.lock() = Some(s);
                self.mode.store(if h1 { MODE_H1 } else { MODE_H2 }, Ordering::Release);
            }
        }
        if self.mode.load(Ordering::Acquire) == MODE_H1 {
            return Ok(self.h1.clone());
        }
        let i = self.next.fetch_add(1, Ordering::Relaxed) % self.h2.len();
        Ok(self.h2[i].clone())
    }
}

pub struct MekyaClient {
    cfg: Config,
    host: String,
    path: String,
    query: Vec<(String, String)>,
    rt: Arc<RoundTripper>,
}

impl MekyaClient {
    /// `mekya.NewClient` with the vmess dial (`dialer` + `streamTLSConn`).
    pub fn new(cfg: Config, dialer: Arc<ServerDialer>, tls: Option<TlsLayer>) -> OptResult<MekyaClient> {
        let (host, path, q) = normalize_url(&cfg.url).map_err(OptError)?;
        let rt = Arc::new(RoundTripper::new(dialer, tls, cfg.h2_pool_size));
        Ok(MekyaClient { cfg, host, path, query: crate::common::parse_query(&q), rt })
    }

    /// `Client.Dial`: a new polling session carrying an mKCP connection.
    pub async fn dial(&self) -> io::Result<BoxStream> {
        let mut id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut id);
        let (wtx, wrx) = mpsc::channel::<Bytes>(256);
        let (rtx, rrx) = mpsc::channel::<Bytes>(256);
        let mut req = Req::new("POST", &self.host, &self.path);
        req.query = self.query.clone();
        req.header.set("X-Session-ID", &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(id));
        let run = Session {
            rt: self.rt.clone(),
            req,
            polling: self.cfg.polling_interval_initial.max(0) as u64,
            max_delay: self.cfg.max_write_delay.max(0) as u64,
            max_size: self.cfg.max_request_size,
            rtx,
        };
        let task = tokio::spawn(run.keep_running(wrx));
        let link = Arc::new(Link { w: wtx, r: tokio::sync::Mutex::new(rrx), task: Mutex::new(Some(task)) });
        let kcp = mkcp::dial(link.clone(), &self.cfg.kcp);
        Ok(Box::new(MekyaConn { kcp: Some(kcp), link }))
    }
}

struct Session {
    rt: Arc<RoundTripper>,
    req: Req,
    polling: u64,
    max_delay: u64,
    max_size: i64,
    rtx: mpsc::Sender<Bytes>,
}

impl Session {
    /// `keepRunning` / `runOnce`: one POST per polling interval (or
    /// `max-write-delay` after the first queued packet), bodies of
    /// u16-length-prefixed packets.
    async fn keep_running(self, mut wrx: mpsc::Receiver<Bytes>) {
        let mut next_write: Option<Bytes> = None;
        loop {
            let mut body = BytesMut::new();
            let mut deadline = tokio::time::Instant::now() + Duration::from_millis(self.polling);
            let mut seen = false;
            if let Some(p) = next_write.take() {
                seen = true;
                deadline = tokio::time::Instant::now() + Duration::from_millis(self.max_delay);
                // a packet larger than max-request-size on its own is dropped
                // (mihomo would retry it forever)
                let mut again = None;
                let _ = self.write_packet(&mut body, p, &mut again);
            }
            loop {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => break,
                    p = wrx.recv() => {
                        let Some(p) = p else { return };
                        if !seen {
                            seen = true;
                            deadline = tokio::time::Instant::now() + Duration::from_millis(self.max_delay);
                        }
                        if !self.write_packet(&mut body, p, &mut next_write) {
                            break;
                        }
                    }
                }
            }
            let (rt, req, rtx) = (self.rt.clone(), self.req.clone(), self.rtx.clone());
            let body = body.freeze();
            tokio::spawn(async move {
                let _ = round_trip(rt, req, body, rtx).await;
            });
        }
    }

    fn write_packet(&self, body: &mut BytesMut, p: Bytes, next: &mut Option<Bytes>) -> bool {
        if self.max_size > 0 && (body.len() + 2 + p.len()) as i64 > self.max_size {
            *next = Some(p);
            return false;
        }
        if p.len() > 0xffff {
            return false;
        }
        body.put_u16(p.len() as u16);
        body.extend_from_slice(&p);
        true
    }
}

async fn round_trip(rt: Arc<RoundTripper>, req: Req, body: Bytes, rtx: mpsc::Sender<Bytes>) -> io::Result<()> {
    let t = rt.transport().await?;
    let mut resp = t.round_trip(&req, Body::Full(body), StatusCheck::None).await?;
    loop {
        let mut h = [0u8; 2];
        resp.read_exact(&mut h).await?;
        let mut p = vec![0u8; u16::from_be_bytes(h) as usize];
        resp.read_exact(&mut p).await?;
        if rtx.send(Bytes::from(p)).await.is_err() {
            return Ok(());
        }
    }
}

/// `requestClientSession` as mKCP's packet link.
struct Link {
    w: mpsc::Sender<Bytes>,
    r: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Link {
    fn close(&self) {
        if let Some(t) = self.task.lock().take() {
            t.abort();
        }
    }
}

#[async_trait::async_trait]
impl PacketLink for Link {
    async fn send(&self, p: &[u8]) -> io::Result<()> {
        self.w.send(Bytes::copy_from_slice(p)).await.map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self.r.lock().await.recv().await {
            Some(p) => {
                let n = p.len().min(buf.len());
                buf[..n].copy_from_slice(&p[..n]);
                Ok(n)
            }
            None => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
}

/// `clientConn`: closing it closes the session, then the mKCP conn.
struct MekyaConn {
    kcp: Option<mkcp::KcpConn>,
    link: Arc<Link>,
}

impl Drop for MekyaConn {
    fn drop(&mut self) {
        self.link.close();
        self.kcp.take();
    }
}

impl tokio::io::AsyncRead for MekyaConn {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(self.kcp.as_mut().unwrap()).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for MekyaConn {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(self.kcp.as_mut().unwrap()).poll_write(cx, buf)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(self.kcp.as_mut().unwrap()).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(self.kcp.as_mut().unwrap()).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(normalize_url("https://a.b:8443/mekya?x=1").unwrap(), ("a.b:8443".into(), "/mekya".into(), "x=1".into()));
        assert_eq!(normalize_url("//h/p").unwrap().0, "h");
        assert_eq!(normalize_url("http://h/p").unwrap_err(), r#"mekya: unsupported url scheme "http""#);
        assert_eq!(normalize_url("").unwrap_err(), "mekya: empty url");
        assert_eq!(normalize_url("https:///x").unwrap_err(), "mekya: empty url host");
    }
}
