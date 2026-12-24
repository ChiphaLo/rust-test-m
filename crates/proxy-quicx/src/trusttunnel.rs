//! TrustTunnel (mihomo adapter/outbound/trusttunnel.go, transport/trusttunnel):
//! HTTP/2 CONNECT over TLS, or HTTP/3 CONNECT with `quic: true`. UDP rides
//! a CONNECT to the magic authority `_udp2` with length-prefixed packets.
//! A pool of clients (max-connections / min-streams / max-streams) spreads
//! streams over physical connections; `health-check` probes `_check`.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use bytes::Bytes;
use parking_lot::Mutex;
use proxy_core::dialer::{connect_tcp, resolve_udp, DialOpts};
use proxy_core::outbound::io_err;
use proxy_core::tls::{TlsClient, TlsOptions};
use proxy_core::{Address, ArcOutbound, BoxDatagram, BoxStream, Datagram, OptError, OptResult, Opts, Outbound, OutboundInfo};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

use crate::h2tunnel::{self, H2Tunnel};
use crate::h3::{self, FrameReader, FrameWriter, H3Conn, H3Stream};
use crate::quic::{self, QuicConn, QuicParams};

const UDP_MAGIC: &str = "_udp2";
const CHECK_MAGIC: &str = "_check";
const APP_NAME: &str = "mihomo";
const HEALTH_CHECK_TIMEOUT: Duration = Duration::from_secs(7);
const QUIC_MAX_IDLE: Duration = Duration::from_secs(2 * (30 + 7));

fn os() -> &'static str {
    std::env::consts::OS
}
fn tcp_user_agent() -> String {
    format!("{} {APP_NAME}/1.10.0", os())
}
fn udp_user_agent() -> String {
    format!("{} {UDP_MAGIC}", os())
}

struct Config {
    server: String,
    port: u16,
    auth: String,
    dial: DialOpts,
    tls: TlsClient,
    tls_host: String,
    quic: bool,
    alpn: Vec<String>,
    cc: String,
    cwnd: i64,
    bbr_profile: String,
    health_check: bool,
}

pub struct TrustTunnel {
    info: OutboundInfo,
    pool: Pool,
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let name = o.req_str("name")?;
    let server = o.req_str("server")?;
    let port = o.req_port("port")?;
    let user = o.string("username")?;
    let pass = o.string("password")?;
    let quic = o.flag("quic")?;
    let mut alpn = o.str_list("alpn")?;
    let want = if quic { "h3" } else { "h2" };
    if alpn.is_empty() {
        alpn = vec![want.to_string()];
    } else if !alpn.iter().any(|a| a == want) {
        return Err(OptError(format!("require alpn {want}")));
    }
    if let Some(ech) = o.map("ech-opts")? {
        if ech.flag("enable")? {
            // ech.go parses the config like mihomo before ECH is used
            let c = ech.string("config")?;
            if !c.is_empty() {
                base64::engine::general_purpose::STANDARD
                    .decode(c.as_bytes())
                    .map_err(|e| OptError(format!("base64 decode ech config string failed: {e}")))?;
            }
            let _ = ech.string("query-server-name")?;
            log::warn!("[TrustTunnel]({name}) ech-opts is not supported natively; connecting without ECH");
        }
    }
    let mut topts = TlsOptions::from_opts(o, "sni")?;
    let tls_host = if topts.server_name.is_empty() { server.clone() } else { topts.server_name.clone() };
    topts.server_name = tls_host.clone();
    topts.alpn = alpn.clone();
    let tls = topts.build()?;
    let authority = proxy_core::addr::join_host_port(&server, port);
    let cfg = Arc::new(Config {
        server: server.clone(),
        port,
        auth: format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))),
        dial: DialOpts::from_opts(o)?,
        tls,
        tls_host,
        quic,
        alpn,
        cc: o.string("congestion-controller")?,
        cwnd: o.int_or("cwnd", 0)?,
        bbr_profile: o.string("bbr-profile")?,
        health_check: o.flag("health-check")?,
    });
    let mut max_conns = o.int_or("max-connections", 0)?;
    let mut min_streams = o.int_or("min-streams", 0)?;
    let max_streams = o.int_or("max-streams", 0)?;
    if max_conns == 0 && min_streams == 0 && max_streams == 0 {
        max_conns = 8;
        min_streams = 5;
    }
    let pool = Pool { cfg: cfg.clone(), max_conns, min_streams, max_streams, clients: Mutex::new(vec![Client::new(cfg)]) };
    Ok(Arc::new(TrustTunnel {
        info: OutboundInfo { name, addr: authority, kind: "TrustTunnel", udp: o.flag("udp")? },
        pool,
    }))
}

// ------------------------------------------------------------- pool

struct Pool {
    cfg: Arc<Config>,
    max_conns: i64,
    min_streams: i64,
    max_streams: i64,
    clients: Mutex<Vec<Arc<Client>>>,
}

impl Pool {
    /// transport/trusttunnel PoolClient.getClient.
    fn get(&self) -> Arc<Client> {
        let mut clients = self.clients.lock();
        let mut best: Option<&Arc<Client>> = None;
        for c in clients.iter() {
            if best.map(|b| c.count.load(Ordering::Relaxed) < b.count.load(Ordering::Relaxed)).unwrap_or(true) {
                best = Some(c);
            }
        }
        if let Some(b) = best {
            let n = b.count.load(Ordering::Relaxed);
            if n == 0 {
                return b.clone();
            }
            if self.max_conns > 0 {
                if clients.len() as i64 >= self.max_conns || n < self.min_streams {
                    return b.clone();
                }
            } else if self.max_streams > 0 && n < self.max_streams {
                return b.clone();
            }
        }
        let c = Client::new(self.cfg.clone());
        clients.push(c.clone());
        c
    }
}

// ------------------------------------------------------------- client

enum Transport {
    H2(h2::client::SendRequest<Bytes>, tokio::task::JoinHandle<()>),
    H3(Arc<H3Holder>),
}

struct H3Holder {
    h3: Arc<H3Conn>,
    _quic: QuicConn,
}

/// One mihomo trusttunnel.Client: a round tripper (one physical HTTP/2 or
/// HTTP/3 connection, re-dialed when it dies) plus its stream count.
struct Client {
    cfg: Arc<Config>,
    count: Arc<AtomicI64>,
    transport: tokio::sync::Mutex<Option<Transport>>,
    hc_deadline: Mutex<Option<Instant>>,
    hc_started: std::sync::Once,
}

struct CountGuard(Arc<AtomicI64>);
impl Drop for CountGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Client {
    fn new(cfg: Arc<Config>) -> Arc<Client> {
        Arc::new(Client {
            cfg,
            count: Arc::new(AtomicI64::new(0)),
            transport: tokio::sync::Mutex::new(None),
            hc_deadline: Mutex::new(None),
            hc_started: std::sync::Once::new(),
        })
    }

    fn start(self: &Arc<Self>) {
        if !self.cfg.health_check {
            return;
        }
        self.hc_started.call_once(|| {
            *self.hc_deadline.lock() = Some(Instant::now() + HEALTH_CHECK_TIMEOUT);
            let weak = Arc::downgrade(self);
            tokio::spawn(health_loop(weak));
        });
    }

    fn reset_timer(&self) {
        let mut d = self.hc_deadline.lock();
        if d.is_some() {
            *d = Some(Instant::now() + HEALTH_CHECK_TIMEOUT);
        }
    }

    async fn dial_h2(&self) -> io::Result<Transport> {
        let tcp = connect_tcp(&self.cfg.server, self.cfg.port, &self.cfg.dial).await?;
        let tls = self.cfg.tls.connect(&self.cfg.tls_host, tcp).await?;
        let (sr, task) = h2tunnel::handshake(tls).await?;
        Ok(Transport::H2(sr, task))
    }

    async fn dial_h3(&self) -> io::Result<Transport> {
        let params = QuicParams {
            max_idle: QUIC_MAX_IDLE,
            cc: quic::cc_factory(&self.cfg.cc, self.cfg.cwnd, &self.cfg.bbr_profile),
            ..Default::default()
        };
        let mut client = quic::rustls_quic_config(&self.cfg.tls.config, &self.cfg.alpn)?;
        client.transport_config(Arc::new(params.transport()));
        let q = quic::connect(quic::DialSpec {
            server: &self.cfg.server,
            port: self.cfg.port,
            dial: &self.cfg.dial,
            server_name: self.cfg.tls.name_for(&self.cfg.tls_host),
            client,
            cid_len: 4,
            v2: false,
        })
        .await?;
        let h3 = H3Conn::new(q.conn.clone(), &[(h3::SETTING_MAX_FIELD_SECTION_SIZE, 10 << 20)]).await?;
        Ok(Transport::H3(Arc::new(H3Holder { h3, _quic: q })))
    }

    /// Get a live transport: an h2 sender ready for a stream, or the h3 conn.
    async fn transport(&self) -> io::Result<Transport> {
        let mut t = self.transport.lock().await;
        for attempt in 0..2 {
            let alive = match t.as_mut() {
                Some(Transport::H2(sr, _)) => {
                    let sr2 = sr.clone();
                    match sr2.ready().await {
                        Ok(ready) => return Ok(Transport::H2(ready, tokio::spawn(async {}))),
                        Err(_) => false,
                    }
                }
                Some(Transport::H3(h)) => {
                    if !h.h3.is_closed() {
                        return Ok(Transport::H3(h.clone()));
                    }
                    false
                }
                None => false,
            };
            if !alive {
                if let Some(Transport::H2(_, task)) = t.take() {
                    task.abort();
                }
                if attempt == 1 {
                    break;
                }
                *t = Some(if self.cfg.quic { self.dial_h3().await? } else { self.dial_h2().await? });
            }
        }
        Err(io_err("trusttunnel: no usable connection"))
    }

    /// Send a CONNECT for `authority` and return the tunnel without waiting
    /// for the response (mihomo returns on GotConn).
    async fn connect(self: &Arc<Self>, authority: &str, ua: &str) -> io::Result<BoxStream> {
        self.start();
        let tr = self.transport().await?;
        self.count.fetch_add(1, Ordering::Relaxed);
        let guard = CountGuard(self.count.clone());
        let weak = Arc::downgrade(self);
        let on_ok = move |status: u16| {
            if status == 200 {
                if let Some(c) = weak.upgrade() {
                    c.reset_timer();
                }
            }
        };
        match tr {
            Transport::H2(mut sr, _) => {
                let req = connect_request(authority, ua, &self.cfg.auth)?;
                let (resp, send) = sr.send_request(req, false).map_err(h2tunnel::h2err)?;
                let mut t = H2Tunnel::new(send, resp, Some(Box::new(on_ok)));
                t.guard = Some(Box::new(guard));
                Ok(Box::new(t))
            }
            Transport::H3(h) => {
                let fields = [
                    (":authority", authority),
                    (":method", "CONNECT"),
                    ("user-agent", ua),
                    ("proxy-authorization", self.cfg.auth.as_str()),
                    ("accept-encoding", "gzip"),
                ];
                let (send, recv) = h.h3.send_request(&fields, false).await?;
                Ok(Box::new(LazyH3 {
                    stream: H3Stream { reader: FrameReader::new(recv), writer: FrameWriter::new(send), _keep: Some(h.clone()) },
                    state: LazyState::Pending,
                    on_ok: Some(Box::new(on_ok)),
                    _guard: guard,
                }))
            }
        }
    }

    async fn health_check(&self) -> io::Result<()> {
        let tr = self.transport().await?;
        let ua = os();
        let status = match tr {
            Transport::H2(mut sr, _) => {
                let mut req = connect_request(CHECK_MAGIC, ua, &self.cfg.auth)?;
                // no request body: Go sends END_STREAM and no accept-encoding change
                let _ = &mut req;
                let (resp, _send) = sr.send_request(req, true).map_err(h2tunnel::h2err)?;
                resp.await.map_err(h2tunnel::h2err)?.status().as_u16()
            }
            Transport::H3(h) => {
                let fields = [
                    (":authority", CHECK_MAGIC),
                    (":method", "CONNECT"),
                    ("user-agent", ua),
                    ("proxy-authorization", self.cfg.auth.as_str()),
                    ("accept-encoding", "gzip"),
                ];
                let (_send, recv) = h.h3.send_request(&fields, true).await?;
                FrameReader::new(recv).read_response().await?.status
            }
        };
        if status != 200 {
            return Err(io_err(format!("unexpected status code: {status}")));
        }
        Ok(())
    }
}

async fn health_loop(weak: Weak<Client>) {
    loop {
        let deadline = match weak.upgrade() {
            Some(c) => match *c.hc_deadline.lock() {
                Some(d) => d,
                None => return,
            },
            None => return,
        };
        tokio::time::sleep_until(deadline).await;
        let Some(c) = weak.upgrade() else { return };
        let due = c.hc_deadline.lock().map(|d| d <= Instant::now()).unwrap_or(false);
        if !due {
            continue;
        }
        let _ = tokio::time::timeout(HEALTH_CHECK_TIMEOUT, c.health_check()).await;
        let mut d = c.hc_deadline.lock();
        *d = Some(Instant::now() + HEALTH_CHECK_TIMEOUT);
    }
}

fn connect_request(authority: &str, ua: &str, auth: &str) -> io::Result<http::Request<()>> {
    let uri = http::Uri::builder()
        .authority(authority)
        .build()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(uri)
        .header("user-agent", ua)
        .header("proxy-authorization", auth)
        .header("accept-encoding", "gzip")
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
}

// ------------------------------------------------- lazy HTTP/3 response

enum LazyState {
    Pending,
    Ready,
    Failed(String),
}

/// An HTTP/3 CONNECT stream whose response is read on the first read.
struct LazyH3 {
    stream: H3Stream,
    state: LazyState,
    on_ok: Option<Box<dyn FnOnce(u16) + Send + Sync>>,
    _guard: CountGuard,
}

impl AsyncRead for LazyH3 {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<io::Result<()>> {
        use std::task::Poll;
        let this = &mut *self;
        loop {
            match &this.state {
                LazyState::Ready => return std::pin::Pin::new(&mut this.stream).poll_read(cx, buf),
                LazyState::Failed(e) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionRefused, e.clone()))),
                LazyState::Pending => match std::task::ready!(this.stream.reader.poll_response(cx)) {
                    Ok(resp) => {
                        if let Some(f) = this.on_ok.take() {
                            f(resp.status);
                        }
                        this.state = if resp.status != 200 {
                            LazyState::Failed(format!("unexpected status code: {}", resp.status))
                        } else {
                            LazyState::Ready
                        };
                    }
                    Err(e) => this.state = LazyState::Failed(e.to_string()),
                },
            }
        }
    }
}

impl AsyncWrite for LazyH3 {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

// ------------------------------------------------------------- outbound

#[async_trait]
impl Outbound for TrustTunnel {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        let c = self.pool.get();
        c.connect(&dst.to_string(), &tcp_user_agent()).await
    }

    async fn dial_udp(&self, _dst: &Address) -> io::Result<BoxDatagram> {
        let c = self.pool.get();
        let s = c.connect(UDP_MAGIC, &udp_user_agent()).await?;
        let (r, w) = tokio::io::split(s);
        Ok(Box::new(TtPacket {
            r: tokio::sync::Mutex::new((r, vec![0u8; 64])),
            w: tokio::sync::Mutex::new(w),
            dial: self.pool.cfg.dial.clone(),
        }))
    }
}

type Half<T> = T;

struct TtPacket {
    r: tokio::sync::Mutex<(Half<tokio::io::ReadHalf<BoxStream>>, Vec<u8>)>,
    w: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    dial: DialOpts,
}

pub fn parse16_ip(b: &[u8; 16]) -> IpAddr {
    if b[..12].iter().all(|&x| x == 0) && !(b[12] == 0 && b[13] == 0 && b[14] == 0 && b[15] == 1) {
        IpAddr::from([b[12], b[13], b[14], b[15]])
    } else {
        IpAddr::V6(Ipv6Addr::from(*b))
    }
}

pub fn padding_ip(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V6(v6) => v6.octets(),
        IpAddr::V4(v4) => {
            let mut b = [0u8; 16];
            b[12..].copy_from_slice(&v4.octets());
            b
        }
    }
}

/// clientPacketConn.writePacketToServer framing.
pub fn encode_client_packet(dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let app = APP_NAME.as_bytes();
    let len = 16 + 2 + 16 + 2 + 1 + app.len() + payload.len();
    let mut v = Vec::with_capacity(4 + len);
    v.extend_from_slice(&(len as u32).to_be_bytes());
    v.extend_from_slice(&[0u8; 18]);
    v.extend_from_slice(&padding_ip(dst.ip()));
    v.extend_from_slice(&dst.port().to_be_bytes());
    v.push(app.len() as u8);
    v.extend_from_slice(app);
    v.extend_from_slice(payload);
    v
}

#[async_trait]
impl Datagram for TtPacket {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        let sa = resolve_udp(dst, &self.dial).await?;
        let pkt = encode_client_packet(sa, buf);
        let mut w = self.w.lock().await;
        w.write_all(&pkt).await?;
        Ok(buf.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut g = self.r.lock().await;
        let (r, scratch) = &mut *g;
        let mut h = [0u8; 4 + 16 + 2 + 16 + 2];
        r.read_exact(&mut h).await?;
        let len = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) as usize;
        let mut ip = [0u8; 16];
        ip.copy_from_slice(&h[4..20]);
        let port = u16::from_be_bytes([h[20], h[21]]);
        let plen = len.checked_sub(36).ok_or_else(|| io_err(format!("invalid udp length: {len}")))?;
        let n = plen.min(buf.len());
        r.read_exact(&mut buf[..n]).await?;
        let mut rest = plen - n;
        while rest > 0 {
            let k = rest.min(scratch.len());
            r.read_exact(&mut scratch[..k]).await?;
            rest -= k;
        }
        Ok((n, Address::Ip(SocketAddr::new(parse16_ip(&ip), port))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_framing() {
        let p = encode_client_packet("1.2.3.4:53".parse().unwrap(), b"hi");
        assert_eq!(&p[..4], &(16u32 + 2 + 16 + 2 + 1 + 6 + 2).to_be_bytes());
        assert_eq!(&p[4..22], &[0u8; 18]);
        assert_eq!(&p[22..38], &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4]);
        assert_eq!(&p[38..40], &53u16.to_be_bytes());
        assert_eq!(p[40], 6);
        assert_eq!(&p[41..47], b"mihomo");
        assert_eq!(&p[47..], b"hi");
        let mut one = [0u8; 16];
        one[15] = 1;
        assert_eq!(parse16_ip(&one), "::1".parse::<IpAddr>().unwrap());
        assert_eq!(parse16_ip(&padding_ip("9.8.7.6".parse().unwrap())), "9.8.7.6".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn options() {
        let v = proxy_core::value::parse_yaml("{name: t, server: 1.2.3.4, port: 443, alpn: [http/1.1]}").unwrap();
        assert!(parse(&Opts::new(&v)).is_err());
        let v = proxy_core::value::parse_yaml("{name: t, server: 1.2.3.4, port: 443, quic: true, alpn: [h2]}").unwrap();
        assert!(parse(&Opts::new(&v)).is_err());
        let v = proxy_core::value::parse_yaml("{name: t, server: 1.2.3.4, port: 443, username: u, password: p}").unwrap();
        let o = parse(&Opts::new(&v)).unwrap();
        assert_eq!(o.info().kind, "TrustTunnel");
        assert!(!o.info().udp);
        let r = connect_request("_udp2", "linux _udp2", "Basic x").unwrap();
        assert_eq!(r.uri().authority().unwrap().as_str(), "_udp2");
    }
}
