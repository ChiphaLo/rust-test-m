//! quinn plumbing shared by hysteria2 / tuic / hysteria: client configs with
//! quic-go equivalent parameters, single-use endpoints on sockets created by
//! the proxy-core dialer (interface / routing-mark aware), optional obfs /
//! port-hopping socket, 0-RTT dialing and stream adapters.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use quinn::congestion::ControllerFactory;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{Connection, Endpoint, EndpointConfig, IdleTimeout, MtuDiscoveryConfig, RecvStream, SendStream, TokioRuntime, TransportConfig, VarInt, ZeroRttAccepted};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use proxy_core::dialer::{self, DialOpts};
use proxy_core::opts::{OptError, OptResult};
use proxy_core::tls::TlsOptions;

use crate::socket::{Hop, Obfs, ObfsSocket};

/// quic-go `Config` fields we mirror.
#[derive(Clone)]
pub struct QuicParams {
    pub stream_window: u64,
    pub conn_window: u64,
    pub idle: Duration,
    pub keepalive: Option<Duration>,
    pub max_bidi: u64,
    pub max_uni: u64,
    pub datagrams: bool,
    pub mtu_discovery: bool,
    pub max_datagram_frame: Option<u64>,
}

impl Default for QuicParams {
    fn default() -> Self {
        QuicParams {
            stream_window: 8 << 20,
            conn_window: 20 << 20,
            idle: Duration::from_secs(30),
            keepalive: None,
            max_bidi: 100,
            max_uni: 100,
            datagrams: true,
            mtu_discovery: true,
            max_datagram_frame: None,
        }
    }
}

impl QuicParams {
    pub fn transport(&self, cc: Arc<dyn ControllerFactory + Send + Sync>) -> TransportConfig {
        let mut t = TransportConfig::default();
        let v = |x: u64| VarInt::from_u64(x.min((1 << 62) - 1)).unwrap();
        t.stream_receive_window(v(self.stream_window.max(1)));
        t.receive_window(v(self.conn_window.max(1)));
        // generous send buffer for bulk uploads (quic-go has no limit)
        t.send_window((self.conn_window.max(self.stream_window)).max(16 << 20));
        t.max_concurrent_bidi_streams(v(self.max_bidi));
        t.max_concurrent_uni_streams(v(self.max_uni));
        t.max_idle_timeout(IdleTimeout::try_from(self.idle).ok());
        t.keep_alive_interval(self.keepalive);
        if self.datagrams {
            let rb = self.max_datagram_frame.map(|x| x as usize).unwrap_or(65535).max(1200);
            // receive buffer of datagrams in bytes (quinn advertises
            // max_datagram_frame_size from it, capped at 65535)
            t.datagram_receive_buffer_size(Some((rb).max(4 << 20)));
            t.datagram_send_buffer_size(4 << 20);
        } else {
            t.datagram_receive_buffer_size(None);
        }
        if self.mtu_discovery {
            t.mtu_discovery_config(Some(MtuDiscoveryConfig::default()));
        } else {
            t.mtu_discovery_config(None);
        }
        t.initial_mtu(1200);
        t.congestion_controller_factory(cc);
        t
    }
}

/// rustls config for QUIC from the standard options.
pub fn tls_config(tls: &TlsOptions, alpn: &[String], early: bool, sni: bool) -> OptResult<QuicCrypto> {
    let client = tls.build()?;
    let alpn: Vec<Vec<u8>> = alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    let mut cfg = (*client.config).clone();
    adjust(&mut cfg, &alpn, sni);
    // mihomo's hysteria/hysteria2/tuic tls.Config has no ClientSessionCache:
    // every handshake is a full one and 0-RTT (DialEarly / reduce-rtt) never
    // actually carries early data. Mirror that.
    let _ = early;
    let q = QuicClientConfig::try_from(Arc::new(cfg)).map_err(|e| OptError(format!("quic tls: {e}")))?;
    Ok(QuicCrypto {
        base: Arc::new(q),
        ech: client.ech.map(|client| Arc::new(QuicEch { client, alpn, sni, cache: Default::default() })),
    })
}

fn adjust(cfg: &mut rustls::ClientConfig, alpn: &[Vec<u8>], sni: bool) {
    cfg.alpn_protocols = alpn.to_vec();
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.enable_early_data = false;
    cfg.enable_sni = sni;
}

/// The QUIC TLS config of an outbound; with `ech-opts`, the ECHConfigList is
/// fetched for every connection (mihomo `ech.Config.ClientHandle`).
#[derive(Clone)]
pub struct QuicCrypto {
    base: Arc<QuicClientConfig>,
    ech: Option<Arc<QuicEch>>,
}

struct QuicEch {
    client: Arc<proxy_core::tls::EchClient>,
    alpn: Vec<Vec<u8>>,
    sni: bool,
    cache: proxy_core::ech::EchCache<QuicClientConfig>,
}

impl QuicCrypto {
    pub fn from_config(base: Arc<QuicClientConfig>) -> QuicCrypto {
        QuicCrypto { base, ech: None }
    }

    /// The config for a handshake with SNI `name`.
    pub async fn get(&self, name: &str) -> io::Result<Arc<QuicClientConfig>> {
        let Some(e) = &self.ech else { return Ok(self.base.clone()) };
        let list = e.client.ech.config_list_for_dial(name).await?;
        e.cache.get_or_build(&list, |l| {
            let mut cfg = e.client.build(l)?;
            adjust(&mut cfg, &e.alpn, e.sni);
            QuicClientConfig::try_from(Arc::new(cfg)).map_err(|err| io::Error::other(format!("quic tls: {err}")))
        })
    }
}

/// How to build the UDP socket under the QUIC endpoint.
#[allow(clippy::large_enum_variant)]
pub enum SocketKind {
    Plain,
    Wrapped { obfs: Obfs, hop_ports: Vec<u16> },
}

pub struct Dialed {
    pub conn: Connection,
    pub endpoint: Endpoint,
    pub socket: Option<Arc<ObfsSocket>>,
    pub zero_rtt: Option<ZeroRttAccepted>,
    pub server: SocketAddr,
}

/// Dial a QUIC connection to `host:port` (resolved with the proxy-core dialer).
#[allow(clippy::too_many_arguments)]
pub async fn dial(
    host: &str,
    port: u16,
    dial: &DialOpts,
    kind: SocketKind,
    crypto: QuicCrypto,
    transport: TransportConfig,
    server_name: &str,
    early: bool,
) -> io::Result<Dialed> {
    let (sock, server) = dialer::udp_for_server(host, port, dial).await?;
    dial_socket(sock, server, host, kind, crypto, transport, server_name, early).await
}

/// Dial over an existing UDP socket (realm: the hole-punched one).
#[allow(clippy::too_many_arguments)]
pub async fn dial_socket(
    sock: tokio::net::UdpSocket,
    server: SocketAddr,
    host: &str,
    kind: SocketKind,
    crypto: QuicCrypto,
    transport: TransportConfig,
    server_name: &str,
    early: bool,
) -> io::Result<Dialed> {
    let name = server_name.trim_start_matches('[').trim_end_matches(']');
    let name = if name.is_empty() { host } else { name };
    let crypto = crypto.get(name).await?;
    let ep_cfg = EndpointConfig::default();
    let (endpoint, socket) = match kind {
        SocketKind::Plain => {
            let std = sock.into_std()?;
            (Endpoint::new(ep_cfg, None, std, Arc::new(TokioRuntime))?, None)
        }
        SocketKind::Wrapped { obfs, hop_ports } => {
            let hop = if hop_ports.is_empty() { None } else { Some(Hop::new(server.ip(), hop_ports, server.port())) };
            let s = ObfsSocket::new(sock, server, obfs, hop)?;
            (Endpoint::new_with_abstract_socket(ep_cfg, None, s.clone(), Arc::new(TokioRuntime))?, Some(s))
        }
    };
    let mut cc = quinn::ClientConfig::new(crypto);
    cc.transport_config(Arc::new(transport));
    let connecting = endpoint
        .connect_with(cc, server, name)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    if early {
        match connecting.into_0rtt() {
            Ok((conn, accepted)) => {
                return Ok(Dialed { conn, endpoint, socket, zero_rtt: Some(accepted), server });
            }
            Err(c) => {
                let conn = c.await.map_err(conn_err)?;
                return Ok(Dialed { conn, endpoint, socket, zero_rtt: None, server });
            }
        }
    }
    let conn = connecting.await.map_err(conn_err)?;
    Ok(Dialed { conn, endpoint, socket, zero_rtt: None, server })
}

pub fn conn_err(e: quinn::ConnectionError) -> io::Error {
    use quinn::ConnectionError::*;
    let kind = match &e {
        TimedOut => io::ErrorKind::TimedOut,
        Reset | ConnectionClosed(_) | ApplicationClosed(_) | LocallyClosed => io::ErrorKind::ConnectionAborted,
        _ => io::ErrorKind::Other,
    };
    let msg = e.to_string();
    io::Error::new(kind, proxy_core::ech::go_error_text(&msg).unwrap_or(msg))
}

pub fn write_err(e: quinn::WriteError) -> io::Error {
    io::Error::from(e)
}

pub fn alive(c: &Connection) -> bool {
    c.close_reason().is_none()
}

/// A bidirectional QUIC stream as an `AsyncRead + AsyncWrite` byte stream.
///
/// * `prefix`: bytes sent together with the first write (lazy request
///   header, hysteria2 `clientConn`); flushed alone on a read or shutdown
///   that happens before any write.
/// * `resp`: a response header parser run before the first read; returns
///   `Ok(Some(n))` once `n` header bytes are available, `Ok(None)` when more
///   bytes are needed.
pub type RespParser = fn(&[u8]) -> io::Result<Option<usize>>;

pub struct QStream {
    send: SendStream,
    recv: RecvStream,
    prefix: Option<Vec<u8>>,
    pending: Vec<u8>,
    pending_off: usize,
    pending_claim: usize,
    resp: Option<RespParser>,
    rbuf: Vec<u8>,
    rpos: usize,
}

impl QStream {
    pub fn new(send: SendStream, recv: RecvStream) -> QStream {
        QStream {
            send,
            recv,
            prefix: None,
            pending: Vec::new(),
            pending_off: 0,
            pending_claim: 0,
            resp: None,
            rbuf: Vec::new(),
            rpos: 0,
        }
    }
    pub fn with_prefix(mut self, p: Vec<u8>) -> Self {
        self.prefix = Some(p);
        self
    }
    pub fn with_response(mut self, parser: RespParser) -> Self {
        self.resp = Some(parser);
        self
    }
    /// Bytes already read past a response header.
    pub fn with_leftover(mut self, b: Vec<u8>) -> Self {
        self.rbuf = b;
        self.rpos = 0;
        self
    }

    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_off < self.pending.len() {
            let n = ready!(Pin::new(&mut self.send).poll_write(cx, &self.pending[self.pending_off..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pending_off += n;
        }
        self.pending = Vec::new();
        self.pending_off = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_flush_prefix(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(p) = self.prefix.take() {
            self.pending = p;
            self.pending_off = 0;
            self.pending_claim = 0;
        }
        self.poll_drain_pending(cx)
    }
}

impl AsyncWrite for QStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if let Some(mut p) = this.prefix.take() {
            p.extend_from_slice(buf);
            this.pending = p;
            this.pending_off = 0;
            this.pending_claim = buf.len();
        }
        if this.pending_off < this.pending.len() || !this.pending.is_empty() {
            ready!(this.poll_drain_pending(cx))?;
            let c = std::mem::take(&mut this.pending_claim);
            if c > 0 {
                return Poll::Ready(Ok(c));
            }
        }
        Pin::new(&mut this.send).poll_write(cx, buf).map_err(io::Error::from)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_flush_prefix(cx))?;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_flush_prefix(cx))?;
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

impl AsyncRead for QStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.prefix.is_some() || this.pending_off < this.pending.len() {
            // read before write: send the request header alone
            ready!(this.poll_flush_prefix(cx))?;
        }
        if let Some(parser) = this.resp {
            loop {
                if let Some(n) = parser(&this.rbuf[this.rpos..])? {
                    this.rpos += n;
                    this.resp = None;
                    break;
                }
                if this.rbuf.len() > 64 * 1024 {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "response header too long")));
                }
                let mut tmp = [0u8; 4096];
                let mut rb = ReadBuf::new(&mut tmp);
                ready!(Pin::new(&mut this.recv).poll_read(cx, &mut rb))?;
                if rb.filled().is_empty() {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                this.rbuf.extend_from_slice(rb.filled());
            }
        }
        if this.rpos < this.rbuf.len() {
            let n = (this.rbuf.len() - this.rpos).min(buf.remaining());
            buf.put_slice(&this.rbuf[this.rpos..this.rpos + n]);
            this.rpos += n;
            if this.rpos == this.rbuf.len() {
                this.rbuf = Vec::new();
                this.rpos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.recv).poll_read(cx, buf)
    }
}

/// Read a response header from `recv` with `parser`; returns leftover bytes.
pub async fn read_response(recv: &mut RecvStream, parser: RespParser) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    loop {
        if let Some(n) = parser(&buf)? {
            return Ok(buf.split_off(n));
        }
        if buf.len() > 64 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "response header too long"));
        }
        let mut tmp = [0u8; 4096];
        match recv.read(&mut tmp).await.map_err(io::Error::from)? {
            Some(n) => buf.extend_from_slice(&tmp[..n]),
            None => return Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }
}
