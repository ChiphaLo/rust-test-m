//! gRPC "gun" transport with mihomo's connection pool (transport/gun/gun.go):
//! streams of one outbound share HTTP/2 connections; `max-connections`,
//! `min-streams` and `max-streams` steer when a new connection is opened.

use std::io;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use h2::client::SendRequest;
use parking_lot::Mutex;

use proxy_core::BoxStream;

use super::h2conn::{h2err, H2Pipe, StatusCheck};
use super::{ServerDialer, TlsLayer};

pub struct GunConfig {
    pub service_name: String,
    pub user_agent: String,
    /// `:authority`
    pub host: String,
    pub ping_interval: i64,
}

/// One pooled `http.Transport`: a lazily (re)established HTTP/2 connection.
pub struct GunTransport {
    count: Arc<AtomicI64>,
    conn: tokio::sync::Mutex<Option<SendRequest<Bytes>>>,
}

pub struct GunClient {
    dialer: Arc<ServerDialer>,
    tls: Option<TlsLayer>,
    cfg: GunConfig,
    path: String,
    max_connections: i64,
    min_streams: i64,
    max_streams: i64,
    transports: Mutex<Vec<Arc<GunTransport>>>,
}

pub fn service_name_to_path(s: &str) -> String {
    if s.starts_with('/') {
        s.to_string()
    } else {
        format!("/{s}/Tun")
    }
}

impl GunClient {
    pub fn new(dialer: Arc<ServerDialer>, tls: Option<TlsLayer>, cfg: GunConfig, max_connections: i64, min_streams: i64, max_streams: i64) -> GunClient {
        let (mut mc, ms, mx) = (max_connections, min_streams, max_streams);
        if mc == 0 && ms == 0 && mx == 0 {
            mc = 1;
        }
        let service = if cfg.service_name.is_empty() { "GunService".to_string() } else { cfg.service_name.clone() };
        GunClient { dialer, tls, path: service_name_to_path(&service), cfg, max_connections: mc, min_streams: ms, max_streams: mx, transports: Mutex::new(Vec::new()) }
    }

    /// `Client.getTransport`
    fn get_transport(&self) -> Arc<GunTransport> {
        let mut ts = self.transports.lock();
        let mut best: Option<&Arc<GunTransport>> = None;
        for t in ts.iter() {
            if best.map(|b| t.count.load(Ordering::Relaxed) < b.count.load(Ordering::Relaxed)).unwrap_or(true) {
                best = Some(t);
            }
        }
        let new = || Arc::new(GunTransport { count: Arc::new(AtomicI64::new(0)), conn: tokio::sync::Mutex::new(None) });
        let Some(b) = best.cloned() else {
            let t = new();
            ts.push(t.clone());
            return t;
        };
        let n = b.count.load(Ordering::Relaxed);
        if n == 0 {
            return b;
        }
        if self.max_connections > 0 {
            if ts.len() as i64 >= self.max_connections || n < self.min_streams {
                return b;
            }
        } else if self.max_streams > 0 && n < self.max_streams {
            return b;
        }
        let t = new();
        ts.push(t.clone());
        t
    }

    async fn new_conn(&self) -> io::Result<SendRequest<Bytes>> {
        let raw = self.dialer.tcp().await?;
        let io = match &self.tls {
            None => raw,
            Some(t) => {
                let (s, alpn) = t.handshake(raw).await?;
                if !t.security.is_none() {
                    // shadowtls / restls / reality / jls: no negotiated ALPN to check
                    return super::h2conn::handshake(s).await;
                }
                let p = alpn.map(|a| String::from_utf8_lossy(&a).into_owned()).unwrap_or_default();
                if p != "h2" {
                    return Err(io::Error::other(format!("http2: unexpected ALPN protocol {p}, want h2")));
                }
                s
            }
        };
        super::h2conn::handshake(io).await
    }

    async fn sender(&self, t: &GunTransport) -> io::Result<SendRequest<Bytes>> {
        let mut g = t.conn.lock().await;
        if let Some(sr) = g.as_ref() {
            let sr = sr.clone();
            if let Ok(sr) = sr.ready().await {
                return Ok(sr);
            }
        }
        let sr = self.new_conn().await?;
        let sr = sr.ready().await.map_err(h2err)?;
        *g = Some(sr.clone());
        Ok(sr)
    }

    pub async fn dial(&self) -> io::Result<BoxStream> {
        let t = self.get_transport();
        t.count.fetch_add(1, Ordering::Relaxed);
        let count = t.count.clone();
        let dec = move || {
            count.fetch_sub(1, Ordering::Relaxed);
        };
        let mut sr = match self.sender(&t).await {
            Ok(s) => s,
            Err(e) => {
                dec();
                return Err(io::Error::new(e.kind(), format!("{}:{} connect error: {e}", self.dialer.server, self.dialer.port)));
            }
        };
        let ua = if self.cfg.user_agent.is_empty() { "grpc-go/1.36.0" } else { &self.cfg.user_agent };
        let req = http::Request::builder()
            .method("POST")
            .uri(format!("https://{}{}", self.cfg.host, self.path))
            .header("content-type", "application/grpc")
            .header("user-agent", ua)
            .body(())
            .map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
            });
        let req = match req {
            Ok(r) => r,
            Err(e) => {
                dec();
                return Err(e);
            }
        };
        let (resp, send) = match sr.send_request(req, false) {
            Ok(v) => v,
            Err(e) => {
                dec();
                return Err(h2err(e));
            }
        };
        let _ = self.cfg.ping_interval;
        Ok(Box::new(H2Pipe::new(Some(send), resp, StatusCheck::None, true).on_drop(Box::new(dec))))
    }
}
