//! service/server.go `InitServer`: HTTP(S) listener, IP filter and the
//! gorilla-compatible websocket upgrade.

use std::io;
use std::sync::{Arc, OnceLock};

use base64::Engine;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::WebSocketStream;

use crate::config::{build, gcfg};
use crate::ipfilter::IpFilter;
use crate::protocol;
use crate::session::{self, SessionOpts};

// ------------------------------------------------------------------ TLS

static OVERRIDE_CERT: OnceLock<(String, String)> = OnceLock::new();
static CLIENT_CA: OnceLock<String> = OnceLock::new();

/// preconfigs.SetServerCertificate
pub fn set_server_certificate(crt: &str, key: &str) -> Result<(), String> {
    parse_pair(crt, key)?;
    let _ = OVERRIDE_CERT.set((crt.to_string(), key.to_string()));
    Ok(())
}

/// preconfigs.LoadClientCAFromPEM
pub fn load_client_ca(pem: &str) -> bool {
    let mut rd = pem.as_bytes();
    let certs: Vec<_> = rustls_pemfile::certs(&mut rd).filter_map(|c| c.ok()).collect();
    if certs.is_empty() {
        return false;
    }
    let mut store = rustls::RootCertStore::empty();
    let (ok, _) = store.add_parsable_certificates(certs);
    if ok == 0 {
        return false;
    }
    let _ = CLIENT_CA.set(pem.to_string());
    true
}

fn parse_pair(crt: &str, key: &str) -> Result<(Vec<rustls_pki_types::CertificateDer<'static>>, rustls_pki_types::PrivateKeyDer<'static>), String> {
    let mut rd = crt.as_bytes();
    let certs: Vec<_> = rustls_pemfile::certs(&mut rd).filter_map(|c| c.ok()).collect();
    if certs.is_empty() {
        return Err("tls: failed to find any PEM data in certificate input".into());
    }
    let mut rk = key.as_bytes();
    let key = rustls_pemfile::private_key(&mut rk).ok().flatten().ok_or_else(|| "tls: failed to find any PEM data in key input".to_string())?;
    Ok((certs, key))
}

#[derive(Debug)]
struct Resolver {
    keys: Vec<(Arc<rustls::sign::CertifiedKey>, Vec<u8>)>,
}

impl rustls::server::ResolvesServerCert for Resolver {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        if self.keys.len() == 1 {
            return Some(self.keys[0].0.clone());
        }
        if let Some(name) = hello.server_name() {
            if let Ok(sn) = rustls_pki_types::ServerName::try_from(name.to_string()) {
                for (k, der) in &self.keys {
                    let cd = rustls_pki_types::CertificateDer::from(der.as_slice());
                    if let Ok(ee) = webpki::EndEntityCert::try_from(&cd) {
                        if ee.verify_is_valid_for_subject_name(&sn).is_ok() {
                            return Some(k.clone());
                        }
                    }
                }
            }
        } else {
            return Some(self.keys[0].0.clone());
        }
        self.keys.first().map(|k| k.0.clone())
    }
}

/// preconfigs.MakeSelfSignedTLSServer
pub fn make_tls_server() -> Result<Arc<rustls::ServerConfig>, String> {
    let pairs: Vec<(String, String)> = match OVERRIDE_CERT.get() {
        Some(p) => vec![p.clone()],
        None => build::TLS_PAIRS.iter().map(|(_, c, k)| (c.to_string(), k.to_string())).collect(),
    };
    if pairs.is_empty() {
        return Err("preconfigs: embeded/tls holds no usable TLS certificate pair".into());
    }
    let provider = proxy_core::tls::provider();
    let mut keys = Vec::new();
    for (c, k) in &pairs {
        let (certs, key) = parse_pair(c, k)?;
        let signer = provider.key_provider.load_private_key(key).map_err(|e| e.to_string())?;
        let first = certs[0].as_ref().to_vec();
        keys.push((Arc::new(rustls::sign::CertifiedKey::new(certs, signer)), first));
    }
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().map_err(|e| e.to_string())?;
    let builder = match CLIENT_CA.get() {
        Some(pem) => {
            let mut store = rustls::RootCertStore::empty();
            let mut rd = pem.as_bytes();
            let certs: Vec<_> = rustls_pemfile::certs(&mut rd).filter_map(|c| c.ok()).collect();
            store.add_parsable_certificates(certs);
            let v = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(store), provider.clone())
                .allow_unauthenticated()
                .build()
                .map_err(|e| e.to_string())?;
            builder.with_client_cert_verifier(v)
        }
        None => builder.with_no_client_auth(),
    };
    let mut cfg = builder.with_cert_resolver(Arc::new(Resolver { keys }));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

// ------------------------------------------------------------------ HTTP

struct Request {
    method: String,
    path: String,
    host: String,
    headers: Vec<(String, String)>,
    body_len: usize,
}

impl Request {
    fn header(&self, k: &str) -> Option<&str> {
        self.headers.iter().find(|(hk, _)| hk.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str())
    }
    fn header_all(&self, k: &str) -> Vec<&str> {
        self.headers.iter().filter(|(hk, _)| hk.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str()).collect()
    }
}

async fn read_request<S: AsyncRead + Unpin>(s: &mut S, buf: &mut Vec<u8>) -> io::Result<Option<Request>> {
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4).or_else(|| buf.windows(2).position(|w| w == b"\n\n").map(|p| p + 2)) {
            let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
            buf.drain(..pos);
            let mut lines = head.split('\n').map(|l| l.trim_end_matches('\r'));
            let first = lines.next().unwrap_or("");
            let mut parts = first.splitn(3, ' ');
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("").to_string();
            let mut headers = Vec::new();
            for l in lines {
                if l.is_empty() {
                    continue;
                }
                if let Some((k, v)) = l.split_once(':') {
                    headers.push((k.trim().to_string(), v.trim().to_string()));
                }
            }
            let host = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("host")).map(|(_, v)| v.clone()).unwrap_or_default();
            let path = if target.starts_with('/') {
                let p = target.split('?').next().unwrap_or("");
                crate::gourl::unescape(p).unwrap_or_else(|| p.to_string())
            } else {
                crate::gourl::parse(&target).map(|u| u.path()).unwrap_or_default()
            };
            let body_len = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.parse().ok()).unwrap_or(0);
            return Ok(Some(Request { method, path, host, headers, body_len }));
        }
        if buf.len() > 1 << 20 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "request header too large"));
        }
        let mut tmp = [0u8; 4096];
        let n = s.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn http_date() -> String {
    let t = time::OffsetDateTime::now_utc();
    let wd = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"][t.weekday().number_days_from_monday() as usize];
    let mo = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][t.month() as usize - 1];
    format!("{}, {:02} {} {} {:02}:{:02}:{:02} GMT", wd, t.day(), mo, t.year(), t.hour(), t.minute(), t.second())
}

/// http.Error(w, http.StatusText(code), code)
fn error_response(code: u16, extra: &[(&str, &str)]) -> Vec<u8> {
    let text = match code {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        _ => "Internal Server Error",
    };
    let body = format!("{text}\n");
    let mut s = format!("HTTP/1.1 {code} {text}\r\nContent-Type: text/plain; charset=utf-8\r\n");
    for (k, v) in extra {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str(&format!("X-Content-Type-Options: nosniff\r\nDate: {}\r\nContent-Length: {}\r\n\r\n{}", http_date(), body.len(), body));
    s.into_bytes()
}

fn token_list_contains(values: &[&str], token: &str) -> bool {
    values.iter().any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
}

/// gorilla Upgrader.Upgrade checks; Err((status, message)).
fn check_upgrade(r: &Request) -> Result<String, (u16, String)> {
    const BAD: &str = "websocket: the client is not using the websocket protocol: ";
    if !token_list_contains(&r.header_all("Connection"), "upgrade") {
        return Err((400, format!("{BAD}'upgrade' token not found in 'Connection' header")));
    }
    if !token_list_contains(&r.header_all("Upgrade"), "websocket") {
        return Err((400, format!("{BAD}'websocket' token not found in 'Upgrade' header")));
    }
    if r.method != "GET" {
        return Err((405, format!("{BAD}request method is not GET")));
    }
    if !token_list_contains(&r.header_all("Sec-Websocket-Version"), "13") {
        return Err((400, "websocket: unsupported version: 13 not found in 'Sec-Websocket-Version' header".into()));
    }
    if let Some(origin) = r.header("Origin") {
        if !origin.is_empty() {
            let ok = crate::gourl::parse(origin).map(|u| u.host.eq_ignore_ascii_case(&r.host)).unwrap_or(false);
            if !ok {
                return Err((403, "websocket: request origin not allowed by Upgrader.CheckOrigin".into()));
            }
        }
    }
    let key = r.header("Sec-Websocket-Key").unwrap_or("");
    let valid = !key.is_empty() && base64::engine::general_purpose::STANDARD.decode(key).map(|d| d.len() == 16).unwrap_or(false);
    if !valid {
        return Err((400, "websocket: not a websocket handshake: 'Sec-WebSocket-Key' header must be Base64 encoded value of 16-byte in length".into()));
    }
    let mut h = Sha1::new();
    h.update(key.as_bytes());
    h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    Ok(base64::engine::general_purpose::STANDARD.encode(h.finalize()))
}

fn filter() -> &'static IpFilter {
    static F: OnceLock<IpFilter> = OnceLock::new();
    F.get_or_init(|| IpFilter::new(&gcfg().allow_ips.clone().unwrap_or_default(), true))
}

/// One accepted connection: HTTP/1.1 requests until one upgrades.
async fn serve_conn<S>(mut s: S, remote: String)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut buf = Vec::new();
    loop {
        let r = match read_request(&mut s, &mut buf).await {
            Ok(Some(r)) => r,
            _ => return,
        };
        if buf.len() >= r.body_len {
            buf.drain(..r.body_len);
        } else {
            buf.clear();
        }
        let ip = proxy_core::addr::split_host_port(&remote).map(|(h, _)| h).unwrap_or_default();
        if !filter().allowed(&ip) {
            let _ = s.write_all(&error_response(403, &[])).await;
            continue;
        }
        let accept = match check_upgrade(&r) {
            Ok(a) => a,
            Err((code, msg)) => {
                let _ = s.write_all(&error_response(code, &[("Sec-Websocket-Version", "13")])).await;
                crate::derror!("MiaoServer Test | Socket establishing error, error={}", msg);
                continue;
            }
        };
        let resp = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n");
        if s.write_all(resp.as_bytes()).await.is_err() {
            return;
        }
        let _ = s.flush().await;
        crate::dlog!("MiaoServer | new unverified connection | remote={}", remote);
        let pre = std::mem::take(&mut buf);
        let stream = proxy_core::stream::PrefixedStream::new(bytes::Bytes::from(pre), s);
        let mut ws = WebSocketStream::from_raw_socket(stream, Role::Server, Some(session::ws_config())).await;
        let path = gcfg().path.clone();
        if r.path != path {
            use futures::SinkExt;
            let _ = ws.send(tokio_tungstenite::tungstenite::Message::Text(protocol::error_response("invalid websocket path"))).await;
            crate::dwarn!("MiaoServer Test | websocket path error, error={}", "invalid websocket path");
            return;
        }
        let _ = session::handle_ws_session(ws, &remote, SessionOpts::default()).await;
        return;
    }
}

/// service.InitServer
pub async fn init_server() {
    let cfg = gcfg().clone();
    if cfg.binder.is_empty() {
        crate::derror!("MiaoSpeed Server | Cannot listening the binder, bind={}", cfg.binder);
        std::process::exit(1);
    }
    crate::dwarn!("MiaoSpeed Server | Start Listening, bind={}", cfg.binder);
    let _ = filter();
    if cfg.binder.starts_with('/') {
        let l = match tokio::net::UnixListener::bind(&cfg.binder) {
            Ok(l) => l,
            Err(e) => {
                crate::derror!("MiaoServer Launch | Cannot listen on unixsocket {}, error={}", cfg.binder, crate::util::go_listen_err("unix", &cfg.binder, &e));
                std::process::exit(1);
            }
        };
        loop {
            match l.accept().await {
                Ok((s, _)) => {
                    tokio::spawn(serve_conn(s, String::new()));
                }
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(5)).await,
            }
        }
    }
    let l = match crate::util::listen_tcp(&cfg.binder).await {
        Ok(l) => l,
        Err(e) => {
            crate::derror!("MiaoServer Launch | Cannot listen on socket {}, error={}", cfg.binder, e);
            std::process::exit(1);
        }
    };
    let tls = if cfg.miaoko_signed_tls {
        match make_tls_server() {
            Ok(c) => Some(tokio_rustls::TlsAcceptor::from(c)),
            Err(e) => {
                crate::derror!("MiaoServer Launch | Cannot serve on socket {}, error={}", cfg.binder, e);
                return;
            }
        }
    } else {
        None
    };
    loop {
        let (s, peer) = match l.accept().await {
            Ok(x) => x,
            Err(_) => {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                continue;
            }
        };
        let _ = s.set_nodelay(true);
        // net.Listen enables keep-alive on accepted connections, so a client
        // that vanishes without a FIN is dropped instead of held forever.
        proxy_core::dialer::set_go_keepalive(&socket2::SockRef::from(&s));
        let remote = crate::util::go_addr(&peer);
        match &tls {
            None => {
                tokio::spawn(serve_conn(s, remote));
            }
            Some(acc) => {
                let acc = acc.clone();
                tokio::spawn(async move {
                    if let Ok(Ok(t)) = tokio::time::timeout(std::time::Duration::from_secs(10), acc.accept(s)).await {
                        serve_conn(t, remote).await;
                    }
                });
            }
        }
    }
}

/// service.CleanUpServer
pub fn clean_up_server() {
    let b = gcfg().binder.clone();
    if b.starts_with('/') {
        if let Err(e) = std::fs::remove_file(&b) {
            crate::derror!("MiaoServer CleanUp OS Error | Cannot remove unixsocket {}, error={}", b, crate::util::go_remove_err(&b, &e));
        }
    }
}
