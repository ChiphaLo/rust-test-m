use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use proxy_core::dialer::{connect_tcp, DialOpts};
use proxy_core::outbound::io_err;
use proxy_core::stream::PrefixedStream;
use proxy_core::tls::{TlsClient, TlsOptions};
use proxy_core::{Address, ArcOutbound, BoxStream, OptResult, Opts, Outbound, OutboundInfo};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub struct Http {
    info: OutboundInfo,
    server: String,
    port: u16,
    user: String,
    pass: String,
    headers: Vec<(String, String)>,
    tls: Option<TlsClient>,
    sni: String,
    dial: DialOpts,
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let name = o.req_str("name")?;
    let server = o.req_str("server")?;
    let port = o.req_port("port")?;
    let sni_opt = o.string("sni")?;
    let sni = if sni_opt.is_empty() { server.clone() } else { sni_opt };
    let tls = if o.flag("tls")? {
        let t = TlsOptions {
            server_name: sni.clone(),
            skip_cert_verify: o.flag("skip-cert-verify")?,
            fingerprint: o.string("fingerprint")?,
            name_cert_verify: o.string("name-cert-verify")?,
            certificate: o.string("certificate")?,
            private_key: o.string("private-key")?,
            ..Default::default()
        };
        Some(t.build()?)
    } else {
        None
    };
    Ok(Arc::new(Http {
        info: OutboundInfo { name, addr: proxy_core::addr::join_host_port(&server, port), kind: "Http", udp: false },
        server,
        port,
        user: o.string("username")?,
        pass: o.string("password")?,
        headers: o.string_map("headers")?,
        tls,
        sni,
        dial: DialOpts::from_opts(o)?,
    }))
}

fn remote_address(dst: &Address) -> String {
    proxy_core::addr::join_host_port(&dst.host(), dst.port())
}

/// Status code of an HTTP/1.x response head, plus any bytes read past it.
async fn read_response<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<(u16, String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4).or_else(|| buf.windows(2).position(|w| w == b"\n\n").map(|p| p + 2)) {
            let head = String::from_utf8_lossy(&buf[..p]).into_owned();
            let rest = buf[p..].to_vec();
            let line = head.lines().next().unwrap_or("");
            let mut it = line.splitn(2, ' ');
            let proto = it.next().unwrap_or("");
            let status = it.next().unwrap_or("").trim().to_string();
            if !proto.starts_with("HTTP/") {
                return Err(io_err(format!("malformed HTTP version {:?}", proto)));
            }
            let code: u16 = status.get(..3).and_then(|c| c.parse().ok()).ok_or_else(|| io_err(format!("malformed HTTP status code {:?}", status)))?;
            return Ok((code, status, rest));
        }
        if buf.len() > 64 * 1024 {
            return Err(io_err("http: response header too large"));
        }
        let n = s.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF"));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn shake<S: AsyncRead + AsyncWrite + Unpin>(h: &Http, c: &mut S, dst: &Address) -> io::Result<Vec<u8>> {
    let addr = remote_address(dst);
    let mut hs: Vec<(String, String)> = vec![
        ("Host".into(), addr.clone()),
        ("User-Agent".into(), "Go-http-client/1.1".into()),
        ("Proxy-Connection".into(), "Keep-Alive".into()),
    ];
    let mut set = |k: &str, v: String| {
        if let Some(e) = hs.iter_mut().find(|(hk, _)| hk == k) {
            e.1 = v;
        } else {
            hs.push((k.to_string(), v));
        }
    };
    for (k, v) in &h.headers {
        set(k, v.clone());
    }
    if !h.user.is_empty() && !h.pass.is_empty() {
        set("Proxy-Authorization", format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", h.user, h.pass))));
    }
    let mut req = format!("CONNECT {addr} HTTP/1.1\r\n");
    for (k, v) in &hs {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    c.write_all(req.as_bytes()).await?;
    let (code, status, rest) = read_response(c).await?;
    match code {
        200 => Ok(rest),
        407 => Err(io_err("HTTP need auth")),
        405 => Err(io_err("CONNECT method not allowed by proxy")),
        c if c >= 500 => Err(io_err(status)),
        c => Err(io_err(format!("can not connect remote err code: {c}"))),
    }
}

#[async_trait]
impl Outbound for Http {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        let tcp = connect_tcp(&self.server, self.port, &self.dial).await.map_err(|e| io_err(format!("{} connect error: {e}", self.info.addr)))?;
        let _ = tcp.set_nodelay(true);
        match &self.tls {
            None => {
                let mut c = tcp;
                let rest = shake(self, &mut c, dst).await?;
                Ok(Box::new(PrefixedStream::new(rest.into(), c)))
            }
            Some(t) => {
                let mut c = t.connect(&self.sni, tcp).await.map_err(|e| io_err(format!("{} connect error: {e}", self.info.addr)))?;
                let rest = shake(self, &mut c, dst).await?;
                Ok(Box::new(PrefixedStream::new(rest.into(), c)))
            }
        }
    }
}
