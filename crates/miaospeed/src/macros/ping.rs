//! service/macros/ping

use std::io;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use proxy_core::BoxStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use super::PingRes;
use crate::vendors::{ArcVendor, Network};

pub const NETCAT_HTTP_PAYLOAD_FMT: &str = "GET {path} HTTP/1.1\nAccept: */*\nAccept-Encoding: gzip, deflate\nHost: {host}\nUser-Agent: HTTPie/3.0.2 MiaoSpeed/{ver}\n\n";

pub fn netcat_payload(path: &str, host: &str) -> String {
    NETCAT_HTTP_PAYLOAD_FMT.replace("{path}", path).replace("{host}", host).replace("{ver}", crate::config::build::VERSION)
}

pub fn duration_to_millis_u16(d: Duration) -> u16 {
    if d.is_zero() {
        return 0;
    }
    let ms = d.as_millis();
    let ms = if ms == 0 { 1 } else { ms };
    ms.min(u16::MAX as u128) as u16
}

fn elapsed(a: Option<Instant>, b: Option<Instant>) -> u16 {
    match (a, b) {
        (Some(a), Some(b)) => duration_to_millis_u16(b.saturating_duration_since(a)),
        _ => 0,
    }
}

/// calcAvgPing, including the uint16 wrap of its sums.
pub fn calc_avg_ping(values: &[u16]) -> u16 {
    if values.is_empty() {
        return 0;
    }
    let mut nz: Vec<u16> = values.iter().copied().filter(|v| *v != 0).collect();
    match nz.len() {
        0 => return 0,
        1 => return nz[0],
        2 => return nz[0].wrapping_add(nz[1]) / 2,
        _ => {}
    }
    nz.sort_unstable();
    let t = &nz[1..nz.len() - 1];
    if t.len() == 1 {
        return t[0];
    }
    let mut sum: u16 = 0;
    for v in t {
        sum = sum.wrapping_add(*v);
    }
    (sum as f64 / t.len() as f64) as u16
}

pub fn std_dev(values: &[u16]) -> f64 {
    let n = values.len();
    if n < 1 {
        return 0.0;
    }
    let m = values.iter().map(|v| *v as f64).sum::<f64>() / n as f64;
    let var = values.iter().map(|v| (*v as f64 - m) * (*v as f64 - m)).sum::<f64>() / n as f64;
    var.sqrt()
}

pub fn calc_std_dev_ping(values: &[u16]) -> f64 {
    (std_dev(values) * 10.0).round() / 10.0
}

fn tls13_config() -> Arc<rustls::ClientConfig> {
    static C: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    C.get_or_init(|| proxy_core::tls::default_client_config(true, proxy_core::tls::embedded_roots(), &[])).clone()
}

/// bufio.Reader-like wrapper over a stream.
struct BufConn<S> {
    s: S,
    buf: Vec<u8>,
    pos: usize,
    deadline: Instant,
}

impl<S: AsyncRead + Unpin> BufConn<S> {
    fn buffered(&self) -> usize {
        self.buf.len() - self.pos
    }
    async fn fill(&mut self) -> io::Result<usize> {
        if self.pos > 0 && self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        let mut tmp = [0u8; 4096];
        let n = match tokio::time::timeout_at(self.deadline.into(), self.s.read(&mut tmp)).await {
            Ok(r) => r?,
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout")),
        };
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF"));
        }
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(n)
    }
    async fn peek1(&mut self) -> io::Result<()> {
        if self.buffered() > 0 {
            return Ok(());
        }
        self.fill().await.map(|_| ())
    }
    /// One line without its terminator (\n or \r\n).
    async fn read_line(&mut self, limit: &mut usize, parse_deadline: Instant) -> io::Result<String> {
        loop {
            if let Some(i) = self.buf[self.pos..].iter().position(|b| *b == b'\n') {
                let take = i + 1;
                if take > *limit {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF"));
                }
                *limit -= take;
                let mut line = self.buf[self.pos..self.pos + i].to_vec();
                self.pos += take;
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(String::from_utf8_lossy(&line).into_owned());
            }
            if self.buffered() >= *limit {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF"));
            }
            if Instant::now() > parse_deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "read timeout"));
            }
            self.fill().await?;
        }
    }
    fn discard_buffered(&mut self) {
        self.pos = self.buf.len();
    }
}

fn parse_status_line(line: &str) -> io::Result<i64> {
    let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
    let Some((proto, status)) = line.split_once(' ') else { return Err(bad("malformed HTTP response")) };
    let status = status.trim_start_matches(' ');
    if !valid_http_version(proto) {
        return Err(bad("malformed HTTP version"));
    }
    if status.len() < 3 {
        return Err(bad("malformed HTTP status code"));
    }
    let code = &status[..3];
    if !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad("malformed HTTP status code"));
    }
    if status.len() > 3 && status.as_bytes()[3] != b' ' {
        return Err(bad("malformed HTTP status code"));
    }
    Ok(code.parse().unwrap_or(0))
}

fn valid_http_version(v: &str) -> bool {
    if v == "HTTP/1.1" || v == "HTTP/1.0" {
        return true;
    }
    let Some(rest) = v.strip_prefix("HTTP/") else { return false };
    let Some((a, b)) = rest.split_once('.') else { return false };
    !a.is_empty() && !b.is_empty() && a.len() <= 3 && b.len() <= 3 && a.bytes().all(|c| c.is_ascii_digit()) && b.bytes().all(|c| c.is_ascii_digit())
}

/// saferParseHTTPStatus: status line plus MIME header block.
async fn safer_parse_status<S: AsyncRead + Unpin>(r: &mut BufConn<S>) -> io::Result<i64> {
    let parse_deadline = Instant::now() + Duration::from_secs(5);
    let mut limit = 1024 * 1024usize;
    let first = r.read_line(&mut limit, parse_deadline).await?;
    let code = parse_status_line(&first)?;
    loop {
        let l = r.read_line(&mut limit, parse_deadline).await?;
        if l.is_empty() {
            break;
        }
        if l.starts_with(' ') || l.starts_with('\t') {
            continue;
        }
        if !l.contains(':') {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed MIME header line"));
        }
    }
    Ok(code)
}

struct PingOut {
    rtt: u16,
    req: u16,
    code: i64,
}

async fn ping_via_trace(p: &ArcVendor, url: &str, timeout: Duration) -> io::Result<PingOut> {
    let u = crate::gourl::parse(url).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let conn_start = Instant::now();
    let stream: BoxStream = match tokio::time::timeout(timeout, p.dial_tcp(url, Network::Tcp)).await {
        Ok(r) => r?,
        Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "context deadline exceeded")),
    };
    let host = u.hostname();
    let sn = proxy_core::tls::server_name(&host)?;
    let tls_start = Instant::now();
    let connector = tokio_rustls::TlsConnector::from(tls13_config());
    let tls = match tokio::time::timeout(Duration::from_secs(3), connector.connect(sn, stream)).await {
        Ok(r) => r?,
        Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "net/http: TLS handshake timeout")),
    };
    let tls_end = Instant::now();
    let _ = tls_start;
    let mut path = u.escaped_path();
    if path.is_empty() {
        path = "/".into();
    }
    if !u.raw_query.is_empty() {
        path.push('?');
        path.push_str(&u.raw_query);
    }
    let req = format!("GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Go-http-client/1.1\r\nAccept-Encoding: gzip\r\n\r\n", path, u.host);
    let mut bc = BufConn { s: tls, buf: Vec::new(), pos: 0, deadline: Instant::now() + Duration::from_secs(30) };
    bc.s.write_all(req.as_bytes()).await?;
    bc.s.flush().await?;
    bc.peek1().await?;
    let first_byte = Instant::now();
    let code = safer_parse_status(&mut bc).await?;
    Ok(PingOut { rtt: elapsed(Some(tls_end), Some(first_byte)), req: elapsed(Some(conn_start), Some(first_byte)), code })
}

async fn ping_via_netcat(p: &ArcVendor, url: &str, timeout: Duration) -> io::Result<PingOut> {
    let u = crate::gourl::parse(url).unwrap_or_default();
    let mut path = u.escaped_path();
    if !u.raw_query.is_empty() {
        path.push('?');
        path.push_str(&u.query_encode());
    }
    let payload = netcat_payload(&path, &u.hostname());
    let conn_start = Instant::now();
    let stream = match tokio::time::timeout(timeout, p.dial_tcp(url, Network::Tcp)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(io::Error::new(e.kind(), format!("dial failed: {e}"))),
        Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "dial failed: context deadline exceeded")),
    };
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut bc = BufConn { s: stream, buf: Vec::new(), pos: 0, deadline };
    let tcp_start = Instant::now();
    match tokio::time::timeout_at(deadline.into(), bc.s.write_all(payload.as_bytes())).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(io::Error::new(e.kind(), format!("write failed 1: {e}"))),
        Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "write failed 1: i/o timeout")),
    }
    if let Err(e) = bc.peek1().await {
        return Err(io::Error::new(e.kind(), format!("read failed 1: {e}")));
    }
    let first_rtt = duration_to_millis_u16(tcp_start.elapsed());
    let conn_rtt = duration_to_millis_u16(conn_start.elapsed());
    let first_code = match safer_parse_status(&mut bc).await {
        Ok(c) => c,
        Err(_) => return Ok(PingOut { rtt: first_rtt, req: conn_rtt, code: 0 }),
    };
    bc.discard_buffered();
    let tcp_start = Instant::now();
    let fallback = PingOut { rtt: first_rtt, req: conn_rtt, code: first_code };
    match tokio::time::timeout_at(deadline.into(), bc.s.write_all(payload.as_bytes())).await {
        Ok(Ok(())) => {}
        _ => return Ok(fallback),
    }
    if bc.peek1().await.is_err() {
        return Ok(fallback);
    }
    let second_rtt = duration_to_millis_u16(tcp_start.elapsed());
    match safer_parse_status(&mut bc).await {
        Ok(c) => Ok(PingOut { rtt: second_rtt, req: conn_rtt, code: c }),
        Err(_) => Ok(fallback),
    }
}

async fn perform(p: &ArcVendor, url: &str, timeout: Duration) -> io::Result<PingOut> {
    if url.starts_with("https:") {
        ping_via_trace(p, url, timeout).await
    } else {
        ping_via_netcat(p, url, timeout).await
    }
}

pub async fn ping(p: &ArcVendor, url: &str, with_avg: u16, timeout_ms: u64) -> PingRes {
    let mut obj = PingRes::default();
    let mut rtts = Vec::new();
    let mut reqs = Vec::new();
    let mut codes = Vec::new();
    let mut failed = 0u64;
    let timeout = Duration::from_millis(timeout_ms);
    for _ in 0..with_avg {
        match perform(p, url, timeout).await {
            Ok(o) => {
                obj.max_rtt = obj.max_rtt.max(o.rtt);
                obj.max_request = obj.max_request.max(o.req);
                rtts.push(o.rtt);
                reqs.push(o.req);
                codes.push(o.code);
            }
            Err(_) => failed += 1,
        }
    }
    obj.packet_loss = failed as f64 / with_avg as f64 * 100.0;
    obj.status_codes = if codes.is_empty() { None } else { Some(codes) };
    if !rtts.is_empty() {
        obj.rtt = calc_avg_ping(&rtts);
        obj.jitter = calc_std_dev_ping(&rtts);
        obj.rtt_sd = obj.jitter;
        obj.rtt_list = Some(rtts);
    }
    if !reqs.is_empty() {
        obj.request = calc_avg_ping(&reqs);
        obj.request_sd = calc_std_dev_ping(&reqs);
        obj.request_list = Some(reqs);
    }
    obj
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avg() {
        assert_eq!(calc_avg_ping(&[]), 0);
        assert_eq!(calc_avg_ping(&[0, 0]), 0);
        assert_eq!(calc_avg_ping(&[5]), 5);
        assert_eq!(calc_avg_ping(&[10, 20]), 15);
        assert_eq!(calc_avg_ping(&[10, 20, 30, 100]), 25);
        assert_eq!(calc_avg_ping(&[1, 50000, 50000, 50000, 60000]), ((50000u16.wrapping_mul(3)) as f64 / 3.0) as u16);
        assert_eq!(calc_std_dev_ping(&[10, 20]), 5.0);
        assert_eq!(duration_to_millis_u16(Duration::from_micros(10)), 1);
    }
}
