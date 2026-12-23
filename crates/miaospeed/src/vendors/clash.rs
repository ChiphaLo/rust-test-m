use std::io;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use proxy_core::value::{parse_yaml, Value};
use proxy_core::{Address, ArcOutbound, BoxDatagram, BoxStream, Opts};

use super::{next_id, registry, url_to_host_port, Network, Status, Vendor};
use crate::protocol::ProxyInfo;
use crate::{dlog, dns};

pub struct Clash {
    proxy: Option<ArcOutbound>,
    id: usize,
}

fn pick_ip(ips: &[std::net::IpAddr]) -> Option<String> {
    ips.iter().find(|i| i.is_ipv4()).or_else(|| ips.first()).map(|i| i.to_string())
}

fn set_if_missing(map: &mut Vec<(Value, Value)>, key: &str, val: &str) {
    if val.trim().is_empty() {
        return;
    }
    if let Some((_, v)) = map.iter().find(|(k, _)| k.as_str() == Some(key)) {
        if let Value::Str(s) = v {
            if !s.trim().is_empty() {
                return;
            }
        } else {
            // non-string existing value is overwritten like Go does
        }
    }
    if let Some(slot) = map.iter_mut().find(|(k, _)| k.as_str() == Some(key)) {
        slot.1 = Value::Str(val.to_string());
    } else {
        map.push((Value::Str(key.to_string()), Value::Str(val.to_string())));
    }
}

async fn apply_mihomo_dns(map: &mut Vec<(Value, Value)>, dns_servers: &[String]) {
    if dns_servers.is_empty() {
        return;
    }
    let Some(server) = map.iter().find(|(k, _)| k.as_str() == Some("server")).and_then(|(_, v)| v.as_str()) else { return };
    let server = server.trim().to_string();
    if server.is_empty() || server.parse::<std::net::IpAddr>().is_ok() {
        return;
    }
    let (ips, matched, err) = dns::lookup_by_mihomo_dns_servers(&server, dns_servers).await;
    if !matched {
        return;
    }
    if let Some(e) = err {
        dlog!("Mihomo DNS resolve proxy server failed | server={:?} | err={}", server, e);
        return;
    }
    let Some(ip) = pick_ip(&ips) else {
        dlog!("Mihomo DNS resolved proxy server but no IP selected | server={:?}", server);
        return;
    };
    if let Some(slot) = map.iter_mut().find(|(k, _)| k.as_str() == Some("server")) {
        slot.1 = Value::Str(ip);
    }
    set_if_missing(map, "sni", &server);
    set_if_missing(map, "servername", &server);
}

pub async fn parse_proxy(payload: &str, dns_servers: &[String]) -> Option<ArcOutbound> {
    let v = match parse_yaml(payload) {
        Ok(v) => v,
        Err(e) => {
            dlog!("Vendor Parser | Parse clash profile yaml error, error={}", e);
            return None;
        }
    };
    let mut map = match v {
        Value::Map(m) => m,
        Value::Null => Vec::new(),
        other => {
            dlog!("Vendor Parser | Parse clash profile yaml error, error=yaml: unmarshal errors:\n  line 1: cannot unmarshal !!{} into map[string]interface {{}}", other.type_name());
            return None;
        }
    };
    apply_mihomo_dns(&mut map, dns_servers).await;
    let root = Value::Map(map);
    let o = Opts::new(&root);
    let Some(t) = root.get("type").and_then(|t| t.as_str()) else {
        dlog!("Vendor Parser | Parse clash profile error, error=missing type");
        return None;
    };
    let Some(f) = registry::find(t) else {
        dlog!("Vendor Parser | Parse clash profile error, error=unsupport proxy type: {}", t);
        return None;
    };
    match f(&o) {
        Ok(p) => {
            if registry::valid_kind(p.info().kind) {
                Some(p)
            } else {
                None
            }
        }
        Err(e) => {
            dlog!("Vendor Parser | Parse clash profile error, error={}", e);
            None
        }
    }
}

impl Clash {
    pub async fn build(_name: &str, payload: &str, dns: &[String]) -> Clash {
        let proxy = if payload.trim().is_empty() { None } else { parse_proxy(payload, dns).await };
        Clash { proxy, id: next_id() }
    }
    pub fn outbound(&self) -> Option<&ArcOutbound> {
        self.proxy.as_ref()
    }
}

#[async_trait]
impl Vendor for Clash {
    fn vtype(&self) -> &'static str {
        "Clash"
    }
    fn status(&self) -> Status {
        if self.proxy.is_some() {
            Status::Operational
        } else {
            Status::NotReady
        }
    }
    fn proxy_info(&self) -> ProxyInfo {
        match &self.proxy {
            None => ProxyInfo::default(),
            Some(p) => {
                let i = p.info();
                ProxyInfo { name: i.name.clone(), address: i.addr.clone(), typ: i.kind.to_string() }
            }
        }
    }
    async fn dial_tcp(&self, url: &str, _network: Network) -> io::Result<BoxStream> {
        let Some(p) = &self.proxy else { return Err(io::Error::new(io::ErrorKind::Other, "should call Build() before run")) };
        let (h, port) = url_to_host_port(url, true).map_err(|e| io::Error::new(io::ErrorKind::Other, format!("cannot build tcp context: {e}")))?;
        let r = p.dial_tcp(&Address::Domain(h, port)).await;
        if let Err(e) = &r {
            let s = e.to_string();
            if !s.contains("timeout") && !s.contains("no such host") {
                dlog!("cannot dialTCP: {} | proxy={} | vendor=Clash | err={}", url, p.info().name, s);
            }
        }
        r
    }
    async fn dial_udp(&self, url: &str) -> io::Result<BoxDatagram> {
        let Some(p) = &self.proxy else { return Err(io::Error::new(io::ErrorKind::Other, "should call Build() before run")) };
        let (h, port) = url_to_host_port(url, true).map_err(|e| io::Error::new(io::ErrorKind::Other, format!("cannot build udp context: {e}")))?;
        let p2 = Arc::clone(p);
        match tokio::time::timeout(Duration::from_secs(5), async move { p2.dial_udp(&Address::Domain(h, port)).await }).await {
            Ok(r) => {
                if let Err(e) = &r {
                    let s = e.to_string();
                    if !s.contains("timeout") && !s.contains("no such host") {
                        dlog!("cannot dialUDP: {} | proxy={} | vendor=Clash | err={}", url, p.info().name, s);
                    }
                }
                r
            }
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "dialUDP timeout after 5 seconds: context deadline exceeded")),
        }
    }
    fn id(&self) -> usize {
        self.id
    }
}
