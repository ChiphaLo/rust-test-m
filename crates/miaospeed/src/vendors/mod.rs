//! vendors/: Local, Clash, Invalid.

pub mod clash;
pub mod local;
pub mod registry;

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use proxy_core::{BoxDatagram, BoxStream};

use crate::protocol::ProxyInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    Tcp,
    Tcp6,
}

impl Network {
    pub fn as_str(&self) -> &'static str {
        match self {
            Network::Tcp => "tcp",
            Network::Tcp6 => "tcp6",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Operational,
    NotReady,
}

#[async_trait]
pub trait Vendor: Send + Sync {
    fn vtype(&self) -> &'static str;
    fn status(&self) -> Status;
    fn proxy_info(&self) -> ProxyInfo;
    /// `url` follows upstream: "scheme://host:port/..." (port defaults by scheme).
    async fn dial_tcp(&self, url: &str, network: Network) -> io::Result<BoxStream>;
    async fn dial_udp(&self, url: &str) -> io::Result<BoxDatagram>;
    /// identity used by the HTTP transport cache
    fn id(&self) -> usize;
}

pub type ArcVendor = Arc<dyn Vendor>;

static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
pub fn next_id() -> usize {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

pub struct Invalid {
    name: String,
    id: usize,
}

#[async_trait]
impl Vendor for Invalid {
    fn vtype(&self) -> &'static str {
        "Invalid"
    }
    fn status(&self) -> Status {
        Status::NotReady
    }
    fn proxy_info(&self) -> ProxyInfo {
        ProxyInfo { name: self.name.clone(), address: String::new(), typ: "Invalid".into() }
    }
    async fn dial_tcp(&self, _url: &str, _n: Network) -> io::Result<BoxStream> {
        Err(io::Error::new(io::ErrorKind::Other, "the vendor is invalid"))
    }
    async fn dial_udp(&self, _url: &str) -> io::Result<BoxDatagram> {
        Err(io::Error::new(io::ErrorKind::Other, "the vendor is invalid"))
    }
    fn id(&self) -> usize {
        self.id
    }
}

/// vendors.Find(t).Build(name, payload) (+ SetDNSServers for Clash).
pub async fn build(vendor_type: &str, name: &str, payload: &str, dns: &[String]) -> ArcVendor {
    match vendor_type {
        "Local" => Arc::new(local::Local::new(name)),
        "Clash" => Arc::new(clash::Clash::build(name, payload, dns).await),
        _ => Arc::new(Invalid { name: name.to_string(), id: next_id() }),
    }
}

/// vendors/local & vendors/clash `urlToMetadata`.
pub fn url_to_host_port(raw: &str, clash: bool) -> io::Result<(String, u16)> {
    let u = crate::gourl::parse(raw).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "cannot parse the url"))?;
    let mut port = u.port();
    if port.is_empty() {
        port = match u.scheme.as_str() {
            "https" => "443".into(),
            "http" => "80".into(),
            _ if clash => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{raw} scheme not Support"))),
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "unknown url scheme")),
        };
    }
    let p: u16 = port.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "cannot parse the port number"))?;
    Ok((u.hostname(), p))
}
