use std::io;

use async_trait::async_trait;
use proxy_core::{BoxDatagram, BoxStream};

use super::{next_id, url_to_host_port, Network, Status, Vendor};
use crate::protocol::ProxyInfo;

pub struct Local {
    name: String,
    id: usize,
}

impl Local {
    pub fn new(name: &str) -> Local {
        Local { name: name.to_string(), id: next_id() }
    }
}

#[async_trait]
impl Vendor for Local {
    fn vtype(&self) -> &'static str {
        "Local"
    }
    fn status(&self) -> Status {
        Status::Operational
    }
    fn proxy_info(&self) -> ProxyInfo {
        // interfaces.Parse("Invalid") == ProxyInvalid ("Invalid")
        ProxyInfo { name: self.name.clone(), address: "127.0.0.1".into(), typ: "Invalid".into() }
    }
    async fn dial_tcp(&self, url: &str, network: Network) -> io::Result<BoxStream> {
        let (h, p) = url_to_host_port(url, false)?;
        Ok(Box::new(crate::net::dial(&h, p, network).await?))
    }
    async fn dial_udp(&self, _url: &str) -> io::Result<BoxDatagram> {
        Err(io::Error::new(io::ErrorKind::Other, "local test does not support udp yet"))
    }
    fn id(&self) -> usize {
        self.id
    }
}
