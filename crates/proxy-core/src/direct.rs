//! Direct (no proxy) outbound, used by the Local vendor and in tests.

use std::io;

use async_trait::async_trait;

use crate::addr::Address;
use crate::dialer::{bind_udp_for, connect_addr, resolve, DialOpts};
use crate::outbound::{BoxDatagram, BoxStream, Outbound, OutboundInfo};
use crate::udp::UdpDatagram;

pub struct Direct {
    pub info: OutboundInfo,
    pub opts: DialOpts,
}

impl Direct {
    pub fn new(name: &str) -> Direct {
        Direct {
            info: OutboundInfo { name: name.to_string(), addr: String::new(), kind: "Direct", udp: true },
            opts: DialOpts::default(),
        }
    }
}

#[async_trait]
impl Outbound for Direct {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }
    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        let s = connect_addr(dst, &self.opts).await?;
        Ok(Box::new(s))
    }
    async fn dial_udp(&self, dst: &Address) -> io::Result<BoxDatagram> {
        let ip = match dst {
            Address::Ip(sa) => sa.ip(),
            Address::Domain(h, _) => resolve(h, &self.opts).await?[0],
        };
        let sock = bind_udp_for(ip, &self.opts).await?;
        Ok(Box::new(UdpDatagram { sock, opts: self.opts.clone() }))
    }
}
