//! mihomo `adapter/outbound/shadowsocks.go`.

use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use proxy_core::addr::join_host_port;
use proxy_core::dialer::{self, DialOpts};
use proxy_core::outbound::{io_err, ArcOutbound, BoxDatagram, BoxStream, Outbound, OutboundInfo};
use proxy_core::{Address, OptError, OptResult, Opts};

use crate::aead_stream::AeadStream;
use crate::datagram::{SsUdp, UotDatagram};
use crate::method::{socks_addr, Method, UdpCodec};
use crate::plugin::{self, Plugin};
use crate::simple_stream::SimpleStream;

pub const UOT_V1: u8 = 1;
pub const UOT_V2: u8 = 2;
pub const UOT_MAGIC: &str = "sp.v2.udp-over-tcp.arpa";
pub const UOT_LEGACY_MAGIC: &str = "sp.udp-over-tcp.arpa";

pub struct ShadowSocks {
    info: OutboundInfo,
    server: String,
    port: u16,
    dial: DialOpts,
    method: Method,
    plugin: Plugin,
    uot: bool,
    uot_version: u8,
}

/// Wrap a transport stream with the Shadowsocks method, `header` being the
/// SOCKS-encoded destination.
pub fn wrap_method(method: &Method, s: BoxStream, header: Vec<u8>) -> BoxStream {
    match method {
        Method::None => Box::new(SimpleStream::new(s, None, header)),
        Method::Stream(c) => Box::new(SimpleStream::new(s, Some(c.clone()), header)),
        Method::Aead(c) => Box::new(AeadStream::new(s, c.clone(), header)),
        Method::Ss2022(m) => Box::new(AeadStream::new(s, m.tcp.clone(), header)),
    }
}

pub fn parse_ss(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let name = o.req_str("name")?;
    let server = o.req_str("server")?;
    let port = o.req_port("port")?;
    let password = o.req_str("password")?;
    let cipher = o.req_str("cipher")?;
    let udp = o.flag("udp")?;
    let plugin_name = o.string("plugin")?;
    let mut uot = o.flag("udp-over-tcp")?;
    let uot_version = o.int_or("udp-over-tcp-version", 0)?;
    let client_fingerprint = o.string("client-fingerprint")?;
    let dial = DialOpts::from_opts(o)?;
    let addr = join_host_port(&server, port);

    let method = Method::create(&cipher, &password)
        .map_err(|e| OptError(format!("ss {addr} cipher: {cipher} initialize error: {e}")))?;

    let popts = o.map_or_empty("plugin-opts")?;
    let plugin = plugin::parse_ss_plugin(&plugin_name, popts, o.get("plugin-opts").is_some(), &addr, &client_fingerprint)?;
    if matches!(plugin, Plugin::Kcptun(_)) {
        uot = true; // must open uot
    }
    let uot_version = match uot_version {
        1 | 2 => uot_version as u8,
        0 => UOT_V1,
        v => return Err(OptError(format!("ss {addr} unknown udp over tcp protocol version: {v}"))),
    };
    Ok(Arc::new(ShadowSocks {
        info: OutboundInfo { name, addr, kind: "Shadowsocks", udp },
        server,
        port,
        dial,
        method,
        plugin,
        uot,
        uot_version,
    }))
}

impl ShadowSocks {
    async fn transport(&self) -> io::Result<BoxStream> {
        let s = plugin::dial_transport(&self.plugin, &self.server, self.port, &self.dial)
            .await
            .map_err(|e| io_err(format!("{} connect error: {e}", self.info.addr)))?;
        Ok(s)
    }
}

#[async_trait]
impl Outbound for ShadowSocks {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        let s = self.transport().await?;
        Ok(wrap_method(&self.method, s, socks_addr(dst)))
    }

    async fn dial_udp(&self, dst: &Address) -> io::Result<BoxDatagram> {
        if self.uot {
            let s = self.transport().await?;
            let magic = if self.uot_version == UOT_V2 { UOT_MAGIC } else { UOT_LEGACY_MAGIC };
            let s = wrap_method(&self.method, s, Address::Domain(magic.into(), 0).socks_bytes());
            let dst = dialer::resolve_udp(dst, &self.dial).await?;
            let request = if self.uot_version == UOT_V2 {
                let mut r = vec![0u8];
                r.extend_from_slice(&socks_addr(&Address::Ip(dst)));
                Some(r)
            } else {
                None
            };
            return Ok(Box::new(UotDatagram::new(s, request)));
        }
        let _ = dialer::resolve_udp(dst, &self.dial).await?;
        let (sock, server) = dialer::udp_for_server(&self.server, self.port, &self.dial).await?;
        let codec = UdpCodec::new(&self.method)?;
        Ok(Box::new(SsUdp { sock, server, codec }))
    }
}
