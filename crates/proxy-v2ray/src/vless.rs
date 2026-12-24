//! mihomo `vless` outbound (adapter/outbound/vless.go, transport/vless).

use std::io;
use std::sync::Arc;

use async_trait::async_trait;

use proxy_core::{Address, ArcOutbound, BoxDatagram, BoxStream, OptError, OptResult, Opts, Outbound, OutboundInfo};

use crate::datagram::{write_vmess_addr, Framing, StreamDatagram, PACKETADDR_MAGIC};
use crate::proto_stream::{ProtoStream, Response};
use crate::stack::{Proto, StackOptions};
use crate::transport::{connect_error, Transport};

pub const CMD_TCP: u8 = 1;
pub const CMD_UDP: u8 = 2;
pub const CMD_MUX: u8 = 3;

/// VLESS v0 request header (without addons).
pub fn request_header(uuid: &[u8; 16], cmd: u8, dst: Option<&Address>) -> Vec<u8> {
    let mut h = Vec::with_capacity(48);
    h.push(0);
    h.extend_from_slice(uuid);
    h.push(0); // addons length
    h.push(cmd);
    if cmd != CMD_MUX {
        if let Some(d) = dst {
            write_vmess_addr(d, &mut h);
        }
    }
    h
}

pub struct Vless {
    info: OutboundInfo,
    uuid: [u8; 16],
    transport: Transport,
    xudp: bool,
    dial: proxy_core::DialOpts,
    encryption: Option<Arc<crate::vless_enc::ClientInstance>>,
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let name = o.req_str("name")?;
    let server = o.req_str("server")?;
    let port = o.req_port("port")?;
    let uuid_s = o.req_str("uuid")?;
    let mut flow = o.string("flow")?;
    let tls = o.flag("tls")?;
    let udp = o.flag("udp")?;
    let mut packet_addr = o.flag("packet-addr")?;
    let mut xudp = o.flag("xudp")?;
    let packet_encoding = o.string("packet-encoding")?;
    let encryption = o.string("encryption")?;
    let network = o.string("network")?;
    let _ = o.string_map("ws-headers")?;
    let mut vision = false;
    if flow.len() >= 16 {
        flow.truncate(16);
        if flow != "xtls-rprx-vision" {
            return Err(OptError(format!("unsupported xtls flow type: {flow}")));
        }
        vision = true;
    }
    match packet_encoding.as_str() {
        "packetaddr" | "packet" => {
            packet_addr = true;
            xudp = false;
        }
        _ => {
            if !packet_addr {
                xudp = true;
            }
        }
    }
    if xudp {
        packet_addr = false;
    }
    let _ = packet_addr;
    let enc = crate::vless_enc::new_client(&encryption)?;
    crate::ech::parse(o)?;
    crate::common::check_security(o, tls, false)?;
    if vision {
        // proxy-xtls integration point: proxy_xtls::vision::dial_vless
        return Err(crate::common::pending_error("vision"));
    }
    let st = StackOptions::parse(o, &server, port, tls, Proto::Vless)?;
    let transport = if network == "xhttp" {
        crate::transport::xhttp::build_vless_transport(o, &st, false)?
    } else {
        st.build(&network)?
    };
    Ok(Arc::new(Vless {
        info: OutboundInfo { name, addr: st.addr(), kind: "Vless", udp },
        uuid: crate::common::uuid_map(&uuid_s),
        transport,
        xudp,
        dial: proxy_core::DialOpts::from_opts(o)?,
        encryption: enc.map(Arc::new),
    }))
}

impl Vless {
    async fn connect(&self) -> io::Result<BoxStream> {
        let c = self.transport.connect().await.map_err(|e| connect_error(&self.info.addr, e))?;
        match &self.encryption {
            Some(e) => e.handshake(c).await.map_err(|e| connect_error(&self.info.addr, e)),
            None => Ok(c),
        }
    }
}

#[async_trait]
impl Outbound for Vless {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        let c = self.connect().await?;
        Ok(Box::new(ProtoStream::new(c, request_header(&self.uuid, CMD_TCP, Some(dst)), Response::Vless)))
    }

    async fn dial_udp(&self, dst: &Address) -> io::Result<BoxDatagram> {
        let target = crate::vmess::resolve_udp_target(dst, &self.dial).await?;
        let c = self.connect().await?;
        if self.xudp {
            let s = ProtoStream::new(c, request_header(&self.uuid, CMD_MUX, None), Response::Vless);
            Ok(Box::new(StreamDatagram::new(Box::new(s), Framing::Xudp { global_id: [0; 8] }, target, dst.clone())))
        } else {
            let magic = Address::Domain(PACKETADDR_MAGIC.into(), 443);
            let s = ProtoStream::new(c, request_header(&self.uuid, CMD_UDP, Some(&magic)), Response::Vless);
            Ok(Box::new(StreamDatagram::new(Box::new(s), Framing::LenPacketAddr, target, dst.clone())))
        }
    }
}
