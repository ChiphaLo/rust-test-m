//! mihomo `vless` outbound (adapter/outbound/vless.go, transport/vless).

use std::io;
use std::sync::Arc;

use async_trait::async_trait;

use proxy_core::{Address, ArcOutbound, BoxDatagram, BoxStream, OptResult, Opts, Outbound, OutboundInfo};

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
    /// `flow: xtls-rprx-vision`
    vision: Option<Vision>,
}

/// XTLS Vision through proxy-xtls: it owns the outer TLS (plain TLS 1.3
/// or REALITY) over the raw TCP connection.
struct Vision {
    flow: String,
    sni: String,
    alpn: Vec<String>,
    tls: proxy_core::tls::TlsOptions,
    security: Arc<proxy_xtls::Security>,
    encoding: proxy_xtls::vision::PacketEncoding,
    /// mihomo fails at dial time when the conn below vision is not a TLS
    /// (or REALITY) connection
    unusable: Option<&'static str>,
}

const VISION_NOT_TLS: &str = r#"failed to use vision, maybe "tls" is not enable and "encryption" is empty"#;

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
    let vision = proxy_xtls::vision::check_flow(&flow)?.is_some();
    if vision {
        flow.truncate(16);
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
    let enc = crate::vless_enc::new_client(&encryption)?;
    crate::ech::parse(o)?;
    let security = crate::common::security(o, tls, false)?;
    let st = StackOptions::parse(o, &server, port, tls, Proto::Vless, security.clone())?;
    let vision = if vision {
        let tcp = !matches!(network.as_str(), "ws" | "http" | "h2" | "grpc" | "xhttp");
        // with encryption, vision.NewConn finds the CommonConn on any
        // transport; without it, it needs the outer TLS 1.3 conn
        let unusable = if enc.is_some() {
            None
        } else if !tls || !tcp || !matches!(&*security, proxy_xtls::Security::None | proxy_xtls::Security::Reality(_)) {
            Some(VISION_NOT_TLS)
        } else {
            None
        };
        let mut topts = st.base.clone();
        let sni = if st.sni.is_empty() { server.clone() } else { st.sni.clone() };
        topts.server_name = sni.clone();
        Some(Vision {
            flow: flow.clone(),
            sni,
            alpn: st.alpn.clone().unwrap_or_default(),
            tls: topts,
            security: security.clone(),
            encoding: proxy_xtls::vision::PacketEncoding::from_options(&packet_encoding, packet_addr, xudp),
            unusable,
        })
    } else {
        None
    };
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
        vision,
    }))
}

impl Vless {
    /// Encryption + Vision: the transport, the encryption handshake, then
    /// VLESS with Vision over the CommonConn.
    async fn vision_enc(&self, enc: &Arc<crate::vless_enc::ClientInstance>, v: &Vision, target: &proxy_xtls::vision::VlessTarget) -> io::Result<proxy_xtls::vision::VlessStream> {
        let c = self.transport.connect().await.map_err(|e| connect_error(&self.info.addr, e))?;
        let cc = enc.handshake_common(c).await.map_err(|e| connect_error(&self.info.addr, e))?;
        let vision = proxy_xtls::vision::check_flow(&v.flow).map_err(io::Error::from)?.is_some();
        Ok(proxy_xtls::vision::VlessStream::new(cc, self.uuid, vision, target))
    }

    async fn vision_raw(&self, v: &Vision) -> io::Result<BoxStream> {
        if let Some(e) = v.unusable {
            // the transport is dialled first, like mihomo
            let _ = self.connect().await?;
            return Err(connect_error(&self.info.addr, io::Error::other(e)));
        }
        self.transport.dialer.tcp().await.map_err(|e| connect_error(&self.info.addr, e))
    }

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
        if let (Some(v), Some(enc)) = (&self.vision, &self.encryption) {
            return Ok(Box::new(self.vision_enc(enc, v, &proxy_xtls::vision::VlessTarget::Tcp(dst.clone())).await?));
        }
        if let Some(v) = &self.vision {
            let raw = self.vision_raw(v).await?;
            let alpn: Vec<&str> = v.alpn.iter().map(|s| s.as_str()).collect();
            return proxy_xtls::vision::dial_vless(raw, &v.sni, &alpn, &v.tls, &v.security, self.uuid, &v.flow, dst, false)
                .await
                .map_err(|e| connect_error(&self.info.addr, e));
        }
        let c = self.connect().await?;
        Ok(Box::new(ProtoStream::new(c, request_header(&self.uuid, CMD_TCP, Some(dst)), Response::Vless)))
    }

    async fn dial_udp(&self, dst: &Address) -> io::Result<BoxDatagram> {
        let target = crate::vmess::resolve_udp_target(dst, &self.dial).await?;
        if let (Some(v), Some(enc)) = (&self.vision, &self.encryption) {
            let s = self.vision_enc(enc, v, &proxy_xtls::vision::udp_target(v.encoding, &target)).await?;
            return Ok(Box::new(proxy_xtls::vision::VlessPacketConn::new(Box::new(s), v.encoding, target)));
        }
        if let Some(v) = &self.vision {
            let raw = self.vision_raw(v).await?;
            let alpn: Vec<&str> = v.alpn.iter().map(|s| s.as_str()).collect();
            return proxy_xtls::vision::dial_vless_udp(raw, &v.sni, &alpn, &v.tls, &v.security, self.uuid, &v.flow, &target, v.encoding)
                .await
                .map_err(|e| connect_error(&self.info.addr, e));
        }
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
