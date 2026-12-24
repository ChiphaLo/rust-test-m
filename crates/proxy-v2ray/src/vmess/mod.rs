//! VMess client (metacubex/sing-vmess v0.2.5 client.go) and the mihomo
//! `vmess` outbound (adapter/outbound/vmess.go).

pub mod codec;
pub mod crypto;

use std::io;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{AsyncStreamCipher, KeyIvInit};
use async_trait::async_trait;
use hmac::Mac;
use rand::{Rng, RngCore};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};

use proxy_core::dialer::resolve;
use proxy_core::{Address, ArcOutbound, BoxDatagram, BoxStream, OptError, OptResult, Opts, Outbound, OutboundInfo};

use self::codec::*;
use self::crypto::*;
use crate::datagram::{write_vmess_addr, Framing as DgFraming, StreamDatagram, PACKETADDR_MAGIC};
use crate::transport::{connect_error, Transport};

pub const CMD_TCP: u8 = 1;
pub const CMD_UDP: u8 = 2;
pub const CMD_MUX: u8 = 3;

pub struct VmessClient {
    key: [u8; 16],
    security: u8,
    global_padding: bool,
    authenticated_length: bool,
    alter: Option<[u8; 16]>,
}

impl VmessClient {
    /// `vmess.NewClient(uuid, security, alterId, options...)`
    pub fn new(uuid: &str, security: &str, alter: i64, global_padding: bool, authenticated_length: bool) -> OptResult<VmessClient> {
        let user = crate::common::uuid_map(uuid);
        let security = match security {
            "auto" => auto_security(),
            "none" | "zero" => SEC_NONE,
            "aes-128-cfb" => SEC_LEGACY,
            "aes-128-gcm" => SEC_AES128GCM,
            "chacha20-poly1305" => SEC_CHACHA,
            other => return Err(OptError(format!("vmess: unsupported security type: {other}"))),
        };
        Ok(VmessClient {
            key: cmd_key(&user),
            security,
            global_padding,
            authenticated_length,
            alter: if alter > 0 { Some(alter_id(&user)) } else { None },
        })
    }

    /// Build the request for `command` and wrap `upstream`. `packet` makes
    /// every read/write one datagram chunk.
    pub fn stream(&self, upstream: BoxStream, command: u8, dst: Option<&Address>, packet: bool) -> VmessStream {
        let mut rng = rand::thread_rng();
        let mut req_key = [0u8; 16];
        let mut req_nonce = [0u8; 16];
        rng.fill_bytes(&mut req_key);
        rng.fill_bytes(&mut req_nonce);
        let mut option = 0u8;
        match self.security {
            SEC_NONE => {
                if command == CMD_UDP {
                    option = OPT_CHUNK_STREAM;
                }
            }
            SEC_LEGACY => option = OPT_CHUNK_STREAM,
            _ => {
                option = OPT_CHUNK_STREAM | OPT_CHUNK_MASKING;
                if self.global_padding {
                    option |= OPT_GLOBAL_PADDING;
                }
                if self.authenticated_length {
                    option |= OPT_AUTH_LEN;
                }
            }
        }
        let resp_check: u8 = rng.gen();
        let padding_len = rng.gen_range(0..16usize);
        // header body
        let mut h = Vec::with_capacity(96);
        h.push(1);
        h.extend_from_slice(&req_nonce);
        h.extend_from_slice(&req_key);
        h.push(resp_check);
        h.push(option);
        h.push(((padding_len as u8) << 4) | self.security);
        h.push(0);
        h.push(command);
        if command != CMD_MUX {
            if let Some(d) = dst {
                write_vmess_addr(d, &mut h);
            }
        }
        let st = h.len();
        h.resize(st + padding_len, 0);
        rng.fill_bytes(&mut h[st..]);
        let sum = fnv1a32(&h);
        h.extend_from_slice(&sum.to_be_bytes());

        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        let (request, resp, rkey, riv) = match &self.alter {
            Some(alter_key) => {
                let ts = now as u64;
                let mut mac = <hmac::Hmac<md5::Md5> as Mac>::new_from_slice(alter_key).unwrap();
                mac.update(&ts.to_be_bytes());
                let mut out = mac.finalize().into_bytes().to_vec();
                let mut th = Vec::with_capacity(32);
                for _ in 0..4 {
                    th.extend_from_slice(&ts.to_be_bytes());
                }
                let iv = md5(&th);
                cfb_mode::Encryptor::<aes::Aes128>::new(&self.key.into(), &iv.into()).encrypt(&mut h);
                out.extend_from_slice(&h);
                let rkey = md5(&req_key);
                let riv = md5(&req_nonce);
                let resp = RespHeader::Legacy { dec: Box::new(new_cfb_dec(&rkey, &riv)), check: resp_check };
                (out, resp, rkey, riv)
            }
            None => {
                let mut rnd = [0u8; 4];
                rng.fill_bytes(&mut rnd);
                let aid = auth_id(&self.key, now, rnd);
                let mut conn_nonce = [0u8; 8];
                rng.fill_bytes(&mut conn_nonce);
                let mut out = Vec::with_capacity(16 + 18 + 8 + h.len() + 16);
                out.extend_from_slice(&aid);
                let lk = kdf16(&self.key, KDF_HDR_LEN_KEY, &[&aid, &conn_nonce]);
                let ln = kdf12(&self.key, KDF_HDR_LEN_IV, &[&aid, &conn_nonce]);
                let mut lenb = (h.len() as u16).to_be_bytes().to_vec();
                seal_once(&lk, ln, &aid, &mut lenb);
                out.extend_from_slice(&lenb);
                out.extend_from_slice(&conn_nonce);
                let hk = kdf16(&self.key, KDF_HDR_KEY, &[&aid, &conn_nonce]);
                let hn = kdf12(&self.key, KDF_HDR_IV, &[&aid, &conn_nonce]);
                seal_once(&hk, hn, &aid, &mut h);
                out.extend_from_slice(&h);
                let rkey = sha256_16(&req_key);
                let riv = sha256_16(&req_nonce);
                let resp = RespHeader::Aead {
                    len: CounterAeadOnce::new(&kdf16(&rkey, KDF_RESP_LEN_KEY, &[]), kdf12(&riv, KDF_RESP_LEN_IV, &[])),
                    body: CounterAeadOnce::new(&kdf16(&rkey, KDF_RESP_KEY, &[]), kdf12(&riv, KDF_RESP_IV, &[])),
                };
                (out, resp, rkey, riv)
            }
        };
        let wf = Framing::new(self.security, option, &req_key, &req_nonce, &req_key, &req_nonce);
        let rf = Framing::new(self.security, option, &rkey, &riv, &req_key, &req_nonce);
        let wcfb = if self.security == SEC_LEGACY { Some(Box::new(new_cfb_enc(&req_key, &req_nonce))) } else { None };
        // legacy body with the AEAD header starts a fresh CFB stream; with the
        // legacy header it continues the header's stream (set in ReadState)
        let rcfb = if self.security == SEC_LEGACY && self.alter.is_none() { Some(Box::new(new_cfb_dec(&rkey, &riv))) } else { None };
        let r = ReadState::new(rf, resp, rcfb, packet);
        let w = WriteState::new(wf, request, wcfb, packet);
        VmessStream::new(upstream, r, w)
    }
}

fn seal_once(key: &[u8; 16], nonce: [u8; 12], aad: &[u8], data: &mut Vec<u8>) {
    let k = LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM, key).unwrap());
    k.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), data).unwrap();
}

/// `AutoSecurityType`
fn auto_security() -> u8 {
    if cfg!(any(target_arch = "x86_64", target_arch = "s390x", target_arch = "aarch64")) {
        SEC_AES128GCM
    } else {
        SEC_CHACHA
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UdpMode {
    Default,
    Xudp,
    PacketAddr,
}

pub struct Vmess {
    info: OutboundInfo,
    client: VmessClient,
    transport: Transport,
    udp_mode: UdpMode,
    dial: proxy_core::DialOpts,
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let name = o.req_str("name")?;
    let server = o.req_str("server")?;
    let port = o.req_port("port")?;
    let uuid = o.req_str("uuid")?;
    let alter = o.req_int("alterId")?;
    let cipher = o.req_str("cipher")?;
    let udp = o.flag("udp")?;
    let network = o.string("network")?;
    let tls = o.flag("tls")?;
    let mut packet_addr = o.flag("packet-addr")?;
    let mut xudp = o.flag("xudp")?;
    let packet_encoding = o.string("packet-encoding")?;
    let global_padding = o.flag("global-padding")?;
    let auth_len = o.flag("authenticated-length")?;
    let client = VmessClient::new(&uuid, &cipher.to_ascii_lowercase(), alter, global_padding, auth_len)?;
    match packet_encoding.as_str() {
        "packetaddr" | "packet" => packet_addr = true,
        "xudp" => xudp = true,
        _ => {}
    }
    if xudp {
        packet_addr = false;
    }
    let addr = proxy_core::addr::join_host_port(&server, port);
    let tlsmirror = !o.map_or_empty("tlsmirror-opts")?.string("primary-key")?.is_empty();
    crate::ech::parse(o)?;
    let security = crate::common::security(o, tls, tlsmirror)?;
    if network == "mkcp" || network == "kcp" {
        if let Some(m @ ("ShadowTLS" | "Restls" | "JLS")) = security.mode_name() {
            return Err(OptError(format!("{m} only supports TCP transports")));
        }
    }
    if tlsmirror {
        return Err(OptError("tlsmirror-opts: not supported by this build".into()));
    }
    let st = crate::stack::StackOptions::parse(o, &server, port, tls, crate::stack::Proto::Vmess, security)?;
    let transport = st.build(&network)?;
    let dial = proxy_core::DialOpts::from_opts(o)?;
    Ok(Arc::new(Vmess {
        info: OutboundInfo { name, addr, kind: "Vmess", udp },
        client,
        transport,
        udp_mode: if xudp {
            UdpMode::Xudp
        } else if packet_addr {
            UdpMode::PacketAddr
        } else {
            UdpMode::Default
        },
        dial,
    }))
}

pub async fn resolve_udp_target(dst: &Address, opts: &proxy_core::DialOpts) -> io::Result<Address> {
    match dst {
        Address::Ip(_) => Ok(dst.clone()),
        Address::Domain(h, p) => {
            let ips = resolve(h, opts).await.map_err(|e| io::Error::new(e.kind(), format!("can't resolve ip: {e}")))?;
            Ok(Address::Ip(std::net::SocketAddr::new(ips[0], *p)))
        }
    }
}

#[async_trait]
impl Outbound for Vmess {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        let c = self.transport.connect().await.map_err(|e| connect_error(&self.info.addr, e))?;
        Ok(Box::new(self.client.stream(c, CMD_TCP, Some(dst), false)))
    }

    async fn dial_udp(&self, dst: &Address) -> io::Result<BoxDatagram> {
        let target = resolve_udp_target(dst, &self.dial).await?;
        let c = self.transport.connect().await.map_err(|e| connect_error(&self.info.addr, e))?;
        let d: BoxDatagram = match self.udp_mode {
            UdpMode::Xudp => {
                let s = self.client.stream(c, CMD_MUX, None, false);
                Box::new(StreamDatagram::new(Box::new(s), DgFraming::Xudp { global_id: [0; 8] }, target, dst.clone()))
            }
            UdpMode::PacketAddr => {
                let magic = Address::Domain(PACKETADDR_MAGIC.into(), 443);
                let s = self.client.stream(c, CMD_UDP, Some(&magic), true);
                Box::new(StreamDatagram::new(Box::new(s), DgFraming::VmessPacketAddr, target, dst.clone()))
            }
            UdpMode::Default => {
                let s = self.client.stream(c, CMD_UDP, Some(&target), true);
                Box::new(StreamDatagram::new(Box::new(s), DgFraming::VmessChunk, target, dst.clone()))
            }
        };
        Ok(d)
    }
}
