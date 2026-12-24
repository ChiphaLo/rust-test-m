//! mihomo `trojan` outbound (adapter/outbound/trojan.go, transport/trojan).

use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use sha2::{Digest, Sha224};

use proxy_core::{Address, ArcOutbound, BoxDatagram, BoxStream, OptError, OptResult, Opts, Outbound, OutboundInfo};

use crate::datagram::{Framing, StreamDatagram};
use crate::proto_stream::{ProtoStream, Response};
use crate::ss::SsCipher;
use crate::stack::{Proto, StackOptions};
use crate::transport::{connect_error, Transport};

pub const CMD_TCP: u8 = 1;
pub const CMD_UDP: u8 = 3;

/// `trojan.Key`: hex(SHA-224(password)).
pub fn key(password: &str) -> [u8; 56] {
    let h = Sha224::digest(password.as_bytes());
    let mut out = [0u8; 56];
    out.copy_from_slice(hex::encode(h).as_bytes());
    out
}

pub fn header(key: &[u8; 56], cmd: u8, dst: &Address) -> Vec<u8> {
    let mut b = Vec::with_capacity(56 + 2 + 1 + dst.socks_len() + 2);
    b.extend_from_slice(key);
    b.extend_from_slice(b"\r\n");
    b.push(cmd);
    dst.write_socks(&mut b);
    b.extend_from_slice(b"\r\n");
    b
}

pub struct Trojan {
    info: OutboundInfo,
    key: [u8; 56],
    transport: Transport,
    ss: Option<SsCipher>,
    dial: proxy_core::DialOpts,
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let name = o.req_str("name")?;
    let server = o.req_str("server")?;
    let port = o.req_port("port")?;
    let password = o.req_str("password")?;
    let udp = o.flag("udp")?;
    let network = o.string("network")?;
    crate::ech::parse(o)?;
    // trojan always runs TLS; reality/shadow-tls/restls/jls need proxy-xtls
    crate::common::check_security(o, true, false)?;
    let sso = o.map_or_empty("ss-opts")?;
    let ss = if sso.flag("enabled")? {
        let pw = sso.string("password")?;
        if pw.is_empty() {
            return Err(OptError("empty password".into()));
        }
        let mut method = sso.string("method")?;
        if method.is_empty() {
            method = "AES-128-GCM".into();
        }
        Some(SsCipher::pick(&method, &pw)?)
    } else {
        None
    };
    let st = StackOptions::parse(o, &server, port, true, Proto::Trojan)?;
    let transport = st.build(&network)?;
    Ok(Arc::new(Trojan {
        info: OutboundInfo { name, addr: st.addr(), kind: "Trojan", udp },
        key: key(&password),
        transport,
        ss,
        dial: proxy_core::DialOpts::from_opts(o)?,
    }))
}

impl Trojan {
    async fn stream(&self, cmd: u8, dst: &Address) -> io::Result<BoxStream> {
        let c = self.transport.connect().await.map_err(|e| connect_error(&self.info.addr, e))?;
        let c = match &self.ss {
            Some(s) => s.stream(c),
            None => c,
        };
        Ok(Box::new(ProtoStream::new(c, header(&self.key, cmd, dst), Response::None)))
    }
}

#[async_trait]
impl Outbound for Trojan {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        self.stream(CMD_TCP, dst).await
    }

    async fn dial_udp(&self, dst: &Address) -> io::Result<BoxDatagram> {
        let target = crate::vmess::resolve_udp_target(dst, &self.dial).await?;
        let s = self.stream(CMD_UDP, dst).await?;
        Ok(Box::new(StreamDatagram::new(s, Framing::Trojan, target, dst.clone())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trojan_key() {
        assert_eq!(&key("password")[..], b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01");
    }
}
