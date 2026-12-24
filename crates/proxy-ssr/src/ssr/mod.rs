//! ShadowsocksR outbound (mihomo `adapter/outbound/shadowsocksr.go`).

pub mod cipher;
pub mod obfs;
pub mod protocol;
pub mod stream;
#[doc(hidden)]
pub mod testserver;
pub mod tools;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use proxy_core::addr::join_host_port;
use proxy_core::dialer::{connect_tcp, resolve_udp, udp_for_server, DialOpts};
use proxy_core::outbound::invalid_data;
use proxy_core::{Address, ArcOutbound, BoxDatagram, BoxStream, Datagram, OptError, OptResult, Opts, Outbound, OutboundInfo};
use tokio::io::AsyncWriteExt;
use tokio::net::UdpSocket;

use self::cipher::{CipherSpec, PickError, Picked};
use self::obfs::ObfsCfg;
use self::protocol::ProtoCfg;
pub use self::stream::{SsrCore, SsrStream};
use self::tools::append_rand;

pub struct ShadowsocksR {
    info: OutboundInfo,
    server: String,
    port: u16,
    core: Arc<SsrCore>,
    dial: DialOpts,
}

/// Build the shared codec state the way `NewShadowSocksR` does; errors are
/// mihomo's messages.
#[allow(clippy::too_many_arguments)]
pub fn build_core(
    server: &str,
    port: u16,
    cipher_name: &str,
    password: &str,
    obfs_name: &str,
    obfs_param: &str,
    proto_name: &str,
    proto_param: &str,
) -> Result<SsrCore, String> {
    let cipher_name = if cipher_name == "none" { "dummy" } else { cipher_name };
    let addr = join_host_port(server, port);
    let picked = match cipher::pick(cipher_name, password) {
        Ok(p) => p,
        Err(PickError::NotSupported) => {
            return Err(format!("ssr {addr} cipher: {cipher_name} initialize error: cipher not supported"))
        }
        Err(PickError::NotStream) => {
            return Err(format!("{cipher_name} is not none or a supported stream cipher in ssr"));
        }
    };
    let (spec, key, iv_size): (Option<CipherSpec>, Vec<u8>, usize) = match picked {
        // `option.Cipher == "dummy"` is case sensitive in mihomo
        Picked::Dummy { key } if cipher_name == "dummy" => (None, key, 0),
        Picked::Dummy { .. } => return Err(format!("{cipher_name} is not none or a supported stream cipher in ssr")),
        Picked::Stream(s) => {
            let k = s.key.clone();
            let iv = s.iv_size();
            (Some(s), k, iv)
        }
    };
    let (okind, ooverhead) = obfs::pick(obfs_name).map_err(|e| format!("ssr {addr} initialize obfs error: {e}"))?;
    let ocfg = ObfsCfg::new(okind, server, port, key.clone(), iv_size, obfs_param);
    let (pkind, poverhead) =
        protocol::pick(proto_name).map_err(|e| format!("ssr {addr} initialize protocol error: {e}"))?;
    let pcfg = ProtoCfg::new(pkind, key, ooverhead + poverhead, proto_param);
    Ok(SsrCore { cipher: spec, obfs: ocfg, proto: pcfg })
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let name = o.req_str("name")?;
    let server = o.req_str("server")?;
    let port = o.req_port("port")?;
    let password = o.req_str("password")?;
    let cipher = o.req_str("cipher")?;
    let obfs = o.req_str("obfs")?;
    let obfs_param = o.string("obfs-param")?;
    let protocol = o.req_str("protocol")?;
    let protocol_param = o.string("protocol-param")?;
    let udp = o.flag("udp")?;
    let dial = DialOpts::from_opts(o)?;
    let core = build_core(&server, port, &cipher, &password, &obfs, &obfs_param, &protocol, &protocol_param)
        .map_err(OptError)?;
    Ok(Arc::new(ShadowsocksR {
        info: OutboundInfo { name, addr: join_host_port(&server, port), kind: "ShadowsocksR", udp },
        server,
        port,
        core: Arc::new(core),
        dial,
    }))
}

impl ShadowsocksR {
    pub fn core(&self) -> &Arc<SsrCore> {
        &self.core
    }
}

/// `StreamConnContext`: wrap a connection and send the target address.
pub async fn stream_conn<S>(io: S, core: Arc<SsrCore>, dst: &Address) -> io::Result<SsrStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut s = SsrStream::new(io, core);
    s.write_all(&dst.socks_bytes()).await?;
    s.flush().await?;
    Ok(s)
}

#[async_trait]
impl Outbound for ShadowsocksR {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        let tcp = connect_tcp(&self.server, self.port, &self.dial)
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("{} connect error: {e}", self.info.addr)))?;
        let _ = tcp.set_nodelay(true);
        let s = stream_conn(tcp, self.core.clone(), dst).await?;
        Ok(Box::new(s))
    }

    /// mihomo's SSR ListenPacketContext ignores `udp:`.
    async fn dial_udp(&self, _dst: &Address) -> io::Result<BoxDatagram> {
        let (sock, server) = udp_for_server(&self.server, self.port, &self.dial).await?;
        Ok(Box::new(SsrDatagram { sock, server, core: self.core.clone(), dial: self.dial.clone() }))
    }
}

pub struct SsrDatagram {
    sock: UdpSocket,
    server: SocketAddr,
    core: Arc<SsrCore>,
    dial: DialOpts,
}

/// Seal one UDP packet: socks address + payload, protocol, then stream cipher.
pub fn seal_packet(core: &SsrCore, dst: &Address, payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut b = Vec::with_capacity(payload.len() + 64 + 160);
    dst.write_socks(&mut b);
    b.extend_from_slice(payload);
    core.proto.encode_packet(&mut b);
    match &core.cipher {
        None => Ok(b),
        Some(c) => {
            let mut out = Vec::with_capacity(c.iv_size() + b.len());
            append_rand(&mut out, c.iv_size());
            let mut enc = c.encrypter(&out);
            enc.apply(&mut b)?;
            out.extend_from_slice(&b);
            Ok(out)
        }
    }
}

/// Open one UDP packet in place; returns the source and payload range.
pub fn open_packet(core: &SsrCore, pkt: &mut [u8]) -> io::Result<(Address, std::ops::Range<usize>)> {
    let (start, data) = match &core.cipher {
        None => (0, &mut pkt[..]),
        Some(c) => {
            let ivs = c.iv_size();
            if pkt.len() < ivs {
                return Err(invalid_data("short packet"));
            }
            let (iv, rest) = pkt.split_at_mut(ivs);
            c.decrypter(iv).apply(rest)?;
            (ivs, rest)
        }
    };
    let n = core.proto.decode_packet(data)?;
    let (addr, al) = Address::read_socks(&data[..n]).map_err(|_| invalid_data("parse addr error"))?;
    Ok((addr, start + al..start + n))
}

#[async_trait]
impl Datagram for SsrDatagram {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        // mihomo writes resolved UDP addresses
        let ip = resolve_udp(dst, &self.dial).await?;
        let pkt = seal_packet(&self.core, &Address::Ip(ip), buf)?;
        self.sock.send_to(&pkt, self.server).await?;
        Ok(buf.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        if buf.len() >= 65536 {
            // decode in the caller's buffer
            let n = self.sock.recv(buf).await?;
            let (addr, r) = open_packet(&self.core, &mut buf[..n])?;
            if matches!(addr, Address::Domain(..)) {
                return Err(invalid_data("parse addr error"));
            }
            let len = r.len();
            buf.copy_within(r, 0);
            return Ok((len, addr));
        }
        let mut tmp = vec![0u8; 65536];
        let n = self.sock.recv(&mut tmp).await?;
        let (addr, r) = open_packet(&self.core, &mut tmp[..n])?;
        if matches!(addr, Address::Domain(..)) {
            return Err(invalid_data("parse addr error"));
        }
        let len = r.len().min(buf.len());
        buf[..len].copy_from_slice(&tmp[r.start..r.start + len]);
        Ok((len, addr))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }
}
