use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use proxy_core::dialer::{bind_udp_for, connect_tcp, resolve, DialOpts};
use proxy_core::outbound::io_err;
use proxy_core::tls::{TlsClient, TlsOptions};
use proxy_core::{Address, ArcOutbound, AsyncStream, BoxDatagram, BoxStream, Datagram, OptResult, Opts, Outbound, OutboundInfo};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;

pub struct Socks5 {
    info: OutboundInfo,
    server: String,
    port: u16,
    user: String,
    pass: String,
    tls: Option<TlsClient>,
    dial: DialOpts,
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let name = o.req_str("name")?;
    let server = o.req_str("server")?;
    let port = o.req_port("port")?;
    let tls = if o.flag("tls")? {
        let t = TlsOptions {
            server_name: server.clone(),
            skip_cert_verify: o.flag("skip-cert-verify")?,
            fingerprint: o.string("fingerprint")?,
            name_cert_verify: o.string("name-cert-verify")?,
            certificate: o.string("certificate")?,
            private_key: o.string("private-key")?,
            ..Default::default()
        };
        Some(t.build()?)
    } else {
        None
    };
    Ok(Arc::new(Socks5 {
        info: OutboundInfo { name, addr: proxy_core::addr::join_host_port(&server, port), kind: "Socks5", udp: o.flag("udp")? },
        server,
        port,
        user: o.string("username")?,
        pass: o.string("password")?,
        tls,
        dial: DialOpts::from_opts(o)?,
    }))
}

/// transport/socks5 ClientHandshake; returns the bound address.
pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(rw: &mut S, addr: &[u8], cmd: u8, user: Option<(&str, &str)>) -> io::Result<Address> {
    rw.write_all(if user.is_some() { &[5, 1, 2] } else { &[5, 1, 0] }).await?;
    let mut b = [0u8; 2];
    rw.read_exact(&mut b).await?;
    if b[0] != 5 {
        return Err(io_err("SOCKS version error"));
    }
    if b[1] == 2 {
        let Some((u, p)) = user else { return Err(io_err("auth required")) };
        let mut m = vec![1u8, u.len() as u8];
        m.extend_from_slice(u.as_bytes());
        m.push(p.len() as u8);
        m.extend_from_slice(p.as_bytes());
        rw.write_all(&m).await?;
        rw.read_exact(&mut b).await?;
        if b[1] != 0 {
            return Err(io_err("rejected username/password"));
        }
    } else if b[1] != 0 {
        return Err(io_err("SOCKS need auth"));
    }
    let mut req = vec![5, cmd, 0];
    req.extend_from_slice(addr);
    rw.write_all(&req).await?;
    let mut h = [0u8; 3];
    rw.read_exact(&mut h).await?;
    Address::read_socks_from(rw).await
}

impl Socks5 {
    fn user(&self) -> Option<(&str, &str)> {
        if self.user.is_empty() {
            None
        } else {
            Some((self.user.as_str(), self.pass.as_str()))
        }
    }

    async fn control(&self) -> io::Result<BoxStream> {
        let tcp = connect_tcp(&self.server, self.port, &self.dial).await.map_err(|e| io_err(format!("{} connect error: {e}", self.info.addr)))?;
        let _ = tcp.set_nodelay(true);
        match &self.tls {
            None => Ok(Box::new(tcp)),
            Some(t) => {
                let s = t.connect(&self.server, tcp).await.map_err(|e| io_err(format!("{} connect error: {e}", self.info.addr)))?;
                Ok(Box::new(s))
            }
        }
    }
}

#[async_trait]
impl Outbound for Socks5 {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        let mut c = self.control().await?;
        client_handshake(&mut c, &dst.socks_bytes(), 1, self.user()).await?;
        Ok(c)
    }

    async fn dial_udp(&self, _dst: &Address) -> io::Result<BoxDatagram> {
        let mut c = self.control().await?;
        let any = Address::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        let bind = client_handshake(&mut c, &any.socks_bytes(), 3, self.user()).await.map_err(|e| io_err(format!("client hanshake error: {e}")))?;
        let mut target = match bind {
            Address::Ip(sa) => sa,
            Address::Domain(..) => return Err(io_err("invalid UDP bind address")),
        };
        if target.ip().is_unspecified() {
            let ip = resolve(&self.server, &self.dial).await?[0];
            target.set_ip(ip);
        }
        let sock = Arc::new(bind_udp_for(target.ip(), &self.dial).await?);
        // the association lives as long as the control connection
        let ctl = tokio::spawn(async move {
            let mut c: Box<dyn AsyncStream> = c;
            let mut buf = [0u8; 512];
            while let Ok(n) = c.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
        });
        Ok(Box::new(SocksPacket { sock, target, ctl }))
    }
}

struct SocksPacket {
    sock: Arc<UdpSocket>,
    target: SocketAddr,
    ctl: tokio::task::JoinHandle<()>,
}

impl Drop for SocksPacket {
    fn drop(&mut self) {
        self.ctl.abort();
    }
}

#[async_trait]
impl Datagram for SocksPacket {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        let mut p = vec![0u8, 0, 0];
        dst.write_socks(&mut p);
        p.extend_from_slice(buf);
        let mut t = self.target;
        if let (Ok(local), SocketAddr::V4(v4)) = (self.sock.local_addr(), t) {
            if local.is_ipv6() {
                t = SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port());
            }
        }
        self.sock.send_to(&p, t).await?;
        Ok(buf.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut tmp = vec![0u8; 65536];
        if self.ctl.is_finished() {
            return Err(io_err("use of closed network connection"));
        }
        let (n, _) = tokio::select! {
            r = self.sock.recv_from(&mut tmp) => r?,
            _ = async { while !self.ctl.is_finished() { tokio::time::sleep(std::time::Duration::from_millis(100)).await; } } => {
                return Err(io_err("use of closed network connection"));
            }
        };
        if n < 3 {
            return Err(io_err("insufficient length of packet"));
        }
        let (addr, used) = Address::read_socks(&tmp[3..n])?;
        let payload = &tmp[3 + used..n];
        let m = payload.len().min(buf.len());
        buf[..m].copy_from_slice(&payload[..m]);
        Ok((m, addr))
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }
    async fn close(&self) -> io::Result<()> {
        self.ctl.abort();
        Ok(())
    }
}
