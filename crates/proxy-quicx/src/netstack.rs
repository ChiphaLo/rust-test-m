//! A userspace TCP/IP stack on smoltcp for layer-3 tunnels (MASQUE
//! CONNECT-IP): one interface with the tunnel's local addresses, TCP
//! connections as `AsyncRead + AsyncWrite` streams and UDP sockets as
//! `Datagram`s. Packets leave through `next_output` (batched) and enter
//! through `input`; a poll task drives the timers.

use std::collections::{HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use proxy_core::{Address, Datagram};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

const TX_QUEUE: usize = 512;
fn txq() -> usize { std::env::var("QX_TXQ").ok().and_then(|v| v.parse().ok()).unwrap_or(TX_QUEUE) }
fn envn(k: &str, d: usize) -> usize { std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d) }
const TCP_RX_BUF: usize = 1 << 20;
const TCP_TX_BUF: usize = 1 << 20;
const UDP_META: usize = 256;
const UDP_BUF: usize = 512 << 10;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

struct QDev {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

struct Rx(Vec<u8>);
impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for Tx<'a> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut v = vec![0u8; len];
        let r = f(&mut v);
        self.0.push_back(v);
        r
    }
}

impl Device for QDev {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _t: SInstant) -> Option<(Rx, Tx<'_>)> {
        if self.tx.len() >= txq() {
            return None;
        }
        let p = self.rx.pop_front()?;
        Some((Rx(p), Tx(&mut self.tx)))
    }
    fn transmit(&mut self, _t: SInstant) -> Option<Tx<'_>> {
        if self.tx.len() >= txq() {
            return None;
        }
        Some(Tx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = self.mtu;
        c
    }
}

struct State {
    iface: Interface,
    sockets: SocketSet<'static>,
    dev: QDev,
    ports: HashSet<u16>,
    zombies: Vec<(SocketHandle, std::time::Instant)>,
    closed: bool,
}

struct Inner {
    st: Mutex<State>,
    wake: Notify,
    out: Notify,
    v4: bool,
    v6: bool,
    cc: Option<tcp::CongestionControl>,
    started: std::sync::Once,
}

/// The stack. Cloning shares it.
#[derive(Clone)]
pub struct NetStack {
    inner: Arc<Inner>,
}

fn now() -> SInstant {
    SInstant::now()
}

impl NetStack {
    /// `cc`: mihomo ip-stack congestion-controller ("" / cubic / reno / bbr / bbr3).
    pub fn new(addrs: &[(IpAddr, u8)], mtu: usize, cc: &str) -> NetStack {
        let mut dev = QDev { rx: VecDeque::new(), tx: VecDeque::new(), mtu };
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = rand::random();
        let mut iface = Interface::new(cfg, &mut dev, now());
        let (mut v4, mut v6) = (false, false);
        iface.update_ip_addrs(|a| {
            for (ip, bits) in addrs {
                if ip.is_ipv4() {
                    v4 = true;
                } else {
                    v6 = true;
                }
                let _ = a.push(IpCidr::new(IpAddress::from(*ip), *bits));
            }
        });
        // everything goes out of the tunnel: a default route via an
        // arbitrary next hop (Medium::Ip has no neighbour resolution)
        let _ = iface.routes_mut().add_default_ipv4_route(std::net::Ipv4Addr::new(0, 0, 0, 1));
        let _ = iface.routes_mut().add_default_ipv6_route(std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        let cc = match cc {
            "reno" => Some(tcp::CongestionControl::Reno),
            "" | "cubic" | "bbr" | "bbr3" => Some(tcp::CongestionControl::Cubic),
            _ => None,
        };
        let inner = Arc::new(Inner {
            st: Mutex::new(State { iface, sockets: SocketSet::new(Vec::new()), dev, ports: HashSet::new(), zombies: Vec::new(), closed: false }),
            wake: Notify::new(),
            out: Notify::new(),
            v4,
            v6,
            cc,
            started: std::sync::Once::new(),
        });
        NetStack { inner }
    }

    /// Start the poll task (needs a runtime) on first use.
    fn ensure(&self) {
        let this = self.clone();
        self.inner.started.call_once(move || this.spawn_poll());
    }

    fn spawn_poll(&self) {
        let task_inner = self.inner.clone();
        tokio::spawn(async move {
            let inner = task_inner;
            loop {
                let delay = {
                    let mut st = inner.st.lock();
                    if st.closed {
                        return;
                    }
                    let s = &mut *st;
                    let t = now();
                    // smoltcp emits at most one segment per socket per poll:
                    // keep polling while it makes progress and the device
                    // has room
                    for _ in 0..256 {
                        let before = s.dev.tx.len();
                        let r = s.iface.poll(t, &mut s.dev, &mut s.sockets);
                        if r == smoltcp::iface::PollResult::None || s.dev.tx.len() == before || s.dev.tx.len() >= txq() {
                            break;
                        }
                    }
                    // reap closed sockets
                    let wall = std::time::Instant::now();
                    let mut i = 0;
                    while i < s.zombies.len() {
                        let (h, deadline) = s.zombies[i];
                        let st_ = s.sockets.get::<tcp::Socket>(h).state();
                        if matches!(st_, tcp::State::Closed | tcp::State::TimeWait) || wall >= deadline {
                            let port = s.sockets.get::<tcp::Socket>(h).local_endpoint().map(|e| e.port);
                            s.sockets.get_mut::<tcp::Socket>(h).abort();
                            s.sockets.remove(h);
                            if let Some(p) = port {
                                s.ports.remove(&p);
                            }
                            s.zombies.swap_remove(i);
                        } else {
                            i += 1;
                        }
                    }
                    if !s.dev.tx.is_empty() {
                        inner.out.notify_one();
                    }
                    if std::env::var("QX_DEBUG").is_ok() {
                        static LAST: Mutex<Option<std::time::Instant>> = parking_lot::const_mutex(None);
                        let mut l = LAST.lock();
                        if l.map(|x| x.elapsed() > Duration::from_millis(500)).unwrap_or(true) {
                            *l = Some(std::time::Instant::now());
                            let mut desc = String::new();
                            for (_, sk) in s.sockets.iter() {
                                if let smoltcp::socket::Socket::Tcp(t) = sk {
                                    desc += &format!(" [{} rq={} sq={}]", t.state(), t.recv_queue(), t.send_queue());
                                }
                            }
                            eprintln!("NS rx={} tx={} pd={:?}{}", s.dev.rx.len(), s.dev.tx.len(), s.iface.poll_delay(t, &s.sockets), desc);
                        }
                    }
                    let d = s.iface.poll_delay(t, &s.sockets).map(|d| Duration::from_micros(d.total_micros())).unwrap_or(Duration::from_secs(1));
                    // with the device full, wait for the tunnel to drain it
                    if d.is_zero() && s.dev.tx.len() >= txq() {
                        Duration::from_millis(50)
                    } else {
                        d
                    }
                };
                if delay.is_zero() {
                    tokio::task::yield_now().await;
                    continue;
                }
                let wake = inner.wake.notified();
                tokio::select! {
                    _ = wake => {}
                    _ = tokio::time::sleep(delay) => {}
                }
            }
        });
    }

    pub fn has_v4(&self) -> bool {
        self.inner.v4
    }
    pub fn has_v6(&self) -> bool {
        self.inner.v6
    }

    /// Feed IP packets received from the tunnel.
    pub fn input(&self, pkts: impl IntoIterator<Item = Vec<u8>>) {
        self.ensure();
        {
            let mut st = self.inner.st.lock();
            for p in pkts {
                if st.dev.rx.len() < 4096 {
                    st.dev.rx.push_back(p);
                }
            }
        }
        self.inner.wake.notify_one();
    }

    /// Wait for packets to send into the tunnel; returns a batch.
    pub async fn next_output(&self, out: &mut Vec<Vec<u8>>) {
        self.ensure();
        loop {
            let notified = self.inner.out.notified();
            {
                let mut st = self.inner.st.lock();
                if !st.dev.tx.is_empty() {
                    let was_full = st.dev.tx.len() >= txq();
                    out.extend(st.dev.tx.drain(..));
                    drop(st);
                    if was_full {
                        self.inner.wake.notify_one();
                    }
                    return;
                }
            }
            notified.await;
        }
    }

    fn alloc_port(st: &mut State) -> u16 {
        loop {
            let p = 49152 + (rand::random::<u16>() % 16384);
            if st.ports.insert(p) {
                return p;
            }
        }
    }

    pub async fn connect_tcp(&self, dst: SocketAddr) -> io::Result<TcpConn> {
        self.ensure();
        let h = {
            let mut st = self.inner.st.lock();
            let port = Self::alloc_port(&mut st);
            let mut s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0u8; envn("QX_RXBUF", TCP_RX_BUF)]), tcp::SocketBuffer::new(vec![0u8; envn("QX_TXBUF", TCP_TX_BUF)]));
            s.set_nagle_enabled(false);
            s.set_ack_delay(Some(smoltcp::time::Duration::from_millis(1)));
            if let Some(cc) = self.inner.cc {
                if std::env::var("QX_NOCC").is_err() { s.set_congestion_control(cc); }
            }
            if let Ok(v) = std::env::var("QX_ACKDELAY") { s.set_ack_delay(v.parse::<u64>().ok().map(smoltcp::time::Duration::from_millis)); }
            let st_ = &mut *st;
            let ep = IpEndpoint::from(dst);
            if let Err(e) = s.connect(st_.iface.context(), ep, port) {
                st_.ports.remove(&port);
                return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, format!("connect: {e}")));
            }
            st_.sockets.add(s)
        };
        self.inner.wake.notify_one();
        let conn = TcpConn { stack: self.clone(), h };
        let fut = std::future::poll_fn(|cx| {
            let mut st = self.inner.st.lock();
            let s = st.sockets.get_mut::<tcp::Socket>(h);
            match s.state() {
                tcp::State::Established | tcp::State::CloseWait => Poll::Ready(Ok(())),
                tcp::State::Closed | tcp::State::TimeWait | tcp::State::Closing | tcp::State::LastAck => {
                    Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionRefused, "connect: connection refused")))
                }
                _ => {
                    s.register_send_waker(cx.waker());
                    s.register_recv_waker(cx.waker());
                    Poll::Pending
                }
            }
        });
        match tokio::time::timeout(CONNECT_TIMEOUT, fut).await {
            Ok(Ok(())) => Ok(conn),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "connect: i/o timeout")),
        }
    }

    pub fn bind_udp(&self) -> io::Result<UdpConn> {
        self.ensure();
        let h = {
            let mut st = self.inner.st.lock();
            let port = Self::alloc_port(&mut st);
            let mut s = udp::Socket::new(
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; UDP_META], vec![0u8; UDP_BUF]),
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; UDP_META], vec![0u8; UDP_BUF]),
            );
            s.bind(IpListenEndpoint { addr: None, port }).map_err(|e| io::Error::new(io::ErrorKind::AddrInUse, e.to_string()))?;
            st.sockets.add(s)
        };
        Ok(UdpConn { stack: self.clone(), h, closed: std::sync::atomic::AtomicBool::new(false) })
    }

    pub fn close(&self) {
        self.inner.st.lock().closed = true;
        self.inner.wake.notify_one();
        self.inner.out.notify_waiters();
    }
}

/// A TCP connection in the stack.
pub struct TcpConn {
    stack: NetStack,
    h: SocketHandle,
}

impl AsyncRead for TcpConn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let inner = &self.stack.inner;
        let mut st = inner.st.lock();
        let s = st.sockets.get_mut::<tcp::Socket>(self.h);
        if s.can_recv() {
            let dst = buf.initialize_unfilled();
            match s.recv_slice(dst) {
                Ok(n) => {
                    buf.advance(n);
                    drop(st);
                    inner.wake.notify_one();
                    return Poll::Ready(Ok(()));
                }
                Err(_) => return Poll::Ready(Ok(())),
            }
        }
        if !s.may_recv() {
            return match s.state() {
                tcp::State::Closed if s.remote_endpoint().is_none() => Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, "connection reset by peer"))),
                _ => Poll::Ready(Ok(())),
            };
        }
        s.register_recv_waker(cx.waker());
        Poll::Pending
    }
}

impl AsyncWrite for TcpConn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let inner = &self.stack.inner;
        let mut st = inner.st.lock();
        let s = st.sockets.get_mut::<tcp::Socket>(self.h);
        if !s.may_send() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe")));
        }
        if s.can_send() {
            match s.send_slice(buf) {
                Ok(n) => {
                    drop(st);
                    inner.wake.notify_one();
                    return Poll::Ready(Ok(n));
                }
                Err(_) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))),
            }
        }
        s.register_send_waker(cx.waker());
        Poll::Pending
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let inner = &self.stack.inner;
        inner.st.lock().sockets.get_mut::<tcp::Socket>(self.h).close();
        inner.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for TcpConn {
    fn drop(&mut self) {
        let inner = &self.stack.inner;
        let mut st = inner.st.lock();
        st.sockets.get_mut::<tcp::Socket>(self.h).close();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        st.zombies.push((self.h, deadline));
        drop(st);
        inner.wake.notify_one();
    }
}

/// A UDP socket in the stack (wildcard address, both families).
pub struct UdpConn {
    stack: NetStack,
    h: SocketHandle,
    closed: std::sync::atomic::AtomicBool,
}

impl Drop for UdpConn {
    fn drop(&mut self) {
        let mut st = self.stack.inner.st.lock();
        let port = st.sockets.get::<udp::Socket>(self.h).endpoint().port;
        st.sockets.remove(self.h);
        st.ports.remove(&port);
    }
}

#[async_trait]
impl Datagram for UdpConn {
    async fn send_to(&self, buf: &[u8], dst: &Address) -> io::Result<usize> {
        let sa = match dst {
            Address::Ip(sa) => *sa,
            Address::Domain(..) => return Err(io::Error::new(io::ErrorKind::InvalidInput, "udp: destination must be an IP address")),
        };
        let ep = IpEndpoint::from(sa);
        std::future::poll_fn(|cx| {
            if self.closed.load(std::sync::atomic::Ordering::Acquire) {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection")));
            }
            let inner = &self.stack.inner;
            let mut st = inner.st.lock();
            let s = st.sockets.get_mut::<udp::Socket>(self.h);
            match s.send_slice(buf, ep) {
                Ok(()) => {
                    drop(st);
                    inner.wake.notify_one();
                    Poll::Ready(Ok(buf.len()))
                }
                Err(udp::SendError::BufferFull) => {
                    s.register_send_waker(cx.waker());
                    Poll::Pending
                }
                Err(e) => Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))),
            }
        })
        .await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Address)> {
        std::future::poll_fn(|cx| {
            if self.closed.load(std::sync::atomic::Ordering::Acquire) {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "use of closed network connection")));
            }
            let inner = &self.stack.inner;
            let mut st = inner.st.lock();
            let s = st.sockets.get_mut::<udp::Socket>(self.h);
            match s.recv_slice(buf) {
                Ok((n, meta)) => {
                    let ip: IpAddr = meta.endpoint.addr.into();
                    Poll::Ready(Ok((n, Address::Ip(SocketAddr::new(ip, meta.endpoint.port)))))
                }
                Err(udp::RecvError::Truncated) => Poll::Ready(Ok((0, Address::Ip(SocketAddr::from(([0, 0, 0, 0], 0)))))),
                Err(_) => {
                    s.register_recv_waker(cx.waker());
                    Poll::Pending
                }
            }
        })
        .await
    }

    async fn close(&self) -> io::Result<()> {
        self.closed.store(true, std::sync::atomic::Ordering::Release);
        let mut st = self.stack.inner.st.lock();
        st.sockets.get_mut::<udp::Socket>(self.h).close();
        Ok(())
    }
}

// ---------------------------------------------------------- IP helpers

pub fn ipv4_checksum(h: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for i in (0..20).step_by(2) {
        if i == 10 {
            continue;
        }
        sum += u16::from_be_bytes([h[i], h[i + 1]]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// connect-ip composeDatagram: decrement TTL / hop limit; None to drop.
pub fn prepare_outgoing(b: &mut [u8]) -> Option<()> {
    if b.is_empty() {
        return None;
    }
    match b[0] >> 4 {
        4 => {
            if b.len() < 20 || b[8] <= 1 {
                return None;
            }
            b[8] -= 1;
            let c = ipv4_checksum(&b[..20]);
            b[10..12].copy_from_slice(&c.to_be_bytes());
        }
        6 => {
            if b.len() < 40 || b[7] <= 1 {
                return None;
            }
            b[7] -= 1;
        }
        _ => return None,
    }
    Some(())
}

/// connect-ip handleIncomingProxiedPacket for a client that advertised
/// routes to everything: only the version and length are checked.
pub fn valid_incoming(b: &[u8]) -> bool {
    match b.first().map(|v| v >> 4) {
        Some(4) => b.len() >= 20,
        Some(6) => b.len() >= 40,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Two stacks wired back to back: TCP and UDP between them.
    #[tokio::test]
    async fn back_to_back() {
        let a = NetStack::new(&[("10.0.0.1".parse().unwrap(), 32)], 1280, "");
        let b = NetStack::new(&[("10.0.0.2".parse().unwrap(), 32)], 1280, "");
        for (x, y) in [(a.clone(), b.clone()), (b.clone(), a.clone())] {
            tokio::spawn(async move {
                let mut v = Vec::new();
                loop {
                    x.next_output(&mut v).await;
                    y.input(v.drain(..));
                }
            });
        }
        // a listener on b via a raw smoltcp listen socket
        let h = {
            let mut st = b.inner.st.lock();
            let mut s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0u8; 1 << 16]), tcp::SocketBuffer::new(vec![0u8; 1 << 16]));
            s.listen(7).unwrap();
            st.sockets.add(s)
        };
        let mut c = a.connect_tcp("10.0.0.2:7".parse().unwrap()).await.unwrap();
        let mut srv = TcpConn { stack: b.clone(), h };
        let data: Vec<u8> = (0..300_000).map(|i| i as u8).collect();
        let d2 = data.clone();
        let w = tokio::spawn(async move {
            c.write_all(&d2).await.unwrap();
            c
        });
        let mut got = vec![0u8; data.len()];
        srv.read_exact(&mut got).await.unwrap();
        assert_eq!(got, data);
        let _c = w.await.unwrap();
        let ua = a.bind_udp().unwrap();
        let ub = b.bind_udp().unwrap();
        let bport = { b.inner.st.lock().sockets.get::<udp::Socket>(ub.h).endpoint().port };
        ua.send_to(b"hello", &Address::Ip(SocketAddr::new("10.0.0.2".parse().unwrap(), bport))).await.unwrap();
        let mut buf = [0u8; 16];
        let (n, from) = ub.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(from.ip(), Some("10.0.0.1".parse().unwrap()));
    }
}
