//! A userspace TCP/IP stack (smoltcp, `Medium::Ip`) for layer-3 tunnels.
//!
//! The tunnel feeds decrypted IP packets in with [`Stack::input`] /
//! [`Stack::input_batch`] and receives outgoing IP packets through its
//! [`PacketSink`]. On top of it [`Stack::connect_tcp`] gives tokio
//! `AsyncRead + AsyncWrite` streams and [`Stack::udp`] datagram sockets.
//!
//! Design: the stack state lives behind one mutex. Work is done
//! run-to-completion by whoever touches the stack (the tunnel's receive task
//! after injecting packets, an application read/write), and a small timer
//! task handles retransmissions and delayed ACKs. Outgoing packets are
//! written into one reusable buffer with head/tail room so the tunnel can
//! encrypt in place.

use std::collections::{HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use parking_lot::Mutex;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address, Ipv6Address};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

pub use smoltcp::wire::IpCidr as Cidr;

/// Where the stack's outgoing IP packets go.
pub trait PacketSink: Send + Sync + 'static {
    /// Bytes reserved in front of every packet handed to [`send`](Self::send).
    fn headroom(&self) -> usize {
        0
    }
    /// Bytes reserved after every packet.
    fn tailroom(&self) -> usize {
        0
    }
    /// `buf` is `headroom + pkt_len + tailroom` bytes long with the IP packet
    /// at `buf[headroom..headroom + pkt_len]`; the sink may modify it freely.
    fn send(&self, buf: &mut [u8], pkt_len: usize);
    /// Called after each pass of the stack: sends what [`send`](Self::send) queued.
    fn flush(&self) {}
}

/// TCP congestion control of the stack's sockets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Congestion {
    None,
    Reno,
    Cubic,
}

#[derive(Clone, Debug)]
pub struct StackConfig {
    /// Local addresses with their prefixes.
    pub addrs: Vec<IpCidr>,
    /// IP MTU.
    pub mtu: usize,
    pub tcp_rx_buf: usize,
    pub tcp_tx_buf: usize,
    pub udp_buf: usize,
    /// Verify checksums of incoming packets (not needed behind an AEAD tunnel).
    pub verify_rx_checksum: bool,
    /// Keep-alive interval for TCP sockets.
    pub tcp_keepalive: Option<Duration>,
    pub congestion: Congestion,
}

impl Default for StackConfig {
    fn default() -> Self {
        StackConfig {
            addrs: Vec::new(),
            mtu: 1420,
            tcp_rx_buf: 4 << 20,
            tcp_tx_buf: 2 << 20,
            udp_buf: 1 << 20,
            verify_rx_checksum: false,
            tcp_keepalive: Some(Duration::from_secs(15)),
            congestion: Congestion::Cubic,
        }
    }
}

const MAX_RX_QUEUE: usize = 4096;

struct Dev {
    rx: VecDeque<Vec<u8>>,
    pool: Vec<Vec<u8>>,
    tx: TxState,
    caps: DeviceCapabilities,
}

struct TxState {
    buf: Vec<u8>,
    head: usize,
    tail: usize,
    sink: Arc<dyn PacketSink>,
}

struct RxTok<'a> {
    buf: Vec<u8>,
    pool: &'a mut Vec<Vec<u8>>,
}

impl RxToken for RxTok<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        let r = f(&self.buf);
        if self.pool.len() < 256 {
            self.pool.push(self.buf);
        }
        r
    }
}

struct TxTok<'a> {
    tx: &'a mut TxState,
}

impl TxToken for TxTok<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let total = self.tx.head + len + self.tx.tail;
        if self.tx.buf.len() < total {
            self.tx.buf.resize(total, 0);
        }
        let head = self.tx.head;
        let r = f(&mut self.tx.buf[head..head + len]);
        self.tx.sink.send(&mut self.tx.buf[..total], len);
        r
    }
}

impl Device for Dev {
    type RxToken<'a> = RxTok<'a>;
    type TxToken<'a> = TxTok<'a>;

    fn receive(&mut self, _ts: SInstant) -> Option<(RxTok<'_>, TxTok<'_>)> {
        let Dev { rx, pool, tx, .. } = self;
        let buf = rx.pop_front()?;
        Some((RxTok { buf, pool }, TxTok { tx }))
    }

    fn transmit(&mut self, _ts: SInstant) -> Option<TxTok<'_>> {
        Some(TxTok { tx: &mut self.tx })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        self.caps.clone()
    }
}

struct Orphan {
    handle: SocketHandle,
    port: u16,
    deadline: SInstant,
}

struct Inner {
    iface: Interface,
    dev: Dev,
    sockets: SocketSet<'static>,
    orphans: Vec<Orphan>,
    ports: HashSet<u16>,
    next_port: u16,
}

/// The userspace network stack.
pub struct Stack {
    inner: Mutex<Inner>,
    cfg: StackConfig,
    timer: Arc<Notify>,
    /// smoltcp milliseconds of the timer task's next wake-up.
    timer_at: AtomicU64,
    closed: AtomicBool,
}

fn now() -> SInstant {
    SInstant::now()
}

impl Stack {
    /// Builds the stack and spawns its timer task on the current tokio runtime.
    pub fn new(cfg: StackConfig, sink: Arc<dyn PacketSink>) -> Arc<Stack> {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        // smoltcp's IPv4 fragmenter uses the whole MTU for the first
        // fragment; keep its payload a multiple of 8 so offsets are exact.
        caps.max_transmission_unit = cfg.mtu - (cfg.mtu.saturating_sub(20) % 8);
        let mut cs = ChecksumCapabilities::default();
        if !cfg.verify_rx_checksum {
            cs.ipv4 = Checksum::Tx;
            cs.tcp = Checksum::Tx;
            cs.udp = Checksum::Tx;
            cs.icmpv4 = Checksum::Tx;
            cs.icmpv6 = Checksum::Tx;
        }
        caps.checksum = cs;
        let head = sink.headroom();
        let tail = sink.tailroom();
        let mut dev = Dev {
            rx: VecDeque::with_capacity(256),
            pool: Vec::new(),
            tx: TxState { buf: vec![0u8; head + cfg.mtu + tail + 64], head, tail, sink },
            caps,
        };
        let mut icfg = Config::new(HardwareAddress::Ip);
        icfg.random_seed = rand::random();
        let mut iface = Interface::new(icfg, &mut dev, now());
        let mut has4 = false;
        let mut has6 = false;
        iface.update_ip_addrs(|a| {
            for c in &cfg.addrs {
                if a.push(*c).is_err() {
                    break;
                }
                match c.address() {
                    IpAddress::Ipv4(_) => has4 = true,
                    IpAddress::Ipv6(_) => has6 = true,
                }
            }
        });
        // Every destination is reachable through the tunnel; with Medium::Ip
        // the gateway address only has to exist.
        if has4 {
            let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
        }
        if has6 {
            let _ = iface.routes_mut().add_default_ipv6_route(Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        }
        let stack = Arc::new(Stack {
            inner: Mutex::new(Inner {
                iface,
                dev,
                sockets: SocketSet::new(Vec::new()),
                orphans: Vec::new(),
                ports: HashSet::new(),
                next_port: 49152 + (rand::random::<u16>() % 16000),
            }),
            cfg,
            timer: Arc::new(Notify::new()),
            timer_at: AtomicU64::new(u64::MAX),
            closed: AtomicBool::new(false),
        });
        let weak = Arc::downgrade(&stack);
        tokio::spawn(timer_task(weak, stack.timer.clone()));
        stack
    }

    pub fn config(&self) -> &StackConfig {
        &self.cfg
    }

    /// Whether the stack has a local address of `ip`'s family.
    pub fn has_family(&self, v6: bool) -> bool {
        self.cfg.addrs.iter().any(|c| matches!(c.address(), IpAddress::Ipv6(_)) == v6)
    }

    /// Stops the stack: all sockets fail from now on.
    pub fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let mut g = self.inner.lock();
        for (_, sock) in g.sockets.iter_mut() {
            match sock {
                smoltcp::socket::Socket::Tcp(t) => t.abort(),
                smoltcp::socket::Socket::Udp(u) => u.close(),
                #[allow(unreachable_patterns)]
                _ => {}
            }
        }
        drop(g);
        self.timer.notify_one();
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    /// Feeds one incoming IP packet and processes it.
    pub fn input(&self, pkt: &[u8]) {
        let mut g = self.inner.lock();
        g.push_rx(pkt);
        self.poll_locked(&mut g);
    }

    /// Feeds several incoming IP packets and processes them in one pass.
    pub fn input_batch<'a>(&self, pkts: impl IntoIterator<Item = &'a [u8]>) {
        let mut g = self.inner.lock();
        for p in pkts {
            g.push_rx(p);
        }
        self.poll_locked(&mut g);
    }

    /// Processes pending work now.
    pub fn poll(&self) {
        let mut g = self.inner.lock();
        self.poll_locked(&mut g);
    }

    fn poll_locked(&self, g: &mut Inner) {
        let t = now();
        let Inner { iface, dev, sockets, .. } = g;
        // smoltcp dispatches at most one segment per socket per egress pass:
        // keep polling while it makes progress.
        for _ in 0..4096 {
            if iface.poll(t, dev, sockets) == smoltcp::iface::PollResult::None {
                break;
            }
        }
        dev.tx.sink.flush();
        g.reap(t);
        let at = match g.iface.poll_at(t, &g.sockets) {
            Some(at) => at.total_millis().max(0) as u64,
            None => u64::MAX,
        };
        if at < self.timer_at.load(Ordering::Relaxed) {
            self.timer_at.store(at, Ordering::Relaxed);
            self.timer.notify_one();
        }
    }

    fn alloc_port(g: &mut Inner) -> u16 {
        loop {
            let p = g.next_port;
            g.next_port = if g.next_port == 65535 { 49152 } else { g.next_port + 1 };
            if !g.ports.contains(&p) {
                g.ports.insert(p);
                return p;
            }
        }
    }

    /// Opens a TCP connection through the stack.
    pub async fn connect_tcp(self: &Arc<Self>, remote: SocketAddr) -> io::Result<TcpStream> {
        if self.is_closed() {
            return Err(closed_err());
        }
        let remote = SocketAddr::new(unmap(remote.ip()), remote.port());
        let stream = {
            let mut g = self.inner.lock();
            let rx = tcp::SocketBuffer::new(vec![0u8; self.cfg.tcp_rx_buf]);
            let tx = tcp::SocketBuffer::new(vec![0u8; self.cfg.tcp_tx_buf]);
            let mut sock = tcp::Socket::new(rx, tx);
            sock.set_nagle_enabled(false);
            sock.set_keep_alive(self.cfg.tcp_keepalive.map(to_sdur));
            sock.set_ack_delay(Some(smoltcp::time::Duration::from_millis(1)));
            sock.set_congestion_control(match self.cfg.congestion {
                Congestion::None => tcp::CongestionControl::None,
                Congestion::Reno => tcp::CongestionControl::Reno,
                Congestion::Cubic => tcp::CongestionControl::Cubic,
            });
            let port = Self::alloc_port(&mut g);
            let Inner { iface, sockets, ports, .. } = &mut *g;
            if let Err(e) = sock.connect(iface.context(), to_endpoint(remote), port) {
                ports.remove(&port);
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("connect {remote}: {e} (no local address of this family?)"),
                ));
            }
            let handle = sockets.add(sock);
            self.poll_locked(&mut g);
            TcpStream { stack: self.clone(), handle, port, shut: false }
        };
        futures::future::poll_fn(|cx| {
            if self.is_closed() {
                return Poll::Ready(Err(closed_err()));
            }
            let mut g = self.inner.lock();
            let s = g.sockets.get_mut::<tcp::Socket>(stream.handle);
            match s.state() {
                tcp::State::SynSent | tcp::State::SynReceived => {
                    s.register_send_waker(cx.waker());
                    Poll::Pending
                }
                tcp::State::Closed => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("connect tcp {remote}: connection refused"),
                ))),
                _ => Poll::Ready(Ok(())),
            }
        })
        .await?;
        Ok(stream)
    }

    /// Opens an unconnected UDP socket on an ephemeral port (both families).
    pub fn udp(self: &Arc<Self>) -> io::Result<UdpSocket> {
        if self.is_closed() {
            return Err(closed_err());
        }
        let mut g = self.inner.lock();
        let n = (self.cfg.udp_buf / 1024).clamp(16, 4096);
        let rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; n], vec![0u8; self.cfg.udp_buf]);
        let tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; n], vec![0u8; self.cfg.udp_buf]);
        let mut sock = udp::Socket::new(rx, tx);
        let port = Self::alloc_port(&mut g);
        sock.bind(IpListenEndpoint { addr: None, port }).map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        let handle = g.sockets.add(sock);
        Ok(UdpSocket { stack: self.clone(), handle, port })
    }
}

impl Inner {
    fn push_rx(&mut self, pkt: &[u8]) {
        if self.dev.rx.len() >= MAX_RX_QUEUE {
            return;
        }
        let mut b = self.dev.pool.pop().unwrap_or_default();
        b.clear();
        b.extend_from_slice(pkt);
        self.dev.rx.push_back(b);
    }

    fn reap(&mut self, t: SInstant) {
        if self.orphans.is_empty() {
            return;
        }
        let mut i = 0;
        while i < self.orphans.len() {
            let o = &self.orphans[i];
            let s = self.sockets.get_mut::<tcp::Socket>(o.handle);
            let done = matches!(s.state(), tcp::State::Closed | tcp::State::TimeWait);
            if done || t >= o.deadline {
                if !done {
                    s.abort();
                }
                let o = self.orphans.swap_remove(i);
                self.sockets.remove(o.handle);
                self.ports.remove(&o.port);
            } else {
                i += 1;
            }
        }
    }
}

async fn timer_task(stack: Weak<Stack>, timer: Arc<Notify>) {
    loop {
        let notified = timer.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let delay = {
            let Some(st) = stack.upgrade() else { return };
            if st.is_closed() {
                return;
            }
            let mut g = st.inner.lock();
            let g = &mut *g;
            st.poll_locked(g);
            let t = now();
            let d = g.iface.poll_delay(t, &g.sockets);
            let at = match d {
                Some(d) => (t + d).total_millis().max(0) as u64,
                None => u64::MAX,
            };
            st.timer_at.store(at, Ordering::Relaxed);
            d
        };
        // Only a weak reference is held while sleeping.
        let d = match delay {
            Some(d) => Duration::from_micros(d.total_micros()).max(Duration::from_millis(1)),
            None => Duration::from_secs(5),
        };
        tokio::select! {
            _ = tokio::time::sleep(d) => {}
            _ = &mut notified => {}
        }
    }
}

fn to_sdur(d: Duration) -> smoltcp::time::Duration {
    smoltcp::time::Duration::from_micros(d.as_micros() as u64)
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

pub fn to_endpoint(sa: SocketAddr) -> IpEndpoint {
    IpEndpoint::new(IpAddress::from(sa.ip()), sa.port())
}

pub fn from_endpoint(ep: IpEndpoint) -> SocketAddr {
    SocketAddr::new(IpAddr::from(ep.addr), ep.port)
}

fn closed_err() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "network stack closed")
}

/// A TCP connection through the stack.
pub struct TcpStream {
    stack: Arc<Stack>,
    handle: SocketHandle,
    port: u16,
    shut: bool,
}

impl TcpStream {
    pub fn local_addr(&self) -> Option<SocketAddr> {
        let mut g = self.stack.inner.lock();
        let s = g.sockets.get_mut::<tcp::Socket>(self.handle);
        s.local_endpoint().map(from_endpoint)
    }
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        let mut g = self.stack.inner.lock();
        let s = g.sockets.get_mut::<tcp::Socket>(self.handle);
        s.remote_endpoint().map(from_endpoint)
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.stack.is_closed() {
            return Poll::Ready(Err(closed_err()));
        }
        let mut g = this.stack.inner.lock();
        let s = g.sockets.get_mut::<tcp::Socket>(this.handle);
        if s.can_recv() {
            let before = s.recv_queue();
            let cap = s.recv_capacity();
            let dst = buf.initialize_unfilled();
            match s.recv_slice(dst) {
                Ok(n) => {
                    buf.advance(n);
                    // A window that had shrunk a lot is reopened at once.
                    if before * 2 >= cap || before == n {
                        this.stack.poll_locked(&mut g);
                    }
                    Poll::Ready(Ok(()))
                }
                Err(_) => Poll::Ready(Ok(())),
            }
        } else if !s.may_recv() {
            Poll::Ready(Ok(()))
        } else {
            s.register_recv_waker(cx.waker());
            Poll::Pending
        }
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.stack.is_closed() {
            return Poll::Ready(Err(closed_err()));
        }
        let mut g = this.stack.inner.lock();
        let s = g.sockets.get_mut::<tcp::Socket>(this.handle);
        if !s.may_send() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "connection closed")));
        }
        if s.can_send() {
            let n = s.send_slice(data).unwrap_or(0);
            this.stack.poll_locked(&mut g);
            Poll::Ready(Ok(n))
        } else {
            s.register_send_waker(cx.waker());
            Poll::Pending
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.stack.is_closed() {
            return Poll::Ready(Ok(()));
        }
        let mut g = this.stack.inner.lock();
        let s = g.sockets.get_mut::<tcp::Socket>(this.handle);
        s.close();
        this.shut = true;
        this.stack.poll_locked(&mut g);
        Poll::Ready(Ok(()))
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let mut g = self.stack.inner.lock();
        if self.stack.is_closed() {
            g.sockets.remove(self.handle);
            g.ports.remove(&self.port);
            return;
        }
        let s = g.sockets.get_mut::<tcp::Socket>(self.handle);
        if s.recv_queue() > 0 {
            // unread data: reset like a kernel socket
            s.abort();
        } else {
            s.close();
        }
        let deadline = now() + smoltcp::time::Duration::from_secs(30);
        g.orphans.push(Orphan { handle: self.handle, port: self.port, deadline });
        self.stack.poll_locked(&mut g);
    }
}

/// A UDP socket through the stack.
pub struct UdpSocket {
    stack: Arc<Stack>,
    handle: SocketHandle,
    port: u16,
}

impl UdpSocket {
    pub fn local_port(&self) -> u16 {
        self.port
    }

    pub fn poll_send_to(&self, cx: &mut Context<'_>, data: &[u8], to: SocketAddr) -> Poll<io::Result<usize>> {
        if self.stack.is_closed() {
            return Poll::Ready(Err(closed_err()));
        }
        let to = SocketAddr::new(unmap(to.ip()), to.port());
        let mut g = self.stack.inner.lock();
        let s = g.sockets.get_mut::<udp::Socket>(self.handle);
        match s.send_slice(data, to_endpoint(to)) {
            Ok(()) => {
                self.stack.poll_locked(&mut g);
                Poll::Ready(Ok(data.len()))
            }
            Err(udp::SendError::BufferFull) => {
                s.register_send_waker(cx.waker());
                Poll::Pending
            }
            Err(udp::SendError::Unaddressable) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("send to {to}: address not reachable"),
            ))),
        }
    }

    pub async fn send_to(&self, data: &[u8], to: SocketAddr) -> io::Result<usize> {
        if !self.stack.has_family(unmap(to.ip()).is_ipv6()) {
            return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, format!("send to {to}: no local address of this family")));
        }
        futures::future::poll_fn(|cx| self.poll_send_to(cx, data, to)).await
    }

    pub fn poll_recv_from(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<(usize, SocketAddr)>> {
        if self.stack.is_closed() {
            return Poll::Ready(Err(closed_err()));
        }
        let mut g = self.stack.inner.lock();
        let s = g.sockets.get_mut::<udp::Socket>(self.handle);
        match s.recv_slice(buf) {
            Ok((n, meta)) => Poll::Ready(Ok((n, from_endpoint(meta.endpoint)))),
            Err(udp::RecvError::Truncated) => Poll::Ready(Ok((buf.len(), SocketAddr::from(([0, 0, 0, 0], 0))))),
            Err(udp::RecvError::Exhausted) => {
                s.register_recv_waker(cx.waker());
                Poll::Pending
            }
        }
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        futures::future::poll_fn(|cx| self.poll_recv_from(cx, buf)).await
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        let mut g = self.stack.inner.lock();
        g.sockets.remove(self.handle);
        g.ports.remove(&self.port);
    }
}
