//! Batched UDP sends for the tunnels' data path: datagrams produced during
//! one pass of the network stack are queued and written with UDP GSO
//! (runs of equal-size datagrams to the connected peer in one `sendmsg`)
//! or `sendmmsg`, instead of one system call each.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::net::UdpSocket;

const MAX_MSGS: usize = 64;
const MAX_BYTES: usize = 512 * 1024;
/// GSO payload limit (one UDP datagram before segmentation).
const MAX_GSO_BYTES: usize = 65000;
const MAX_GSO_SEGS: usize = 64;

static GSO_OFF: AtomicBool = AtomicBool::new(false);

#[derive(Default)]
pub struct UdpBatch {
    data: Vec<u8>,
    msgs: Vec<(usize, usize, Option<SocketAddr>)>,
}

impl UdpBatch {
    pub fn new() -> UdpBatch {
        UdpBatch { data: Vec::with_capacity(128 * 1024), msgs: Vec::with_capacity(MAX_MSGS) }
    }

    pub fn is_empty(&self) -> bool {
        self.msgs.is_empty()
    }

    /// Queues one datagram (`to` is None on a connected socket); sends the
    /// batch when it is full.
    pub fn push(&mut self, sock: &UdpSocket, pkt: &[u8], to: Option<SocketAddr>) {
        let off = self.data.len();
        self.data.extend_from_slice(pkt);
        self.msgs.push((off, pkt.len(), to));
        if self.msgs.len() >= MAX_MSGS || self.data.len() >= MAX_BYTES {
            self.flush(sock);
        }
    }

    pub fn flush(&mut self, sock: &UdpSocket) {
        if self.msgs.is_empty() {
            return;
        }
        #[cfg(target_os = "linux")]
        {
            // `single` starts the datagrams that go out with sendmmsg
            let mut single = 0;
            let mut i = 0;
            while i < self.msgs.len() {
                let (start, size, to) = self.msgs[i];
                let mut j = i + 1;
                let mut total = size;
                if to.is_none() && !GSO_OFF.load(Ordering::Relaxed) {
                    // equal-size datagrams to the connected peer, the last
                    // one possibly shorter
                    while j < self.msgs.len() && j - i < MAX_GSO_SEGS {
                        let (_, l, t) = self.msgs[j];
                        if t.is_some() || l > size || total + l > MAX_GSO_BYTES {
                            break;
                        }
                        total += l;
                        j += 1;
                        if l < size {
                            break;
                        }
                    }
                }
                if j - i < 2 {
                    i += 1;
                    continue;
                }
                send_mmsg(sock, &self.data, &self.msgs[single..i]);
                match send_gso(sock, &self.data[start..start + total], size as u16) {
                    Ok(()) => single = j,
                    Err(e) => {
                        log::debug!("udp gso unavailable ({e}), using sendmmsg");
                        GSO_OFF.store(true, Ordering::Relaxed);
                        single = i;
                    }
                }
                i = j;
            }
            send_mmsg(sock, &self.data, &self.msgs[single..]);
        }
        #[cfg(not(target_os = "linux"))]
        for (off, len, to) in &self.msgs {
            let _ = match to {
                Some(a) => sock.try_send_to(&self.data[*off..*off + *len], *a),
                None => sock.try_send(&self.data[*off..*off + *len]),
            };
        }
        self.msgs.clear();
        self.data.clear();
    }
}

#[cfg(target_os = "linux")]
fn wait(sock: &UdpSocket) {
    crate::wireguard::device::wait_writable(sock, Duration::from_millis(2));
}

#[cfg(target_os = "linux")]
fn send_gso(sock: &UdpSocket, data: &[u8], seg: u16) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    const UDP_SEGMENT: libc::c_int = 103;
    let mut iov = libc::iovec { iov_base: data.as_ptr() as *mut libc::c_void, iov_len: data.len() };
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as u32) } as usize;
    let mut cbuf = [0u64; 4];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = space as _;
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_UDP;
        (*c).cmsg_type = UDP_SEGMENT;
        (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut u16, seg);
    }
    let mut tries = 0;
    loop {
        let r = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, libc::MSG_DONTWAIT) };
        if r >= 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::WouldBlock && tries < 50 {
            tries += 1;
            wait(sock);
            continue;
        }
        if e.kind() == io::ErrorKind::WouldBlock {
            return Ok(()); // dropped, like a full buffer
        }
        return match e.raw_os_error() {
            Some(libc::EIO) | Some(libc::EINVAL) | Some(libc::ENOPROTOOPT) | Some(libc::EOPNOTSUPP) => Err(e),
            _ => {
                log::debug!("udp send: {e}");
                Ok(())
            }
        };
    }
}

#[cfg(target_os = "linux")]
fn send_mmsg(sock: &UdpSocket, data: &[u8], msgs: &[(usize, usize, Option<SocketAddr>)]) {
    use std::os::fd::AsRawFd;
    if msgs.is_empty() {
        return;
    }
    let addrs: Vec<Option<socket2::SockAddr>> = msgs.iter().map(|m| m.2.map(socket2::SockAddr::from)).collect();
    let mut iovs: Vec<libc::iovec> = msgs.iter().map(|(o, l, _)| libc::iovec { iov_base: data[*o..].as_ptr() as *mut libc::c_void, iov_len: *l }).collect();
    let mut hdrs: Vec<libc::mmsghdr> = Vec::with_capacity(msgs.len());
    for (i, a) in addrs.iter().enumerate() {
        let mut h: libc::mmsghdr = unsafe { std::mem::zeroed() };
        h.msg_hdr.msg_iov = &mut iovs[i];
        h.msg_hdr.msg_iovlen = 1;
        if let Some(a) = a {
            h.msg_hdr.msg_name = a.as_ptr() as *mut libc::c_void;
            h.msg_hdr.msg_namelen = a.len();
        }
        hdrs.push(h);
    }
    let mut done = 0;
    let mut tries = 0;
    while done < hdrs.len() {
        let r = unsafe { libc::sendmmsg(sock.as_raw_fd(), hdrs[done..].as_mut_ptr(), (hdrs.len() - done) as u32, libc::MSG_DONTWAIT as _) };
        if r > 0 {
            done += r as usize;
            continue;
        }
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::WouldBlock && tries < 50 {
            tries += 1;
            wait(sock);
            continue;
        }
        if e.kind() != io::ErrorKind::WouldBlock {
            log::debug!("udp send: {e}");
        }
        // skip the datagram that failed
        done += 1;
    }
}

/// Batched UDP receives: `recvmmsg` into several buffers, with UDP GRO
/// (runs of datagrams coalesced by the kernel, split here) where available.
pub struct RecvBatch {
    pub bufs: Vec<Vec<u8>>,
    lens: Vec<usize>,
    segs: Vec<usize>,
    gro: bool,
}

const RECV_BUF: usize = 65535;

impl RecvBatch {
    /// `n` buffers of 64 KiB; enables GRO on the socket when it can.
    pub fn new(sock: &UdpSocket, n: usize) -> RecvBatch {
        let gro = enable_gro(sock);
        let n = n.max(1);
        RecvBatch { bufs: (0..n).map(|_| vec![0u8; RECV_BUF]).collect(), lens: vec![0; n], segs: vec![0; n], gro }
    }

    /// Waits until datagrams arrive, then receives what is queued; returns
    /// the number of buffers filled (see [`datagrams`](Self::datagrams)).
    pub async fn recv(&mut self, sock: &UdpSocket) -> io::Result<usize> {
        loop {
            sock.readable().await?;
            match sock.try_io(tokio::io::Interest::READABLE, || self.recv_now(sock)) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn recv_now(&mut self, sock: &UdpSocket) -> io::Result<usize> {
        use std::os::fd::AsRawFd;
        let n = self.bufs.len();
        let mut iovs: Vec<libc::iovec> = self.bufs.iter_mut().map(|b| libc::iovec { iov_base: b.as_mut_ptr() as *mut libc::c_void, iov_len: b.len() }).collect();
        let mut cbufs = vec![[0u64; 8]; n];
        let mut hdrs: Vec<libc::mmsghdr> = Vec::with_capacity(n);
        for i in 0..n {
            let mut h: libc::mmsghdr = unsafe { std::mem::zeroed() };
            h.msg_hdr.msg_iov = &mut iovs[i];
            h.msg_hdr.msg_iovlen = 1;
            if self.gro {
                h.msg_hdr.msg_control = cbufs[i].as_mut_ptr() as *mut libc::c_void;
                h.msg_hdr.msg_controllen = std::mem::size_of::<[u64; 8]>() as _;
            }
            hdrs.push(h);
        }
        let r = unsafe { libc::recvmmsg(sock.as_raw_fd(), hdrs.as_mut_ptr(), n as u32, libc::MSG_DONTWAIT as _, std::ptr::null_mut()) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        let got = r as usize;
        for i in 0..got {
            self.lens[i] = hdrs[i].msg_len as usize;
            self.segs[i] = 0;
            if self.gro {
                unsafe {
                    let mut c = libc::CMSG_FIRSTHDR(&hdrs[i].msg_hdr);
                    while !c.is_null() {
                        if (*c).cmsg_level == libc::SOL_UDP && (*c).cmsg_type == 104 {
                            let v = std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const libc::c_int);
                            self.segs[i] = v.max(0) as usize;
                        }
                        c = libc::CMSG_NXTHDR(&hdrs[i].msg_hdr, c);
                    }
                }
            }
        }
        Ok(got)
    }

    #[cfg(not(target_os = "linux"))]
    fn recv_now(&mut self, sock: &UdpSocket) -> io::Result<usize> {
        let n = sock.try_recv(&mut self.bufs[0])?;
        self.lens[0] = n;
        self.segs[0] = 0;
        Ok(1)
    }

    /// The datagrams of the first `filled` buffers: (buffer, range).
    pub fn datagrams(&self, filled: usize) -> Vec<(usize, std::ops::Range<usize>)> {
        let mut out = Vec::with_capacity(filled * 4);
        for i in 0..filled {
            let len = self.lens[i];
            let seg = self.segs[i];
            if seg == 0 || seg >= len {
                out.push((i, 0..len));
                continue;
            }
            let mut o = 0;
            while o < len {
                let e = (o + seg).min(len);
                out.push((i, o..e));
                o = e;
            }
        }
        out
    }
}

fn enable_gro(sock: &UdpSocket) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let one: libc::c_int = 1;
        let r = unsafe {
            libc::setsockopt(sock.as_raw_fd(), libc::SOL_UDP, 104, &one as *const _ as *const libc::c_void, std::mem::size_of::<libc::c_int>() as libc::socklen_t)
        };
        r == 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = sock;
        false
    }
}
