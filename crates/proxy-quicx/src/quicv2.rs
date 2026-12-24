//! QUIC version 2 (RFC 9369) on top of quinn, which speaks only v1 framing:
//! the socket rewrites long headers between the two encodings (version
//! field and packet type bits; neither is header-protected), and the
//! crypto layer (jls.rs) uses the v2 salt, labels and Retry key, and feeds
//! the AEAD the v2 form of the header as associated data.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

pub const VERSION_1: u32 = 0x0000_0001;
pub const VERSION_2: u32 = 0x6b33_43cf;

/// Rewrite the long-header packets coalesced in one datagram.
/// `to_v2`: quinn's v1 form to the wire's v2 form; otherwise back.
pub fn rewrite_datagram(d: &mut [u8], to_v2: bool) {
    let mut p = 0usize;
    while p < d.len() {
        let b0 = d[p];
        if b0 & 0x80 == 0 {
            return; // short header: runs to the end of the datagram
        }
        if d.len() < p + 7 {
            return;
        }
        let ver = u32::from_be_bytes([d[p + 1], d[p + 2], d[p + 3], d[p + 4]]);
        let (from, to) = if to_v2 { (VERSION_1, VERSION_2) } else { (VERSION_2, VERSION_1) };
        if ver != from {
            return;
        }
        let wire_ty = (b0 >> 4) & 3;
        let v1_ty = if to_v2 { wire_ty } else { (wire_ty + 3) & 3 };
        let new_ty = if to_v2 { (wire_ty + 1) & 3 } else { v1_ty };
        d[p] = (b0 & !0x30) | (new_ty << 4);
        d[p + 1..p + 5].copy_from_slice(&to.to_be_bytes());
        // find the end of this packet
        let mut q = p + 5;
        let dcil = d[q] as usize;
        q += 1 + dcil;
        if q >= d.len() {
            return;
        }
        let scil = d[q] as usize;
        q += 1 + scil;
        if v1_ty == 3 {
            return; // Retry: rest of the datagram
        }
        if v1_ty == 0 {
            let Some((tl, n)) = crate::varint::get(&d[q.min(d.len())..]) else { return };
            q += n + tl as usize;
        }
        let Some((len, n)) = crate::varint::get(&d[q.min(d.len())..]) else { return };
        p = q + n + len as usize;
    }
}

/// Translate a (quinn, v1-form) long header to its v2 wire form, for AEAD
/// associated data. Short headers are unchanged.
pub fn header_to_v2(h: &mut [u8]) {
    if h.len() >= 5 && h[0] & 0x80 != 0 && u32::from_be_bytes([h[1], h[2], h[3], h[4]]) == VERSION_1 {
        let ty = (h[0] >> 4) & 3;
        h[0] = (h[0] & !0x30) | (((ty + 1) & 3) << 4);
        h[1..5].copy_from_slice(&VERSION_2.to_be_bytes());
    }
}

pub struct V2Socket {
    inner: Arc<dyn AsyncUdpSocket>,
}

impl V2Socket {
    pub fn new(inner: Arc<dyn AsyncUdpSocket>) -> V2Socket {
        V2Socket { inner }
    }
}

impl fmt::Debug for V2Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("V2Socket")
    }
}

impl AsyncUdpSocket for V2Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        let seg = t.segment_size.unwrap_or(t.contents.len()).max(1);
        if !t.contents.chunks(seg).any(|c| c.first().map(|b| b & 0x80 != 0).unwrap_or(false)) {
            return self.inner.try_send(t);
        }
        let mut buf = t.contents.to_vec();
        for c in buf.chunks_mut(seg) {
            rewrite_datagram(c, true);
        }
        self.inner.try_send(&Transmit { destination: t.destination, ecn: t.ecn, contents: &buf, segment_size: t.segment_size, src_ip: t.src_ip })
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let r = self.inner.poll_recv(cx, bufs, meta);
        if let Poll::Ready(Ok(n)) = &r {
            for i in 0..*n {
                let m = &meta[i];
                let stride = m.stride.max(1);
                let data = &mut bufs[i][..m.len];
                for c in data.chunks_mut(stride) {
                    rewrite_datagram(c, false);
                }
            }
        }
        r
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrite_roundtrip() {
        // Initial (v1 type 0) with 8-byte DCID, 0 SCID, empty token, length 3,
        // coalesced with a Handshake (type 2) of length 2, then a short packet.
        let mut d = vec![0xC3u8, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 3, 0xaa, 0xbb, 0xcc];
        d.extend_from_slice(&[0xE1, 0, 0, 0, 1, 0, 0, 2, 0x11, 0x22]);
        d.extend_from_slice(&[0x41, 9, 9]);
        let orig = d.clone();
        rewrite_datagram(&mut d, true);
        assert_eq!(d[0] & 0x30, 0x10); // v2 Initial
        assert_eq!(&d[1..5], &VERSION_2.to_be_bytes());
        assert_eq!(d[20] & 0x30, 0x30); // v2 Handshake
        assert_eq!(&d[21..25], &VERSION_2.to_be_bytes());
        assert_eq!(&d[30..], &orig[30..]);
        rewrite_datagram(&mut d, false);
        assert_eq!(d, orig);
    }
}
