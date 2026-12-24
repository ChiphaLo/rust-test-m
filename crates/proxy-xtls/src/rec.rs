//! Buffered reader of TLS-style records (5-byte header + body) for the
//! layers that frame data in fake TLS records (ShadowTLS, Restls): one large
//! read per syscall, records parsed and processed in place.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncRead, ReadBuf};

const BUF: usize = 64 * 1024 + 2 * (16384 + 2048);
const MAX_BODY: usize = 16384 + 2048;

pub struct RecReader {
    buf: Box<[u8]>,
    pos: usize,
    end: usize,
}

impl RecReader {
    pub fn new(initial: &[u8]) -> RecReader {
        let mut buf = vec![0u8; BUF.max(initial.len() + MAX_BODY + 5)].into_boxed_slice();
        buf[..initial.len()].copy_from_slice(initial);
        RecReader { buf, pos: 0, end: initial.len() }
    }

    pub fn buf_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }

    pub fn buf(&self) -> &[u8] {
        &self.buf
    }

    /// The next whole record as a range of `buf()` (header included). The
    /// range stays valid until the next call. `Ok(None)` at a clean EOF.
    pub fn poll_record<S: AsyncRead + Unpin>(
        &mut self,
        io: &mut S,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<(usize, usize)>>> {
        loop {
            let avail = self.end - self.pos;
            if avail >= 5 {
                let len = u16::from_be_bytes([self.buf[self.pos + 3], self.buf[self.pos + 4]]) as usize;
                if len > MAX_BODY {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "record too large")));
                }
                if avail >= 5 + len {
                    let start = self.pos;
                    self.pos += 5 + len;
                    return Poll::Ready(Ok(Some((start, 5 + len))));
                }
            }
            // make room
            if self.pos == self.end {
                self.pos = 0;
                self.end = 0;
            } else if self.buf.len() - self.end < MAX_BODY + 5 {
                self.buf.copy_within(self.pos..self.end, 0);
                self.end -= self.pos;
                self.pos = 0;
            }
            let mut rb = ReadBuf::new(&mut self.buf[self.end..]);
            ready!(Pin::new(&mut *io).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                if self.pos == self.end {
                    return Poll::Ready(Ok(None));
                }
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF")));
            }
            self.end += n;
        }
    }
}
