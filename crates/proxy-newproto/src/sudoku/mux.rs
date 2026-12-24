//! Sudoku session multiplexing (`multiplex/session.go`, client side) and the
//! shared-session dialer (`multiplex_dialer.go`).

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Weak};
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use parking_lot::Mutex;
use proxy_core::BoxStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::{CancellationToken, PollSender};

const FRAME_OPEN: u8 = 1;
const FRAME_DATA: u8 = 2;
const FRAME_CLOSE: u8 = 3;
const FRAME_RESET: u8 = 4;
const MAX_FRAME: usize = 256 * 1024;
const MAX_DATA: usize = 128 * 1024;
const KEEPALIVE: Duration = Duration::from_secs(15);

enum RMsg {
    Data(Bytes),
    Reset(String),
}

struct StreamEntry {
    tx: mpsc::Sender<RMsg>,
}

pub struct Session {
    streams: Mutex<HashMap<u32, StreamEntry>>,
    next: AtomicU32,
    wtx: mpsc::Sender<Vec<u8>>,
    closed: CancellationToken,
    err: Mutex<Option<String>>,
}

fn frame(t: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(9 + payload.len());
    f.push(t);
    f.extend_from_slice(&id.to_be_bytes());
    f.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    f.extend_from_slice(payload);
    f
}

impl Session {
    pub fn is_closed(&self) -> bool {
        self.closed.is_cancelled()
    }
    fn close_with(&self, e: String) {
        {
            let mut g = self.err.lock();
            if g.is_none() {
                *g = Some(e);
            }
        }
        self.streams.lock().clear();
        self.closed.cancel();
    }
    fn closed_err(&self) -> io::Error {
        let e = self.err.lock().clone().unwrap_or_else(|| "io: read/write on closed pipe".into());
        io::Error::new(io::ErrorKind::BrokenPipe, e)
    }

    /// `NewClientSession` over a handshaked connection (after StartMux).
    pub fn start(conn: BoxStream) -> Arc<Session> {
        let (r, w) = tokio::io::split(conn);
        let (wtx, wrx) = mpsc::channel::<Vec<u8>>(256);
        let s = Arc::new(Session {
            streams: Mutex::new(HashMap::new()),
            next: AtomicU32::new(0),
            wtx,
            closed: CancellationToken::new(),
            err: Mutex::new(None),
        });
        tokio::spawn(writer(w, wrx, Arc::downgrade(&s), s.closed.clone()));
        tokio::spawn(reader(r, Arc::downgrade(&s), s.closed.clone()));
        s
    }

    pub async fn open(self: &Arc<Self>, open_payload: Vec<u8>) -> io::Result<MuxStream> {
        if self.is_closed() {
            return Err(self.closed_err());
        }
        let mut id = self.next.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        if id == 0 {
            id = self.next.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        }
        let (tx, rx) = mpsc::channel(64);
        self.streams.lock().insert(id, StreamEntry { tx });
        if self.wtx.send(frame(FRAME_OPEN, id, &open_payload)).await.is_err() {
            self.streams.lock().remove(&id);
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, format!("mux open failed: {}", self.closed_err())));
        }
        Ok(MuxStream {
            id,
            sess: self.clone(),
            rx,
            cur: Bytes::new(),
            tx: PollSender::new(self.wtx.clone()),
            wclosed: false,
            done: Arc::new(AtomicBool::new(false)),
        })
    }
}

async fn writer(
    mut w: tokio::io::WriteHalf<BoxStream>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    sess: Weak<Session>,
    closed: CancellationToken,
) {
    let mut last = Instant::now();
    let mut buf: Vec<u8> = Vec::with_capacity(512 * 1024);
    loop {
        let first = tokio::select! {
            m = rx.recv() => m,
            _ = closed.cancelled() => None,
            _ = tokio::time::sleep_until((last + KEEPALIVE).into()) => Some(frame(FRAME_DATA, 0, &[])),
        };
        let Some(first) = first else { break };
        buf.clear();
        buf.extend_from_slice(&first);
        while buf.len() < 512 * 1024 {
            match rx.try_recv() {
                Ok(f) => buf.extend_from_slice(&f),
                Err(_) => break,
            }
        }
        let r = async {
            w.write_all(&buf).await?;
            w.flush().await
        }
        .await;
        if let Err(e) = r {
            if let Some(s) = sess.upgrade() {
                s.close_with(e.to_string());
            }
            break;
        }
        last = Instant::now();
    }
    let _ = w.shutdown().await;
}

async fn reader(mut r: tokio::io::ReadHalf<BoxStream>, sess: Weak<Session>, closed: CancellationToken) {
    let res: io::Result<String> = async {
        let mut hdr = [0u8; 9];
        loop {
            tokio::select! {
                x = r.read_exact(&mut hdr) => { x?; }
                _ = closed.cancelled() => return Ok("io: read/write on closed pipe".to_string()),
            }
            let t = hdr[0];
            let id = u32::from_be_bytes(hdr[1..5].try_into().unwrap());
            let n = u32::from_be_bytes(hdr[5..9].try_into().unwrap()) as usize;
            if n > MAX_FRAME {
                return Ok(format!("invalid mux frame length: {n}"));
            }
            let mut payload = BytesMut::zeroed(n);
            if n > 0 {
                r.read_exact(&mut payload).await?;
            }
            let Some(s) = sess.upgrade() else { return Ok(String::new()) };
            match t {
                FRAME_OPEN => {
                    let _ = s.wtx.send(frame(FRAME_RESET, id, b"unexpected open")).await;
                    let _ = s.wtx.send(frame(FRAME_CLOSE, id, &[])).await;
                }
                FRAME_DATA => {
                    if n == 0 {
                        continue;
                    }
                    let tx = s.streams.lock().get(&id).map(|e| e.tx.clone());
                    if let Some(tx) = tx {
                        // Backpressure instead of Go's 4 MiB queue reset.
                        if tx.send(RMsg::Data(payload.freeze())).await.is_err() {
                            s.streams.lock().remove(&id);
                        }
                    }
                }
                FRAME_CLOSE => {
                    s.streams.lock().remove(&id);
                }
                FRAME_RESET => {
                    let e = s.streams.lock().remove(&id);
                    if let Some(e) = e {
                        let m = String::from_utf8_lossy(&payload).trim().to_string();
                        let _ = e.tx.try_send(RMsg::Reset(if m.is_empty() { "reset".into() } else { m }));
                    }
                }
                _ => return Ok(format!("unknown mux frame type: {t}")),
            }
        }
    }
    .await;
    let msg = match res {
        Ok(m) => m,
        Err(e) => e.to_string(),
    };
    if let Some(s) = sess.upgrade() {
        s.close_with(if msg.is_empty() { "EOF".into() } else { msg });
    }
}

/// A multiplexed stream (`stream`).
pub struct MuxStream {
    id: u32,
    sess: Arc<Session>,
    rx: mpsc::Receiver<RMsg>,
    cur: Bytes,
    tx: PollSender<Vec<u8>>,
    wclosed: bool,
    done: Arc<AtomicBool>,
}

impl AsyncRead for MuxStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if !self.cur.is_empty() {
                let n = self.cur.len().min(buf.remaining());
                buf.put_slice(&self.cur[..n]);
                self.cur.advance(n);
                return Poll::Ready(Ok(()));
            }
            match ready!(self.rx.poll_recv(cx)) {
                Some(RMsg::Data(b)) => self.cur = b,
                Some(RMsg::Reset(m)) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, m))),
                None => {
                    if self.sess.is_closed() && !self.done.load(Ordering::Relaxed) {
                        let e = self.sess.err.lock().clone().unwrap_or_default();
                        if e != "EOF" && !e.is_empty() {
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                        }
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl MuxStream {
    fn poll_send(&mut self, cx: &mut Context<'_>, f: Vec<u8>) -> Poll<io::Result<()>> {
        ready!(self.tx.poll_reserve(cx)).map_err(|_| self.sess.closed_err())?;
        Poll::Ready(self.tx.send_item(f).map_err(|_| self.sess.closed_err()))
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.wclosed {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "io: read/write on closed pipe")));
        }
        if self.sess.is_closed() {
            return Poll::Ready(Err(self.sess.closed_err()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let me = &mut *self;
        ready!(me.tx.poll_reserve(cx)).map_err(|_| me.sess.closed_err())?;
        let n = buf.len().min(MAX_DATA);
        me.tx.send_item(frame(FRAME_DATA, me.id, &buf[..n])).map_err(|_| me.sess.closed_err())?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.wclosed {
            return Poll::Ready(Ok(()));
        }
        let id = self.id;
        let r = ready!(self.poll_send(cx, frame(FRAME_CLOSE, id, &[])));
        self.wclosed = true;
        Poll::Ready(r)
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Relaxed);
        self.sess.streams.lock().remove(&self.id);
        if !self.wclosed && !self.sess.is_closed() {
            let _ = self.sess.wtx.try_send(frame(FRAME_CLOSE, self.id, &[]));
        }
    }
}

/// `MultiplexDialer`: one shared session, recreated on demand.
pub struct MuxDialer {
    cur: tokio::sync::Mutex<Option<Arc<Session>>>,
}

impl MuxDialer {
    pub fn new() -> MuxDialer {
        MuxDialer { cur: tokio::sync::Mutex::new(None) }
    }
    pub async fn dial<F, Fut>(&self, create: F, open_payload: Vec<u8>) -> io::Result<MuxStream>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = io::Result<BoxStream>>,
    {
        let mut last = None;
        for _ in 0..2 {
            let sess = {
                let mut g = self.cur.lock().await;
                match &*g {
                    Some(s) if !s.is_closed() => s.clone(),
                    _ => {
                        let s = Session::start(create().await?);
                        *g = Some(s.clone());
                        s
                    }
                }
            };
            match sess.open(open_payload.clone()).await {
                Ok(st) => return Ok(st),
                Err(e) => {
                    if !sess.is_closed() {
                        return Err(e);
                    }
                    last = Some(e);
                    let mut g = self.cur.lock().await;
                    if g.as_ref().is_some_and(|c| Arc::ptr_eq(c, &sess)) {
                        *g = None;
                    }
                }
            }
        }
        Err(io::Error::new(io::ErrorKind::Other, format!("multiplex open stream failed: {}", last.unwrap())))
    }
}

impl Drop for MuxDialer {
    fn drop(&mut self) {
        if let Some(s) = self.cur.get_mut().take() {
            s.close_with("io: read/write on closed pipe".into());
        }
    }
}
