//! Mieru stream (TCP) underlay: segments on one TCP connection, one implicit
//! nonce per direction incremented for every AEAD call; sessions are
//! multiplexed by session id.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use parking_lot::Mutex;
use proxy_core::dialer::connect_tcp;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc;
use tokio::time::{Instant, Sleep};
use tokio_util::sync::{CancellationToken, PollSender};

use super::proto::*;
use super::{Cfg, Sched};

pub(crate) enum WOp {
    Session { proto: u8, sid: u32, seq: u32, payload: Vec<u8> },
    Data { sid: u32, seq0: u32, data: Vec<u8> },
}

pub(crate) struct SessState {
    pub next_send: AtomicU32,
    pub eof: AtomicBool,
    pub err: Mutex<Option<String>>,
}

struct Slot {
    tx: mpsc::Sender<Bytes>,
    st: Arc<SessState>,
}

pub(crate) struct TcpUnderlay {
    cfg: Arc<Cfg>,
    tx: mpsc::Sender<WOp>,
    sessions: Mutex<HashMap<u32, Slot>>,
    pub sched: Mutex<Sched>,
    pub in_bytes: AtomicU64,
    pub out_bytes: AtomicU64,
    pub cancel: CancellationToken,
    err: Mutex<Option<String>>,
    single: bool,
}

impl TcpUnderlay {
    pub async fn dial(cfg: Arc<Cfg>, single: bool) -> io::Result<Arc<TcpUnderlay>> {
        let port = cfg.pick_port();
        let tcp = connect_tcp(&cfg.server, port, &cfg.dial).await?;
        let (r, w) = tcp.into_split();
        let (tx, rx) = mpsc::channel(64);
        let ul = Arc::new(TcpUnderlay {
            cfg: cfg.clone(),
            tx,
            sessions: Mutex::new(HashMap::new()),
            sched: Mutex::new(Sched::default()),
            in_bytes: AtomicU64::new(0),
            out_bytes: AtomicU64::new(0),
            cancel: CancellationToken::new(),
            err: Mutex::new(None),
            single,
        });
        let key = derive_key(&cfg.hashed, now_ns());
        let aead = Aead::new(&key);
        let wr = WriterState {
            w,
            aead: aead.clone(),
            gen: NonceGen::new(&cfg.tp.nonce, true, &cfg.username),
            nonce: [0; NONCE],
            started: false,
            fresh: false,
            out: Vec::with_capacity(256 * 1024),
            ul: Arc::downgrade(&ul),
            cfg: cfg.clone(),
        };
        tokio::spawn(writer_task(wr, rx, ul.cancel.clone()));
        let rd = Reader { r, buf: BytesMut::with_capacity(256 * 1024), aead, nonce: None, ul: Arc::downgrade(&ul) };
        tokio::spawn(reader_task(rd, ul.cancel.clone()));
        Ok(ul)
    }

    pub fn is_done(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub fn session_count(&self) -> usize {
        self.sessions.lock().len()
    }

    fn fail(&self, e: String) {
        {
            let mut g = self.err.lock();
            if g.is_none() {
                *g = Some(e.clone());
            }
        }
        self.cancel.cancel();
        let slots: Vec<Slot> = self.sessions.lock().drain().map(|(_, s)| s).collect();
        for s in slots {
            let mut g = s.st.err.lock();
            if g.is_none() {
                *g = Some(format!("mieru: underlay closed: {e}"));
            }
        }
    }

    pub fn close(&self) {
        self.fail("closed".into());
    }

    fn send_op(&self, op: WOp) {
        match self.tx.try_send(op) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(op)) => {
                let tx = self.tx.clone();
                tokio::spawn(async move {
                    let _ = tx.send(op).await;
                });
            }
            Err(_) => {}
        }
    }

    pub fn open_session(self: &Arc<Self>) -> io::Result<TcpSession> {
        if self.is_done() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "mieru: underlay is closed"));
        }
        let (dtx, drx) = mpsc::channel::<Bytes>(256);
        let st = Arc::new(SessState { next_send: AtomicU32::new(0), eof: AtomicBool::new(false), err: Mutex::new(None) });
        let sid = {
            let mut m = self.sessions.lock();
            let mut sid;
            loop {
                sid = rand::random::<u32>();
                if !m.contains_key(&sid) {
                    break;
                }
            }
            m.insert(sid, Slot { tx: dtx, st: st.clone() });
            sid
        };
        Ok(TcpSession {
            sid,
            ul: self.clone(),
            st,
            rx: drx,
            cur: Bytes::new(),
            tx: PollSender::new(self.tx.clone()),
            opened: false,
            closed: false,
            deadline: None,
            deadline_armed: false,
        })
    }

    fn session_closed(&self, sid: u32) {
        let empty = {
            let mut m = self.sessions.lock();
            m.remove(&sid);
            m.is_empty()
        };
        // MULTIPLEXING_OFF never reuses an underlay: release it with its session
        if empty && (self.single || self.cfg.factor == 0) {
            let tx = self.tx.clone();
            let cancel = self.cancel.clone();
            tokio::spawn(async move {
                // let the close request leave first
                let _ = tokio::time::timeout(Duration::from_millis(500), tx.reserve()).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                cancel.cancel();
            });
        }
    }
}

struct SealState<'a> {
    aead: &'a Aead,
    nonce: &'a mut [u8; NONCE],
    fresh: &'a mut bool,
}

impl SealState<'_> {
    fn seal(&mut self, out: &mut Vec<u8>, start: usize) {
        if *self.fresh {
            *self.fresh = false;
        } else {
            increment_nonce(self.nonce);
        }
        self.aead.seal_tail(self.nonce, out, start);
    }
}

async fn writer_task(mut w: WriterState, mut rx: mpsc::Receiver<WOp>, cancel: CancellationToken) {
    let res: io::Result<()> = async {
        loop {
            let op = tokio::select! {
                biased;
                op = rx.recv() => op,
                _ = cancel.cancelled() => None,
            };
            let Some(op) = op else {
                // drain the close requests queued before the cancel
                while let Ok(op) = rx.try_recv() {
                    if let WOp::Session { .. } = op {
                        w.encode(op);
                    }
                }
                if !w.out.is_empty() {
                    let _ = tokio::time::timeout(Duration::from_millis(500), w.flush()).await;
                }
                let _ = w.w.shutdown().await;
                return Ok(());
            };
            let frag_session = w.cfg.tp.tcp_fragment && matches!(op, WOp::Session { .. });
            if frag_session {
                w.flush().await?;
                w.encode(op);
                w.write_fragmented().await?;
                continue;
            }
            w.encode(op);
            while w.out.len() < 256 * 1024 {
                match rx.try_recv() {
                    Ok(op @ WOp::Data { .. }) => w.encode(op),
                    Ok(op) if !w.cfg.tp.tcp_fragment => w.encode(op),
                    Ok(op) => {
                        w.flush().await?;
                        w.encode(op);
                        w.write_fragmented().await?;
                    }
                    Err(_) => break,
                }
            }
            w.flush().await?;
        }
    }
    .await;
    if let Err(e) = res {
        if let Some(ul) = w.ul.upgrade() {
            ul.fail(format!("write: {e}"));
        }
    }
}

pub(crate) struct WriterState {
    w: OwnedWriteHalf,
    aead: Aead,
    gen: NonceGen,
    nonce: [u8; NONCE],
    started: bool,
    fresh: bool,
    out: Vec<u8>,
    ul: std::sync::Weak<TcpUnderlay>,
    cfg: Arc<Cfg>,
}

impl WriterState {
    fn encode(&mut self, op: WOp) {
        if !self.started {
            self.started = true;
            self.nonce = self.gen.next();
            self.out.extend_from_slice(&self.nonce);
            self.fresh = true;
        }
        let cfg = self.cfg.clone();
        let mut ss = SealState { aead: &self.aead, nonce: &mut self.nonce, fresh: &mut self.fresh };
        match op {
            WOp::Session { proto, sid, seq, payload } => {
                encode_session_segment(&mut self.out, &cfg.tp, cfg.mtu, false, &cfg.username, proto, sid, seq, 0, &payload, |o, s| {
                    ss.seal(o, s)
                });
            }
            WOp::Data { sid, seq0, data } => {
                let le = cfg.tp.low_entropy_mode != 0;
                let frag = max_fragment(cfg.mtu, false, cfg.tp.low_entropy_mode);
                let mut seq = seq0;
                for chunk in data.chunks(MAX_PDU) {
                    let nfrag = chunk.len().div_ceil(frag);
                    for (i, part) in chunk.chunks(frag).enumerate() {
                        let d = DataAck {
                            proto: if le { DATA_C2S_LE } else { DATA_C2S },
                            sid,
                            seq,
                            unack: 0,
                            window: 4096,
                            fragment: (nfrag - 1 - i) as u8,
                            ..Default::default()
                        };
                        seq = seq.wrapping_add(1);
                        encode_data_segment(&mut self.out, &cfg.tp, cfg.mtu, false, d, part, |o, s| ss.seal(o, s));
                    }
                }
            }
        }
    }

    async fn flush(&mut self) -> io::Result<()> {
        if self.out.is_empty() {
            return Ok(());
        }
        self.w.write_all(&self.out).await?;
        if let Some(ul) = self.ul.upgrade() {
            ul.out_bytes.fetch_add(self.out.len() as u64, Ordering::Relaxed);
        }
        self.out.clear();
        Ok(())
    }

    /// writeWithPossibleFragment for one session segment in `out`.
    async fn write_fragmented(&mut self) -> io::Result<()> {
        let data = std::mem::take(&mut self.out);
        let total = data.len();
        let min = (total as f64).sqrt() as usize + 1;
        let max = min.max(total / 2);
        let mut off = 0;
        while off < total {
            let l = (intn(max - min + 1) + min).min(total - off);
            self.w.write_all(&data[off..off + l]).await?;
            off += l;
            let ms = self.cfg.tp.tcp_fragment_max_sleep_ms;
            if ms > 0 {
                let s = intn(ms as usize + 1);
                if s > 0 {
                    tokio::time::sleep(Duration::from_millis(s as u64)).await;
                }
            }
        }
        if let Some(ul) = self.ul.upgrade() {
            ul.out_bytes.fetch_add(total as u64, Ordering::Relaxed);
        }
        self.out = data;
        self.out.clear();
        Ok(())
    }
}

struct Reader {
    r: OwnedReadHalf,
    buf: BytesMut,
    aead: Aead,
    nonce: Option<[u8; NONCE]>,
    ul: std::sync::Weak<TcpUnderlay>,
}

impl Reader {
    async fn need(&mut self, n: usize) -> io::Result<()> {
        while self.buf.len() < n {
            if self.buf.capacity() - self.buf.len() < 32 * 1024 {
                self.buf.reserve(256 * 1024);
            }
            let k = self.r.read_buf(&mut self.buf).await?;
            if k == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if let Some(ul) = self.ul.upgrade() {
                ul.in_bytes.fetch_add(k as u64, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    fn open(&mut self, buf: &mut [u8], fresh: &mut bool) -> io::Result<()> {
        let n = self.nonce.as_mut().unwrap();
        if *fresh {
            *fresh = false;
        } else {
            increment_nonce(n);
        }
        if !self.aead.open(n, buf) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "mieru: Decrypt() failed"));
        }
        Ok(())
    }
}

async fn reader_task(mut rd: Reader, cancel: CancellationToken) {
    let res = tokio::select! {
        r = reader_loop(&mut rd) => r,
        _ = cancel.cancelled() => Ok(()),
    };
    if let Some(ul) = rd.ul.upgrade() {
        match res {
            Ok(()) => ul.fail("closed".into()),
            Err(e) => ul.fail(e.to_string()),
        }
    }
}

async fn reader_loop(rd: &mut Reader) -> io::Result<()> {
    let mut fresh = false;
    loop {
        if rd.nonce.is_none() {
            rd.need(NONCE).await?;
            let mut n = [0u8; NONCE];
            n.copy_from_slice(&rd.buf[..NONCE]);
            rd.buf.advance(NONCE);
            rd.nonce = Some(n);
            fresh = true;
        }
        rd.need(META + TAG).await?;
        let mut meta = [0u8; META + TAG];
        meta.copy_from_slice(&rd.buf[..META + TAG]);
        rd.buf.advance(META + TAG);
        rd.open(&mut meta, &mut fresh)?;
        let proto = meta[0];
        let sid = u32::from_be_bytes([meta[6], meta[7], meta[8], meta[9]]);
        if !timestamp_ok(&meta) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "mieru: invalid timestamp"));
        }
        if is_session_proto(proto) {
            let plen = u16::from_be_bytes([meta[15], meta[16]]) as usize;
            if plen > MAX_SESSION_OPEN_PAYLOAD {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!("mieru: payload size {plen} exceed maximum value 1024")));
            }
            let mut payload = Bytes::new();
            if plen > 0 {
                rd.need(plen + TAG).await?;
                let mut p = rd.buf.split_to(plen + TAG);
                rd.open(&mut p, &mut fresh)?;
                p.truncate(plen);
                payload = p.freeze();
            }
            let suffix = meta[17] as usize;
            rd.need(suffix).await?;
            rd.buf.advance(suffix);
            dispatch(rd, proto, sid, 0, payload).await?;
        } else if is_data_ack_proto(proto) {
            let d = DataAck::parse(&meta);
            if is_low_entropy_proto(proto) && !d.le_valid() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "mieru: invalid low entropy metadata"));
            }
            rd.need(d.prefix as usize).await?;
            rd.buf.advance(d.prefix as usize);
            let mut payload = Bytes::new();
            if d.payload_len > 0 {
                let wl = d.payload_len as usize + TAG;
                rd.need(wl).await?;
                let mut p = rd.buf.split_to(wl);
                if is_low_entropy_proto(proto) {
                    let ext = d.extracted_len as usize;
                    let body = le_decode(&p[..d.payload_len as usize], ext, d.le_mode as i32, d.le_mask, d.le_rotation as i32)
                        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "mieru: bad low entropy payload"))?;
                    let mut sealed = BytesMut::with_capacity(ext + TAG);
                    sealed.extend_from_slice(&body);
                    sealed.extend_from_slice(&p[d.payload_len as usize..]);
                    p = sealed;
                }
                let ptlen = p.len() - TAG;
                rd.open(&mut p, &mut fresh)?;
                p.truncate(ptlen);
                payload = p.freeze();
            }
            rd.need(d.suffix as usize).await?;
            rd.buf.advance(d.suffix as usize);
            dispatch(rd, proto, sid, d.unack, payload).await?;
        } else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("mieru: unable to handle unknown protocol {proto}")));
        }
    }
}

async fn dispatch(rd: &mut Reader, proto: u8, sid: u32, unack: u32, payload: Bytes) -> io::Result<()> {
    let Some(ul) = rd.ul.upgrade() else { return Ok(()) };
    let slot = ul.sessions.lock().get(&sid).map(|s| (s.tx.clone(), s.st.clone()));
    match proto {
        OPEN_SESSION_RESPONSE | DATA_S2C | DATA_S2C_LE => {
            let Some((tx, _)) = slot else {
                if proto != OPEN_SESSION_RESPONSE {
                    // Request the peer to close the unknown session.
                    ul.send_op(WOp::Session { proto: CLOSE_SESSION_REQUEST, sid, seq: unack, payload: Vec::new() });
                }
                return Ok(());
            };
            drop(ul);
            if !payload.is_empty() {
                let _ = tx.send(payload).await;
            }
        }
        CLOSE_SESSION_REQUEST | CLOSE_SESSION_RESPONSE => {
            if let Some((_, st)) = slot {
                if proto == CLOSE_SESSION_REQUEST {
                    let seq = st.next_send.fetch_add(1, Ordering::AcqRel);
                    ul.send_op(WOp::Session { proto: CLOSE_SESSION_RESPONSE, sid, seq, payload: Vec::new() });
                }
                st.eof.store(true, Ordering::Release);
                ul.sessions.lock().remove(&sid);
            }
        }
        ACK_S2C => {}
        _ => {
            if let Some((_, st)) = slot {
                *st.err.lock() = Some(format!("mieru: invalid segment protocol {proto}"));
                ul.sessions.lock().remove(&sid);
            }
        }
    }
    Ok(())
}

/// A mieru session over a stream underlay.
pub(crate) struct TcpSession {
    sid: u32,
    ul: Arc<TcpUnderlay>,
    st: Arc<SessState>,
    rx: mpsc::Receiver<Bytes>,
    cur: Bytes,
    tx: PollSender<WOp>,
    opened: bool,
    closed: bool,
    deadline: Option<Pin<Box<Sleep>>>,
    deadline_armed: bool,
}

impl TcpSession {
    fn dead(&self) -> io::Error {
        if let Some(e) = self.st.err.lock().clone() {
            return io::Error::new(io::ErrorKind::BrokenPipe, e);
        }
        io::Error::new(io::ErrorKind::BrokenPipe, "io: read/write on closed pipe")
    }

    fn arm_deadline(&mut self) {
        let at = Instant::now() + Duration::from_secs(10);
        match &mut self.deadline {
            Some(s) => s.as_mut().reset(at),
            None => self.deadline = Some(Box::pin(tokio::time::sleep_until(at))),
        }
        self.deadline_armed = true;
    }
}

impl AsyncRead for TcpSession {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if !self.cur.is_empty() {
                let n = self.cur.len().min(buf.remaining());
                buf.put_slice(&self.cur[..n]);
                self.cur.advance(n);
                self.deadline_armed = false;
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(b)) => self.cur = b,
                Poll::Ready(None) => {
                    self.deadline_armed = false;
                    if self.st.eof.load(Ordering::Acquire) && self.st.err.lock().is_none() {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(self.dead()));
                }
                Poll::Pending => {
                    if self.deadline_armed {
                        if let Some(d) = self.deadline.as_mut() {
                            ready!(d.as_mut().poll(cx));
                            self.deadline_armed = false;
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "mieru: timeout")));
                        }
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl AsyncWrite for TcpSession {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if self.closed || self.st.eof.load(Ordering::Acquire) || self.st.err.lock().is_some() || self.ul.is_done() {
            return Poll::Ready(Err(self.dead()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let le = self.ul.cfg.tp.low_entropy_mode != 0;
        if !self.opened {
            if ready!(self.tx.poll_reserve(cx)).is_err() {
                return Poll::Ready(Err(self.dead()));
            }
            let seq = self.st.next_send.fetch_add(1, Ordering::AcqRel);
            let sid = self.sid;
            self.opened = true;
            if !le && data.len() <= MAX_SESSION_OPEN_PAYLOAD {
                let _ = self.tx.send_item(WOp::Session { proto: OPEN_SESSION_REQUEST, sid, seq, payload: data.to_vec() });
                return Poll::Ready(Ok(data.len()));
            }
            let _ = self.tx.send_item(WOp::Session { proto: OPEN_SESSION_REQUEST, sid, seq, payload: Vec::new() });
        }
        if ready!(self.tx.poll_reserve(cx)).is_err() {
            return Poll::Ready(Err(self.dead()));
        }
        let n = data.len().min(4 * MAX_PDU);
        let frag = max_fragment(self.ul.cfg.mtu, false, self.ul.cfg.tp.low_entropy_mode);
        let nseg: usize = data[..n].chunks(MAX_PDU).map(|c| c.len().div_ceil(frag)).sum();
        let seq0 = self.st.next_send.fetch_add(nseg as u32, Ordering::AcqRel);
        let sid = self.sid;
        if self.tx.send_item(WOp::Data { sid, seq0, data: data[..n].to_vec() }).is_err() {
            return Poll::Ready(Err(self.dead()));
        }
        self.arm_deadline();
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Drop for TcpSession {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let remote_closed = self.st.eof.load(Ordering::Acquire);
        if !remote_closed && !self.ul.is_done() {
            let seq = self.st.next_send.fetch_add(1, Ordering::AcqRel);
            self.ul.send_op(WOp::Session { proto: CLOSE_SESSION_REQUEST, sid: self.sid, seq, payload: Vec::new() });
        }
        self.ul.session_closed(self.sid);
    }
}

