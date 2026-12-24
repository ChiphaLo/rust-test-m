//! AnyTLS (mihomo `adapter/outbound/anytls.go`, `transport/anytls`).
//!
//! One TLS connection ("session") carries multiplexed streams framed as
//! `cmd(1) | sid(4) | len(2) | data`. The first `stop` writes of a session are
//! split and padded as the (server-updatable) padding scheme says. Idle
//! sessions are pooled newest-first and reaped by a periodic check, like
//! mihomo's `session.Client`. UDP is sing UoT v2 over a stream.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Weak};
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::{Buf, Bytes, BytesMut};
use parking_lot::{Mutex, RwLock};
use proxy_core::dialer::{connect_tcp, DialOpts};
use proxy_core::opts::{OptResult, Opts};
use proxy_core::tls::{TlsClient, TlsOptions};
use proxy_core::{Address, ArcOutbound, BoxDatagram, BoxStream, Outbound, OutboundInfo};
use rand::Rng;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, WriteHalf};
use tokio::sync::{mpsc, Notify};
use tokio_util::sync::PollSender;

use crate::common::{go_atoi, info, opt_err, resolve_dst, UotDatagram};

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQUEST: u8 = 8;
const CMD_HEART_RESPONSE: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;
const HDR: usize = 7;
const MAX_FRAME_DATA: usize = 0xffff;

pub const DEFAULT_PADDING_SCHEME: &str = "stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000";

/// util.StringMapFromBytes
pub fn string_map(b: &[u8]) -> HashMap<String, String> {
    let s = String::from_utf8_lossy(b);
    let mut m = HashMap::new();
    for line in s.split('\n') {
        if let Some((k, v)) = line.split_once('=') {
            m.insert(k.to_string(), v.to_string());
        }
    }
    m
}

/// padding.PaddingFactory
pub struct PaddingFactory {
    scheme: HashMap<String, String>,
    pub raw: Vec<u8>,
    pub stop: u32,
    pub md5: String,
}

pub const CHECK_MARK: i64 = -1;

impl PaddingFactory {
    pub fn new(raw: &[u8]) -> Option<PaddingFactory> {
        let scheme = string_map(raw);
        if scheme.is_empty() {
            return None;
        }
        let stop = go_atoi(scheme.get("stop").map(|s| s.as_str()).unwrap_or(""))?;
        Some(PaddingFactory { scheme, raw: raw.to_vec(), stop: stop as u32, md5: hex::encode(md5::Md5::digest(raw)) })
    }

    pub fn record_sizes(&self, pkt: u32) -> Vec<i64> {
        let mut out = Vec::new();
        let Some(s) = self.scheme.get(&pkt.to_string()) else { return out };
        for r in s.split(',') {
            let mm: Vec<&str> = r.split('-').collect();
            if mm.len() == 2 {
                let (Some(mut lo), Some(mut hi)) = (go_atoi(mm[0]), go_atoi(mm[1])) else { continue };
                if lo > hi {
                    std::mem::swap(&mut lo, &mut hi);
                }
                if lo <= 0 || hi <= 0 {
                    continue;
                }
                if lo == hi {
                    out.push(lo);
                } else {
                    out.push(rand::thread_rng().gen_range(lo..hi));
                }
            } else if r == "c" {
                out.push(CHECK_MARK);
            }
        }
        out
    }
}

fn frame(cmd: u8, sid: u32, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(HDR + data.len());
    v.push(cmd);
    v.extend_from_slice(&sid.to_be_bytes());
    v.extend_from_slice(&(data.len() as u16).to_be_bytes());
    v.extend_from_slice(data);
    v
}

struct Config {
    dial: DialOpts,
    server: String,
    port: u16,
    tls: TlsClient,
    /// TLS options (for the ShadowTLS / Restls / JLS layers of proxy-xtls).
    tlso: TlsOptions,
    security: proxy_xtls::Security,
    pw_sha: [u8; 32],
    client_meta: String,
    idle_check: Duration,
    idle_timeout: Duration,
    min_idle: usize,
    disable_reuse: bool,
}

struct ClientInner {
    cfg: Config,
    padding: RwLock<Arc<PaddingFactory>>,
    counter: AtomicU64,
    idle: Mutex<Vec<Arc<Session>>>,
    cleanup_started: AtomicBool,
}

pub struct AnyTls {
    info: OutboundInfo,
    inner: Arc<ClientInner>,
}

enum WMsg {
    /// One `writeConn` call; `buffered` appends to the session buffer.
    Write(Vec<u8>, bool),
}

struct StreamState {
    err: Mutex<Option<String>>,
    died: AtomicBool,
    fin: AtomicBool,
}

struct Session {
    seq: u64,
    tx: mpsc::Sender<WMsg>,
    streams: Mutex<HashMap<u32, (mpsc::Sender<Bytes>, Arc<StreamState>)>>,
    next_sid: AtomicU32,
    closed: AtomicBool,
    close_notify: Arc<Notify>,
    peer_version: AtomicU8,
    buffering: AtomicBool,
    syn_timer: Mutex<Option<tokio::task::JoinHandle<()>>>,
    idle_since: Mutex<Instant>,
    reader: Mutex<Option<tokio::task::AbortHandle>>,
    client: Weak<ClientInner>,
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(t) = self.syn_timer.get_mut().take() {
            t.abort();
        }
        if let Some(r) = self.reader.get_mut().take() {
            r.abort();
        }
        self.close_notify.notify_one();
    }
}

impl Drop for ClientInner {
    // The node is gone: nothing can reuse its idle sessions any more.
    fn drop(&mut self) {
        let idle: Vec<_> = self.idle.get_mut().drain(..).collect();
        for s in idle {
            s.close();
        }
    }
}

impl Session {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn close(self: &Arc<Self>) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        // session.dieHook: leave the idle pool
        if let Some(c) = self.client.upgrade() {
            c.idle.lock().retain(|s| !Arc::ptr_eq(s, self));
        }
        let streams: Vec<_> = self.streams.lock().drain().collect();
        for (_, (_, st)) in streams {
            st.died.store(true, Ordering::Release);
            let mut e = st.err.lock();
            if e.is_none() {
                *e = Some("use of closed network connection".into());
            }
        }
        if let Some(t) = self.syn_timer.lock().take() {
            t.abort();
        }
        self.close_notify.notify_one();
        if let Some(r) = self.reader.lock().take() {
            r.abort();
        }
    }

    fn send_ctrl(self: &Arc<Self>, data: Vec<u8>, buffered: bool) {
        match self.tx.try_send(WMsg::Write(data, buffered)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(m)) => {
                let tx = self.tx.clone();
                tokio::spawn(async move {
                    let _ = tx.send(m).await;
                });
            }
            Err(_) => {}
        }
    }

    /// Stream.closeWithError / closeLocally bookkeeping (die hooks).
    fn stream_died(self: &Arc<Self>, sid: u32, send_fin: bool) {
        if send_fin && !self.is_closed() {
            self.send_ctrl(frame(CMD_FIN, sid, &[]), false);
        }
        self.streams.lock().remove(&sid);
        // stream.dieHook
        if self.is_closed() {
            return;
        }
        let Some(client) = self.client.upgrade() else {
            self.close();
            return;
        };
        if client.cfg.disable_reuse {
            self.close();
            return;
        }
        *self.idle_since.lock() = Instant::now();
        let mut idle = client.idle.lock();
        if !idle.iter().any(|s| Arc::ptr_eq(s, self)) {
            let pos = idle.iter().position(|s| s.seq < self.seq).unwrap_or(idle.len());
            idle.insert(pos, self.clone());
        }
    }

    fn open_stream(self: &Arc<Self>) -> io::Result<AnyTlsStream> {
        if self.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let sid = self.next_sid.fetch_add(1, Ordering::AcqRel) + 1;
        if sid >= 2 && self.peer_version.load(Ordering::Acquire) >= 2 {
            let mut t = self.syn_timer.lock();
            if let Some(old) = t.take() {
                old.abort();
            }
            let weak = Arc::downgrade(self);
            *t = Some(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                if let Some(s) = weak.upgrade() {
                    s.close();
                }
            }));
        }
        let (dtx, drx) = mpsc::channel::<Bytes>(64);
        let st = Arc::new(StreamState { err: Mutex::new(None), died: AtomicBool::new(false), fin: AtomicBool::new(false) });
        let buffered = self.buffering.swap(false, Ordering::AcqRel);
        self.send_ctrl(frame(CMD_SYN, sid, &[]), buffered);
        {
            let mut m = self.streams.lock();
            if self.is_closed() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            m.insert(sid, (dtx, st.clone()));
        }
        Ok(AnyTlsStream {
            sid,
            sess: self.clone(),
            st,
            rx: drx,
            cur: Bytes::new(),
            tx: PollSender::new(self.tx.clone()),
        })
    }
}

/// A multiplexed AnyTLS stream (`session.Stream`).
pub struct AnyTlsStream {
    sid: u32,
    sess: Arc<Session>,
    st: Arc<StreamState>,
    rx: mpsc::Receiver<Bytes>,
    cur: Bytes,
    tx: PollSender<WMsg>,
}

impl AnyTlsStream {
    fn dead_err(&self) -> io::Error {
        let e = self.st.err.lock().clone().unwrap_or_else(|| "io: read/write on closed pipe".into());
        io::Error::new(io::ErrorKind::BrokenPipe, e)
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if !self.cur.is_empty() {
                let n = self.cur.len().min(buf.remaining());
                buf.put_slice(&self.cur[..n]);
                self.cur.advance(n);
                return Poll::Ready(Ok(()));
            }
            match ready!(self.rx.poll_recv(cx)) {
                Some(b) => self.cur = b,
                None => {
                    if self.st.fin.load(Ordering::Acquire) {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(self.dead_err()));
                }
            }
        }
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.st.died.load(Ordering::Acquire) || self.sess.is_closed() {
            return Poll::Ready(Err(self.dead_err()));
        }
        if ready!(self.tx.poll_reserve(cx)).is_err() {
            return Poll::Ready(Err(self.dead_err()));
        }
        // Session.writeDataFrame: all frames of one Write in one writeConn.
        let frames = data.len().div_ceil(MAX_FRAME_DATA);
        let mut v = Vec::with_capacity(data.len() + frames * HDR);
        for chunk in data.chunks(MAX_FRAME_DATA) {
            v.push(CMD_PSH);
            v.extend_from_slice(&self.sid.to_be_bytes());
            v.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            v.extend_from_slice(chunk);
        }
        if self.tx.send_item(WMsg::Write(v, false)).is_err() {
            return Poll::Ready(Err(self.dead_err()));
        }
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        if !self.st.died.swap(true, Ordering::AcqRel) {
            self.sess.stream_died(self.sid, true);
        }
    }
}

type TlsW = WriteHalf<BoxStream>;

struct Writer {
    w: TlsW,
    buffer: Vec<u8>,
    pkt: u32,
    send_padding: bool,
    client: Weak<ClientInner>,
    fallback_padding: Arc<PaddingFactory>,
}

impl Writer {
    async fn raw(&mut self, b: &[u8]) -> io::Result<()> {
        self.w.write_all(b).await?;
        self.w.flush().await
    }

    fn padding(&self) -> Arc<PaddingFactory> {
        match self.client.upgrade() {
            Some(c) => c.padding.read().clone(),
            None => self.fallback_padding.clone(),
        }
    }

    /// Session.writeConn
    async fn write_conn(&mut self, mut b: Vec<u8>, buffered: bool) -> io::Result<()> {
        if buffered {
            self.buffer.extend_from_slice(&b);
            return Ok(());
        } else if !self.buffer.is_empty() {
            let mut nb = std::mem::take(&mut self.buffer);
            nb.extend_from_slice(&b);
            b = nb;
        }
        if self.send_padding {
            self.pkt += 1;
            let pf = self.padding();
            if self.pkt < pf.stop {
                let sizes = pf.record_sizes(self.pkt);
                let mut off = 0usize;
                for l in sizes {
                    let remain = b.len() - off;
                    if l == CHECK_MARK {
                        if remain == 0 {
                            break;
                        }
                        continue;
                    }
                    let l = l as usize;
                    if remain > l {
                        self.raw(&b[off..off + l]).await?;
                        off += l;
                    } else if remain > 0 {
                        let pad = l as i64 - remain as i64 - HDR as i64;
                        let mut last = b[off..].to_vec();
                        if pad > 0 {
                            last.push(CMD_WASTE);
                            last.extend_from_slice(&[0, 0, 0, 0]);
                            last.extend_from_slice(&(pad as u16).to_be_bytes());
                            last.resize(last.len() + pad as usize, 0);
                        }
                        self.raw(&last).await?;
                        off = b.len();
                    } else {
                        let mut p = vec![0u8; HDR + l];
                        p[0] = CMD_WASTE;
                        p[5..7].copy_from_slice(&(l as u16).to_be_bytes());
                        self.raw(&p).await?;
                    }
                }
                if off < b.len() {
                    self.raw(&b[off..]).await?;
                }
                return Ok(());
            } else {
                self.send_padding = false;
            }
        }
        self.raw(&b).await
    }
}

// Holds no strong reference to the session: the session is owned by its
// streams and the idle pool, and dropping it ends both tasks.
async fn writer_task(mut wr: Writer, mut rx: mpsc::Receiver<WMsg>, notify: Arc<Notify>, sess: Weak<Session>) {
    let res: io::Result<()> = async {
        loop {
            let msg = tokio::select! {
                biased;
                m = rx.recv() => m,
                _ = notify.notified() => {
                    // drain what was queued before the close (e.g. FIN)
                    while let Ok(WMsg::Write(b, buffered)) = rx.try_recv() {
                        wr.write_conn(b, buffered).await?;
                    }
                    let _ = wr.w.shutdown().await;
                    return Ok(());
                }
            };
            let Some(WMsg::Write(mut b, buffered)) = msg else { return Ok(()) };
            if !buffered && !wr.send_padding && wr.buffer.is_empty() {
                // coalesce queued frames into one TLS write
                while b.len() < 512 * 1024 {
                    match rx.try_recv() {
                        Ok(WMsg::Write(more, false)) => b.extend_from_slice(&more),
                        Ok(WMsg::Write(more, true)) => {
                            wr.write_conn(b, false).await?;
                            b = Vec::new();
                            wr.write_conn(more, true).await?;
                            break;
                        }
                        Err(_) => break,
                    }
                }
                if b.is_empty() {
                    continue;
                }
            }
            wr.write_conn(b, buffered).await?;
        }
    }
    .await;
    if res.is_err() {
        if let Some(s) = sess.upgrade() {
            s.close();
        }
    }
}

struct FrameReader<R> {
    r: R,
    buf: BytesMut,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    async fn need(&mut self, n: usize) -> io::Result<()> {
        while self.buf.len() < n {
            // Large blocks: frames are split off and freed on the stream's
            // task, so fewer, bigger allocations keep cross-thread frees cheap.
            if self.buf.capacity() - self.buf.len() < (n - self.buf.len()).max(16 * 1024) {
                self.buf.reserve((n - self.buf.len()).max(512 * 1024));
            }
            if self.r.read_buf(&mut self.buf).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        Ok(())
    }
    async fn take(&mut self, n: usize) -> io::Result<Bytes> {
        self.need(n).await?;
        Ok(self.buf.split_to(n).freeze())
    }
}

async fn reader_task<R: AsyncRead + Unpin>(r: R, sess: Weak<Session>) {
    let mut fr = FrameReader { r, buf: BytesMut::with_capacity(512 * 1024) };
    let _ = async {
        loop {
            fr.need(HDR).await?;
            let cmd = fr.buf[0];
            let sid = u32::from_be_bytes([fr.buf[1], fr.buf[2], fr.buf[3], fr.buf[4]]);
            let len = u16::from_be_bytes([fr.buf[5], fr.buf[6]]) as usize;
            fr.buf.advance(HDR);
            let Some(s) = sess.upgrade() else { return Ok::<(), io::Error>(()) };
            match cmd {
                CMD_PSH => {
                    if len > 0 {
                        let data = fr.take(len).await?;
                        let tx = s.streams.lock().get(&sid).map(|(tx, _)| tx.clone());
                        drop(s);
                        if let Some(tx) = tx {
                            let _ = tx.send(data).await;
                        }
                    }
                }
                CMD_SYN => {
                    // a client session has no handler: Stream.Close sends FIN
                    let exists = s.streams.lock().contains_key(&sid);
                    if !exists {
                        s.send_ctrl(frame(CMD_FIN, sid, &[]), false);
                    }
                }
                CMD_SYNACK => {
                    if let Some(t) = s.syn_timer.lock().take() {
                        t.abort();
                    }
                    if len > 0 {
                        let msg = fr.take(len).await?;
                        let ent = s.streams.lock().get(&sid).map(|(_, st)| st.clone());
                        if let Some(st) = ent {
                            if !st.died.swap(true, Ordering::AcqRel) {
                                *st.err.lock() = Some(format!("remote: {}", String::from_utf8_lossy(&msg)));
                                s.stream_died(sid, true);
                            }
                        }
                    }
                }
                CMD_FIN => {
                    let ent = s.streams.lock().remove(&sid);
                    if let Some((_, st)) = ent {
                        st.fin.store(true, Ordering::Release);
                        if !st.died.swap(true, Ordering::AcqRel) {
                            *st.err.lock() = Some("use of closed network connection".into());
                            s.stream_died(sid, false);
                        }
                    }
                }
                CMD_WASTE | CMD_SETTINGS => {
                    if len > 0 {
                        fr.need(len).await?;
                        fr.buf.advance(len);
                    }
                }
                CMD_ALERT => {
                    if len > 0 {
                        let msg = fr.take(len).await?;
                        log::error!("[Alert from server] {}", String::from_utf8_lossy(&msg));
                        return Ok(());
                    }
                }
                CMD_UPDATE_PADDING => {
                    if len > 0 {
                        let raw = fr.take(len).await?;
                        if let Some(c) = s.client.upgrade() {
                            if let Some(p) = PaddingFactory::new(&raw) {
                                *c.padding.write() = Arc::new(p);
                            } else {
                                log::warn!("[Update padding failed]");
                            }
                        }
                    }
                }
                CMD_HEART_REQUEST => {
                    s.send_ctrl(frame(CMD_HEART_RESPONSE, sid, &[]), false);
                }
                CMD_HEART_RESPONSE => {}
                CMD_SERVER_SETTINGS => {
                    if len > 0 {
                        let b = fr.take(len).await?;
                        let m = string_map(&b);
                        if let Some(v) = m.get("v").and_then(|v| go_atoi(v)) {
                            s.peer_version.store(v as u8, Ordering::Release);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    .await;
    if let Some(s) = sess.upgrade() {
        s.close();
    }
}

impl ClientInner {
    fn get_idle(&self) -> Option<Arc<Session>> {
        let mut idle = self.idle.lock();
        if idle.is_empty() {
            None
        } else {
            Some(idle.remove(0))
        }
    }

    fn cleanup(&self) {
        let exp = Instant::now().checked_sub(self.cfg.idle_timeout);
        let mut to_close = Vec::new();
        {
            let mut idle = self.idle.lock();
            let mut active = 0usize;
            let mut keep = Vec::with_capacity(idle.len());
            for s in idle.drain(..) {
                let since = *s.idle_since.lock();
                if exp.map(|e| since >= e).unwrap_or(true) {
                    active += 1;
                    keep.push(s);
                    continue;
                }
                if active < self.cfg.min_idle {
                    *s.idle_since.lock() = Instant::now();
                    active += 1;
                    keep.push(s);
                    continue;
                }
                to_close.push(s);
            }
            *idle = keep;
        }
        for s in to_close {
            s.close();
        }
    }

    fn start_cleanup(self: &Arc<Self>) {
        if self.cfg.disable_reuse || self.cleanup_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(self);
        let every = self.cfg.idle_check;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                match weak.upgrade() {
                    Some(c) => c.cleanup(),
                    None => return,
                }
            }
        });
    }

    async fn create_session(self: &Arc<Self>) -> io::Result<Arc<Session>> {
        let cfg = &self.cfg;
        let tcp = connect_tcp(&cfg.server, cfg.port, &cfg.dial).await?;
        let pf = self.padding.read().clone();
        let mut first = Vec::with_capacity(64);
        first.extend_from_slice(&cfg.pw_sha);
        let pad = pf.record_sizes(0).first().copied().unwrap_or(0).max(0) as usize;
        first.extend_from_slice(&(pad as u16).to_be_bytes());
        first.resize(first.len() + pad, 0);
        let mut tls: BoxStream = if cfg.security.is_none() {
            Box::new(cfg.tls.connect(&cfg.tlso.server_name, tcp).await?)
        } else {
            let alpn: Vec<&str> = cfg.tlso.alpn.iter().map(|s| s.as_str()).collect();
            proxy_xtls::connect(Box::new(tcp), &cfg.tlso.server_name, &alpn, &cfg.tlso, &cfg.security).await?
        };
        tls.write_all(&first).await?;
        tls.flush().await?;
        let (r, w) = tokio::io::split(tls);
        let (tx, rx) = mpsc::channel::<WMsg>(32);
        let sess = Arc::new(Session {
            seq: self.counter.fetch_add(1, Ordering::AcqRel) + 1,
            tx,
            streams: Mutex::new(HashMap::new()),
            next_sid: AtomicU32::new(0),
            closed: AtomicBool::new(false),
            close_notify: Arc::new(Notify::new()),
            peer_version: AtomicU8::new(0),
            buffering: AtomicBool::new(true),
            syn_timer: Mutex::new(None),
            idle_since: Mutex::new(Instant::now()),
            reader: Mutex::new(None),
            client: Arc::downgrade(self),
        });
        // Session.Run: the settings frame waits in the buffer
        let settings = format!("v=2\nclient={}\npadding-md5={}", cfg.client_meta, pf.md5);
        sess.send_ctrl(frame(CMD_SETTINGS, 0, settings.as_bytes()), true);
        let wr = Writer { w, buffer: Vec::new(), pkt: 0, send_padding: true, client: Arc::downgrade(self), fallback_padding: pf };
        tokio::spawn(writer_task(wr, rx, sess.close_notify.clone(), Arc::downgrade(&sess)));
        let h = tokio::spawn(reader_task(r, Arc::downgrade(&sess)));
        *sess.reader.lock() = Some(h.abort_handle());
        Ok(sess)
    }

    async fn create_stream(self: &Arc<Self>) -> io::Result<AnyTlsStream> {
        self.start_cleanup();
        let mut sess = if self.cfg.disable_reuse { None } else { self.get_idle() };
        if let Some(s) = &sess {
            if s.is_closed() {
                sess = None;
            }
        }
        let sess = match sess {
            Some(s) => s,
            None => self
                .create_session()
                .await
                .map_err(|e| io::Error::new(e.kind(), format!("failed to create session: {e}")))?,
        };
        match sess.open_stream() {
            Ok(s) => Ok(s),
            Err(e) => {
                sess.close();
                Err(io::Error::new(e.kind(), format!("failed to create stream: {e}")))
            }
        }
    }

    async fn create_proxy(self: &Arc<Self>, dst: &Address) -> io::Result<AnyTlsStream> {
        let mut s = self.create_stream().await?;
        s.write_all(&dst.socks_bytes()).await?;
        Ok(s)
    }
}

#[async_trait]
impl Outbound for AnyTls {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }
    async fn dial_tcp(&self, dst: &Address) -> io::Result<BoxStream> {
        Ok(Box::new(self.inner.create_proxy(dst).await?))
    }
    async fn dial_udp(&self, dst: &Address) -> io::Result<BoxDatagram> {
        let target = resolve_dst(dst, &self.inner.cfg.dial).await?;
        let s = self.inner.create_proxy(&Address::Domain("sp.v2.udp-over-tcp.arpa".into(), 0)).await?;
        Ok(Box::new(UotDatagram::new(Box::new(s), false, Address::Ip(target))))
    }
}

/// The TLS security modes of AnyTLS (`NewAnyTLS`): `ech-opts`, then
/// `shadow-tls-opts`, `restls-opts` (SNI = `sni`) and `jls-opts`, parsed in
/// mihomo's order with its errors, then the exclusivity check. AnyTLS has no
/// `reality-opts`. ECH is validated but not offered (rustls/ring has no HPKE),
/// as in the other crates of this workspace.
pub fn security_modes(o: &Opts<'_>) -> OptResult<proxy_xtls::Security> {
    if let Some(ech) = o.map("ech-opts")? {
        let enable = ech.flag("enable")?;
        let config = ech.string("config")?;
        ech.string("query-server-name")?;
        if enable {
            if !config.is_empty() {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD
                    .decode(config.as_bytes())
                    .map_err(|e| opt_err(format!("base64 decode ech config string failed: {e}")))?;
            }
            log::warn!("[AnyTLS] ech-opts.enable is not supported natively; connecting without ECH");
        }
    }
    let st = match o.map("shadow-tls-opts")? {
        Some(m) => proxy_xtls::shadowtls::ShadowTlsConfig::from_opts(&m)?,
        None => None,
    };
    let sni = o.string("sni")?;
    let fp = o.string("client-fingerprint")?;
    let rs = match o.map("restls-opts")? {
        Some(m) => proxy_xtls::restls::RestlsConfig::from_opts(&m, &sni, &fp)?,
        None => None,
    };
    let js = match o.map("jls-opts")? {
        Some(m) => proxy_xtls::jls::JlsConfig::from_opts(&m)?,
        None => None,
    };
    let mut modes = Vec::new();
    if st.is_some() {
        modes.push("ShadowTLS");
    }
    if rs.is_some() {
        modes.push("Restls");
    }
    if js.is_some() {
        modes.push("JLS");
    }
    if modes.len() > 1 {
        return Err(opt_err(format!("security modes are mutually exclusive: {}", modes.join(", "))));
    }
    Ok(if let Some(c) = st {
        proxy_xtls::Security::ShadowTls(c)
    } else if let Some(c) = rs {
        proxy_xtls::Security::Restls(c)
    } else if let Some(c) = js {
        proxy_xtls::Security::Jls(c)
    } else {
        proxy_xtls::Security::None
    })
}

pub fn parse(o: &Opts<'_>) -> OptResult<ArcOutbound> {
    let server = o.req_str("server")?;
    let port = o.req_port("port")?;
    let password = o.req_str("password")?;
    o.req_str("name")?;
    let security = security_modes(o)?;
    let mut tlso = TlsOptions::from_opts(o, "sni")?;
    if tlso.server_name.is_empty() {
        tlso.server_name = server.clone();
    }
    let tls = tlso.build()?;
    let secs = |k: &str| -> OptResult<Duration> { Ok(Duration::from_secs(o.int_or(k, 0)?.max(0) as u64)) };
    let mut idle_check = secs("idle-session-check-interval")?;
    let mut idle_timeout = secs("idle-session-timeout")?;
    if idle_check <= Duration::from_secs(5) {
        idle_check = Duration::from_secs(30);
    }
    if idle_timeout <= Duration::from_secs(5) {
        idle_timeout = Duration::from_secs(30);
    }
    let cfg = Config {
        dial: DialOpts::from_opts(o)?,
        server: server.clone(),
        port,
        tls,
        tlso,
        security,
        pw_sha: Sha256::digest(password.as_bytes()).into(),
        client_meta: o.string("client-metadata")?,
        idle_check,
        idle_timeout,
        min_idle: o.int_or("min-idle-session", 0)?.max(0) as usize,
        disable_reuse: o.flag("disable-reuse")?,
    };
    let inner = Arc::new(ClientInner {
        cfg,
        padding: RwLock::new(Arc::new(PaddingFactory::new(DEFAULT_PADDING_SCHEME.as_bytes()).expect("default scheme"))),
        counter: AtomicU64::new(0),
        idle: Mutex::new(Vec::new()),
        cleanup_started: AtomicBool::new(false),
    });
    Ok(Arc::new(AnyTls { info: info(o, "AnyTLS", &server, port)?, inner }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_scheme() {
        let p = PaddingFactory::new(DEFAULT_PADDING_SCHEME.as_bytes()).unwrap();
        assert_eq!(p.stop, 8);
        assert_eq!(p.record_sizes(0), vec![30]);
        let s = p.record_sizes(2);
        assert_eq!(s.len(), 9);
        assert!(s[0] >= 400 && s[0] < 500);
        assert_eq!(s[1], CHECK_MARK);
        assert_eq!(p.record_sizes(3)[0], 9);
        assert!(p.record_sizes(8).is_empty());
        assert_eq!(p.md5, hex::encode(md5::Md5::digest(DEFAULT_PADDING_SCHEME.as_bytes())));
    }
}
