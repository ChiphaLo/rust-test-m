//! service/reverse.go: the msr-v1 reverse connector (`-connect`).

use std::io;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use parking_lot::Mutex;
use proxy_core::BoxStream;
use serde_json::Value as JV;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::config::{build, gcfg};
use crate::json::{Dialect, Writer};
use crate::protocol::hash_miaospeed;
use crate::session::{self, close_error_text, SessionEnd, SessionOpts};

const DEFAULT_POOL: i64 = 1;
const POOL_HARD_MAX: i64 = 16;
const HEARTBEAT_SECS: i64 = 30;
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const BACKOFF_BASE: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);
const STABLE_LINK: Duration = Duration::from_secs(30);
const MIN_CLIENT_CLOSE_LINK: Duration = Duration::from_secs(1);
const HEARTBEAT_MIN: i64 = 10;
const HEARTBEAT_MAX: i64 = 300;
const SCALE_REPLY_TIMEOUT: Duration = Duration::from_secs(5);

fn idle_timeout() -> Duration {
    static T: OnceLock<Duration> = OnceLock::new();
    *T.get_or_init(|| {
        std::env::var("MIAOSPEED_REVERSE_IDLE_TIMEOUT_MS").ok().and_then(|v| v.parse().ok()).map(Duration::from_millis).unwrap_or(Duration::from_secs(300))
    })
}

fn idle_check_every() -> Duration {
    (idle_timeout() / 10).max(Duration::from_millis(50))
}

type Ws = WebSocketStream<BoxStream>;

pub fn sign(token: &str, payload: &str) -> String {
    hash_miaospeed(token, build::BUILDTOKEN, payload)
}

fn handshake_sign(token: &str, nonce: &str, ts: i64) -> String {
    sign(token, &format!("reverse-hello|{nonce}|{ts}"))
}

#[derive(Default, Debug, Clone)]
pub struct Ack {
    pub typ: String,
    pub protocol: String,
    pub sign: String,
    pub version: String,
    pub name: String,
    pub timestamp: i64,
    pub session_id: String,
    pub heartbeat: i64,
    pub max_tasks: i64,
    pub pool: i64,
    pub control: bool,
    pub error: String,
}

fn type_err(v: &JV, field: &str, want: &str) -> String {
    let got = match v {
        JV::Bool(_) => "bool",
        JV::Number(_) => "number",
        JV::String(_) => "string",
        JV::Array(_) => "array",
        JV::Object(_) => "object",
        JV::Null => "null",
    };
    format!("json: cannot unmarshal {got} into Go struct field {field} of type {want}")
}

/// encoding/json Unmarshal of a flat struct: case-insensitive keys, the first
/// type error is reported after the whole object was read.
fn decode_flat(text: &str, mut set: impl FnMut(&str, &JV) -> Result<bool, String>) -> Result<(), String> {
    let v: JV = serde_json::from_str(text.trim()).map_err(|e| e.to_string())?;
    let mut first = None;
    match &v {
        JV::Null => return Ok(()),
        JV::Object(m) => {
            for (k, val) in m {
                if let Err(e) = set(&k.to_ascii_lowercase(), val) {
                    first.get_or_insert(e);
                }
            }
        }
        other => return Err(type_err(other, "", "struct")),
    }
    match first {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn s_of(v: &JV, f: &str, st: &str) -> Result<Option<String>, String> {
    match v {
        JV::String(s) => Ok(Some(s.clone())),
        JV::Null => Ok(None),
        o => Err(type_err(o, &format!("{st}.{f}"), "string")),
    }
}
fn i_of(v: &JV, f: &str, st: &str, ty: &str) -> Result<Option<i64>, String> {
    match v {
        JV::Number(n) => n.as_i64().map(Some).ok_or_else(|| type_err(v, &format!("{st}.{f}"), ty)),
        JV::Null => Ok(None),
        o => Err(type_err(o, &format!("{st}.{f}"), ty)),
    }
}

pub fn decode_ack(text: &str) -> Result<Ack, String> {
    let mut a = Ack::default();
    decode_flat(text, |k, v| {
        let st = "ReverseAck";
        match k {
            "type" => s_of(v, "Type", st)?.map(|s| a.typ = s),
            "protocol" => s_of(v, "Protocol", st)?.map(|s| a.protocol = s),
            "sign" => s_of(v, "Sign", st)?.map(|s| a.sign = s),
            "version" => s_of(v, "Version", st)?.map(|s| a.version = s),
            "name" => s_of(v, "Name", st)?.map(|s| a.name = s),
            "sessionid" => s_of(v, "SessionID", st)?.map(|s| a.session_id = s),
            "error" => s_of(v, "Error", st)?.map(|s| a.error = s),
            "timestamp" => i_of(v, "Timestamp", st, "int64")?.map(|n| a.timestamp = n),
            "heartbeat" => i_of(v, "Heartbeat", st, "int64")?.map(|n| a.heartbeat = n),
            "maxtasks" => i_of(v, "MaxTasks", st, "int")?.map(|n| a.max_tasks = n),
            "pool" => i_of(v, "Pool", st, "int")?.map(|n| a.pool = n),
            "control" => match v {
                JV::Bool(b) => Some(a.control = *b),
                JV::Null => None,
                o => return Err(type_err(o, "ReverseAck.Control", "bool")),
            },
            _ => None,
        };
        Ok(true)
    })?;
    Ok(a)
}

fn decode_scale(text: &str) -> Result<(String, i64, i64), String> {
    let (mut t, mut p, mut s) = (String::new(), 0, 0);
    decode_flat(text, |k, v| {
        let st = "ReverseScale";
        match k {
            "type" => s_of(v, "Type", st)?.map(|x| t = x),
            "pool" => i_of(v, "Pool", st, "int")?.map(|n| p = n),
            "seq" => i_of(v, "Seq", st, "int64")?.map(|n| s = n),
            _ => None,
        };
        Ok(true)
    })?;
    Ok((t, p, s))
}

fn hello_json(nonce: &str, ts: i64, sign: &str, role: &str) -> String {
    let mut w = Writer::new(Dialect::Std);
    w.begin_object();
    w.key("Type").string("hello");
    w.key("Protocol").string("msr-v1");
    w.key("Version").string(build::VERSION);
    w.key("Nonce").string(nonce);
    w.key("Timestamp").int(ts);
    w.key("Sign").string(sign);
    if !role.is_empty() {
        w.key("Role").string(role);
    }
    w.end_object();
    let mut s = w.out;
    s.push('\n');
    s
}

fn endpoint_label(idx: usize, raw: &str) -> String {
    match crate::gourl::parse(raw) {
        Ok(u) if !u.host.is_empty() => format!("ep{idx}({})", u.host),
        _ => format!("ep{idx}"),
    }
}

fn tls_client() -> Arc<rustls::ClientConfig> {
    static C: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    C.get_or_init(|| proxy_core::tls::default_client_config(false, proxy_core::tls::global_roots(), &["http/1.1"])).clone()
}

/// dialReverse
async fn dial_reverse(raw: &str) -> Result<(Ws, String), String> {
    let fut = async {
        let u = crate::gourl::parse(raw).map_err(|e| format!("dial failed: {e}"))?;
        let tls = u.scheme == "wss";
        let host = u.hostname();
        let port: u16 = match u.port().as_str() {
            "" => {
                if tls {
                    443
                } else {
                    80
                }
            }
            p => p.parse().map_err(|_| "dial failed: malformed ws or wss URL".to_string())?,
        };
        let tcp = crate::net::dial(&host, port, crate::vendors::Network::Tcp).await.map_err(|e| format!("dial failed: dial tcp {}: {}", proxy_core::addr::join_host_port(&host, port), crate::util::errno_text(&e)))?;
        let remote = tcp.peer_addr().map(|a| crate::util::go_addr(&a)).unwrap_or_default();
        let _ = tcp.set_nodelay(true);
        let stream: BoxStream = if tls {
            let sn = proxy_core::tls::server_name(&host).map_err(|e| format!("dial failed: {e}"))?;
            let t = tokio_rustls::TlsConnector::from(tls_client()).connect(sn, tcp).await.map_err(|e| format!("dial failed: {e}"))?;
            Box::new(t)
        } else {
            Box::new(tcp)
        };
        let mut url = raw.to_string();
        if tls {
            url = url.replacen("wss://", "wss://", 1);
        }
        let req = match tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(url.as_str()) {
            Ok(r) => r,
            Err(e) => return Err(format!("dial failed: {e}")),
        };
        match tokio_tungstenite::client_async_with_config(req, stream, Some(session::ws_config())).await {
            Ok((ws, _)) => Ok((ws, remote)),
            Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Err(format!("dial failed with http status {}", resp.status().as_u16())),
            Err(e) => Err(format!("dial failed: {e}")),
        }
    };
    match tokio::time::timeout(DIAL_TIMEOUT, fut).await {
        Ok(r) => r,
        Err(_) => Err("dial failed: i/o timeout".into()),
    }
}

async fn read_text(ws: &mut Ws, deadline: Instant) -> Result<String, String> {
    loop {
        let m = match tokio::time::timeout_at(deadline.into(), ws.next()).await {
            Err(_) => return Err("i/o timeout".into()),
            Ok(None) => return Err("unexpected EOF".into()),
            Ok(Some(Err(e))) => return Err(e.to_string()),
            Ok(Some(Ok(m))) => m,
        };
        match m {
            Message::Text(t) => return Ok(t),
            Message::Binary(b) => return Ok(String::from_utf8_lossy(&b).into_owned()),
            Message::Close(cf) => {
                let (c, r) = cf.map(|c| (u16::from(c.code), c.reason.to_string())).unwrap_or((1005, String::new()));
                return Err(close_error_text(c, &r));
            }
            _ => {
                let _ = ws.flush().await;
            }
        }
    }
}

/// reverseHandshake
async fn handshake(ws: &mut Ws, role: &str) -> Result<Ack, String> {
    let token = gcfg().token.clone();
    let nonce = uuid::Uuid::new_v4().to_string();
    let ts = time::OffsetDateTime::now_utc().unix_timestamp();
    let sg = handshake_sign(&token, &nonce, ts);
    match tokio::time::timeout(DIAL_TIMEOUT, ws.send(Message::Text(hello_json(&nonce, ts, &sg, role)))).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(format!("handshake write failed: {e}")),
        Err(_) => return Err("handshake write failed: i/o timeout".into()),
    }
    let text = read_text(ws, Instant::now() + 2 * DIAL_TIMEOUT).await.map_err(|e| format!("handshake read failed: {e}"))?;
    let ack = decode_ack(&text).map_err(|e| format!("handshake read failed: {e}"))?;
    if ack.typ != "ack" {
        let r = if ack.error.is_empty() { "unknown reason".to_string() } else { ack.error.clone() };
        return Err(format!("handshake rejected by client: {r}"));
    }
    if ack.protocol != "msr-v1" {
        return Err(format!("handshake protocol mismatch, backend=msr-v1 client={}", ack.protocol));
    }
    if ack.sign != sign(&token, &sg) {
        return Err("handshake signature mismatch, check the token on both sides".into());
    }
    Ok(ack)
}

fn heartbeat_of(ack: &Ack) -> (i64, Duration, Duration) {
    let mut secs = HEARTBEAT_SECS;
    if ack.heartbeat > 0 {
        secs = ack.heartbeat.clamp(HEARTBEAT_MIN, HEARTBEAT_MAX);
    }
    let i = Duration::from_secs(secs as u64);
    (secs, i, 2 * i)
}

fn clamp_pool(n: i64) -> i64 {
    if n < 1 {
        DEFAULT_POOL
    } else if n > POOL_HARD_MAX {
        POOL_HARD_MAX
    } else {
        n
    }
}

fn process_start() -> Instant {
    static S: OnceLock<Instant> = OnceLock::new();
    *S.get_or_init(Instant::now)
}

struct Activity {
    last_ms: AtomicI64,
    pinged: AtomicBool,
}

impl Activity {
    fn new() -> Arc<Activity> {
        let a = Arc::new(Activity { last_ms: AtomicI64::new(0), pinged: AtomicBool::new(false) });
        a.touch();
        a
    }
    fn touch(&self) {
        self.last_ms.store(process_start().elapsed().as_millis() as i64, Ordering::SeqCst);
    }
    fn mark(&self) {
        self.touch();
        self.pinged.store(true, Ordering::SeqCst);
    }
    fn idle_for(&self) -> Duration {
        let now = process_start().elapsed().as_millis() as i64;
        Duration::from_millis((now - self.last_ms.load(Ordering::SeqCst)).max(0) as u64)
    }
}

#[derive(Default)]
struct PoolState {
    desired: i64,
    control_online: bool,
    ack_drives: bool,
    retiring: i64,
}

struct Pool(Mutex<PoolState>);

impl Pool {
    fn reserve_autonomous(&self) -> bool {
        let mut p = self.0.lock();
        if p.control_online || p.desired - p.retiring <= DEFAULT_POOL {
            return false;
        }
        p.retiring += 1;
        true
    }
}

struct Slot {
    label: String,
    id: usize,
    raw: String,
    pool: Arc<Pool>,
    activity: Arc<Activity>,
    retire: watch::Receiver<bool>,
    acked: mpsc::Sender<Ack>,
}

impl Slot {
    fn name(&self) -> String {
        format!("Slot {}", self.id)
    }
}

enum RevErr {
    Retired(bool),
    ClientClosed,
    Other(String),
}

impl RevErr {
    fn text(&self) -> String {
        match self {
            RevErr::Retired(false) => "slot retired".into(),
            RevErr::Retired(true) => "slot retired: idle shrink".into(),
            RevErr::ClientClosed => "closed by client".into(),
            RevErr::Other(s) => s.clone(),
        }
    }
}

fn go_dur(d: Duration) -> String {
    crate::log::go_duration(d)
}

/// reverseRetryLoop
async fn retry_loop<F, Fut>(label: &str, what: &str, mut serve: F, mut retire: Option<watch::Receiver<bool>>) -> RevErr
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = RevErr>,
{
    let mut backoff = BACKOFF_BASE;
    loop {
        let started = Instant::now();
        let err = serve().await;
        if let RevErr::Retired(_) = err {
            crate::dlog!("MiaoSpeed Reverse | [{}] {} retired", label, what);
            return err;
        }
        if matches!(err, RevErr::ClientClosed) && started.elapsed() >= MIN_CLIENT_CLOSE_LINK {
            backoff = BACKOFF_BASE;
            continue;
        }
        if started.elapsed() >= STABLE_LINK {
            backoff = BACKOFF_BASE;
        }
        crate::derror!("MiaoSpeed Reverse | [{}] {} connection lost, error={} retry_in={}", label, what, err.text(), go_dur(backoff));
        let retired = match retire.as_mut() {
            Some(r) => {
                if *r.borrow() {
                    true
                } else {
                    tokio::select! {
                        _ = r.wait_for(|v| *v) => true,
                        _ = tokio::time::sleep(backoff) => false,
                    }
                }
            }
            None => {
                tokio::time::sleep(backoff).await;
                false
            }
        };
        if retired {
            crate::dlog!("MiaoSpeed Reverse | [{}] {} retired while backing off", label, what);
            return RevErr::Retired(false);
        }
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

/// runReverseSession
async fn run_session(slot: &Slot) -> RevErr {
    let (mut ws, remote) = match dial_reverse(&slot.raw).await {
        Ok(x) => x,
        Err(e) => return RevErr::Other(e),
    };
    crate::dlog!("MiaoSpeed Reverse | [{}] {} connected, remote={}", slot.label, slot.name(), remote);
    let ack = match handshake(&mut ws, "").await {
        Ok(a) => a,
        Err(e) => return RevErr::Other(e),
    };
    let _ = slot.acked.try_send(ack.clone());
    let (hb, interval, window) = heartbeat_of(&ack);
    crate::dwarn!(
        "MiaoSpeed Reverse | [{}] {} link established, remote={} client={}/{} session={} heartbeat={}s maxTasks={} pool={}",
        slot.label,
        slot.name(),
        remote,
        ack.name,
        ack.version,
        ack.session_id,
        hb,
        ack.max_tasks,
        ack.pool
    );
    slot.activity.touch();
    let act = slot.activity.clone();
    let (close_tx, close_rx) = oneshot::channel::<()>();
    let reason: Arc<Mutex<Option<bool>>> = Arc::new(Mutex::new(None));
    // watchIdle
    let watcher = {
        let act = slot.activity.clone();
        let pool = slot.pool.clone();
        let mut retire = slot.retire.clone();
        let reason = reason.clone();
        let (label, name) = (slot.label.clone(), slot.name());
        tokio::spawn(async move {
            let mut tick = tokio::time::interval_at((Instant::now() + idle_check_every()).into(), idle_check_every());
            let mut requested = *retire.borrow();
            loop {
                if !requested {
                    tokio::select! {
                        r = retire.changed() => { if r.is_ok() && *retire.borrow() { requested = true; } else if r.is_err() { std::future::pending::<()>().await; } }
                        _ = tick.tick() => {}
                    }
                }
                if !requested && act.idle_for() < idle_timeout() {
                    continue;
                }
                let mut autonomous = false;
                if !requested {
                    if !act.pinged.load(Ordering::SeqCst) || !pool.reserve_autonomous() {
                        continue;
                    }
                    autonomous = true;
                }
                crate::dwarn!("MiaoSpeed Reverse | [{}] {} idle for {}, retiring (autonomous={})", label, name, go_dur(Duration::from_secs((act.idle_for().as_millis() as u64 + 500) / 1000)), autonomous);
                *reason.lock() = Some(autonomous);
                let _ = close_tx.send(());
                return;
            }
        })
    };
    let opts = SessionOpts { read_window: Some(window), heartbeat: Some(interval), on_ping: Some(Arc::new(move || act.mark())), close_rx: Some(close_rx) };
    let end = session::handle_ws_session(ws, &remote, opts).await;
    watcher.abort();
    if let Some(autonomous) = *reason.lock() {
        return RevErr::Retired(autonomous);
    }
    if end.is_client_close() {
        crate::dlog!("MiaoSpeed Reverse | [{}] {} closed by client, redialing immediately", slot.label, slot.name());
        return RevErr::ClientClosed;
    }
    match end {
        SessionEnd::Terminated(t) => RevErr::Other(format!("session closed: {t}")),
        other => RevErr::Other(format!("session closed: {}", other.text())),
    }
}

struct ScaleReq {
    pool: i64,
    seq: i64,
    reply: oneshot::Sender<i64>,
}

async fn apply_scale(tx: &mpsc::Sender<ScaleReq>, pool: i64, seq: i64) -> Result<i64, String> {
    let deadline = Instant::now() + SCALE_REPLY_TIMEOUT;
    let (rtx, rrx) = oneshot::channel();
    match tokio::time::timeout_at(deadline.into(), tx.send(ScaleReq { pool, seq, reply: rtx })).await {
        Ok(Ok(())) => {}
        _ => return Err("backend is busy, retry later".into()),
    }
    match tokio::time::timeout_at(deadline.into(), rrx).await {
        Ok(Ok(n)) => Ok(n),
        _ => Err("backend did not apply the scale in time".into()),
    }
}

/// runControlSession
async fn run_control(label: &str, raw: &str, scale: &mpsc::Sender<ScaleReq>, online: &mpsc::Sender<bool>) -> RevErr {
    let (mut ws, remote) = match dial_reverse(raw).await {
        Ok(x) => x,
        Err(e) => return RevErr::Other(e),
    };
    let ack = match handshake(&mut ws, "control").await {
        Ok(a) => a,
        Err(e) => return RevErr::Other(e),
    };
    let (hb, interval, window) = heartbeat_of(&ack);
    crate::dwarn!("MiaoSpeed Reverse | [{}] Control link established, remote={} client={}/{} session={} heartbeat={}s", label, remote, ack.name, ack.version, ack.session_id, hb);
    let _ = online.try_send(true);
    let mut read_deadline = Instant::now() + window;
    let mut tick = tokio::time::interval_at((Instant::now() + interval).into(), interval);
    let err = loop {
        let m = tokio::select! {
            m = ws.next() => m,
            _ = tokio::time::sleep_until(read_deadline.into()) => break "control read failed: i/o timeout".to_string(),
            _ = tick.tick() => {
                if ws.send(Message::Ping(Vec::new())).await.is_err() {
                    break "control read failed: use of closed network connection".to_string();
                }
                continue;
            }
        };
        let text = match m {
            None => break "control read failed: unexpected EOF".into(),
            Some(Err(e)) => break format!("control read failed: {e}"),
            Some(Ok(Message::Pong(_))) => {
                read_deadline = Instant::now() + window;
                continue;
            }
            Some(Ok(Message::Ping(_))) | Some(Ok(Message::Frame(_))) => {
                let _ = ws.flush().await;
                continue;
            }
            Some(Ok(Message::Close(cf))) => {
                let (c, r) = cf.map(|c| (u16::from(c.code), c.reason.to_string())).unwrap_or((1005, String::new()));
                let _ = ws.flush().await;
                break format!("control read failed: {}", close_error_text(c, &r));
            }
            Some(Ok(Message::Text(t))) => t,
            Some(Ok(Message::Binary(b))) => String::from_utf8_lossy(&b).into_owned(),
        };
        let (typ, pool, seq) = match decode_scale(&text) {
            Ok(x) => x,
            Err(e) => break format!("control read failed: {e}"),
        };
        if typ != "scale" {
            crate::dwarn!("MiaoSpeed Reverse | [{}] Control link ignored unsupported message type={:?}", label, typ);
            continue;
        }
        let (applied, e) = match apply_scale(scale, pool, seq).await {
            Ok(n) => (n, String::new()),
            Err(e) => (0, e),
        };
        let mut w = Writer::new(Dialect::Std);
        w.begin_object().key("Type").string("scale").key("Seq").int(seq).key("Pool").int(applied).key("Error").string(&e).end_object();
        let mut out = w.out;
        out.push('\n');
        if let Err(we) = ws.send(Message::Text(out)).await {
            break format!("control ack write failed: {we}");
        }
        crate::dwarn!("MiaoSpeed Reverse | [{}] Control link applied pool={} (requested={} seq={})", label, applied, pool, seq);
    };
    let _ = online.try_send(false);
    RevErr::Other(err)
}

struct SlotHandle {
    id: usize,
    activity: Arc<Activity>,
    retire: watch::Sender<bool>,
}

/// runEndpointSupervisor
async fn supervisor(label: String, raw: String) {
    let pool = Arc::new(Pool(Mutex::new(PoolState { desired: DEFAULT_POOL, ack_drives: true, ..Default::default() })));
    let (ack_tx, mut ack_rx) = mpsc::channel::<Ack>(8);
    let (exit_tx, mut exit_rx) = mpsc::channel::<(usize, bool)>((POOL_HARD_MAX + 2) as usize);
    let (scale_tx, mut scale_rx) = mpsc::channel::<ScaleReq>(8);
    let (up_tx, mut up_rx) = mpsc::channel::<bool>(8);
    let mut slots: Vec<SlotHandle> = Vec::new();
    let mut next_id = 0usize;
    let mut control_started = false;

    let spawn = |slots: &mut Vec<SlotHandle>, next_id: &mut usize| {
        let (rtx, rrx) = watch::channel(false);
        let act = Activity::new();
        let slot = Slot { label: label.clone(), id: *next_id, raw: raw.clone(), pool: pool.clone(), activity: act.clone(), retire: rrx.clone(), acked: ack_tx.clone() };
        slots.push(SlotHandle { id: *next_id, activity: act, retire: rtx });
        *next_id += 1;
        let exit = exit_tx.clone();
        tokio::spawn(async move {
            let slot = Arc::new(slot);
            let s2 = slot.clone();
            let err = retry_loop(&slot.label, &slot.name(), move || {
                let s = s2.clone();
                async move { run_session(&s).await }
            }, Some(slot.retire.clone()))
            .await;
            let autonomous = matches!(err, RevErr::Retired(true));
            if exit.try_send((slot.id, autonomous)).is_err() {
                crate::derror!("MiaoSpeed Reverse | [{}] {} retirement could not be reported", slot.label, slot.name());
            }
        });
    };
    let grow_to = |slots: &mut Vec<SlotHandle>, next_id: &mut usize, target: i64| {
        while (slots.len() as i64) < target {
            spawn(slots, next_id);
        }
        pool.0.lock().desired = slots.len() as i64;
    };
    let shrink_to = |slots: &mut Vec<SlotHandle>, target: i64| {
        while slots.len() as i64 > target {
            let mut best = 0;
            for i in 1..slots.len() {
                if slots[i].activity.idle_for() > slots[best].activity.idle_for() {
                    best = i;
                }
            }
            let v = slots.remove(best);
            let _ = v.retire.send(true);
        }
        pool.0.lock().desired = slots.len() as i64;
    };
    grow_to(&mut slots, &mut next_id, DEFAULT_POOL);
    loop {
        tokio::select! {
            Some(ack) = ack_rx.recv() => {
                if !control_started && ack.control {
                    control_started = true;
                    crate::dwarn!("MiaoSpeed Reverse | [{}] client declared control support, starting control link", label);
                    let (l, r, st, ut) = (label.clone(), raw.clone(), scale_tx.clone(), up_tx.clone());
                    tokio::spawn(async move {
                        let (l2, r2) = (l.clone(), r.clone());
                        retry_loop(&l, "Control", move || {
                            let (l3, r3, st3, ut3) = (l2.clone(), r2.clone(), st.clone(), ut.clone());
                            async move { run_control(&l3, &r3, &st3, &ut3).await }
                        }, None).await;
                    });
                }
                if !pool.0.lock().ack_drives {
                    continue;
                }
                let want = clamp_pool(ack.pool);
                if want > slots.len() as i64 {
                    crate::dwarn!("MiaoSpeed Reverse | [{}] pool scaled up to {} by client ack", label, want);
                    grow_to(&mut slots, &mut next_id, want);
                }
            }
            Some((id, autonomous)) = exit_rx.recv() => {
                if let Some(i) = slots.iter().position(|s| s.id == id) {
                    slots.remove(i);
                }
                {
                    let mut p = pool.0.lock();
                    if autonomous {
                        p.ack_drives = false;
                        if p.retiring > 0 {
                            p.retiring -= 1;
                        }
                    }
                    p.desired = slots.len() as i64;
                }
                crate::dwarn!("MiaoSpeed Reverse | [{}] pool is now {} (autonomous={})", label, slots.len(), autonomous);
            }
            Some(req) = scale_rx.recv() => {
                let target = clamp_pool(req.pool);
                if target > slots.len() as i64 {
                    grow_to(&mut slots, &mut next_id, target);
                } else {
                    shrink_to(&mut slots, target);
                }
                crate::dwarn!("MiaoSpeed Reverse | [{}] pool set to {} by control request (requested={} seq={})", label, slots.len(), req.pool, req.seq);
                let _ = req.reply.send(slots.len() as i64);
            }
            Some(up) = up_rx.recv() => {
                {
                    let mut p = pool.0.lock();
                    p.control_online = up;
                    if up {
                        p.ack_drives = false;
                    }
                }
                if up {
                    crate::dwarn!("MiaoSpeed Reverse | [{}] control link online, autonomous shrink suspended", label);
                } else {
                    crate::dwarn!("MiaoSpeed Reverse | [{}] control link offline, autonomous shrink resumed", label);
                }
            }
        }
    }
}

/// RunReverseConnectorWith
pub fn run_reverse_connector(endpoints: &[String]) {
    let (valid, rejected, dup) = crate::config::parse_connect_endpoints(endpoints);
    for p in &rejected {
        crate::derror!("MiaoSpeed Reverse | Skipping invalid endpoint, {}", p);
    }
    for d in &dup {
        crate::dlog!("MiaoSpeed Reverse | Skipping duplicated endpoint, url={}", d);
    }
    if valid.is_empty() {
        crate::derror!("MiaoSpeed Reverse | No usable endpoint to serve, reverse connector not started");
        return;
    }
    crate::dwarn!("MiaoSpeed Reverse | Starting reverse connector, endpoints={} pool=negotiated(default {} per endpoint)", valid.len(), DEFAULT_POOL);
    for (i, raw) in valid.iter().enumerate() {
        let label = endpoint_label(i, raw);
        crate::dwarn!("MiaoSpeed Reverse | [{}] endpoint registered, url={}", label, raw);
        tokio::spawn(supervisor(label, raw.clone()));
    }
}

#[allow(dead_code)]
fn _unused(_: io::Error, _: CloseFrame, _: CloseCode) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ack_decode() {
        let a = decode_ack(r#"{"type":"ack","PROTOCOL":"msr-v1","Heartbeat":12,"Control":true}"#).unwrap();
        assert_eq!((a.typ.as_str(), a.protocol.as_str(), a.heartbeat, a.control), ("ack", "msr-v1", 12, true));
        assert!(decode_ack(r#"{"Pool":"x"}"#).is_err());
        assert_eq!(heartbeat_of(&Ack { heartbeat: 1, ..Default::default() }).0, 10);
        assert_eq!(clamp_pool(99), 16);
        assert_eq!(endpoint_label(0, "wss://panel.example.com/reverse"), "ep0(panel.example.com)");
    }
}
