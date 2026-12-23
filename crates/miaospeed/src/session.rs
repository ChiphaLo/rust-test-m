//! service/server.go `handleWsSession` and the task polls (task.go).

use std::collections::HashSet;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::config::{build, gcfg};
use crate::macros;
use crate::matrices;
use crate::protocol::{self, EntrySlot, Progress, SlaveRequest, SlaveResponse, SlaveTask};
use crate::taskpoll::{ExitCode, TpController};
use crate::testing::TestingPollItem;

static SPEED_POLL: OnceLock<Arc<TpController>> = OnceLock::new();
static CONN_POLL: OnceLock<Arc<TpController>> = OnceLock::new();

/// service.StartTaskServer
pub fn start_task_server() {
    let c = gcfg().clone();
    let sp = TpController::new("SpeedPoll", 1, Duration::from_secs(c.pause_second), Duration::from_millis(200));
    let cp = TpController::new("ConnPoll", c.conn_task_threading, Duration::ZERO, Duration::from_millis(200));
    let _ = SPEED_POLL.set(sp.clone());
    let _ = CONN_POLL.set(cp.clone());
    tokio::spawn(sp.start());
    tokio::spawn(cp.start());
}

fn speed_poll() -> Arc<TpController> {
    SPEED_POLL.get().expect("task server").clone()
}
fn conn_poll() -> Arc<TpController> {
    CONN_POLL.get().expect("task server").clone()
}

/// Why a session ended.
#[derive(Debug)]
pub enum SessionEnd {
    /// peer close frame (code, reason)
    Close(u16, String),
    /// error text (gorilla/net error)
    Other(String),
    /// the backend terminated the session itself
    Terminated(&'static str),
}

impl SessionEnd {
    pub fn text(&self) -> String {
        match self {
            SessionEnd::Close(c, r) => close_error_text(*c, r),
            SessionEnd::Other(s) => s.clone(),
            SessionEnd::Terminated(s) => s.to_string(),
        }
    }
    pub fn is_client_close(&self) -> bool {
        matches!(self, SessionEnd::Close(1000 | 1001 | 1005, _))
    }
}

/// gorilla CloseError.Error()
pub fn close_error_text(code: u16, text: &str) -> String {
    let name = match code {
        1000 => "(normal)",
        1001 => "(going away)",
        1002 => "(protocol error)",
        1003 => "(unsupported data)",
        1005 => "(no status)",
        1006 => "(abnormal closure)",
        1007 => "(invalid payload data)",
        1008 => "(policy violation)",
        1009 => "(message too big)",
        1010 => "(mandatory extension missing)",
        1011 => "(internal server error)",
        1012 => "(service restart)",
        1013 => "(try again later)",
        1015 => "(TLS handshake error)",
        _ => "",
    };
    let mut s = format!("websocket: close {code}");
    if !name.is_empty() {
        s.push(' ');
        s.push_str(name);
    }
    if !text.is_empty() {
        s.push_str(": ");
        s.push_str(text);
    }
    s
}

/// Extra behaviour for reverse links.
#[derive(Default)]
pub struct SessionOpts {
    /// read deadline renewed by every pong
    pub read_window: Option<Duration>,
    /// ping the peer on this interval
    pub heartbeat: Option<Duration>,
    /// called on every client ping
    pub on_ping: Option<Arc<dyn Fn() + Send + Sync>>,
    /// a graceful close ("idle", 1000) request
    pub close_rx: Option<tokio::sync::oneshot::Receiver<()>>,
}

pub fn ws_config() -> tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
    let mut c = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default();
    c.max_message_size = None;
    c.max_frame_size = None;
    c
}

fn go_matrices(r: &SlaveRequest) -> String {
    match &r.options.matrices {
        None => "[]".into(),
        Some(m) => format!("[{}]", m.iter().map(|e| format!("{{{} {}}}", e.typ, e.params)).collect::<Vec<_>>().join(" ")),
    }
}

/// handleWsSession
pub async fn handle_ws_session<S>(mut ws: WebSocketStream<S>, remote: &str, mut opts: SessionOpts) -> SessionEnd
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<String>();
    let poll: Arc<Mutex<Option<Arc<TpController>>>> = Arc::new(Mutex::new(None));
    let batches: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let mut read_deadline = opts.read_window.map(|w| Instant::now() + w);
    let mut hb = opts.heartbeat.map(|d| {
        let mut i = tokio::time::interval_at((Instant::now() + d).into(), d);
        i.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        i
    });
    let mut close_rx = opts.close_rx.take();

    let end = loop {
        let msg = tokio::select! {
            m = ws.next() => m,
            Some(text) = out_rx.recv() => {
                if let Err(e) = ws.send(Message::Text(text)).await {
                    crate::dlog!("MiaoServer | write error={}", e);
                }
                continue;
            }
            _ = async { match read_deadline { Some(d) => tokio::time::sleep_until(d.into()).await, None => std::future::pending().await } } => {
                break SessionEnd::Other("i/o timeout".into());
            }
            _ = async { match hb.as_mut() { Some(i) => { i.tick().await; } None => std::future::pending::<()>().await } } => {
                if ws.send(Message::Ping(Vec::new())).await.is_err() {
                    break SessionEnd::Other("use of closed network connection".into());
                }
                continue;
            }
            _ = async { match close_rx.as_mut() { Some(r) => { let _ = r.await; } None => std::future::pending::<()>().await } } => {
                let _ = tokio::time::timeout(Duration::from_secs(1), ws.send(Message::Close(Some(CloseFrame { code: CloseCode::Normal, reason: "idle".into() })))).await;
                let e = SessionEnd::Other("use of closed network connection".into());
                crate::derror!("MiaoServer Test | Task receiving error, error={}", e.text());
                break e;
            }
        };
        let data = match msg {
            None => break SessionEnd::Other("unexpected EOF".into()),
            Some(Err(e)) => {
                let t = match &e {
                    tokio_tungstenite::tungstenite::Error::ConnectionClosed | tokio_tungstenite::tungstenite::Error::AlreadyClosed => "unexpected EOF".to_string(),
                    tokio_tungstenite::tungstenite::Error::Protocol(p) if p.to_string().contains("without closing handshake") => "unexpected EOF".to_string(),
                    tokio_tungstenite::tungstenite::Error::Io(io) if io.kind() == std::io::ErrorKind::UnexpectedEof => "unexpected EOF".to_string(),
                    other => other.to_string(),
                };
                if !t.contains("EOF") && !t.contains("reset by peer") {
                    crate::derror!("MiaoServer Test | Task receiving error, error={}", t);
                }
                break SessionEnd::Other(t);
            }
            Some(Ok(Message::Text(t))) => t.into_bytes(),
            Some(Ok(Message::Binary(b))) => b,
            Some(Ok(Message::Ping(_))) => {
                if let Some(f) = &opts.on_ping {
                    f();
                }
                let _ = ws.flush().await;
                continue;
            }
            Some(Ok(Message::Pong(_))) => {
                if let Some(w) = opts.read_window {
                    read_deadline = Some(Instant::now() + w);
                }
                continue;
            }
            Some(Ok(Message::Close(cf))) => {
                let (code, reason) = cf.map(|c| (u16::from(c.code), c.reason.to_string())).unwrap_or((1005, String::new()));
                let _ = ws.flush().await;
                let e = SessionEnd::Close(code, reason);
                crate::derror!("MiaoServer Test | Task receiving error, error={}", e.text());
                break e;
            }
            Some(Ok(Message::Frame(_))) => continue,
        };
        if data.iter().all(|b| b.is_ascii_whitespace()) {
            break SessionEnd::Other("unexpected EOF".into());
        }
        let mut sr = match protocol::parse_request(&data) {
            Ok(r) => r,
            Err(e) => {
                crate::derror!("MiaoServer Test | Task receiving error, error={}", e.0);
                break SessionEnd::Other(e.0);
            }
        };
        let cfg = gcfg().clone();
        if matches!(sr.configs.api_version, protocol::API_V0 | protocol::API_V1) && sr.random_sequence.is_empty() && sr.configs.has_v1 && sr.configs.has_v2 {
            crate::dwarn!("MiaoServer compatibility deprecation: this change will be deprecated in future versions. Please upgrade your client version.");
        }
        if !sr.configs.has_v1 || !sr.configs.has_v2 {
            // upstream dereferences the nil embedded configs and panics here
            crate::derror!("http: panic serving {}: runtime error: invalid memory address or nil pointer dereference", remote);
            break SessionEnd::Terminated("request verification failed");
        }
        let verified = protocol::sign_request(&cfg.token, build::BUILDTOKEN, &sr).map(|s| s == sr.challenge).unwrap_or(false);
        crate::dlog!(
            "MiaoServer Test | Receive Task, name={} invoker={} verify={} remote={} matrices={} payload={}",
            sr.basics.id,
            sr.basics.invoker,
            verified,
            remote,
            go_matrices(&sr),
            sr.nodes().len()
        );
        if !verified {
            let _ = ws.send(Message::Text(protocol::error_response("cannot verify the request, please check your token"))).await;
            break SessionEnd::Terminated("request verification failed");
        }
        sr.challenge.clear();
        if !cfg.in_white_list(&sr.basics.invoker) {
            let _ = ws.send(Message::Text(protocol::error_response("the bot id is not in the whitelist"))).await;
            break SessionEnd::Terminated("bot id is not in the whitelist");
        }
        let (scripts, entries) = (sr.configs.scripts().to_vec(), sr.matrices().to_vec());
        let (jobs, extras) = macros::script::js(move || matrices::find_batch_from_entry(&entries, &scripts)).await;
        let mac = matrices::extract_macros(&jobs);
        let selected = if mac.contains(&macros::MACRO_SPEED) || mac.contains(&macros::MACRO_SLEEP) {
            if cfg.no_speed_flag {
                let _ = ws.send(Message::Text(protocol::error_response("speedtest is disabled on backend"))).await;
                break SessionEnd::Terminated("speedtest is disabled on backend");
            }
            speed_poll()
        } else if mac.contains(&macros::MACRO_USPEED) && cfg.enable_upload_speed_flag {
            speed_poll()
        } else {
            conn_poll()
        };
        *poll.lock() = Some(selected.clone());
        crate::dlog!("MiaoServer Test | Receive Task, name={} poll={}", sr.basics.id, selected.name());

        let id = uuid::Uuid::new_v4().to_string();
        let sr = Arc::new(sr);
        let (tx1, tx2) = (out_tx.clone(), out_tx.clone());
        let p1 = poll.clone();
        let b2 = batches.clone();
        let sr_exit = sr.clone();
        let item = Arc::new(TestingPollItem::new(
            id.clone(),
            sr.basics.id.clone(),
            sr.clone(),
            extras,
            mac,
            Box::new(move |me, idx, result| {
                let q = p1.lock().as_ref().map(|p| p.awaiting_count()).unwrap_or(0);
                let r = SlaveResponse {
                    id: me.id.clone(),
                    version: build::VERSION.to_string(),
                    progress: Some(Progress { index: idx as i64, record: result.clone(), queuing: q }),
                    ..Default::default()
                };
                let _ = tx1.send(protocol::response_to_wire(&r));
            }),
            Box::new(move |me, _code| {
                b2.lock().remove(&me.id);
                let results = me.results.lock().clone();
                let r = SlaveResponse {
                    id: me.id.clone(),
                    version: build::VERSION.to_string(),
                    result: Some(SlaveTask { request: (*sr_exit).clone(), results }),
                    ..Default::default()
                };
                let _ = tx2.send(protocol::response_to_wire(&r));
            }),
        ));
        selected.push(item);
        if sr.configs.api_version >= protocol::API_V2 {
            let r = SlaveResponse {
                id: id.clone(),
                version: build::VERSION.to_string(),
                progress: Some(Progress { index: 0, record: EntrySlot { matrices: None, ..Default::default() }, queuing: selected.unsafe_awaiting_count() }),
                ..Default::default()
            };
            let _ = out_tx.send(protocol::response_to_wire(&r));
        }
        batches.lock().insert(id);
    };

    // flush what is already queued (results racing the end are lost upstream too)
    while let Ok(t) = out_rx.try_recv() {
        if tokio::time::timeout(Duration::from_millis(200), ws.send(Message::Text(t))).await.is_err() {
            break;
        }
    }
    let p = poll.lock().clone();
    if let Some(p) = p {
        let ids: Vec<String> = batches.lock().iter().cloned().collect();
        for id in ids {
            p.remove(&id, ExitCode::Interrupt);
        }
    }
    drop(ws);
    end
}
