//! service/macros/speed: download / chunked upload throughput.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;

use super::SpeedRes;
use crate::config::gcfg;
use crate::http::{self, ReqOpts};
use crate::protocol::{Configs, API_V3};
use crate::vendors::{ArcVendor, Status};

pub const LARGE_FILE_STATIC_GOOGLE: &str = "https://dl.google.com/android/studio/maven-google-com/stable/offline-gmaven-stable.zip";
pub const LARGE_FILE_DYN_INTL: &str = "DYNAMIC:INTL";
pub const LARGE_FILE_DYN_FAST: &str = "DYNAMIC:FAST";
pub const UPLOAD_URL_DEFAULT: &str = "https://speed.cloudflare.com/__up";
pub const UPLOAD_URL_DYN: &str = "DYNAMIC:INTL";

fn go_str_slice(v: &[String]) -> String {
    format!("[{}]", v.join(" "))
}

/// juju/ratelimit bucket: starts full, refills at `rate` bytes/s.
struct Bucket {
    rate: f64,
    cap: f64,
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(rate: f64, cap: i64) -> Bucket {
        Bucket { rate, cap: cap as f64, tokens: cap as f64, last: Instant::now() }
    }
    fn wait_time(&mut self, n: usize) -> Duration {
        let now = Instant::now();
        let dt = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * self.rate).min(self.cap);
        self.tokens -= n as f64;
        if self.tokens >= 0.0 || self.rate <= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-self.tokens / self.rate)
        }
    }
}

pub async fn refetch_download_files(proxy: &ArcVendor, file: &str) -> Vec<String> {
    let default = vec![LARGE_FILE_STATIC_GOOGLE.to_string()];
    if proxy.status() == Status::NotReady {
        return default;
    }
    match file {
        LARGE_FILE_DYN_INTL => default,
        LARGE_FILE_DYN_FAST => {
            let opts = ReqOpts {
                url: "https://api.fast.com/netflix/speedtest/v2?https=false&token=YXNkZmFzZGxmbnNkYWZoYXNkZmhrYWxm&urlCount=5".into(),
                no_redir: true,
                ..Default::default()
            };
            let (body, _, _) = http::request_with_retry(Some(proxy), 3, 1000, &opts).await;
            let url = body
                .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                .and_then(|v| v.get("targets").and_then(|t| t.get(0)).and_then(|t| t.get("url")).cloned())
                .map(|u| match u {
                    serde_json::Value::String(s) => s,
                    serde_json::Value::Null => String::new(),
                    other => other.to_string(),
                })
                .unwrap_or_default();
            if url.is_empty() {
                default
            } else {
                vec![url]
            }
        }
        _ => vec![file.to_string()],
    }
}

pub fn refetch_upload_url(proxy: &ArcVendor, url: &str) -> String {
    if proxy.status() == Status::NotReady {
        return UPLOAD_URL_DEFAULT.into();
    }
    if url == UPLOAD_URL_DYN {
        return UPLOAD_URL_DEFAULT.into();
    }
    url.to_string()
}

struct Thread {
    counter: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    handle: tokio::task::JoinHandle<()>,
}

impl Thread {
    fn take(&self) -> u64 {
        self.counter.swap(0, Ordering::Relaxed)
    }
    fn stop(&self) {
        self.cancel.store(true, Ordering::Relaxed);
        self.handle.abort();
    }
}

async fn single_thread(files: Arc<Vec<String>>, proxy: ArcVendor, secs: i64, rate_limit: i64) -> Thread {
    let counter = Arc::new(AtomicU64::new(0));
    let cancel = Arc::new(AtomicBool::new(false));
    let deadline = Instant::now() + Duration::from_secs((secs + 1).max(0) as u64);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let (c2, k2) = (counter.clone(), cancel.clone());
    let handle = tokio::spawn(async move {
        let mut ready = Some(ready_tx);
        for i in 0..100usize {
            if k2.load(Ordering::Relaxed) || Instant::now() >= deadline || files.is_empty() {
                return;
            }
            let file = &files[i % files.len()];
            let sni = if file.contains("dl.google.com") { "www.google.com" } else { "" };
            let opts = ReqOpts { url: file.clone(), sni: sni.into(), ..Default::default() };
            let r = tokio::time::timeout_at(deadline.into(), http::request_unsafe(Some(&proxy), &opts)).await;
            if let Some(t) = ready.take() {
                let _ = t.send(());
            }
            let Ok(Ok((resp, _))) = r else { continue };
            let mut body = resp.body;
            let mut bucket = if rate_limit >= 1024 { Some(Bucket::new(rate_limit as f64 * 0.95, rate_limit)) } else { None };
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                let n = match tokio::time::timeout_at(deadline.into(), body.read(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => n,
                    _ => break,
                };
                if let Some(b) = bucket.as_mut() {
                    let w = b.wait_time(n);
                    if !w.is_zero() {
                        if Instant::now() + w > deadline {
                            tokio::time::sleep_until(deadline.into()).await;
                            break;
                        }
                        tokio::time::sleep(w).await;
                    }
                }
                c2.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    });
    let _ = ready_rx.await;
    Thread { counter, cancel, handle }
}

/// speed.Once
pub async fn once(proxy: &ArcVendor, cfg: &Configs) -> SpeedRes {
    let dur = cfg.download_duration.max(0);
    let mut res = SpeedRes { speeds: Some(vec![0; dur as usize]), ..Default::default() };
    let files = refetch_download_files(proxy, &cfg.download_url).await;
    crate::dlog!("Speed Prefetch | Using files arr={}", go_str_slice(&files));
    let files = Arc::new(files);
    let th = cfg.download_threading as usize;
    let limit = gcfg().speed_limit as i64;
    let mut starts = Vec::new();
    for _ in 0..th {
        let rl = limit / th as i64;
        starts.push(tokio::spawn(single_thread(files.clone(), proxy.clone(), dur, rl)));
    }
    let mut threads = Vec::new();
    for s in starts {
        if let Ok(t) = s.await {
            threads.push(t);
        }
    }
    for t in &threads {
        t.take();
    }
    let speeds = res.speeds.as_mut().unwrap();
    for t in 0..dur as usize {
        tokio::time::sleep(Duration::from_millis(990)).await;
        let mut sum = 0u64;
        for (i, th) in threads.iter().enumerate() {
            let n = th.take();
            crate::dlog!("Task Thread | time={} thread={} speed={}", t + 1, i + 1, n);
            sum += n;
        }
        speeds[t] = sum;
        res.total_size += sum;
        res.max_speed = res.max_speed.max(sum);
    }
    if dur > 0 {
        res.avg_speed = res.total_size / dur as u64;
    }
    for t in &threads {
        t.stop();
    }
    res
}

async fn single_upload_thread(url: String, proxy: ArcVendor, secs: i64) -> Thread {
    let counter = Arc::new(AtomicU64::new(0));
    let cancel = Arc::new(AtomicBool::new(false));
    let deadline = Instant::now() + Duration::from_secs((secs + 3).max(0) as u64);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let (c2, k2) = (counter.clone(), cancel.clone());
    let handle = tokio::spawn(async move {
        let mut ready = Some(ready_tx);
        let pattern = vec![b'0'; 64 * 1024 * 2];
        for _ in 0..100 {
            if k2.load(Ordering::Relaxed) || Instant::now() >= deadline {
                return;
            }
            let req_deadline = (Instant::now() + Duration::from_secs((secs / 2).max(0) as u64)).min(deadline);
            let r = http::upload_chunked(&proxy, &url, &c2, &pattern, req_deadline, &k2).await;
            if let Some(t) = ready.take() {
                let _ = t.send(());
            }
            if let Err(e) = r {
                let m = e.to_string();
                if !m.contains("context deadline exceeded") && !m.contains("EOF") {
                    crate::derror!("Upload Chunked Task | Request error: Post {:?}: {}", url, m);
                }
            }
            if k2.load(Ordering::Relaxed) || Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50).min(deadline.saturating_duration_since(Instant::now()))).await;
        }
    });
    let _ = ready_rx.await;
    Thread { counter, cancel, handle }
}

/// speed.UploadOnceChunked
pub async fn upload_once_chunked(proxy: &ArcVendor, cfg: &Configs) -> SpeedRes {
    let dur = cfg.upload_duration.max(0);
    let mut res = SpeedRes { speeds: Some(vec![0; dur as usize]), ..Default::default() };
    if !gcfg().enable_upload_speed_flag || cfg.api_version < API_V3 {
        return res;
    }
    let url = refetch_upload_url(proxy, &cfg.upload_url);
    crate::dlog!("Upload Speed (chunked) | Using upload URL={}", url);
    let th = cfg.upload_threading as usize;
    let mut starts = Vec::new();
    for _ in 0..th {
        starts.push(tokio::spawn(single_upload_thread(url.clone(), proxy.clone(), dur)));
    }
    let mut threads = Vec::new();
    for s in starts {
        if let Ok(t) = s.await {
            threads.push(t);
        }
    }
    for t in &threads {
        t.take();
    }
    let speeds = res.speeds.as_mut().unwrap();
    for t in 0..dur as usize {
        tokio::time::sleep(Duration::from_millis(990)).await;
        let mut sum = 0u64;
        for (i, th) in threads.iter().enumerate() {
            let n = th.take();
            crate::dlog!("Upload Chunked Task | time={} thread={} speed={}", t + 1, i + 1, n);
            sum += n;
        }
        speeds[t] = sum;
        res.total_size += sum;
        res.max_speed = res.max_speed.max(sum);
    }
    if dur > 0 {
        res.avg_speed = res.total_size / dur as u64;
    }
    for t in &threads {
        t.stop();
    }
    res
}
