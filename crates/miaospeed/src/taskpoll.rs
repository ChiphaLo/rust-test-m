//! service/taskpoll: weighted task poll with a concurrency budget.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rand::Rng;
use tokio::sync::Notify;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitCode {
    Success = 0,
    Error = 1,
    Interrupt = 2,
}

pub type BoxFut = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

pub trait PollItem: Send + Sync + 'static {
    fn id(&self) -> String;
    fn task_name(&self) -> String;
    fn weight(&self) -> u32;
    fn count(&self) -> usize;
    fn yield_at(self: Arc<Self>, idx: usize, tpc: Arc<TpController>) -> BoxFut;
    fn on_exit(&self, code: ExitCode);
}

struct Wrapper {
    item: Arc<dyn PollItem>,
    counter: AtomicI64,
    exited: AtomicBool,
}

impl Wrapper {
    fn on_exit(&self, code: ExitCode) {
        if !self.exited.swap(true, Ordering::SeqCst) {
            self.item.on_exit(code);
        }
    }
}

struct Inner {
    polls: Vec<Arc<Wrapper>>,
    running: HashMap<String, i64>,
}

pub struct TpController {
    name: String,
    concurrency: u32,
    interval: Duration,
    empty_wait: Duration,
    inner: Mutex<Inner>,
    current: AtomicU32,
    wake: Notify,
}

impl TpController {
    pub fn new(name: &str, concurrency: u64, interval: Duration, empty_wait: Duration) -> Arc<TpController> {
        let c = if (1..=64).contains(&concurrency) { concurrency as u32 } else { 16 };
        Arc::new(TpController {
            name: name.into(),
            concurrency: c,
            interval,
            empty_wait,
            inner: Mutex::new(Inner { polls: Vec::new(), running: HashMap::new() }),
            current: AtomicU32::new(0),
            wake: Notify::new(),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    fn populate(&self) -> Option<(usize, Arc<Wrapper>)> {
        let mut g = self.inner.lock();
        if self.current.load(Ordering::SeqCst) >= self.concurrency {
            return None;
        }
        let total: u64 = g.polls.iter().map(|w| w.item.weight() as u64).sum();
        let mut factor: i64 = if total > 0 { rand::thread_rng().gen_range(0..total) as i64 } else { 0 };
        let mut pick = None;
        for w in g.polls.iter() {
            factor -= w.item.weight() as i64;
            if factor < 0 {
                pick = Some(w.clone());
                break;
            }
        }
        let w = pick?;
        let counter = w.counter.fetch_add(1, Ordering::SeqCst);
        if counter + 1 >= w.item.count() as i64 {
            Self::remove_unsafe(&mut g, &w.item.id(), ExitCode::Success);
        }
        self.current.fetch_add(1, Ordering::SeqCst);
        *g.running.entry(w.item.id()).or_insert(0) += 1;
        Some((counter as usize, w))
    }

    fn release(&self, w: &Arc<Wrapper>) {
        let exit = {
            let mut g = self.inner.lock();
            let id = w.item.id();
            *g.running.entry(id.clone()).or_insert(0) -= 1;
            let in_wait = g.polls.iter().any(|x| x.item.id() == id);
            let mut exit = false;
            if !in_wait && g.running.get(&id).copied().unwrap_or(0) == 0 {
                g.running.remove(&id);
                exit = true;
            }
            if self.current.load(Ordering::SeqCst) > 0 {
                self.current.fetch_sub(1, Ordering::SeqCst);
            }
            exit
        };
        if exit {
            w.on_exit(ExitCode::Success);
        }
        self.wake.notify_one();
    }

    pub fn awaiting_count(&self) -> i64 {
        let g = self.inner.lock();
        g.polls.iter().map(|w| w.item.count() as i64 - w.counter.load(Ordering::SeqCst)).sum()
    }

    pub fn unsafe_awaiting_count(&self) -> i64 {
        self.awaiting_count()
    }

    pub async fn start(self: Arc<Self>) {
        let wait = if self.empty_wait.is_zero() { Duration::from_millis(200) } else { self.empty_wait };
        loop {
            if let Some((idx, w)) = self.populate() {
                crate::dlog!("Task Poll | Task Populate, poll={} type={} id={} index={}", self.name, w.item.task_name(), w.item.id(), idx);
                let me = self.clone();
                tokio::spawn(async move {
                    let fut = w.item.clone().yield_at(idx, me.clone());
                    let h = tokio::spawn(fut);
                    if let Err(e) = h.await {
                        if e.is_panic() {
                            crate::derror!("Task population err: {:?}", e);
                        }
                    }
                    me.release(&w);
                });
                if !self.interval.is_zero() {
                    tokio::time::sleep(self.interval).await;
                }
                continue;
            }
            let _ = tokio::time::timeout(wait, self.wake.notified()).await;
        }
    }

    pub fn push(&self, item: Arc<dyn PollItem>) {
        let mut g = self.inner.lock();
        g.polls.push(Arc::new(Wrapper { item, counter: AtomicI64::new(0), exited: AtomicBool::new(false) }));
        drop(g);
        self.wake.notify_one();
    }

    fn remove_unsafe(g: &mut Inner, id: &str, code: ExitCode) -> Option<Arc<Wrapper>> {
        let pos = g.polls.iter().position(|w| w.item.id() == id)?;
        let w = g.polls.remove(pos);
        if code != ExitCode::Success {
            crate::dwarn!("Task Poll | Task interrupted, id={} reason={}", id, code as u32);
            return Some(w);
        }
        None
    }

    pub fn remove(&self, id: &str, code: ExitCode) {
        let w = {
            let mut g = self.inner.lock();
            Self::remove_unsafe(&mut g, id, code)
        };
        if let Some(w) = w {
            w.on_exit(code);
        }
        self.wake.notify_one();
    }
}
