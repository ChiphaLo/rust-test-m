//! service/testingpollitem.go: one task of N nodes.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use parking_lot::Mutex;

use crate::macros::{self, Macro};
use crate::matrices;
use crate::protocol::{EntrySlot, MatrixEntry, MatrixResponse, ProxyInfo, SlaveRequest};
use crate::taskpoll::{BoxFut, ExitCode, PollItem, TpController};

pub type OnProcess = Box<dyn Fn(&TestingPollItem, usize, &EntrySlot) + Send + Sync>;
pub type OnExit = Box<dyn Fn(&TestingPollItem, ExitCode) + Send + Sync>;

pub struct TestingPollItem {
    pub id: String,
    pub name: String,
    pub request: Arc<SlaveRequest>,
    pub matrices: Vec<MatrixEntry>,
    pub extras: HashMap<String, MatrixEntry>,
    pub macros: Vec<&'static str>,
    pub results: Mutex<Vec<EntrySlot>>,
    pub on_process: OnProcess,
    pub on_exit: OnExit,
    process_lock: Mutex<()>,
}

impl TestingPollItem {
    pub fn new(
        id: String,
        name: String,
        request: Arc<SlaveRequest>,
        extras: HashMap<String, MatrixEntry>,
        macros: Vec<&'static str>,
        on_process: OnProcess,
        on_exit: OnExit,
    ) -> TestingPollItem {
        let matrices = request.matrices().to_vec();
        TestingPollItem { id, name, request, matrices, extras, macros, results: Mutex::new(Vec::new()), on_process, on_exit, process_lock: Mutex::new(()) }
    }

    async fn compute(self: Arc<Self>, idx: usize) -> EntrySlot {
        let req = self.request.clone();
        let node = &req.nodes()[idx];
        let vendor = crate::vendors::build(&req.vendor, &node.name, &node.payload, req.configs.dns()).await;
        let mut result = EntrySlot { grouping: String::new(), proxy: vendor.proxy_info(), invoke_duration: -1, matrices: Some(Vec::new()) };
        let start = Instant::now();
        let (pre, post): (Vec<&'static str>, Vec<&'static str>) =
            if req.configs.download_threading > 8 || req.configs.upload_threading > 8 { self.macros.iter().partition(|m| **m == macros::MACRO_PING) } else { (Vec::new(), self.macros.clone()) };
        let mut map: HashMap<&'static str, Macro> = HashMap::new();
        for list in [pre, post] {
            let mut hs = Vec::new();
            for m in list {
                let (v, r) = (vendor.clone(), req.clone());
                hs.push((m, tokio::spawn(async move { macros::run(m, &v, &r).await })));
            }
            for (m, h) in hs {
                if let Ok(r) = h.await {
                    map.insert(m, r);
                }
            }
        }
        result.invoke_duration = start.elapsed().as_millis() as i64;

        let mut out = Vec::with_capacity(self.matrices.len());
        for me in &self.matrices {
            let t = matrices::find(&me.typ);
            if t == "TEST_SCRIPT" {
                if let Some(entry) = self.extras.get(&me.params) {
                    let job = matrices::macro_job(&entry.typ);
                    let ex = matrices::extract(&entry.typ, &entry.params, map.get(job));
                    let script = req.configs.scripts().iter().find(|s| s.id == me.params).map(|s| s.content.clone());
                    let sr = match script {
                        Some(content) => {
                            let js = ex.js.clone();
                            macros::script::js(move || macros::script::format_extra_matrice(&content, &js)).await
                        }
                        None => Default::default(),
                    };
                    out.push(MatrixResponse { typ: "TEST_SCRIPT".into(), payload: matrices::script_test_payload(&me.params, &sr) });
                    continue;
                }
            }
            let ex = matrices::extract(&me.typ, &me.params, map.get(matrices::macro_job(&me.typ)));
            out.push(MatrixResponse { typ: ex.typ.to_string(), payload: ex.payload });
        }
        result.matrices = Some(out);
        result
    }
}

impl PollItem for TestingPollItem {
    fn id(&self) -> String {
        self.id.clone()
    }
    fn task_name(&self) -> String {
        self.name.clone()
    }
    fn weight(&self) -> u32 {
        1
    }
    fn count(&self) -> usize {
        self.request.nodes().len()
    }
    fn yield_at(self: Arc<Self>, idx: usize, tpc: Arc<TpController>) -> BoxFut {
        Box::pin(async move {
            let mut result = EntrySlot { grouping: String::new(), proxy: ProxyInfo::default(), invoke_duration: -1, matrices: Some(Vec::new()) };
            let n = self.request.nodes().len();
            if idx >= n {
                crate::dwarn!("Task yield skipped due to invalid index, poll={} task={} idx={} nodes={}", tpc.name(), self.name, idx, n);
            } else {
                let me = self.clone();
                match tokio::spawn(me.compute(idx)).await {
                    Ok(r) => result = r,
                    Err(e) => crate::derror!("Task yield error: {:?}", e),
                }
            }
            self.results.lock().push(result.clone());
            let _g = self.process_lock.lock();
            (self.on_process)(&self, idx, &result);
        })
    }
    fn on_exit(&self, code: ExitCode) {
        (self.on_exit)(self, code);
    }
}
