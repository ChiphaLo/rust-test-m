//! service/macros/script and the script-side matrix helpers.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use super::ScriptResult;
use crate::engine::{self, Ret, Vm};
use crate::protocol::{Script, SlaveRequest};
use crate::vendors::{ArcVendor, Network};

fn script_control() -> Arc<Semaphore> {
    static S: OnceLock<Arc<Semaphore>> = OnceLock::new();
    S.get_or_init(|| {
        let c: i64 = std::env::var("MIAOKO_SCRIPT_CONCURRENCY").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
        let c = if (1..=64).contains(&c) { c } else { 32 };
        Arc::new(Semaphore::new(c as usize))
    })
    .clone()
}

/// Run blocking JS work off the async workers.
pub async fn js<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.expect("script thread")
}

fn apply_ret(s: &mut ScriptResult, ret: &Ret) {
    if let Some(t) = &ret.string {
        s.text = t.clone();
    } else if let Some((t, c, b)) = &ret.obj {
        if let Some(t) = t {
            s.text = t.clone();
        }
        if let Some(c) = c {
            s.color = c.clone();
        }
        if let Some(b) = b {
            s.background = b.clone();
        }
    }
}

/// script.ExecScript
pub fn exec_script(p: Option<ArcVendor>, script: &Script) -> ScriptResult {
    let mut s = ScriptResult::default();
    let vm = Vm::with_vendor(p, Network::Tcp);
    let start = Instant::now();
    let ret = engine::run_with_timeout(&vm, Duration::from_millis(script.timeout_millis), || {
        vm.run(&format!("{}{}", engine::PREDEFINED_SCRIPT, script.content));
        vm.call("handler", &[])
    });
    s.time_elapsed = start.elapsed().as_millis() as i64;
    if !engine::throw_exec_task_err("MediaTest", &ret) {
        if let Ok(r) = &ret {
            apply_ret(&mut s, r);
        }
    }
    s
}

/// script.FormatExtraMatriceScriptResult; `matrix` is a JS expression.
pub fn format_extra_matrice(script: &str, matrix: &str) -> ScriptResult {
    let mut s = ScriptResult::default();
    if script.is_empty() {
        return s;
    }
    let vm = Vm::new();
    vm.run(&format!("{}{}", engine::PREDEFINED_SCRIPT, script));
    let mut ret = vm.call("matrice_formatter", &[matrix.to_string()]);
    if ret.is_err() {
        ret = vm.call("matrix_extract", &[matrix.to_string()]);
    }
    if !engine::throw_exec_task_err("Extra Matrice Format", &ret) {
        if let Ok(r) = &ret {
            apply_ret(&mut s, r);
        }
    }
    s
}

/// matrices.ExecExtraMatriceExtract -> (type, params)
pub fn exec_extra_matrice_extract(script: &str) -> Option<(String, String)> {
    let vm = Vm::new();
    vm.run(&format!("{}{}", engine::PREDEFINED_SCRIPT, script));
    let json = vm.get_json("MS_MATRIX_ENTRY")?;
    if json.is_empty() {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(&json).ok()?;
    let mut name = String::new();
    let mut params = String::new();
    if let serde_json::Value::Object(m) = &v {
        for (k, val) in m {
            let sv = match val {
                serde_json::Value::String(s) => Some(s.clone()),
                serde_json::Value::Null => Some(String::new()),
                _ => None,
            };
            if k.eq_ignore_ascii_case("name") {
                match sv {
                    Some(s) => name = s,
                    None => return None,
                }
            } else if k.eq_ignore_ascii_case("params") {
                match sv {
                    Some(s) => params = s,
                    None => return None,
                }
            }
        }
    }
    if name.is_empty() {
        None
    } else {
        Some((name, params))
    }
}

pub async fn run(vendor: &ArcVendor, req: &SlaveRequest) -> HashMap<String, ScriptResult> {
    let sem = script_control();
    let mut tasks = Vec::new();
    for sc in req.configs.scripts().iter().filter(|s| s.typ == "media").cloned() {
        let sem = sem.clone();
        let v = vendor.clone();
        tasks.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await;
            let id = sc.id.clone();
            let r = js(move || exec_script(Some(v), &sc)).await;
            (id, r)
        }));
    }
    let mut store = HashMap::new();
    for t in tasks {
        if let Ok((id, r)) = t.await {
            store.insert(id, r);
        }
    }
    store
}
