//! engine/: the script VM (goja upstream, QuickJS here) with print/debug,
//! console, fetch and netcat host functions.
//!
//! A `Vm` lives on one (blocking) thread; host functions that need network
//! access block on the tokio runtime handle.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rquickjs::function::{Opt, Rest};
use rquickjs::{Context, Ctx, Function, Object, Runtime, Value};

use crate::log::{self, Level};
use crate::vendors::{ArcVendor, Network};

pub const PREDEFINED_SCRIPT: &str = include_str!("../../../resources/predefined.js");
pub const DEFAULT_GEOIP_SCRIPT: &str = include_str!("../../../resources/default_geoip.js");
pub const DEFAULT_IP_SCRIPT: &str = include_str!("../../../resources/default_ip.js");

pub struct Vm {
    _rt: Runtime,
    ctx: Context,
    interrupted: Arc<AtomicBool>,
}

/// What a callback returned, extracted while still inside the VM.
#[derive(Debug, Default, Clone)]
pub struct Ret {
    /// VMSafeStr succeeded
    pub string: Option<String>,
    /// VMSafeObj succeeded: text/color/background string members
    pub obj: Option<(Option<String>, Option<String>, Option<String>)>,
    /// `__json_stringify(ret)` when it returned a string
    pub json: Option<String>,
}

fn go_log_timestamp() -> String {
    let t = time::OffsetDateTime::now_utc().to_offset(time::UtcOffset::current_local_offset().unwrap_or(time::UtcOffset::UTC));
    format!("{:04}/{:02}/{:02} {:02}:{:02}:{:02}", t.year(), t.month() as u8, t.day(), t.hour(), t.minute(), t.second())
}

fn js_string<'js>(ctx: &Ctx<'js>, v: &Value<'js>) -> String {
    let f: Function = match ctx.globals().get("String") {
        Ok(f) => f,
        Err(_) => return String::new(),
    };
    f.call::<_, rquickjs::String>((v.clone(),)).ok().and_then(|s| s.to_string().ok()).unwrap_or_default()
}

fn safe_str(v: &Value<'_>) -> Option<String> {
    v.as_string().and_then(|s| s.to_string().ok())
}

fn safe_bool(v: &Value<'_>) -> Option<bool> {
    v.as_bool()
}

/// goja exports integral numbers as int64.
fn safe_int64(v: &Value<'_>) -> Option<i64> {
    if let Some(i) = v.as_int() {
        return Some(i as i64);
    }
    match v.as_float() {
        Some(f) if f.fract() == 0.0 && f.abs() < 9.0e18 => Some(f as i64),
        _ => None,
    }
}

/// goja ExportType() == map: plain objects (not arrays / functions).
fn safe_obj<'js>(v: &Value<'js>) -> Option<Object<'js>> {
    if v.is_object() && !v.is_array() && !v.is_function() {
        v.as_object().cloned()
    } else {
        None
    }
}

fn str_map<'js>(o: &Object<'js>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for k in o.keys::<String>().flatten() {
        if let Ok(v) = o.get::<_, Value>(k.as_str()) {
            if let Some(s) = safe_str(&v) {
                out.push((k, s));
            }
        }
    }
    out
}

fn json_escape(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

fn hr3<F>(f: F) -> F
where
    F: for<'js> Fn(Ctx<'js>, Opt<Value<'js>>, Opt<Value<'js>>) -> rquickjs::Result<Value<'js>>,
{
    f
}

fn hr2<F>(f: F) -> F
where
    F: for<'js> Fn(Ctx<'js>, Rest<Value<'js>>) -> rquickjs::Result<Value<'js>>,
{
    f
}

impl Vm {
    /// engine.VMNew
    pub fn new() -> Vm {
        Self::build(None, false, Network::Tcp)
    }

    /// engine.VMNewWithVendor
    pub fn with_vendor(p: Option<ArcVendor>, network: Network) -> Vm {
        Self::build(p, true, network)
    }

    fn build(p: Option<ArcVendor>, with_vendor: bool, network: Network) -> Vm {
        let rt = Runtime::new().expect("quickjs runtime");
        rt.set_max_stack_size(1024 * 1024);
        let interrupted = Arc::new(AtomicBool::new(false));
        let flag = interrupted.clone();
        rt.set_interrupt_handler(Some(Box::new(move || flag.load(Ordering::Relaxed))));
        let ctx = Context::full(&rt).expect("quickjs context");
        let handle = tokio::runtime::Handle::current();
        ctx.with(|ctx| {
            let g = ctx.globals();
            let _ = g.set(
                "__ms_log",
                Function::new(ctx.clone(), |lvl: i32, s: String| {
                    let l = if lvl == 1 { Level::Log } else { Level::Info };
                    log::emit(l, &s);
                }),
            );
            let _ = g.set(
                "__ms_console",
                Function::new(ctx.clone(), |s: String| {
                    eprintln!("{} {}", go_log_timestamp(), s);
                }),
            );
            let _ = ctx.eval::<(), _>(
                r#"
var print = function() { var s = "Script Print |"; for (var i = 0; i < arguments.length; i++) { s += " " + __ms_str(arguments[i]); } __ms_log(2, s); return s; };
var debug = function() { var s = "Script Debug |"; for (var i = 0; i < arguments.length; i++) { s += " " + __ms_str(arguments[i]); } __ms_log(1, s); return s; };
function __ms_str(v) { try { return String(v); } catch (e) { return ""; } }
function __ms_canon(k) {
  k = String(k);
  if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(k)) return k;
  var up = true, o = "";
  for (var i = 0; i < k.length; i++) { var c = k[i]; o += up ? c.toUpperCase() : c.toLowerCase(); up = c === "-"; }
  return o;
}
function __ms_header(m) {
  var h = {};
  h.Add = function (k, v) { k = __ms_canon(k); (m[k] = m[k] || []).push(String(v)); };
  h.Clone = function () { return __ms_header(JSON.parse(JSON.stringify(m))); };
  h.Del = function (k) { delete m[__ms_canon(k)]; };
  h.Get = function (k) { var v = m[__ms_canon(k)]; return v && v.length ? v[0] : ""; };
  h.Set = function (k, v) { m[__ms_canon(k)] = [String(v)]; };
  h.Values = function (k) { return m[__ms_canon(k)] || []; };
  h.Write = function () { return null; };
  h.WriteSubset = function () { return null; };
  return h;
}
var console = (function () {
  function fmt(args) { var o = []; for (var i = 0; i < args.length; i++) { var a = args[i]; o.push(typeof a === 'object' && a !== null ? (function(){ try { return JSON.stringify(a); } catch (e) { return String(a); } })() : __ms_str(a)); } return o.join(' '); }
  var c = {}; ['log', 'info', 'warn', 'error', 'debug', 'trace'].forEach(function (k) { c[k] = function () { __ms_console(fmt(arguments)); }; });
  return c;
})();
"#,
            );
            if with_vendor {
                match &p {
                    Some(v) => {
                        let pi = v.proxy_info();
                        let js = format!(
                            "var proxy = {{\"Name\":{},\"Address\":{},\"Type\":{}}};",
                            json_escape(&pi.name),
                            json_escape(&pi.address),
                            json_escape(&pi.typ)
                        );
                        let _ = ctx.eval::<(), _>(js);
                    }
                    None => {
                        let _ = ctx.eval::<(), _>("var proxy = null;");
                    }
                }
                let pv = p.clone();
                let h = handle.clone();
                let _ = g.set(
                    "fetch",
                    Function::new(ctx.clone(), hr3(move |ctx, url, params| {
                        fetch_impl(&ctx, &h, pv.clone(), network, url.0, params.0)
                    })),
                );
                let pv = p.clone();
                let h = handle.clone();
                let _ = g.set(
                    "netcat",
                    Function::new(ctx.clone(), hr2(move |ctx, args| {
                        netcat_impl(&ctx, &h, pv.clone(), network, args.0)
                    })),
                );
            }
        });
        Vm { _rt: rt, ctx, interrupted }
    }

    pub fn interrupt_flag(&self) -> Arc<AtomicBool> {
        self.interrupted.clone()
    }

    /// vm.RunString: errors are ignored like upstream.
    pub fn run(&self, code: &str) {
        self.ctx.with(|ctx| {
            if ctx.eval::<Value, _>(code.as_bytes().to_vec()).is_err() {
                let e = ctx.catch();
                crate::dlog!("Engine | run script error: {}", js_string(&ctx, &e));
            }
        });
    }

    fn lookup<'js>(ctx: &Ctx<'js>, name: &str) -> Option<Value<'js>> {
        if !name.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '$') || name.is_empty() {
            return None;
        }
        let code = format!("(typeof {name} === 'undefined') ? undefined : {name}");
        match ctx.eval::<Value, _>(code) {
            Ok(v) => Some(v),
            Err(_) => {
                let _ = ctx.catch();
                None
            }
        }
    }

    pub fn has_function(&self, name: &str) -> bool {
        self.ctx.with(|ctx| Self::lookup(&ctx, name).map(|v| v.is_function()).unwrap_or(false))
    }

    /// `__json_stringify(<global name>)`
    pub fn get_json(&self, name: &str) -> Option<String> {
        self.ctx.with(|ctx| {
            let v = Self::lookup(&ctx, name)?;
            stringify(&ctx, v)
        })
    }

    /// engine.ExecTaskCallback; `args` are JavaScript expressions (usually JSON).
    pub fn call(&self, name: &str, args: &[String]) -> Result<Ret, String> {
        self.ctx.with(|ctx| {
            let Some(f) = Self::lookup(&ctx, name).and_then(|v| v.into_function()) else {
                return Err("cannot extract function from vm".to_string());
            };
            let mut vals: Vec<Value> = Vec::new();
            for a in args {
                let v = match ctx.eval::<Value, _>(format!("({a})")) {
                    Ok(v) => v,
                    Err(_) => {
                        let _ = ctx.catch();
                        Value::new_undefined(ctx.clone())
                    }
                };
                vals.push(v);
            }
            let mut a = rquickjs::function::Args::new(ctx.clone(), vals.len());
            for v in vals {
                let _ = a.push_arg(v);
            }
            let r: rquickjs::Result<Value> = f.call_arg(a);
            match r {
                Ok(v) => {
                    let string = safe_str(&v);
                    let obj = safe_obj(&v).map(|o| {
                        let g = |k: &str| o.get::<_, Value>(k).ok().and_then(|x| safe_str(&x));
                        (g("text"), g("color"), g("background"))
                    });
                    let json = stringify(&ctx, v);
                    Ok(Ret { string, obj, json })
                }
                Err(_) => {
                    let e = ctx.catch();
                    let msg = if self.interrupted.load(Ordering::Relaxed) {
                        "script executing too long".to_string()
                    } else {
                        exception_text(&ctx, &e)
                    };
                    Err(msg)
                }
            }
        })
    }
}

fn exception_text<'js>(ctx: &Ctx<'js>, e: &Value<'js>) -> String {
    if let Some(o) = e.as_object() {
        let msg: Option<String> = o.get::<_, Value>("message").ok().and_then(|m| safe_str(&m));
        let name: Option<String> = o.get::<_, Value>("name").ok().and_then(|m| safe_str(&m));
        if let (Some(n), Some(m)) = (name, msg) {
            return format!("{n}: {m}");
        }
    }
    js_string(ctx, e)
}

fn stringify<'js>(ctx: &Ctx<'js>, v: Value<'js>) -> Option<String> {
    let f: Function = ctx.globals().get("__json_stringify").ok()?;
    let r: Value = f.call((v,)).ok()?;
    safe_str(&r)
}

impl Default for Vm {
    fn default() -> Self {
        Vm::new()
    }
}

/// engine.RunWithTimeout: clamps a positive timeout into [1s, 1min].
pub fn run_with_timeout<T>(vm: &Vm, timeout: Duration, f: impl FnOnce() -> T) -> T {
    let done = Arc::new(AtomicBool::new(false));
    if !timeout.is_zero() {
        let t = timeout.clamp(Duration::from_secs(1), Duration::from_secs(60));
        let flag = vm.interrupt_flag();
        let d = done.clone();
        std::thread::spawn(move || {
            let start = Instant::now();
            while start.elapsed() < t {
                if d.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20).min(t));
            }
            if !d.load(Ordering::Relaxed) {
                flag.store(true, Ordering::Relaxed);
            }
        });
    }
    let r = f();
    done.store(true, Ordering::Relaxed);
    r
}

pub fn is_not_extract_error(e: &str) -> bool {
    e == "cannot extract function from vm"
}

/// engine.ThrowExecTaskErr
pub fn throw_exec_task_err(scenario: &str, err: &Result<Ret, String>) -> bool {
    if let Err(e) = err {
        if !is_not_extract_error(e) {
            crate::derror!("Engine Error | scenario={} error={}", scenario, e);
        }
        return true;
    }
    false
}

fn fetch_impl<'js>(
    ctx: &Ctx<'js>,
    h: &tokio::runtime::Handle,
    mut p: Option<ArcVendor>,
    network: Network,
    url: Option<Value<'js>>,
    params: Option<Value<'js>>,
) -> rquickjs::Result<Value<'js>> {
    let url = url.as_ref().and_then(safe_str).unwrap_or_default();
    let mut method = "GET".to_string();
    let mut body = String::new();
    let mut sni = String::new();
    let mut use_host = false;
    let mut no_redir = false;
    let mut retry = 0i64;
    let mut timeout = 3000i64;
    let mut headers = Vec::new();
    let mut cookies = Vec::new();
    if let Some(o) = params.as_ref().and_then(safe_obj) {
        let g = |k: &str| o.get::<_, Value>(k).ok();
        if let Some(v) = g("method").as_ref().and_then(safe_str) {
            method = v;
        }
        if let Some(v) = g("sni").as_ref().and_then(safe_str) {
            sni = v;
        }
        if let Some(v) = g("body").as_ref().and_then(safe_str) {
            body = v;
        }
        if let Some(v) = g("useHost").as_ref().and_then(safe_bool) {
            use_host = v;
        }
        if let Some(v) = g("noRedir").as_ref().and_then(safe_bool) {
            no_redir = v;
        }
        if let Some(v) = g("retry").as_ref().and_then(safe_int64) {
            retry = v;
        }
        if let Some(v) = g("timeout").as_ref().and_then(safe_int64) {
            timeout = v;
        }
        if let Some(ho) = g("headers").as_ref().and_then(safe_obj) {
            headers = str_map(&ho);
        }
        if let Some(co) = g("cookies").as_ref().and_then(safe_obj) {
            cookies = str_map(&co);
        }
    }
    if use_host {
        p = None;
    }
    let opts = crate::http::ReqOpts {
        method: method.clone(),
        url: url.clone(),
        headers,
        cookies,
        body: Some(body.into_bytes()),
        no_redir,
        network,
        sni,
    };
    let (ret_body, resp, redirs) = h.block_on(async { crate::http::request_with_retry(p.as_ref(), retry, timeout, &opts).await });
    let Some(resp) = resp else { return Ok(Value::new_null(ctx.clone())) };
    let mut w = crate::json::Writer::new(crate::json::Dialect::Std);
    w.begin_object();
    w.key("status").string(&resp.status);
    w.key("statusCode").int(resp.code as i64);
    w.key("cookies").begin_array();
    for c in crate::http::parse_set_cookies(&resp.headers) {
        w.begin_object()
            .key("Name")
            .string(&c.name)
            .key("Value")
            .string(&c.value)
            .key("Quoted")
            .boolean(c.quoted)
            .key("Path")
            .string(&c.path)
            .key("Domain")
            .string(&c.domain)
            .key("Expires")
            .string("0001-01-01T00:00:00Z")
            .key("RawExpires")
            .string(&c.raw_expires)
            .key("MaxAge")
            .int(c.max_age)
            .key("Secure")
            .boolean(c.secure)
            .key("HttpOnly")
            .boolean(c.http_only)
            .key("SameSite")
            .int(c.same_site)
            .key("Partitioned")
            .boolean(c.partitioned)
            .key("Raw")
            .string(&c.raw)
            .key("Unparsed")
            .str_array(Some(&c.unparsed))
            .end_object();
    }
    w.end_array();
    w.key("headers").begin_object();
    for (k, v) in &resp.headers {
        w.key(k).str_array(Some(v));
    }
    w.end_object();
    // the http.Header is exposed through its Go methods only (goja reflection)
    w.key("method").string(&method);
    w.key("url").string(&url);
    let b = ret_body.unwrap_or_default();
    w.key("body").string(&String::from_utf8_lossy(&b));
    w.key("redirects").str_array(Some(&redirs));
    w.end_object();
    let v = ctx.json_parse(w.out.into_bytes())?;
    if let Some(o) = v.as_object() {
        let hm: Value = o.get("headers")?;
        let f: Function = ctx.globals().get("__ms_header")?;
        let wrapped: Value = f.call((hm,))?;
        o.set("headers", wrapped)?;
    }
    Ok(v)
}

fn netcat_impl<'js>(
    ctx: &Ctx<'js>,
    h: &tokio::runtime::Handle,
    mut p: Option<ArcVendor>,
    network: Network,
    args: Vec<Value<'js>>,
) -> rquickjs::Result<Value<'js>> {
    let addr = args.first().and_then(safe_str).unwrap_or_default();
    let data = args.get(1).and_then(safe_str).unwrap_or_default();
    let mut retry = 0i64;
    let mut use_host = false;
    let mut timeout = 3000i64;
    if let Some(o) = args.get(2).and_then(safe_obj) {
        let g = |k: &str| o.get::<_, Value>(k).ok();
        if let Some(v) = g("useHost").as_ref().and_then(safe_bool) {
            use_host = v;
        }
        if let Some(v) = g("timeout").as_ref().and_then(safe_int64) {
            timeout = v;
        }
        if let Some(v) = g("retry").as_ref().and_then(safe_int64) {
            retry = v;
        }
    }
    if use_host {
        p = None;
    }
    let (ret, err) = h.block_on(async { crate::http::netcat_with_retry(p.as_ref(), retry, timeout, &addr, data.as_bytes(), network).await });
    let mut w = crate::json::Writer::new(crate::json::Dialect::Std);
    w.begin_object()
        .key("data")
        .string(&String::from_utf8_lossy(&ret))
        .key("error")
        .string(&err.unwrap_or_default())
        .end_object();
    ctx.json_parse(w.out.into_bytes())
}
