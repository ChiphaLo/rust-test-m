//! interfaces/api_request*.go, api_response.go and utils/challenge.go.

use base64::Engine;
use serde_json::Value as JV;
use sha2::{Digest, Sha512};

use crate::json::{Dialect, Writer};

pub const API_V0: i64 = 0;
pub const API_V1: i64 = 1;
pub const API_V2: i64 = 2;
pub const API_V3: i64 = 3;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MatrixEntry {
    pub typ: String,
    pub params: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Script {
    pub id: String,
    pub typ: String,
    pub content: String,
    pub timeout_millis: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Node {
    pub name: String,
    pub payload: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Basics {
    pub id: String,
    pub slave: String,
    pub slave_name: String,
    pub invoker: String,
    pub version: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Options {
    pub filter: String,
    pub matrices: Option<Vec<MatrixEntry>>,
}

/// SlaveRequestConfigsV3 with the embedded *V2 / *V1 pointer state.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Configs {
    pub has_v1: bool,
    pub has_v2: bool,
    pub stun_url: String,
    pub download_url: String,
    pub download_duration: i64,
    pub download_threading: u64,
    pub ping_average_over: u16,
    pub ping_address: String,
    pub task_retry: u64,
    pub dns_servers: Option<Vec<String>>,
    pub task_timeout: u64,
    pub scripts: Option<Vec<Script>>,
    pub api_version: i64,
    pub upload_url: String,
    pub upload_duration: i64,
    pub upload_threading: u64,
}

impl Configs {
    pub fn scripts(&self) -> &[Script] {
        self.scripts.as_deref().unwrap_or(&[])
    }
    pub fn dns(&self) -> &[String] {
        self.dns_servers.as_deref().unwrap_or(&[])
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SlaveRequest {
    pub basics: Basics,
    pub options: Options,
    pub configs: Configs,
    pub vendor: String,
    pub nodes: Option<Vec<Node>>,
    pub random_sequence: String,
    pub challenge: String,
}

impl SlaveRequest {
    pub fn nodes(&self) -> &[Node] {
        self.nodes.as_deref().unwrap_or(&[])
    }
    pub fn matrices(&self) -> &[MatrixEntry] {
        self.options.matrices.as_deref().unwrap_or(&[])
    }
}

#[derive(Debug)]
pub struct DecodeError(pub String);

fn derr<T>(m: impl Into<String>) -> Result<T, DecodeError> {
    Err(DecodeError(m.into()))
}

/// Visit every member whose key matches `name` case-insensitively, in order.
fn each<'a>(obj: &'a JV, name: &str, mut f: impl FnMut(&'a JV) -> Result<(), DecodeError>) -> Result<(), DecodeError> {
    if let JV::Object(m) = obj {
        for (k, v) in m {
            if k.eq_ignore_ascii_case(name) {
                f(v)?;
            }
        }
    }
    Ok(())
}

fn need_obj(v: &JV, what: &str) -> Result<(), DecodeError> {
    if !v.is_null() && !v.is_object() {
        return derr(format!("{what}: expect object"));
    }
    Ok(())
}

fn as_str(v: &JV) -> Result<String, DecodeError> {
    match v {
        JV::String(s) => Ok(s.clone()),
        JV::Null => Ok(String::new()),
        _ => derr("ReadString: expects \" or n"),
    }
}

fn as_u64(v: &JV, max: u64) -> Result<u64, DecodeError> {
    match v {
        JV::Null => Ok(0),
        JV::Number(n) => match n.as_u64() {
            Some(u) if u <= max => Ok(u),
            Some(_) => derr("overflow"),
            None => derr("can not decode as uint"),
        },
        _ => derr("ReadUint64: unexpected character"),
    }
}

fn as_i64(v: &JV) -> Result<i64, DecodeError> {
    match v {
        JV::Null => Ok(0),
        JV::Number(n) => n.as_i64().ok_or_else(|| DecodeError("can not decode as int".into())),
        _ => derr("ReadInt64: unexpected character"),
    }
}

fn slice<T>(v: &JV, f: impl Fn(&JV) -> Result<T, DecodeError>) -> Result<Option<Vec<T>>, DecodeError> {
    match v {
        JV::Null => Ok(None),
        JV::Array(a) => Ok(Some(a.iter().map(f).collect::<Result<Vec<_>, _>>()?)),
        _ => derr("expect array"),
    }
}

fn dec_matrix(v: &JV) -> Result<MatrixEntry, DecodeError> {
    need_obj(v, "matrix")?;
    let mut m = MatrixEntry::default();
    each(v, "Type", |x| Ok(m.typ = as_str(x)?))?;
    each(v, "Params", |x| Ok(m.params = as_str(x)?))?;
    Ok(m)
}

fn dec_script(v: &JV) -> Result<Script, DecodeError> {
    need_obj(v, "script")?;
    let mut s = Script::default();
    each(v, "ID", |x| Ok(s.id = as_str(x)?))?;
    each(v, "Type", |x| Ok(s.typ = as_str(x)?))?;
    each(v, "Content", |x| Ok(s.content = as_str(x)?))?;
    each(v, "TimeoutMillis", |x| Ok(s.timeout_millis = as_u64(x, u64::MAX)?))?;
    Ok(s)
}

fn dec_node(v: &JV) -> Result<Node, DecodeError> {
    need_obj(v, "node")?;
    let mut n = Node::default();
    each(v, "Name", |x| Ok(n.name = as_str(x)?))?;
    each(v, "Payload", |x| Ok(n.payload = as_str(x)?))?;
    Ok(n)
}

fn dec_configs(v: &JV, c: &mut Configs) -> Result<(), DecodeError> {
    need_obj(v, "Configs")?;
    if !v.is_object() {
        return Ok(());
    }
    macro_rules! v1 {
        ($name:expr, $body:expr) => {
            each(v, $name, |x| {
                c.has_v1 = true;
                c.has_v2 = true;
                #[allow(clippy::redundant_closure_call)]
                ($body)(c, x)
            })?;
        };
    }
    v1!("STUNURL", |c: &mut Configs, x| Ok(c.stun_url = as_str(x)?));
    v1!("DownloadURL", |c: &mut Configs, x| Ok(c.download_url = as_str(x)?));
    v1!("DownloadDuration", |c: &mut Configs, x| Ok(c.download_duration = as_i64(x)?));
    v1!("DownloadThreading", |c: &mut Configs, x| Ok(c.download_threading = as_u64(x, u64::MAX)?));
    v1!("PingAverageOver", |c: &mut Configs, x| Ok(c.ping_average_over = as_u64(x, 65535)? as u16));
    v1!("PingAddress", |c: &mut Configs, x| Ok(c.ping_address = as_str(x)?));
    v1!("TaskRetry", |c: &mut Configs, x| Ok(c.task_retry = as_u64(x, u64::MAX)?));
    v1!("DNSServers", |c: &mut Configs, x| Ok(c.dns_servers = slice(x, as_str)?));
    v1!("TaskTimeout", |c: &mut Configs, x| Ok(c.task_timeout = as_u64(x, u64::MAX)?));
    v1!("Scripts", |c: &mut Configs, x| Ok(c.scripts = slice(x, dec_script)?));
    each(v, "ApiVersion", |x| {
        c.has_v2 = true;
        let n = as_i64(x)?;
        if n < i32::MIN as i64 || n > i32::MAX as i64 {
            return derr("ApiVersion overflow");
        }
        c.api_version = n;
        Ok(())
    })?;
    each(v, "UploadURL", |x| Ok(c.upload_url = as_str(x)?))?;
    each(v, "UploadDuration", |x| Ok(c.upload_duration = as_i64(x)?))?;
    each(v, "UploadThreading", |x| Ok(c.upload_threading = as_u64(x, u64::MAX)?))?;
    Ok(())
}

/// Decode one request (json-iterator semantics: case-insensitive keys, later
/// duplicates overwrite).
pub fn parse_request(text: &[u8]) -> Result<SlaveRequest, DecodeError> {
    let fixed;
    let text = match std::str::from_utf8(text) {
        Ok(t) => t,
        Err(_) => {
            fixed = crate::json::mark_invalid_utf8(text);
            fixed.as_str()
        }
    };
    let root: JV = serde_json::from_str(text).map_err(|e| DecodeError(e.to_string()))?;
    let mut r = SlaveRequest::default();
    if root.is_null() {
        return Ok(r);
    }
    need_obj(&root, "request")?;
    each(&root, "Basics", |b| {
        need_obj(b, "Basics")?;
        each(b, "ID", |x| Ok(r.basics.id = as_str(x)?))?;
        each(b, "Slave", |x| Ok(r.basics.slave = as_str(x)?))?;
        each(b, "SlaveName", |x| Ok(r.basics.slave_name = as_str(x)?))?;
        each(b, "Invoker", |x| Ok(r.basics.invoker = as_str(x)?))?;
        each(b, "Version", |x| Ok(r.basics.version = as_str(x)?))
    })?;
    each(&root, "Options", |o| {
        need_obj(o, "Options")?;
        each(o, "Filter", |x| Ok(r.options.filter = as_str(x)?))?;
        each(o, "Matrices", |x| Ok(r.options.matrices = slice(x, dec_matrix)?))
    })?;
    let mut cfg = Configs::default();
    each(&root, "Configs", |c| dec_configs(c, &mut cfg))?;
    r.configs = cfg;
    each(&root, "Vendor", |x| Ok(r.vendor = as_str(x)?))?;
    each(&root, "Nodes", |x| Ok(r.nodes = slice(x, dec_node)?))?;
    each(&root, "RandomSequence", |x| Ok(r.random_sequence = as_str(x)?))?;
    each(&root, "Challenge", |x| Ok(r.challenge = as_str(x)?))?;
    Ok(r)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    V1,
    V2,
    V3,
}

fn write_script(w: &mut Writer, s: &Script) {
    w.begin_object()
        .key("ID")
        .string(&s.id)
        .key("Type")
        .string(&s.typ)
        .key("Content")
        .string(&s.content)
        .key("TimeoutMillis")
        .uint(s.timeout_millis)
        .end_object();
}

fn write_v1_fields(w: &mut Writer, c: &Configs) {
    w.key("STUNURL").string(&c.stun_url);
    w.key("DownloadURL").string(&c.download_url);
    w.key("DownloadDuration").int(c.download_duration);
    w.key("DownloadThreading").uint(c.download_threading);
    w.key("PingAverageOver").uint(c.ping_average_over as u64);
    w.key("PingAddress").string(&c.ping_address);
    w.key("TaskRetry").uint(c.task_retry);
    w.key("DNSServers").str_array(c.dns_servers.as_deref());
    w.key("TaskTimeout").uint(c.task_timeout);
    w.key("Scripts");
    match &c.scripts {
        None => {
            w.null();
        }
        Some(list) => {
            w.begin_array();
            for s in list {
                write_script(w, s);
            }
            w.end_array();
        }
    }
}

fn write_configs(w: &mut Writer, c: &Configs, shape: Shape) {
    w.begin_object();
    if shape == Shape::V1 || c.has_v1 {
        write_v1_fields(w, c);
    }
    if shape != Shape::V1 {
        if shape == Shape::V2 || c.has_v2 {
            w.key("ApiVersion").int(c.api_version);
        }
        if shape == Shape::V3 {
            w.key("UploadURL").string(&c.upload_url);
            w.key("UploadDuration").int(c.upload_duration);
            w.key("UploadThreading").uint(c.upload_threading);
        }
    }
    w.end_object();
}

pub fn write_request(w: &mut Writer, r: &SlaveRequest, shape: Shape) {
    w.begin_object();
    w.key("Basics")
        .begin_object()
        .key("ID")
        .string(&r.basics.id)
        .key("Slave")
        .string(&r.basics.slave)
        .key("SlaveName")
        .string(&r.basics.slave_name)
        .key("Invoker")
        .string(&r.basics.invoker)
        .key("Version")
        .string(&r.basics.version)
        .end_object();
    w.key("Options").begin_object().key("Filter").string(&r.options.filter).key("Matrices");
    match &r.options.matrices {
        None => {
            w.null();
        }
        Some(m) => {
            w.begin_array();
            for e in m {
                w.begin_object().key("Type").string(&e.typ).key("Params").string(&e.params).end_object();
            }
            w.end_array();
        }
    }
    w.end_object();
    w.key("Configs");
    write_configs(w, &r.configs, shape);
    w.key("Vendor").string(&r.vendor);
    w.key("Nodes");
    match &r.nodes {
        None => {
            w.null();
        }
        Some(n) => {
            w.begin_array();
            for x in n {
                w.begin_object().key("Name").string(&x.name).key("Payload").string(&x.payload).end_object();
            }
            w.end_array();
        }
    }
    w.key("RandomSequence").string(&r.random_sequence);
    w.key("Challenge").string(&r.challenge);
    w.end_object();
}

/// The exact bytes json-iterator produces for the signed copy, or None when
/// the Go code would panic (nil embedded configs) or the version is unknown.
pub fn signing_payload(req: &SlaveRequest) -> Option<String> {
    if !req.configs.has_v1 || !req.configs.has_v2 {
        return None;
    }
    let mut c = req.clone();
    c.vendor.clear(); // Clone() never copies Vendor
    c.challenge.clear();
    let shape = match req.configs.api_version {
        API_V0 | API_V1 => {
            if c.random_sequence.is_empty() {
                c.configs.scripts = Some(Vec::new());
                c.nodes = Some(Vec::new());
            }
            Shape::V1
        }
        API_V2 => Shape::V2,
        API_V3 => Shape::V3,
        _ => return None,
    };
    let mut w = Writer::new(Dialect::Iter);
    write_request(&mut w, &c, shape);
    Some(w.out.trim().to_string())
}

/// utils/challenge.go `hashMiaoSpeed`.
pub fn hash_miaospeed(token: &str, build_token: &str, request: &str) -> String {
    let mut tokens: Vec<&str> = vec![token];
    tokens.extend(build_token.trim().split('|'));
    let mut h = Sha512::new();
    h.update(request.as_bytes());
    for t in tokens {
        let t = if t.is_empty() { "SOME_TOKEN" } else { t };
        let sum = h.clone().finalize();
        h.update(t.as_bytes());
        h.update(sum);
    }
    base64::engine::general_purpose::URL_SAFE.encode(h.finalize())
}

pub fn sign_request(token: &str, build_token: &str, req: &SlaveRequest) -> Option<String> {
    signing_payload(req).map(|p| hash_miaospeed(token, build_token, &p))
}

// ---------------------------------------------------------------- responses

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProxyInfo {
    pub name: String,
    pub address: String,
    pub typ: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MatrixResponse {
    pub typ: String,
    pub payload: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct EntrySlot {
    pub grouping: String,
    pub proxy: ProxyInfo,
    pub invoke_duration: i64,
    pub matrices: Option<Vec<MatrixResponse>>,
}

#[derive(Clone, Debug, Default)]
pub struct SlaveTask {
    pub request: SlaveRequest,
    pub results: Vec<EntrySlot>,
}

#[derive(Clone, Debug, Default)]
pub struct Progress {
    pub index: i64,
    pub record: EntrySlot,
    pub queuing: i64,
}

#[derive(Clone, Debug, Default)]
pub struct SlaveResponse {
    pub id: String,
    pub version: String,
    pub error: String,
    pub result: Option<SlaveTask>,
    pub progress: Option<Progress>,
}

fn write_slot(w: &mut Writer, s: &EntrySlot) {
    w.begin_object().key("Grouping").string(&s.grouping);
    w.key("ProxyInfo")
        .begin_object()
        .key("Name")
        .string(&s.proxy.name)
        .key("Address")
        .string(&s.proxy.address)
        .key("Type")
        .string(&s.proxy.typ)
        .end_object();
    w.key("InvokeDuration").int(s.invoke_duration);
    w.key("Matrices");
    match &s.matrices {
        None => {
            w.null();
        }
        Some(m) => {
            w.begin_array();
            for x in m {
                w.begin_object().key("Type").string(&x.typ).key("Payload").string(&x.payload).end_object();
            }
            w.end_array();
        }
    }
    w.end_object();
}

/// gorilla `WriteJSON` text: encoding/json + trailing newline.
pub fn response_to_wire(r: &SlaveResponse) -> String {
    let mut w = Writer::new(Dialect::Std);
    w.begin_object();
    w.key("ID").string(&r.id);
    w.key("MiaoSpeedVersion").string(&r.version);
    w.key("Error").string(&r.error);
    w.key("Result");
    match &r.result {
        None => {
            w.null();
        }
        Some(t) => {
            w.begin_object().key("Request");
            write_request(&mut w, &t.request, Shape::V3);
            w.key("Results").begin_array();
            for s in &t.results {
                write_slot(&mut w, s);
            }
            w.end_array().end_object();
        }
    }
    w.key("Progress");
    match &r.progress {
        None => {
            w.null();
        }
        Some(p) => {
            w.begin_object().key("Index").int(p.index).key("Record");
            write_slot(&mut w, &p.record);
            w.key("Queuing").int(p.queuing).end_object();
        }
    }
    w.end_object();
    let mut s = w.out;
    s.push('\n');
    s
}

pub fn error_response(msg: &str) -> String {
    response_to_wire(&SlaveResponse { error: msg.to_string(), ..Default::default() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_vectors() {
        let data = include_str!("../tests/data/sign_vectors.json");
        let cases: JV = serde_json::from_str(data).unwrap();
        let mut n = 0;
        for c in cases.as_array().unwrap() {
            let req = c["Request"].as_str().unwrap();
            let raw = match c.get("RequestB64").and_then(|x| x.as_str()) {
                Some(b) if !b.is_empty() => base64::engine::general_purpose::STANDARD.decode(b).unwrap(),
                _ => req.as_bytes().to_vec(),
            };
            let r = parse_request(&raw).unwrap();
            let tok = c["Token"].as_str().unwrap();
            let bt = c["BuildToken"].as_str().unwrap();
            if let Some(p) = c.get("Payload").and_then(|p| p.as_str()) {
                assert_eq!(signing_payload(&r).unwrap(), p, "payload mismatch for {req}");
            }
            if let Some(s) = c.get("Signature").and_then(|p| p.as_str()) {
                assert_eq!(sign_request(tok, bt, &r).unwrap(), s);
            }
            n += 1;
        }
        assert!(n > 0);
    }
}
