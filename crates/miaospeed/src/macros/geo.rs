//! service/macros/geo: inbound / outbound IP and GeoIP detection.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde_json::Value as JV;

use super::script::js;
use super::{GeoInfo, GeoRes, MultiStacks};
use crate::engine::{self, Vm};
use crate::protocol::SlaveRequest;
use crate::vendors::{ArcVendor, Network};

struct GeoCache {
    map: Mutex<HashMap<String, (Instant, GeoInfo)>>,
}

fn geo_cache() -> &'static GeoCache {
    static C: OnceLock<GeoCache> = OnceLock::new();
    C.get_or_init(|| GeoCache { map: Mutex::new(HashMap::new()) })
}

const GEO_TTL: Duration = Duration::from_secs(6 * 3600);

impl GeoCache {
    fn get(&self, k: &str) -> Option<GeoInfo> {
        let mut m = self.map.lock();
        match m.get(k) {
            Some((t, v)) if t.elapsed() < GEO_TTL => Some(v.clone()),
            Some(_) => {
                m.remove(k);
                None
            }
            None => None,
        }
    }
    fn set(&self, k: &str, v: GeoInfo) {
        let mut m = self.map.lock();
        m.retain(|_, (t, _)| t.elapsed() < GEO_TTL);
        m.insert(k.to_string(), (Instant::now(), v));
    }
}

fn jstr(v: &JV) -> Result<String, ()> {
    match v {
        JV::String(s) => Ok(s.clone()),
        JV::Null => Ok(String::new()),
        _ => Err(()),
    }
}

fn jint(v: &JV) -> Result<i64, ()> {
    match v {
        JV::Null => Ok(0),
        JV::Number(n) => n.as_i64().ok_or(()),
        _ => Err(()),
    }
}

fn jf32(v: &JV) -> Result<f32, ()> {
    match v {
        JV::Null => Ok(0.0),
        JV::Number(n) => n.as_f64().map(|f| f as f32).ok_or(()),
        _ => Err(()),
    }
}

/// jsoniter Unmarshal into interfaces.GeoInfo (json tags, case-insensitive).
pub fn decode_geo(json: &str) -> Option<GeoInfo> {
    let v: JV = serde_json::from_str(json).ok()?;
    let mut g = GeoInfo::default();
    match &v {
        JV::Null => return Some(g),
        JV::Object(m) => {
            for (k, val) in m {
                let k = k.to_ascii_lowercase();
                let r: Result<(), ()> = (|| {
                    match k.as_str() {
                        "organization" => g.org = jstr(val)?,
                        "longitude" => g.lon = jf32(val)?,
                        "latitude" => g.lat = jf32(val)?,
                        "timezone" => g.time_zone = jstr(val)?,
                        "isp" => g.isp = jstr(val)?,
                        "asn" => g.asn = jint(val)?,
                        "asn_organization" => g.asn_org = jstr(val)?,
                        "country" => g.country = jstr(val)?,
                        "ip" => g.ip = jstr(val)?,
                        "continent_code" => g.continent_code = jstr(val)?,
                        "country_code" => g.country_code = jstr(val)?,
                        "stacktype" => g.stack_type = jstr(val)?,
                        _ => {}
                    }
                    Ok(())
                })();
                r.ok()?;
            }
        }
        _ => return None,
    }
    Some(g)
}

/// geo.ExecIpCheck
fn exec_ip_check(p: Option<ArcVendor>, script: &str, network: Network) -> crate::dns::IpStacks {
    let mut st = crate::dns::IpStacks::default();
    let vm = Vm::with_vendor(p, network);
    vm.run(&format!("{}{}{}", engine::PREDEFINED_SCRIPT, engine::DEFAULT_IP_SCRIPT, script));
    let caller = if vm.has_function("ip_resolve") { "ip_resolve" } else { "ip_resolve_default" };
    let ret = vm.call(caller, &[]);
    if engine::throw_exec_task_err("IPResolve", &ret) {
        return st;
    }
    let Ok(r) = ret else { return st };
    let Some(json) = r.json.filter(|j| !j.is_empty()) else { return st };
    if let Ok(JV::Array(items)) = serde_json::from_str::<JV>(&json) {
        for it in items {
            let ip = match it {
                JV::String(s) => s,
                JV::Null => String::new(),
                _ => break,
            };
            if ip.parse::<std::net::IpAddr>().is_ok() {
                if ip.contains(':') {
                    st.ipv6.push(ip);
                } else {
                    st.ipv4.push(ip);
                }
            }
        }
    }
    st
}

/// geo.ExecGeoCheck
fn exec_geo_check(p: Option<ArcVendor>, script: &str, ip: &str, network: Network) -> Option<GeoInfo> {
    let vm = Vm::with_vendor(p, network);
    let script = if script.is_empty() { engine::DEFAULT_GEOIP_SCRIPT } else { script };
    vm.run(&format!("{}{}", engine::PREDEFINED_SCRIPT, script));
    let ret = vm.call("handler", &[serde_json::to_string(ip).unwrap()]);
    if engine::throw_exec_task_err("GeoCheck", &ret) {
        return None;
    }
    let json = ret.ok()?.json?;
    if json.is_empty() {
        return None;
    }
    decode_geo(&json)
}

async fn remote_lookup(p: &ArcVendor, script: &str, retry: usize) -> crate::dns::IpStacks {
    let mut ret = crate::dns::IpStacks::default();
    let mut i = 0;
    while i < retry && ret.count() == 0 {
        let (pv, sc) = (p.clone(), script.to_string());
        ret = js(move || exec_ip_check(Some(pv), &sc, Network::Tcp)).await;
        i += 1;
    }
    ret
}

/// geo.RunGeoCheck
pub async fn run_geo_check(p: Option<ArcVendor>, script: &str, ip: &str, retry: usize, network: Network) -> GeoInfo {
    if let Some(r) = geo_cache().get(ip) {
        return r;
    }
    let mut ret = crate::mmdb::lookup_geo(ip);
    if ret.is_none() {
        let n = retry.clamp(1, 3);
        let mut i = 0;
        while i < n && ret.as_ref().map(|r| r.ip.is_empty()).unwrap_or(true) {
            let (pv, sc, ipc) = (p.clone(), script.to_string(), ip.to_string());
            ret = js(move || exec_geo_check(pv, &sc, &ipc, network)).await;
            i += 1;
        }
    }
    let ret = ret.unwrap_or_default();
    let proxy_name = p.as_ref().map(|v| v.proxy_info().name).unwrap_or_else(|| "NoProxy".into());
    if !ret.ip.is_empty() {
        geo_cache().set(&ret.ip, ret.clone());
        crate::dlog!("GetIP Resolver | Resolved IP={} proxy={} ASN={} ASOrg={}", ip, proxy_name, ret.asn, ret.asn_org);
    } else {
        crate::dwarn!("GeoIP Resolver | Fail to resolve IP={} proxy={}", ip, proxy_name);
    }
    ret
}

/// geo.DetectingSource with DSMDefault
pub async fn detecting_source(p: &ArcVendor, script: &str, retry: usize, servers: &[String]) -> (MultiStacks, MultiStacks) {
    let pi = p.proxy_info();
    let mut out = MultiStacks { domain: pi.name.clone(), main_stack: Some(GeoInfo::default()), ipv4_stack: Some(Vec::new()), ipv6_stack: Some(Vec::new()) };
    let outs = remote_lookup(p, script, retry).await;
    for ip in &outs.ipv6 {
        let g = run_geo_check(Some(p.clone()), script, ip, retry, Network::Tcp6).await;
        out.ipv6_stack.as_mut().unwrap().push(g.clone());
        out.main_stack = Some(g);
    }
    for ip in &outs.ipv4 {
        let g = run_geo_check(Some(p.clone()), script, ip, retry, Network::Tcp).await;
        out.ipv4_stack.as_mut().unwrap().push(g.clone());
        out.main_stack = Some(g);
    }

    let addr = pi.address.clone();
    let in_ip = if addr.matches(':').count() > 1 { addr.clone() } else { addr.split(':').next().unwrap_or("").to_string() };
    let domain = in_ip.clone();
    let (ipv4, ipv6) = if in_ip.parse::<std::net::IpAddr>().is_err() {
        let st = crate::dns::lookup_ipv46(&in_ip, retry, servers).await;
        (st.ipv4, st.ipv6)
    } else if in_ip.contains(':') {
        (Vec::new(), vec![in_ip.clone()])
    } else {
        (vec![in_ip.clone()], Vec::new())
    };
    let mut inn = MultiStacks { domain, main_stack: Some(GeoInfo::default()), ipv4_stack: Some(Vec::new()), ipv6_stack: Some(Vec::new()) };
    let out_count = out.ipv4_stack.as_ref().map_or(0, |v| v.len()) + out.ipv6_stack.as_ref().map_or(0, |v| v.len());
    let pcopy = if out_count > 0 { Some(p.clone()) } else { None };
    for ip in &ipv4 {
        let g = run_geo_check(pcopy.clone(), script, ip, retry, Network::Tcp).await;
        inn.ipv4_stack.as_mut().unwrap().push(g);
    }
    for ip in &ipv6 {
        let g = run_geo_check(pcopy.clone(), script, ip, retry, Network::Tcp).await;
        inn.ipv6_stack.as_mut().unwrap().push(g);
    }
    let v4 = inn.ipv4_stack.as_ref().unwrap();
    let v6 = inn.ipv6_stack.as_ref().unwrap();
    if !v4.is_empty() {
        inn.main_stack = Some(v4[0].clone());
    } else if !v6.is_empty() {
        inn.main_stack = Some(v6[0].clone());
    }
    (inn, out)
}

pub async fn run(vendor: &ArcVendor, req: &SlaveRequest) -> GeoRes {
    let script = req.configs.scripts().iter().find(|s| s.typ == "ip").map(|s| s.content.clone()).unwrap_or_default();
    let (inn, out) = detecting_source(vendor, &script, 3, req.configs.dns()).await;
    GeoRes { in_stacks: inn, out_stacks: out }
}
