//! service/matrices: attributes extracted from macro results.

use std::collections::HashMap;

use crate::json::{Dialect, Writer};
use crate::macros::{self, GeoInfo, Macro, MultiStacks, PingRes, ScriptResult, SpeedRes};
use crate::protocol::{MatrixEntry, Script};

/// matrices.Find(t).Type(): registered types, everything else is INVALID.
pub fn find(t: &str) -> &'static str {
    const ALL: &[&str] = &[
        "TEST_PING_CONN",
        "TEST_PING_RTT",
        "UDP_TYPE",
        "SPEED_AVERAGE",
        "SPEED_MAX",
        "SPEED_PER_SECOND",
        "GEOIP_INBOUND",
        "GEOIP_OUTBOUND",
        "TEST_SCRIPT",
        "TEST_PING_MAX_RTT",
        "TEST_PING_SD_RTT",
        "TEST_PING_SD_CONN",
        "TEST_HTTP_CODE",
        "TEST_PING_TOTAL_RTT",
        "TEST_PING_TOTAL_CONN",
        "DEBUG_SLEEP",
        "TEST_PING_PACKET_LOSS",
        "USPEED_PER_SECOND",
        "USPEED_AVERAGE",
        "USPEED_MAX",
        "TEST_HIJACK_DETECTION",
    ];
    ALL.iter().find(|x| **x == t).copied().unwrap_or("INVALID")
}

pub fn macro_job(t: &str) -> &'static str {
    match find(t) {
        "SPEED_AVERAGE" | "SPEED_MAX" | "SPEED_PER_SECOND" => macros::MACRO_SPEED,
        "USPEED_AVERAGE" | "USPEED_MAX" | "USPEED_PER_SECOND" => macros::MACRO_USPEED,
        "UDP_TYPE" => macros::MACRO_UDP,
        "GEOIP_INBOUND" | "GEOIP_OUTBOUND" => macros::MACRO_GEO,
        "TEST_SCRIPT" => macros::MACRO_SCRIPT,
        "TEST_PING_CONN" | "TEST_PING_RTT" | "TEST_PING_MAX_RTT" | "TEST_PING_SD_RTT" | "TEST_PING_SD_CONN" | "TEST_HTTP_CODE" | "TEST_PING_TOTAL_RTT"
        | "TEST_PING_TOTAL_CONN" | "TEST_PING_PACKET_LOSS" => macros::MACRO_PING,
        "DEBUG_SLEEP" => macros::MACRO_SLEEP,
        "TEST_HIJACK_DETECTION" => macros::MACRO_HIJACK,
        _ => macros::MACRO_INVALID,
    }
}

/// One extracted matrix: its JSON (jsoniter) and the object goja would show a script.
pub struct Extracted {
    pub typ: &'static str,
    pub payload: String,
    pub js: String,
}

/// matrices.FindBatchFromEntry: macro types per entry plus script extras.
pub fn find_batch_from_entry(entries: &[MatrixEntry], scripts: &[Script]) -> (Vec<&'static str>, HashMap<String, MatrixEntry>) {
    let mut extras = HashMap::new();
    let mut jobs = Vec::new();
    for m in entries {
        if m.typ == "TEST_SCRIPT" {
            if let Some(s) = scripts.iter().find(|s| s.id == m.params) {
                if let Some((name, params)) = crate::macros::script::exec_extra_matrice_extract(&s.content) {
                    jobs.push(macro_job(&name));
                    extras.insert(m.params.clone(), MatrixEntry { typ: name, params });
                } else {
                    jobs.push(macro_job(&m.typ));
                }
            } else {
                jobs.push(macros::MACRO_INVALID);
            }
            continue;
        }
        jobs.push(macro_job(&m.typ));
    }
    (jobs, extras)
}

/// ExtractMacrosFromMatrices: set (Go map order is random; keep first-seen order).
pub fn extract_macros(jobs: &[&'static str]) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for j in jobs {
        if !out.contains(j) {
            out.push(j);
        }
    }
    out.retain(|m| macros::is_registered(m));
    out
}

struct Dual {
    p: Writer,
    j: Writer,
}

impl Dual {
    fn new() -> Dual {
        Dual { p: Writer::new(Dialect::Iter), j: Writer::new(Dialect::Std) }
    }
    fn obj(&mut self) -> &mut Self {
        self.p.begin_object();
        self.j.begin_object();
        self
    }
    fn end(&mut self) -> &mut Self {
        self.p.end_object();
        self.j.end_object();
        self
    }
    fn key(&mut self, k: &str) -> &mut Self {
        self.p.key(k);
        self.j.key(k);
        self
    }
    fn key2(&mut self, payload: &str, js: &str) -> &mut Self {
        self.p.key(payload);
        self.j.key(js);
        self
    }
    fn uint(&mut self, v: u64) -> &mut Self {
        self.p.uint(v);
        self.j.uint(v);
        self
    }
    fn int(&mut self, v: i64) -> &mut Self {
        self.p.int(v);
        self.j.int(v);
        self
    }
    fn str(&mut self, v: &str) -> &mut Self {
        self.p.string(v);
        self.j.string(v);
        self
    }
    fn float(&mut self, v: f64, bits: u32) -> &mut Self {
        self.p.float(v, bits);
        if v.is_finite() {
            self.j.float(v, bits);
        } else if v.is_nan() {
            self.j.raw("NaN");
        } else if v > 0.0 {
            self.j.raw("Infinity");
        } else {
            self.j.raw("-Infinity");
        }
        self
    }
    fn null(&mut self) -> &mut Self {
        self.p.null();
        self.j.null();
        self
    }
    fn uints<T: Copy + Into<u64>>(&mut self, v: &Option<Vec<T>>) -> &mut Self {
        match v {
            None => self.null(),
            Some(v) => {
                self.p.begin_array();
                self.j.begin_array();
                for x in v {
                    self.uint((*x).into());
                }
                self.p.end_array();
                self.j.end_array();
                self
            }
        }
    }
    fn ints(&mut self, v: &Option<Vec<i64>>) -> &mut Self {
        match v {
            None => self.null(),
            Some(v) => {
                self.p.begin_array();
                self.j.begin_array();
                for x in v {
                    self.int(*x);
                }
                self.p.end_array();
                self.j.end_array();
                self
            }
        }
    }
    fn geo(&mut self, g: &GeoInfo) -> &mut Self {
        self.obj();
        self.key2("organization", "Org").str(&g.org);
        self.key2("longitude", "Lon").float(g.lon as f64, 32);
        self.key2("latitude", "Lat").float(g.lat as f64, 32);
        self.key2("timezone", "TimeZone").str(&g.time_zone);
        self.key2("isp", "ISP").str(&g.isp);
        self.key2("asn", "ASN").int(g.asn);
        self.key2("asn_organization", "ASNOrg").str(&g.asn_org);
        self.key2("country", "Country").str(&g.country);
        self.key2("ip", "IP").str(&g.ip);
        self.key2("continent_code", "ContinentCode").str(&g.continent_code);
        self.key2("country_code", "CountryCode").str(&g.country_code);
        self.key2("stackType", "StackType").str(&g.stack_type);
        self.end()
    }
    fn geos(&mut self, v: &Option<Vec<GeoInfo>>) -> &mut Self {
        match v {
            None => self.null(),
            Some(v) => {
                self.p.begin_array();
                self.j.begin_array();
                for g in v {
                    self.geo(g);
                }
                self.p.end_array();
                self.j.end_array();
                self
            }
        }
    }
    fn stacks(&mut self, s: &MultiStacks) -> &mut Self {
        self.key("Domain").str(&s.domain);
        self.key("MainStack");
        match &s.main_stack {
            None => {
                self.null();
            }
            Some(g) => {
                self.geo(g);
            }
        }
        self.key("IPv4Stack").geos(&s.ipv4_stack);
        self.key("IPv6Stack").geos(&s.ipv6_stack);
        self
    }
    fn script(&mut self, r: &ScriptResult) -> &mut Self {
        self.key("Text").str(&r.text);
        self.key("Color").str(&r.color);
        self.key("Background").str(&r.background);
        self.key("TimeElapsed").int(r.time_elapsed);
        self
    }
    fn finish(self, typ: &'static str) -> Extracted {
        let payload = self.p.finish().unwrap_or_default();
        let js = self.j.out;
        let job = macro_job(typ);
        let js = format!("Object.assign({js}, {{Type: function() {{ return {typ:?}; }}, MacroJob: function() {{ return {job:?}; }}}})");
        Extracted { typ, payload, js }
    }
}

fn ping(m: Option<&Macro>) -> Option<&PingRes> {
    match m {
        Some(Macro::Ping(p)) => Some(p),
        _ => None,
    }
}

fn speed(m: Option<&Macro>, upload: bool) -> Option<&SpeedRes> {
    match (m, upload) {
        (Some(Macro::Speed(s)), false) => Some(s),
        (Some(Macro::USpeed(s)), true) => Some(s),
        _ => None,
    }
}

/// matrices.Find(t) + Extract(entry, macro), serialised.
pub fn extract(t: &str, params: &str, m: Option<&Macro>) -> Extracted {
    let typ = find(t);
    let mut d = Dual::new();
    d.obj();
    let def = PingRes::default();
    let p = ping(m).unwrap_or(&def);
    let sdef = SpeedRes::default();
    match typ {
        "TEST_PING_CONN" => {
            d.key("Value").uint(p.request as u64);
        }
        "TEST_PING_RTT" => {
            d.key("Value").uint(p.rtt as u64);
        }
        "TEST_PING_MAX_RTT" => {
            d.key("Value").uint(p.max_rtt as u64);
        }
        "TEST_PING_SD_RTT" => {
            d.key("Value").float(p.rtt_sd, 64);
        }
        "TEST_PING_SD_CONN" => {
            d.key("Value").float(p.request_sd, 64);
        }
        "TEST_HTTP_CODE" => {
            d.key("Values").ints(&p.status_codes);
        }
        "TEST_PING_TOTAL_RTT" => {
            d.key("Values").uints(&p.rtt_list);
        }
        "TEST_PING_TOTAL_CONN" => {
            d.key("Values").uints(&p.request_list);
        }
        "TEST_PING_PACKET_LOSS" => {
            d.key("Value").float(p.packet_loss, 64);
        }
        "SPEED_AVERAGE" | "USPEED_AVERAGE" => {
            let s = speed(m, typ.starts_with('U')).unwrap_or(&sdef);
            d.key("Value").uint(s.avg_speed);
        }
        "SPEED_MAX" | "USPEED_MAX" => {
            let s = speed(m, typ.starts_with('U')).unwrap_or(&sdef);
            d.key("Value").uint(s.max_speed);
        }
        "SPEED_PER_SECOND" | "USPEED_PER_SECOND" => {
            let s = speed(m, typ.starts_with('U')).unwrap_or(&sdef);
            d.key("Max").uint(s.max_speed);
            d.key("Average").uint(s.avg_speed);
            d.key("Speeds").uints(&s.speeds);
        }
        "UDP_TYPE" => {
            let v = match m {
                Some(Macro::Udp(s)) => s.as_str(),
                _ => "",
            };
            d.key("Value").str(v);
        }
        "GEOIP_INBOUND" | "GEOIP_OUTBOUND" => {
            let empty = MultiStacks::default();
            let s = match m {
                Some(Macro::Geo(g)) => {
                    if typ == "GEOIP_INBOUND" {
                        &g.in_stacks
                    } else {
                        &g.out_stacks
                    }
                }
                _ => &empty,
            };
            d.stacks(s);
        }
        "TEST_SCRIPT" => {
            let (key, r) = match m {
                Some(Macro::Script(store)) => (params.to_string(), store.get(params).cloned().unwrap_or_default()),
                _ => (String::new(), ScriptResult::default()),
            };
            d.key("Key").str(&key);
            d.script(&r);
        }
        "TEST_HIJACK_DETECTION" => {
            let (a, b) = match m {
                Some(Macro::Hijack(a, b)) => (a.as_str(), b.as_str()),
                _ => ("", ""),
            };
            d.key("SpeedIP").str(a);
            d.key("RealIP").str(b);
        }
        "DEBUG_SLEEP" => {
            let v = match m {
                Some(Macro::Sleep(s)) => s.as_str(),
                _ => "",
            };
            d.key("Value").str(v);
        }
        _ => {}
    }
    d.end();
    d.finish(typ)
}

/// utils.ToJSON(&interfaces.ScriptTestDS{Key, ScriptResult})
pub fn script_test_payload(key: &str, r: &ScriptResult) -> String {
    let mut d = Dual::new();
    d.obj();
    d.key("Key").str(key);
    d.script(r);
    d.end();
    d.p.finish().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payloads() {
        let e = extract("TEST_PING_PACKET_LOSS", "", Some(&Macro::Ping(PingRes { packet_loss: f64::NAN, ..Default::default() })));
        assert_eq!(e.payload, "");
        let e = extract("TEST_HTTP_CODE", "", None);
        assert_eq!(e.payload, r#"{"Values":null}"#);
        let e = extract("NOPE", "", None);
        assert_eq!((e.typ, e.payload.as_str()), ("INVALID", "{}"));
        let e = extract("GEOIP_INBOUND", "", None);
        assert_eq!(e.payload, r#"{"Domain":"","MainStack":null,"IPv4Stack":null,"IPv6Stack":null}"#);
        let e = extract("SPEED_PER_SECOND", "", Some(&Macro::Speed(SpeedRes { avg_speed: 2, max_speed: 3, total_size: 6, speeds: Some(vec![1, 2, 3]) })));
        assert_eq!(e.payload, r#"{"Max":3,"Average":2,"Speeds":[1,2,3]}"#);
        assert_eq!(script_test_payload("k", &ScriptResult::default()), r#"{"Key":"k","Text":"","Color":"","Background":"","TimeElapsed":0}"#);
    }
}
