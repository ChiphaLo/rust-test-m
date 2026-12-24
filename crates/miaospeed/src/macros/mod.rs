//! service/macros: the atom jobs run once per node.

pub mod geo;
pub mod hijack;
pub mod ping;
pub mod script;
pub mod speed;
pub mod udp;

use std::collections::HashMap;

use crate::protocol::SlaveRequest;
use crate::vendors::ArcVendor;

pub const MACRO_SPEED: &str = "SPEED";
pub const MACRO_USPEED: &str = "USPEED";
pub const MACRO_PING: &str = "PING";
pub const MACRO_UDP: &str = "UDP";
pub const MACRO_SCRIPT: &str = "SCRIPT";
pub const MACRO_GEO: &str = "GEO";
pub const MACRO_SLEEP: &str = "SLEEP";
pub const MACRO_HIJACK: &str = "HIJACK";
pub const MACRO_INVALID: &str = "INVALID";

/// macros.Find(m).Type() != MacroInvalid
pub fn is_registered(t: &str) -> bool {
    matches!(t, MACRO_SPEED | MACRO_USPEED | MACRO_PING | MACRO_UDP | MACRO_SCRIPT | MACRO_GEO | MACRO_SLEEP | MACRO_HIJACK)
}

#[derive(Clone, Debug, Default)]
pub struct SpeedRes {
    pub avg_speed: u64,
    pub max_speed: u64,
    pub total_size: u64,
    pub speeds: Option<Vec<u64>>,
}

#[derive(Clone, Debug, Default)]
pub struct PingRes {
    pub rtt: u16,
    pub request: u16,
    pub max_rtt: u16,
    pub max_request: u16,
    pub rtt_sd: f64,
    pub request_sd: f64,
    pub rtt_list: Option<Vec<u16>>,
    pub request_list: Option<Vec<u16>>,
    pub status_codes: Option<Vec<i64>>,
    pub packet_loss: f64,
    pub jitter: f64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ScriptResult {
    pub text: String,
    pub color: String,
    pub background: String,
    pub time_elapsed: i64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GeoInfo {
    pub org: String,
    pub lon: f32,
    pub lat: f32,
    pub time_zone: String,
    pub isp: String,
    pub asn: i64,
    pub asn_org: String,
    pub country: String,
    pub ip: String,
    pub continent_code: String,
    pub country_code: String,
    pub stack_type: String,
}

#[derive(Clone, Debug, Default)]
pub struct MultiStacks {
    pub domain: String,
    pub main_stack: Option<GeoInfo>,
    pub ipv4_stack: Option<Vec<GeoInfo>>,
    pub ipv6_stack: Option<Vec<GeoInfo>>,
}

#[derive(Clone, Debug, Default)]
pub struct GeoRes {
    pub in_stacks: MultiStacks,
    pub out_stacks: MultiStacks,
}

#[derive(Clone, Debug)]
pub enum Macro {
    Speed(SpeedRes),
    USpeed(SpeedRes),
    Ping(PingRes),
    Udp(String),
    Script(HashMap<String, ScriptResult>),
    Geo(GeoRes),
    Sleep(String),
    Hijack(String, String),
    Invalid,
}

/// macro.Run for the macro registered under `t`.
pub async fn run(t: &str, vendor: &ArcVendor, req: &SlaveRequest) -> Macro {
    match t {
        MACRO_SPEED => {
            let start = std::time::Instant::now();
            let r = speed::once(vendor, &req.configs).await;
            crate::dlog!("Speed macro took {}", crate::log::go_duration(start.elapsed()));
            Macro::Speed(r)
        }
        MACRO_USPEED => {
            let start = std::time::Instant::now();
            let r = speed::upload_once_chunked(vendor, &req.configs).await;
            crate::dlog!("UploadSpeed macro took {}", crate::log::go_duration(start.elapsed()));
            Macro::USpeed(r)
        }
        MACRO_PING => Macro::Ping(ping::ping(vendor, &req.configs.ping_address, req.configs.ping_average_over, req.configs.task_timeout).await),
        MACRO_UDP => Macro::Udp(udp::run(vendor, &req.configs.stun_url).await),
        MACRO_SCRIPT => Macro::Script(script::run(vendor, req).await),
        MACRO_GEO => Macro::Geo(geo::run(vendor, req).await),
        MACRO_SLEEP => {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            Macro::Sleep("slept for 10s seconds".to_string())
        }
        MACRO_HIJACK => {
            let (a, b) = hijack::check(vendor).await;
            Macro::Hijack(a, b)
        }
        _ => Macro::Invalid,
    }
}
