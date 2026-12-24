//! utils/config.go `GlobalConfig` and build constants.

use parking_lot::RwLock;
use std::sync::OnceLock;

use crate::json::{Dialect, Writer};

pub mod build {
    include!(concat!(env!("OUT_DIR"), "/build_consts.rs"));
}

pub const LOGO: &str = " __  __ _            ____                      _ \n|  \\/  (_) __ _  ___/ ___| _ __   ___  ___  __| |\n| |\\/| | |/ _` |/ _ \\___ \\| '_ \\ / _ \\/ _ \\/ _` |\n| |  | | | (_| | (_) |__) | |_) |  __/  __/ (_| |\n|_|  |_|_|\\__,_|\\___/____/| .__/ \\___|\\___|\\__,_|\n                          |_|                    ";

#[derive(Clone, Debug, Default)]
pub struct GlobalConfig {
    pub token: String,
    pub binder: String,
    pub pprof_binder: String,
    pub network_interface: String,
    pub white_list: Option<Vec<String>>,
    pub allow_ips: Option<Vec<String>>,
    pub speed_limit: u64,
    pub task_limit: u64,
    pub pause_second: u64,
    pub conn_task_threading: u64,
    pub miaoko_signed_tls: bool,
    pub no_speed_flag: bool,
    pub enable_upload_speed_flag: bool,
    pub enable_ipv6: bool,
    pub maxmind_db: String,
    pub path: String,
    pub connect_url: String,
    pub connect_urls: Vec<String>,
}

static GCFG: OnceLock<RwLock<GlobalConfig>> = OnceLock::new();

pub fn gcfg() -> parking_lot::RwLockReadGuard<'static, GlobalConfig> {
    GCFG.get_or_init(|| RwLock::new(GlobalConfig::default())).read()
}

pub fn set_gcfg(c: GlobalConfig) {
    *GCFG.get_or_init(|| RwLock::new(GlobalConfig::default())).write() = c;
}

impl GlobalConfig {
    pub fn in_white_list(&self, invoker: &str) -> bool {
        match &self.white_list {
            Some(l) if !l.is_empty() => l.iter().any(|x| x == invoker),
            _ => true,
        }
    }

    pub fn connect_endpoints(&self) -> Vec<String> {
        if !self.connect_urls.is_empty() {
            return self.connect_urls.clone();
        }
        if !self.connect_url.is_empty() {
            return vec![self.connect_url.clone()];
        }
        Vec::new()
    }

    /// encoding/json of the struct (used by `-demo`).
    pub fn to_json(&self) -> String {
        let mut w = Writer::new(Dialect::Std);
        w.begin_object();
        w.key("Token").string(&self.token);
        w.key("Binder").string(&self.binder);
        w.key("PprofBinder").string(&self.pprof_binder);
        w.key("NetworkInterface").string(&self.network_interface);
        w.key("WhiteList").str_array(self.white_list.as_deref());
        w.key("AllowIPs").str_array(self.allow_ips.as_deref());
        w.key("SpeedLimit").uint(self.speed_limit);
        w.key("TaskLimit").uint(self.task_limit);
        w.key("PauseSecond").uint(self.pause_second);
        w.key("ConnTaskTreading").uint(self.conn_task_threading);
        w.key("MiaoKoSignedTLS").boolean(self.miaoko_signed_tls);
        w.key("NoSpeedFlag").boolean(self.no_speed_flag);
        w.key("EnableUploadSpeedFlag").boolean(self.enable_upload_speed_flag);
        w.key("EnableIPv6").boolean(self.enable_ipv6);
        w.key("MaxmindDB").string(&self.maxmind_db);
        w.key("Path").string(&self.path);
        w.key("ConnectURL").string(&self.connect_url);
        if !self.connect_urls.is_empty() {
            w.key("ConnectURLs").str_array(Some(&self.connect_urls));
        }
        w.end_object();
        w.out
    }
}

/// SplitConnectValues
pub fn split_connect_values(raw: &str) -> Vec<String> {
    raw.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).map(|s| s.to_string()).collect()
}

/// ParseConnectEndpoints -> (valid, rejected, duplicated)
pub fn parse_connect_endpoints(raw: &[String]) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut seen = std::collections::HashSet::new();
    let (mut valid, mut rejected, mut dup) = (Vec::new(), Vec::new(), Vec::new());
    for item in raw {
        let t = item.trim();
        if t.is_empty() {
            continue;
        }
        let mut u = match crate::gourl::parse(t) {
            Ok(u) => u,
            Err(e) => {
                rejected.push(format!("{t}: {e}"));
                continue;
            }
        };
        u.scheme = u.scheme.to_ascii_lowercase();
        u.host = u.host.to_ascii_lowercase();
        if u.scheme != "ws" && u.scheme != "wss" {
            rejected.push(format!("{t}: scheme must be ws or wss"));
            continue;
        }
        if u.host.is_empty() {
            rejected.push(format!("{t}: missing host"));
            continue;
        }
        let n = u.to_go_string();
        if !seen.insert(n.clone()) {
            dup.push(n);
            continue;
        }
        valid.push(n);
    }
    (valid, rejected, dup)
}
