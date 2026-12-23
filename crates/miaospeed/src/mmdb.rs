//! utils/maxmind.go

use parking_lot::RwLock;
use serde::Deserialize;
use std::sync::OnceLock;

use crate::macros::GeoInfo;

#[derive(Deserialize, Default)]
struct Names {
    en: Option<String>,
}

#[derive(Deserialize, Default)]
struct Country {
    iso_code: Option<String>,
    names: Option<Names>,
}

#[derive(Deserialize, Default)]
struct Continent {
    code: Option<String>,
}

#[derive(Deserialize, Default)]
struct Location {
    latitude: Option<f64>,
    longitude: Option<f64>,
    time_zone: Option<String>,
}

#[derive(Deserialize, Default)]
struct Record {
    autonomous_system_number: Option<i64>,
    autonomous_system_organization: Option<String>,
    continent: Option<Continent>,
    country: Option<Country>,
    location: Option<Location>,
}

static DBS: OnceLock<RwLock<Vec<maxminddb::Reader<Vec<u8>>>>> = OnceLock::new();

fn dbs() -> &'static RwLock<Vec<maxminddb::Reader<Vec<u8>>>> {
    DBS.get_or_init(|| RwLock::new(Vec::new()))
}

/// utils.LoadMaxMindDB; Err carries the already-logged error text.
pub fn load(path_list: &str) -> Result<(), String> {
    if path_list.is_empty() {
        return Ok(());
    }
    let mut out = Vec::new();
    for path in path_list.split(',') {
        crate::dwarn!("Maxmind Database | Loading maxmind database, path={}", path);
        match maxminddb::Reader::open_readfile(path) {
            Ok(r) => out.push(r),
            Err(e) => {
                let msg = format!("Maxmind Database | Cannot load maxmind database, err={}", go_mmdb_err(&e, path));
                crate::derror!("{}", msg);
                *dbs().write() = out;
                return Err(msg);
            }
        }
    }
    *dbs().write() = out;
    Ok(())
}

fn go_mmdb_err(e: &maxminddb::MaxMindDBError, path: &str) -> String {
    match e {
        maxminddb::MaxMindDBError::IoError(m) => {
            if m.contains("No such file") {
                format!("open {path}: no such file or directory")
            } else {
                format!("open {path}: {m}")
            }
        }
        other => other.to_string(),
    }
}

/// geo.RunMMDBCheck (QueryMaxMindDB merged over every database).
pub fn lookup_geo(raw_ip: &str) -> Option<GeoInfo> {
    let guard = dbs().read();
    if guard.is_empty() {
        return None;
    }
    let mut g = GeoInfo { ip: raw_ip.to_string(), ..Default::default() };
    let Ok(ip) = raw_ip.parse::<std::net::IpAddr>() else {
        crate::derror!("Maxmind Database | Cannot parse ip address, ip={}", raw_ip);
        g.isp.clear();
        return Some(g);
    };
    for db in guard.iter() {
        match db.lookup::<Record>(ip) {
            Ok(r) => {
                if let Some(v) = r.autonomous_system_number {
                    g.asn = v;
                }
                if let Some(v) = r.autonomous_system_organization {
                    g.asn_org = v;
                }
                if let Some(c) = r.continent {
                    if let Some(v) = c.code {
                        g.continent_code = v;
                    }
                }
                if let Some(c) = r.country {
                    if let Some(v) = c.iso_code {
                        g.country_code = v;
                    }
                    if let Some(v) = c.names.and_then(|n| n.en) {
                        g.country = v;
                    }
                }
                if let Some(l) = r.location {
                    if let Some(v) = l.latitude {
                        g.lat = v as f32;
                    }
                    if let Some(v) = l.longitude {
                        g.lon = v as f32;
                    }
                    if let Some(v) = l.time_zone {
                        g.time_zone = v;
                    }
                }
            }
            Err(maxminddb::MaxMindDBError::AddressNotFoundError(_)) => {}
            Err(e) => crate::derror!("Maxmind Database | Cannot query mmdb table, ip={} err={}", raw_ip, e),
        }
    }
    g.org = g.asn_org.clone();
    g.isp = g.asn_org.clone();
    Some(g)
}
