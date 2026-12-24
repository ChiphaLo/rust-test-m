//! utils/logger.go: `LEVEL | RFC3339 | message\n`, ERRO to stderr.

use std::io::Write;
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum Level {
    Debug = 0,
    Log = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
}

static VERBOSE: AtomicU8 = AtomicU8::new(Level::Warn as u8);

pub fn set_level(l: Level) {
    VERBOSE.store(l as u8, Ordering::Relaxed);
}

pub fn enabled(l: Level) -> bool {
    l as u8 >= VERBOSE.load(Ordering::Relaxed)
}

fn tag(l: Level) -> &'static str {
    match l {
        Level::Log => "ALOG",
        Level::Info => "INFO",
        Level::Warn => "WARN",
        Level::Error => "ERRO",
        Level::Debug => "UDEF",
    }
}

/// Go `time.Now().Format(time.RFC3339)` in local time.
pub fn rfc3339_now() -> String {
    let now = time::OffsetDateTime::now_utc();
    let off = local_offset();
    let t = now.to_offset(off);
    let (y, mo, d) = (t.year(), t.month() as u8, t.day());
    let (h, mi, s) = (t.hour(), t.minute(), t.second());
    let secs = off.whole_seconds();
    let zone = if secs == 0 {
        "Z".to_string()
    } else {
        let sign = if secs < 0 { '-' } else { '+' };
        let a = secs.abs();
        format!("{sign}{:02}:{:02}", a / 3600, (a % 3600) / 60)
    };
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}{zone}")
}

fn local_offset() -> time::UtcOffset {
    static OFF: std::sync::OnceLock<time::UtcOffset> = std::sync::OnceLock::new();
    *OFF.get_or_init(|| time::UtcOffset::current_local_offset().unwrap_or(time::UtcOffset::UTC))
}

pub fn init_offset() {
    let _ = local_offset();
}

/// Emit a log unit. `msg` is the already formatted message (without newline).
pub fn emit(l: Level, msg: &str) {
    if !enabled(l) {
        return;
    }
    let line = format!("{} | {} | {}\n", tag(l), rfc3339_now(), msg);
    if l <= Level::Warn {
        let _ = std::io::stdout().write_all(line.as_bytes());
    } else {
        let _ = std::io::stderr().write_all(line.as_bytes());
    }
}

#[macro_export]
macro_rules! dlog { ($($a:tt)*) => { if $crate::log::enabled($crate::log::Level::Log) { $crate::log::emit($crate::log::Level::Log, &format!($($a)*)) } } }
#[macro_export]
macro_rules! dinfo { ($($a:tt)*) => { if $crate::log::enabled($crate::log::Level::Info) { $crate::log::emit($crate::log::Level::Info, &format!($($a)*)) } } }
#[macro_export]
macro_rules! dwarn { ($($a:tt)*) => { if $crate::log::enabled($crate::log::Level::Warn) { $crate::log::emit($crate::log::Level::Warn, &format!($($a)*)) } } }
#[macro_export]
macro_rules! derror { ($($a:tt)*) => { if $crate::log::enabled($crate::log::Level::Error) { $crate::log::emit($crate::log::Level::Error, &format!($($a)*)) } } }

/// Go `time.Duration.String()`.
pub fn go_duration(d: std::time::Duration) -> String {
    go_duration_ns(d.as_nanos().min(i64::MAX as u128) as i64)
}

pub fn go_duration_ns(ns: i64) -> String {
    if ns == 0 {
        return "0s".into();
    }
    let neg = ns < 0;
    let u = ns.unsigned_abs();
    let frac = |v: u64, prec: u32| -> String {
        // v / 10^prec with trailing zeros removed
        let p = 10u64.pow(prec);
        let (int, mut f) = (v / p, v % p);
        if f == 0 {
            return int.to_string();
        }
        let mut digits = prec;
        while f % 10 == 0 {
            f /= 10;
            digits -= 1;
        }
        format!("{}.{:0width$}", int, f, width = digits as usize)
    };
    let s = if u < 1_000 {
        format!("{u}ns")
    } else if u < 1_000_000 {
        format!("{}µs", frac(u, 3))
    } else if u < 1_000_000_000 {
        format!("{}ms", frac(u, 6))
    } else {
        let total_s = u / 1_000_000_000;
        let nanos = u % 1_000_000_000;
        let h = total_s / 3600;
        let m = (total_s % 3600) / 60;
        let sec = total_s % 60;
        let mut out = String::new();
        if h > 0 {
            out.push_str(&format!("{h}h"));
        }
        if h > 0 || m > 0 {
            out.push_str(&format!("{m}m"));
        }
        out.push_str(&format!("{}s", frac(sec * 1_000_000_000 + nanos, 9)));
        out
    };
    if neg {
        format!("-{s}")
    } else {
        s
    }
}
