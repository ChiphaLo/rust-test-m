//! A re-implementation of Go's `flag` package (FlagSet with ExitOnError),
//! including its parsing rules, error texts and `PrintDefaults` layout.

use std::collections::BTreeMap;
use std::io::Write;

#[derive(Clone, Debug)]
pub enum Kind {
    Bool,
    Str,
    Uint,
    Uint64,
    Int,
    /// custom `flag.Value` (prints as "value")
    List,
}

#[derive(Clone, Debug)]
pub enum Val {
    Bool(bool),
    Str(String),
    Uint(u64),
    Int(i64),
    List(Vec<String>),
}

struct Flag {
    kind: Kind,
    usage: String,
    def: String,
    value: Val,
    set: bool,
}

pub struct FlagSet {
    name: String,
    flags: BTreeMap<String, Flag>,
    /// splitter for List values (Go `connectList.Set`)
    pub list_splitter: fn(&str) -> Vec<String>,
    pub args: Vec<String>,
}

fn default_split(s: &str) -> Vec<String> {
    vec![s.to_string()]
}

impl FlagSet {
    pub fn new(name: &str) -> FlagSet {
        FlagSet { name: name.to_string(), flags: BTreeMap::new(), list_splitter: default_split, args: Vec::new() }
    }

    fn add(&mut self, name: &str, kind: Kind, def: Val, usage: &str) {
        let defs = match &def {
            Val::Bool(b) => b.to_string(),
            Val::Str(s) => s.clone(),
            Val::Uint(u) => u.to_string(),
            Val::Int(i) => i.to_string(),
            Val::List(l) => l.join(","),
        };
        self.flags.insert(name.to_string(), Flag { kind, usage: usage.to_string(), def: defs, value: def, set: false });
    }
    pub fn bool(&mut self, name: &str, def: bool, usage: &str) {
        self.add(name, Kind::Bool, Val::Bool(def), usage)
    }
    pub fn string(&mut self, name: &str, def: &str, usage: &str) {
        self.add(name, Kind::Str, Val::Str(def.into()), usage)
    }
    pub fn uint(&mut self, name: &str, def: u64, usage: &str) {
        self.add(name, Kind::Uint, Val::Uint(def), usage)
    }
    pub fn uint64(&mut self, name: &str, def: u64, usage: &str) {
        self.add(name, Kind::Uint64, Val::Uint(def), usage)
    }
    pub fn int(&mut self, name: &str, def: i64, usage: &str) {
        self.add(name, Kind::Int, Val::Int(def), usage)
    }
    pub fn list(&mut self, name: &str, usage: &str) {
        self.add(name, Kind::List, Val::List(Vec::new()), usage)
    }

    pub fn get_bool(&self, name: &str) -> bool {
        matches!(self.flags.get(name).map(|f| &f.value), Some(Val::Bool(true)))
    }
    pub fn get_str(&self, name: &str) -> String {
        match self.flags.get(name).map(|f| &f.value) {
            Some(Val::Str(s)) => s.clone(),
            _ => String::new(),
        }
    }
    pub fn get_uint(&self, name: &str) -> u64 {
        match self.flags.get(name).map(|f| &f.value) {
            Some(Val::Uint(u)) => *u,
            _ => 0,
        }
    }
    pub fn get_int(&self, name: &str) -> i64 {
        match self.flags.get(name).map(|f| &f.value) {
            Some(Val::Int(i)) => *i,
            _ => 0,
        }
    }
    pub fn get_list(&self, name: &str) -> Vec<String> {
        match self.flags.get(name).map(|f| &f.value) {
            Some(Val::List(l)) => l.clone(),
            _ => Vec::new(),
        }
    }

    /// Go `PrintDefaults`.
    pub fn defaults(&self) -> String {
        let mut out = String::new();
        for (name, f) in &self.flags {
            let mut s = format!("  -{name}");
            let (vname, usage) = unquote_usage(f);
            if !vname.is_empty() {
                s.push(' ');
                s.push_str(&vname);
            }
            if s.len() <= 4 {
                s.push('\t');
            } else {
                s.push_str("\n    \t");
            }
            s.push_str(&usage.replace('\n', "\n    \t"));
            if !is_zero(f) {
                match f.kind {
                    Kind::Str => s.push_str(&format!(" (default {})", go_quote(&f.def))),
                    _ => s.push_str(&format!(" (default {})", f.def)),
                }
            }
            out.push_str(&s);
            out.push('\n');
        }
        out
    }

    pub fn usage_text(&self) -> String {
        format!("Usage of {}:\n{}", self.name, self.defaults())
    }

    /// Print usage to stderr (Go default `Usage`).
    pub fn print_usage(&self) {
        let _ = std::io::stderr().write_all(self.usage_text().as_bytes());
    }

    fn fail(&self, msg: &str) -> ! {
        let mut e = std::io::stderr();
        let _ = writeln!(e, "{msg}");
        let _ = e.write_all(self.usage_text().as_bytes());
        std::process::exit(2);
    }

    /// Parse with ExitOnError semantics.
    pub fn parse(&mut self, args: &[String]) {
        match self.try_parse(args) {
            Ok(()) => {}
            Err(ParseErr::Help) => {
                self.print_usage();
                std::process::exit(0);
            }
            Err(ParseErr::Msg(m)) => self.fail(&m),
        }
    }

    pub fn try_parse(&mut self, args: &[String]) -> Result<(), ParseErr> {
        let mut i = 0;
        while i < args.len() {
            let s = &args[i];
            if s.len() < 2 || !s.starts_with('-') {
                break;
            }
            let mut num_minuses = 1;
            if s.as_bytes()[1] == b'-' {
                num_minuses += 1;
                if s.len() == 2 {
                    i += 1;
                    break; // "--" terminates
                }
            }
            let mut name = s[num_minuses..].to_string();
            if name.is_empty() || name.starts_with('-') || name.starts_with('=') {
                return Err(ParseErr::Msg(format!("bad flag syntax: {s}")));
            }
            i += 1;
            let mut has_value = false;
            let mut value = String::new();
            if let Some(eq) = name.find('=') {
                value = name[eq + 1..].to_string();
                has_value = true;
                name.truncate(eq);
            }
            let Some(flag) = self.flags.get(&name) else {
                if name == "help" || name == "h" {
                    return Err(ParseErr::Help);
                }
                return Err(ParseErr::Msg(format!("flag provided but not defined: -{name}")));
            };
            let kind = flag.kind.clone();
            if let Kind::Bool = kind {
                let v = if has_value {
                    match parse_bool(&value) {
                        Some(b) => b,
                        None => return Err(ParseErr::Msg(format!("invalid boolean value {} for -{name}: parse error", go_quote(&value)))),
                    }
                } else {
                    true
                };
                let f = self.flags.get_mut(&name).unwrap();
                f.value = Val::Bool(v);
                f.set = true;
                continue;
            }
            if !has_value {
                if i < args.len() {
                    value = args[i].clone();
                    i += 1;
                } else {
                    return Err(ParseErr::Msg(format!("flag needs an argument: -{name}")));
                }
            }
            let splitter = self.list_splitter;
            let f = self.flags.get_mut(&name).unwrap();
            let bad = |e: &str| ParseErr::Msg(format!("invalid value {} for flag -{name}: {e}", go_quote(&value)));
            match kind {
                Kind::Str => f.value = Val::Str(value.clone()),
                Kind::Uint => {
                    let v = go_parse_uint(&value, 64).map_err(|e| bad(e))?;
                    f.value = Val::Uint(v)
                }
                Kind::Uint64 => {
                    let v = go_parse_uint(&value, 64).map_err(|e| bad(e))?;
                    f.value = Val::Uint(v)
                }
                Kind::Int => {
                    let v = go_parse_int(&value).map_err(|e| bad(e))?;
                    f.value = Val::Int(v)
                }
                Kind::List => {
                    if let Val::List(l) = &mut f.value {
                        l.extend(splitter(&value));
                    }
                }
                Kind::Bool => unreachable!(),
            }
            f.set = true;
        }
        self.args = args[i.min(args.len())..].to_vec();
        Ok(())
    }
}

pub enum ParseErr {
    Help,
    Msg(String),
}

fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

fn go_parse_uint(s: &str, _bits: u32) -> Result<u64, &'static str> {
    let clean = if s.contains('_') && (s.starts_with("0x") || s.starts_with("0b") || s.starts_with("0o") || s.starts_with('0')) {
        s.replace('_', "")
    } else {
        s.to_string()
    };
    if clean.is_empty() || clean.starts_with('+') || clean.starts_with('-') {
        return Err("parse error");
    }
    let lower = clean.to_ascii_lowercase();
    let (radix, digits) = if let Some(r) = lower.strip_prefix("0x") {
        (16, r.to_string())
    } else if let Some(r) = lower.strip_prefix("0b") {
        (2, r.to_string())
    } else if let Some(r) = lower.strip_prefix("0o") {
        (8, r.to_string())
    } else if lower.len() > 1 && lower.starts_with('0') {
        (8, lower[1..].to_string())
    } else {
        (10, lower.clone())
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return Err("parse error");
    }
    u64::from_str_radix(&digits, radix).map_err(|_| "value out of range")
}

fn go_parse_int(s: &str) -> Result<i64, &'static str> {
    let (neg, body) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    let u = go_parse_uint(body, 64)?;
    if neg {
        if u > i64::MAX as u64 + 1 {
            return Err("value out of range");
        }
        Ok((u as i64).wrapping_neg())
    } else {
        if u > i64::MAX as u64 {
            return Err("value out of range");
        }
        Ok(u as i64)
    }
}

fn unquote_usage(f: &Flag) -> (String, String) {
    let usage = &f.usage;
    if let Some(a) = usage.find('`') {
        if let Some(b) = usage[a + 1..].find('`') {
            let name = usage[a + 1..a + 1 + b].to_string();
            let u = format!("{}{}{}", &usage[..a], name, &usage[a + 2 + b..]);
            return (name, u);
        }
    }
    let name = match f.kind {
        Kind::Bool => "",
        Kind::Str => "string",
        Kind::Uint | Kind::Uint64 => "uint",
        Kind::Int => "int",
        Kind::List => "value",
    };
    (name.to_string(), usage.clone())
}

fn is_zero(f: &Flag) -> bool {
    match f.kind {
        Kind::Bool => f.def == "false",
        Kind::Str | Kind::List => f.def.is_empty(),
        Kind::Uint | Kind::Uint64 | Kind::Int => f.def == "0",
    }
}

/// Go `strconv.Quote` for typical ASCII/UTF-8 inputs.
pub fn go_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\x0b' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_and_defaults() {
        let mut f = FlagSet::new("miaospeed server");
        f.string("token", "", "specify the token used to sign request");
        f.uint("connthread", 64, "parallel threads");
        f.bool("mtls", false, "enable");
        f.string("allowip", "0.0.0.0/0,::/0", "allow ip");
        f.string("i", "", "alias of -interface");
        f.bool("x", false, "short");
        f.try_parse(&a(&["--token=abc", "-connthread", "0x10", "-mtls", "rest", "-x"])).ok().unwrap();
        assert_eq!(f.get_str("token"), "abc");
        assert_eq!(f.get_uint("connthread"), 16);
        assert!(f.get_bool("mtls"));
        assert!(!f.get_bool("x"));
        assert_eq!(f.args, a(&["rest", "-x"]));
        let d = f.defaults();
        assert!(d.contains("  -allowip string\n    \tallow ip (default \"0.0.0.0/0,::/0\")\n"));
        assert!(d.contains("  -connthread uint\n    \tparallel threads (default 64)\n"));
        assert!(d.contains("  -x\tshort\n"));
        assert!(d.contains("  -i string\n"));
    }
}
