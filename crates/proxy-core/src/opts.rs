//! Option decoding with the semantics of mihomo's `common/structure` decoder
//! (`TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: "_" -> "-"`).
//!
//! * key lookup: exact match first, then case-insensitive with `_` replaced by `-`
//!   on both sides;
//! * weak typing: ints/uints/floats convert into each other, numbers become
//!   strings, strings parse into numbers with Go `strconv.ParseInt(s, 0, bits)`,
//!   ints become bools (`!= 0`); a string never becomes a bool;
//! * a field without `omitempty` in mihomo must be present (`req_*` helpers).

use crate::value::{go_parse_int, go_parse_uint, Value};
use std::fmt;

#[derive(Debug, Clone)]
pub struct OptError(pub String);

impl fmt::Display for OptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for OptError {}

impl From<OptError> for std::io::Error {
    fn from(e: OptError) -> Self {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, e.0)
    }
}

pub type OptResult<T> = Result<T, OptError>;

static EMPTY: [(Value, Value); 0] = [];

/// A view over a YAML mapping.
#[derive(Clone, Copy)]
pub struct Opts<'a> {
    map: &'a [(Value, Value)],
}

impl<'a> Opts<'a> {
    pub fn new(v: &'a Value) -> Opts<'a> {
        Opts { map: v.as_map().unwrap_or(&EMPTY) }
    }
    pub fn from_map(map: &'a [(Value, Value)]) -> Opts<'a> {
        Opts { map }
    }
    pub fn empty() -> Opts<'static> {
        Opts { map: &EMPTY }
    }
    pub fn entries(&self) -> &'a [(Value, Value)] {
        self.map
    }

    /// Look a key up the way mihomo's structure decoder does.
    pub fn raw(&self, key: &str) -> Option<&'a Value> {
        if let Some((_, v)) = self.map.iter().find(|(k, _)| k.as_str() == Some(key)) {
            return Some(v);
        }
        let want = key.replace('_', "-");
        for (k, v) in self.map {
            if let Some(ks) = k.as_str() {
                if ks.replace('_', "-").eq_ignore_ascii_case(&want) {
                    return Some(v);
                }
            }
        }
        None
    }

    /// Present and not YAML null (mihomo skips nil values entirely).
    pub fn get(&self, key: &str) -> Option<&'a Value> {
        match self.raw(key) {
            Some(Value::Null) | None => None,
            Some(v) => Some(v),
        }
    }

    pub fn has(&self, key: &str) -> bool {
        self.raw(key).is_some()
    }

    fn missing(key: &str) -> OptError {
        OptError(format!("'' has unset fields: {key}"))
    }

    pub fn str(&self, key: &str) -> OptResult<Option<String>> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => to_string(key, v).map(Some),
        }
    }
    pub fn str_or(&self, key: &str, def: &str) -> OptResult<String> {
        Ok(self.str(key)?.unwrap_or_else(|| def.to_string()))
    }
    /// String option, empty when absent (Go zero value).
    pub fn string(&self, key: &str) -> OptResult<String> {
        self.str_or(key, "")
    }
    pub fn req_str(&self, key: &str) -> OptResult<String> {
        if !self.has(key) {
            return Err(Self::missing(key));
        }
        self.string(key)
    }

    pub fn int(&self, key: &str) -> OptResult<Option<i64>> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => to_int(key, v).map(Some),
        }
    }
    pub fn int_or(&self, key: &str, def: i64) -> OptResult<i64> {
        Ok(self.int(key)?.unwrap_or(def))
    }
    pub fn req_int(&self, key: &str) -> OptResult<i64> {
        if !self.has(key) {
            return Err(Self::missing(key));
        }
        self.int_or(key, 0)
    }
    pub fn uint(&self, key: &str) -> OptResult<Option<u64>> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => to_uint(key, v).map(Some),
        }
    }
    pub fn float(&self, key: &str) -> OptResult<Option<f64>> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => to_float(key, v).map(Some),
        }
    }
    /// A port (Go `int` field); values outside u16 are rejected like mihomo's
    /// later address validation would.
    pub fn req_port(&self, key: &str) -> OptResult<u16> {
        let p = self.req_int(key)?;
        if !(0..=65535).contains(&p) {
            return Err(OptError(format!("invalid port {p}")));
        }
        Ok(p as u16)
    }

    pub fn bool(&self, key: &str) -> OptResult<Option<bool>> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => to_bool(key, v).map(Some),
        }
    }
    pub fn bool_or(&self, key: &str, def: bool) -> OptResult<bool> {
        Ok(self.bool(key)?.unwrap_or(def))
    }
    pub fn flag(&self, key: &str) -> OptResult<bool> {
        self.bool_or(key, false)
    }

    pub fn str_list(&self, key: &str) -> OptResult<Vec<String>> {
        match self.get(key) {
            None => Ok(Vec::new()),
            Some(Value::Seq(items)) => items
                .iter()
                .enumerate()
                .filter(|(_, v)| !v.is_null())
                .map(|(i, v)| to_string(&format!("{key}[{i}]"), v))
                .collect(),
            Some(v) => Err(OptError(format!("'{key}' source data must be an array or slice, got {}", v.type_name()))),
        }
    }
    pub fn int_list(&self, key: &str) -> OptResult<Vec<i64>> {
        match self.get(key) {
            None => Ok(Vec::new()),
            Some(Value::Seq(items)) => items
                .iter()
                .enumerate()
                .map(|(i, v)| to_int(&format!("{key}[{i}]"), v))
                .collect(),
            Some(v) => Err(OptError(format!("'{key}' source data must be an array or slice, got {}", v.type_name()))),
        }
    }

    /// Nested mapping, `None` when absent.
    pub fn map(&self, key: &str) -> OptResult<Option<Opts<'a>>> {
        match self.get(key) {
            None => Ok(None),
            Some(Value::Map(m)) => Ok(Some(Opts { map: m })),
            Some(v) => Err(OptError(format!("'{key}' expected a map, got '{}'", v.type_name()))),
        }
    }
    pub fn map_or_empty(&self, key: &str) -> OptResult<Opts<'a>> {
        Ok(self.map(key)?.unwrap_or(Opts { map: &EMPTY }))
    }
    pub fn seq(&self, key: &str) -> OptResult<Option<&'a [Value]>> {
        match self.get(key) {
            None => Ok(None),
            Some(Value::Seq(s)) => Ok(Some(s)),
            Some(v) => Err(OptError(format!("'{key}' source data must be an array or slice, got {}", v.type_name()))),
        }
    }
    /// `map[string]string` field.
    pub fn string_map(&self, key: &str) -> OptResult<Vec<(String, String)>> {
        let Some(m) = self.map(key)? else { return Ok(Vec::new()) };
        let mut out = Vec::new();
        for (k, v) in m.map {
            let ks = to_string(key, k)?;
            if v.is_null() {
                out.push((ks, String::new()));
                continue;
            }
            out.push((ks, to_string(key, v)?));
        }
        Ok(out)
    }
    /// `map[string][]string` field (e.g. `http-opts.headers`).
    pub fn string_list_map(&self, key: &str) -> OptResult<Vec<(String, Vec<String>)>> {
        let Some(m) = self.map(key)? else { return Ok(Vec::new()) };
        let mut out = Vec::new();
        for (k, v) in m.map {
            let ks = to_string(key, k)?;
            let vals = match v {
                Value::Seq(items) => items.iter().map(|i| to_string(key, i)).collect::<OptResult<Vec<_>>>()?,
                Value::Null => Vec::new(),
                other => return Err(OptError(format!("'{key}.{ks}' source data must be an array or slice, got {}", other.type_name()))),
            };
            out.push((ks, vals));
        }
        Ok(out)
    }
}

pub fn to_string(name: &str, v: &Value) -> OptResult<String> {
    Ok(match v {
        Value::Str(s) => s.clone(),
        Value::Int(i) => i.to_string(),
        Value::Uint(u) => u.to_string(),
        Value::Float(f) => go_format_float_e(*f),
        Value::Null => String::new(),
        other => {
            return Err(OptError(format!(
                "'{name}' expected type 'string', got unconvertible type '{}'",
                other.type_name()
            )))
        }
    })
}

pub fn to_int(name: &str, v: &Value) -> OptResult<i64> {
    Ok(match v {
        Value::Int(i) => *i,
        Value::Uint(u) => *u as i64,
        Value::Float(f) => *f as i64,
        Value::Str(s) => go_parse_int(s).ok_or_else(|| OptError(format!("cannot parse '{name}' as int: {s}")))?,
        Value::Null => 0,
        other => {
            return Err(OptError(format!(
                "'{name}' expected type 'int', got unconvertible type '{}'",
                other.type_name()
            )))
        }
    })
}

pub fn to_uint(name: &str, v: &Value) -> OptResult<u64> {
    Ok(match v {
        Value::Int(i) => *i as u64,
        Value::Uint(u) => *u,
        Value::Float(f) => *f as u64,
        Value::Str(s) => go_parse_uint(s).ok_or_else(|| OptError(format!("cannot parse '{name}' as int: {s}")))?,
        Value::Null => 0,
        other => {
            return Err(OptError(format!(
                "'{name}' expected type 'uint', got unconvertible type '{}'",
                other.type_name()
            )))
        }
    })
}

pub fn to_float(name: &str, v: &Value) -> OptResult<f64> {
    Ok(match v {
        Value::Int(i) => *i as f64,
        Value::Uint(u) => *u as f64,
        Value::Float(f) => *f,
        Value::Str(s) => s.parse::<f64>().map_err(|_| OptError(format!("cannot parse '{name}' as int: {s}")))?,
        Value::Null => 0.0,
        other => {
            return Err(OptError(format!(
                "'{name}' expected type 'float64', got unconvertible type '{}'",
                other.type_name()
            )))
        }
    })
}

pub fn to_bool(name: &str, v: &Value) -> OptResult<bool> {
    Ok(match v {
        Value::Bool(b) => *b,
        Value::Int(i) => *i != 0,
        Value::Uint(u) => *u != 0,
        Value::Null => false,
        other => {
            return Err(OptError(format!(
                "'{name}' expected type 'bool', got unconvertible type '{}'",
                other.type_name()
            )))
        }
    })
}

/// Go `strconv.FormatFloat(f, 'E', -1, 64)`.
pub fn go_format_float_e(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "+Inf".into() } else { "-Inf".into() };
    }
    let s = format!("{:E}", f); // e.g. 1.5E0, 1E-7
    let (mant, exp) = s.split_once('E').unwrap();
    let exp: i32 = exp.parse().unwrap();
    let sign = if exp < 0 { '-' } else { '+' };
    format!("{mant}E{sign}{:02}", exp.abs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::parse_yaml;

    #[test]
    fn lookup_and_weak_types() {
        let v = parse_yaml("Server: a\nskip_cert_verify: 1\nport: '443'\nalpn: [h2, 1]\nf: 1.5\n").unwrap();
        let o = Opts::new(&v);
        assert_eq!(o.req_str("server").unwrap(), "a");
        assert!(o.flag("skip-cert-verify").unwrap());
        assert_eq!(o.req_port("port").unwrap(), 443);
        assert_eq!(o.str_list("alpn").unwrap(), vec!["h2", "1"]);
        assert_eq!(o.string("f").unwrap(), "1.5E+00");
        assert!(o.req_str("password").is_err());
    }
}
