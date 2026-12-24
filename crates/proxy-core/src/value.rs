//! A YAML document model that resolves plain scalars the way `gopkg.in/yaml.v2`
//! does when it unmarshals into `map[string]any` (YAML 1.1 booleans such as
//! `yes`/`on`, base-prefixed integers, `~` as null, ...). miaospeed hands every
//! node payload to that decoder before mihomo sees it, so matching its typing is
//! what keeps option parsing identical.

use std::collections::HashMap;
use std::fmt;

use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser, Tag};
use yaml_rust2::scanner::{Marker, TScalarStyle};

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    Str(String),
    Seq(Vec<Value>),
    Map(Vec<(Value, Value)>),
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_map(&self) -> Option<&[(Value, Value)]> {
        match self {
            Value::Map(m) => Some(m),
            _ => None,
        }
    }
    pub fn as_seq(&self) -> Option<&[Value]> {
        match self {
            Value::Seq(s) => Some(s),
            _ => None,
        }
    }
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
    /// Map lookup with exact key match only.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_map()?.iter().find(|(k, _)| k.as_str() == Some(key)).map(|(_, v)| v)
    }
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Null => "nil",
            Value::Bool(_) => "bool",
            Value::Int(_) => "int",
            Value::Uint(_) => "uint64",
            Value::Float(_) => "float64",
            Value::Str(_) => "string",
            Value::Seq(_) => "[]interface {}",
            Value::Map(_) => "map[interface {}]interface {}",
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Null => write!(f, "<nil>"),
            Value::Bool(b) => write!(f, "{b}"),
            Value::Int(i) => write!(f, "{i}"),
            Value::Uint(u) => write!(f, "{u}"),
            Value::Float(x) => write!(f, "{x}"),
            Value::Str(s) => write!(f, "{s}"),
            Value::Seq(_) => write!(f, "[...]"),
            Value::Map(_) => write!(f, "map[...]"),
        }
    }
}

/// Parse a YAML document. Returns the first document, or `Value::Null` for an
/// empty input.
pub fn parse_yaml(src: &str) -> Result<Value, String> {
    let mut builder = Builder::default();
    let mut parser = Parser::new_from_str(src);
    parser.load(&mut builder, false).map_err(|e| e.to_string())?;
    if let Some(e) = builder.error {
        return Err(e);
    }
    Ok(builder.doc.unwrap_or(Value::Null))
}

enum Frame {
    Seq(Vec<Value>, usize),
    Map(Vec<(Value, Value)>, Option<Value>, usize),
}

#[derive(Default)]
struct Builder {
    stack: Vec<Frame>,
    anchors: HashMap<usize, Value>,
    doc: Option<Value>,
    done: bool,
    error: Option<String>,
}

impl Builder {
    fn push_value(&mut self, v: Value, anchor: usize) {
        if anchor > 0 {
            self.anchors.insert(anchor, v.clone());
        }
        match self.stack.last_mut() {
            None => {
                if self.doc.is_none() {
                    self.doc = Some(v);
                }
            }
            Some(Frame::Seq(items, _)) => items.push(v),
            Some(Frame::Map(items, key, _)) => {
                if let Some(k) = key.take() {
                    if matches!(&k, Value::Str(s) if s == "<<") {
                        // merge key: merge maps that are not already present
                        let merge = |items: &mut Vec<(Value, Value)>, m: &[(Value, Value)]| {
                            for (mk, mv) in m {
                                if !items.iter().any(|(k, _)| k == mk) {
                                    items.push((mk.clone(), mv.clone()));
                                }
                            }
                        };
                        match &v {
                            Value::Map(m) => merge(items, m),
                            Value::Seq(s) => {
                                for e in s {
                                    if let Value::Map(m) = e {
                                        merge(items, m)
                                    }
                                }
                            }
                            _ => items.push((k, v)),
                        }
                    } else if let Some(slot) = items.iter_mut().find(|(ek, _)| *ek == k) {
                        slot.1 = v;
                    } else {
                        items.push((k, v));
                    }
                } else {
                    *key = Some(v);
                }
            }
        }
    }
}

impl MarkedEventReceiver for Builder {
    fn on_event(&mut self, ev: Event, _mark: Marker) {
        if self.done {
            return;
        }
        match ev {
            Event::DocumentEnd => {
                if self.doc.is_some() {
                    self.done = true;
                }
            }
            Event::SequenceStart(anchor, _) => self.stack.push(Frame::Seq(Vec::new(), anchor)),
            Event::SequenceEnd => {
                if let Some(Frame::Seq(items, anchor)) = self.stack.pop() {
                    self.push_value(Value::Seq(items), anchor);
                }
            }
            Event::MappingStart(anchor, _) => self.stack.push(Frame::Map(Vec::new(), None, anchor)),
            Event::MappingEnd => {
                if let Some(Frame::Map(items, _, anchor)) = self.stack.pop() {
                    self.push_value(Value::Map(items), anchor);
                }
            }
            Event::Scalar(text, style, anchor, tag) => {
                let v = resolve_scalar(&text, style, tag.as_ref());
                self.push_value(v, anchor);
            }
            Event::Alias(id) => {
                let v = self.anchors.get(&id).cloned().unwrap_or(Value::Null);
                self.push_value(v, 0);
            }
            _ => {}
        }
    }
}

fn resolve_scalar(text: &str, style: TScalarStyle, tag: Option<&Tag>) -> Value {
    if let Some(tag) = tag {
        let suffix = tag.suffix.as_str();
        let full = format!("{}{}", tag.handle, suffix);
        let name = if full.starts_with("tag:yaml.org,2002:") {
            &full["tag:yaml.org,2002:".len()..]
        } else if tag.handle == "!!" {
            suffix
        } else {
            ""
        };
        match name {
            "str" => return Value::Str(text.to_string()),
            "int" | "float" | "bool" | "null" => {
                let v = resolve_plain(text);
                return v;
            }
            "binary" => {
                use base64::Engine;
                let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
                if let Ok(b) = base64::engine::general_purpose::STANDARD.decode(clean) {
                    return Value::Str(String::from_utf8_lossy(&b).into_owned());
                }
                return Value::Str(text.to_string());
            }
            _ => {}
        }
    }
    match style {
        TScalarStyle::Plain => resolve_plain(text),
        _ => Value::Str(text.to_string()),
    }
}

fn is_yaml_float(s: &str) -> bool {
    // ^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$
    let b = s.as_bytes();
    let mut i = 0;
    if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
        i += 1;
    }
    let digits = |i: &mut usize| {
        let st = *i;
        while *i < b.len() && b[*i].is_ascii_digit() {
            *i += 1;
        }
        *i - st
    };
    if i < b.len() && b[i] == b'.' {
        i += 1;
        if digits(&mut i) == 0 {
            return false;
        }
    } else {
        if digits(&mut i) == 0 {
            return false;
        }
        if i < b.len() && b[i] == b'.' {
            i += 1;
            digits(&mut i);
        }
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
            i += 1;
        }
        if digits(&mut i) == 0 {
            return false;
        }
    }
    i == b.len()
}

/// Go `strconv.ParseInt(s, 0, 64)` (without underscore support, yaml.v2 strips them first).
pub fn go_parse_int(s: &str) -> Option<i64> {
    let (neg, body) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let u = go_parse_uint_body(body)?;
    if neg {
        if u > (i64::MAX as u64) + 1 {
            None
        } else {
            Some((u as i64).wrapping_neg())
        }
    } else if u > i64::MAX as u64 {
        None
    } else {
        Some(u as i64)
    }
}

pub fn go_parse_uint(s: &str) -> Option<u64> {
    let body = s.strip_prefix('+').unwrap_or(s);
    if s.starts_with('+') {
        // ParseUint does not accept a sign
        return None;
    }
    go_parse_uint_body(body)
}

fn go_parse_uint_body(body: &str) -> Option<u64> {
    if body.is_empty() {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    let (radix, digits) = if let Some(r) = lower.strip_prefix("0x") {
        (16, r)
    } else if let Some(r) = lower.strip_prefix("0b") {
        (2, r)
    } else if let Some(r) = lower.strip_prefix("0o") {
        (8, r)
    } else if lower.len() > 1 && lower.starts_with('0') {
        (8, &lower[1..])
    } else {
        (10, lower.as_str())
    };
    if digits.is_empty() {
        return None;
    }
    u64::from_str_radix(digits, radix).ok()
}

fn resolve_plain(text: &str) -> Value {
    match text {
        "" | "~" | "null" | "Null" | "NULL" => return Value::Null,
        "y" | "Y" | "yes" | "Yes" | "YES" | "on" | "On" | "ON" | "true" | "True" | "TRUE" => {
            return Value::Bool(true)
        }
        "n" | "N" | "no" | "No" | "NO" | "off" | "Off" | "OFF" | "false" | "False" | "FALSE" => {
            return Value::Bool(false)
        }
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => return Value::Float(f64::INFINITY),
        "-.inf" | "-.Inf" | "-.INF" => return Value::Float(f64::NEG_INFINITY),
        ".nan" | ".NaN" | ".NAN" => return Value::Float(f64::NAN),
        _ => {}
    }
    let first = text.as_bytes()[0];
    if first == b'-' || first == b'+' || first == b'.' || first.is_ascii_digit() {
        let plain: String = text.chars().filter(|c| *c != '_').collect();
        if let Some(i) = go_parse_int(&plain) {
            return Value::Int(i);
        }
        if let Some(u) = go_parse_uint(&plain) {
            return Value::Uint(u);
        }
        if is_yaml_float(&plain) {
            if let Ok(f) = plain.parse::<f64>() {
                return Value::Float(f);
            }
        }
        if let Some(rest) = plain.strip_prefix("0b") {
            if let Ok(i) = i64::from_str_radix(rest, 2) {
                return Value::Int(i);
            }
        } else if let Some(rest) = plain.strip_prefix("-0b") {
            if let Ok(i) = i64::from_str_radix(rest, 2) {
                return Value::Int(-i);
            }
        }
    }
    Value::Str(text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_like_yaml_v2() {
        let v = parse_yaml(
            "name: n\nport: 0x1BB\nudp: yes\ntls: 'true'\nf: 1.5\noct: 0777\nnul: ~\nlist: [a, 1]\nm: {k: v}\n",
        )
        .unwrap();
        assert_eq!(v.get("port"), Some(&Value::Int(443)));
        assert_eq!(v.get("udp"), Some(&Value::Bool(true)));
        assert_eq!(v.get("tls"), Some(&Value::Str("true".into())));
        assert_eq!(v.get("f"), Some(&Value::Float(1.5)));
        assert_eq!(v.get("oct"), Some(&Value::Int(511)));
        assert_eq!(v.get("nul"), Some(&Value::Null));
        assert_eq!(v.get("list").unwrap().as_seq().unwrap().len(), 2);
        assert_eq!(v.get("m").unwrap().get("k"), Some(&Value::Str("v".into())));
    }

    #[test]
    fn anchors_and_merge() {
        let v = parse_yaml("a: &x {p: 1}\nb:\n  <<: *x\n  q: 2\n").unwrap();
        let b = v.get("b").unwrap();
        assert_eq!(b.get("p"), Some(&Value::Int(1)));
        assert_eq!(b.get("q"), Some(&Value::Int(2)));
    }
}
