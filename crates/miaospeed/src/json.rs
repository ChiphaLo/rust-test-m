//! JSON output with the exact byte layout of Go's `encoding/json` (gorilla
//! `WriteJSON`) and json-iterator's `ConfigDefault` (`MarshalToString`).

use std::fmt::Write as _;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dialect {
    /// encoding/json
    Std,
    /// json-iterator ConfigDefault
    Iter,
}

/// Raised for NaN/Inf, which both Go encoders refuse.
#[derive(Debug)]
pub struct Unsupported;

pub struct Writer {
    pub out: String,
    pub dialect: Dialect,
    first: Vec<bool>,
    pending_key: bool,
    pub failed: bool,
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Stand-in for one invalid UTF-8 byte of an input text: Go keeps such bytes
/// and writes each one back as `\ufffd`.
pub const INVALID_MARK: char = '\u{FDD0}';

pub fn mark_invalid_utf8(mut b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    loop {
        match std::str::from_utf8(b) {
            Ok(s) => {
                out.push_str(s);
                return out;
            }
            Err(e) => {
                let (ok, rest) = b.split_at(e.valid_up_to());
                out.push_str(unsafe { std::str::from_utf8_unchecked(ok) });
                out.push(INVALID_MARK);
                b = &rest[1..];
            }
        }
    }
}

pub fn append_quoted(out: &mut String, s: &str, d: Dialect) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' => u4(out, c as u32),
            '\u{8}' if d == Dialect::Std => out.push_str("\\b"),
            '\u{c}' if d == Dialect::Std => out.push_str("\\f"),
            '\u{2028}' | '\u{2029}' => u4(out, c as u32),
            INVALID_MARK => out.push_str("\\ufffd"),
            c if (c as u32) < 0x20 => u4(out, c as u32),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn u4(out: &mut String, v: u32) {
    out.push_str("\\u");
    for sh in [12, 8, 4, 0] {
        out.push(HEX[((v >> sh) & 0xf) as usize] as char);
    }
}

/// Go float formatting for json output (`bits` = 32 or 64).
pub fn format_float(v: f64, bits: u32, d: Dialect) -> Result<String, Unsupported> {
    if v.is_nan() || v.is_infinite() {
        return Err(Unsupported);
    }
    let abs = v.abs();
    let sci = abs != 0.0
        && if bits == 32 {
            let a = abs as f32;
            a < 1e-6 || a >= 1e21
        } else {
            abs < 1e-6 || abs >= 1e21
        };
    if !sci {
        return Ok(if bits == 32 { format!("{}", v as f32) } else { format!("{}", v) });
    }
    let s = if bits == 32 { format!("{:e}", v as f32) } else { format!("{:e}", v) };
    let (mant, exp) = s.split_once('e').unwrap();
    let e: i32 = exp.parse().unwrap();
    let sign = if e < 0 { '-' } else { '+' };
    let mut out = format!("{mant}e{sign}{:02}", e.abs());
    if d == Dialect::Std {
        let b = out.as_bytes();
        let n = b.len();
        if n >= 4 && b[n - 4] == b'e' && b[n - 3] == b'-' && b[n - 2] == b'0' {
            let last = out.pop().unwrap();
            out.pop();
            out.push(last);
        }
    }
    Ok(out)
}

impl Writer {
    pub fn new(d: Dialect) -> Writer {
        Writer { out: String::with_capacity(256), dialect: d, first: Vec::new(), pending_key: false, failed: false }
    }
    fn sep(&mut self) {
        if let Some(f) = self.first.last_mut() {
            if *f {
                *f = false;
            } else {
                self.out.push(',');
            }
        }
    }
    pub fn begin_object(&mut self) -> &mut Self {
        self.value_prefix();
        self.out.push('{');
        self.first.push(true);
        self
    }
    pub fn end_object(&mut self) -> &mut Self {
        self.first.pop();
        self.out.push('}');
        self
    }
    pub fn begin_array(&mut self) -> &mut Self {
        self.value_prefix();
        self.out.push('[');
        self.first.push(true);
        self
    }
    pub fn end_array(&mut self) -> &mut Self {
        self.first.pop();
        self.out.push(']');
        self
    }
    pub fn key(&mut self, k: &str) -> &mut Self {
        self.sep();
        append_quoted(&mut self.out, k, self.dialect);
        self.out.push(':');
        self.pending_key = true;
        self
    }
    fn value_prefix(&mut self) {
        if self.pending_key {
            self.pending_key = false;
        } else {
            self.sep();
        }
    }
    pub fn string(&mut self, s: &str) -> &mut Self {
        self.value_prefix();
        append_quoted(&mut self.out, s, self.dialect);
        self
    }
    pub fn raw(&mut self, s: &str) -> &mut Self {
        self.value_prefix();
        self.out.push_str(s);
        self
    }
    pub fn int(&mut self, v: i64) -> &mut Self {
        self.value_prefix();
        let _ = write!(self.out, "{v}");
        self
    }
    pub fn uint(&mut self, v: u64) -> &mut Self {
        self.value_prefix();
        let _ = write!(self.out, "{v}");
        self
    }
    pub fn boolean(&mut self, v: bool) -> &mut Self {
        self.value_prefix();
        self.out.push_str(if v { "true" } else { "false" });
        self
    }
    pub fn null(&mut self) -> &mut Self {
        self.value_prefix();
        self.out.push_str("null");
        self
    }
    pub fn float(&mut self, v: f64, bits: u32) -> &mut Self {
        self.value_prefix();
        match format_float(v, bits, self.dialect) {
            Ok(s) => self.out.push_str(&s),
            Err(_) => {
                self.failed = true;
                self.out.push('0');
            }
        }
        self
    }
    /// Opens an object as the value of a key.
    pub fn obj(&mut self) -> &mut Self {
        self.value_prefix();
        self.out.push('{');
        self.first.push(true);
        self
    }
    pub fn arr(&mut self) -> &mut Self {
        self.value_prefix();
        self.out.push('[');
        self.first.push(true);
        self
    }
    pub fn str_array(&mut self, v: Option<&[String]>) -> &mut Self {
        match v {
            None => self.null(),
            Some(items) => {
                self.arr();
                for s in items {
                    self.string(s);
                }
                self.end_array()
            }
        }
    }
    pub fn finish(self) -> Result<String, Unsupported> {
        if self.failed {
            Err(Unsupported)
        } else {
            Ok(self.out)
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats() {
        assert_eq!(format_float(1.5, 64, Dialect::Std).unwrap(), "1.5");
        assert_eq!(format_float(1e-7, 64, Dialect::Std).unwrap(), "1e-7");
        assert_eq!(format_float(1e-7, 64, Dialect::Iter).unwrap(), "1e-07");
        assert_eq!(format_float(1e21, 64, Dialect::Std).unwrap(), "1e+21");
        assert_eq!(format_float(100.0, 64, Dialect::Std).unwrap(), "100");
        assert_eq!(format_float(0.1f32 as f64, 32, Dialect::Iter).unwrap(), "0.1");
        assert_eq!(format_float(33.3333, 64, Dialect::Iter).unwrap(), "33.3333");
    }

    #[test]
    fn writer_shape() {
        let mut w = Writer::new(Dialect::Std);
        w.begin_object().key("A").string("<x>").key("B").arr().int(1).int(2).end_array().key("C").obj().key("D").null().end_object().end_object();
        assert_eq!(w.finish().unwrap(), r#"{"A":"\u003cx\u003e","B":[1,2],"C":{"D":null}}"#);
    }
}
