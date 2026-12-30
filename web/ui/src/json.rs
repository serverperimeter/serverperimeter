//! Reading API answers the way the screens need it: a missing field is `null`, never a panic.
pub use serde_json::{json, Value};

static NULL: Value = Value::Null;

pub trait Jx {
    /// Field of an object; `null` when it is missing or this is no object.
    fn g(&self, k: &str) -> &Value;
    /// Item of an array; `null` when out of range.
    fn at(&self, i: usize) -> &Value;
    /// Text value; "" for anything that is no string.
    fn s(&self) -> &str;
    /// JS `String(v ?? '')`.
    fn text(&self) -> String;
    /// Number, also from numeric text; `None` for null, "" and non-numbers.
    fn n(&self) -> Option<f64>;
    /// Number or 0 (JS `+v || 0`).
    fn f(&self) -> f64;
    fn i(&self) -> i64;
    /// JS truthiness.
    fn on(&self) -> bool;
    fn arr(&self) -> &[Value];
    /// Key/value pairs in the order the server sent them.
    fn entries(&self) -> Vec<(&str, &Value)>;
    fn has(&self, k: &str) -> bool;
}

impl Jx for Value {
    fn g(&self, k: &str) -> &Value {
        self.get(k).unwrap_or(&NULL)
    }
    fn at(&self, i: usize) -> &Value {
        self.get(i).unwrap_or(&NULL)
    }
    fn s(&self) -> &str {
        self.as_str().unwrap_or("")
    }
    fn text(&self) -> String {
        match self {
            Value::Null => String::new(),
            Value::String(s) => s.clone(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.as_i64().map(|i| i.to_string()).unwrap_or_else(|| n.as_f64().unwrap_or(0.0).to_string()),
            Value::Array(a) => a.iter().map(|x| x.text()).collect::<Vec<_>>().join(","),
            Value::Object(_) => self.to_string(),
        }
    }
    fn n(&self) -> Option<f64> {
        match self {
            Value::Number(n) => n.as_f64(),
            Value::String(s) if !s.trim().is_empty() => s.trim().parse().ok(),
            Value::Bool(b) => Some(*b as u8 as f64),
            _ => None,
        }
    }
    fn f(&self) -> f64 {
        self.n().unwrap_or(0.0)
    }
    fn i(&self) -> i64 {
        self.f() as i64
    }
    fn on(&self) -> bool {
        match self {
            Value::Null => false,
            Value::Bool(b) => *b,
            Value::Number(n) => n.as_f64().is_some_and(|x| x != 0.0),
            Value::String(s) => !s.is_empty(),
            _ => true,
        }
    }
    fn arr(&self) -> &[Value] {
        self.as_array().map(Vec::as_slice).unwrap_or(&[])
    }
    fn entries(&self) -> Vec<(&str, &Value)> {
        self.as_object().map(|o| o.iter().map(|(k, v)| (k.as_str(), v)).collect()).unwrap_or_default()
    }
    fn has(&self, k: &str) -> bool {
        self.get(k).is_some()
    }
}
