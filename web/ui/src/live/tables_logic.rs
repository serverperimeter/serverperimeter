//! Pure sums of the "Detail" panel (no elements, no texts).
use super::stream::sig;
use crate::json::{Jx, Value};
use std::cmp::Ordering;
use std::collections::HashSet;
use std::rc::Rc;

/// "slower": the mean time is at least this many times the one before and this many ms more, with this many requests in both.
pub const SLOW_X: f64 = 1.5;
pub const SLOW_MS: f64 = 100.0;
pub const SLOW_N: f64 = 30.0;
/// "silent": at least this many requests before, none now.
pub const SILENT_N: f64 = 20.0;

pub fn stopped(r: &Value) -> f64 {
    r.g("bl").f() + r.g("rl").f()
}
pub fn share(a: f64, b: f64) -> Option<f64> {
    (b > 0.0).then(|| 100.0 * a / b)
}
/// Times are measured only for requests that reached the site: without any there is no time either.
pub fn mean_ms(r: &Value) -> Option<f64> {
    r.g("ms").n().filter(|_| r.g("pass").f() > 0.0)
}
/// "" | slow | silent
pub fn host_flag(r: &Value) -> &'static str {
    let Some(prev) = r.g("prev_n").n() else { return "" };
    if r.g("n").f() == 0.0 && prev >= SILENT_N {
        return "silent";
    }
    let ms = r.g("ms").f();
    let slow = r.g("prev_ms").n().is_some_and(|p| r.g("pass").f() >= SLOW_N && prev >= SLOW_N && ms >= p * SLOW_X && ms - p >= SLOW_MS);
    if slow { "slow" } else { "" }
}
/// Change of the requests in %. `None`: the period before is not known; infinite: it had none.
pub fn change(r: &Value) -> Option<f64> {
    let (n, prev) = (r.g("n").f(), r.g("prev_n").n()?);
    Some(if prev != 0.0 {
        100.0 * (n - prev) / prev
    } else if n != 0.0 {
        f64::INFINITY
    } else {
        0.0
    })
}

/// Value a row is sorted by.
#[derive(Clone, Debug, PartialEq)]
pub enum Key {
    None,
    N(f64),
    S(String),
}
impl From<&Value> for Key {
    fn from(v: &Value) -> Key {
        match v {
            Value::Number(n) => n.as_f64().map_or(Key::None, Key::N),
            v => v.text().into(),
        }
    }
}
impl From<Option<f64>> for Key {
    fn from(v: Option<f64>) -> Key {
        v.filter(|x| !x.is_nan()).map_or(Key::None, Key::N)
    }
}
impl From<String> for Key {
    fn from(s: String) -> Key {
        if s.is_empty() { Key::None } else { Key::S(s) }
    }
}
/// Order of the rows; those without a value stay at the end in both directions, equal ones as the server sent them.
pub fn order(keys: &[Key], down: bool, compare: impl Fn(&str, &str) -> Ordering) -> Vec<usize> {
    let mut l: Vec<usize> = (0..keys.len()).collect();
    l.sort_by(|a, b| {
        let d = match (&keys[*a], &keys[*b]) {
            (Key::None, Key::None) => return Ordering::Equal,
            (Key::None, _) => return Ordering::Greater,
            (_, Key::None) => return Ordering::Less,
            (Key::N(x), Key::N(y)) => x.total_cmp(y),
            (Key::S(x), Key::S(y)) => compare(x, y),
            (Key::N(x), Key::S(y)) => compare(&x.to_string(), y),
            (Key::S(x), Key::N(y)) => compare(x, &y.to_string()),
        };
        if down { d.reverse() } else { d }
    });
    l
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Sort {
    pub c: &'static str,
    pub down: bool,
}
/// A click on a head: natural direction → the other one → the server's order.
pub fn next_sort(now: Option<Sort>, c: &'static str, down: bool) -> Option<Sort> {
    match now {
        Some(s) if s.c == c => (s.down == down).then_some(Sort { c, down: !down }),
        _ => Some(Sort { c, down }),
    }
}

/// Way of one address through the site.
#[derive(Default)]
pub struct Journey {
    pub n: usize,
    pub first: f64,
    pub last: f64,
    pub pages: usize,
    pub e4: usize,
    pub e403: usize,
    pub e5: usize,
    pub uas: Vec<String>,
    pub langs: Vec<String>,
    /// Median of the pauses.
    pub gap: Option<f64>,
    /// The last ones, with the pause before each.
    pub rows: Vec<(Rc<Value>, Option<f64>)>,
}
pub fn journey(a: &[Rc<Value>], b: &[Rc<Value>], max: usize) -> Journey {
    let mut seen = HashSet::new();
    let mut l: Vec<&Rc<Value>> = a.iter().chain(b).filter(|e| seen.insert(sig(e, &["ts", "st", "method", "host", "path", "query"]))).collect();
    let ts = |e: &Value| e.g("ts").f();
    l.sort_by(|a, b| ts(a).total_cmp(&ts(b)));
    let (Some(first), Some(last)) = (l.first(), l.last()) else { return Journey::default() };
    let gaps: Vec<f64> = l.windows(2).map(|w| ts(w[1]) - ts(w[0])).collect();
    let mut s = gaps.clone();
    s.sort_by(f64::total_cmp);
    let h = s.len() / 2;
    let gap = match s.len() {
        0 => None,
        n if n % 2 == 1 => Some(s[h]),
        _ => Some((s[h - 1] + s[h]) / 2.0),
    };
    let mut o = Journey { n: l.len(), first: ts(first), last: ts(last), gap, ..Journey::default() };
    let mut pages = HashSet::new();
    for e in &l {
        match e.g("st").i() {
            500.. => o.e5 += 1,
            403 => o.e403 += 1,
            400.. => o.e4 += 1,
            _ => {}
        }
        pages.insert((e.g("host").s(), e.g("path").s()));
        let (ua, al) = (e.g("ua").s(), e.g("al").s());
        if !o.uas.iter().any(|x| x == ua) {
            o.uas.push(ua.into())
        }
        if !al.is_empty() && al != "-" && !o.langs.iter().any(|x| x == al) {
            o.langs.push(al.into())
        }
    }
    o.pages = pages.len();
    let from = l.len().saturating_sub(max);
    o.rows = (from..l.len()).map(|i| (l[i].clone(), i.checked_sub(1).map(|p| gaps[p]))).collect();
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;
    #[test]
    fn flags_and_change() {
        let r = |n: i64, pass: i64, ms: i64, prev_n: Value, prev_ms: Value| json!({"n": n, "pass": pass, "ms": ms, "prev_n": prev_n, "prev_ms": prev_ms});
        assert_eq!(host_flag(&r(0, 0, 0, json!(20), Value::Null)), "silent");
        assert_eq!(host_flag(&r(50, 50, 300, json!(30), json!(200))), "slow");
        assert_eq!(host_flag(&r(50, 50, 299, json!(30), json!(200))), "");
        assert_eq!(host_flag(&r(0, 0, 0, Value::Null, Value::Null)), "");
        assert_eq!(change(&r(5, 0, 0, json!(0), Value::Null)), Some(f64::INFINITY));
        assert_eq!(change(&r(15, 0, 0, json!(10), Value::Null)), Some(50.0));
        assert_eq!(change(&r(15, 0, 0, Value::Null, Value::Null)), None);
    }
    #[test]
    fn rows_without_a_value_stay_last() {
        let k = [Key::N(1.0), Key::None, Key::N(3.0), Key::N(1.0)];
        assert_eq!(order(&k, false, |a, b| a.cmp(b)), [0, 3, 2, 1]);
        assert_eq!(order(&k, true, |a, b| a.cmp(b)), [2, 0, 3, 1]);
    }
    #[test]
    fn three_clicks() {
        let a = next_sort(None, "n", true);
        let b = next_sort(a, "n", true);
        assert_eq!((a, b, next_sort(b, "n", true)), (Some(Sort { c: "n", down: true }), Some(Sort { c: "n", down: false }), None));
        assert_eq!(next_sort(b, "k", false), Some(Sort { c: "k", down: false }));
    }
    #[test]
    fn journey_joins_two_sources() {
        let e = |ts: f64, st: i64, path: &str| Rc::new(json!({"ts": ts, "st": st, "path": path, "host": "h", "method": "GET", "query": "", "ua": "", "al": "-"}));
        let j = journey(&[e(1.0, 200, "/"), e(5.0, 403, "/a")], &[e(5.0, 403, "/a"), e(2.0, 404, "/"), e(9.0, 502, "/b")], 2);
        assert_eq!((j.n, j.pages, j.e4, j.e403, j.e5, j.gap, j.first, j.last), (4, 3, 1, 1, 1, Some(3.0), 1.0, 9.0));
        assert_eq!(j.rows.iter().map(|x| x.1).collect::<Vec<_>>(), [Some(3.0), Some(4.0)]);
        assert_eq!((j.uas.len(), j.langs.len()), (1, 0));
    }
}
