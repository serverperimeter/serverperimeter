//! Small things many modules need: numbers as the interface has always had them, counting, texts cut to size, paths
//! with their changing parts taken out.

use indexmap::IndexMap;
use regex::Regex;
use std::sync::LazyLock;

/// Rounded to `places` decimals, an exact tie going to the even digit.
pub fn r(x: f64, places: usize) -> f64 {
    format!("{x:.places$}").parse().unwrap_or(x)
}

pub fn whole(x: f64) -> i64 {
    r(x, 0) as i64
}

/// 12345.6 → "12.346"
pub fn thousands(x: f64) -> String {
    let digits = whole(x).to_string();
    let (sign, digits) = digits.strip_prefix('-').map_or(("", digits.as_str()), |d| ("-", d));
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push('.');
        }
        out.push(c);
    }
    format!("{sign}{out}")
}

pub fn short(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { s.chars().take(n - 1).chain(['…']).collect() }
}

/// Keys by count, largest first; equal counts stay in first-seen order.
pub fn most_common<K: Clone>(m: &IndexMap<K, u64>) -> Vec<(K, u64)> {
    let mut v: Vec<(K, u64)> = m.iter().map(|(k, n)| (k.clone(), *n)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1));
    v
}

pub fn bump<K: std::hash::Hash + Eq>(m: &mut IndexMap<K, u64>, k: K) {
    *m.entry(k).or_insert(0) += 1;
}

/// The time zone the threat comparisons count their days in.
pub fn threat_zone(db: &crate::db::Db) -> jiff::tz::TimeZone {
    let v = db.setting("incidents").unwrap_or_default();
    jiff::tz::TimeZone::get(v["tz"].as_str().unwrap_or("Europe/Istanbul")).unwrap_or_else(|_| jiff::tz::TimeZone::system())
}

/// The start of the day `t` lies in, in that time zone.
pub fn day_start(t: f64, tz: &jiff::tz::TimeZone) -> f64 {
    let of = |t: f64| jiff::Timestamp::from_second(t.floor() as i64).ok()?.to_zoned(tz.clone()).start_of_day().ok();
    of(t).map_or(t, |z| z.timestamp().as_second() as f64)
}

static HEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-fA-F]{16,}$").unwrap());
static UUID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$").unwrap());

fn digits(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || (!c.is_ascii() && c.is_numeric()))
}

/// The path with what changes from request to request taken out: a number → `{n}`, a long hex string or UUID → `{h}`.
pub fn norm_path(p: &str) -> String {
    let segs: Vec<&str> = p.split('/').map(|s| if digits(s) { "{n}" } else if s.len() >= 16 && (HEX.is_match(s) || UUID.is_match(s)) { "{h}" } else { s }).collect();
    let v = segs.join("/");
    if v.is_empty() { "/".into() } else { v }
}

/// The text as an expression that matches it and nothing else.
pub fn literal(s: &str) -> String {
    s.chars().flat_map(|c| if r".^$*+?()[]{}|\".contains(c) { vec!['\\', c] } else { vec![c] }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_and_texts() {
        assert_eq!((r(6.25, 1), r(0.125, 2), whole(2.5), whole(3.5), whole(0.5)), (6.2, 0.12, 2, 4, 0));
        assert_eq!((thousands(1234567.4), thousands(999.5), short("abcdef", 4)), ("1.234.567".to_string(), "1.000".to_string(), "abc…".to_string()));
        assert_eq!((norm_path("/urun/123/0123456789abcdef0/x"), norm_path(""), norm_path("/a/9f8b6c1e-1111-2222-3333-444455556666")), ("/urun/{n}/{h}/x".to_string(), "/".to_string(), "/a/{h}".to_string()));
        assert_eq!(literal("a.b/c"), r"a\.b/c");
    }
}
