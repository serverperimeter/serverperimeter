//! Formatting (in the language of the panel), time in the panel's zone, countries, addresses and networks.
use crate::dom::*;
use crate::i18n::{display_name, lang, locale, locale_arr, t, tf};
use crate::json::{Jx, Value};
use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use wasm_bindgen::{JsCast, JsValue};

pub fn esc(s: impl AsRef<str>) -> String {
    let s = s.as_ref();
    if !s.contains(['&', '<', '>', '"', '\'']) {
        return s.to_string();
    }
    let mut o = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}
/// Escaped text of a JSON value (`esc(v ?? '')`).
pub fn ev(v: &Value) -> String {
    esc(v.text())
}
/// Escaped translation.
pub fn te(key: &str) -> String {
    esc(t(key))
}

// ---------- numbers ----------
/// Anything that may be a number; missing or not a number prints as "—".
pub struct Num(pub Option<f64>);
macro_rules! num { ($($t:ty)*) => { $(impl From<$t> for Num { fn from(v: $t) -> Num { Num(Some(v as f64)) } })* } }
num!(i32 i64 u32 u64 usize u8 u16);
impl From<f64> for Num {
    fn from(v: f64) -> Num {
        Num(Some(v).filter(|x| !x.is_nan()))
    }
}
impl From<Option<f64>> for Num {
    fn from(v: Option<f64>) -> Num {
        Num(v.filter(|x| !x.is_nan()))
    }
}
impl From<&Value> for Num {
    fn from(v: &Value) -> Num {
        Num(v.n())
    }
}

thread_local! {
    static SEP: OnceCell<(String, String)> = const { OnceCell::new() };
}
fn part(parts: &js_sys::Array, kind: &str) -> Option<String> {
    parts.iter().find(|p| js_sys::Reflect::get(p, &"type".into()).ok().and_then(|v| v.as_string()).as_deref() == Some(kind)).and_then(|p| js_sys::Reflect::get(&p, &"value".into()).ok()?.as_string())
}
/// (group, decimal) separators of the language.
pub fn separators() -> (String, String) {
    SEP.with(|s| {
        s.get_or_init(|| {
            let parts = js_sys::Intl::NumberFormat::new(&locale_arr(), &js_sys::Object::new()).format_to_parts(12345.6);
            (part(&parts, "group").unwrap_or_default(), part(&parts, "decimal").unwrap_or_else(|| ".".into()))
        })
        .clone()
    })
}
/// Rounds half away from zero, as Intl does; Rust's formatter rounds exact halves to even.
fn fixed(a: f64, digits: usize) -> String {
    let tie = (a * 2f64.powi(digits as i32 + 1)).fract() == 0.0 && (a * 10f64.powi(digits as i32)).fract() == 0.5;
    let a = if tie { ((a * 10f64.powi(digits as i32)).floor() + 1.0) / 10f64.powi(digits as i32) } else { a };
    format!("{a:.digits$}")
}
pub fn num_in(n: f64, min: usize, max: usize, group: &str, dec: &str) -> String {
    if n.is_infinite() {
        return if n < 0.0 { "-∞".into() } else { "∞".into() };
    }
    let s = fixed(n.abs(), max);
    let (int, frac) = s.split_once('.').unwrap_or((&s, ""));
    let mut frac = frac.to_string();
    while frac.len() > min && frac.ends_with('0') {
        frac.pop();
    }
    let mut out = String::with_capacity(int.len() * 2 + 4);
    if n < 0.0 && (int != "0" || !frac.is_empty()) {
        out.push('-');
    }
    for (i, c) in int.chars().enumerate() {
        if i > 0 && (int.len() - i) % 3 == 0 {
            out.push_str(group);
        }
        out.push(c);
    }
    if !frac.is_empty() {
        out.push_str(dec);
        out.push_str(&frac);
    }
    out
}
fn nf(n: f64, min: usize, max: usize) -> String {
    let (g, d) = separators();
    num_in(n, min, max, &g, &d)
}
const DASH: &str = "—";
/// Whole number.
pub fn fmt(v: impl Into<Num>) -> String {
    v.into().0.map(|n| nf(n, 0, 0)).unwrap_or_else(|| DASH.into())
}
/// Up to one decimal.
pub fn fmt1(v: impl Into<Num>) -> String {
    v.into().0.map(|n| nf(n, 0, 1)).unwrap_or_else(|| DASH.into())
}
/// Exactly `digits` decimals.
pub fn fmt_n(v: impl Into<Num>, digits: usize) -> String {
    v.into().0.map(|n| nf(n, digits, digits)).unwrap_or_else(|| DASH.into())
}
pub fn compact(v: impl Into<Num>) -> String {
    let Some(n) = v.into().0 else { return DASH.into() };
    match n.abs() {
        a if a >= 1e9 => nf(n / 1e9, 0, 1) + "G",
        a if a >= 1e6 => nf(n / 1e6, 0, 1) + "M",
        a if a >= 1e4 => nf(n / 1e3, 0, 0) + "k",
        a if a >= 1e3 => nf(n / 1e3, 0, 1) + "k",
        _ => nf(n, 0, 1),
    }
}
pub fn pct(v: impl Into<Num>) -> String {
    match v.into().0 {
        None => DASH.into(),
        Some(n) if n > 0.0 && n < 0.1 => format!("<{}%", nf(0.1, 0, 1)),
        Some(n) => nf(n, 0, 1) + "%",
    }
}
/// Short unit name: s, min, h, d.
pub fn unit(k: &str) -> String {
    t(&format!("core.unit.{k}"))
}
pub fn msf(v: impl Into<Num>) -> String {
    match v.into().0 {
        None => DASH.into(),
        Some(n) if n >= 1000.0 => format!("{} {}", nf(n / 1000.0, 0, 1), unit("s")),
        Some(n) => nf(n, 0, 0) + " ms",
    }
}
pub fn bytesf(v: impl Into<Num>) -> String {
    let Some(mut n) = v.into().0 else { return DASH.into() };
    let u = ["B", "KB", "MB", "GB", "TB"];
    let mut i = 0;
    while n >= 1024.0 && i < u.len() - 1 {
        n /= 1024.0;
        i += 1;
    }
    format!("{} {}", nf(n, 0, (i > 0) as usize), u[i])
}

// ---------- time (epoch seconds; milliseconds and ISO text are understood too) ----------
pub fn now() -> f64 {
    now_ms() / 1000.0
}
pub struct When(pub Option<f64>);
impl From<f64> for When {
    fn from(v: f64) -> When {
        When(Some(if v > 1e12 { v / 1000.0 } else { v }).filter(|x| !x.is_nan()))
    }
}
impl From<i64> for When {
    fn from(v: i64) -> When {
        (v as f64).into()
    }
}
impl From<Option<f64>> for When {
    fn from(v: Option<f64>) -> When {
        v.map(When::from).unwrap_or(When(None))
    }
}
impl From<&str> for When {
    fn from(s: &str) -> When {
        if s.is_empty() {
            return When(None);
        }
        match s.parse::<f64>() {
            Ok(n) => n.into(),
            Err(_) => When(Some(js_sys::Date::parse(s) / 1000.0).filter(|x| !x.is_nan())),
        }
    }
}
impl From<&Value> for When {
    fn from(v: &Value) -> When {
        match v {
            Value::String(s) => s.as_str().into(),
            v => v.as_f64().into(),
        }
    }
}
pub fn to_epoch(v: impl Into<When>) -> Option<f64> {
    v.into().0
}

fn obj(p: &[(&str, &str)]) -> js_sys::Object {
    let o = js_sys::Object::new();
    for (k, v) in p {
        let _ = js_sys::Reflect::set(&o, &(*k).into(), &(*v).into());
    }
    o
}
/// `Intl.DateTimeFormat`; `None` for an unknown zone.
fn intl_date(loc: &str, opts: &js_sys::Object) -> Option<js_sys::Object> {
    let intl = js_sys::Reflect::get(&js_sys::global(), &"Intl".into()).ok()?;
    let ctor: js_sys::Function = js_sys::Reflect::get(&intl, &"DateTimeFormat".into()).ok()?.dyn_into().ok()?;
    js_sys::Reflect::construct(&ctor, &js_sys::Array::of2(&loc.into(), opts)).ok()?.dyn_into().ok()
}
fn zone_ok(z: &str) -> bool {
    !z.is_empty() && intl_date("en", &obj(&[("timeZone", z)])).is_some()
}
thread_local! {
    static ZONES: OnceCell<(String, String)> = const { OnceCell::new() };
    static DATES: RefCell<HashMap<String, js_sys::Function>> = RefCell::default();
    static OFFSETS: RefCell<HashMap<(String, i64), f64>> = RefCell::default();
    static CC: RefCell<HashMap<String, String>> = RefCell::default();
}
fn zones() -> (String, String) {
    ZONES.with(|z| {
        z.get_or_init(|| {
            let server = Some(body().data("server-tz")).filter(|z| zone_ok(z)).unwrap_or_else(|| "UTC".into());
            (Some(body().data("tz")).filter(|z| zone_ok(z)).unwrap_or_else(|| server.clone()), server)
        })
        .clone()
    })
}
/// Zone the panel shows times in (Settings).
pub fn tz() -> String {
    zones().0
}
/// Zone of the server; daily summaries are grouped by it.
pub fn server_tz() -> String {
    zones().1
}
/// Formats with `Intl.DateTimeFormat` in the panel's language and zone; the formatter is built once per option set.
/// Give `timeZone` in `opts` to use another zone.
pub fn date_fmt(epoch: f64, opts: &[(&str, &str)]) -> String {
    let key = format!("{opts:?}");
    let f = DATES.with_borrow_mut(|m| {
        m.entry(key)
            .or_insert_with(|| {
                let o = obj(&[("timeZone", &tz()), ("hourCycle", "h23")]);
                for (k, v) in opts {
                    let _ = js_sys::Reflect::set(&o, &(*k).into(), &(*v).into());
                }
                let d = intl_date(&locale(), &o).expect("date format");
                js_sys::Reflect::get(&d, &"format".into()).expect("format").unchecked_into()
            })
            .clone()
    });
    f.call1(&JsValue::NULL, &(epoch * 1000.0).into()).ok().and_then(|v| v.as_string()).unwrap_or_default()
}
const D2: &str = "2-digit";
fn via(v: When, f: impl FnOnce(f64) -> String) -> String {
    v.0.map(f).unwrap_or_else(|| DASH.into())
}
/// 21:26:05
pub fn hms(v: impl Into<When>) -> String {
    via(v.into(), |s| {
        let x = tz_parts(s, None);
        format!("{:02}:{:02}:{:02}", x.h, x.mi, x.s)
    })
}
/// 21:26
pub fn hm(v: impl Into<When>) -> String {
    via(v.into(), |s| {
        let x = tz_parts(s, None);
        format!("{:02}:{:02}", x.h, x.mi)
    })
}
/// 30/11 21:26:05
pub fn dtf(v: impl Into<When>) -> String {
    via(v.into(), |s| date_fmt(s, &[("day", D2), ("month", D2), ("hour", D2), ("minute", D2), ("second", D2)]))
}
/// 30/11 21:26
pub fn dtm(v: impl Into<When>) -> String {
    via(v.into(), |s| date_fmt(s, &[("day", D2), ("month", D2), ("hour", D2), ("minute", D2)]))
}
/// 30/11
pub fn dayf(v: impl Into<When>) -> String {
    via(v.into(), |s| date_fmt(s, &[("day", D2), ("month", D2)]))
}
/// 30/11/2026 21:26:05
pub fn dtfull(v: impl Into<When>) -> String {
    via(v.into(), |s| date_fmt(s, &[("day", D2), ("month", D2), ("year", "numeric"), ("hour", D2), ("minute", D2), ("second", D2)]))
}
fn round(v: f64) -> f64 {
    (v + 0.5).floor()
}
/// "5 min ago"
pub fn ago(v: impl Into<When>) -> String {
    via(v.into(), |s| {
        let d = now() - s;
        let span = if d < 60.0 {
            format!("{} {}", round(d).max(0.0), unit("s"))
        } else if d < 3600.0 {
            format!("{} {}", round(d / 60.0), unit("min"))
        } else if d < 86400.0 {
            format!("{} {}", round(d / 3600.0), unit("h"))
        } else {
            tf("core.unit.days", &[("n", &round(d / 86400.0))])
        };
        tf("core.time.ago", &[("v", &span)])
    })
}
fn dhms(sec: f64) -> (i64, i64, i64, i64) {
    let d = sec as i64;
    (d / 86400, d % 86400 / 3600, d % 3600 / 60, d % 60)
}
/// Time left until `v`; no end = permanent.
pub fn leftf(v: impl Into<When>) -> String {
    let Some(s) = v.into().0 else { return t("core.time.permanent") };
    let d = round(s - now());
    if d <= 0.0 {
        return t("core.time.expired");
    }
    match dhms(d) {
        (0, 0, 0, s) => format!("{s} {}", unit("s")),
        (0, 0, m, s) => format!("{m} {} {s} {}", unit("min"), unit("s")),
        (0, h, m, _) => format!("{h} {} {m} {}", unit("h"), unit("min")),
        (d, h, ..) => format!("{d} {} {h} {}", unit("d"), unit("h")),
    }
}
/// Seconds as "3 min", "2 h 5 min", "4 d 2 h".
pub fn spanf(v: impl Into<Num>) -> String {
    let Some(sec) = v.into().0 else { return DASH.into() };
    match dhms(round(sec).max(0.0)) {
        (0, 0, 0, s) => format!("{s} {}", unit("s")),
        (0, 0, m, _) => format!("{m} {}", unit("min")),
        (0, h, 0, _) => format!("{h} {}", unit("h")),
        (0, h, m, _) => format!("{h} {} {m} {}", unit("h"), unit("min")),
        (d, 0, ..) => format!("{d} {}", unit("d")),
        (d, h, ..) => format!("{d} {} {h} {}", unit("d"), unit("h")),
    }
}

/// Seconds between the zone (default: the panel's) and UTC at that moment, summer time included.
/// Changes only on quarter hours, so it is asked from the browser once per quarter hour.
pub fn tz_offset(epoch: f64, zone: Option<&str>) -> f64 {
    let zone = zone.map(String::from).unwrap_or_else(tz);
    let slot = (epoch / 900.0).floor() as i64;
    let key = (zone, slot);
    if let Some(v) = OFFSETS.with_borrow(|m| m.get(&key).copied()) {
        return v;
    }
    let at = slot as f64 * 900.0;
    let n = "numeric";
    let o = obj(&[("timeZone", &key.0), ("hourCycle", "h23"), ("year", n), ("month", n), ("day", n), ("hour", n), ("minute", n), ("second", n)]);
    let v = intl_date("en-US", &o)
        .and_then(|f| {
            let g: js_sys::Function = js_sys::Reflect::get(&f, &"formatToParts".into()).ok()?.dyn_into().ok()?;
            let p: js_sys::Array = g.call1(&f, &(at * 1000.0).into()).ok()?.dyn_into().ok()?;
            let x = |k: &str| part(&p, k).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
            Some(days(x("year"), x("month"), x("day")) as f64 * 86400.0 + (x("hour") * 3600 + x("minute") * 60 + x("second")) as f64 - at)
        })
        .unwrap_or(0.0);
    OFFSETS.with_borrow_mut(|m| {
        if m.len() > 20_000 {
            m.clear();
        }
        m.insert(key, v);
    });
    v
}
/// Days since 1970-01-01 of a calendar date.
pub fn days(y: i64, m: i64, d: i64) -> i64 {
    let (y, m) = (y + (m - 1).div_euclid(12), (m - 1).rem_euclid(12) + 1);
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Parts {
    pub y: i64,
    pub mo: i64,
    pub d: i64,
    pub h: i64,
    pub mi: i64,
    pub s: i64,
    /// 0 = Monday
    pub dow: i64,
}
pub fn civil(sec: f64) -> Parts {
    let sec = sec.floor() as i64;
    let (day, r) = (sec.div_euclid(86400), sec.rem_euclid(86400));
    let z = day + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    Parts { y: yoe + era * 400 + (mo <= 2) as i64, mo, d: doy - (153 * mp + 2) / 5 + 1, h: r / 3600, mi: r % 3600 / 60, s: r % 60, dow: (day + 3).rem_euclid(7) }
}
pub fn tz_parts(epoch: f64, zone: Option<&str>) -> Parts {
    civil(epoch + tz_offset(epoch, zone))
}
/// Wall clock of the zone → epoch.
pub fn tz_epoch(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64, zone: Option<&str>) -> f64 {
    let wall = (days(y, mo, d) * 86400 + h * 3600 + mi * 60 + s) as f64;
    let guess = wall - tz_offset(wall, zone);
    wall - tz_offset(guess, zone)
}
/// 20261130-2126, for file names.
pub fn tz_stamp(epoch: f64) -> String {
    let x = tz_parts(epoch, None);
    format!("{}{:02}{:02}-{:02}{:02}", x.y, x.mo, x.d, x.h, x.mi)
}
/// 2026-11-30 21:26:05
pub fn tz_full(epoch: f64) -> String {
    let x = tz_parts(epoch, None);
    format!("{}-{:02}-{:02} {:02}:{:02}:{:02}", x.y, x.mo, x.d, x.h, x.mi, x.s)
}
/// Value of `<input type="datetime-local">` in the panel's zone.
pub fn local_input(epoch: f64) -> String {
    let x = tz_parts(epoch, None);
    format!("{}-{:02}-{:02}T{:02}:{:02}", x.y, x.mo, x.d, x.h, x.mi)
}
pub fn from_local_input(v: &str) -> Option<f64> {
    let (d, h) = v.split_once('T')?;
    let d: Vec<i64> = d.split('-').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    let h: Vec<i64> = h.split(':').map(|x| x.split('.').next()?.parse().ok()).collect::<Option<_>>()?;
    (d.len() == 3 && h.len() >= 2).then(|| tz_epoch(d[0], d[1], d[2], h[0], h[1], h.get(2).copied().unwrap_or(0), None))
}

/// Compares text as the language sorts it, numbers by value.
pub fn collate(a: &str, b: &str) -> std::cmp::Ordering {
    thread_local!(static C: OnceCell<js_sys::Function> = const { OnceCell::new() });
    let f = C.with(|c| {
        c.get_or_init(|| {
            let o = obj(&[("sensitivity", "base")]);
            let _ = js_sys::Reflect::set(&o, &"numeric".into(), &true.into());
            js_sys::Intl::Collator::new(&locale_arr(), &o).compare()
        })
        .clone()
    });
    f.call2(&JsValue::NULL, &a.into(), &b.into()).ok().and_then(|v| v.as_f64()).unwrap_or(0.0).total_cmp(&0.0)
}

// ---------- countries ----------
pub fn cc_name(cc: &str) -> String {
    if cc.is_empty() || cc == "-" {
        return t("common.unknown");
    }
    if cc == "--" || cc.chars().count() != 2 {
        return cc.into();
    }
    let k = cc.to_uppercase();
    CC.with_borrow_mut(|m| m.entry(k.clone()).or_insert_with(|| display_name(&lang(), "region", &k).unwrap_or(k)).clone())
}

// ---------- rule durations ----------
pub const DURATIONS: [&str; 9] = ["idle7d", "idle1d", "idle30d", "10m", "15m", "1h", "24h", "7d", "perm"];
pub const DEFAULT_DUR: &str = "idle7d";
pub fn dur_label(k: &str) -> String {
    if DURATIONS.contains(&k) { t(&format!("core.duration.{k}")) } else { k.into() }
}
pub fn dur_options(sel: &str) -> String {
    DURATIONS.iter().map(|k| format!("<option value=\"{k}\"{}>{}</option>", if *k == sel { " selected" } else { "" }, dur_label(k))).collect()
}

// ---------- outcome of a request ----------
pub const DENY_ACTS: [&str; 14] = ["ban", "abuse", "feed", "trap", "lock", "rdns", "ua", "uatp", "bot", "fp", "asn", "cc", "url", "gfake"];
pub fn is_deny(act: &str) -> bool {
    DENY_ACTS.contains(&act)
}
/// CSS class of an event.
pub fn ev_class(e: &Value) -> &'static str {
    match e.g("act").s() {
        a if is_deny(a) => return "deny",
        "chal" => return "chal",
        "rl" => return "rl",
        "chal-ok" => return "chok",
        _ => {}
    }
    match e.g("st").i() {
        500.. => "e5",
        403 => "deny",
        400.. => "s4",
        300.. => "s3",
        _ => "",
    }
}
fn label(ns: &str, k: &str) -> Option<String> {
    let key = format!("{ns}.{k}");
    crate::i18n::has(&key).then(|| t(&key))
}
/// Name of what was done; "" for "-", `None` when unknown.
pub fn act_label(k: &str) -> Option<String> {
    if k == "-" { Some(String::new()) } else { label("core.act", k) }
}
pub fn kind_label(k: &str) -> Option<String> {
    label("core.kind", k)
}
pub fn action_label(k: &str) -> Option<String> {
    label("core.action", k)
}
pub fn bot_badge(bot: &Value) -> String {
    let n = bot.g("claimed");
    if !n.on() {
        return String::new();
    }
    let (c, tip, mark) = match bot.g("verified") {
        Value::Bool(true) => ("ok", "core.bot.verified_tip", "✓"),
        Value::Bool(false) => ("bad", "core.bot.fake_tip", "✗"),
        _ => ("unk", "core.bot.pending_tip", "?"),
    };
    format!("<span class=\"bot {c}\" title=\"{}\">{mark} {}</span>", te(tip), ev(n))
}
/// Networks no rule may block: Cloudflare and the server's own.
pub fn is_protected_asn(a: &str) -> bool {
    let l = body().attr("data-protected-asns").filter(|s| !s.is_empty()).unwrap_or_else(|| "AS13335".into());
    l.split(',').any(|x| !x.is_empty() && x.eq_ignore_ascii_case(a))
}
pub fn server_ip() -> String {
    body().data("server-ip")
}

// ---------- addresses ----------
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ip {
    pub v: u8,
    pub n: u128,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Net {
    pub v: u8,
    pub n: u128,
    pub bits: u32,
    /// "1.2.3.0/24"
    pub str: String,
    /// The address as it was given.
    pub addr: String,
    /// Host bits were already zero.
    pub exact: bool,
}
impl Net {
    pub fn single(&self) -> bool {
        self.bits == max_bits(self.v)
    }
}
fn max_bits(v: u8) -> u32 {
    if v == 4 { 32 } else { 128 }
}
pub fn parse_ip(s: &str) -> Option<Ip> {
    match s.trim().parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(a) => Some(Ip { v: 4, n: u32::from(a) as u128 }),
        std::net::IpAddr::V6(a) => Some(Ip { v: 6, n: u128::from(a) }),
    }
}
pub fn ip_str(ip: Ip) -> String {
    if ip.v == 4 {
        return std::net::Ipv4Addr::from(ip.n as u32).to_string();
    }
    // the panel writes mapped addresses in hex too, as the server does not send them
    let a = std::net::Ipv6Addr::from(ip.n);
    match a.to_ipv4_mapped() {
        Some(_) => format!("::ffff:{:x}:{:x}", (ip.n >> 16) & 0xffff, ip.n & 0xffff),
        None => a.to_string(),
    }
}
pub fn net_of(ip: Ip, bits: u32) -> Net {
    let sh = max_bits(ip.v) - bits;
    let n = if sh >= 128 { 0 } else { (ip.n >> sh) << sh };
    Net { v: ip.v, n, bits, str: format!("{}/{bits}", ip_str(Ip { v: ip.v, n })), addr: ip_str(ip), exact: n == ip.n }
}
/// "1.2.3.4", "189.113.64.0/20", "2a03:2880::/32"
pub fn parse_cidr(s: &str) -> Option<Net> {
    let s = s.trim();
    let (a, b) = match s.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    let ip = parse_ip(a)?;
    let bits = match b {
        Some(b) if !b.is_empty() && b.len() <= 3 && b.bytes().all(|c| c.is_ascii_digit()) => b.parse().ok()?,
        Some(_) => return None,
        None => max_bits(ip.v),
    };
    (bits <= max_bits(ip.v)).then(|| net_of(ip, bits))
}
pub fn contains(net: &Net, ip: Ip) -> bool {
    let sh = max_bits(net.v) - net.bits;
    net.v == ip.v && (sh >= 128 || ip.n >> sh == net.n >> sh)
}
pub fn within(nets: &[Net], ip: &str) -> bool {
    !nets.is_empty() && parse_ip(ip).is_some_and(|a| nets.iter().any(|n| contains(n, a)))
}
/// "256 addresses", for display.
pub fn net_size(net: &Net) -> String {
    let h = max_bits(net.v) - net.bits;
    let (n, count) = if net.v == 4 {
        let n = 2f64.powi(h as i32);
        (n, fmt(n))
    } else if h == 0 {
        (1.0, "1".into())
    } else {
        (2.0, format!("2^{h}"))
    };
    tf("core.addresses", &[("n", &n), ("count", &count)])
}
/// Escapes for use inside a regular expression.
pub fn re_esc(s: &str) -> String {
    s.chars().flat_map(|c| ".*+?^${}()|[]\\".contains(c).then_some('\\').into_iter().chain([c])).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn numbers_round_as_the_browser_does() {
        let f = |n, min, max| num_in(n, min, max, ".", ",");
        assert_eq!(f(0.5, 0, 0), "1");
        assert_eq!(f(2.5, 0, 0), "3");
        assert_eq!(f(0.25, 0, 1), "0,3");
        assert_eq!(f(1234567.89, 0, 1), "1.234.567,9");
        assert_eq!(f(-0.2, 0, 0), "0");
        assert_eq!(f(3.0, 2, 2), "3,00");
    }
    #[test]
    fn networks() {
        let n = parse_cidr("189.113.65.7/20").unwrap();
        assert_eq!((n.str.as_str(), n.addr.as_str(), n.exact), ("189.113.64.0/20", "189.113.65.7", false));
        assert!(contains(&n, parse_ip("189.113.79.255").unwrap()));
        assert!(!contains(&n, parse_ip("189.113.80.0").unwrap()));
        assert!(contains(&parse_cidr("::/0").unwrap(), parse_ip("2a03::1").unwrap()));
        assert_eq!(parse_cidr("2a03:2880::1/32").unwrap().str, "2a03:2880::/32");
        for bad in ["", "1.2.3", "1.2.3.4/33", "1.2.3.4/", "01.2.3.4", "fe80::1%eth0"] {
            assert!(parse_cidr(bad).is_none(), "{bad}");
        }
    }
    #[test]
    fn calendar() {
        assert_eq!(days(1970, 1, 1), 0);
        let x = civil(1_798_555_432.0);
        assert_eq!((x.y, x.mo, x.d, x.dow), (2026, 12, 29, 1));
        assert_eq!(days(2026, 12, 29) * 86400 + x.h * 3600 + x.mi * 60 + x.s, 1_798_555_432);
    }
}
