//! The page of one address: who it is, how it behaves, how much that looks like a program, which layers of the decision
//! it meets, who its neighbours are, and what the panel has kept about it.
//!
//! Everything but the history is worked out from the requests in memory (or, for a past range, from the log files).
//! Every sign comes from a measured number; the limits are in `limits` and are shown with the answer.
//! The days kept of each address are in `ipdays`, the alerts in `ipalerts`.

use crate::botcheck::map_value;
use crate::collector::Event;
use crate::util::{bump, most_common, norm_path, r, whole};
use crate::ipextra::list;
use crate::lock::Mutex;
use crate::netset::{Net, NetSet};
use crate::cache::{cached, drop_stale, Slot};
use crate::App;
use indexmap::{IndexMap, IndexSet};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

const BLOCK_ACTS: [&str; 15] = ["ban", "abuse", "feed", "trap", "lock", "rdns", "ua", "uatp", "bot", "fp", "asn", "cc", "url", "rl", "gfake"];
const LOGIN_HINTS: [&str; 11] = ["wp-login.php", "xmlrpc.php", "/wp-admin", "/administrator", "/admin", "/login", "/user/login", "/phpmyadmin", "/cpanel", "/.env", "/.git"];
const CRAWL_FILES: [&str; 6] = ["/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/ads.txt", "/llms.txt", "/.well-known/"];
/// This much silence (seconds) ends a session.
const SESSION_GAP: f64 = 300.0;
/// Seconds of the chart by the second.
const SEC_WINDOW: i64 = 300;
/// Upper ends (seconds) of the histogram of the gaps; one more bucket holds the longer ones.
const GAP_BUCKETS: [f64; 9] = [0.1, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0, 300.0];
/// Maps outside the decision chain that ask for verification, slow down or limit. The keys are those of the headers
/// `X-Hpm-HUA` (host|ua), `X-Hpm-UUA` (host+url|ua) and `X-Hpm-U` (host+url) in haproxy.cfg.
const EXTRA_MAPS: [(&str, &str, &str); 14] = [
    ("IP challenge", "chal_ip.map", "ip"), ("ASN challenge", "chal_asn.map", "asn"), ("Ülke challenge", "chal_cc.map", "cc"), ("URL challenge", "chal_url.map", "u"), ("UA challenge", "ua_chal.map", "ua"),
    ("UA + site challenge", "ua_host_chal.map", "hua"), ("UA + yol challenge", "ua_path_chal.map", "uua"), ("UA + yol engeli", "ua_path_deny.map", "uua"), ("UA yavaşlatma (tarpit)", "ua_tp.map", "uua"),
    ("Bot anahtarı (UA'dan)", "bot_ua.map", "ua"), ("Doğrulanmış bot (IP)", "bot_ver.map", "ip"), ("Sahte bot politikası", "bot_fake.map", "ip"), ("URL hız kuralı", "url_rl.map", "u"),
    ("Hız sınırı muafiyeti", "rl_exempt.map", "ip"),
];

/// Coefficient of variation of the gaps below which they count as regular, with at least `REGULAR_MIN` requests.
const REGULAR_CV: f64 = 0.35;
const REGULAR_MIN: usize = 20;
const BURST_RPS: i64 = 10;
const HIGH_RPM: i64 = 120;
const ERR4_RATIO: f64 = 0.3;
const WIDE_PATHS: i64 = 50;
/// So many pages without a single static file: not like a browser.
const NO_STATIC_MIN: i64 = 15;
/// So many different numbers in one pattern, and this share of them ascending: an enumeration.
const SEQ_IDS: i64 = 20;
const SEQ_ASC: f64 = 0.8;
const REPEAT_RATIO: f64 = 0.5;
/// POSTs a minute to one address: guessing passwords.
const POST_RPM: i64 = 20;
/// Requests after the first error or block: it goes on regardless.
const AFTER_ERROR: i64 = 50;

fn limits() -> Value {
    json!({"regular_cv": REGULAR_CV, "regular_min": REGULAR_MIN, "burst_rps": BURST_RPS, "high_rpm": HIGH_RPM, "err4_ratio": ERR4_RATIO, "wide_paths": WIDE_PATHS, "no_static_min": NO_STATIC_MIN,
           "seq_ids": SEQ_IDS, "seq_asc": SEQ_ASC, "repeat_ratio": REPEAT_RATIO, "post_rpm": POST_RPM, "after_error": AFTER_ERROR})
}

// ---------- small things ----------

pub(crate) fn blocked(e: &Event) -> bool {
    BLOCK_ACTS.contains(&&*e.act)
}

pub fn ip_arg(s: &str) -> Option<String> {
    crate::ipextra::address(s)
}

fn ext(path: &str) -> String {
    let tail = path.rsplit('/').next().unwrap_or("");
    tail.rsplit_once('.').map_or(String::new(), |(_, x)| x.to_lowercase())
}

fn is_static(path: &str) -> bool {
    matches!(ext(path).as_str(), "css" | "js" | "mjs" | "png" | "jpg" | "jpeg" | "gif" | "webp" | "avif" | "svg" | "ico" | "woff" | "woff2" | "ttf" | "eot" | "map" | "mp4" | "webm" | "mp3")
}

fn minute(e: &Event) -> i64 {
    (e.ts / 60.0).floor() as i64
}

fn mean(v: &[f64]) -> Option<f64> {
    (!v.is_empty()).then(|| v.iter().sum::<f64>() / v.len() as f64)
}

fn median(mut v: Vec<f64>) -> Option<f64> {
    v.sort_by(f64::total_cmp);
    let n = v.len();
    match n {
        0 => None,
        _ if n % 2 == 1 => Some(v[n / 2]),
        _ => Some((v[n / 2 - 1] + v[n / 2]) / 2.0),
    }
}

fn count<K: std::hash::Hash + Eq>(keys: impl Iterator<Item = K>) -> IndexMap<K, u64> {
    let mut m = IndexMap::new();
    keys.for_each(|k| bump(&mut m, k));
    m
}

/// The largest first, as `{k, n}`.
fn listed<K: Clone + Serialize>(m: &IndexMap<K, u64>, most: usize) -> Vec<Value> {
    most_common(m).into_iter().take(most).map(|(k, n)| json!({"k": k, "n": n})).collect()
}

fn statuses(m: &IndexMap<i32, u64>) -> Map<String, Value> {
    most_common(m).into_iter().take(4).map(|(k, n)| (k.to_string(), n.into())).collect()
}

fn int(v: &Value) -> i64 {
    v.as_i64().unwrap_or(0)
}

fn float(v: &Value) -> f64 {
    v.as_f64().unwrap_or(0.0)
}

fn filled(v: &Value) -> bool {
    v.as_array().is_some_and(|l| !l.is_empty())
}

fn rows(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

/// The network around an address: /24, or /64 for IPv6.
fn around(ip: &str) -> Option<Net> {
    Net::parse(&format!("{ip}/{}", if ip.contains(':') { 64 } else { 24 }))
}

pub(crate) fn shown(e: &Event) -> Value {
    let mut v = e.json();
    v["sus"] = json!(crate::live::suspicious(e));
    v
}

// ---------- what the panel knows ----------

/// The sets an answer looks addresses up in, read once for it.
pub(crate) struct Known<'a> {
    pub app: &'a App,
    allow: NetSet,
    protected: NetSet,
}

impl<'a> Known<'a> {
    pub fn new(app: &'a App) -> Known<'a> {
        let rules = crate::rules::load(&app.db).unwrap_or_default();
        Known { app, allow: NetSet::new(rules.iter().filter(|r| r.action == "allow").map(|r| r.value.as_str())), protected: crate::protected_set(app) }
    }

    pub fn protected(&self, ip: &str) -> bool {
        ip.parse::<IpAddr>().map_or(true, |a| self.protected.contains(a))
    }

    /// A rule of the allow list covers it.
    pub fn allowed(&self, ip: &str) -> bool {
        ip.parse::<IpAddr>().is_ok_and(|a| self.allow.contains(a))
    }

    pub fn own(&self, ip: &str) -> bool {
        self.app.log.own_ips().contains(&ip)
    }

    pub fn rdns_allowed(&self, ip: &str) -> bool {
        map_value(self.app, &map_path(self.app, "rdns_allow.map"), ip).is_some()
    }

    pub fn verified_bot(&self, ip: &str, ua: &str) -> bool {
        self.app.botcheck.status(ip, ua).1 == Some(true)
    }

    /// The list that blocks it right now and what stands there.
    fn ban_state(&self, ip: &str) -> Option<(&'static str, String)> {
        if self.allowed(ip) {
            return None;
        }
        ["ban", "abuse", "feed"].into_iter().find_map(|m| Some((m, map_value(self.app, &map_path(self.app, &format!("{m}.map")), ip)?)))
    }

    fn asn_name(&self, asn: &str) -> String {
        if matches!(asn, "" | "-") { String::new() } else { self.app.asn_names.name(asn) }
    }

    /// Country and operator: of its latest request, else what HAProxy's own maps say.
    fn origin(&self, ip: &str, evs: &[Arc<Event>]) -> (String, String) {
        match evs.last() {
            Some(e) => (e.cc.to_string(), e.asn.to_string()),
            None => {
                let of = |map: &str, none: &str| crate::botcheck::runtime_value(self.app, map, ip).unwrap_or_else(|| none.into());
                (of("geoip_map", "--"), of("asn_map", "-"))
            }
        }
    }
}

fn map_path(app: &App, file: &str) -> String {
    format!("{}/{file}", app.cfg.get("map_dir").trim_end_matches('/'))
}

/// Its first fifteen user agents (family, kind, does the bot it claims to be hold), and the first bot claimed.
pub(crate) fn user_agents(app: &App, ip: &str, evs: &[Arc<Event>]) -> (Vec<Value>, Value) {
    let uas: Vec<Value> = most_common(&count(evs.iter().map(|e| &*e.ua)))
        .into_iter()
        .take(15)
        .map(|(ua, n)| {
            let (c, bot) = (crate::useragents::classify(ua), app.botcheck.status(ip, ua));
            json!({"ua": ua, "n": n, "fam": &c.fam, "cat": &c.cat, "ver": c.major, "sub": &c.sub, "bot": {"claimed": bot.0, "verified": bot.1}})
        })
        .collect();
    let bot = uas.iter().map(|u| &u["bot"]).find(|b| !b["claimed"].is_null()).cloned().unwrap_or_default();
    (uas, bot)
}

// ---------- behaviour ----------

pub(crate) fn behavior(evs: &[Arc<Event>], now: f64, window: f64) -> Value {
    let n = evs.len();
    let mut ts: Vec<f64> = evs.iter().map(|e| e.ts).collect();
    ts.sort_by(f64::total_cmp);
    let gaps: Vec<f64> = ts.windows(2).map(|w| w[1] - w[0]).collect();
    let mut sessions: Vec<(f64, f64, u64)> = Vec::new();
    for t in &ts {
        match sessions.last_mut() {
            Some(s) if t - s.1 <= SESSION_GAP => (s.1, s.2) = (*t, s.2 + 1),
            _ => sessions.push((*t, *t, 1)),
        }
    }
    let first_second = now as i64 - SEC_WINDOW + 1;
    let mut per_second = vec![[0u64; 2]; SEC_WINDOW as usize];
    let (mut seconds, mut minutes): (HashMap<i64, u64>, HashMap<i64, u64>) = Default::default();
    // the chart: the window in 60 columns (5 min → 5 s, 60 min → 1 min, 24 h → 24 min)
    let mut step = ((window / 60.0).floor() as i64).max(5);
    if step >= 60 {
        step = step / 60 * 60;
    }
    let start = (now as i64).div_euclid(step) * step - 59 * step;
    // answered, 4xx, 5xx, blocked, asked to verify
    let mut columns = [[0u64; 5]; 60];
    let (mut st, mut acts, mut paths): (IndexMap<i32, u64>, IndexMap<&str, u64>, IndexMap<&str, IndexMap<i32, u64>>) = Default::default();
    let (mut sus, mut attacks, mut login): (IndexMap<&str, u64>, IndexMap<&str, u64>, IndexMap<&str, u64>) = Default::default();
    let (mut n_static, mut bytes, mut queries) = (0u64, 0i64, 0u64);
    for e in evs {
        let s = e.ts.floor() as i64;
        *seconds.entry(s).or_default() += 1;
        *minutes.entry(minute(e)).or_default() += 1;
        let stopped = blocked(e);
        if let Some(c) = usize::try_from(s - first_second).ok().and_then(|i| per_second.get_mut(i)) {
            *c = [c[0] + 1, c[1] + u64::from(stopped)];
        }
        if let Some(c) = usize::try_from((s - start).div_euclid(step)).ok().and_then(|i| columns.get_mut(i)) {
            c[if &*e.act == "chal" { 4 } else if stopped { 3 } else if e.st >= 500 { 2 } else if e.st >= 400 { 1 } else { 0 }] += 1;
        }
        bump(&mut st, e.st);
        bump(&mut acts, &e.act);
        bump(paths.entry(&e.path).or_default(), e.st);
        let (a, b) = crate::signs::classify(e);
        crate::signs::sus_names(a).for_each(|k| bump(&mut sus, k));
        crate::signs::attack_names(b).for_each(|k| bump(&mut attacks, k));
        let low = e.path.to_lowercase();
        if LOGIN_HINTS.iter().any(|h| low.contains(h)) {
            bump(&mut login, &e.path);
        }
        n_static += u64::from(is_static(&e.path));
        bytes += e.bytes.max(0);
        queries += u64::from(!e.query.is_empty());
    }
    let pages = n as u64 - n_static;
    let span = if n > 1 { ts[n - 1] - ts[0] } else { 0.0 };
    let mut ms: Vec<i64> = evs.iter().map(|e| e.ms).filter(|m| *m >= 0).collect();
    ms.sort_unstable();
    let within = |a: i32, b: i32| st.iter().filter(|(k, _)| (a..b).contains(*k) && **k != 403).map(|x| x.1).sum::<u64>();
    let average = mean(&gaps);
    let cv = average.filter(|m| *m > 0.0).map(|m| (gaps.iter().map(|g| (g - m).powi(2)).sum::<f64>() / gaps.len() as f64).sqrt() / m);
    let mut by_path: Vec<(&&str, u64)> = paths.iter().map(|(k, s)| (k, s.values().sum())).collect();
    by_path.sort_by(|a, b| b.1.cmp(&a.1));
    json!({
        "deep": deep(evs, &gaps, n_static, pages, st.get(&304).copied().unwrap_or(0)),
        "n": n, "first": ts.first(), "last": ts.last(), "span_s": r(span, 1),
        "sessions": sessions.iter().map(|s| json!({"start": s.0, "end": s.1, "n": s.2})).collect::<Vec<_>>(),
        "rpm_avg": r(n as f64 / (span / 60.0).max(1.0), 1), "rpm_peak": minutes.values().max().unwrap_or(&0), "rps_peak": seconds.values().max().unwrap_or(&0),
        "gap_median": median(gaps.clone()).map(|g| r(g, 2)), "gap_min": gaps.iter().copied().reduce(f64::min).map(|g| r(g, 3)), "gap_cv": cv.map(|c| r(c, 3)),
        "series": columns.iter().enumerate().map(|(i, c)| json!({"t": start + i as i64 * step, "w": step, "ok": c[0], "e4": c[1], "e5": c[2], "blk": c[3], "chal": c[4]})).collect::<Vec<_>>(),
        "sec_t0": first_second, "per_second": per_second,
        "challenge": verification(evs),
        "statuses": most_common(&st).into_iter().map(|(k, n)| json!({"st": k, "n": n})).collect::<Vec<_>>(),
        "acts": most_common(&acts).into_iter().map(|(k, n)| json!({"act": k, "n": n})).collect::<Vec<_>>(),
        "methods": listed(&count(evs.iter().map(|e| &*e.method)), usize::MAX),
        "hosts": listed(&count(evs.iter().map(|e| &*e.host)), 30),
        "via": listed(&count(evs.iter().map(|e| &*e.via)), usize::MAX),
        "refs": listed(&count(evs.iter().map(|e| &*e.referer).filter(|r| *r != "-")), 15),
        "paths": by_path.iter().take(40).map(|(k, n)| json!({"k": k, "n": n, "st": statuses(&paths[**k])})).collect::<Vec<_>>(),
        "unique_paths": paths.len(), "query_share": if n > 0 { r(queries as f64 / n as f64, 3) } else { 0.0 },
        "static": n_static, "pages": pages, "e4": within(400, 500), "e5": within(500, i32::MAX),
        "blocked": acts.iter().filter(|(k, _)| BLOCK_ACTS.contains(*k)).map(|x| x.1).sum::<u64>(), "chal": acts.get("chal").unwrap_or(&0), "bytes": bytes,
        "ms_avg": (!ms.is_empty()).then(|| whole(ms.iter().sum::<i64>() as f64 / ms.len() as f64)), "ms_p95": ms.get((ms.len() as f64 * 0.95) as usize).or(ms.last()),
        "suspicious": listed(&sus, usize::MAX), "attacks": listed(&attacks, usize::MAX), "login_paths": listed(&login, 15),
    })
}

/// The verification page: how often it was shown and passed, and how long from being shown to the next pass.
fn verification(evs: &[Arc<Event>]) -> Value {
    let of = |act: &str| evs.iter().filter(|e| &*e.act == act).map(|e| e.ts).collect::<Vec<f64>>();
    let (asked, passed) = (of("chal"), of("chal-ok"));
    let (mut waits, mut j) = (Vec::new(), 0);
    for t in &asked {
        while passed.get(j).is_some_and(|p| p < t) {
            j += 1;
        }
        if let Some(w) = passed.get(j).map(|p| p - t).filter(|w| *w <= 600.0) {
            waits.push(w);
        }
    }
    json!({"chal": asked.len(), "ok": passed.len(), "passed_after": waits.len(), "pass_ratio": (!asked.is_empty()).then(|| r(waits.len() as f64 / asked.len() as f64, 3)),
           "first_chal": asked.first(), "first_ok": passed.first(), "wait_median": median(waits).map(|w| r(w, 1))})
}

/// Patterns of the paths and ascending numbers in them, pages fetched again, files crawlers read, POST targets, what it did
/// after the first error, how the gaps are spread.
fn deep(evs: &[Arc<Event>], gaps: &[f64], n_static: u64, pages: u64, n304: u64) -> Value {
    let mut patterns: IndexMap<(&str, String), (u64, Vec<i128>)> = IndexMap::new();
    let mut page_paths: HashMap<(&str, &str), u64> = HashMap::new();
    let mut crawl: IndexMap<&str, u64> = IndexMap::new();
    let mut posts: IndexMap<(&str, &str), (u64, IndexMap<i32, u64>, HashMap<i64, u64>)> = IndexMap::new();
    for e in evs {
        let p = norm_path(&e.path);
        let id: Option<i128> = p.contains("{n}").then(|| e.path.split('/').rfind(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))).flatten().and_then(|s| s.parse().ok());
        let x = patterns.entry((&e.host, p)).or_default();
        x.0 += 1;
        x.1.extend(id);
        if !is_static(&e.path) {
            *page_paths.entry((&e.host, &e.path)).or_default() += 1;
        }
        if CRAWL_FILES.iter().any(|f| e.path.starts_with(f)) {
            bump(&mut crawl, &e.path);
        }
        if &*e.method == "POST" {
            let x = posts.entry((&e.host, &e.path)).or_default();
            x.0 += 1;
            bump(&mut x.1, e.st);
            *x.2.entry(minute(e)).or_default() += 1;
        }
    }
    let mut largest: Vec<_> = patterns.iter().collect();
    largest.sort_by(|a, b| b.1 .0.cmp(&a.1 .0));
    let patterns: Vec<Value> = largest
        .into_iter()
        .take(20)
        .map(|((host, p), (n, ids))| {
            let steps: Vec<i128> = ids.windows(2).map(|w| w[1] - w[0]).collect();
            let share = |f: &dyn Fn(i128) -> bool| (steps.len() >= 5).then(|| r(steps.iter().filter(|d| f(**d)).count() as f64 / steps.len() as f64, 2));
            json!({"host": host, "pattern": p, "n": n, "ids": ids.iter().collect::<HashSet<_>>().len(), "asc_ratio": share(&|d| d > 0), "step1_ratio": share(&|d| d == 1)})
        })
        .collect();
    let post_total: u64 = posts.values().map(|x| x.0).sum();
    posts.sort_by(|_, a, _, b| b.0.cmp(&a.0));
    let post_rows: Vec<Value> = posts.iter().take(20).map(|((h, p), x)| json!({"k": format!("{h}{p}"), "n": x.0, "st": statuses(&x.1), "peak_min": x.2.values().max()})).collect();
    let after = evs.iter().find(|e| e.st >= 400 || blocked(e)).map(|e| e.ts).map(|t| {
        let within = |f: &dyn Fn(f64) -> bool| evs.iter().filter(|e| f(e.ts)).count();
        json!({"t": t, "before_rpm": r(within(&|x| t - 300.0 <= x && x < t) as f64 / 5.0, 1), "after_rpm": r(within(&|x| t < x && x <= t + 300.0) as f64 / 5.0, 1), "after_total": within(&|x| x > t)})
    });
    let mut hist = [0u64; GAP_BUCKETS.len() + 1];
    for g in gaps {
        hist[GAP_BUCKETS.iter().position(|b| g <= b).unwrap_or(GAP_BUCKETS.len())] += 1;
    }
    let repeats: u64 = page_paths.values().map(|n| n - 1).sum();
    json!({
        "patterns": patterns, "repeat_ratio": (pages > 0).then(|| r(repeats as f64 / pages as f64, 3)), "page_unique": page_paths.len(), "crawl_files": listed(&crawl, usize::MAX),
        "posts": post_rows, "post_total": post_total, "static_per_page": (pages > 0).then(|| r(n_static as f64 / pages as f64, 2)),
        "ratio_304": (!evs.is_empty()).then(|| r(n304 as f64 / evs.len() as f64, 3)), "after_error": after, "gap_hist": hist, "gap_buckets": GAP_BUCKETS,
    })
}

// ---------- the score ----------

/// (key, weight, label); the sum is cut to 0–100. A negative weight speaks for a person.
const SCORE_PARTS: [(&str, i64, &str); 19] = [
    ("attack", 25, "saldırı imzası"), ("bot_ua", 25, "UA kendini bot / araç olarak tanıtıyor"), ("fake_ua", 20, "sahte tarayıcı UA"), ("fake_bot", 20, "doğrulanamayan bot iddiası"), ("empty_ua", 15, "boş UA"),
    ("chal_fail", 15, "challenge'ı geçemiyor"), ("seq_ids", 15, "sıralı ID taraması"), ("regular", 15, "makine gibi düzenli aralık"), ("no_static", 15, "statik dosya almıyor"), ("high_rate", 10, "yüksek hız"),
    ("wide_paths", 10, "geniş yol taraması"), ("err4", 10, "çok sayıda 4xx"), ("login", 10, "giriş/yönetim yollarına istek"), ("multi_ua", 5, "birden çok UA"), ("crawl_files", 5, "robots/sitemap okuyor"),
    ("static", -15, "sayfa kaynaklarını yüklüyor"), ("chal_pass", -20, "challenge'ı geçiyor"), ("cache304", -10, "önbellek (304) kullanıyor"), ("verified_bot", -40, "doğrulanmış bot"),
];

fn enumerates(p: &Value) -> bool {
    int(&p["ids"]) >= SEQ_IDS && float(&p["asc_ratio"]) >= SEQ_ASC
}

fn regular(b: &Value) -> bool {
    b["gap_cv"].as_f64().is_some_and(|c| c < REGULAR_CV) && int(&b["n"]) >= REGULAR_MIN as i64
}

/// How much it looks like a program: the weighted sum of the signs measured, every one of them listed.
pub(crate) fn score(b: &Value, uas: &[Value], bot: &Value) -> Value {
    let (d, c, n) = (&b["deep"], &b["challenge"], int(&b["n"]));
    if n == 0 {
        return json!({"score": null, "parts": []});
    }
    let kind = |f: &dyn Fn(&str) -> bool| uas.iter().any(|u| f(u["cat"].as_str().unwrap_or("")));
    let (pages, statics) = (int(&b["pages"]), int(&b["static"]));
    let hit = |k: &str| match k {
        "attack" => filled(&b["attacks"]),
        "bot_ua" => kind(&|c| !matches!(c, "tarayıcı" | "sahte tarayıcı" | "boş" | "bilinmeyen")),
        "fake_ua" => kind(&|c| c == "sahte tarayıcı"),
        "fake_bot" => bot["verified"] == false,
        "empty_ua" => uas.iter().any(|u| u["ua"] == "" || u["ua"] == "-"),
        "chal_fail" => int(&c["chal"]) >= 3 && int(&c["passed_after"]) == 0,
        "seq_ids" => rows(&d["patterns"]).iter().any(enumerates),
        "regular" => regular(b),
        "no_static" => pages >= NO_STATIC_MIN && statics == 0,
        "high_rate" => int(&b["rpm_peak"]) >= HIGH_RPM,
        "wide_paths" => int(&b["unique_paths"]) >= WIDE_PATHS,
        "err4" => float(&b["e4"]) / n as f64 >= ERR4_RATIO,
        "login" => filled(&b["login_paths"]),
        "multi_ua" => uas.len() > 1,
        "crawl_files" => filled(&d["crawl_files"]),
        "static" => statics > 0 && pages > 0 && statics * 2 >= pages,
        "chal_pass" => int(&c["passed_after"]) > 0,
        "cache304" => float(&d["ratio_304"]) >= 0.02,
        _ => bot["verified"] == true,
    };
    let all: Vec<(&(&str, i64, &str), bool)> = SCORE_PARTS.iter().map(|p| (p, hit(p.0))).collect();
    let sum: i64 = all.iter().filter(|p| p.1).map(|p| p.0 .1).sum();
    json!({"score": sum.clamp(0, 100), "parts": all.iter().filter(|p| p.1).map(|((k, w, l), _)| json!({"k": k, "w": w, "label": l})).collect::<Vec<_>>(),
           "all": all.iter().map(|((k, w, l), hit)| json!({"k": k, "w": w, "label": l, "hit": hit})).collect::<Vec<_>>()})
}

/// What the person at the panel could do; nothing is done by itself. `code` names the label for the interface.
fn recommend(p: &Value) -> Value {
    let b = &p["behavior"];
    let say = |action: &str, code: &str, label: &str, why: String| json!({"action": action, "code": code, "label": label, "why": why});
    let leave = |why: String| say("none", "leave", "Dokunma", why);
    let score = p["score"]["score"].as_i64();
    if p["protected"] == true || p["self"] == true {
        return leave("korumalı adres (Cloudflare, sunucu ya da iç ağ): kural uygulanamaz".into());
    }
    if p["bot"]["verified"] == true {
        return leave(format!("doğrulanmış bot ({})", p["bot"]["claimed"].as_str().unwrap_or("")));
    }
    if p["whitelisted"] == true {
        return leave(format!("whitelist'te; gözden geçir: davranış puanı {}", score.map_or("None".into(), |s| s.to_string())));
    }
    let Some(s) = score else { return say("none", "no_data", "Veri yok", "bu aralıkta istek yok".into()) };
    let share = float(&b["blocked"]) / float(&b["n"]);
    if share >= 0.8 {
        let acts: Vec<&str> = rows(&b["acts"]).iter().filter_map(|a| a["act"].as_str()).filter(|a| BLOCK_ACTS.contains(a)).collect();
        return say("none", "already", "Zaten engelleniyor", format!("isteklerin %{}'i engellendi ({})", whole(100.0 * share), acts.join(", ")));
    }
    if filled(&b["attacks"]) && s >= 60 {
        return say("ban", "ban", "Ban (24 saat)", format!("saldırı imzası ve bot puanı {s}"));
    }
    match s {
        70.. => say("challenge", "challenge", "Challenge", format!("bot puanı {s}; challenge gerçek kullanıcıyı geçirir")),
        40.. => say("watch", "watch", "İzle", format!("bot puanı {s}: kararsız bölge")),
        _ => leave(format!("bot puanı {s}: insan / zararsız davranış")),
    }
}

/// Signs read off the behaviour: level (bad, warn, info, good), code, title, evidence.
fn signals(b: &Value, uas: &[Value], bot: &Value) -> Vec<Value> {
    let (n, d) = (int(&b["n"]), &b["deep"]);
    let mut out = Vec::new();
    if n == 0 {
        return out;
    }
    let mut say = |lvl: &str, code: &str, title: &str, why: String| out.push(json!({"lvl": lvl, "code": code, "title": title, "why": why}));
    let times = |v: &[Value]| v.iter().map(|a| format!("{} ×{}", a["k"].as_str().unwrap_or(""), a["n"])).collect::<Vec<_>>().join(", ");
    let text = |v: &Value| v.as_str().unwrap_or("").to_string();
    if filled(&b["attacks"]) {
        say("bad", "attack", "Saldırı imzası", times(rows(&b["attacks"])));
    }
    if filled(&b["suspicious"]) {
        say("bad", "suspicious", "Şüpheli istek", times(rows(&b["suspicious"])));
    }
    let login = rows(&b["login_paths"]);
    if !login.is_empty() {
        let paths: Vec<&str> = login.iter().take(5).filter_map(|x| x["k"].as_str()).collect();
        say("warn", "login", "Giriş / yönetim yollarına istek", format!("{} istek: {}", login.iter().map(|x| int(&x["n"])).sum::<i64>(), paths.join(", ")));
    }
    if int(&b["rps_peak"]) >= BURST_RPS {
        say("warn", "burst", "Ani patlama", format!("tek saniyede {} istek (eşik {BURST_RPS})", b["rps_peak"]));
    }
    if int(&b["rpm_peak"]) >= HIGH_RPM {
        say("warn", "rate", "Yüksek hız", format!("en yoğun dakikada {} istek (eşik {HIGH_RPM})", b["rpm_peak"]));
    }
    if regular(b) {
        say("warn", "regular", "Makine gibi düzenli aralık", format!("istekler arası ortanca {:.2} sn, değişkenlik {:.2} (eşik < {REGULAR_CV:.2})", float(&b["gap_median"]), float(&b["gap_cv"])));
    }
    let e4 = float(&b["e4"]) / n as f64;
    if e4 >= ERR4_RATIO {
        say("warn", "err4", "Çok sayıda 4xx", format!("{} / {n} istek (%{})", b["e4"], whole(100.0 * e4)));
    }
    if int(&b["unique_paths"]) >= WIDE_PATHS {
        say("warn", "wide", "Geniş yol taraması", format!("{} farklı yol", b["unique_paths"]));
    }
    if int(&b["pages"]) >= NO_STATIC_MIN && b["static"] == 0 {
        say("info", "no_static", "Statik dosya almıyor", format!("{} sayfa isteği, 0 css/js/görsel: tarayıcı gibi davranmıyor", b["pages"]));
    } else if int(&b["static"]) > 0 {
        say("good", "static", "Sayfa kaynaklarını yüklüyor", format!("{} statik dosya / {} sayfa", b["static"], b["pages"]));
    }
    for p in rows(&d["patterns"]).iter().filter(|p| enumerates(p)) {
        say("warn", "seq_ids", "Sıralı ID taraması", format!("{}{}: {} farklı ID, ardışık isteklerin %{}'i artan", text(&p["host"]), text(&p["pattern"]), p["ids"], whole(100.0 * float(&p["asc_ratio"]))));
    }
    if float(&d["repeat_ratio"]) >= REPEAT_RATIO && int(&d["page_unique"]) >= 3 {
        say("info", "repeat", "Aynı sayfaları tekrar çekiyor", format!("sayfa isteklerinin %{}'i tekrar ({} farklı sayfa)", whole(100.0 * float(&d["repeat_ratio"])), d["page_unique"]));
    }
    for p in rows(&d["posts"]).iter().filter(|p| int(&p["peak_min"]) >= POST_RPM) {
        say("bad", "post", "Yoğun POST", format!("{}: dakikada {} POST (eşik {POST_RPM})", text(&p["k"]), p["peak_min"]));
    }
    let after = &d["after_error"];
    if int(&after["after_total"]) >= AFTER_ERROR {
        say("warn", "after_error", "Hata/engele rağmen sürdürüyor", format!("ilk hatadan sonra {} istek; önce {}/dk, sonra {}/dk", after["after_total"], after["before_rpm"], after["after_rpm"]));
    }
    let crawl = rows(&d["crawl_files"]);
    if !crawl.is_empty() {
        say("info", "crawl_files", "Tarama dosyalarını okuyor", times(&crawl[..crawl.len().min(4)]));
    }
    if float(&d["ratio_304"]) > 0.0 {
        say("good", "cache", "Önbellek kullanıyor", format!("isteklerin %{}'i 304 (koşullu istek)", whole(100.0 * float(&d["ratio_304"]))));
    }
    if uas.len() > 1 {
        say("warn", "multi_ua", "Birden çok User-Agent", format!("{} farklı UA", uas.len()));
    }
    if uas.iter().any(|u| u["cat"] == "sahte tarayıcı") {
        say("bad", "fake_ua", "Sahte tarayıcı UA", "UA tarayıcı taklidi yapıyor".into());
    }
    if let Some(name) = bot["claimed"].as_str() {
        let (lvl, why) = match bot["verified"].as_bool() {
            Some(true) => ("good", "doğrulandı"),
            Some(false) => ("bad", "doğrulanamadı (sahte)"),
            None => ("info", "doğrulama bekliyor"),
        };
        say(lvl, "claim", &format!("Bot iddiası: {name}"), why.into());
    }
    if int(&b["blocked"]) > 0 {
        say("info", "blocked", "Engellendi", format!("{} istek kural/akış/hız sınırına takıldı", b["blocked"]));
    }
    out
}

// ---------- around the address ----------

/// The other addresses of its block in the window, with a grid of the last octet for IPv4.
fn neighbors(ip: &str, all: &[Arc<Event>]) -> Value {
    let Some(net) = around(ip) else { return Value::Null };
    let mut inside: HashMap<&str, bool> = HashMap::new();
    let mut block: IndexMap<&str, (u64, u64, IndexMap<&str, u64>)> = IndexMap::new();
    for e in all.iter().filter(|e| &*e.ip != ip) {
        if *inside.entry(&e.ip).or_insert_with(|| e.ip.parse().is_ok_and(|a| net.contains(a))) {
            let x = block.entry(&e.ip).or_default();
            (x.0, x.1) = (x.0 + 1, x.1 + u64::from(blocked(e)));
            bump(&mut x.2, &e.host);
        }
    }
    let grid: Map<String, Value> = if net.first.is_ipv4() { block.iter().filter_map(|(ip, x)| Some((ip.rsplit('.').next()?.to_string(), json!([x.0, x.1])))).collect() } else { Map::new() };
    let n: u64 = block.values().map(|x| x.0).sum();
    let ips = block.len();
    block.sort_by(|_, a, _, b| b.0.cmp(&a.0));
    let top: Vec<Value> =
        block.iter().take(50).map(|(ip, x)| json!({"ip": ip, "n": x.0, "blocked": x.1, "hosts": most_common(&x.2).into_iter().take(3).map(|h| h.0).collect::<Vec<_>>().join(", ")})).collect();
    json!({"net": net.key(), "ips": ips, "n": n, "top": top, "grid": grid})
}

fn address_kind(k: &Known, ip: &str) -> Value {
    static PRIVATE: LazyLock<NetSet> = LazyLock::new(|| {
        NetSet::new([
            "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "::/128",
            "::1/128", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10",
        ])
    });
    static SHARED: LazyLock<NetSet> = LazyLock::new(|| NetSet::new(["100.64.0.0/10"]));
    static RESERVED: LazyLock<NetSet> = LazyLock::new(|| {
        NetSet::new(["240.0.0.0/4", "::/8", "100::/8", "200::/7", "400::/6", "800::/5", "1000::/4", "4000::/3", "6000::/3", "8000::/3", "a000::/3", "c000::/3", "e000::/4", "f000::/5", "f800::/6", "fe00::/9"])
    });
    let Ok(a) = ip.parse::<IpAddr>() else { return Value::Null };
    let private = PRIVATE.contains(a);
    json!({"private": private, "loopback": a.is_loopback(), "global": !private && !SHARED.contains(a), "reserved": RESERVED.contains(a), "self": k.own(ip), "protected": k.protected(ip)})
}

/// Its operator in the window, its share of the server's work, its slowest requests, what kind of address it is, and what the
/// bot it claims to be fetched against robots.txt.
fn context(k: &Known, ip: &str, evs: &[Arc<Event>], all: &[Arc<Event>], asn: &str, bot: &Value) -> Value {
    // the time of a WebSocket (101) is how long it stood open, not work
    let work = |l: &[Arc<Event>]| l.iter().filter(|e| e.st != 101).map(|e| e.ms.max(0)).sum::<i64>();
    let (mine, total) = (work(evs), work(all).max(1));
    let mut slow: Vec<&Arc<Event>> = evs.iter().filter(|e| e.st != 101).collect();
    slow.sort_by(|a, b| b.ms.cmp(&a.ms));
    let slow: Vec<Value> = slow.iter().take(10).map(|e| json!({"ts": e.ts, "ms": e.ms, "st": e.st, "host": &*e.host, "path": &*e.path})).collect();
    let (mut ips, mut stopped): (IndexMap<&str, u64>, u64) = Default::default();
    if !matches!(asn, "" | "-") {
        for e in all.iter().filter(|e| &*e.asn == asn) {
            bump(&mut ips, &*e.ip);
            stopped += u64::from(blocked(e));
        }
    }
    let n: u64 = ips.values().sum();
    // the table is there once the module of the bots has run
    let broken = bot["claimed"].as_str().and_then(|b| list(&k.app.db.conn(), "SELECT site, day, n, paths FROM bot_robots_viol WHERE bot = ?1 ORDER BY day DESC LIMIT 20", [b]).ok()).unwrap_or_default();
    json!({
        "addr": address_kind(k, ip),
        "load": {"ms": mine, "share": r(mine as f64 / total as f64, 4), "requests_share": r(evs.len() as f64 / all.len().max(1) as f64, 4), "slow": slow},
        "asn": {"asn": asn, "name": k.asn_name(asn), "protected": k.app.cfg.list("protected_asns").contains(&crate::netkind::norm_asn(asn)), "n": n, "ips": ips.len(), "blocked": stopped,
                "blocked_ratio": (n > 0).then(|| r(stopped as f64 / n as f64, 3)), "top": most_common(&ips).into_iter().take(10).map(|(ip, n)| json!({"ip": ip, "n": n})).collect::<Vec<_>>()},
        "robots_viol": broken,
    })
}

/// The decision chain for its latest request, asked of the maps HAProxy has loaded; further matches, threat lists, and which
/// URL limits its requests fall under.
fn decisions(app: &App, ip: &str, evs: &[Arc<Event>], cc: &str, asn: &str) -> Value {
    let last = evs.last();
    let (ua, host, path, query) = last.map_or(("", "", "/", ""), |e| (&*e.ua, &*e.host, if e.path.is_empty() { "/" } else { &*e.path }, &*e.query));
    let fp = last.map_or("", |e| &*e.fp).trim_start_matches('-');
    let url = if query.is_empty() { path.to_string() } else { format!("{path}?{query}") };
    let extra: Vec<Value> = EXTRA_MAPS
        .iter()
        .map(|(label, map, of)| {
            let key = match *of {
                "ip" => ip.to_string(),
                "asn" => asn.to_string(),
                "cc" => cc.to_string(),
                "ua" => ua.to_string(),
                "u" => format!("{host}{url}"),
                "hua" => format!("{host}|{ua}"),
                _ => format!("{host}{url}|{ua}"),
            };
            let value = (!matches!(key.as_str(), "" | "-" | "--")).then(|| map_value(app, &map_path(app, map), &key)).flatten();
            json!({"label": label, "map": map, "key": key.chars().take(300).collect::<String>(), "value": value})
        })
        .collect();
    json!({"sample": {"ua": ua, "host": host, "url": url, "fp": fp, "ts": last.map(|e| e.ts)}, "trace": crate::order::trace(app, ip, ua, host, path, query, fp), "extra": extra,
           "feeds": app.netkind.view(app).flags(ip, asn), "urlguard": url_limits(app, evs)})
}

fn url_limits(app: &App, evs: &[Arc<Event>]) -> Vec<Value> {
    let rules = crate::urlguard::rules(&app.db);
    if rules.is_empty() {
        return Vec::new();
    }
    let map = map_path(app, "url_rl.map");
    let mut seen: HashMap<String, Option<i64>> = HashMap::new();
    let mut hits: IndexMap<i64, Vec<f64>> = IndexMap::new();
    for e in evs {
        let u = if e.query.is_empty() { format!("{}{}", e.host, e.path) } else { format!("{}{}?{}", e.host, e.path, e.query) };
        let rule = match seen.get(&u) {
            Some(r) => *r,
            None => {
                // each address is a question to HAProxy: the first two hundred do
                let r = (seen.len() < 200).then(|| map_value(app, &map, &u)).flatten().and_then(|v| v.get(1..)?.parse().ok());
                seen.insert(u, r);
                r
            }
        };
        if let Some(id) = rule {
            hits.entry(id).or_default().push(e.ts);
        }
    }
    hits.sort_by(|_, a, _, b| b.len().cmp(&a.len()));
    hits.iter()
        .filter_map(|(id, ts)| {
            let r = rules.iter().find(|r| r.id == *id)?;
            let (w, mut peak, mut i) = (r.window.max(1) as f64, 0, 0);
            for (j, t) in ts.iter().enumerate() {
                while ts[i] < t - w {
                    i += 1;
                }
                peak = peak.max(j + 1 - i.min(j));
            }
            Some(json!({"id": id, "host": r.host, "path": r.path, "match": r.kind, "window": r.window, "limit": r.limit, "action": r.action, "scope": r.scope, "n": ts.len(), "peak": peak}))
        })
        .collect()
}

// ---------- attacks, tools, leaks ----------

const TOOL_SCRIPT: &str = "python/curl betiği";
/// Signatures of scanners: name, parts of the user agent, parts of the path. A match by path is a guess.
const TOOLS: [(&str, &[&str], &[&str]); 11] = [
    ("Nikto", &["nikto"], &["/nikto", "/cgi-bin/test-cgi"]), ("Nuclei", &["nuclei"], &["/nuclei", "/.well-known/nuclei"]), ("sqlmap", &["sqlmap"], &[]),
    ("WPScan", &["wpscan"], &["/wp-content/plugins/readme", "/wp-json/wp/v2/users"]), ("zgrab", &["zgrab"], &[]), ("masscan", &["masscan"], &[]),
    ("Gobuster/ffuf/dirb", &["gobuster", "fuzz faster", "ffuf", "dirbuster", "dirb"], &[]), ("Acunetix", &["acunetix"], &["/acunetix"]), ("Burp", &["burp"], &["burpcollaborator"]),
    ("Nmap NSE", &["nmap"], &["/nmaplowercheck"]), (TOOL_SCRIPT, &["python-requests", "python-urllib", "aiohttp", "curl/", "wget/", "go-http-client", "libwww-perl"], &[]),
];
/// Files nobody should get to see: code, name, parts of the path.
const LEAKS: [(&str, &str, &[&str]); 7] = [
    ("env", "ortam dosyası", &[".env"]), ("git", "git deposu", &["/.git"]), ("svn", "svn/hg", &["/.svn", "/.hg"]), ("backup", "yedek / döküm", &[".bak", ".old", ".sql", ".tar", ".tgz", ".zip", ".gz", "backup", "dump"]),
    ("phpinfo", "phpinfo", &["phpinfo", "info.php", "/test.php"]),
    ("config", "yapılandırma", &["wp-config", "config.php", "configuration.php", "settings.py", "web.config", "/.aws", "/.ssh", "id_rsa"]), ("status", "sunucu durumu", &["/server-status", "/server-info", "/.ds_store"]),
];
const HEADLESS: [&str; 8] = ["electron/", "headlesschrome", "phantomjs", "playwright", "puppeteer", "selenium", "slimerjs", "webdriver"];

/// (code, name) of what was asked for.
fn content_kind(path: &str) -> (&'static str, &'static str) {
    let p = path.to_lowercase();
    if ["/api/", "/wp-json", "/graphql", "/ajax"].iter().any(|s| p.starts_with(s)) || p.contains("admin-ajax") {
        return ("api", "API");
    }
    match ext(&p).as_str() {
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "avif" | "svg" | "ico" | "bmp" => ("image", "görsel"),
        "css" | "js" | "mjs" | "map" => ("style", "stil/betik"),
        "woff" | "woff2" | "ttf" | "otf" | "eot" => ("font", "yazı tipi"),
        "mp4" | "webm" | "mp3" | "ogg" | "wav" | "m3u8" | "ts" => ("media", "medya"),
        "pdf" | "zip" | "rar" | "7z" | "gz" | "tar" | "exe" | "apk" | "dmg" | "doc" | "docx" | "xls" | "xlsx" | "csv" => ("download", "indirme"),
        "json" | "xml" | "txt" | "rss" | "atom" => ("data", "veri"),
        _ => ("page", "sayfa"),
    }
}

/// Signs of a client that calls itself a browser and does not act like one, each with the number behind it.
fn headless(evs: &[Arc<Event>]) -> Vec<Value> {
    let mut out = Vec::new();
    let mut say = |code: &str, k: &str, v: String, lvl: &str| out.push(json!({"code": code, "k": k, "v": v, "lvl": lvl}));
    let uas: HashSet<&str> = evs.iter().map(|e| &*e.ua).collect();
    let uas: Vec<String> = uas.into_iter().map(str::to_lowercase).collect();
    let tokens: Vec<&str> = HEADLESS.into_iter().filter(|t| uas.iter().any(|u| u.contains(t))).collect();
    if !tokens.is_empty() {
        say("ua_token", "Otomasyon UA belirteci", tokens.join(", "), "bad");
    }
    let browser = uas.iter().any(|u| u.contains("mozilla/") && ["chrome/", "firefox/", "safari/"].iter().any(|b| u.contains(b)));
    let none = |s: &str| matches!(s, "" | "-");
    let pages: Vec<&Arc<Event>> = evs.iter().filter(|e| !is_static(&e.path) && e.st != 101).collect();
    if browser && pages.len() >= 10 && pages.len() == evs.len() {
        say("no_static", "Tarayıcı UA'sı ama hiç statik dosya yok", format!("{} sayfa, 0 css/js/görsel", pages.len()), "bad");
    }
    let no_language = evs.iter().filter(|e| none(&e.al)).count();
    if browser && evs.len() >= 10 && no_language as f64 >= evs.len() as f64 * 0.9 {
        say("no_al", "Accept-Language yok", format!("isteklerin %{}'i", whole(no_language as f64 * 100.0 / evs.len() as f64)), "warn");
    }
    let acts = |a: &str| evs.iter().filter(|e| &*e.act == a).count();
    let asked = acts("chal");
    if asked >= 3 && acts("chal-ok") == 0 {
        say("chal_never", "Challenge'ı hiç geçemedi (JS çalıştırmıyor olabilir)", format!("{asked} challenge, 0 geçiş"), "bad");
    }
    let no_referer = pages.iter().skip(1).filter(|e| none(&e.referer)).count();
    if browser && pages.len() >= 10 && no_referer as f64 >= (pages.len() - 1) as f64 * 0.95 {
        say("no_ref", "Sayfa geçişlerinde referrer yok", format!("{no_referer} / {}", pages.len() - 1), "warn");
    }
    out
}

/// The bot it claims to be: what is decided for it, how it is verified and with what result, does it keep to robots.txt.
fn bot_card(app: &App, ip: &str, evs: &[Arc<Event>]) -> Value {
    let mut claims: HashMap<&str, Option<&'static str>> = HashMap::new();
    let of: Vec<Option<&'static str>> = evs.iter().map(|e| *claims.entry(&e.ua).or_insert_with(|| crate::botcheck::claim(&e.ua).map(|i| crate::botcheck::BOTS[i].0))).collect();
    let Some((name, n)) = most_common(&count(of.iter().flatten().copied())).into_iter().next() else { return Value::Null };
    let its = || evs.iter().zip(&of).filter(|(_, b)| **b == Some(name)).map(|(e, _)| e);
    let Some(sample) = its().last() else { return Value::Null };
    let o = crate::useragents::parse(&sample.ua);
    let mut rules: HashMap<(&str, &str), Option<Vec<(bool, String)>>> = HashMap::new();
    let (mut checked, mut against) = (0u64, IndexMap::new());
    for e in its() {
        let found = rules.entry((&e.host, &e.ua)).or_insert_with(|| crate::botpolicy::robots_rules(app, &crate::botpolicy::norm_site(&e.host), &e.ua).filter(|r| !r.is_empty()));
        let Some(found) = found else { continue };
        checked += 1;
        let url = if e.query.is_empty() { e.path.to_string() } else { format!("{}?{}", e.path, e.query) };
        if !crate::botpolicy::robots_allowed(found, &url) {
            bump(&mut against, format!("{}{}", e.host, e.path));
        }
    }
    json!({"name": name, "n": n, "policy": crate::botpolicy::policy_of(app, Some(name)), "method": crate::botcheck::method_of(name), "verified": app.botcheck.status(ip, &sample.ua).1,
           "feeds": crate::botcheck::FEEDS.iter().find(|f| f.0 == name).map_or(&[][..], |f| f.1), "cat": &o.cat, "sub": &o.sub, "robots_checked": checked, "robots_disallowed": against.values().sum::<u64>(),
           "robots_examples": listed(&against, 5)})
}

#[derive(Default)]
struct Site<'a> {
    n: u64,
    blocked: u64,
    e4: u64,
    e5: u64,
    post: u64,
    bytes: i64,
    paths: HashSet<&'a str>,
}

/// The attacks and whether they got anything, tools, files it was after, its sites, what kind of content, its user agents
/// taken apart, and the user agents its fingerprints came with.
pub(crate) fn forensics(app: &App, ip: &str, evs: &[Arc<Event>], all: &[Arc<Event>]) -> Value {
    let mut tools: IndexMap<&str, (u64, bool, bool)> = IndexMap::new();
    let mut leaks: IndexMap<usize, (u64, u64, IndexMap<&str, u64>)> = IndexMap::new();
    let mut sites: IndexMap<&str, Site> = IndexMap::new();
    let mut kinds: IndexMap<(&str, &str), u64> = IndexMap::new();
    let mut not_found: HashMap<&str, Vec<f64>> = HashMap::new();
    let conv_paths = crate::ipextra::conv_paths(app);
    let mut conv: IndexMap<&str, u64> = IndexMap::new();
    let served = |e: &Event| (200..300).contains(&e.st) && !blocked(e);
    for e in evs {
        let s = sites.entry(&e.host).or_default();
        s.n += 1;
        s.paths.insert(&e.path);
        s.bytes += e.bytes;
        s.blocked += u64::from(blocked(e));
        s.e4 += u64::from((400..500).contains(&e.st));
        s.e5 += u64::from(e.st >= 500);
        s.post += u64::from(&*e.method == "POST");
        if e.st == 404 {
            not_found.entry(&e.host).or_default().push(e.bytes as f64);
        }
        bump(&mut kinds, content_kind(&e.path));
        let (ua, p) = (e.ua.to_lowercase(), e.path.to_lowercase());
        for (name, in_ua, in_path) in TOOLS {
            let by_ua = in_ua.iter().any(|u| ua.contains(u));
            if by_ua || in_path.iter().any(|x| p.contains(x)) {
                let t = tools.entry(name).or_default();
                *t = (t.0 + 1, t.1 || by_ua, t.2 || !by_ua);
            }
        }
        if let Some(i) = LEAKS.iter().position(|l| l.2.iter().any(|x| p.contains(x))) {
            let l = leaks.entry(i).or_default();
            (l.0, l.1) = (l.0 + 1, l.1 + u64::from(served(e)));
            bump(&mut l.2, &e.path);
        }
        if let Some(c) = rows(&conv_paths).iter().filter_map(Value::as_str).find(|c| p.starts_with(c)) {
            bump(&mut conv, c);
        }
    }
    // a 200 to an attack that is far from the size of the site's own "not found" page may be the real thing
    let usual: HashMap<&str, f64> = not_found.into_iter().filter_map(|(h, v)| Some((h, median(v)?))).collect();
    let mut attacks = Vec::new();
    for e in evs {
        let sus = crate::live::suspicious(e);
        if !sus.is_empty() {
            let ok = served(e);
            let odd = ok && usual.get(&*e.host).is_some_and(|b| (e.bytes as f64 - b).abs() > (b * 0.5).max(512.0));
            attacks.push((ok, odd, e, sus));
        }
    }
    let latest: Vec<Value> = attacks[attacks.len().saturating_sub(200)..]
        .iter()
        .map(|(ok, odd, e, sus)| json!({"ts": e.ts, "method": &*e.method, "host": &*e.host, "path": &*e.path, "q": &*e.query, "st": e.st, "bytes": e.bytes, "act": &*e.act, "sus": sus, "ok": ok, "odd": odd}))
        .collect();
    let ua_parse: Vec<Value> = most_common(&count(evs.iter().map(|e| &*e.ua)))
        .into_iter()
        .take(8)
        .map(|(ua, n)| {
            let o = crate::useragents::parse(ua);
            let (os, dev) = crate::useragents::os_dev(ua);
            let dev = if o.dev.is_empty() { dev } else { o.dev.to_string() };
            json!({"ua": ua, "n": n, "pid": &o.pid, "fam": &o.fam, "cat": &o.cat, "major": o.major, "sub": &o.sub, "os": os, "dev": dev, "eng": &o.eng, "sig": o.sig.iter().map(|x| json!([x.k, x.label, x.w])).collect::<Vec<_>>(),
                   "imp": crate::useragents::impossible(ua, &o.fam), "old": crate::useragents::is_old(&o.fam, o.major)})
        })
        .collect();
    tools.sort_by(|_, a, _, b| b.0.cmp(&a.0));
    leaks.sort_by(|_, a, _, b| b.0.cmp(&a.0));
    sites.sort_by(|_, a, _, b| b.n.cmp(&a.n));
    let card = bot_card(app, ip, evs);
    json!({
        // a verified bot is no browser in the first place
        "headless": if card["verified"] == true { Vec::new() } else { headless(evs) },
        "conv": listed(&conv, usize::MAX), "conv_paths": conv_paths, "botcard": card,
        "attacks": latest, "attack_n": attacks.len(), "attack_ok": attacks.iter().filter(|a| a.0).count(), "attack_odd": attacks.iter().filter(|a| a.1).count(),
        "tools": tools.iter().map(|(k, (n, ua, path))| {
            let how: Vec<(&str, &str)> = [(*ua, ("ua", "UA")), (*path, ("path", "yol"))].into_iter().filter(|h| h.0).map(|h| h.1).collect();
            json!({"code": (*k == TOOL_SCRIPT).then_some("script"), "k": k, "n": n, "how_codes": how.iter().map(|h| h.0).collect::<Vec<_>>(), "how": how.iter().map(|h| h.1).collect::<Vec<_>>().join("/")})
        }).collect::<Vec<_>>(),
        "leaks": leaks.iter().map(|(i, (n, ok, paths))| json!({"code": LEAKS[*i].0, "k": LEAKS[*i].1, "n": n, "ok": ok, "paths": listed(paths, 6)})).collect::<Vec<_>>(),
        "sites": sites.iter().take(30).map(|(h, s)| json!({"host": h, "n": s.n, "blk": s.blocked, "e4": s.e4, "e5": s.e5, "paths": s.paths.len(), "post": s.post, "bytes": s.bytes})).collect::<Vec<_>>(),
        "ctypes": most_common(&kinds).into_iter().map(|((code, k), n)| json!({"code": code, "k": k, "n": n})).collect::<Vec<_>>(),
        "ua_parse": ua_parse, "fp_ua": fingerprints(ip, evs, all),
    })
}

fn fingerprints(ip: &str, evs: &[Arc<Event>], all: &[Arc<Event>]) -> Vec<Value> {
    let fps: IndexSet<&str> = evs.iter().map(|e| &*e.fp).filter(|f| !matches!(*f, "" | "-")).collect();
    let mut by: IndexMap<&str, IndexMap<&str, (u64, HashSet<&str>)>> = fps.iter().map(|f| (*f, IndexMap::new())).collect();
    for e in all {
        if let Some(uas) = by.get_mut(&*e.fp) {
            let x = uas.entry(&e.ua).or_default();
            x.0 += 1;
            x.1.insert(&e.ip);
        }
    }
    by.sort_by(|_, a, _, b| b.values().map(|x| x.0).sum::<u64>().cmp(&a.values().map(|x| x.0).sum()));
    by.into_iter()
        .take(6)
        .map(|(fp, mut uas)| {
            uas.sort_by(|_, a, _, b| b.0.cmp(&a.0));
            let families: BTreeSet<String> = uas.keys().map(|u| crate::useragents::classify(u).fam.to_string()).filter(|f| !f.is_empty()).collect();
            json!({"fp": fp, "n_ua": uas.len(), "fams": families.iter().take(8).collect::<Vec<_>>(),
                   "uas": uas.iter().take(8).map(|(u, x)| json!({"ua": u, "n": x.0, "ips": x.1.len(), "mine": x.1.contains(ip)})).collect::<Vec<_>>()})
        })
        .collect()
}

// ---------- the comparisons, loaded after the page is up ----------

fn simulate(k: &Known, ip: &str, evs: &[Arc<Event>], all: &[Arc<Event>], asn: &str) -> Vec<Value> {
    let Some(net) = around(ip) else { return Vec::new() };
    let mut cands: Vec<(&str, &str, String)> = vec![("ip", "IP", ip.to_string()), ("net", if net.first.is_ipv4() { "/24" } else { "/64" }, net.key())];
    if !matches!(asn, "" | "-") {
        cands.push(("asn", "ASN", asn.to_string()));
    }
    cands.extend(most_common(&count(evs.iter().map(|e| &*e.fp).filter(|f| *f != "-"))).into_iter().take(3).map(|(f, _)| ("fp", "Parmak izi", f.to_string())));
    cands.extend(most_common(&count(evs.iter().map(|e| &*e.ua))).into_iter().take(2).filter(|(u, _)| !matches!(*u, "" | "-")).map(|(u, _)| ("ua", "User-Agent", u.to_string())));
    let (mut inside, mut spared, mut bots): (HashMap<&str, bool>, HashMap<&str, bool>, HashMap<(&str, &str), bool>) = Default::default();
    let mut out = Vec::with_capacity(cands.len());
    for (code, label, value) in &cands {
        let (mut n, mut stopped, mut allowed, mut verified) = (0u64, 0u64, 0u64, 0u64);
        let (mut ips, mut hosts): (HashSet<&str>, HashSet<&str>) = Default::default();
        for e in all {
            let hit = match *code {
                "ip" => *e.ip == **value,
                "net" => *inside.entry(&e.ip).or_insert_with(|| e.ip.parse().is_ok_and(|a| net.contains(a))),
                "asn" => *e.asn == **value,
                "fp" => *e.fp == **value,
                _ => *e.ua == **value,
            };
            if !hit {
                continue;
            }
            n += 1;
            stopped += u64::from(blocked(e));
            ips.insert(&e.ip);
            hosts.insert(&e.host);
            if *spared.entry(&e.ip).or_insert_with(|| k.allowed(&e.ip) || k.protected(&e.ip)) {
                allowed += 1;
            } else if *bots.entry((&e.ip, &e.ua)).or_insert_with(|| k.verified_bot(&e.ip, &e.ua)) {
                verified += 1;
            }
        }
        out.push(json!({"scope": label, "scope_code": code, "value": value, "events": n, "ips": ips.len(), "other_ips": ips.len() - usize::from(ips.contains(ip)), "hosts": hosts.len(), "already_blocked": stopped,
                        "wl_events": allowed, "verified_bot_events": verified}));
    }
    out
}

const MINI_KEYS: [&str; 6] = ["static_ratio", "rpm", "gap_median", "err4_ratio", "unique_ratio", "ratio_304"];

/// The few numbers clients are compared by, in the order of `MINI_KEYS`.
fn mini(evs: &[&Arc<Event>]) -> [Option<f64>; 6] {
    let n = evs.len() as f64;
    let mut ts: Vec<f64> = evs.iter().map(|e| e.ts).collect();
    ts.sort_by(f64::total_cmp);
    let share = |f: &dyn Fn(&Event) -> bool| Some(evs.iter().filter(|e| f(e)).count() as f64 / n);
    let span = (ts[ts.len() - 1] - ts[0]).max(60.0);
    let paths: HashSet<&str> = evs.iter().map(|e| &*e.path).collect();
    [
        share(&|e| is_static(&e.path)), Some(n / (span / 60.0)), median(ts.windows(2).map(|w| w[1] - w[0]).collect()), share(&|e| (400..500).contains(&e.st) && e.st != 403), Some(paths.len() as f64 / n),
        share(&|e| e.st == 304),
    ]
}

/// What verified bots and ordinary browsers look like in the same numbers.
fn reference(k: &Known, all: &[Arc<Event>]) -> Value {
    let (mut bots, mut browsers): (IndexMap<&str, Vec<&Arc<Event>>>, IndexMap<&str, Vec<&Arc<Event>>>) = Default::default();
    let mut kinds: HashMap<&str, bool> = HashMap::new();
    let mut verified: HashMap<(&str, &str), bool> = HashMap::new();
    for e in all {
        if *kinds.entry(&e.ua).or_insert_with(|| &*crate::useragents::classify(&e.ua).cat == "tarayıcı") {
            if !blocked(e) && &*e.act != "chal" {
                browsers.entry(&e.ip).or_default().push(e);
            }
        } else if *verified.entry((&e.ip, &e.ua)).or_insert_with(|| k.verified_bot(&e.ip, &e.ua)) {
            bots.entry(&e.ip).or_default().push(e);
        }
    }
    let middle = |by: IndexMap<&str, Vec<&Arc<Event>>>| {
        let rows: Vec<_> = by.values().filter(|v| v.len() >= 5).map(|v| mini(v)).collect();
        let mut o = json!({"ips": rows.len()});
        for (i, key) in MINI_KEYS.iter().enumerate() {
            o[*key] = json!(median(rows.iter().filter_map(|r| r[i]).collect()));
        }
        o
    };
    json!({"verified_bot": middle(bots), "browser": middle(browsers)})
}

#[derive(Default)]
struct Twin<'a> {
    cc: &'a str,
    asn: &'a str,
    n: u64,
    blocked: u64,
    fp: BTreeSet<&'a str>,
    ua: bool,
}

/// Others with its fingerprints or its usual user agent: a pool of proxies, or one client spread over many addresses.
fn same_client(k: &Known, ip: &str, evs: &[Arc<Event>], all: &[Arc<Event>]) -> Value {
    let fps: Vec<&str> = most_common(&count(evs.iter().map(|e| &*e.fp).filter(|f| *f != "-"))).into_iter().take(5).map(|f| f.0).collect();
    let ua = most_common(&count(evs.iter().map(|e| &*e.ua))).first().map(|u| u.0).filter(|u| !matches!(*u, "" | "-"));
    let mut by: IndexMap<&str, Twin> = IndexMap::new();
    for e in all.iter().filter(|e| &*e.ip != ip) {
        let (same_fp, same_ua) = (fps.contains(&&*e.fp), ua == Some(&*e.ua));
        if same_fp || same_ua {
            let t = by.entry(&e.ip).or_insert_with(|| Twin { cc: &e.cc, asn: &e.asn, ..Twin::default() });
            t.n += 1;
            t.blocked += u64::from(blocked(e));
            t.ua |= same_ua;
            if same_fp {
                t.fp.insert(&e.fp);
            }
        }
    }
    let distinct = |f: &dyn Fn(&Twin) -> String| by.values().map(f).collect::<HashSet<_>>().len();
    let (ccs, asns, ips) = (distinct(&|t| t.cc.into()), distinct(&|t| t.asn.into()), by.len());
    by.sort_by(|_, a, _, b| b.fp.len().cmp(&a.fp.len()).then(b.n.cmp(&a.n)));
    let top: Vec<Value> = by.iter().take(40).map(|(ip, t)| json!({"ip": ip, "cc": t.cc, "asn": t.asn, "n": t.n, "fp": t.fp, "ua": t.ua, "blocked": t.blocked, "asn_name": k.asn_name(t.asn)})).collect();
    json!({"fps": fps, "ua": ua, "ips": ips, "ccs": ccs, "asns": asns, "top": top})
}

/// Others that asked for the same patterns in the same minutes (Jaccard index). Patterns everybody asks for do not count.
fn coordinated(ip: &str, all: &[Arc<Event>]) -> Vec<Value> {
    let mut names: IndexMap<(&str, String), HashSet<&str>> = IndexMap::new();
    let mut ids: HashMap<(&str, &str), usize> = HashMap::new();
    let mut by: IndexMap<&str, HashSet<(i64, usize)>> = IndexMap::new();
    for e in all {
        let id = *ids.entry((&e.host, &e.path)).or_insert_with(|| {
            let x = names.entry((&e.host, norm_path(&e.path)));
            let i = x.index();
            x.or_default();
            i
        });
        names[id].insert(&e.ip);
        by.entry(&e.ip).or_default().insert((minute(e), id));
    }
    let telling = |x: &&(i64, usize)| names[x.1].len() <= 200;
    let Some(mine) = by.get(ip).map(|m| m.iter().filter(telling).copied().collect::<HashSet<_>>()) else { return Vec::new() };
    let mut out: Vec<(f64, Value)> = Vec::new();
    for (other, theirs) in by.iter().filter(|(o, _)| **o != ip) {
        let mut shared: Vec<&(i64, usize)> = theirs.iter().filter(|x| mine.contains(x)).collect();
        if shared.len() < 3 {
            continue;
        }
        let j = shared.len() as f64 / (mine.len() + theirs.iter().filter(telling).count() - shared.len()) as f64;
        if j >= 0.2 {
            shared.sort_unstable();
            let n = shared.len();
            let patterns: Vec<String> = most_common(&count(shared.into_iter().map(|x| x.1))).into_iter().take(3).filter_map(|(i, _)| names.get_index(i)).map(|((h, p), _)| format!("{h}{p}")).collect();
            out.push((j, json!({"ip": other, "shared": n, "jaccard": r(j, 3), "patterns": patterns})));
        }
    }
    out.sort_by(|a, b| b.0.total_cmp(&a.0));
    out.into_iter().take(30).map(|x| x.1).collect()
}

/// When its latest rule falls inside the window: who came after it with the fingerprints and user agents it had before.
fn since_rule(app: &App, ip: &str, evs: &[Arc<Event>], all: &[Arc<Event>]) -> Value {
    let rule = app.db.conn().query_row("SELECT id, kind, action, created FROM enf_rules WHERE value = ?1 ORDER BY created DESC LIMIT 1", [ip], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, f64>(3)?))
    });
    let Some((id, kind, action, t)) = rule.ok().filter(|r| all.first().is_some_and(|e| r.3 >= e.ts)) else { return Value::Null };
    let (before, after): (Vec<&Arc<Event>>, Vec<&Arc<Event>>) = evs.iter().partition(|e| e.ts < t);
    let fps: HashSet<&str> = before.iter().map(|e| &*e.fp).filter(|f| !matches!(*f, "" | "-")).collect();
    let uas: HashSet<&str> = before.iter().map(|e| &*e.ua).filter(|u| !u.is_empty()).collect();
    let mut others: IndexMap<&str, (u64, BTreeSet<&str>, bool)> = IndexMap::new();
    for e in all.iter().filter(|e| e.ts >= t && &*e.ip != ip) {
        let (same_fp, same_ua) = (fps.contains(&*e.fp), uas.contains(&*e.ua));
        if same_fp || same_ua {
            let o = others.entry(&e.ip).or_default();
            (o.0, o.2) = (o.0 + 1, o.2 || same_ua);
            if same_fp {
                o.1.insert(&e.fp);
            }
        }
    }
    others.retain(|_, o| !o.1.is_empty());
    others.sort_by(|_, a, _, b| b.0.cmp(&a.0));
    json!({"rule": {"id": id, "kind": kind, "action": action, "created": t}, "before_n": before.len(), "after_n": after.len(), "after_ok": after.iter().filter(|e| !blocked(e) && e.st < 400).count(),
           "others": others.iter().take(20).map(|(ip, o)| json!({"ip": ip, "n": o.0, "fp": o.1, "ua": o.2})).collect::<Vec<_>>()})
}

fn extra(app: &App, ip: &str, m: i64) -> Value {
    let (k, all) = (Known::new(app), app.log.window(m));
    let evs: Vec<Arc<Event>> = all.iter().filter(|e| &*e.ip == ip).cloned().collect();
    let mut comparison = cached(&app.profiles.reference, (), Duration::from_secs(60), || reference(&k, &app.log.window(60)));
    comparison["me"] = if evs.len() >= 2 { MINI_KEYS.iter().zip(mini(&evs.iter().collect::<Vec<_>>())).map(|(k, v)| (k.to_string(), json!(v))).collect::<Map<_, _>>().into() } else { Value::Null };
    json!({"simulate": evs.last().map_or_else(Vec::new, |e| simulate(&k, ip, &evs, &all, &e.asn)), "reference": comparison, "fpnet": same_client(&k, ip, &evs, &all), "coordinated": coordinated(ip, &all),
           "shift": since_rule(app, ip, &evs, &all)})
}

// ---------- name and reputation ----------

type Remembered = Mutex<HashMap<IpAddr, (f64, Value)>>;

pub struct Profiles {
    resolver: crate::dns::Resolver,
    /// what was found, and until when it holds
    names: Remembered,
    reputation: Remembered,
    pages: Mutex<HashMap<(String, i64), Slot<Arc<Value>>>>,
    extras: Mutex<HashMap<(String, i64), Slot<Arc<Value>>>>,
    reference: Mutex<HashMap<(), Slot<Value>>>,
}

impl Profiles {
    pub fn new() -> Profiles {
        Profiles { resolver: crate::dns::Resolver::system(), names: Mutex::default(), reputation: Mutex::default(), pages: Mutex::default(), extras: Mutex::default(), reference: Mutex::default() }
    }
}

fn recalled(m: &Remembered, ip: IpAddr) -> Option<Value> {
    m.lock().unwrap_or_else(|e| e.into_inner()).get(&ip).filter(|x| x.0 > crate::db::now()).map(|x| x.1.clone())
}

fn remember(m: &Remembered, ip: IpAddr, until: f64, v: &Value) {
    let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
    if g.len() > 20_000 {
        g.clear();
    }
    g.insert(ip, (until, v.clone()));
}

/// Its reverse name (waits two seconds at most) and what AbuseIPDB says of it (seven; null without a key). An answer that
/// comes later is there the next time.
pub async fn ip_info(app: &Arc<App>, ip: IpAddr) -> (Option<String>, Value) {
    let name = async {
        if let Some(v) = recalled(&app.profiles.names, ip) {
            return v;
        }
        let a = app.clone();
        let asked = tokio::spawn(async move {
            use crate::dns::{reverse_name, Answer, PTR};
            let v = match a.profiles.resolver.ask(&reverse_name(ip), PTR).await {
                Answer::Unknown => return Value::Null,
                Answer::Names(l) => json!(l.into_iter().next().filter(|n| !n.is_empty())),
                _ => Value::Null,
            };
            remember(&a.profiles.names, ip, crate::db::now() + 3600.0, &v);
            v
        });
        tokio::time::timeout(Duration::from_secs(2), asked).await.ok().and_then(Result::ok).unwrap_or_default()
    };
    let reputation = async {
        if !crate::abuseipdb::is_global(ip) || crate::abuseipdb::keys(&app.db).is_empty() {
            return Value::Null;
        }
        if let Some(v) = recalled(&app.profiles.reputation, ip) {
            return v;
        }
        if let Some((score, reports, _, ts)) = crate::abuseipdb::cached(&app.db, &ip.to_string()) {
            let v = json!({"score": score, "reports": reports});
            remember(&app.profiles.reputation, ip, ts + crate::abuseipdb::CHECK_TTL, &v);
            return v;
        }
        let a = app.clone();
        let asked = tokio::spawn(async move {
            let v = crate::abuseipdb::lookup(&a, &ip.to_string()).await;
            remember(&a.profiles.reputation, ip, crate::db::now() + if v.get("err").is_some() { 300.0 } else { crate::abuseipdb::CHECK_TTL }, &v);
            v
        });
        tokio::time::timeout(Duration::from_secs(7), asked).await.ok().and_then(Result::ok).unwrap_or_else(|| json!({"score": null, "reports": null, "err": "AbuseIPDB zaman aşımı"}))
    };
    let (name, reputation) = tokio::join!(name, reputation);
    (name.as_str().map(str::to_string), reputation)
}

// ---------- the page ----------

/// `all`: every request of the window; `evs`: those of the address; `keep`: how many of its latest are listed.
#[allow(clippy::too_many_arguments)]
fn build(app: &App, ip: &str, evs: &[Arc<Event>], all: &[Arc<Event>], now: f64, window: f64, keep: usize, info: &(Option<String>, Value)) -> Value {
    let k = Known::new(app);
    let (cc, asn) = k.origin(ip, evs);
    let (uas, bot) = user_agents(app, ip, evs);
    let b = behavior(evs, now, window);
    let addr = ip.parse::<IpAddr>().ok();
    let rules: Vec<crate::rules::Rule> =
        crate::rules::load(&app.db).unwrap_or_default().into_iter().rev().filter(|r| r.action != "allow" && matches!(r.kind.as_str(), "ip" | "net") && Net::parse(&r.value).zip(addr).is_some_and(|(n, a)| n.contains(a))).collect();
    let mut rules = crate::rules::listing(&rules, &HashMap::new(), false);
    rules.iter_mut().for_each(|r| r["hits_60m"] = Value::Null);
    let same_asn = if matches!(asn.as_str(), "" | "-") { 0 } else { all.iter().filter(|e| *e.asn == *asn).map(|e| &*e.ip).collect::<HashSet<_>>().len() };
    let mut v = json!({
        "ip": ip, "version": if ip.contains(':') { 6 } else { 4 }, "generated": now, "cc": cc, "asn": asn, "asn_name": k.asn_name(&asn), "rdns": info.0, "class": app.netkind.view(app).class(ip, &asn),
        "protected": k.protected(ip), "self": k.own(ip), "whitelisted": k.allowed(ip), "rdns_allowed": k.rdns_allowed(ip), "abuse": info.1, "abuse_listed": app.pro.abuse_listed(ip),
        "map_state": k.ban_state(ip).map(|(map, value)| json!({"map": map, "value": value})), "rules": rules, "fps": listed(&count(evs.iter().map(|e| &*e.fp).filter(|f| *f != "-")), 10),
        "signals": signals(&b, &uas, &bot), "thresholds": limits(), "neighbors": neighbors(ip, all), "asn_ips_60m": same_asn, "decisions": decisions(app, ip, evs, &cc, &asn),
        "context": context(&k, ip, evs, all, &asn, &bot), "score": score(&b, &uas, &bot), "forensics": forensics(app, ip, evs, all),
        "events": evs[evs.len().saturating_sub(keep)..].iter().map(|e| shown(e)).collect::<Vec<_>>(),
    });
    (v["bot"], v["uas"], v["behavior"]) = (bot, uas.into(), b);
    v["recommend"] = recommend(&v);
    v
}

fn recent(app: &App, ip: &str, m: i64, info: &(Option<String>, Value)) -> Value {
    let all = app.log.window(m);
    let evs: Vec<Arc<Event>> = all.iter().filter(|e| &*e.ip == ip).cloned().collect();
    let mut v = build(app, ip, &evs, &all, crate::db::now(), m as f64 * 60.0, 500, info);
    v["window_m"] = m.into();
    v
}

// ---------- a past range ----------

const ARCHIVE_MAX: usize = 20_000;
/// Kept answers; one more for every change of what an answer contains, so that older files are not read.
const ARCHIVE_FILES: usize = 300;
const ARCHIVE_VERSION: u32 = 3;

/// A range that ended ten minutes ago does not change any more: its answer is kept.
struct Kept(Option<PathBuf>);

impl Kept {
    fn new(app: &App, ip: &str, from: i64, to: i64) -> Kept {
        let closed = to as f64 <= crate::db::now() - 600.0;
        Kept(closed.then(|| app.cfg.base.join("feedcache/ipp_arch").join(format!("{}_{from}_{to}.v{ARCHIVE_VERSION}.json.gz", ip.replace(':', "_")))))
    }

    fn read(&self) -> Option<Value> {
        let f = std::fs::File::open(self.0.as_ref()?).ok()?;
        // the ones not opened for longest go first
        let _ = f.set_modified(std::time::SystemTime::now());
        let mut v: Value = serde_json::from_reader(std::io::BufReader::new(flate2::read::GzDecoder::new(f))).ok()?;
        v["archive"]["cached"] = true.into();
        Some(v)
    }

    fn write(&self, v: &Value) -> std::io::Result<()> {
        let Some((path, dir)) = self.0.as_ref().and_then(|p| Some((p, p.parent()?))) else { return Ok(()) };
        std::fs::create_dir_all(dir)?;
        let tmp = path.with_extension("gz.tmp");
        let mut gz = flate2::write::GzEncoder::new(std::io::BufWriter::new(std::fs::File::create(&tmp)?), flate2::Compression::default());
        serde_json::to_writer(&mut gz, v)?;
        gz.finish()?.into_inner().map_err(|e| e.into_error())?;
        std::fs::rename(&tmp, path)?;
        let mut files: Vec<_> = std::fs::read_dir(dir)?.flatten().filter_map(|d| Some((d.metadata().ok()?.modified().ok()?, d.path()))).collect();
        files.sort();
        for (_, p) in files.iter().take(files.len().saturating_sub(ARCHIVE_FILES)) {
            std::fs::remove_file(p)?;
        }
        Ok(())
    }
}

fn past(app: &App, ip: &str, from: i64, to: i64, info: &(Option<String>, Value)) -> (u16, Value) {
    let q = HashMap::from([("ip".to_string(), ip.to_string()), ("from".to_string(), from.to_string()), ("to".to_string(), to.to_string())]);
    let (evs, truncated) = match crate::history::search(app, &q, ARCHIVE_MAX) {
        Ok((evs, cut)) => (evs.into_iter().map(Arc::new).collect::<Vec<_>>(), cut),
        Err((status, e)) => return (status, json!({"err": e})),
    };
    let mut v = build(app, ip, &evs, &evs, to as f64, (to - from) as f64, 2000, info);
    v["archive"] = json!({"from": from, "to": to, "n": evs.len(), "truncated": truncated});
    if let Err(e) = Kept::new(app, ip, from, to).write(&v) {
        eprintln!("serverperimeter: past profile not kept: {e}");
    }
    (200, v)
}

// ---------- what the panel has kept ----------

fn history(app: &App, ip: &str) -> Value {
    let c = match crate::db::reader(app) {
        Ok(c) => c,
        Err(e) => return json!({"ip": ip, "err": e}),
    };
    // a table is there once its module has run
    let get = |sql: &str, arg: &str| match list(&c, sql, [arg]).map_err(|e| e.to_string()) {
        Ok(l) => l,
        Err(e) if e.contains("no such table") => Vec::new(),
        Err(e) => vec![json!({"err": e.chars().take(120).collect::<String>()})],
    };
    let quoted = format!("\"{ip}\"");
    let mut audit = get("SELECT id, ts, actor, action, payload, undone FROM enf_audit WHERE instr(payload, ?1) > 0 ORDER BY id DESC LIMIT 50", &quoted);
    for a in &mut audit {
        if let Some(p) = a["payload"].as_str().and_then(|p| serde_json::from_str(p).ok()) {
            a["payload"] = p;
        }
    }
    let mapped = app.db.setting("inc_ip_state").is_some_and(|s| float(&s["t"]) > 0.0);
    let incidents = if mapped {
        get("SELECT i.id, i.kind, i.mkind, i.mvalue, i.label, i.summary, i.host, i.t_start, i.t_end, i.peak_rps, i.ips, i.n, i.blocked, i.open FROM inc_ip x JOIN inc_incidents i ON i.id = x.inc WHERE x.ip = ?1 ORDER BY i.id DESC LIMIT 20", ip)
    } else {
        get("SELECT id, kind, mkind, mvalue, label, summary, host, t_start, t_end, peak_rps, ips, n, blocked, open FROM inc_incidents WHERE instr(detail, ?1) > 0 ORDER BY id DESC LIMIT 20", &quoted)
    };
    json!({
        "ip": ip,
        "rules": get("SELECT id, kind, value, host, action, note, duration, created, expires, last_hit, created_by, active, removed, removed_by FROM enf_rules WHERE value = ?1 ORDER BY id DESC LIMIT 50", ip),
        "audit": audit,
        "abuse_ips": get("SELECT * FROM abuse_ips WHERE ip = ?1", ip), "abuse_checks": get("SELECT * FROM abuse_checks WHERE ip = ?1", ip),
        "rdns_cache": get("SELECT host, fc, checked FROM rdns_cache WHERE ip = ?1", ip), "bot_rdns": get("SELECT claimed, host, fcrdns, checked FROM bot_rdns WHERE ip = ?1", ip),
        "bot_days": get("SELECT bot, day, v, n, first, last FROM bot_ipday WHERE ip = ?1 ORDER BY day DESC LIMIT 60", ip),
        "gbot": get("SELECT COUNT(*) AS n, MIN(ts) AS first, MAX(ts) AS last FROM gb_r WHERE ip = ?1", ip),
        "mysql": get("SELECT COUNT(*) AS n, MIN(ts) AS first, MAX(ts) AS last, COUNT(DISTINCT user) AS users, GROUP_CONCAT(DISTINCT user) AS user_list, GROUP_CONCAT(DISTINCT db) AS dbs FROM my_login WHERE ip = ?1", ip),
        "incidents": incidents,
    })
}

// ---------- for users limited to some sites ----------

const SCORE_CANDIDATES: usize = 150;
/// An address that was never stopped is looked at from this many requests on.
const SCORE_BUSY: usize = 60;
const BEHAVIOR: [&str; 14] = ["n", "first", "last", "blocked", "chal", "unique_paths", "rpm_avg", "rpm_peak", "static", "pages", "e4", "e5", "hosts", "acts"];

fn pick(v: &Value, keys: &[&str]) -> Value {
    keys.iter().map(|k| (k.to_string(), v[*k].clone())).collect::<Map<_, _>>().into()
}

/// The attacking addresses with their score, from the requests to the user's own sites (`own`, the last `m` minutes) alone.
pub fn scores_for(app: &App, m: i64, own: &[Arc<Event>]) -> Value {
    let mut by: IndexMap<&str, (u64, Vec<Arc<Event>>)> = IndexMap::new();
    for e in own.iter().filter(|e| &*e.ip != "-") {
        let x = by.entry(&e.ip).or_default();
        x.0 += u64::from(blocked(e) || &*e.act == "chal") + if crate::signs::classify(e) != (0, 0) { 5 } else { 0 };
        x.1.push(e.clone());
    }
    by.retain(|_, x| x.0 > 0 || x.1.len() >= SCORE_BUSY);
    by.sort_by(|_, a, _, b| b.0.cmp(&a.0).then(b.1.len().cmp(&a.1.len())));
    let (k, now) = (Known::new(app), crate::db::now());
    let mut out: Vec<Value> = Vec::new();
    for (ip, (_, evs)) in by.iter().take(SCORE_CANDIDATES) {
        let (uas, bot) = user_agents(app, ip, evs);
        let b = behavior(evs, now, m as f64 * 60.0);
        let s = score(&b, &uas, &bot);
        let Some(e) = evs.last().filter(|_| int(&s["score"]) > 0) else { continue };
        let mut reasons: Vec<&Value> = rows(&s["parts"]).iter().filter(|p| int(&p["w"]) > 0).collect();
        reasons.sort_by_key(|p| -int(&p["w"]));
        // when an address was first seen is known for all sites together only, so it is not told
        out.push(json!({"ip": ip, "score": s["score"], "cc": &*e.cc, "asn": &*e.asn, "asn_name": k.asn_name(&e.asn), "n": b["n"], "reasons": reasons, "blocked": b["blocked"], "sites": rows(&b["hosts"]).len(),
                        "bot": bot, "protected": k.protected(ip), "new": null}));
    }
    out.sort_by_key(|x| (-int(&x["score"]), -int(&x["n"])));
    json!({"ips": out, "ready": app.log.caught_up()})
}

/// What the decision window reads. The names of threat lists, notes of rules, neighbours and other sites are left out.
pub fn profile_for(app: &App, ip: &str, m: i64, own: &[Arc<Event>]) -> Value {
    let evs: Vec<Arc<Event>> = own.iter().filter(|e| &*e.ip == ip).cloned().collect();
    let k = Known::new(app);
    let (cc, asn) = k.origin(ip, &evs);
    let (uas, bot) = user_agents(app, ip, &evs);
    let b = behavior(&evs, crate::db::now(), m as f64 * 60.0);
    let mut v = json!({
        "ip": ip, "window_m": m, "cc": cc, "asn": asn, "asn_name": k.asn_name(&asn), "class": pick(&app.netkind.view(app).class(ip, &asn), &["k", "label"]), "protected": k.protected(ip), "self": k.own(ip),
        "whitelisted": k.allowed(ip), "rdns_allowed": k.rdns_allowed(ip), "map_state": k.ban_state(ip).map(|_| json!({"blocked": true})), "signals": signals(&b, &uas, &bot), "score": score(&b, &uas, &bot),
    });
    (v["bot"], v["behavior"]) = (bot, b);
    v["recommend"] = recommend(&v);
    v["behavior"] = pick(&v["behavior"], &BEHAVIOR);
    v
}

pub fn simulate_for(app: &App, ip: &str, _m: i64, own: &[Arc<Event>]) -> Value {
    let evs: Vec<Arc<Event>> = own.iter().filter(|e| &*e.ip == ip).cloned().collect();
    json!({"simulate": evs.last().map_or_else(Vec::new, |e| simulate(&Known::new(app), ip, &evs, own, &e.asn))})
}

// ---------- the API ----------

fn refuse(status: u16, e: &str) -> (u16, Value) {
    (status, json!({"err": e}))
}

/// `GET /api/ip/<ip>/profile|extra|days|v6|events|history`; `ip` as `ip_arg` writes it.
pub async fn answer(app: &Arc<App>, ip: &str, what: &str, q: &HashMap<String, String>) -> (u16, Value) {
    let given = |k: &str| q.get(k).filter(|v| !v.is_empty());
    let number = |k: &str| given(k).and_then(|v| v.trim().parse::<f64>().ok()).filter(|v| v.is_finite());
    let m = given("m").and_then(|m| m.trim().parse().ok()).filter(|m| [5, 15, 30, 60].contains(m)).unwrap_or(60i64);
    let (a, addr) = (app.clone(), ip.to_string());
    let blocking = match what {
        "profile" => {
            let Ok(parsed) = ip.parse::<IpAddr>() else { return refuse(400, "geçersiz IP") };
            if given("from").is_some() && given("to").is_some() {
                let Some((from, to)) = number("from").zip(number("to")) else { return refuse(400, "from / to sayı olmalı (epoch sn)") };
                if !(to > from && to - from <= 8.0 * 86400.0) {
                    return refuse(400, "aralık 0–8 gün olmalı");
                }
                let (from, to) = (from as i64, to as i64);
                let (b, addr2) = (app.clone(), ip.to_string());
                if let Ok(Some(v)) = tokio::task::spawn_blocking(move || Kept::new(&b, &addr2, from, to).read()).await {
                    return (200, v);
                }
                let info = ip_info(app, parsed).await;
                tokio::task::spawn_blocking(move || past(&a, &addr, from, to, &info))
            } else {
                let info = ip_info(app, parsed).await;
                tokio::task::spawn_blocking(move || {
                    drop_stale(&a.profiles.pages, Duration::from_secs(60));
                    // several tabs, and the one that reloads by itself
                    let v = cached(&a.profiles.pages, (addr.clone(), m), Duration::from_secs(5), || Arc::new(recent(&a, &addr, m, &info)));
                    (200, (*v).clone())
                })
            }
        }
        "extra" => tokio::task::spawn_blocking(move || {
            drop_stale(&a.profiles.extras, Duration::from_secs(60));
            let v = cached(&a.profiles.extras, (addr.clone(), m), Duration::from_secs(10), || Arc::new(extra(&a, &addr, m)));
            (200, (*v).clone())
        }),
        "events" => {
            let Some((from, to)) = number("from").zip(number("to")) else { return refuse(400, "from / to gerekli") };
            tokio::task::spawn_blocking(move || {
                let evs: Vec<Arc<Event>> = a.log.window(60).into_iter().filter(|e| *e.ip == *addr && from <= e.ts && e.ts < to).collect();
                (200, json!({"events": evs[evs.len().saturating_sub(2000)..].iter().map(|e| shown(e)).collect::<Vec<_>>(), "total": evs.len(), "truncated": evs.len() > 2000}))
            })
        }
        "days" => tokio::task::spawn_blocking(move || crate::ipdays::days(&a, &addr)),
        "v6" => tokio::task::spawn_blocking(move || crate::ipdays::v6(&a, &addr)),
        _ => tokio::task::spawn_blocking(move || (200, history(&a, &addr))),
    };
    blocking.await.unwrap_or_else(|e| (500, json!({"err": e.to_string()})))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(second: u32, target: &str, st: i32, act: &str, ua: &str) -> Arc<Event> {
        let line = format!(r#"haproxy[1]: 192.0.2.1 TR cf AS1 [17/Nov/2026:22:{:02}:{:02}] web {st} 10 5 "GET a.example{target}" "{ua}" fp1 {act} "-""#, second / 60, second % 60);
        Arc::new(crate::collector::parse_line(&line, &mut Default::default()).expect(&line))
    }

    #[test]
    fn an_enumeration_at_a_steady_pace() {
        let evs: Vec<Arc<Event>> = (0..30).map(|i| ev(i * 2, &format!("/urun/{}", 100 + i), 200, "-", "curl/8")).collect();
        let b = behavior(&evs, evs[29].ts, 300.0);
        assert_eq!((&b["n"], &b["pages"], &b["gap_median"], &b["gap_cv"], &b["rpm_peak"]), (&json!(30), &json!(30), &json!(2.0), &json!(0.0), &json!(30)));
        assert_eq!(b["deep"]["patterns"][0], json!({"host": "a.example", "pattern": "/urun/{n}", "n": 30, "ids": 30, "asc_ratio": 1.0, "step1_ratio": 1.0}));
        assert_eq!(b["series"].as_array().unwrap().iter().map(|c| int(&c["ok"])).sum::<i64>(), 30);
        let s = score(&b, &[json!({"ua": "curl/8", "cat": "HTTP aracı"})], &Value::Null);
        // a tool 25, enumeration 15, steady 15, no static files 15
        assert_eq!(s["score"], 70);
        let p = json!({"behavior": b, "score": s, "bot": null, "protected": false, "self": false, "whitelisted": false});
        assert_eq!(recommend(&p)["code"], "challenge");
    }

    #[test]
    fn sessions_errors_and_verification() {
        let evs = [ev(0, "/", 200, "-", "x"), ev(10, "/a.css", 200, "chal", "x"), ev(14, "/", 200, "chal-ok", "x"), ev(400, "/.env", 403, "ban", "x"), ev(401, "/b", 404, "-", "x")];
        let b = behavior(&evs, evs[4].ts, 3600.0);
        assert_eq!((rows(&b["sessions"]).len(), &b["blocked"], &b["e4"], &b["static"], &b["chal"]), (2, &json!(1), &json!(1), &json!(1), &json!(1)));
        assert_eq!((&b["challenge"]["wait_median"], &b["deep"]["after_error"]["after_total"], &b["suspicious"][0]["k"]), (&json!(4.0), &json!(1), &json!("tarama")));
        assert!(behavior(&[], 1e9, 300.0)["first"].is_null() && score(&behavior(&[], 1e9, 300.0), &[], &Value::Null)["score"].is_null());
        assert_eq!((ext("/a.b/c"), ext("/x/y.TAR.GZ"), content_kind("/wp-json/x.png").0, median(vec![3.0, 1.0, 2.0, 4.0])), (String::new(), "gz".into(), "api", Some(2.5)));
    }
}
