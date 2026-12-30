//! The tables of the live screen (`/api/live/…`). They read the requests in memory only when somebody has a table
//! open, one at a time, and every answer says how long to wait for the next: fifty times what it took, so that the
//! open screen never costs more than about 2 % of one core, however long the period and heavy the traffic.

use crate::bots::Status;
use crate::collector::Event;
use crate::livecount::{end_of, End, SECONDS};
use crate::lock::Mutex;
use crate::{auth, App};
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use rusqlite::OptionalExtension;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock};
use std::time::Instant;

const ROWS: usize = 100;
/// Seconds between two answers for the same table: at least, and at most.
const EVERY: (f64, f64) = (2.0, 120.0);
const SHARE: f64 = 50.0;
/// Addresses looked at closely for the suspects.
const CLOSE: usize = 3000;
const PATHS: usize = 500;

static ASSET: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?i)\.(?:css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|mp4|webm|mp3)$").expect("pattern")
});
static LOGIN: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?i)wp-login\.php|xmlrpc\.php|log-?in|sign-?in|/auth|giri[sş]|oturum|/administrator|/wp-admin|/admin(?:/|\.php|$)|/session|/token").expect("pattern")
});
/// Languages spoken by few outside these countries: a browser asking for one from elsewhere is worth a look, no more.
const HOME: [(&str, &[&str]); 8] = [
    ("zh", &["CN", "HK", "TW", "SG", "MO", "MY"]),
    ("ru", &["RU", "BY", "KZ", "KG", "UA", "MD", "UZ", "TJ", "AM", "AZ", "GE", "LV", "LT", "EE", "IL", "TM"]),
    ("vi", &["VN"]),
    ("ko", &["KR", "KP"]),
    ("ja", &["JP"]),
    ("th", &["TH"]),
    ("id", &["ID"]),
    ("fa", &["IR", "AF", "TJ"]),
];

type Events = [Arc<Event>];

#[derive(Default, Clone)]
struct Sum {
    n: u64,
    pass: u64,
    held: u64,
    blocked: u64,
    limited: u64,
    s4: u64,
    s5: u64,
    bytes: u64,
    ms: u64,
}

impl Sum {
    fn add(&mut self, e: &Event) {
        self.n += 1;
        match end_of(e) {
            End::Passed(_) => {
                self.pass += 1;
                self.ms += e.ms.max(0) as u64;
            }
            End::Held => self.held += 1,
            End::Blocked(_) => self.blocked += 1,
            End::Limited => self.limited += 1,
        }
        self.s4 += u64::from((400..500).contains(&e.st) && e.st != 403);
        self.s5 += u64::from(e.st >= 500);
        self.bytes += e.bytes.max(0) as u64;
    }

    fn mean(&self) -> Value {
        if self.pass == 0 { Value::Null } else { (self.ms / self.pass).into() }
    }

    fn row(&self, k: &str) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("k".into(), k.into());
        for (name, v) in [("n", self.n), ("pass", self.pass), ("held", self.held), ("bl", self.blocked), ("rl", self.limited), ("s4", self.s4), ("s5", self.s5), ("bytes", self.bytes)] {
            m.insert(name.into(), v.into());
        }
        m.insert("ms".into(), self.mean());
        m
    }
}

fn passed(e: &Event) -> bool {
    matches!(end_of(e), End::Passed(_))
}

fn asset(path: &str) -> bool {
    path.rfind('.').is_some_and(|i| path.len() - i <= 6) && ASSET.is_match(path)
}

/// Rows with the most requests, at most `ROWS`.
fn busiest<'a>(by: HashMap<&'a str, Sum>) -> Vec<(&'a str, Sum)> {
    let mut v: Vec<_> = by.into_iter().collect();
    v.sort_by(|a, b| b.1.n.cmp(&a.1.n).then(a.0.cmp(b.0)));
    v.truncate(ROWS);
    v
}

fn grouped<'a>(evs: &'a Events, key: impl Fn(&'a Event) -> &'a str) -> HashMap<&'a str, Sum> {
    let mut by: HashMap<&str, Sum> = HashMap::new();
    evs.iter().for_each(|e| by.entry(key(e)).or_default().add(e));
    by
}

/// Which crawler each request claims to be: every address and user agent is looked up once.
struct Crawlers<'a>(HashMap<(&'a str, &'a str), Status>);

impl<'a> Crawlers<'a> {
    fn of(app: &App, evs: &'a Events) -> Crawlers<'a> {
        let pairs: HashSet<(&str, &str)> = evs.iter().map(|e| (&*e.ip, &*e.ua)).collect();
        let pairs: Vec<_> = pairs.into_iter().collect();
        let mut out = HashMap::with_capacity(pairs.len());
        // the lock of the crawler list is also needed for the live feed: not for the whole of a long list
        for part in pairs.chunks(5000) {
            out.extend(part.iter().copied().zip(app.bots.status_many(&app.db, part.iter().copied())));
        }
        Crawlers(out)
    }

    fn get(&self, e: &Event) -> Status {
        self.0.get(&(&*e.ip, &*e.ua)).copied().unwrap_or(Status { claimed: None, verified: None })
    }
}

fn hosts(evs: &Events, before: Option<&Events>) -> Vec<Value> {
    let mut old = before.map(|b| grouped(b, |e| &e.host));
    let mut by = grouped(evs, |e| &e.host);
    if let Some(old) = &old {
        // a site that went silent has no request in this period
        old.iter().filter(|(_, s)| s.n >= 10).for_each(|(k, _)| { by.entry(k).or_default(); });
    }
    let mut rows: Vec<_> = by.into_iter().collect();
    let was = |old: &Option<HashMap<&str, Sum>>, k: &str| old.as_ref().and_then(|o| o.get(k)).map_or(0, |s| s.n);
    rows.sort_by_key(|(k, s)| (std::cmp::Reverse(s.n.max(if s.n == 0 { was(&old, k) } else { 0 })), *k));
    rows.truncate(ROWS);
    rows.into_iter()
        .map(|(k, s)| {
            let mut m = s.row(k);
            let prev = old.as_mut().map(|o| o.remove(k).unwrap_or_default());
            m.insert("prev_n".into(), json!(prev.as_ref().map(|p| p.n)));
            m.insert("prev_ms".into(), prev.map_or(Value::Null, |p| p.mean()));
            m.into()
        })
        .collect()
}

fn who(app: &App, evs: &Events) -> Vec<Value> {
    let bots = Crawlers::of(app, evs);
    let mut by: HashMap<&str, Sum> = ["human", "verified", "fake", "unknown", "suspicious"].map(|k| (k, Sum::default())).into();
    for e in evs {
        let k = match bots.get(e) {
            Status { claimed: Some(_), verified: Some(true) } => "verified",
            Status { claimed: Some(_), verified: Some(false) } => "fake",
            Status { claimed: Some(_), verified: None } => "unknown",
            _ if !crate::live::suspicious(e).is_empty() => "suspicious",
            _ => "human",
        };
        by.entry(k).or_default().add(e);
    }
    busiest(by).into_iter().map(|(k, s)| s.row(k).into()).collect()
}

fn crawlers(app: &App, evs: &Events) -> Vec<Value> {
    let bots = Crawlers::of(app, evs);
    let mut by: HashMap<&str, (Sum, [u64; 3])> = HashMap::new();
    for e in evs {
        let s = bots.get(e);
        let Some(name) = s.claimed else { continue };
        let b = by.entry(name).or_default();
        b.0.add(e);
        b.1[match s.verified { Some(true) => 0, Some(false) => 1, None => 2 }] += 1;
    }
    let mut rows: Vec<_> = by.into_iter().collect();
    rows.sort_by_key(|(_, (s, _))| std::cmp::Reverse(s.n));
    rows.into_iter()
        .map(|(k, (s, [ok, fake, unknown]))| {
            let mut m = s.row(k);
            m.extend([("ok".to_string(), ok.into()), ("fake".into(), fake.into()), ("unknown".into(), unknown.into())]);
            m.into()
        })
        .collect()
}

fn rule_rows(app: &App, evs: &Events) -> Result<Vec<Value>, String> {
    let list: Vec<_> = crate::rules::load(&app.db).map_err(|e| e.to_string())?.into_iter().filter(|r| r.action != "allow").collect();
    let hits = crate::rules::Matcher::new(&list).hits(evs);
    let mut rows: Vec<_> = list.iter().map(|r| (hits.get(&r.id).copied().unwrap_or_default(), r)).collect();
    rows.sort_by_key(|((n, _), r)| std::cmp::Reverse((*n, r.id)));
    let acted = rows.iter().take_while(|((n, _), _)| *n > 0).count().min(ROWS);
    let idle = rows.iter().filter(|((n, _), _)| *n == 0).take(ROWS);
    Ok(rows[..acted]
        .iter()
        .chain(idle)
        .map(|((n, last), r)| json!({"id": r.id, "kind": r.kind, "value": r.value, "host": r.host, "action": r.action, "note": r.note, "n": n, "last": (*n > 0).then_some(last), "created": r.created}))
        .collect())
}

fn pages(evs: &Events) -> Vec<Value> {
    let mut by: HashMap<(&str, &str), (u64, u64, u64, i64)> = HashMap::new();
    for e in evs.iter().filter(|e| passed(e)) {
        let p = by.entry((&e.host, &e.path)).or_default();
        p.0 += 1;
        p.1 += u64::from(e.st >= 500);
        p.2 += e.ms.max(0) as u64;
        p.3 = p.3.max(e.ms);
    }
    let mut rows: Vec<_> = by.into_iter().collect();
    rows.sort_by(|(a, x), (b, y)| y.1.cmp(&x.1).then((y.2 / y.0).cmp(&(x.2 / x.0))).then(a.cmp(b)));
    rows.truncate(ROWS);
    rows.into_iter().map(|((host, path), (n, s5, ms, max))| json!({"host": host, "path": path, "n": n, "s5": s5, "ms": ms / n, "max_ms": max})).collect()
}

fn broken_links(app: &App, evs: &Events) -> Vec<Value> {
    let bots = Crawlers::of(app, evs);
    let mut by: HashMap<(&str, &str), (u64, HashMap<&str, u64>)> = HashMap::new();
    for e in evs.iter().filter(|e| matches!(e.st, 404 | 410) && passed(e)) {
        if bots.get(e).claimed.is_some() || !crate::live::suspicious(e).is_empty() {
            continue;
        }
        let p = by.entry((&e.host, &e.path)).or_default();
        p.0 += 1;
        if !matches!(&*e.referer, "-" | "") {
            *p.1.entry(&e.referer).or_default() += 1;
        }
    }
    let mut rows: Vec<_> = by.into_iter().collect();
    rows.sort_by(|(a, x), (b, y)| y.0.cmp(&x.0).then(a.cmp(b)));
    rows.truncate(ROWS);
    rows.into_iter()
        .map(|((host, path), (n, refs))| json!({"host": host, "path": path, "n": n, "ref": refs.into_iter().max_by_key(|(r, n)| (*n, std::cmp::Reverse(*r))).map_or("", |(r, _)| r)}))
        .collect()
}

fn google(app: &App, evs: &Events) -> Vec<Value> {
    // the user agent decides first: Google's requests are few among many
    let evs: Vec<Arc<Event>> = evs.iter().filter(|e| crate::bots::claim_of_known(&e.ua, "Googlebot")).cloned().collect();
    let bots = Crawlers::of(app, &evs);
    let mut by: HashMap<(&str, &str), (i32, u64, f64)> = HashMap::new();
    for e in evs.iter().filter(|e| bots.get(e).verified == Some(true)) {
        let p = by.entry((&e.host, &e.path)).or_default();
        p.1 += 1;
        if e.ts >= p.2 {
            (p.0, p.2) = (e.st, e.ts);
        }
    }
    let mut rows: Vec<_> = by.into_iter().collect();
    rows.sort_by(|a, b| b.1 .2.total_cmp(&a.1 .2));
    rows.truncate(ROWS);
    rows.into_iter().map(|((host, path), (st, n, last))| json!({"host": host, "path": path, "st": st, "n": n, "last": last})).collect()
}

#[derive(Default)]
struct Visitor<'a> {
    sum: Sum,
    cc: &'a str,
    asn: &'a str,
    uas: HashSet<&'a str>,
    paths: HashSet<&'a str>,
    missing: HashSet<&'a str>,
    logins: u64,
    signatures: u64,
    foreign: Option<&'a str>,
    claims: Option<Status>,
    /// Requests that are not images, styles and the like, in time order: how many, and the gaps between them.
    last: f64,
    gaps: (u64, f64, f64),
    /// (five seconds, how many in them, most in any)
    burst: (i64, u64, u64),
}

impl<'a> Visitor<'a> {
    fn add(&mut self, e: &'a Event, bot: Status) {
        self.sum.add(e);
        (self.cc, self.asn) = (&e.cc, &e.asn);
        if self.uas.len() < 50 {
            self.uas.insert(&e.ua);
        }
        if self.paths.len() < PATHS {
            self.paths.insert(&e.path);
        }
        if e.st == 404 && self.missing.len() < PATHS {
            self.missing.insert(&e.path);
        }
        self.logins += u64::from(&*e.method == "POST" && LOGIN.is_match(&e.path));
        self.signatures += u64::from(!crate::live::suspicious(e).is_empty());
        if self.foreign.is_none() {
            self.foreign = foreign(&e.al, &e.cc);
        }
        if bot.claimed.is_some() && self.claims.is_none_or(|c| c.verified != Some(true)) {
            self.claims = Some(bot);
        }
        if asset(&e.path) {
            return;
        }
        let at = (e.ts / 5.0) as i64;
        if self.burst.0 != at {
            (self.burst.0, self.burst.1) = (at, 0);
        }
        self.burst.1 += 1;
        self.burst.2 = self.burst.2.max(self.burst.1);
        if self.last > 0.0 {
            // mean and spread in one pass (Welford)
            let gap = (e.ts - self.last).max(0.0);
            self.gaps.0 += 1;
            let d = gap - self.gaps.1;
            self.gaps.1 += d / self.gaps.0 as f64;
            self.gaps.2 += d * (gap - self.gaps.1);
        }
        self.last = self.last.max(e.ts);
    }

    /// Spread of the gaps relative to their mean: 0 is a clock, a person is far above 0.5.
    fn unevenness(&self) -> Option<f64> {
        let (n, mean, m2) = self.gaps;
        (n >= 10 && mean > 0.0).then(|| (m2 / n as f64).sqrt() / mean)
    }

    /// What is unusual about this address, and how much it weighs.
    fn signals(&self) -> (u64, Vec<Value>) {
        let mut out = Vec::new();
        let mut score = 0;
        let mut say = |k: &str, v: u64, points: u64| {
            score += points;
            out.push(json!({"k": k, "v": v}));
        };
        if self.claims.is_some_and(|c| c.verified == Some(false)) {
            say("fake", self.sum.n, 35);
        }
        if self.logins >= 5 {
            say("login", self.logins, (10 + self.logins).min(35));
        }
        let missing = self.missing.len() as u64;
        if missing >= 10 {
            say("scan", missing, (8 + missing / 5).min(30));
        }
        if self.signatures > 0 {
            say("sus", self.signatures, (8 + 2 * self.signatures).min(30));
        }
        let uas = self.uas.len() as u64;
        if uas >= 4 {
            say("uas", uas, (10 + uas).min(25));
        }
        if self.burst.2 >= 20 {
            say("flood", self.burst.2, (10 + self.burst.2 / 5).min(25));
        }
        if self.sum.bytes >= 100 << 20 {
            say("bytes", self.sum.bytes, 10);
        }
        if self.gaps.1 >= 0.5 && self.gaps.0 >= 20 && self.unevenness().is_some_and(|c| c < 0.15) {
            say("regular", (self.gaps.1 * 1000.0) as u64, 15);
        }
        // never enough on its own
        if self.foreign.is_some() && !out.is_empty() {
            out.push(json!({"k": "lang", "v": self.foreign}));
            score += 5;
        }
        (score.min(100), out)
    }
}

fn foreign<'a>(al: &'a str, cc: &str) -> Option<&'a str> {
    let lang = al.split([',', ';', '-']).next().filter(|l| l.len() == 2)?;
    HOME.iter().any(|(l, homes)| l.eq_ignore_ascii_case(lang) && cc != "--" && !homes.contains(&cc)).then_some(lang)
}

fn suspects(app: &App, evs: &Events) -> Vec<Value> {
    // first who is worth a close look: the busiest, and everyone with a telling request
    let mut n: HashMap<&str, (u64, u64)> = HashMap::new();
    for e in evs {
        let c = n.entry(&e.ip).or_default();
        c.0 += 1;
        c.1 += u64::from(e.st == 404 || &*e.method == "POST") + (e.bytes.max(0) as u64 >> 20);
    }
    let mut order: Vec<_> = n.into_iter().filter(|(_, (n, odd))| *n >= 5 || *odd > 0).collect();
    order.sort_by_key(|(_, (n, odd))| std::cmp::Reverse(n + 5 * odd));
    order.truncate(CLOSE);
    let mut by: HashMap<&str, Visitor> = order.into_iter().map(|(ip, _)| (ip, Visitor::default())).collect();
    let close: Vec<Arc<Event>> = evs.iter().filter(|e| by.contains_key(&*e.ip)).cloned().collect();
    let bots = Crawlers::of(app, &close);
    for e in evs {
        if let Some(v) = by.get_mut(&*e.ip) {
            v.add(e, bots.get(e));
        }
    }
    let allowed = app.live.allowed(&app.db, by.keys().copied());
    let mut rows: Vec<_> = by
        .into_iter()
        .filter(|(ip, v)| !allowed.contains(ip) && v.claims.is_none_or(|c| c.verified != Some(true)))
        .map(|(ip, v)| (v.signals(), ip, v))
        .collect();
    rows.sort_by(|a, b| b.0 .0.cmp(&a.0 .0).then(b.2.sum.n.cmp(&a.2.sum.n)).then(a.1.cmp(b.1)));
    let mut heavy: Vec<usize> = (0..rows.len()).filter(|i| rows[*i].2.sum.bytes >= 1 << 20).collect();
    heavy.sort_by_key(|i| std::cmp::Reverse(rows[*i].2.sum.bytes));
    let heavy: HashSet<usize> = heavy.into_iter().take(10).collect();
    rows.iter()
        .enumerate()
        .filter(|(i, r)| (*i < ROWS - 10 && r.0 .0 > 0) || heavy.contains(i))
        .map(|(_, ((score, signals), ip, v))| {
            json!({"k": ip, "cc": v.cc, "asn": v.asn, "n": v.sum.n, "pass": v.sum.pass, "s4": v.sum.s4, "bytes": v.sum.bytes, "score": score,
                "bot": v.claims.and_then(|c| c.claimed), "bv": v.claims.and_then(|c| c.verified), "uas": v.uas.len(), "paths": v.paths.len(), "nf": v.missing.len(),
                "posts": v.logins, "gap_ms": (v.gaps.0 > 0).then(|| (v.gaps.1 * 1000.0).round()), "gap_cv": v.unevenness().map(|c| (c * 100.0).round() / 100.0), "signals": signals})
        })
        .collect()
}

/// The same client from many addresses asking for the same kind of page and nothing else. Whoever also loads images
/// and styles is a browser and is left out, and so are verified crawlers and allowed addresses.
fn clusters(app: &App, evs: &Events) -> Vec<Value> {
    #[derive(Default)]
    struct Group<'a> {
        n: u64,
        pass: u64,
        ips: HashMap<&'a str, (&'a str, Option<bool>)>,
        ccs: HashSet<&'a str>,
    }
    let browsers: HashSet<&str> = evs.iter().filter(|e| passed(e) && e.st < 400 && asset(&e.path)).map(|e| &*e.ip).collect();
    let rest: Vec<Arc<Event>> = evs.iter().filter(|e| !browsers.contains(&*e.ip)).cloned().collect();
    let bots = Crawlers::of(app, &rest);
    let mut shapes: HashMap<&str, Arc<str>> = HashMap::new();
    let mut by: HashMap<(&str, &str, &str, Arc<str>), Group> = HashMap::new();
    for e in &rest {
        let bot = bots.get(e);
        if bot.verified == Some(true) {
            continue;
        }
        let shape = shapes.entry(&e.path).or_insert_with(|| crate::urlguard::shape(&e.path).into()).clone();
        let g = by.entry((&e.fp, &e.ua, &e.host, shape)).or_default();
        g.n += 1;
        g.pass += u64::from(passed(e));
        g.ccs.insert(&e.cc);
        g.ips.insert(&e.ip, (&e.asn, bot.claimed.and(bot.verified)));
    }
    let mut rows: Vec<_> = by.into_iter().filter(|(_, g)| g.ips.len() >= 10).collect();
    let allowed = app.live.allowed(&app.db, rows.iter().flat_map(|(_, g)| g.ips.keys().copied()));
    rows.iter_mut().for_each(|(_, g)| g.ips.retain(|ip, _| !allowed.contains(ip)));
    rows.retain(|(_, g)| g.ips.len() >= 10);
    rows.sort_by(|a, b| b.1.ips.len().cmp(&a.1.ips.len()).then(b.1.n.cmp(&a.1.n)));
    rows.truncate(30);
    rows.into_iter()
        .map(|((fp, ua, host, shape), g)| {
            let id = [fp, ua, host, &*shape].iter().flat_map(|s| s.bytes().chain([0])).fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3));
            let mut ips: Vec<_> = g.ips.iter().collect();
            ips.sort_unstable_by_key(|(ip, _)| **ip);
            json!({"k": format!("{id:016x}"), "fp": fp, "ua": ua, "host": host, "pattern": &*shape, "n": g.n, "pass": g.pass, "ips": ips.len(), "cc_n": g.ccs.len(),
                "asn_n": ips.iter().map(|(_, (asn, _))| *asn).collect::<HashSet<_>>().len(),
                "list": ips.iter().take(300).map(|(ip, (asn, bv))| json!({"ip": ip, "asn": asn, "bv": bv})).collect::<Vec<_>>()})
        })
        .collect()
}

fn rows(app: &App, by: &str, evs: &Events, before: Option<&Events>) -> Result<Vec<Value>, String> {
    let plain = |by: HashMap<&str, Sum>| busiest(by).into_iter().map(|(k, s)| Value::from(s.row(k))).collect::<Vec<_>>();
    Ok(match by {
        "host" => hosts(evs, before),
        "cc" => plain(grouped(evs, |e| &e.cc)),
        "asn" => busiest(grouped(evs, |e| &e.asn))
            .into_iter()
            .map(|(k, s)| {
                let mut m = s.row(k);
                m.insert("name".into(), app.asn_names.name(k).into());
                m.into()
            })
            .collect(),
        "bot" => crawlers(app, evs),
        "who" => who(app, evs),
        "rule" => rule_rows(app, evs)?,
        "page" => pages(evs),
        "nf" => broken_links(app, evs),
        "google" => google(app, evs),
        "ip" => suspects(app, evs),
        "cluster" => clusters(app, evs),
        _ => return Err("bilinmeyen tablo".into()),
    })
}

#[derive(serde::Deserialize)]
pub struct Range {
    m: Option<i64>,
    from: Option<i64>,
    to: Option<i64>,
    #[serde(default)]
    by: String,
}

impl Range {
    /// First and last second, both included; the running second is not finished and stays out.
    fn seconds(&self, now: i64) -> (i64, i64) {
        match (self.from, self.to) {
            (Some(a), Some(b)) if a <= b => (a.max(now - SECONDS), b.min(now)),
            _ => {
                let to = now - 1;
                (to - self.m.unwrap_or(1).clamp(1, 60) * 60 + 1, to)
            }
        }
    }
}

struct Answer {
    made: Instant,
    every: f64,
    text: Arc<str>,
}

#[derive(Default)]
pub struct Tables {
    kept: Mutex<HashMap<String, Answer>>,
    /// One scan at a time.
    scanning: Mutex<()>,
}

impl Tables {
    fn fresh(&self, key: &str) -> Option<Arc<str>> {
        let g = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        g.get(key).filter(|a| a.made.elapsed().as_secs_f64() < a.every * 0.9).map(|a| a.text.clone())
    }
}

fn table(app: &App, q: &Range) -> Result<Arc<str>, String> {
    let key = format!("{}|{:?}|{:?}|{:?}", q.by, q.m, q.from, q.to);
    if let Some(a) = app.tables.fresh(&key) {
        return Ok(a);
    }
    let _one = app.tables.scanning.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(a) = app.tables.fresh(&key) {
        return Ok(a);
    }
    let start = Instant::now();
    let (from, to) = q.seconds(crate::db::now() as i64);
    let span = to - from + 1;
    let back = if q.by == "host" { span } else { 0 };
    let (evs, since) = app.log.span((from - back) as f64, (to + 1) as f64);
    let (before, evs): (Vec<_>, Vec<_>) = if back > 0 { evs.into_iter().partition(|e| e.ts < from as f64) } else { (Vec::new(), evs) };
    let rows = rows(app, &q.by, &evs, (back > 0 && since <= from - back).then_some(&before[..]))?;
    drop((evs, before));
    let every = (start.elapsed().as_secs_f64() * SHARE).clamp(EVERY.0, EVERY.1).ceil();
    let text: Arc<str> = json!({"by": q.by, "from": from, "to": to, "covered_from": since.max(from), "every": every, "rows": rows}).to_string().into();
    let mut g = app.tables.kept.lock().unwrap_or_else(|e| e.into_inner());
    g.retain(|_, a| a.made.elapsed().as_secs_f64() < a.every);
    g.insert(key, Answer { made: Instant::now(), every, text: text.clone() });
    Ok(text)
}

/// Requests, server errors and mean time of the last 15 written minutes, and of the same minutes a day and a week ago.
fn base(app: &App) -> rusqlite::Result<Value> {
    // the running minute and the one before may not be written yet
    let end = (crate::db::now() as i64).div_euclid(60) * 60 - 60;
    let c = app.db.conn();
    let mut q = c.prepare_cached("SELECT SUM(total), SUM(s5), SUM(ms_sum) FROM minute_stats WHERE minute >= ?1 AND minute < ?2")?;
    let mut of = |days: i64| {
        let to = end - days * 86400;
        q.query_row([to - 900, to], |r| Ok(r.get::<_, Option<i64>>(0)?.map(|n| (n, r.get::<_, i64>(1).unwrap_or(0), r.get::<_, i64>(2).unwrap_or(0)))))
            .optional()
            .map(|v| v.flatten().filter(|(n, _, _)| *n > 0).map(|(n, s5, ms)| json!({"n": n, "s5": s5, "ms": ms / n})))
    };
    Ok(json!({"now": of(0)?.unwrap_or_else(|| json!({"n": 0, "s5": 0, "ms": null})), "day": of(1)?, "week": of(7)?}))
}

const MARKS: &str = "live_marks";
const MARKS_MAX: usize = 50;

/// From when on the log files still hold the requests: the end of the oldest one is certain.
fn keeps_from(path: &str) -> Option<f64> {
    let oldest = crate::collector::rotated_files(path).pop().unwrap_or_else(|| path.to_string());
    let meta = std::fs::metadata(&oldest).ok()?;
    let time = if oldest == path { meta.created().or_else(|_| meta.modified()) } else { meta.modified() };
    Some(time.ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs_f64())
}

fn marks(app: &App) -> Value {
    let list = app.db.setting(MARKS).filter(Value::is_array).unwrap_or_else(|| json!([]));
    json!({"marks": list, "keeps_from": keeps_from(app.cfg.get("log_file"))})
}

fn change_marks(app: &App, user: &str, j: &Value) -> Result<Value, String> {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let now = crate::db::now().floor();
    let mut list: Vec<Value> = app.db.setting(MARKS).and_then(|v| v.as_array().cloned()).unwrap_or_default();
    let id = j["id"].as_i64();
    match j["op"].as_str() {
        Some("start") => {
            let name: String = j["name"].as_str().unwrap_or("").trim().chars().take(80).collect();
            let next = list.iter().filter_map(|m| m["id"].as_i64()).max().unwrap_or(0) + 1;
            list.push(json!({"id": next, "name": name, "from": now, "to": null, "by": user}));
            if list.len() > MARKS_MAX {
                list.remove(0);
            }
        }
        Some("stop") => list.iter_mut().find(|m| m["id"].as_i64() == id && m["to"].is_null()).ok_or("kayıt bulunamadı")?["to"] = now.into(),
        Some("delete") => {
            let n = list.len();
            list.retain(|m| m["id"].as_i64() != id);
            if list.len() == n {
                return Err("kayıt bulunamadı".into());
            }
        }
        _ => return Err("bilinmeyen işlem".into()),
    }
    app.db.set_setting(MARKS, &list.into()).map_err(|e| e.to_string())?;
    let mut out = marks(app);
    out["ok"] = true.into();
    Ok(out)
}

fn plain(text: impl Into<Body>) -> Response<Body> {
    let mut r = Response::new(text.into());
    r.headers_mut().insert("content-type", axum::http::HeaderValue::from_static("application/json"));
    r.headers_mut().insert("cache-control", axum::http::HeaderValue::from_static("no-store"));
    r
}

async fn off<T: Send + 'static>(f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, Response<Body>> {
    let failed = |status, e: String| auth::json(status, &json!({"ok": false, "err": e}));
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(failed(StatusCode::BAD_REQUEST, e)),
        Err(e) => Err(failed(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    }
}

pub async fn api_seconds(State(app): State<Arc<App>>) -> Response<Body> {
    plain(app.log.counters().all(crate::db::now() as i64))
}

pub async fn api_window(State(app): State<Arc<App>>, Query(q): Query<Range>) -> Response<Body> {
    let (from, to) = q.seconds(crate::db::now() as i64);
    let v = app.log.counters().window(from, to);
    auth::json(StatusCode::OK, &v)
}

pub async fn api_table(State(app): State<Arc<App>>, Query(q): Query<Range>) -> Response<Body> {
    off(move || table(&app, &q)).await.map_or_else(|r| r, |t| plain(t.to_string()))
}

pub async fn api_base(State(app): State<Arc<App>>) -> Response<Body> {
    off(move || base(&app).map_err(|e| e.to_string())).await.map_or_else(|r| r, |v| auth::json(StatusCode::OK, &v))
}

pub async fn api_marks(State(app): State<Arc<App>>) -> Response<Body> {
    off(move || Ok(marks(&app))).await.map_or_else(|r| r, |v| auth::json(StatusCode::OK, &v))
}

pub async fn api_marks_set(State(app): State<Arc<App>>, axum::Extension(user): axum::Extension<Arc<auth::User>>, body: axum::body::Bytes) -> Response<Body> {
    let j = serde_json::from_slice::<Value>(&body).unwrap_or_default();
    off(move || change_marks(&app, &user.name, &j)).await.map_or_else(|r| r, |v| auth::json(StatusCode::OK, &v))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(ip: &str, ts: f64, target: &str, st: i32, ms: i64) -> Arc<Event> {
        let line = format!(r#"haproxy[1]: {ip} TR direct AS1 [25/Dec/2026:00:00:02] web {st} 100 {ms} "GET {target}" "Mozilla/5.0" f - "tr-TR""#);
        Arc::new(Event { ts, ..(crate::collector::parse_line(&line, &mut Default::default()).unwrap()) })
    }

    #[test]
    fn a_site_that_went_silent_is_listed() {
        let before: Vec<_> = (0..30).map(|i| ev("192.0.2.1", i as f64, "a.com/", 200, 100)).chain((0..5).map(|i| ev("192.0.2.1", i as f64, "b.com/", 200, 10))).collect();
        let now = vec![ev("192.0.2.1", 60.0, "b.com/", 200, 30), ev("192.0.2.1", 61.0, "b.com/", 403, 999)];
        let rows = hosts(&now, Some(&before));
        assert_eq!((rows[0]["k"].as_str(), rows[0]["n"].as_u64(), rows[0]["prev_n"].as_u64(), rows[0]["ms"].is_null()), (Some("a.com"), Some(0), Some(30), true));
        assert_eq!((rows[1]["n"].as_u64(), rows[1]["ms"].as_u64(), rows[1]["prev_ms"].as_u64()), (Some(2), Some(514), Some(10)));
        assert_eq!(hosts(&now, None)[0]["prev_n"], Value::Null, "not known is not zero");
    }

    #[test]
    fn a_clock_is_told_from_a_person() {
        let visit = |gaps: &[f64]| {
            let mut t = 1000.0;
            let evs: Vec<_> = (0..40).map(|i| { t += gaps[i % gaps.len()]; ev("192.0.2.1", t, "a.com/x", 200, 1) }).collect();
            let mut v = Visitor::default();
            evs.iter().for_each(|e| v.add(e, Status { claimed: None, verified: None }));
            v.signals().1.iter().map(|s| s["k"].as_str().unwrap().to_string()).collect::<Vec<_>>()
        };
        assert_eq!((visit(&[2.0, 2.1, 1.9]), visit(&[1.0, 9.0, 3.0])), (vec!["regular".to_string()], vec![]));
        assert_eq!(visit(&[0.05]), ["flood"]);
    }

    #[test]
    fn language_is_only_a_hint() {
        assert_eq!((foreign("zh-CN,zh;q=0.9", "NL"), foreign("zh-CN", "CN"), foreign("en-US", "TR"), foreign("-", "TR"), foreign("ru", "--")), (Some("zh"), None, None, None, None));
        let mut v = Visitor { foreign: Some("zh"), ..Visitor::default() };
        assert_eq!(v.signals(), (0, vec![]), "alone it says nothing");
        v.logins = 40;
        assert_eq!(v.signals().0, 40);
    }

    #[test]
    fn the_period_asked_for() {
        let q = |m, from, to| Range { m, from, to, by: String::new() }.seconds(10_000);
        assert_eq!((q(Some(1), None, None), q(Some(500), None, None), q(None, Some(9000), Some(9010)), q(None, Some(1), Some(99_999))), ((9940, 9999), (6400, 9999), (9000, 9010), (2800, 10_000)));
    }
}
