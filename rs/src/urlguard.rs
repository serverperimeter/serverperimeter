//! Limits for one kind of URL (say, `shop.example/search`): so many requests in so many seconds for each address, each
//! fingerprint or altogether; whoever goes over it gets the verification page or a 429. A window of 0 seconds means
//! every request.
//!
//! HAProxy counts in one stick table for each window length (`sc2`, which only the daily quota of a bot uses too;
//! those requests skip these rules). Rules live in maps; a window length not used before adds a table to haproxy.cfg.
//!
//! `simulate` shows what a rule would have done with past requests, `detect` looks for URLs that seem to need one.

use crate::collector::{parse_bytes, requests, Event, Interner, Sym};
use crate::enforce::{record, whole};
use crate::util::most_common;
use crate::lock::Mutex;
use crate::App;
use fancy_regex::Regex;
use indexmap::IndexMap;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{BufRead, Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

pub const SETTING: &str = "url_guard_rules";
const FIELDS: [&str; 9] = ["host", "path", "match", "window", "limit", "scope", "action", "enabled", "note"];
const BEGIN: &str = "# BEGIN HPM-URLGUARD";
const END: &str = "# END HPM-URLGUARD";
const DENY429: &str = "http-request deny deny_status 429 if { var(txn.act) -m str rl } { var(txn.urlr) -m found }";
/// `detect` opens no new group beyond this many; the ones it has go on counting.
const MAX_GROUPS: usize = 30_000;

static ONE: Mutex<()> = Mutex::new(());

fn fixed(p: &str) -> Regex {
    Regex::new(p).expect("a fixed expression")
}
static HOST: LazyLock<Regex> = LazyLock::new(|| fixed(r"^[a-z0-9.-]{0,253}$"));
static STATIC: LazyLock<Regex> = LazyLock::new(|| fixed(r"(?i)\.(?:css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|mp4|webm|pdf|txt|xml)$"));
static NUM: LazyLock<Regex> = LazyLock::new(|| fixed(r"(?<=/)\d+(?=/|$)"));
static HEX: LazyLock<Regex> = LazyLock::new(|| fixed(r"(?i)(?<=/)[0-9a-f]{16,}(?=/|$)"));
static SLUG: LazyLock<Regex> = LazyLock::new(|| fixed(r"(?i)(?<=/)(?=[a-z0-9-]{15,}(?:/|$))[a-z0-9]+(?:-[a-z0-9]+){2,}(?=/|$)"));
static FRONTEND: LazyLock<Regex> = LazyLock::new(|| fixed(r"^frontend\s+(\S+)"));

/// Requests refused before the URL rules are looked at.
fn refused(act: &str) -> bool {
    crate::collector::BAN_ACTS.contains(&act)
}

pub(crate) fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if "()[]{}?*+-|^$\\.&~# \t\n\r\u{b}\u{c}".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[derive(Clone)]
pub struct Rule {
    pub id: i64,
    pub host: String,
    pub path: String,
    pub kind: String,
    pub window: i64,
    pub limit: i64,
    pub scope: String,
    pub action: String,
    enabled: bool,
    /// as stored, with what this module does not know
    raw: Map<String, Value>,
}

impl Rule {
    fn read(v: &Value) -> Option<Rule> {
        let raw = v.as_object()?.clone();
        let text = |k: &str, d: &str| raw.get(k).and_then(Value::as_str).unwrap_or(d).to_string();
        let int = |k: &str, d: i64| raw.get(k).and_then(whole).unwrap_or(d);
        Some(Rule {
            id: int("id", 0),
            host: text("host", ""),
            path: text("path", ""),
            kind: text("match", "prefix"),
            window: int("window", 10),
            limit: int("limit", 1),
            scope: text("scope", "ip"),
            action: text("action", "chal"),
            enabled: raw.get("enabled").is_some_and(crate::setup::truthy),
            raw,
        })
    }

    /// The expression looked for in `host + path?query`. It is the key of a map, so a blank is written `\x20`.
    pub fn pattern(&self) -> String {
        let host = if self.host.is_empty() { "[^/]+".to_string() } else { escape(&self.host) };
        let body = match self.kind.as_str() {
            "regex" => format!("(?:{})", self.path),
            "exact" => escape(&self.path) + r"(?:\?|$)",
            _ => escape(&self.path),
        };
        format!("^{host}{body}").replace("\\ ", r"\x20").replace(' ', r"\x20")
    }

    fn regex(&self) -> Option<Regex> {
        Regex::new(&self.pattern()).ok()
    }

    fn fields(&self, names: &[&str]) -> Map<String, Value> {
        names.iter().map(|k| (k.to_string(), self.raw.get(*k).cloned().unwrap_or(Value::Null))).collect()
    }
}

pub fn rules(db: &crate::db::Db) -> Vec<Rule> {
    db.setting(SETTING).and_then(|v| v.as_array().map(|a| a.iter().filter_map(Rule::read).collect())).unwrap_or_default()
}

/// The rule a request asks for, on top of the one it changes; or why it is refused.
fn wanted(j: &Value, old: Option<&Rule>) -> Result<Rule, String> {
    let get = |k: &str| j.get(k).or_else(|| old.and_then(|o| o.raw.get(k)));
    let text = |k: &str| match get(k) {
        Some(Value::String(s)) => s.clone(),
        None | Some(Value::Null) => String::new(),
        Some(v) => v.to_string(),
    };
    let host = text("host").trim().to_lowercase();
    let host = host.strip_prefix("https://").or(host.strip_prefix("http://")).unwrap_or(&host);
    let host = host.split('/').next().unwrap_or("").to_string();
    if !HOST.is_match(&host).unwrap_or(false) {
        return Err("host geçersiz".into());
    }
    let mut path = text("path").trim().to_string();
    let one_of = |k: &str, d: &str, all: &[&str], err: &str| match get(k) {
        None => Ok(d.to_string()),
        Some(v) => v.as_str().filter(|s| all.contains(s)).map(str::to_string).ok_or_else(|| err.to_string()),
    };
    let kind = one_of("match", "prefix", &["prefix", "exact", "regex"], "eşleşme türü prefix / exact / regex olmalı")?;
    if path.is_empty() || path.chars().count() > 300 {
        return Err("yol 1–300 karakter olmalı".into());
    }
    if kind != "regex" && !path.starts_with('/') {
        path.insert(0, '/');
    }
    let int = |k: &str, d: i64| get(k).map_or(Some(d), whole).ok_or("süre ve istek sayısı tam sayı olmalı");
    let (window, limit) = (int("window", 10)?, int("limit", 1)?);
    if !(0..=86400).contains(&window) {
        return Err("süre 0–86400 sn olmalı (0 = her istekte)".into());
    }
    if !(1..=100_000).contains(&limit) {
        return Err("izin verilen istek 1–100000 olmalı".into());
    }
    let scope = one_of("scope", "ip", &["ip", "fp", "all"], "kapsam ip, fp ya da all olmalı")?;
    let action = one_of("action", "chal", &["chal", "rl"], "aksiyon chal ya da rl olmalı")?;
    let enabled = get("enabled").is_none_or(crate::setup::truthy);
    let mut raw = old.map(|o| o.raw.clone()).unwrap_or_default();
    let note: String = text("note").chars().take(200).collect();
    for (k, v) in [
        ("host", json!(host)), ("path", json!(path)), ("match", json!(kind)), ("window", json!(window)), ("limit", json!(limit)), ("scope", json!(scope)),
        ("action", json!(action)), ("enabled", json!(enabled)), ("note", json!(note)),
    ] {
        raw.insert(k.into(), v);
    }
    let r = Rule::read(&Value::Object(raw)).ok_or("kural yok")?;
    let rx = r.pattern();
    if rx.contains(['\n', '\r']) {
        return Err("regex derlenmedi: satır sonu".into());
    }
    if let Err(e) = Regex::new(&rx) {
        return Err(format!("regex derlenmedi: {e}"));
    }
    Ok(r)
}

/// A rule from outside (a backup) in the form it is stored in, without its number; or why it is refused.
pub fn checked(j: &Value) -> Result<Value, String> {
    wanted(j, None).map(|r| Value::Object(r.raw))
}

fn store(app: &App, list: &[Rule]) -> Result<(), String> {
    app.db.set_setting(SETTING, &list.iter().map(|r| Value::Object(r.raw.clone())).collect()).map_err(|e| e.to_string())
}

fn save(app: &App, user: &str, j: &Value) -> Result<(Rule, Value), String> {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mut list = rules(&app.db);
    let new = match j.get("id").and_then(whole).filter(|id| *id != 0) {
        Some(id) => {
            let at = list.iter().position(|r| r.id == id).ok_or("kural yok")?;
            let (old, new) = (list[at].clone(), wanted(j, Some(&list[at]))?);
            list[at] = new.clone();
            store(app, &list)?;
            let changed: Vec<&str> = FIELDS.into_iter().filter(|k| old.raw.get(*k) != new.raw.get(*k)).collect();
            if !changed.is_empty() {
                let mut p = json!({"id": id, "path": new.path, "old": old.fields(&changed), "new": new.fields(&changed)});
                if !changed.contains(&"host") {
                    // when the site itself changed, the record is not shown to a user limited to one of the two
                    p["host"] = new.host.clone().into();
                }
                record(&app.db, user, "urlguard.update", &p, None);
            }
            new
        }
        None => {
            let mut new = wanted(j, None)?;
            new.id = list.iter().map(|r| r.id).max().unwrap_or(0) + 1;
            new.raw.insert("id".into(), new.id.into());
            new.raw.insert("created".into(), crate::db::now().into());
            list.push(new.clone());
            store(app, &list)?;
            audit_whole(app, user, "urlguard.add", &new);
            new
        }
    };
    Ok((new, apply(app)))
}

fn audit_whole(app: &App, user: &str, action: &str, r: &Rule) {
    let mut p = Map::from_iter([("id".to_string(), Value::from(r.id))]);
    p.extend(r.fields(&FIELDS));
    record(&app.db, user, action, &Value::Object(p), None);
}

fn delete(app: &App, user: &str, id: i64) -> Value {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mut list = rules(&app.db);
    if let Some(at) = list.iter().position(|r| r.id == id) {
        let old = list.remove(at);
        if let Err(e) = store(app, &list) {
            return json!({"ok": false, "err": e, "reloaded": false});
        }
        audit_whole(app, user, "urlguard.delete", &old);
    }
    apply(app)
}

// ---------- HAProxy ----------

fn frontend_lines(windows: &BTreeSet<i64>, m: &str) -> Vec<String> {
    let real = "{ var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } !{ var(txn.uaq) -m found }";
    let mut out = vec![
        format!("http-request set-var(txn.urlr) req.fhdr(X-Hpm-U),map_reg({m}url_rl.map) if {real}"),
        format!("http-request set-var(txn.urlw) var(txn.urlr),map_str_int({m}url_rlw.map) if {{ var(txn.urlr) -m found }}"),
        format!("http-request set-var(txn.urln) var(txn.urlr),map_str_int({m}url_rln.map) if {{ var(txn.urlr) -m found }}"),
        "http-request set-header X-Hpm-URK %[var(txn.urlr)]|%[var(txn.cip)] if { var(txn.urlr) -m found }".to_string(),
        format!("http-request set-header X-Hpm-URK %[var(txn.urlr)]|%[var(txn.fp)] if {{ var(txn.urlr),map({m}url_rls.map) -m str fp }}"),
        format!("http-request set-header X-Hpm-URK %[var(txn.urlr)] if {{ var(txn.urlr),map({m}url_rls.map) -m str all }}"),
    ];
    out.extend(windows.iter().map(|w| format!("http-request track-sc2 req.fhdr(X-Hpm-URK) table st_url_{w} if {{ var(txn.urlw) -m int eq {w} }}")));
    out.extend([
        "http-request set-var(txn.urlx) int(1) if { var(txn.urlr) -m found } { var(txn.urlw) -m int eq 0 }".to_string(),
        "http-request set-var(txn.urlx) int(1) if { var(txn.urlw) -m int gt 0 } { sc2_http_req_rate,sub(txn.urln) -m int gt 0 }".to_string(),
        format!("http-request set-var(txn.act) str(rl) if {{ var(txn.urlx) -m found }} !{{ var(txn.act) -m found }} {{ var(txn.urlr),map({m}url_rla.map) -m str rl }}"),
        format!("http-request set-var(txn.chal) int(1) if {{ var(txn.urlx) -m found }} !{{ var(txn.act) -m found }} {{ var(txn.urlr),map({m}url_rla.map) -m str chal }}"),
        "http-request del-header X-Hpm-URK".to_string(),
    ]);
    out
}

/// haproxy.cfg with the blocks these rules need. `windows`: `None` when no rule is on. `m`: the map directory with `/`.
fn render(text: &str, windows: Option<&BTreeSet<i64>>, m: &str) -> String {
    if windows.is_none() && !text.contains(BEGIN) {
        return text.to_string();
    }
    let (mut lines, mut skip) = (Vec::new(), false);
    for line in text.split('\n') {
        let s = line.trim();
        if s.starts_with(BEGIN) {
            skip = true;
        } else if s.starts_with(END) {
            skip = false;
        } else if !skip {
            lines.push(line);
        }
    }
    while lines.len() > 1 && lines[lines.len() - 1].is_empty() && lines[lines.len() - 2].is_empty() {
        lines.pop();
    }
    let (mut out, mut frontend, mut has429) = (Vec::<String>::new(), String::new(), HashSet::new());
    for line in lines {
        if let Ok(Some(c)) = FRONTEND.captures(line) {
            frontend = c[1].to_string();
        }
        let s = line.trim();
        let indent = &line[..line.len() - line.trim_start().len()];
        if let Some(w) = windows.filter(|_| !frontend.is_empty() && s == "http-request del-header X-Hpm-BRL") {
            out.push(format!("{indent}{BEGIN} {frontend} (ServerPerimeter → URL koruma yeniden yazar)"));
            out.extend(frontend_lines(w, m).iter().map(|x| format!("{indent}{x}")));
            out.push(format!("{indent}{END} {frontend}"));
        }
        if s == DENY429 {
            has429.insert(frontend.clone());
        }
        if !frontend.is_empty() && s.starts_with("http-request deny deny_status 403 if { var(txn.act) -m str ") && has429.insert(frontend.clone()) {
            out.push(format!("{indent}{DENY429}"));
        }
        out.push(line.to_string());
    }
    let mut text = out.join("\n").trim_end_matches('\n').to_string() + "\n";
    if let Some(w) = windows.filter(|w| !w.is_empty()) {
        text += &format!("\n{BEGIN}-TABLES (ServerPerimeter → URL koruma yeniden yazar)\n");
        for w in w {
            text += &format!("backend st_url_{w}\n    stick-table type string len 80 size 500k expire {}s store http_req_rate({w}s)\n", (w + 10).max(30));
        }
        text += &format!("{END}-TABLES\n");
    }
    text
}

/// Brings the maps and haproxy.cfg in line with the rules.
pub fn apply(app: &App) -> Value {
    let w = &app.writer;
    let mut on: Vec<Rule> = rules(&app.db).into_iter().filter(|r| r.enabled).collect();
    on.sort_by_key(|r| r.id);
    let map = |v: &dyn Fn(&Rule) -> String| -> Vec<(String, String)> { on.iter().map(|r| (format!("u{}", r.id), v(r))).collect() };
    let mut ok = w.maps.sync("url_rlw", &map(&|r| r.window.to_string()));
    ok &= w.maps.sync("url_rln", &map(&|r| r.limit.to_string()));
    ok &= w.maps.sync("url_rla", &map(&|r| r.action.clone()));
    ok &= w.maps.sync("url_rls", &map(&|r| r.scope.clone()));
    // the patterns last: nothing matches before the values it leads to are there
    ok &= w.maps.sync("url_rl", &on.iter().map(|r| (r.pattern(), format!("u{}", r.id))).collect::<Vec<_>>());
    let windows = (!on.is_empty()).then(|| on.iter().map(|r| r.window).filter(|w| *w > 0).collect::<BTreeSet<i64>>());
    let dir = app.cfg.get("map_dir").trim_end_matches('/').to_string() + "/";
    match crate::cfg_change(app, |old| Ok(render(old, windows.as_ref(), &dir)), "HAProxy reload başarısız, önceki yapılandırma geri yüklendi: ") {
        Ok(reloaded) => json!({"ok": ok, "err": null, "reloaded": reloaded}),
        Err(e) => json!({"ok": false, "err": e, "reloaded": false}),
    }
}

pub fn start(app: &Arc<App>) {
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(5));
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let r = apply(&app);
        if r["ok"] != true {
            eprintln!("serverperimeter: URL protection: {}", r["err"]);
        }
    });
}

// ---------- past requests ----------

fn url(e: &Event) -> String {
    if e.query.is_empty() || &*e.query == "-" {
        format!("{}{}", e.host, if e.path.is_empty() { "/" } else { &e.path })
    } else {
        format!("{}{}?{}", e.host, if e.path.is_empty() { "/" } else { &e.path }, e.query)
    }
}

fn start_of(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// The requests of the last `hours` from the log, newest block first, without keeping them. `needle`: lines without
/// it are passed over. → (hours read, stopped before the end)
pub fn read_back(log: &str, hours: f64, budget: Duration, needle: Option<&str>, mut take: impl FnMut(Event)) -> std::io::Result<(f64, bool)> {
    let (now, end) = (crate::db::now(), Instant::now() + budget);
    let since = now - hours * 3600.0;
    let needle = needle.map(|n| memchr::memmem::Finder::new(n.as_bytes()).into_owned());
    let mut names = Interner::default();
    let (mut oldest, mut partial, mut stop) = (now, false, false);
    let mut f = std::fs::File::open(log)?;
    let mut pos = f.metadata()?.len();
    let mut carry: Vec<u8> = Vec::new();
    while pos > 0 && !stop {
        if Instant::now() > end {
            partial = true;
            break;
        }
        let from = pos.saturating_sub(4 << 20);
        f.seek(SeekFrom::Start(from))?;
        let mut data = vec![0; (pos - from) as usize];
        f.read_exact(&mut data)?;
        data.append(&mut carry);
        pos = from;
        let mut body = 0;
        if from > 0 {
            match memchr::memchr(b'\n', &data) {
                Some(i) => {
                    carry = data[..i].to_vec();
                    body = i + 1;
                }
                None => {
                    carry = data;
                    continue;
                }
            }
        }
        let first = data[body..].split(|b| *b == b'\n').next().filter(|l| !l.is_empty()).and_then(|l| parse_bytes(l, &mut names)).map(|e| e.ts);
        stop = first.is_some_and(|t| t < since);
        for raw in data[body..].split(|b| *b == b'\n') {
            if raw.is_empty() || needle.as_ref().is_some_and(|n| n.find(raw).is_none()) {
                continue;
            }
            requests(raw, &mut names).filter(|e| e.ts >= since).for_each(&mut take);
        }
        if let Some(t) = first {
            oldest = t.max(since);
        }
    }
    if !stop && !partial {
        let mut old: Vec<_> = glob::glob(&format!("{}-*.gz", glob::Pattern::escape(log))).map(|g| g.flatten().collect()).unwrap_or_default();
        old.sort();
        if let Some(p) = old.last() {
            let mut r = std::io::BufReader::with_capacity(1 << 20, flate2::read::MultiGzDecoder::new(std::fs::File::open(p)?));
            let (mut raw, mut n) = (Vec::new(), 0u32);
            while r.read_until(b'\n', &mut raw)? > 0 {
                n += 1;
                if n % 1024 == 0 && Instant::now() > end {
                    partial = true;
                    break;
                }
                let line = raw.strip_suffix(b"\n").unwrap_or(&raw);
                if needle.as_ref().is_none_or(|n| n.find(line).is_some()) {
                    for e in requests(line, &mut names).filter(|e| e.ts >= since) {
                        oldest = oldest.min(e.ts);
                        take(e);
                    }
                }
                raw.clear();
            }
            if !partial {
                oldest = since;
            }
        }
    }
    Ok((decimals((now - oldest) / 3600.0, 1), partial))
}

/// Rounded the way the numbers of the interface always were: to the nearest decimal of the exact value.
pub(crate) fn decimals(x: f64, n: usize) -> f64 {
    format!("{x:.n$}").parse().unwrap_or(x)
}

fn percent(a: f64, b: f64) -> i64 {
    (a / b * 100.0).round_ties_even() as i64
}

fn bucket(ts: f64, span: i64) -> i64 {
    (ts / span as f64).floor() as i64 * span
}

fn add<K: std::hash::Hash + Eq>(m: &mut IndexMap<K, u64>, k: K) {
    *m.entry(k).or_default() += 1;
}

/// What the rule would have done: the same expression and the same sliding window as in HAProxy.
fn simulate(app: &App, r: &Rule, hours: i64) -> Result<Value, String> {
    let rx = r.regex().ok_or("regex derlenmedi")?;
    let mut found: Vec<(Arc<Event>, String)> = Vec::new();
    let mut total = 0u64;
    let mut look = |e: Arc<Event>| {
        total += 1;
        let u = url(&e);
        if rx.is_match(&u).unwrap_or(false) {
            found.push((e, u));
        }
    };
    let (covered, partial) = if hours == 0 {
        app.log.window(60).into_iter().for_each(&mut look);
        (1.0, false)
    } else {
        read_back(app.cfg.get("log_file"), hours as f64, Duration::from_secs(45), Some(r.host.as_str()).filter(|h| !h.is_empty()), |e| look(Arc::new(e))).map_err(|e| e.to_string())?
    };
    found.sort_by(|a, b| a.0.ts.total_cmp(&b.0.ts));
    let span = if hours == 0 { 300 } else { 3600 };
    let (window, limit) = (r.window as f64, r.limit as usize);
    let mut recent: HashMap<Sym, VecDeque<f64>> = HashMap::new();
    let all: Sym = "*".into();
    let (mut hit, mut blocked, mut verified) = (0u64, 0u64, 0u64);
    let (mut ips, mut hit_by, mut urls) = (HashSet::new(), IndexMap::<Sym, u64>::new(), IndexMap::<String, u64>::new());
    let mut series: BTreeMap<i64, [u64; 2]> = BTreeMap::new();
    for (e, u) in &found {
        let b = series.entry(bucket(e.ts, span)).or_default();
        b[0] += 1;
        ips.insert(e.ip.clone());
        add(&mut urls, start_of(u, 160));
        if refused(&e.act) {
            blocked += 1;
            continue;
        }
        verified += u64::from(&*e.act == "chal-ok");
        let over = window == 0.0 || {
            let key = match r.scope.as_str() {
                "ip" => &e.ip,
                "fp" => &e.fp,
                _ => &all,
            };
            let q = recent.entry(key.clone()).or_default();
            while q.front().is_some_and(|t| *t <= e.ts - window) {
                q.pop_front();
            }
            q.push_back(e.ts);
            q.len() > limit
        };
        if over {
            hit += 1;
            add(&mut hit_by, e.ip.clone());
            b[1] += 1;
        }
    }
    let n = found.len() as u64;
    Ok(json!({
        "matched": n, "blocked": blocked, "hit": hit, "pass": n - blocked - hit, "ips": ips.len(), "hit_ips": hit_by.len(), "verified": verified,
        "top": most_common(&hit_by).iter().take(10).map(|(ip, n)| json!({"ip": &**ip, "n": n})).collect::<Vec<_>>(),
        "sample": most_common(&urls).into_iter().take(6).map(|x| x.0).collect::<Vec<_>>(),
        "series": series.iter().map(|(k, v)| json!([k, v[0], v[1]])).collect::<Vec<_>>(), "span": span,
        "hours": if hours == 0 { 1 } else { hours }, "covered_hours": covered, "partial": partial, "total": total, "rx": r.pattern(),
    }))
}

/// The rules with what became of the requests they match in the last hour.
fn listing(app: &App) -> Value {
    let evs: Vec<(Arc<Event>, String)> = app.log.window(60).into_iter().map(|e| (url(&e), e)).map(|(u, e)| (e, u)).collect();
    let mut list = rules(&app.db);
    list.sort_by_key(|r| r.id);
    let out: Vec<Value> = list
        .iter()
        .map(|r| {
            let rx = r.regex();
            let (mut c, mut ips, mut asked) = (IndexMap::<&str, u64>::new(), HashSet::new(), HashSet::new());
            let mut series: BTreeMap<i64, [u64; 2]> = BTreeMap::new();
            for (e, u) in evs.iter().filter(|x| rx.as_ref().is_some_and(|rx| rx.is_match(&x.1).unwrap_or(false))) {
                let _ = u;
                let k = match &*e.act {
                    "chal" => "chal",
                    "chal-ok" => "ok",
                    "rl" => "rl",
                    a if refused(a) => "blocked",
                    _ => "pass",
                };
                add(&mut c, k);
                add(&mut c, "n");
                ips.insert(&*e.ip);
                if k == "chal" {
                    asked.insert(&*e.ip);
                }
                let b = series.entry(bucket(e.ts, 300)).or_default();
                b[0] += 1;
                b[1] += u64::from(k == "chal" || k == "rl");
            }
            let mut stats: Map<String, Value> = c.into_iter().map(|(k, n)| (k.to_string(), n.into())).collect();
            stats.insert("ips".into(), ips.len().into());
            stats.insert("chal_ips".into(), asked.len().into());
            stats.insert("series".into(), series.iter().map(|(k, v)| json!([k, v[0], v[1]])).collect());
            let mut v = r.raw.clone();
            let since = ["updated", "created"].iter().find_map(|k| v.get(*k).filter(|x| crate::setup::truthy(x)).cloned()).unwrap_or(json!(0));
            v.insert("stats".into(), Value::Object(stats));
            v.insert("since".into(), since);
            Value::Object(v)
        })
        .collect();
    json!({"rules": out})
}

// ---------- what may need a rule ----------

/// The shape of a path: a number → `{n}`, a long hexadecimal → `{h}`, a long name with two dashes or more → `{s}`.
pub(crate) fn shape(path: &str) -> String {
    let a = NUM.replace_all(path, "{n}");
    let b = HEX.replace_all(&a, "{h}");
    SLUG.replace_all(&b, "{s}").into_owned()
}

/// An expression for the path and query behind a shape; any query.
fn shape_pattern(shape: &str) -> String {
    escape(shape).replace(r"\{n\}", r"\d+").replace(r"\{h\}", "[0-9a-fA-F]{16,}").replace(r"\{s\}", "[A-Za-z0-9-]+") + r"(?:\?|$)"
}

fn query_names(q: &str) -> Vec<String> {
    if q.is_empty() || q == "-" {
        return Vec::new();
    }
    let mut v: Vec<String> = q.split('&').filter(|k| !k.is_empty()).map(|k| start_of(k.split('=').next().unwrap_or(""), 40)).collect();
    v.sort();
    v.dedup();
    v.truncate(12);
    v
}

/// No language header, or a visitor from Türkiye whose browser does not ask for Turkish.
fn odd_language(cc: &str, al: &str) -> bool {
    matches!(al, "" | "-") || (cc == "TR" && !al.to_lowercase().contains("tr"))
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Path,
    Folder,
    Query,
}

#[derive(Default)]
struct Group {
    n: u64,
    ips: IndexMap<Sym, u64>,
    queries: HashSet<Box<str>>,
    fp: IndexMap<Sym, u64>,
    al: IndexMap<Sym, u64>,
    asn: IndexMap<Sym, u64>,
    ua: IndexMap<Sym, u64>,
    blocked: u64,
    odd: u64,
    no_referer: u64,
    first: f64,
    last: f64,
    minutes: HashMap<i64, u64>,
    urls: IndexMap<String, u64>,
}

impl Group {
    fn take(&mut self, e: &Event) {
        if self.n == 0 {
            (self.first, self.last) = (e.ts, e.ts);
        }
        self.n += 1;
        add(&mut self.ips, e.ip.clone());
        if self.queries.len() < 20_000 && !self.queries.contains(&e.query) {
            self.queries.insert(e.query.clone());
        }
        let dash = |s: &Sym| if s.is_empty() { "-".into() } else { s.clone() };
        add(&mut self.fp, dash(&e.fp));
        add(&mut self.al, dash(&e.al));
        add(&mut self.asn, dash(&e.asn));
        add(&mut self.ua, dash(&e.ua));
        self.blocked += u64::from(refused(&e.act));
        self.odd += u64::from(odd_language(&e.cc, &e.al));
        self.no_referer += u64::from(matches!(&*e.referer, "" | "-"));
        (self.first, self.last) = (self.first.min(e.ts), self.last.max(e.ts));
        *self.minutes.entry((e.ts / 60.0).floor() as i64).or_default() += 1;
        if self.urls.len() < 200 {
            add(&mut self.urls, start_of(&url(e), 200));
        }
    }
}

/// The first of the most frequent ones.
fn most<K: Clone + std::hash::Hash + Eq>(m: &IndexMap<K, u64>) -> (K, u64) {
    let mut best = m.first().expect("a group has a request");
    for x in m {
        if x.1 > best.1 {
            best = x;
        }
    }
    (best.0.clone(), *best.1)
}

fn suggestion(ips: usize, per: f64, max: u64, rpm: f64) -> (Value, String) {
    let rule = |window: i64, limit: i64, scope: &str| json!({"window": window, "limit": limit, "scope": scope, "action": "chal"});
    if ips >= 30 && per < 2.0 {
        return (
            rule(0, 1, "ip"),
            format!("İstekler {ips} farklı IP'ye dağılmış (IP başına {per:.1}): IP başına sınır neredeyse hiçbirini yakalamaz. Kalıba her istekte challenge önerilir; doğrulamayı geçen tarayıcı çerezle serbest kalır."),
        );
    }
    if per >= 10.0 {
        return (rule(10, 2, "ip"), format!("Az sayıda IP çok istek yapıyor (en yoğun IP {max} istek): IP başına 10 sn'de 2 istekten fazlasına challenge."));
    }
    if rpm >= 30.0 {
        let limit = 5.max((rpm / 6.0 * 1.5) as i64);
        return (rule(10, limit, "all"), format!("Kalıba dakikada {rpm:.0} istek geliyor: toplamda 10 sn'de {limit} istek üstü challenge (bugünkü hızın 1,5 katı)."));
    }
    (rule(10, 3, "ip"), "Belirgin saldırı izi yok; IP başına ılımlı sınır.".into())
}

type GroupKey = (Kind, Sym, String, Vec<String>);

/// Looks at the requests in three ways (by path, by first folder, by path and parameter names), weighs the signs of an
/// attack in each group and suggests a rule. Allowed and protected addresses and static files are left out.
fn detect(app: &App, last: usize, hours: i64) -> Result<Value, String> {
    let allowed: Vec<String> = crate::rules::load(&app.db).map_err(|e| e.to_string())?.into_iter().filter(|r| r.action == "allow" && matches!(r.kind.as_str(), "ip" | "net")).map(|r| r.value).collect();
    let (allowed, protected) = (crate::netset::NetSet::new(allowed.iter().map(String::as_str)), crate::protected_set(app));
    let mut spared: HashMap<Sym, bool> = HashMap::new();
    let mut groups: IndexMap<GroupKey, Group> = IndexMap::new();
    let (mut ip_total, mut fp_total) = (HashMap::<Sym, u64>::new(), HashMap::<Sym, u64>::new());
    let (mut used, mut total, mut capped) = (0u64, 0u64, false);
    let (mut lo, mut hi) = (f64::INFINITY, 0.0f64);
    let mut look = |e: &Event| {
        total += 1;
        (lo, hi) = (lo.min(e.ts), hi.max(e.ts));
        let spared = match spared.get(&e.ip) {
            Some(s) => *s,
            None => {
                let s = e.ip.parse::<IpAddr>().map_or(true, |a| allowed.contains(a) || protected.contains(a));
                spared.insert(e.ip.clone(), s);
                s
            }
        };
        if spared {
            return;
        }
        used += 1;
        *ip_total.entry(e.ip.clone()).or_default() += 1;
        *fp_total.entry(if e.fp.is_empty() { "-".into() } else { e.fp.clone() }).or_default() += 1;
        let path: &str = if e.path.is_empty() { "/" } else { &e.path };
        if STATIC.is_match(path).unwrap_or(false) {
            return;
        }
        let norm = shape(path);
        let mut keys: Vec<GroupKey> = vec![(Kind::Path, e.host.clone(), norm.clone(), Vec::new())];
        let mut parts = path.split('/').filter(|s| !s.is_empty());
        if let (Some(first), Some(_)) = (parts.next(), parts.next()) {
            keys.push((Kind::Folder, e.host.clone(), format!("/{}/", shape(&format!("/{first}")).trim_start_matches('/')), Vec::new()));
        }
        let names = query_names(&e.query);
        if !names.is_empty() {
            keys.push((Kind::Query, e.host.clone(), norm, names));
        }
        for k in keys {
            if let Some(g) = groups.get_mut(&k) {
                g.take(e);
            } else if groups.len() >= MAX_GROUPS {
                capped = true;
            } else {
                groups.entry(k).or_default().take(e);
            }
        }
    };
    let (covered, partial) = if hours > 0 {
        let (c, p) = read_back(app.cfg.get("log_file"), hours as f64, Duration::from_secs(40), None, |e| look(&e)).map_err(|e| e.to_string())?;
        (Some(c), p)
    } else {
        let evs = app.log.window(60);
        evs[evs.len().saturating_sub(last)..].iter().for_each(|e| look(e));
        (None, false)
    };
    let minutes = if total > 1 { (hi - lo) / 60.0 } else { 0.0 };
    let middle = if total > 0 { ((lo + (hi - lo) / 2.0) / 60.0).floor() as i64 } else { 0 };
    let least = 10.max(used / 300);
    let on: Vec<(i64, Regex)> = rules(&app.db).iter().filter(|r| r.enabled).filter_map(|r| Some((r.id, r.regex()?))).collect();
    let mut by_path: HashMap<&Sym, Vec<(&str, u64)>> = HashMap::new();
    for (k, g) in groups.iter().filter(|(k, _)| k.0 == Kind::Path) {
        by_path.entry(&k.1).or_default().push((&k.2, g.n));
    }
    let mut out: Vec<Value> = Vec::new();
    for ((kind, host, norm, names), g) in &groups {
        let n = g.n;
        if n < least {
            continue;
        }
        let nf = n as f64;
        let paths = by_path.get(host).map_or(&[][..], Vec::as_slice);
        // one path makes up the folder, or one set of names the path: the path group says it all
        if *kind == Kind::Folder && paths.iter().filter(|p| p.0.starts_with(norm.as_str())).map(|p| p.1).max().unwrap_or(0) as f64 >= 0.9 * nf {
            continue;
        }
        if *kind == Kind::Query && paths.iter().find(|p| p.0 == norm).map_or(0, |p| p.1) as f64 * 0.9 <= nf {
            continue;
        }
        let nip = g.ips.len();
        let per = nf / nip as f64;
        let ((fp, fpn), (asn, asnn), (ua, uan), (al, _), (_, max)) = (most(&g.fp), most(&g.asn), most(&g.ua), most(&g.al), most(&g.ips));
        let focus = fpn as f64 / fp_total[&fp] as f64;
        let single = g.ips.keys().filter(|ip| ip_total[*ip] <= 2).count() as f64 / nip as f64;
        let first: u64 = g.minutes.iter().filter(|m| *m.0 < middle).map(|m| m.1).sum();
        let trend = (first > 0).then(|| (nf - 2.0 * first as f64) / first as f64);
        let rpm = nf / ((g.last - g.first) / 60.0).max(1.0);
        let mut signs: Vec<Value> = Vec::new();
        let mut score = 0;
        let mut sign = |code: &str, w: i64, text: String| {
            score += w;
            signs.push(json!({"code": code, "w": w, "text": text}));
        };
        if nip >= 30 && per < 2.0 && n >= 100 {
            sign("dagitik", 25, format!("{nip} IP'ye dağılmış, IP başına {per:.1} istek: IP başına sınır işe yaramaz"));
        }
        if nip >= 20 && single >= 0.6 && n >= 50 && minutes >= 20.0 {
            // over a short time every visitor looks like that
            sign("tek_atim", 20, format!("IP'lerin %{}'i sitede en çok 2 istek yapmış (dönen proxy izi)", percent(single, 1.0)));
        }
        if nip >= 20 && fpn as f64 >= 0.5 * nf {
            sign(
                "parmak",
                if focus >= 0.8 { 25 } else { 15 },
                format!("İsteklerin %{}'i aynı parmak izi ({fp}); bu parmak izinin trafiğinin %{}'i bu kalıpta", percent(fpn as f64, nf), percent(focus, 1.0)),
            );
        }
        if g.odd as f64 >= 0.6 * nf && n >= 30 {
            sign("dil", 15, format!("%{} istekte ülke ile tarayıcı dili uyuşmuyor ya da dil başlığı yok (en sık: {})", percent(g.odd as f64, nf), start_of(&al, 20)));
        }
        if g.no_referer as f64 >= 0.8 * nf && norm != "/" && n >= 30 {
            sign("referer", 10, format!("%{} istekte referer yok (doğrudan URL çağrısı)", percent(g.no_referer as f64, nf)));
        }
        if g.queries.len() as f64 > 0.6 * nf && n >= 50 {
            sign("sorgu", 10, format!("{} farklı sorgu: arama / filtre kombinasyonları taranıyor", g.queries.len()));
        }
        if per >= 10.0 {
            sign("yogun", 20, format!("Tek IP {max} istek yapmış: IP başına sınır yakalar"));
        }
        if let Some(t) = trend.filter(|t| *t >= 1.0 && n >= 50) {
            sign("artis", 10, format!("Pencerenin ikinci yarısında %{} artış", percent(t, 1.0)));
        }
        if nip >= 20 && asnn as f64 >= 0.5 * nf {
            sign("asn", 5, format!("%{} tek ASN'den ({asn})", percent(asnn as f64, nf)));
        }
        if nf / used.max(1) as f64 >= 0.05 {
            sign("pay", 10, format!("Bütün trafiğin %{}'i", percent(nf, used as f64)));
        }
        let (kind_name, path, how, label) = match kind {
            Kind::Path if norm.contains('{') => ("yol", shape_pattern(norm), "regex", norm.clone()),
            Kind::Path => ("yol", norm.clone(), "exact", norm.clone()),
            Kind::Folder => ("dizin", norm.clone(), "prefix", format!("{norm}…")),
            Kind::Query => {
                let whole = shape_pattern(norm);
                let base = whole.strip_suffix(r"(?:\?|$)").unwrap_or(&whole);
                let names_at: String = names.iter().map(|q| format!("(?=(?:[^#]*&)?{}=)", escape(q))).collect();
                ("sorgu", format!("{base}\\?{names_at}"), "regex", format!("{norm}?{}", names.join("&")))
            }
        };
        let samples = most_common(&g.urls);
        let ruled = on.iter().find(|(_, rx)| rx.is_match(&samples[0].0).unwrap_or(false)).map(|x| x.0);
        let (suggest, why) = suggestion(nip, decimals(per, 1), max, decimals(rpm, 1));
        let mut item = json!({
            "kind": kind_name, "host": &**host, "label": label, "path": path, "match": how, "n": n, "ips": nip, "per_ip": decimals(per, 1), "max_ip": max,
            "queries": g.queries.len(), "rpm": decimals(rpm, 1), "blk": g.blocked, "share": decimals(nf / used.max(1) as f64, 3), "single": decimals(single, 2),
            "fp": &*fp, "fp_share": decimals(fpn as f64 / nf, 2), "fp_focus": decimals(focus, 2), "lang": decimals(g.odd as f64 / nf, 2), "al": &*al,
            "noref": decimals(g.no_referer as f64 / nf, 2), "asn": &*asn, "asn_share": decimals(asnn as f64 / nf, 2), "asns": g.asn.len(), "ua": start_of(&ua, 120),
            "ua_share": decimals(uan as f64 / nf, 2), "trend": trend.map(|t| decimals(t, 2)), "score": score.min(100), "signals": signs, "ruled": ruled,
            "samples": samples.iter().take(5).map(|x| &x.0).collect::<Vec<_>>(),
            "top_ips": most_common(&g.ips).iter().take(5).map(|(ip, c)| json!({"ip": &**ip, "n": c})).collect::<Vec<_>>(),
            "suggest": suggest, "why": why,
        });
        if nip >= 20 && fpn as f64 >= 0.5 * nf && focus >= 0.8 && &*fp != "-" {
            item["fp_suggest"] = json!({"kind": "fp", "value": &*fp, "action": "challenge",
                "why": format!("Bu parmak izinin trafiğinin %{}'i bu kalıpta: parmak izine challenge kalıbın dışındaki kullanıcıları az etkiler", percent(focus, 1.0))});
        }
        out.push(item);
    }
    // a set of parameter names gets a line of its own only when it is clearly more suspicious than its path
    let paths: HashMap<(String, String), i64> =
        out.iter().filter(|x| x["kind"] == "yol").map(|x| ((x["host"].as_str().unwrap_or("").into(), x["label"].as_str().unwrap_or("").into()), x["score"].as_i64().unwrap_or(0))).collect();
    out.retain(|x| {
        let label = x["label"].as_str().unwrap_or("").split('?').next().unwrap_or("").to_string();
        x["kind"] != "sorgu" || x["score"].as_i64().unwrap_or(0) > paths.get(&(x["host"].as_str().unwrap_or("").into(), label)).copied().unwrap_or(-1) + 10
    });
    out.sort_by_key(|x| (-x["score"].as_i64().unwrap_or(0), -x["n"].as_i64().unwrap_or(0)));
    out.truncate(50);
    Ok(json!({
        "last": (hours == 0).then_some(last), "hours": (hours > 0).then_some(hours), "total": total, "used": used, "minutes": decimals(minutes, 1),
        "covered_hours": covered, "partial": partial, "capped": capped, "patterns": out,
    }))
}

// ---------- requests ----------

/// `what`: the address after `/api/urlguard/`. `None`: no such address.
pub fn answer(app: &App, user: &str, what: &str, q: &HashMap<String, String>, body: Option<&Value>) -> Option<(u16, Value)> {
    let int = |k: &str| q.get(k).and_then(|v| v.trim().parse::<i64>().ok());
    let done = |r: Result<Value, String>| match r {
        Ok(v) => (200, v),
        Err(e) => (400, json!({"err": e})),
    };
    Some(match (what, body) {
        ("", None) => (200, listing(app)),
        ("detect", None) => {
            let hours = int("hours").filter(|h| matches!(h, 1 | 6 | 24)).unwrap_or(0);
            let last = int("last").filter(|n| matches!(n, 1000 | 5000 | 10_000 | 50_000)).unwrap_or(5000);
            done(detect(app, last as usize, hours))
        }
        ("rules", Some(j)) => done(save(app, user, j).map(|(r, mut v)| {
            v["rule"] = Value::Object(r.raw);
            v
        })),
        ("simulate", Some(j)) => {
            let hours = j.get("hours").and_then(whole).filter(|h| matches!(h, 6 | 24)).unwrap_or(0);
            done(wanted(j.get("rule").unwrap_or(&Value::Null), None).and_then(|r| simulate(app, &r, hours)))
        }
        (_, Some(_)) => {
            let id = what.strip_prefix("rules/")?.strip_suffix("/delete")?.parse().ok()?;
            (200, delete(app, user, id))
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_rule_may_be() {
        let r = wanted(&json!({"host": "https://Shop.example/x", "path": "ara", "window": "10", "limit": 3}), None).unwrap();
        assert_eq!((r.host.as_str(), r.path.as_str(), r.pattern().as_str()), ("shop.example", "/ara", r"^shop\.example/ara"));
        assert_eq!(wanted(&json!({"path": "/a b", "match": "exact"}), None).unwrap().pattern(), r"^[^/]+/a\x20b(?:\?|$)");
        for bad in [json!({"host": "a_b", "path": "/"}), json!({"path": ""}), json!({"path": "/", "window": 86401}), json!({"path": "/", "limit": 0}), json!({"path": "(", "match": "regex"}), json!({"path": "/", "scope": "x"})] {
            assert!(wanted(&bad, None).is_err(), "{bad}");
        }
        let changed = wanted(&json!({"enabled": false}), Some(&r)).unwrap();
        assert!(!changed.enabled && changed.path == "/ara" && changed.limit == 3);
    }

    #[test]
    fn blocks_come_and_go() {
        let cfg = "frontend web\n    http-request del-header X-Hpm-BRL\n    http-request deny deny_status 403 if { var(txn.act) -m str ban }\nbackend b\n";
        let w = BTreeSet::from([0i64, 10]).into_iter().filter(|w| *w > 0).collect();
        let on = render(cfg, Some(&w), "/m/");
        assert!(on.contains("track-sc2 req.fhdr(X-Hpm-URK) table st_url_10") && on.contains("backend st_url_10\n    stick-table type string len 80 size 500k expire 30s store http_req_rate(10s)"));
        assert_eq!(on.matches(DENY429).count(), 1);
        assert_eq!(render(&on, Some(&w), "/m/"), on, "the same again");
        let off = render(&on, None, "/m/");
        assert!(!off.contains("URLGUARD"));
        assert_eq!(render(cfg, None, "/m/"), cfg);
    }

    #[test]
    fn shapes() {
        assert_eq!(shape("/ilan/12345/kirmizi-kazak-xl-beden/0123456789abcdef01"), "/ilan/{n}/{s}/{h}");
        let rx = Regex::new(&format!("^{}", shape_pattern("/ilan/{n}/{s}"))).unwrap();
        assert!(rx.is_match("/ilan/7/bir-uzun-isim?x=1").unwrap() && !rx.is_match("/ilan/x/bir").unwrap());
        assert_eq!(query_names("b=1&a=2&b=3&&c"), ["a", "b", "c"]);
    }
}
