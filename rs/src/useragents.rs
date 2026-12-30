//! The User-Agent screen: its requests, its jobs, and what the other screens ask about a user agent.
//!
//! `ua_catalog` tells what a user agent is, `ua_rules` turns the rules into HAProxy's maps, `ua_reports` computes what the
//! screen shows. Here are the patterns seen so far with their requests an hour (`ua_pat`, `ua_pat_hour`), which tell what
//! is new and what is rising, and the automatic rule for a crowd: the same user agent from many addresses for one URL.

use crate::collector::Sym;
use crate::enforce::{switched, whole};
use crate::lock::{Mutex, MutexGuard};
use crate::setup::truthy;
use crate::cache::Slot;
use crate::ua_catalog::{catalog, parse as look, table_index, Ua};
use crate::ua_rules::{self as rules, Applied, Names, Rule, ACTIONS, SCOPES};
use crate::ua_table::TABLE;
use crate::{ua_catalog, ua_reports, App};
use axum::body::Body;
use axum::extract::{Request, State as From};
use axum::http::{header, HeaderValue, Method, Response, StatusCode};
use axum::routing::{get, post};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

#[allow(unused_imports)] // the other slices reach them here
pub use crate::ua_catalog::{impossible, is_old, os_dev, parse};
#[allow(unused_imports)]
pub use crate::ua_rules::{cf_ua_terms, deny_rule_for, limit_items, sync, Limits};

/// How long an answer is kept that takes a pass over all requests.
pub const TTL: Duration = Duration::from_secs(10);
const WINDOWS: [i64; 5] = [1, 5, 15, 30, 60];
/// Log lines are written a little late.
const LATE: f64 = 5.0;
const AUTO: &str = "ua_auto";
const AUTO_NOTE: &str = "otomatik:";

#[allow(dead_code)] // for the slices that need the classification alone
pub struct Class {
    pub fam: String,
    pub cat: &'static str,
    pub major: Option<i64>,
    pub sub: Option<String>,
    pub step: i64,
}

#[allow(dead_code)]
pub fn classify(ua: &str) -> Class {
    let u = look(ua);
    Class { fam: u.fam.clone(), cat: u.cat, major: u.major, sub: u.sub.map(str::to_string), step: u.st }
}

/// Who runs a family, and where that is known from.
pub fn operator_of(fam: &str) -> (Option<String>, Option<String>) {
    let c = catalog();
    let m = c.meta.get(fam);
    let table = table_index(fam).and_then(|i| TABLE[i].4).map(str::to_string);
    (m.and_then(|m| m.operator.clone()).or(table), m.and_then(|m| m.source).map(str::to_string))
}

// ---------- what is kept ----------

#[derive(Default)]
struct Auto {
    last: f64,
    added: Vec<Value>,
    skipped: Vec<Value>,
}

type Slots<K, T> = Mutex<HashMap<K, Slot<T>>>;

pub struct State {
    /// one change of the rules at a time
    one: Mutex<()>,
    applied: Mutex<Applied>,
    track: Mutex<Track>,
    auto: Mutex<Auto>,
    /// expression → what HAProxy says against it
    pub(crate) pcre: Mutex<HashMap<String, Option<String>>>,
    /// by the version of the catalogue
    pub(crate) names: Slots<u64, Arc<Names>>,
    pub(crate) parts: Slots<(String, String, u64), Result<Arc<Vec<String>>, String>>,
    pub(crate) views: Slots<String, Arc<Value>>,
    pub(crate) aggs: Slots<i64, Arc<ua_reports::Agg>>,
}

impl State {
    pub fn open(path: &str) -> Result<State, String> {
        Ok(State {
            one: Mutex::default(),
            applied: Mutex::default(),
            track: Mutex::new(Track::open(path).map_err(|e| format!("{path}: {e}"))?),
            auto: Mutex::default(),
            pcre: Mutex::default(),
            names: Mutex::default(),
            parts: Mutex::default(),
            views: Mutex::default(),
            aggs: Mutex::default(),
        })
    }

    #[track_caller]
    pub(crate) fn one(&self) -> MutexGuard<'_, ()> {
        self.one.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[track_caller]
    pub(crate) fn applied(&self) -> MutexGuard<'_, Applied> {
        self.applied.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[track_caller]
    pub(crate) fn track(&self) -> MutexGuard<'_, Track> {
        self.track.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[track_caller]
    fn auto(&self) -> MutexGuard<'_, Auto> {
        self.auto.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Everything computed from the rules or the catalogue is out of date.
    pub(crate) fn forget(&self) {
        self.names.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.parts.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.views.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.aggs.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    fn drop_stale(&self) {
        let after = Duration::from_secs(300);
        crate::cache::drop_stale(&self.names, after);
        crate::cache::drop_stale(&self.parts, after);
        crate::cache::drop_stale(&self.views, after);
        crate::cache::drop_stale(&self.aggs, after);
    }
}

// ---------- the patterns seen ----------

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS ua_pat (pid TEXT PRIMARY KEY, pattern TEXT NOT NULL, fam TEXT, cat TEXT,
                                   first REAL NOT NULL, last REAL NOT NULL);
CREATE TABLE IF NOT EXISTS ua_pat_hour (pid TEXT NOT NULL, hour INTEGER NOT NULL, n INTEGER NOT NULL,
                                        PRIMARY KEY (pid, hour));
";
const SEEN: &str = "INSERT INTO ua_pat(pid, pattern, fam, cat, first, last) VALUES (?1,?2,?3,?4,?5,?6)
    ON CONFLICT(pid) DO UPDATE SET last=max(last, excluded.last), fam=excluded.fam, cat=excluded.cat";

pub(crate) struct Track {
    conn: Connection,
    /// counted up to here; `None`: the window has not been recorded yet
    upto: Option<f64>,
    cleaned: f64,
}

impl Track {
    fn open(path: &str) -> rusqlite::Result<Track> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(30))?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(SCHEMA)?;
        Ok(Track { conn, upto: None, cleaned: 0.0 })
    }

    /// The patterns seen since then.
    pub(crate) fn patterns(&self, since: f64) -> Vec<String> {
        let read = || -> rusqlite::Result<Vec<String>> { self.conn.prepare_cached("SELECT pattern FROM ua_pat WHERE last > ?1")?.query_map([since], |r| r.get(0))?.collect() };
        read().unwrap_or_else(|e| {
            eprintln!("serverperimeter: user agent patterns not read: {e}");
            Vec::new()
        })
    }

    /// When each of these was first seen; 0: before the record began. `None`: nothing recorded yet.
    pub(crate) fn firsts<'a>(&self, ids: impl Iterator<Item = &'a String>) -> Option<HashMap<String, f64>> {
        self.upto?;
        let mut q = self.conn.prepare_cached("SELECT first FROM ua_pat WHERE pid = ?1").ok()?;
        Some(ids.filter_map(|id| Some((id.clone(), q.query_row([id], |r| r.get(0)).ok()?))).collect())
    }

    /// Requests an hour of each pattern over the 24 hours before the last full one.
    pub(crate) fn hourly_mean(&self, hour: i64) -> HashMap<String, f64> {
        let read = || -> rusqlite::Result<HashMap<String, f64>> {
            let span = (hour - 25, hour - 1);
            let hours: i64 = self.conn.query_row("SELECT COUNT(DISTINCT hour) FROM ua_pat_hour WHERE hour >= ?1 AND hour < ?2", span, |r| r.get(0))?;
            let mut q = self.conn.prepare_cached("SELECT pid, SUM(n) FROM ua_pat_hour WHERE hour >= ?1 AND hour < ?2 GROUP BY pid")?;
            let rows = q.query_map(span, |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as f64 / hours as f64)))?.collect();
            rows
        };
        read().unwrap_or_default()
    }

    /// A stored family is out of date when the table or the catalogue has changed; a rule made for the old name would fit
    /// nothing.
    fn rename(&mut self) -> rusqlite::Result<usize> {
        let rows: Vec<(String, String, Option<String>, Option<String>)> =
            self.conn.prepare("SELECT pid, pattern, fam, cat FROM ua_pat")?.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<rusqlite::Result<_>>()?;
        let new: Vec<(String, Arc<Ua>)> = rows
            .into_iter()
            .map(|(id, p, fam, cat)| (id, look(&p.replace('#', "1")), fam, cat))
            .filter(|(_, u, fam, cat)| fam.as_ref() != Some(&u.fam) || cat.as_deref() != Some(u.cat))
            .map(|(id, u, ..)| (id, u))
            .collect();
        let tx = self.conn.transaction()?;
        {
            let mut q = tx.prepare_cached("UPDATE ua_pat SET fam = ?1, cat = ?2 WHERE pid = ?3")?;
            for (id, u) in &new {
                q.execute((&u.fam, u.cat, id))?;
            }
        }
        tx.commit()?;
        Ok(new.len())
    }

    /// Counts the requests since the last time. The first time records the whole window; when the table is still empty,
    /// what is in it counts as known.
    fn count(&mut self, app: &App) -> rusqlite::Result<()> {
        let now = crate::db::now();
        let (since, upto) = (self.upto.unwrap_or(0.0), now - LATE);
        let minutes = if self.upto.is_some() { (((now - since) / 60.0) as i64 + 2).min(60) } else { 60 };
        let empty = self.upto.is_none() && self.conn.query_row("SELECT NOT EXISTS (SELECT 1 FROM ua_pat)", [], |r| r.get(0))?;
        let mut seen: HashMap<Sym, (Arc<Ua>, f64, f64)> = HashMap::new();
        let mut hours: HashMap<(Sym, i64), u64> = HashMap::new();
        for e in app.log.window(minutes).iter().filter(|e| (since..upto).contains(&e.ts)) {
            let s = seen.entry(e.ua.clone()).or_insert_with(|| (look(&e.ua), e.ts, e.ts));
            (s.1, s.2) = (s.1.min(e.ts), s.2.max(e.ts));
            if self.upto.is_some() {
                *hours.entry((e.ua.clone(), (e.ts / 3600.0).floor() as i64)).or_default() += 1;
            }
        }
        // many user agents share a pattern
        let mut patterns: HashMap<&str, (&Ua, f64, f64)> = HashMap::new();
        for (u, first, last) in seen.values() {
            let p = patterns.entry(&u.pid).or_insert((u, *first, *last));
            (p.1, p.2) = (p.1.min(*first), p.2.max(*last));
        }
        let clean = self.upto.is_some() && now - self.cleaned > 3600.0;
        let tx = self.conn.transaction()?;
        {
            let mut q = tx.prepare_cached(SEEN)?;
            for (id, (u, first, last)) in &patterns {
                q.execute((id, u.pattern.chars().take(1000).collect::<String>(), &u.fam, u.cat, if empty { 0.0 } else { *first }, last))?;
            }
            let mut q = tx.prepare_cached("INSERT INTO ua_pat_hour(pid, hour, n) VALUES (?1,?2,?3) ON CONFLICT(pid, hour) DO UPDATE SET n = n + excluded.n")?;
            for ((ua, hour), n) in &hours {
                q.execute((&seen[ua].0.pid, hour, n))?;
            }
            if clean {
                tx.execute("DELETE FROM ua_pat_hour WHERE hour < ?1", [(now / 3600.0) as i64 - 24 * 8])?;
                tx.execute("DELETE FROM ua_pat WHERE last < ?1 AND first > 0", [now - 30.0 * 86400.0])?;
            }
        }
        tx.commit()?;
        if clean {
            self.cleaned = now;
        }
        self.upto = Some(upto);
        Ok(())
    }
}

// ---------- the automatic rule ----------

fn auto_settings(app: &App) -> Value {
    let mut out = json!({"crowd": false, "crowd_min": ua_reports::CROWD_IPS, "crowd_action": "challenge", "crowd_days": 1});
    if let Some(v) = app.db.setting(AUTO) {
        for (k, x) in out.as_object_mut().into_iter().flatten() {
            if let Some(new) = v.get(k.as_str()) {
                *x = new.clone();
            }
        }
    }
    out
}

/// A rule for each crowd of the last five minutes, for some days; genuine crawlers are never touched.
fn auto_rules(app: &App) {
    let s = auto_settings(app);
    if !truthy(&s["crowd"]) {
        return;
    }
    let now = crate::db::now();
    app.ua.auto().last = now;
    let list = rules::list(app);
    for r in list.iter().filter(|r| r.note.starts_with(AUTO_NOTE) && r.expires().is_some_and(|e| now > e + 86400.0)) {
        rules::delete(app, &r.id, "otosavunma");
    }
    let action = s["crowd_action"].as_str().filter(|a| matches!(*a, "challenge" | "deny" | "tarpit")).unwrap_or("challenge");
    let days = s["crowd_days"].as_f64().unwrap_or(1.0);
    for c in ua_reports::crowd(app, 5, whole(&s["crowd_min"]).map_or(ua_reports::CROWD_IPS, |n| n.max(1) as usize)) {
        let pattern = c["pattern"].as_str().unwrap_or("");
        if list.iter().any(|r| r.scope == "pattern" && r.value == pattern) {
            continue;
        }
        let r = rules::add(
            app,
            rules::New {
                scope: "pattern".into(),
                value: pattern.into(),
                action: action.into(),
                note: format!("{AUTO_NOTE} {} IP, {}", c["ips"], c["path"].as_str().unwrap_or("")).chars().take(200).collect(),
                actor: "otosavunma",
                extra: serde_json::Map::from_iter([("expires".to_string(), Value::from((now + days * 86400.0).round() as i64))]),
                ..Default::default()
            },
        );
        let made = r["ok"] == true;
        let mut a = app.ua.auto();
        let l = if made { &mut a.added } else { &mut a.skipped };
        l.push(json!({"ts": crate::db::now(), "pattern": pattern, "ips": c["ips"], "id": r["id"], "err": r["err"]}));
        let over = l.len().saturating_sub(50);
        l.drain(..over);
        drop(a);
        if made {
            eprintln!("serverperimeter: user agent rule made: {} ({} addresses) → {action}", pattern.chars().take(120).collect::<String>(), c["ips"]);
        }
    }
}

fn auto_view(app: &App) -> Value {
    let mut v = auto_settings(app);
    let a = app.ua.auto();
    let last = |l: &[Value]| Value::from(l[l.len().saturating_sub(20)..].to_vec());
    (v["ok"], v["added"], v["skipped"], v["last"]) = (true.into(), last(&a.added), last(&a.skipped), a.last.into());
    v
}

fn auto_change(app: &App, user: &str, j: &Value) -> (u16, Value) {
    let mut s = auto_settings(app);
    if let Some(on) = j.get("crowd") {
        s["crowd"] = switched(on).into();
    }
    if matches!(j["crowd_action"].as_str(), Some("challenge" | "deny" | "tarpit")) {
        s["crowd_action"] = j["crowd_action"].clone();
    }
    for (k, lo, hi) in [("crowd_min", 5, 100_000), ("crowd_days", 1, 30)] {
        if let Some(v) = j.get(k) {
            match whole(v) {
                Some(n) => s[k] = n.clamp(lo, hi).into(),
                None => return (400, json!({"ok": false, "err": format!("{k} sayı olmalı")})),
            }
        }
    }
    let old = app.db.setting(AUTO).unwrap_or(Value::Null);
    if old != s {
        if let Err(e) = app.db.set_setting(AUTO, &s) {
            return (500, json!({"ok": false, "err": e.to_string()}));
        }
        crate::enforce::record(&app.db, user, "setting", &json!({"key": AUTO, "old": old, "new": s}), Some(&json!({"op": "setting", "key": AUTO, "value": old})));
    }
    (200, auto_view(app))
}

// ---------- rules out and in ----------

fn export(app: &App) -> Value {
    let keep = |r: &Rule| {
        let mut v = r.json();
        if let Some(o) = v.as_object_mut() {
            o.retain(|k, v| !matches!(k.as_str(), "id" | "builtin" | "name" | "created") && !v.is_null() && *v != "");
        }
        v
    };
    json!({"hpm": "ua-rules", "v": 1, "exported": crate::db::now(), "rules": rules::list(app).iter().map(keep).collect::<Vec<_>>()})
}

fn import(app: &App, j: &Value) -> (u16, Value) {
    let Some(list) = j["rules"].as_array().filter(|l| (1..=2000).contains(&l.len())) else {
        return (400, json!({"ok": false, "err": "rules listesi gerekli (en çok 2000)"}));
    };
    let word = |v: &Value| v.as_str().unwrap_or("").to_string();
    let mut have: std::collections::HashSet<[String; 4]> = rules::list(app).into_iter().map(|r| [r.scope, r.value, r.action, r.host.unwrap_or_default()]).collect();
    let (mut added, mut skipped, mut errs) = (0, 0, Vec::new());
    for (i, x) in list.iter().enumerate() {
        if !x.is_object() {
            errs.push(format!("{}: nesne değil", i + 1));
            continue;
        }
        let key = [word(&x["scope"]), word(&x["value"]), word(&x["action"]), word(&x["host"])];
        let (now, end) = (crate::db::now(), x["expires"].as_f64().filter(|e| *e != 0.0));
        if have.contains(&key) || end.is_some_and(|e| e <= now) {
            skipped += 1;
            continue;
        }
        let mut asked = x.clone();
        asked["expires_days"] = end.map(|e| (e - now) / 86400.0).into();
        let made = rules::extras(&asked, &key[2]).and_then(|extra| {
            let r = rules::add(
                app,
                rules::New {
                    scope: x["scope"].clone(),
                    value: x["value"].clone(),
                    action: key[2].clone(),
                    host: x["host"].clone(),
                    note: word(&x["note"]).chars().take(120).collect(),
                    actor: "içe aktarma",
                    force: switched(&j["force"]),
                    disabled: x["enabled"] == false,
                    extra,
                },
            );
            if r["ok"] == true { Ok(()) } else { Err(word(&r["err"])) }
        });
        match made {
            Ok(()) => {
                added += 1;
                have.insert(key);
            }
            Err(e) => errs.push(format!("{} ({}): {e}", i + 1, key[1].chars().take(40).collect::<String>())),
        }
    }
    errs.truncate(50);
    (200, json!({"ok": true, "added": added, "skipped": skipped, "errors": errs}))
}

// ---------- requests ----------

fn rules_change(app: &App, user: &str, j: &Value) -> (u16, Value) {
    let refuse = |err: String| (400, json!({"ok": false, "err": err}));
    let word = |k: &str| j[k].as_str().unwrap_or("").to_string();
    let force = switched(&j["force"]);
    let op = if truthy(&j["op"]) { word("op") } else { "add".into() };
    let mut res = match op.as_str() {
        "add" => match rules::extras(j, &word("action")) {
            Ok(extra) => {
                let (scope, value, host) = (j["scope"].clone(), j["value"].clone(), j["host"].clone());
                rules::add(app, rules::New { scope, value, action: word("action"), host, note: word("note"), actor: user, force, disabled: false, extra })
            }
            Err(e) => return refuse(e),
        },
        "set" => {
            let (scope, action) = (word("scope"), word("action"));
            if action != "default" && !ACTIONS.contains(&action.as_str()) {
                return refuse("geçersiz eylem (default, allow, challenge, deny)".into());
            }
            if !SCOPES.contains(&scope.as_str()) {
                return refuse(format!("geçersiz kapsam ({})", SCOPES.join(", ")));
            }
            let value = word("value");
            rules::set(app, &scope, if scope == "pattern" { &value } else { value.trim() }, &action, &j["host"], force, user)
        }
        "toggle" => rules::toggle(app, &word("id"), switched(&j["enabled"]), force, user),
        "delete" => rules::delete(app, &word("id"), user),
        _ => return refuse("geçersiz işlem (add, set, toggle, delete)".into()),
    };
    if res["ok"] != true {
        return (400, res);
    }
    res["rules"] = rules::public(app);
    if let Some(w) = &app.ua.applied().warn {
        res["warn"] = w.as_str().into();
    }
    (200, res)
}

fn simulate(app: &App, j: &Value) -> (u16, Value) {
    let action = j["action"].as_str().filter(|a| !a.is_empty()).unwrap_or("deny");
    let done = rules::validate(app, &j["scope"], &j["value"], action, &j["host"]).and_then(|(scope, value, action, host)| {
        let extra = rules::extras(j, &action)?;
        let r = Rule::trial(scope, value, action, host, extra);
        match whole(&j["hours_back"]).filter(|h| *h > 1) {
            Some(h) => rules::simulate_log(app, &r, h.min(24)),
            None => rules::simulate(app, &r, 60),
        }
    });
    match done {
        Ok(v) => (200, v),
        Err(e) => (400, json!({"err": e})),
    }
}

/// The known crawlers, those of one category or with a word in them.
fn known(app: &App, q: &HashMap<String, String>) -> Value {
    let mut v = (*ua_reports::known(app)).clone();
    let get = |k: &str| q.get(k).map_or("", |s| s.trim());
    let (word, cat) = (get("q").to_lowercase(), get("cat"));
    if !word.is_empty() || !cat.is_empty() {
        if let Some(l) = v["bots"].as_array_mut() {
            l.retain(|b| {
                (cat.is_empty() || b["cat"] == cat)
                    && (word.is_empty() || ["fam", "operator", "desc", "url"].iter().any(|k| b[*k].as_str().is_some_and(|s| s.to_lowercase().contains(&word))))
            });
        }
    }
    v
}

fn answer(app: &App, user: &str, what: &str, q: &HashMap<String, String>, body: Option<&Value>) -> (u16, Value) {
    let int = |k: &str| q.get(k).and_then(|v| v.trim().parse::<i64>().ok());
    let m = int("m").unwrap_or(60);
    let m = WINDOWS.into_iter().min_by_key(|w| w.abs_diff(m)).unwrap_or(60);
    match (what, body) {
        ("", _) => (200, (*ua_reports::overview(app, m)).clone()),
        ("detect", _) => {
            let mut v = (*ua_reports::detect(app, m)).clone();
            if let Some(n) = int("crowd_min").filter(|n| (2..=10_000).contains(n) && *n != ua_reports::CROWD_IPS as i64) {
                let mut l = ua_reports::crowd(app, m, n as usize);
                l.truncate(200);
                v["crowd"] = l.into();
            }
            (200, v)
        }
        ("charts", _) => {
            let step = int("step").filter(|s| [10, 30, 60, 120, 300].contains(s)).unwrap_or(match m {
                1 | 5 => 10,
                15 => 30,
                _ => 60,
            });
            (200, (*ua_reports::charts(app, m, step)).clone())
        }
        ("catalog", _) => (200, known(app, q)),
        ("rules", None) => {
            let mut v = json!({"rules": rules::public(app)});
            if let Some(w) = &app.ua.applied().warn {
                v["warn"] = w.as_str().into();
            }
            (200, v)
        }
        ("rules", Some(j)) => rules_change(app, user, j),
        ("rules/export", _) => (200, export(app)),
        ("rules/import", Some(j)) => import(app, j),
        ("simulate", Some(j)) => simulate(app, j),
        ("auto", None) => (200, auto_view(app)),
        ("auto", Some(j)) => auto_change(app, user, j),
        _ => match what.strip_prefix("pattern/").and_then(|id| ua_reports::pattern(app, id, m)) {
            Some(v) => (200, v),
            None => (404, json!({"err": "kalıp bu zaman penceresinde yok"})),
        },
    }
}

async fn api(From(app): From<Arc<App>>, req: Request) -> Response<Body> {
    let user = req.extensions().get::<Arc<crate::auth::User>>().cloned();
    if user.as_ref().is_some_and(|u| u.hosts.is_some()) {
        return crate::auth::json(StatusCode::FORBIDDEN, &json!({"ok": false, "err": "Bu işlem için yetkiniz yok"}));
    }
    let what = req.uri().path().trim_start_matches("/api/ua").trim_matches('/').to_string();
    let q = axum::extract::Query::<HashMap<String, String>>::try_from_uri(req.uri()).map(|q| q.0).unwrap_or_default();
    let changing = req.method() == Method::POST;
    let bytes = axum::body::to_bytes(req.into_body(), 4 << 20).await.unwrap_or_default();
    let j = changing.then(|| serde_json::from_slice::<Value>(&bytes).ok().filter(Value::is_object).unwrap_or_else(|| json!({})));
    let file = what == "rules/export";
    let done = tokio::task::spawn_blocking(move || answer(&app, user.as_ref().map_or("", |u| &u.name), &what, &q, j.as_ref())).await;
    let (status, v) = done.unwrap_or_else(|e| (500, json!({"ok": false, "err": e.to_string()})));
    let mut r = crate::auth::json(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), &v);
    if file {
        let name = format!("attachment; filename=\"ua-kurallari-{}.json\"", jiff::Zoned::now().strftime("%Y%m%d-%H%M"));
        if let Ok(name) = HeaderValue::from_str(&name) {
            r.headers_mut().insert(header::CONTENT_DISPOSITION, name);
        }
    }
    r
}

pub fn routes() -> axum::Router<Arc<App>> {
    axum::Router::new()
        .route("/api/ua", get(api))
        .route("/api/ua/pattern/{id}", get(api))
        .route("/api/ua/detect", get(api))
        .route("/api/ua/charts", get(api))
        .route("/api/ua/catalog", get(api))
        .route("/api/ua/rules", get(api).post(api))
        .route("/api/ua/rules/export", get(api))
        .route("/api/ua/rules/import", post(api))
        .route("/api/ua/simulate", post(api))
        .route("/api/ua/auto", get(api).post(api))
}

// ---------- the job ----------

/// Loads the catalogue, then every 15 seconds: the maps follow the rules, new patterns are counted; every minute the
/// entries are computed again and crowds looked for; every hour the catalogue's age is looked at.
pub fn start(app: &Arc<App>) {
    let (app, rt) = (app.clone(), tokio::runtime::Handle::current());
    let run = move || {
        ua_catalog::refresh(&app, None);
        match app.ua.track().rename() {
            Ok(0) => {}
            Ok(n) => eprintln!("serverperimeter: user agents: the family of {n} patterns has changed"),
            Err(e) => eprintln!("serverperimeter: user agent patterns: {e}"),
        }
        // the hour read back from the log has to be there: what is in it is not new
        for _ in 0..600 {
            if app.log.caught_up() {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        for e in app.log.window(60) {
            look(&e.ua);
        }
        for round in 0u64.. {
            if round % 240 == 0 && ua_catalog::refresh(&app, Some(&rt)) {
                app.ua.forget();
            }
            let minute = round % 4 == 0;
            rules::follow(&app, minute);
            if minute {
                auto_rules(&app);
                app.ua.drop_stale();
            }
            if let Err(e) = app.ua.track().count(&app) {
                eprintln!("serverperimeter: user agent patterns not written: {e}");
            }
            std::thread::sleep(Duration::from_secs(15));
        }
    };
    if let Err(e) = std::thread::Builder::new().name("gw-useragents".into()).spawn(run) {
        eprintln!("serverperimeter: user agents: {e}");
    }
}
