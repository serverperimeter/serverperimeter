//! Users and API keys limited to some sites see and manage those only.
//!
//! The rule is NO. Most endpoints speak of all sites at once, so a limited user reaches only what `ROUTES` lists, and
//! for each of them it is laid down how it is limited:
//!   own      the general answer speaks of nothing but the user's own account
//!   counted  the general handler does not run; the answer is worked out from the requests of the user's sites alone
//!            (a total would tell about the others)
//!   cut      the general handler runs; the rows of its answer are cut down by site and the fields picked
//!   checked  the request (a site, the target or number of a rule) is looked at before the handler
//!   inside   `POST /mcp`: its tools call the panel with the same identity, and every such call comes through here
//! An answer that does not look as expected is not shown (403). A new endpoint is closed until it is listed.
//!
//! - A limited user is never an admin: with that role it counts as operator, also in `/api/me` and in the page.
//! - `www.` is the same site: x.com covers www.x.com and the other way round.
//! - A limited operator adds and removes rules tied to a site of its own: countries and URLs. Addresses, networks, ASNs
//!   and fingerprints cannot be tied to a site and would act on all of them.
//!
//! Past this gate a handler sees a user without a limit; it need not know about any of this.

use crate::auth::User;
use crate::collector::Event;
use crate::lock::Mutex;
use crate::{auth, by_rust, App};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{Method, Response, StatusCode};
use axum::middleware::Next;
use indexmap::IndexMap;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

const DENIED: &str = "Bu hesap yalnız kendi sitelerinin özet ekranlarını görebilir.";
const UNFILTERED: &str = "Yanıt hesabınızın sitelerine göre süzülemedi; veri gösterilmedi.";
const ONLY_HOST: &str = "Bu hesap yalnız kendi sitelerinden birine bağlı kural ekleyebilir.";
const NO_GLOBAL: &str = "Bu kural türü sunucudaki bütün siteleri etkiler; bu hesap yalnız siteye bağlı ülke ve adres (URL) kuralı ekleyebilir.";
const NO_CF: &str = "Bu hesap Cloudflare'e kural gönderemez.";
const NOT_OURS: &str = "Bu kural hesabınızın sitelerine ait değil.";
const BAD_URL: &str = "URL kalıbı yalnız seçilen siteyi hedeflemeli ve basit olmalı.";
/// Unbounded repetitions in one pattern: what going back over the text may cost stays limited.
const MAX_REPEATS: usize = 5;

/// A site as it is compared: lower case, without port, final dot and `www.`.
pub fn site(host: &str) -> String {
    let h = host.trim().to_lowercase();
    let h = if h.matches(':').count() == 1 { h.split(':').next().unwrap_or("") } else { &h };
    let h = h.trim_end_matches('.');
    h.strip_prefix("www.").unwrap_or(h).to_string()
}

type Sites = BTreeSet<String>;

fn sites_of(u: &User) -> Sites {
    u.hosts.iter().flatten().map(|h| site(h)).collect()
}

/// How a site may be written in the database and in rules.
fn spellings(sites: &Sites) -> Vec<String> {
    let mut v: Vec<String> = sites.iter().flat_map(|s| [s.clone(), format!("www.{s}")]).collect();
    v.sort();
    v
}

/// The rows of the user's sites. A row without the field is an error: data of an unknown owner is not passed on.
fn mine<'a>(rows: &'a Value, sites: &Sites) -> Result<Vec<&'a Value>, &'static str> {
    let mut out = Vec::new();
    for r in rows.as_array().ok_or("a list was expected")? {
        let host = r.get("host").ok_or("a row without a site")?;
        if host.as_str().is_some_and(|h| !h.is_empty() && sites.contains(&site(h))) {
            out.push(r);
        }
    }
    Ok(out)
}

fn pick(row: &Value, keys: &[&str]) -> Map<String, Value> {
    keys.iter().filter_map(|k| Some((k.to_string(), row.get(*k)?.clone()))).collect()
}

// ---------- counted from the requests of the user's sites ----------

struct Kept(HashMap<String, (Instant, Value)>);
static KEPT: LazyLock<Mutex<Kept>> = LazyLock::new(|| Mutex::new(Kept(HashMap::new())));

fn kept(key: String, ttl: u64, make: impl FnOnce() -> Value) -> Value {
    let ttl = Duration::from_secs(ttl);
    {
        let mut k = KEPT.lock().unwrap_or_else(|e| e.into_inner());
        k.0.retain(|_, v| v.0.elapsed() < Duration::from_secs(60));
        if let Some((_, v)) = k.0.get(&key).filter(|v| v.0.elapsed() < ttl) {
            return v.clone();
        }
    }
    let v = make();
    KEPT.lock().unwrap_or_else(|e| e.into_inner()).0.insert(key, (Instant::now(), v.clone()));
    v
}

fn own(evs: &[Arc<Event>], sites: &Sites) -> Vec<Arc<Event>> {
    let mut known: HashMap<&str, bool> = HashMap::new();
    evs.iter().filter(|e| *known.entry(&e.host).or_insert_with(|| sites.contains(&site(&e.host)))).cloned().collect()
}

fn decimals(x: f64, n: usize) -> f64 {
    format!("{x:.n$}").parse().unwrap_or(x)
}

fn stats(app: &App, m: i64, sites: &Sites) -> Value {
    let win = app.log.window(m);
    let now = crate::db::now();
    // the rate is taken over the whole time: from the first request of a quiet site it would look far too high
    let span = win.first().map_or(m as f64 * 60.0, |e| (now - e.ts).clamp(1.0, m as f64 * 60.0));
    let evs = own(&win, sites);
    let list = crate::rules::load(&app.db).unwrap_or_default();
    let mut v = crate::stats_of(app, &list, &evs, m, now);
    let rules = list.iter().filter(|r| r.host.as_ref().is_some_and(|h| sites.contains(&site(h)))).count();
    v["cards"]["bans"] = rules.into();
    v["cards"]["rps"] = decimals(evs.len() as f64 / span, 2).into();
    v
}

fn blocked(app: &App, m: i64, sites: &Sites) -> Value {
    let evs = own(&app.log.window(m), sites);
    let (mut acts, mut hosts) = (IndexMap::<&str, u64>::new(), IndexMap::<&str, IndexMap<&str, u64>>::new());
    for e in evs.iter().filter(|e| crate::charts::BLOCK_ACTS.contains(&&*e.act)) {
        *acts.entry(&e.act).or_default() += 1;
        *hosts.entry(&e.host).or_default().entry(&e.act).or_default() += 1;
    }
    let mut by_host: Vec<Value> = hosts.iter().map(|(h, c)| json!({"host": h, "n": c.values().sum::<u64>(), "acts": c})).collect();
    by_host.sort_by_key(|r| std::cmp::Reverse(r["n"].as_u64()));
    json!({
        "minutes": m, "total": acts.values().sum::<u64>(), "total_all": evs.len(),
        "by_act": crate::util::most_common(&acts).into_iter().map(|(a, n)| json!({"act": a, "n": n})).collect::<Vec<_>>(), "by_host": by_host,
    })
}

/// The same spans of time as `/api/threat/compare`. Blocked is 403 less the verification page: nothing else is kept
/// for each site.
fn compare(app: &App, sites: &Sites) -> Result<Value, String> {
    let c = crate::db::reader(app)?;
    let hosts = spellings(sites);
    let marks = vec!["?"; hosts.len()].join(",");
    let (now, tz) = (crate::db::now(), crate::util::threat_zone(&app.db));
    let today = crate::util::day_start(now, &tz);
    let mut out = json!({});
    for (name, back) in [("today", 0.0), ("yesterday", 1.0), ("lastweek", 7.0)] {
        let a = if back == 0.0 { today } else { crate::util::day_start(today - back * 86400.0 + 3600.0, &tz) };
        let b = a + now - today;
        let with = |a: Value, b: Value| -> Vec<rusqlite::types::Value> {
            let num = |v: Value| v.as_i64().map_or_else(|| rusqlite::types::Value::Real(v.as_f64().unwrap_or(0.0)), rusqlite::types::Value::Integer);
            [num(a), num(b)].into_iter().chain(hosts.iter().map(|h| h.clone().into())).collect()
        };
        let (total, s403, chal, s5): (i64, i64, i64, i64) = c
            .query_row(
                &format!("SELECT COALESCE(SUM(total),0), COALESCE(SUM(s403),0), COALESCE(SUM(chal),0), COALESCE(SUM(s5),0) FROM minute_stats WHERE minute >= ? AND minute < ? AND host IN ({marks})"),
                rusqlite::params_from_iter(with(json!(a as i64), json!(b as i64))),
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .map_err(|e| e.to_string())?;
        let attacks: i64 = c
            .query_row(&format!("SELECT COUNT(*) FROM inc_incidents WHERE t_start >= ? AND t_start < ? AND host IN ({marks})"), rusqlite::params_from_iter(with(json!(a), json!(b))), |r| r.get(0))
            .map_err(|e| e.to_string())?;
        out[name] = json!({"from": a, "to": b, "total": total, "blocked": s403 - chal, "chal": chal, "s5": s5, "s403": s403, "attacks": attacks});
    }
    Ok(out)
}

// ---------- what may be written ----------

/// Can this pattern match addresses of `host` only? It must begin with the fixed text `^host/`, which nothing may make
/// optional. Ways of writing that the panel and HAProxy read differently are refused, and so is a repeated group: one
/// pattern could slow HAProxy down for every site.
fn url_in_host(rx: &str, host: &str) -> bool {
    static ODD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[[:.=]|\\[QEc]|\(\*").expect("a fixed expression"));
    let Some(rest) = rx.strip_prefix(&format!("^{}/", host.replace('.', r"\."))) else { return false };
    if rest.starts_with(['?', '*', '+', '{']) || ODD.is_match(rest) {
        return false;
    }
    let c: Vec<char> = rest.chars().collect();
    let at = |i: usize, s: &str| s.chars().enumerate().all(|(k, x)| c.get(i + k) == Some(&x));
    // repetitions counted per context; a look-ahead or look-behind is a context of its own
    let (mut counts, mut open) = (vec![0usize], Vec::<bool>::new());
    let (mut i, mut in_class, mut closed) = (0, false, false);
    while i < c.len() {
        let was_closed = std::mem::take(&mut closed);
        match c[i] {
            '\\' => {
                i += 2;
                continue;
            }
            x if in_class => in_class = x != ']',
            '[' => {
                in_class = true;
                if c.get(i + 1) == Some(&'^') {
                    i += 1;
                }
                if c.get(i + 1) == Some(&']') {
                    i += 1; // in the first place it is a member
                }
            }
            '(' => {
                let mut look = false;
                if c.get(i + 1) == Some(&'?') {
                    let Some(op) = ["(?:", "(?=", "(?!", "(?<=", "(?<!"].into_iter().find(|o| at(i, o)) else { return false };
                    look = op != "(?:";
                    i += op.len() - 1;
                }
                open.push(look);
                if look {
                    counts.push(0);
                }
            }
            ')' => {
                match open.pop() {
                    None => return false,
                    Some(true) => {
                        counts.pop();
                    }
                    Some(false) => {}
                }
                closed = true;
            }
            '|' if open.is_empty() => return false,
            '*' | '+' | '{' => {
                let n = counts.last_mut().expect("one context is always open");
                *n += 1;
                if was_closed || *n > MAX_REPEATS {
                    return false;
                }
            }
            _ => {}
        }
        i += 1;
    }
    open.is_empty() && !in_class
}

/// Why a limited user may not add this rule; `None`: it may.
fn rule_problem(j: &Value, sites: &Sites) -> Option<&'static str> {
    if !j.is_object() {
        return Some(ONLY_HOST);
    }
    let kind = j["kind"].as_str().unwrap_or("").trim().to_lowercase();
    if kind != "cc" && kind != "url" {
        return Some(NO_GLOBAL);
    }
    let (Some(host), Some(value)) = (j["host"].as_str(), j["value"].as_str()) else { return Some(ONLY_HOST) };
    let host = host.trim().to_lowercase().trim_end_matches('.').to_string();
    if !spellings(sites).contains(&host) {
        return Some(ONLY_HOST);
    }
    if j.get("push_cf").is_some_and(crate::setup::truthy) {
        return Some(NO_CF);
    }
    (kind == "url" && !url_in_host(&crate::enforce::url_key(Some(&host), value.trim()), &host)).then_some(BAD_URL)
}

fn own_rule(app: &App, id: Option<i64>, sites: &Sites) -> bool {
    let host = id.and_then(|id| app.db.conn().query_row("SELECT host FROM enf_rules WHERE id = ?1", [id], |r| r.get::<_, Option<String>>(0)).ok().flatten());
    host.is_some_and(|h| !h.is_empty() && sites.contains(&site(&h)))
}

/// What is taken back must be the change of a rule of one of the user's sites.
fn own_undo(app: &App, audit: i64, sites: &Sites) -> bool {
    let raw = app.db.conn().query_row("SELECT undo FROM enf_audit WHERE id = ?1", [audit], |r| r.get::<_, Option<String>>(0)).ok().flatten();
    let u: Value = raw.and_then(|r| serde_json::from_str(&r).ok()).unwrap_or(Value::Null);
    matches!(u["op"].as_str(), Some("remove" | "restore" | "update")) && own_rule(app, u["id"].as_i64(), sites)
}

// ---------- cutting answers down ----------

type Cut = fn(&Value, &User, &Sites) -> Result<Value, &'static str>;

fn same(j: &Value, _: &User, _: &Sites) -> Result<Value, &'static str> {
    if j.is_object() { Ok(j.clone()) } else { Err("an object was expected") }
}

/// Which screens are open, not whose licence it is.
fn licence(j: &Value, _: &User, _: &Sites) -> Result<Value, &'static str> {
    j["modules"].as_array().ok_or("no modules")?;
    Ok(Value::Object(pick(j, &["state", "modules"])))
}

fn written(j: &Value, _: &User, _: &Sites) -> Result<Value, &'static str> {
    j.get("ok").ok_or("no result")?;
    Ok(Value::Object(pick(j, &["ok", "id", "already", "updated", "warn", "err"])))
}

/// PHP workers belong to a hosting account and count other sites too: their figures and reasons are left out.
fn health(j: &Value, _: &User, sites: &Sites) -> Result<Value, &'static str> {
    let mut out = Vec::new();
    for r in mine(j, sites)? {
        let all = r["reasons"].as_array().ok_or("no reasons")?;
        let reasons: Vec<&Value> = all.iter().filter(|x| !x.as_str().is_some_and(|x| x.contains("lsphp"))).collect();
        let mut row = pick(r, &["host", "rps", "p95", "err5_pct", "s5_last5m"]);
        row.insert("status".into(), if !all.is_empty() && reasons.is_empty() { "ok".into() } else { r["status"].clone() });
        row.insert("reasons".into(), json!(reasons));
        out.push(Value::Object(row));
    }
    Ok(out.into())
}

fn anomalies(j: &Value, _: &User, sites: &Sites) -> Result<Value, &'static str> {
    let row = |r: &&Value| {
        let mut row = pick(r, &["host", "path", "now_rpm", "baseline_rpm", "factor", "basis", "since"]);
        let s = r.get("suggestion").ok_or("no suggestion")?;
        row.insert("suggestion".into(), if s.is_object() && rule_problem(s, sites).is_none() { s.clone() } else { Value::Null });
        Ok(Value::Object(row))
    };
    mine(j, sites)?.iter().map(row).collect()
}

fn suggestions(j: &Value, _: &User, sites: &Sites) -> Result<Value, &'static str> {
    let mut items = Vec::new();
    for s in mine(&j["items"], sites)?.into_iter().filter(|s| rule_problem(s, sites).is_none()) {
        let mut row = pick(s, &["id", "kind", "value", "host", "action", "duration", "reason", "source", "est"]);
        let reason = s["reason"].as_str().ok_or("no reason")?;
        // the others give shares over all sites
        if !["Kampanya: ", "Şüpheli imzalı istekler geçiyor", "Anomali: "].iter().any(|p| reason.starts_with(p)) {
            row.insert("reason".into(), format!("Aynı adres kalıbına {} istek geldi ({} farklı IP)", s["est"]["requests"], s["est"]["ips"]).into());
        }
        items.push(Value::Object(row));
    }
    Ok(json!({"items": items, "m": j.get("m").ok_or("no minutes")?}))
}

/// The names of other users are not shown; the own one and those of automatic jobs are.
fn actor(name: &Value, u: &User) -> String {
    static AUTO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(bots|abuse|feeds|honeypot|auto|migrate|eşik-uyarısı|otosavunma|system)(?:\W|$)").expect("a fixed expression"));
    let n = name.as_str().unwrap_or("");
    if n == u.name || AUTO.is_match(n) { n.to_string() } else { "panel".into() }
}

fn bans(j: &Value, u: &User, sites: &Sites) -> Result<Value, &'static str> {
    let row = |r: &&Value| {
        let mut r = (*r).clone();
        r["created_by"] = actor(r.get("created_by").ok_or("no maker")?, u).into();
        Ok(r)
    };
    mine(j, sites)?.iter().map(row).collect()
}

/// What happened to the user's sites, and the user's own sign-ins.
fn audit(j: &Value, u: &User, sites: &Sites) -> Result<Value, &'static str> {
    let mut out = Vec::new();
    for r in j["items"].as_array().ok_or("a list was expected")? {
        let p = r.get("payload").ok_or("no payload")?;
        let host = [&p["host"], &p["payload"]["host"]].into_iter().find_map(|h| h.as_str().filter(|h| !h.is_empty()));
        let signed = r["actor"].as_str() == Some(&u.name) && r["action"].as_str().is_some_and(|a| a.starts_with("auth."));
        if signed || host.is_some_and(|h| sites.contains(&site(h))) {
            let mut r = r.clone();
            r["actor"] = actor(&r["actor"], u).into();
            out.push(r);
        }
    }
    let actors: Vec<&Value> = j["actors"].as_array().ok_or("no actors")?.iter().filter(|a| a["name"].as_str() == Some(&actor(&a["name"], u))).collect();
    Ok(json!({"items": out, "actors": actors, "groups": j["groups"], "next": j["next"]}))
}

/// The rule is tied to the site, so every request it touches is too; if not, nothing is shown.
fn simulated(j: &Value, _: &User, sites: &Sites) -> Result<Value, &'static str> {
    if j.get("ok").ok_or("no result")? == true {
        for k in ["by_host", "sample"] {
            if mine(&j[k], sites)?.len() != j[k].as_array().map_or(0, Vec::len) {
                return Err("a request of another site in the simulation");
            }
        }
    }
    Ok(j.clone())
}

fn cells(j: &Value, _: &User, _: &Sites) -> Result<Value, &'static str> {
    Ok(json!({"cells": j.get("cells").ok_or("no cells")?}))
}

// ---------- the gate ----------

#[derive(Clone, Copy)]
enum Way {
    Cut(Cut),
    /// a new rule
    Rule(Cut),
    Unban,
    Undo,
    /// `host=` must be one of the user's sites
    Host(Cut),
    Stats,
    Blocked,
    Compare,
    Scores,
    Address,
    Inside,
}

/// (path, method, how it is limited); `*` stands for one part of the path.
const ROUTES: [(&str, &str, Way); 23] = [
    ("/api/me", "GET", Way::Cut(same)),
    ("/api/me/password", "POST", Way::Cut(same)),
    ("/api/me/totp", "POST", Way::Cut(same)),
    ("/api/sessions", "GET", Way::Cut(same)),
    ("/api/sessions", "POST", Way::Cut(same)),
    ("/api/stats", "GET", Way::Stats),
    ("/api/blocked", "GET", Way::Blocked),
    ("/api/threat/compare", "GET", Way::Compare),
    ("/api/threat/scores", "GET", Way::Scores),
    ("/api/ip/*/profile", "GET", Way::Address),
    ("/api/ip/*/extra", "GET", Way::Address),
    ("/api/licence", "GET", Way::Cut(licence)),
    ("/api/health", "GET", Way::Cut(health)),
    ("/api/anomalies", "GET", Way::Cut(anomalies)),
    ("/api/threat/suggestions", "GET", Way::Cut(suggestions)),
    ("/api/bans", "GET", Way::Cut(bans)),
    ("/api/audit", "GET", Way::Cut(audit)),
    ("/api/heatmap", "GET", Way::Host(cells)),
    ("/api/threat/simulate", "POST", Way::Rule(simulated)),
    ("/api/ban", "POST", Way::Rule(written)),
    ("/api/unban", "POST", Way::Unban),
    ("/api/audit/*/undo", "POST", Way::Undo),
    ("/mcp", "POST", Way::Inside),
];

fn way(path: &str, method: &Method) -> Option<Way> {
    let method = if *method == Method::HEAD { "GET" } else { method.as_str() };
    let fits = |p: &str| {
        let (mut a, mut b) = (p.split('/'), path.split('/'));
        loop {
            match (a.next(), b.next()) {
                (None, None) => return true,
                (Some("*"), Some(x)) if !x.is_empty() => {}
                (Some(x), Some(y)) if x == y => {}
                _ => return false,
            }
        }
    };
    ROUTES.iter().find(|(p, m, _)| *m == method && fits(p)).map(|r| r.2)
}

/// May this user reach the endpoint at all? (The role is looked at elsewhere.)
#[cfg(test)]
fn allowed(u: &User, path: &str, method: &Method) -> bool {
    u.hosts.is_none() || path == "/" || path == "/logout" || way(path, method).is_some()
}

fn no(err: &str) -> Response<Body> {
    by_rust(auth::json(StatusCode::FORBIDDEN, &json!({"ok": false, "err": err})))
}

pub async fn gate(State(app): State<Arc<App>>, mut req: Request, next: Next) -> Response<Body> {
    let Some(user) = req.extensions().get::<Arc<User>>().filter(|u| u.hosts.is_some()).cloned() else { return next.run(req).await };
    let path = req.uri().path().to_string();
    // for the handlers: the same user without the limit, and never an admin
    let role = if user.role == "admin" { "operator".to_string() } else { user.role.clone() };
    let user = Arc::new(User { role, ..(*user).clone() });
    if path == "/" || path == "/logout" {
        req.extensions_mut().insert(user);
        return next.run(req).await;
    }
    let api = path.starts_with("/api/") || path == "/ws" || path == "/mcp";
    let Some(way) = way(&path, req.method()) else {
        return if api { no(DENIED) } else { Response::builder().status(StatusCode::FOUND).header("Location", "/").body(Body::empty()).expect("response") };
    };
    // `/mcp` and the own account must know who is asking; every other handler gets the user without the limit
    let own_account = path.starts_with("/api/me") || path == "/api/sessions";
    req.extensions_mut().insert(if own_account || matches!(way, Way::Inside) { user.clone() } else { Arc::new(User { hosts: None, ..(*user).clone() }) });
    let sites = sites_of(&user);
    let q = axum::extract::Query::<HashMap<String, String>>::try_from_uri(req.uri()).map(|q| q.0).unwrap_or_default();
    let minutes = |d: i64| crate::minutes_or(q.get("m").map(String::as_str), d);
    let key = |name: &str, m: i64| format!("{name}|{m}|{}", sites.iter().cloned().collect::<Vec<_>>().join(","));
    let count = |f: Box<dyn FnOnce(&App) -> Value + Send>| {
        let app = app.clone();
        async move {
            match tokio::task::spawn_blocking(move || f(&app)).await {
                Ok(v) if v["_err"].is_string() => by_rust(auth::json(StatusCode::INTERNAL_SERVER_ERROR, &json!({"ok": false, "err": v["_err"]}))),
                Ok(v) => by_rust(auth::json(StatusCode::OK, &v)),
                Err(e) => by_rust(auth::json(StatusCode::INTERNAL_SERVER_ERROR, &json!({"ok": false, "err": e.to_string()}))),
            }
        }
    };
    let cut = match way {
        Way::Inside => return next.run(req).await,
        Way::Stats => {
            let m = minutes(5);
            let (k, s) = (key("stats", m), sites.clone());
            return count(Box::new(move |a| kept(k, 5, || stats(a, m, &s)))).await;
        }
        Way::Blocked => {
            let m = minutes(60);
            let (k, s) = (key("blocked", m), sites.clone());
            return count(Box::new(move |a| kept(k, 5, || blocked(a, m, &s)))).await;
        }
        Way::Compare => {
            let (k, s) = (key("compare", 0), sites.clone());
            return count(Box::new(move |a| kept(k, 30, || compare(a, &s).unwrap_or_else(|e| json!({"_err": e}))))).await;
        }
        Way::Scores => {
            let m = minutes(60);
            let (k, s) = (key("scores", m), sites.clone());
            return count(Box::new(move |a| kept(k, 10, || crate::ipprofile::scores_for(a, m, &own(&a.log.window(m), &s))))).await;
        }
        Way::Address => {
            let mut parts = path.split('/').skip(3);
            let (raw, what) = (parts.next().unwrap_or(""), parts.next().unwrap_or("").to_string());
            let raw = percent_encoding::percent_decode_str(raw).decode_utf8_lossy().into_owned();
            let Some(ip) = crate::ipprofile::ip_arg(&raw) else { return by_rust(auth::json(StatusCode::BAD_REQUEST, &json!({"err": "geçersiz IP"}))) };
            if ["from", "to"].iter().any(|k| q.get(*k).is_some_and(|v| !v.is_empty())) {
                return no(DENIED); // the search through old logs reads all sites
            }
            let m = minutes(60);
            let (k, s) = (key(&format!("{what}|{ip}"), m), sites.clone());
            return count(Box::new(move |a| {
                kept(k, 5, || {
                    let evs = own(&a.log.window(m), &s);
                    if what == "profile" { crate::ipprofile::profile_for(a, &ip, m, &evs) } else { crate::ipprofile::simulate_for(a, &ip, m, &evs) }
                })
            }))
            .await;
        }
        Way::Cut(f) => f,
        Way::Host(f) => {
            if !q.get("host").is_some_and(|h| spellings(&sites).contains(&h.trim().to_lowercase())) {
                return no(DENIED);
            }
            f
        }
        Way::Rule(_) | Way::Unban => {
            // the body is read here and handed on unchanged
            let (parts, body) = req.into_parts();
            let Ok(raw) = axum::body::to_bytes(body, 1 << 20).await else { return no(UNFILTERED) };
            let j: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            req = Request::from_parts(parts, Body::from(raw));
            match way {
                Way::Rule(f) => {
                    if let Some(why) = rule_problem(&j, &sites) {
                        return no(why);
                    }
                    f
                }
                _ => {
                    if !own_rule(&app, j["id"].as_i64(), &sites) {
                        return no(NOT_OURS);
                    }
                    written
                }
            }
        }
        Way::Undo => {
            let id = path.split('/').nth(3).filter(|s| s.len() <= 15).and_then(|s| s.parse().ok());
            if !id.is_some_and(|id| own_undo(&app, id, &sites)) {
                return no(NOT_OURS);
            }
            written
        }
    };
    let resp = next.run(req).await;
    let (mut parts, body) = resp.into_parts();
    let raw = axum::body::to_bytes(body, usize::MAX).await.unwrap_or_default();
    let shown = serde_json::from_slice::<Value>(&raw).map_err(|_| "not JSON").and_then(|j| {
        if parts.status.as_u16() >= 400 {
            Ok(json!({"ok": false, "err": j["err"].as_str().ok_or("an error without a text")?}))
        } else {
            cut(&j, &user, &sites)
        }
    });
    match shown {
        Ok(v) => {
            parts.headers.remove(axum::http::header::CONTENT_LENGTH);
            Response::from_parts(parts, Body::from(v.to_string()))
        }
        Err(e) => {
            eprintln!("serverperimeter: site limit: the answer of {path} could not be cut down: {e}");
            no(UNFILTERED)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_stays_on_its_site() {
        let ok = |rx: &str| url_in_host(rx, "a.com");
        assert!(ok(r"^a\.com/") && ok(r"^a\.com/x(?:a|b)?\?q=[^&]*") && ok(r"^a\.com/(?=.*x)[]a]+"));
        for bad in [r"^a.com/", r"^a\.com/?", r"^a\.com/x|y", r"^a\.com/(a+)+", r"^a\.com/\Qx\E", r"^a\.com/(?i)x", r"^a\.com/a*b*c*d*e*f*", r"^a\.com/[[:alpha:]]", r"^a\.com/(", r"a\.com/x"] {
            assert!(!ok(bad), "{bad}");
        }
    }

    #[test]
    fn closed_unless_listed() {
        let u = User { id: 1, name: "x".into(), role: "operator".into(), hosts: Some(BTreeSet::from(["a.com".to_string()])), key: false, sid: None, totp: false };
        for (p, m, want) in [("/api/bans", Method::GET, true), ("/api/ip/1.2.3.4/profile", Method::GET, true), ("/api/ip//profile", Method::GET, false), ("/api/ip/1.2.3.4/note", Method::GET, false), ("/api/users", Method::GET, false), ("/api/audit/5/undo", Method::POST, true), ("/api/bans", Method::POST, false), ("/", Method::GET, true)] {
            assert_eq!(allowed(&u, p, &m), want, "{p}");
        }
        let sites = sites_of(&u);
        assert_eq!(rule_problem(&json!({"kind": "cc", "value": "CN", "host": "www.a.com"}), &sites), None);
        assert_eq!(rule_problem(&json!({"kind": "ip", "value": "1.2.3.4"}), &sites), Some(NO_GLOBAL));
        assert_eq!(rule_problem(&json!({"kind": "cc", "value": "CN", "host": "b.com"}), &sites), Some(ONLY_HOST));
        assert!(mine(&json!([{"n": 1}]), &sites).is_err(), "a row of unknown owner");
        assert_eq!(mine(&json!([{"host": "www.a.com:443"}, {"host": "b.com"}, {"host": null}]), &sites).unwrap().len(), 1);
    }
}
