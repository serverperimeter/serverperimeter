//! The countries screen: open, ask to verify, blocked, or a shadow block (only watched) for each country; the traffic of
//! one country by operator; the table of sites and countries.
//!
//! The rules are ordinary ones (`kind` cc, written by `enforce`). A shadow block is a setting only; HAProxy knows nothing
//! of it, and its effect is computed from the requests.

use crate::collector::{Event, Sym};
use crate::enforce::{record, switched, Wanted};
use crate::util::{bump, most_common};
use crate::ua_catalog::{is_bot, parse};
use crate::ua_rules::blocked;
use crate::urlguard::decimals;
use crate::App;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{Method, Response, StatusCode};
use axum::routing::{get, post};
use indexmap::{IndexMap, IndexSet};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Never blocked by mistake: only with `force`.
const LOCKED: &str = "TR";
const SHADOW: &str = "cc_shadow";
const BY_ADDRESS: &str = "(IP ile erişim)";
const SLOTS: usize = 12;
const GROUPS: [(&str, &str); 12] = [
    ("AB", "AT BE BG HR CY CZ DK EE FI FR DE GR HU IE IT LV LT LU MT NL PL PT RO SK SI ES SE"),
    ("Avrupa (AB dışı)", "AL AD BA BY CH FO GB GI IS LI MC MD ME MK NO RS SM UA VA XK"),
    ("BDT / Kafkasya", "RU BY KZ KG TJ TM UZ AZ AM GE MD"),
    ("Orta Doğu", "AE BH IL IQ IR JO KW LB OM PS QA SA SY YE EG"),
    ("Güneydoğu Asya", "BN KH ID LA MY MM PH SG TH TL VN"),
    ("Doğu Asya", "CN HK JP KP KR MN MO TW"),
    ("Güney Asya", "AF BD BT IN LK MV NP PK"),
    ("Afrika", "AO BF BI BJ BW CD CF CG CI CM CV DJ DZ ER ET GA GH GM GN GQ GW KE KM LR LS LY MA MG ML MR MU MW MZ NA NE NG RW SC SD SL SN SO SS ST SZ TD TG TN TZ UG ZA ZM ZW"),
    ("Kuzey Amerika", "US CA MX"),
    ("Orta Amerika / Karayipler", "BZ CR GT HN NI PA SV AG BB BS CU DM DO GD HT JM KN LC TT VC PR"),
    ("Güney Amerika", "AR BO BR CL CO EC GY PE PY SR UY VE"),
    ("Okyanusya", "AU NZ FJ PG SB VU WS TO"),
];

type Count<K> = IndexMap<K, u64>;

fn is_visitor(cat: &str) -> bool {
    matches!(cat, "tarayıcı" | "uygulama içi tarayıcı")
}

/// Reached the site (perhaps after the verification).
fn passed(e: &Event) -> bool {
    matches!(&*e.act, "-" | "chal-ok")
}

/// The site of a request; requests to the server's own address are one site.
fn site(own: &[&str], host: &Sym) -> Sym {
    let bare = if host.matches(':').count() <= 1 || host.starts_with('[') { host.rsplit_once(':').map_or(&**host, |x| x.0).trim_matches(['[', ']']) } else { host };
    if own.contains(&bare) || own.contains(&&**host) { BY_ADDRESS.into() } else { host.clone() }
}

fn shadows(app: &App) -> Map<String, Value> {
    let mut v = app.db.setting(SHADOW).and_then(|v| v.as_object().cloned()).unwrap_or_default();
    let now = crate::db::now();
    v.retain(|_, x| x["until"].as_f64().is_none_or(|u| u == 0.0 || u > now));
    v
}

/// The site a stored shadow block is for; empty: all.
fn shadow_host(x: &Value) -> &str {
    x["host"].as_str().unwrap_or("")
}

/// (country, site or nothing) → the rule there
type Rules = IndexMap<(String, String), Value>;

fn rules(app: &App) -> Result<Rules, String> {
    let mut list = crate::rules::load(&app.db).map_err(|e| e.to_string())?;
    list.retain(|r| r.kind == "cc");
    let hits = crate::rules::Matcher::new(&list).hits(&app.log.window(60));
    let text = |v: &Value| v.as_str().unwrap_or("").to_string();
    Ok(crate::rules::listing(&list, &hits, false)
        .into_iter()
        .map(|r| ((text(&r["value"]), text(&r["host"])), json!({"action": r["action"], "id": r["id"], "expires": r["expires"], "note": r["note"], "hits": r["hits_60m"], "created": r["created"]})))
        .collect())
}

fn state_of(rule: &Value) -> &'static str {
    if rule["action"] == "deny" { "deny" } else { "chal" }
}

#[derive(Default)]
struct Traffic {
    n: u64,
    ips: HashSet<Sym>,
    blocked: u64,
    chal: u64,
    bot: u64,
    fake: u64,
    empty: u64,
    threat: u64,
    e4: u64,
    real: u64,
    post: u64,
    hosts: Count<Sym>,
    trend: [u64; SLOTS],
    pass: u64,
    pass_ips: HashSet<Sym>,
}

impl Traffic {
    /// Risk from 0 to 100: what is blocked, crawlers and forgeries, threat lists, errors, requests for each address;
    /// genuine visitors take away from it.
    fn score(&self) -> i64 {
        let n = self.n.max(1) as f64;
        let of = |x: u64| x as f64 / n;
        let per = (self.n as f64 / self.ips.len().max(1) as f64 / 200.0).min(1.0);
        let v = 35.0 * of(self.blocked) + 25.0 * of(self.bot + 2 * self.fake + self.empty).min(1.0) + 20.0 * of(self.threat) + 10.0 * of(self.e4) + 10.0 * per - 25.0 * of(self.real);
        (v.round_ties_even() as i64).clamp(0, 100)
    }
}

fn traffic(app: &App, m: i64, host: &str) -> (IndexMap<Sym, Traffic>, usize) {
    let (evs, now, own) = (app.log.window(m), crate::db::now(), app.log.own_ips());
    let slot = m as f64 * 60.0 / SLOTS as f64;
    let mut out: IndexMap<Sym, Traffic> = IndexMap::new();
    for e in evs.iter().filter(|e| host.is_empty() || &*e.host == host) {
        let t = out.entry(if e.cc.is_empty() { "--".into() } else { e.cc.clone() }).or_default();
        t.n += 1;
        t.ips.insert(e.ip.clone());
        if blocked(&e.act) {
            t.blocked += 1;
        } else if &*e.act == "chal" {
            t.chal += 1;
        } else {
            t.pass += 1;
            t.pass_ips.insert(e.ip.clone());
        }
        t.threat += u64::from(matches!(&*e.act, "abuse" | "feed" | "trap"));
        let fine = passed(e) && e.st < 400;
        match parse(&e.ua).cat {
            "sahte tarayıcı" => t.fake += 1,
            "boş" => t.empty += 1,
            c if is_bot(c) => t.bot += 1,
            c if is_visitor(c) && fine => t.real += 1,
            _ => {}
        }
        t.e4 += u64::from((400..500).contains(&e.st) && &*e.act == "-");
        t.post += u64::from(&*e.method == "POST" && fine);
        bump(&mut t.hosts, site(&own, &e.host));
        let i = ((now - e.ts) / slot).floor();
        if (0.0..SLOTS as f64).contains(&i) {
            t.trend[SLOTS - 1 - i as usize] += 1;
        }
    }
    (out, evs.len())
}

fn pairs(m: &Count<Sym>, n: usize) -> Value {
    most_common(m).into_iter().take(n).map(|(k, n)| json!([&*k, n])).collect()
}

/// The country the one who asks comes from.
fn country_of(app: &App, ip: &str) -> String {
    crate::botcheck::runtime_value(app, "geoip_map", ip).unwrap_or_default()
}

fn board(app: &App, m: i64, host: &str, mine: &str) -> Result<Value, String> {
    let (by, total) = traffic(app, m, host);
    let (rules, shadow) = (rules(app)?, shadows(app));
    let mut ccs: IndexSet<&str> = by.keys().map(|c| &**c).collect();
    ccs.extend(rules.keys().filter(|k| k.1 == host).map(|k| k.0.as_str()));
    ccs.extend(shadow.iter().filter(|(_, x)| shadow_host(x) == host).map(|(c, _)| c.as_str()));
    let none = Traffic::default();
    let mut items = Vec::new();
    for cc in ccs.into_iter().filter(|c| !matches!(*c, "" | "-" | "--")) {
        let rule = rules.get(&(cc.to_string(), host.to_string()));
        let everywhere = rules.get(&(cc.to_string(), String::new()));
        let watched = shadow.get(cc).filter(|x| shadow_host(x) == host && rule.is_none());
        let state = match (rule, everywhere) {
            (Some(r), _) => state_of(r).to_string(),
            (None, Some(r)) => format!("inherit-{}", state_of(r)),
            _ if watched.is_some() => "shadow".into(),
            _ => "open".into(),
        };
        let mut sites: Vec<&str> = if host.is_empty() { rules.keys().filter(|k| k.0 == cc && !k.1.is_empty()).map(|k| k.1.as_str()).collect() } else { Vec::new() };
        sites.sort_unstable();
        let t = by.get(cc).unwrap_or(&none);
        let per = if t.n == 0 { json!(0) } else { json!(decimals(t.n as f64 / t.ips.len().max(1) as f64, 1)) };
        items.push((
            t.n,
            json!({
                "cc": cc, "locked": cc == LOCKED || cc == mine, "rule": rule, "shadow": watched.filter(|_| state == "shadow"), "state": state, "host_rules": sites,
                "n": t.n, "ips": t.ips.len(), "blocked": t.blocked, "chal": t.chal, "bot": t.bot, "fake": t.fake, "empty": t.empty, "threat": t.threat, "e4": t.e4, "real": t.real, "post": t.post,
                "rpi": per, "sites": t.hosts.len(), "top_hosts": pairs(&t.hosts, 3), "trend": t.trend, "score": if t.n == 0 { 0 } else { t.score() },
                "pass_n": t.pass, "pass_real": t.real, "pass_ips": t.pass_ips.len(),
            }),
        ));
    }
    items.sort_by_key(|x| std::cmp::Reverse(x.0));
    let locked: std::collections::BTreeSet<&str> = [LOCKED, mine].into_iter().filter(|c| !c.is_empty()).collect();
    let groups: Map<String, Value> = GROUPS.iter().map(|(k, v)| (k.to_string(), v.split(' ').collect::<Vec<_>>().into())).collect();
    Ok(json!({
        "m": m, "host": Some(host).filter(|h| !h.is_empty()), "total": total, "mine": mine, "locked": locked, "groups": groups, "items": items.into_iter().map(|x| x.1).collect::<Vec<_>>(),
    }))
}

struct Change<'a> {
    /// open, chal, deny or shadow
    state: &'a str,
    host: Option<String>,
    duration: String,
    note: String,
}

fn set_one(app: &App, user: &str, cc: &str, w: &Change) -> Result<(), String> {
    let writer = &app.writer;
    let host = w.host.as_deref().unwrap_or("");
    let done = |d: crate::enforce::Done| if d.body["ok"] == true { Ok(()) } else { Err(d.body["err"].as_str().unwrap_or("").to_string()) };
    let want = match w.state {
        "deny" => Some("deny"),
        "chal" => Some("challenge"),
        _ => None,
    };
    let mut there = false;
    for r in crate::rules::load(&app.db).map_err(|e| e.to_string())? {
        if r.kind != "cc" || r.value != cc || r.host.as_deref().unwrap_or("") != host {
            continue;
        }
        if want == Some(r.action.as_str()) {
            there = true;
        } else {
            done(writer.remove(&app.db, r.id, user, user))?;
        }
    }
    let mut shadow = app.db.setting(SHADOW).and_then(|v| v.as_object().cloned()).unwrap_or_default();
    if w.state == "shadow" {
        let now = crate::db::now();
        let until = now
            + match w.duration.as_str() {
                "10m" => 600.0,
                "15m" => 900.0,
                "1h" => 3600.0,
                "7d" => 7.0 * 86400.0,
                _ => 86400.0,
            };
        shadow.insert(cc.into(), json!({"since": now, "until": until, "host": w.host, "note": w.note}));
        app.db.set_setting(SHADOW, &Value::Object(shadow)).map_err(|e| e.to_string())?;
        record(&app.db, user, "cc-shadow", &json!({"cc": cc, "host": w.host, "until": until}), None);
        return Ok(());
    }
    if shadow.get(cc).is_some_and(|x| shadow_host(x) == host) {
        shadow.shift_remove(cc);
        app.db.set_setting(SHADOW, &Value::Object(shadow)).map_err(|e| e.to_string())?;
    }
    match want.filter(|_| !there) {
        None => Ok(()),
        Some(action) => done(writer.add(
            &app.db,
            &Wanted { kind: "cc".into(), value: cc.into(), action: action.into(), host: w.host.clone(), duration: w.duration.clone(), note: w.note.clone(), actor: user.into(), ..Default::default() },
        )),
    }
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

fn wanted_countries(j: &Value) -> IndexSet<String> {
    j["ccs"].as_array().into_iter().flatten().map(|c| text(c).to_uppercase()).filter(|c| !c.is_empty()).collect()
}

fn wanted_host(j: &Value) -> Option<String> {
    Some(text(&j["host"]).trim().to_lowercase()).filter(|h| !h.is_empty())
}

fn set(app: &App, user: &str, mine: &str, j: &Value) -> (u16, Value) {
    let refuse = |err: &str| (400, json!({"ok": false, "err": err}));
    let state = text(&j["state"]);
    if !matches!(state.as_str(), "open" | "chal" | "deny" | "shadow") {
        return refuse("durum: open, chal, deny, shadow");
    }
    let duration = Some(text(&j["duration"])).filter(|d| !d.is_empty()).unwrap_or_else(|| "perm".into());
    let w = Change { state: &state, host: wanted_host(j), duration, note: text(&j["note"]).chars().take(200).collect() };
    if w.host.is_some() && state == "chal" {
        return refuse("site kapsamlı challenge desteklenmiyor (yalnız ban)");
    }
    let (mut done, mut errs) = (Vec::new(), Vec::new());
    for cc in wanted_countries(j).into_iter().take(250) {
        if (cc == LOCKED || cc == mine) && matches!(state.as_str(), "deny" | "chal") && !switched(&j["force"]) {
            errs.push(format!("{cc} kilitli"));
            continue;
        }
        match set_one(app, user, &cc, &w) {
            Ok(()) => done.push(cc),
            Err(e) => errs.push(format!("{cc}: {e}")),
        }
    }
    (200, json!({"ok": errs.is_empty(), "done": done, "errors": errs}))
}

/// The requests of the last hour that got through and would not if these countries were blocked.
fn simulate(app: &App, j: &Value) -> Value {
    let (ccs, host, own) = (wanted_countries(j), wanted_host(j), app.log.own_ips());
    let (mut n, mut real, mut posts) = (0u64, 0u64, 0u64);
    let (mut ips, mut hosts) = (HashSet::new(), Count::new());
    for e in app.log.window(60).iter().filter(|e| passed(e) && ccs.contains(&*e.cc) && host.as_deref().is_none_or(|h| *h == *e.host)) {
        n += 1;
        ips.insert(e.ip.clone());
        bump(&mut hosts, site(&own, &e.host));
        real += u64::from(e.st < 400 && is_visitor(parse(&e.ua).cat));
        posts += u64::from(e.st < 400 && &*e.method == "POST");
    }
    json!({"n": n, "ips": ips.len(), "real": real, "post": posts, "hosts": pairs(&hosts, 10)})
}

/// One country: its operators, addresses, sites, kinds of visitors.
fn country(app: &App, cc: &str, m: i64, host: &str) -> Value {
    #[derive(Default)]
    struct Operator {
        n: u64,
        blocked: u64,
        bot: u64,
        real: u64,
        ips: HashSet<Sym>,
    }
    let own = app.log.own_ips();
    let mut operators: IndexMap<Sym, Operator> = IndexMap::new();
    let (mut ips, mut hosts, mut acts) = (Count::<Sym>::new(), Count::<Sym>::new(), Count::<Sym>::new());
    let (mut cats, mut classes, mut paths) = (Count::<&str>::new(), Count::<String>::new(), Count::<String>::new());
    for e in app.log.window(m).iter().filter(|e| &*e.cc == cc && (host.is_empty() || &*e.host == host)) {
        let (cat, b) = (parse(&e.ua).cat, blocked(&e.act));
        let a = operators.entry(e.asn.clone()).or_default();
        a.n += 1;
        a.ips.insert(e.ip.clone());
        a.blocked += u64::from(b);
        if is_bot(cat) || matches!(cat, "sahte tarayıcı" | "boş") {
            a.bot += 1;
        } else if is_visitor(cat) && !b && e.st < 400 {
            a.real += 1;
        }
        bump(&mut ips, e.ip.clone());
        bump(&mut hosts, site(&own, &e.host));
        bump(&mut cats, cat);
        bump(&mut classes, format!("{}xx", e.st.to_string().chars().next().unwrap_or('-')));
        bump(&mut paths, e.path.chars().take(80).collect());
        bump(&mut acts, e.act.clone());
    }
    operators.sort_by(|_, a, _, b| b.n.cmp(&a.n));
    let asns: Vec<Value> = operators
        .iter()
        .take(40)
        .map(|(asn, a)| {
            let bad = (a.bot + a.blocked) as f64 / a.n as f64;
            json!({
                "asn": &**asn, "name": app.asn_names.name(asn), "n": a.n, "ips": a.ips.len(), "blocked": a.blocked, "bot": a.bot, "real": a.real,
                "suggest": a.n >= 20 && bad >= 0.7 && a.real as f64 <= a.n as f64 * 0.05,
            })
        })
        .collect();
    let acts: Map<String, Value> = acts.iter().map(|(k, n)| (k.to_string(), (*n).into())).collect();
    json!({
        "cc": cc, "asns": asns, "ips": pairs(&ips, 30), "hosts": pairs(&hosts, 20), "cats": most_common(&cats), "status": classes,
        "paths": most_common(&paths).into_iter().take(20).collect::<Vec<_>>(), "acts": acts,
    })
}

fn matrix(app: &App, m: i64, hosts: usize, ccs: usize) -> Result<Value, String> {
    let own = app.log.own_ips();
    let mut cells: HashMap<(Sym, Sym), (u64, u64)> = HashMap::new();
    let (mut by_host, mut by_cc) = (Count::<Sym>::new(), Count::<Sym>::new());
    for e in app.log.window(m) {
        let h = site(&own, &e.host);
        let c = cells.entry((e.cc.clone(), h.clone())).or_default();
        (c.0, c.1) = (c.0 + 1, c.1 + u64::from(blocked(&e.act)));
        bump(&mut by_host, h);
        bump(&mut by_cc, e.cc.clone());
    }
    let hosts: Vec<(Sym, u64)> = most_common(&by_host).into_iter().filter(|(h, _)| &**h != BY_ADDRESS).take(hosts).collect();
    let ccs: Vec<(Sym, u64)> = most_common(&by_cc).into_iter().take(ccs).filter(|(c, _)| !matches!(&**c, "-" | "--")).collect();
    let mut shown = Map::new();
    for (c, _) in &ccs {
        for (h, _) in &hosts {
            if let Some((n, b)) = cells.get(&(c.clone(), h.clone())) {
                shown.insert(format!("{c}|{h}"), json!([n, b]));
            }
        }
    }
    let names = |l: &[(Sym, u64)]| l.iter().map(|x| Value::from(&*x.0)).collect::<Value>();
    let sums = |l: &[(Sym, u64)]| Value::Object(l.iter().map(|(k, n)| (k.to_string(), (*n).into())).collect());
    let states: Map<String, Value> = rules(app)?.iter().map(|((c, h), r)| (format!("{c}|{h}"), state_of(r).into())).collect();
    Ok(json!({"hosts": names(&hosts), "ccs": names(&ccs), "cells": shown, "rules": states, "cc_tot": sums(&ccs), "host_tot": sums(&hosts)}))
}

// ---------- requests ----------

/// The address of the one who asks, also behind Cloudflare and a proxy.
fn asked_from(req: &Request) -> String {
    let header = |k: &str| req.headers().get(k).and_then(|v| v.to_str().ok()).and_then(|v| v.split(',').next()).map(str::trim).filter(|v| !v.is_empty()).map(str::to_string);
    header("cf-connecting-ip").or_else(|| header("x-forwarded-for")).or_else(|| req.extensions().get::<crate::auth::Peer>().map(|p| p.0.to_string())).unwrap_or_default()
}

async fn api(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    let user = req.extensions().get::<Arc<crate::auth::User>>().cloned();
    if user.as_ref().is_some_and(|u| u.hosts.is_some()) {
        return crate::auth::json(StatusCode::FORBIDDEN, &json!({"ok": false, "err": "Bu işlem için yetkiniz yok"}));
    }
    let what = req.uri().path().trim_start_matches("/api/countries").trim_matches('/').to_string();
    let q = axum::extract::Query::<HashMap<String, String>>::try_from_uri(req.uri()).map(|q| q.0).unwrap_or_default();
    let from = asked_from(&req);
    let changing = req.method() == Method::POST;
    let bytes = axum::body::to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
    let j = serde_json::from_slice::<Value>(&bytes).unwrap_or_default();
    let done = tokio::task::spawn_blocking(move || {
        let int = |k: &str, d: i64| q.get(k).and_then(|v| v.trim().parse::<i64>().ok()).filter(|n| *n != 0).unwrap_or(d);
        let m = int("m", 60).clamp(1, 60);
        let host = q.get("host").map(|h| h.trim().to_lowercase()).unwrap_or_default();
        let read = |r: Result<Value, String>| r.map_or_else(|e| (500, json!({"ok": false, "err": e})), |v| (200, v));
        match (what.as_str(), changing) {
            ("set", true) => set(&app, user.as_ref().map_or("", |u| &u.name), &country_of(&app, &from), &j),
            ("simulate", true) => (200, simulate(&app, &j)),
            ("", _) => read(board(&app, m, &host, &country_of(&app, &from))),
            ("matrix", _) => read(matrix(&app, m, int("hosts", 16).max(0) as usize, int("ccs", 30).max(0) as usize)),
            (cc, _) => (200, country(&app, &cc.to_uppercase(), m, &host)),
        }
    })
    .await;
    let (status, v) = done.unwrap_or_else(|e| (500, json!({"ok": false, "err": e.to_string()})));
    crate::auth::json(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), &v)
}

pub fn routes() -> axum::Router<Arc<App>> {
    axum::Router::new()
        .route("/api/countries", get(api))
        .route("/api/countries/set", post(api))
        .route("/api/countries/simulate", post(api))
        .route("/api/countries/matrix", get(api))
        .route("/api/countries/{cc}", get(api))
}
