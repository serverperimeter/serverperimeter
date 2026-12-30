//! Rules marked for Cloudflare, mirrored into the zones of the sites on this server: denied there, a request does not
//! reach the server at all.
//!
//! Zones are found through the `.env` files of the sites (`CF_API_TOKEN`, `CF_ZONE_ID`). A token stays in memory: it
//! is neither stored nor shown nor logged. Only the custom rules named `hpm-bans` are ours; no other rule of a zone is
//! touched. An entry point this program had to create is removed again once it is empty.

use crate::lock::Mutex;
use crate::{auth, by_rust, App};
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{Response, StatusCode};
use indexmap::{IndexMap, IndexSet};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const API: &str = "https://api.cloudflare.com/client/v4";
const PHASE: &str = "http_request_firewall_custom";
const NAME: &str = "hpm-bans";
/// Cloudflare takes expressions of up to 4096 characters.
const MAX_EXPR: usize = 4000;
const PERIOD: Duration = Duration::from_secs(600);
const ZONES_TTL: Duration = Duration::from_secs(600);
/// The home directories are walked through once a day; the files found are read again in between.
const WALK_EVERY: Duration = Duration::from_secs(86400);
const DEPTH: u32 = 3;

#[derive(Clone)]
struct Zone {
    name: String,
    id: String,
    source: PathBuf,
    token: String,
    err: Option<String>,
}

struct Synced {
    at: f64,
    rules: usize,
    err: Option<String>,
}

#[derive(Default)]
struct Seen {
    files: Option<(Instant, Vec<PathBuf>)>,
    zones: Option<(Instant, Arc<Vec<Zone>>)>,
    status: HashMap<String, Synced>,
}

pub struct Cloudflare {
    http: reqwest::Client,
    api: String,
    seen: Mutex<Seen>,
    looking: tokio::sync::Mutex<()>,
}

/// (status, body); status 0: not reached.
type Answer = (u16, Value);

fn ok(a: &Answer) -> bool {
    a.0 == 200 && a.1["success"] == true
}

fn why(a: &Answer) -> String {
    let list: Vec<String> = a.1["errors"].as_array().into_iter().flatten().filter(|e| e.is_object()).map(|e| format!("{}: {}", e["code"], e["message"].as_str().unwrap_or(""))).collect();
    if list.is_empty() { format!("HTTP {}", a.0) } else { list.join("; ") }
}

fn ours(description: &str) -> bool {
    description.strip_prefix(NAME).is_some_and(|r| r.is_empty() || r.strip_prefix(' ').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())))
}

/// `.env` files up to three levels below each home directory; links are not followed.
fn env_files() -> Vec<PathBuf> {
    fn walk(d: &Path, depth: u32, out: &mut Vec<PathBuf>) {
        let Ok(list) = std::fs::read_dir(d) else { return };
        let mut below = Vec::new();
        for e in list.flatten() {
            let (name, kind) = (e.file_name(), e.file_type());
            if kind.as_ref().is_ok_and(|k| k.is_file()) && name == ".env" {
                out.push(e.path());
            } else if kind.is_ok_and(|k| k.is_dir()) && name != "node_modules" && name != "vendor" {
                below.push(e.path());
            }
        }
        if depth < DEPTH {
            below.sort();
            below.iter().for_each(|p| walk(p, depth + 1, out));
        }
    }
    let mut out = Vec::new();
    let mut homes: Vec<PathBuf> = glob::glob("/home*/").map(|g| g.flatten().collect()).unwrap_or_default();
    homes.sort();
    for h in homes {
        let mut users: Vec<PathBuf> = std::fs::read_dir(h).into_iter().flatten().flatten().filter(|e| e.file_type().is_ok_and(|k| k.is_dir())).map(|e| e.path()).collect();
        users.sort();
        users.iter().for_each(|u| walk(u, 1, &mut out));
    }
    out
}

fn env_values(text: &str) -> HashMap<&str, String> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        let Some((k, v)) = line.strip_prefix("export ").map_or(line, str::trim_start).split_once('=') else { continue };
        let (k, v) = (k.trim(), v.trim());
        if !matches!(k, "CF_API_TOKEN" | "CF_ZONE_ID" | "CF_ZONE_NAME") {
            continue;
        }
        let quoted = v.len() >= 2 && (v.starts_with('"') && v.ends_with('"') || v.starts_with('\'') && v.ends_with('\''));
        let v = if quoted { &v[1..v.len() - 1] } else { v.split(" #").next().unwrap_or("").trim() };
        if !v.is_empty() {
            out.insert(k, v.to_string());
        }
    }
    out
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Term {
    Ip(String),
    Asn(String),
    Country(String),
    SiteCountry(String, String),
    /// site (empty: all) and a part of the user agent in lower case
    Agent(String, String),
}

fn terms(app: &App, zone: &str) -> Vec<Term> {
    let mut out = IndexSet::new();
    for r in crate::rules::load(&app.db).unwrap_or_default().into_iter().filter(|r| r.push_cf && r.action == "deny") {
        match (r.kind.as_str(), r.host) {
            ("ip" | "net", _) => out.insert(Term::Ip(r.value)),
            ("asn", _) => out.insert(Term::Asn(r.value.trim_start_matches("AS").to_string())),
            ("cc", None) => out.insert(Term::Country(r.value)),
            ("cc", Some(h)) => {
                let h = h.split(':').next().unwrap_or("").to_string();
                (h == zone || h.ends_with(&format!(".{zone}"))) && out.insert(Term::SiteCountry(h, r.value))
            }
            _ => false,
        };
    }
    out.extend(crate::useragents::cf_ua_terms(app, zone).into_iter().map(|(h, s)| Term::Agent(h, s)));
    out.into_iter().collect()
}

fn render(terms: &[Term], spared: &str) -> String {
    let (mut ip, mut asn, mut cc, mut rest) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for t in terms {
        match t {
            Term::Ip(v) => ip.push(v.as_str()),
            Term::Asn(v) => asn.push(v.as_str()),
            Term::Country(v) => cc.push(format!("\"{v}\"")),
            Term::SiteCountry(h, c) => rest.push(format!("http.host eq \"{h}\" and ip.src.country eq \"{c}\"")),
            Term::Agent(h, s) => rest.push(format!("{}lower(http.user_agent) contains \"{s}\"", if h.is_empty() { String::new() } else { format!("http.host eq \"{h}\" and ") })),
        }
    }
    let mut parts = Vec::new();
    for (name, list) in [("ip.src", ip.join(" ")), ("ip.src.asnum", asn.join(" ")), ("ip.src.country", cc.join(" "))] {
        if !list.is_empty() {
            parts.push(format!("({name} in {{{list}}})"));
        }
    }
    parts.extend(rest.into_iter().map(|p| format!("({p})")));
    format!("({}) and not (ip.src in {{{spared}}})", parts.join(" or "))
}

/// As few expressions as the length allows.
fn expressions(terms: &[Term], spared: &str) -> Vec<String> {
    let (mut out, mut from) = (Vec::new(), 0);
    for i in 0..terms.len() {
        if i > from && render(&terms[from..=i], spared).len() > MAX_EXPR {
            out.push(render(&terms[from..i], spared));
            from = i;
        }
    }
    if from < terms.len() {
        out.push(render(&terms[from..], spared));
    }
    out
}

impl Cloudflare {
    pub fn new() -> Cloudflare {
        Cloudflare {
            http: reqwest::Client::builder().user_agent("ServerPerimeter/1.0").timeout(Duration::from_secs(20)).build().unwrap_or_default(),
            api: std::env::var("SP_CLOUDFLARE_API").unwrap_or_else(|_| API.into()),
            seen: Mutex::default(),
            looking: tokio::sync::Mutex::new(()),
        }
    }

    fn seen(&self) -> crate::lock::MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn ask(&self, method: reqwest::Method, path: &str, token: &str, body: Option<&Value>) -> Answer {
        let mut r = self.http.request(method, format!("{}{path}", self.api)).bearer_auth(token).header("Content-Type", "application/json");
        if let Some(b) = body {
            r = r.body(b.to_string());
        }
        match r.send().await {
            Ok(r) => {
                let status = r.status().as_u16();
                (status, r.bytes().await.ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(json!({})))
            }
            Err(e) => (0, json!({"errors": [{"code": 0, "message": e.without_url().to_string()}]})),
        }
    }

    async fn entry(&self, z: &str, token: &str) -> Answer {
        self.ask(reqwest::Method::GET, &format!("/zones/{z}/rulesets/phases/{PHASE}/entrypoint"), token, None).await
    }

    async fn zones(&self, force: bool) -> Arc<Vec<Zone>> {
        let _one = self.looking.lock().await;
        if let Some((_, z)) = self.seen().zones.as_ref().filter(|z| !force && z.0.elapsed() < ZONES_TTL) {
            return z.clone();
        }
        let files = self.seen().files.as_ref().filter(|f| !force && f.0.elapsed() < WALK_EVERY).map(|f| f.1.clone());
        let files = match files {
            Some(f) => f,
            None => {
                let f = tokio::task::spawn_blocking(env_files).await.unwrap_or_default();
                self.seen().files = Some((Instant::now(), f.clone()));
                f
            }
        };
        let mut found: IndexMap<String, Zone> = IndexMap::new();
        for source in files {
            let Ok(raw) = tokio::fs::read(&source).await else { continue };
            let text = String::from_utf8_lossy(&raw[..raw.len().min(262_144)]).into_owned();
            let mut env = env_values(&text);
            let (Some(token), Some(id)) = (env.remove("CF_API_TOKEN"), env.remove("CF_ZONE_ID")) else { continue };
            // the zone goes into the address of the request
            if !id.bytes().all(|b| b.is_ascii_alphanumeric()) || found.get(&id).is_some_and(|z| z.err.is_none()) {
                continue;
            }
            let mut name = env.remove("CF_ZONE_NAME").unwrap_or_default();
            let a = self.ask(reqwest::Method::GET, &format!("/zones/{id}"), &token, None).await;
            let err = if ok(&a) {
                if name.is_empty() {
                    name = a.1["result"]["name"].as_str().unwrap_or("").to_string();
                }
                let b = self.entry(&id, &token).await;
                (!ok(&b) && b.0 != 404).then(|| format!("özel kural kümesi okunamadı: {}", why(&b)))
            } else {
                Some(why(&a))
            };
            found.insert(id.clone(), Zone { name, id, source, token, err });
        }
        let z = Arc::new(found.into_values().collect::<Vec<_>>());
        self.seen().zones = Some((Instant::now(), z.clone()));
        z
    }

    /// Makes our rules of a zone those of `exprs` → how many there are.
    async fn write(&self, app: &App, z: &Zone, exprs: &[String]) -> Result<usize, String> {
        use reqwest::Method;
        let base = format!("/zones/{}/rulesets", z.id);
        let a = self.entry(&z.id, &z.token).await;
        let mut set = match a.0 {
            404 => None,
            _ if ok(&a) => Some(a.1["result"].clone()),
            _ => return Err(format!("kural kümesi okunamadı: {}", why(&a))),
        };
        let id = |v: &Value| v["id"].as_str().unwrap_or("").to_string();
        let (mut have, mut extra): (IndexMap<String, Value>, Vec<Value>) = Default::default();
        for r in set.iter().flat_map(|s| s["rules"].as_array().into_iter().flatten()) {
            let d = r["description"].as_str().unwrap_or("");
            if ours(d) {
                if have.contains_key(d) {
                    extra.push(r.clone());
                } else {
                    have.insert(d.to_string(), r.clone());
                }
            }
        }
        for (i, e) in exprs.iter().enumerate() {
            let d = if i == 0 { NAME.to_string() } else { format!("{NAME} {}", i + 1) };
            let body = json!({"action": "block", "expression": e, "description": d, "enabled": true});
            let a = match (have.shift_remove(&d), &set) {
                (None, None) => {
                    let a = self.ask(Method::PUT, &format!("{base}/phases/{PHASE}/entrypoint"), &z.token, Some(&json!({"rules": [body]}))).await;
                    if ok(&a) {
                        mark(app, &z.id, Some(&id(&a.1["result"])));
                    }
                    a
                }
                (None, Some(s)) => self.ask(Method::POST, &format!("{base}/{}/rules", id(s)), &z.token, Some(&body)).await,
                (Some(r), Some(s)) if r["expression"] != e.as_str() || r["action"] != "block" || r["enabled"] == false => {
                    self.ask(Method::PATCH, &format!("{base}/{}/rules/{}", id(s), id(&r)), &z.token, Some(&body)).await
                }
                _ => continue,
            };
            if !ok(&a) {
                return Err(format!("{d} yazılamadı: {}", why(&a)));
            }
            set = Some(a.1["result"].clone());
        }
        extra.extend(have.into_values());
        if let Some(s) = &set {
            let set_id = id(s);
            for r in &extra {
                let a = self.ask(Method::DELETE, &format!("{base}/{set_id}/rules/{}", id(r)), &z.token, None).await;
                if !ok(&a) {
                    return Err(format!("{} silinemedi: {}", r["description"].as_str().unwrap_or(""), why(&a)));
                }
            }
            if exprs.is_empty() && marked(app, &z.id).as_deref() == Some(&set_id) {
                self.drop_own(app, z, &set_id).await;
            }
        }
        Ok(exprs.len())
    }

    /// The entry point made here goes when it is empty; when others put rules into it, it is no longer ours.
    async fn drop_own(&self, app: &App, z: &Zone, set: &str) {
        let a = self.entry(&z.id, &z.token).await;
        if a.0 != 404 && !ok(&a) {
            return; // tried again next time
        }
        if a.0 == 200 && a.1["result"]["id"] == set && a.1["result"]["rules"].as_array().is_none_or(Vec::is_empty) {
            let d = self.ask(reqwest::Method::DELETE, &format!("/zones/{}/rulesets/{set}", z.id), &z.token, None).await;
            if d.0 != 200 && d.0 != 204 {
                eprintln!("serverperimeter: Cloudflare {}: the empty rule set could not be removed (HTTP {})", z.name, d.0);
                return;
            }
        }
        mark(app, &z.id, None);
    }

    async fn sync(&self, app: &Arc<App>) {
        for z in self.zones(false).await.iter().filter(|z| z.err.is_none()) {
            let (a, name) = (app.clone(), z.name.clone());
            let Ok(exprs) = tokio::task::spawn_blocking(move || {
                let nets = crate::rules::protected_nets(a.cfg.get("server_ip"), a.cfg.get("cloudflare_ips"), &crate::rules::local_addrs());
                let spared: Vec<String> = nets.iter().filter(|n| crate::abuseipdb::is_global(n.first)).map(crate::netset::Net::key).collect();
                expressions(&terms(&a, &name), &spared.join(" "))
            })
            .await
            else {
                continue;
            };
            let r = self.write(app, z, &exprs).await;
            if let Err(e) = &r {
                eprintln!("serverperimeter: Cloudflare {}: {e}", z.name);
            }
            self.seen().status.insert(z.id.clone(), Synced { at: crate::db::now(), rules: *r.as_ref().unwrap_or(&0), err: r.err() });
        }
    }
}

fn marks(app: &App) -> Map<String, Value> {
    app.db.setting("cf_created_rulesets").and_then(|v| v.as_object().cloned()).unwrap_or_default()
}

fn marked(app: &App, zone: &str) -> Option<String> {
    marks(app).get(zone)?.as_str().map(str::to_string)
}

fn mark(app: &App, zone: &str, set: Option<&str>) {
    let mut m = marks(app);
    match set {
        Some(s) => m.insert(zone.into(), s.into()),
        None => m.shift_remove(zone),
    };
    let _ = app.db.set_setting("cf_created_rulesets", &Value::Object(m));
}

/// `GET /api/cf/zones`: the zones and how the last copy went.
pub async fn api(State(app): State<Arc<App>>, Query(q): Query<HashMap<String, String>>) -> Response<Body> {
    let force = q.get("refresh").is_some_and(|v| crate::enforce::switched(&v.as_str().into()));
    let zones = app.cloudflare.zones(force).await;
    let seen = app.cloudflare.seen();
    let out: Vec<Value> = zones
        .iter()
        .map(|z| {
            let mut v = json!({"zone": z.name, "zone_id": z.id, "source_env": z.source.to_string_lossy(), "ok": z.err.is_none()});
            if let Some(e) = &z.err {
                v["err"] = e.as_str().into();
            }
            if let Some(s) = seen.status.get(&z.id) {
                (v["synced"], v["rules"], v["sync_ok"]) = (s.at.into(), s.rules.into(), s.err.is_none().into());
                if let Some(e) = &s.err {
                    v["sync_err"] = e.as_str().into();
                }
            }
            v
        })
        .collect();
    by_rust(auth::json(StatusCode::OK, &out.into()))
}

pub fn start(app: &Arc<App>) {
    let app = app.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let w = &app.writer;
        let mut seen = None;
        let mut last = Instant::now();
        loop {
            let v = w.cloudflare_version();
            if seen != Some(v) || last.elapsed() >= PERIOD {
                if seen.is_some() {
                    tokio::time::sleep(Duration::from_secs(2)).await; // several changes in a row go over together
                }
                (seen, last) = (Some(w.cloudflare_version()), Instant::now());
                app.cloudflare.sync(&app).await;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expressions_as_cloudflare_reads_them() {
        let t = [Term::Ip("198.51.100.0/24".into()), Term::Asn("64500".into()), Term::Country("ZZ".into()), Term::SiteCountry("a.com".into(), "CN".into()), Term::Agent(String::new(), "bad".into())];
        assert_eq!(
            render(&t, "1.2.3.4"),
            "((ip.src in {198.51.100.0/24}) or (ip.src.asnum in {64500}) or (ip.src.country in {\"ZZ\"}) or (http.host eq \"a.com\" and ip.src.country eq \"CN\") or (lower(http.user_agent) contains \"bad\")) and not (ip.src in {1.2.3.4})"
        );
        let many: Vec<Term> = (0..600).map(|i| Term::Ip(format!("198.51.{}.{}", i / 250, i % 250))).collect();
        let e = expressions(&many, "1.2.3.4");
        assert!(e.len() > 1 && e.iter().all(|x| x.len() <= MAX_EXPR));
        assert!(expressions(&[], "").is_empty());
    }

    #[test]
    fn names_and_env_files() {
        assert!(ours("hpm-bans") && ours("hpm-bans 12") && !ours("hpm-bans x") && !ours("my hpm-bans") && !ours("hpm-bans "));
        let e = env_values("A=1\nexport CF_API_TOKEN=\"t k\"\nCF_ZONE_ID=abc # note\nCF_ZONE_NAME=\n");
        assert_eq!((e["CF_API_TOKEN"].as_str(), e["CF_ZONE_ID"].as_str(), e.get("CF_ZONE_NAME")), ("t k", "abc", None));
    }
}
