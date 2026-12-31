//! ServerPerimeter panel: watches the requests HAProxy logs, keeps its rules and shows both.

mod abuseipdb;
mod anomaly;
mod assets;
mod audit;
mod auth;
mod backup;
mod bot_info;
mod bot_reports;
mod bot_track;
mod botcheck;
mod botpolicy;
mod bots;
mod cache;
mod cert;
mod certsync;
#[cfg(target_os = "freebsd")]
mod bsd;
mod cfgfile;
mod challenge;
mod charts;
mod cloudflare;
mod collector;
mod config;
mod countries;
mod db;
mod denied;
mod dns;
mod enforce;
mod fetch;
mod geoip;
mod front;
mod front_plan;
mod haproxy;
mod history;
mod i18n;
mod ipdays;
mod ipextra;
mod iplookup;
mod ipprofile;
mod known;
mod live;
mod livecount;
mod liveq;
mod livescan;
mod lock;
mod logrecv;
mod logsetup;
mod message;
mod minutes;
mod mode;
mod netkind;
mod netset;
mod ops;
mod order;
mod paid;
#[cfg(feature = "pro")]
#[path = "../../pro/rs/mod.rs"]
mod pro;
#[cfg(not(feature = "pro"))]
#[path = "open.rs"]
mod pro;
mod ratelimit;
mod robots;
mod rules;
mod schema;
mod scope;
mod server;
mod setup;
mod signs;
mod sites;
mod snippet;
mod telegram;
mod traffic;
mod ua_catalog;
mod ua_reports;
mod ua_rules;
mod ua_table;
mod urlguard;
mod useragents;
mod users;
mod util;
mod watchdog;
mod webstack;
mod whitelist;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, Response};
use axum::routing::get;
use axum::{Json, Router};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

pub struct App {
    pub cfg: config::Config,
    pub db: db::Db,
    pub auth: auth::Auth,
    pub i18n: i18n::Catalogs,
    pub log: Arc<collector::Collector>,
    pub asn_names: charts::AsnNames,
    pub bots: bots::Bots,
    pub live: live::Live,
    pub tables: livescan::Tables,
    pub sites: sites::Sites,
    pub netkind: netkind::NetKind,
    /// The paid modules, or what stands in for them.
    pub pro: pro::Modules,
    pub abuseipdb: abuseipdb::Client,
    pub denied: denied::Denied,
    /// Answers that are worked out once for all who ask.
    pub answers: cache::Answers,
    protected: crate::lock::Mutex<(f64, Arc<netset::NetSet>)>,
    pub botcheck: botcheck::Checker,
    pub botpolicy: botpolicy::BotPolicy,
    pub extra: ipextra::Extra,
    pub profiles: ipprofile::Profiles,
    pub days: ipdays::Days,
    pub backups: backup::Backups,
    pub cloudflare: cloudflare::Cloudflare,
    pub ops: ops::Ops,
    pub ua: useragents::State,
    /// The one writer of the rules, their maps and haproxy.cfg.
    pub writer: enforce::Writer,
    pub haproxy_cfg: cfgfile::ConfigFile,
    workers: crate::lock::Mutex<sites::WorkerScan>,
    server: Arc<server::Sources>,
    pages: minijinja::Environment<'static>,
}

impl App {
    /// The networks never acted against; read again after a minute.
    pub fn protected(&self) -> Arc<netset::NetSet> {
        let now = db::now();
        let mut p = self.protected.lock().unwrap_or_else(|e| e.into_inner());
        if now - p.0 > 60.0 {
            *p = (now, Arc::new(protected_set(self)));
        }
        p.1.clone()
    }

    /// A page from `templates/`. A page that cannot be rendered is a broken installation; the reason goes to the log.
    pub fn render(&self, name: &str, ctx: minijinja::Value) -> String {
        match self.pages.get_template(name).and_then(|t| t.render(ctx)) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("serverperimeter: page {name}: {e:#}");
                String::from("page not available\n")
            }
        }
    }
}


fn by_rust(mut r: Response<Body>) -> Response<Body> {
    r.headers_mut().insert(HeaderName::from_static("x-gw-by"), HeaderValue::from_static("rust"));
    r
}

async fn statics(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    by_rust(assets::serve(&app.cfg.base, req.uri().path(), req.headers()).await)
}

async fn status(State(app): State<Arc<App>>) -> Response<Body> {
    use axum::response::IntoResponse;
    by_rust(
        Json(serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "requests_in_memory": app.log.len(),
        }))
        .into_response(),
    )
}

/// An address nothing answers.
fn nothing_here() -> Response<Body> {
    by_rust(auth::json(axum::http::StatusCode::NOT_FOUND, &serde_json::json!({"ok": false, "err": "not found"})))
}

async fn rest() -> Response<Body> {
    nothing_here()
}

/// A user limited to some sites, in the few places `scope::gate` hands one on as it is.
fn limited(req: &Request) -> bool {
    req.extensions().get::<Arc<auth::User>>().is_some_and(|u| u.hosts.is_some())
}

#[derive(serde::Deserialize)]
struct SeriesQuery {
    m: Option<String>,
    step: Option<String>,
}

/// The window the interface asks for: 1, 5, 15, 30 or 60 minutes; anything else is 5.
fn minutes(m: Option<&str>) -> i64 {
    minutes_or(m, 5)
}

fn minutes_or(m: Option<&str>, default: i64) -> i64 {
    m.and_then(|m| m.parse().ok()).filter(|m| [1, 5, 15, 30, 60].contains(m)).unwrap_or(default)
}

const SERIES: [&str; 9] = ["total", "s2", "s3", "s4", "s403", "s5", "ban", "chal", "rl"];

/// Requests per time step: all, by status class, blocked, asked to verify, rate limited.
fn timeseries(log: &collector::Collector, m: i64, step: Option<i64>, now: i64) -> serde_json::Value {
    let step = step.filter(|s| [5, 10, 60].contains(s)).unwrap_or(if m == 5 { 5 } else if m <= 30 { 10 } else { 60 });
    let start = ((now - m * 60).div_euclid(step) + 1) * step;
    let n = ((now - start) / step + 1) as usize;
    let mut buckets = vec![[0u64; 9]; n];
    for (s, c) in log.second_counts(start) {
        if let Some(b) = buckets.get_mut(((s - start) / step) as usize) {
            b.iter_mut().zip(c).for_each(|(x, y)| *x += u64::from(y));
        }
    }
    let points: Vec<serde_json::Value> = buckets
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let mut p = serde_json::Map::new();
            p.insert("t".into(), (start + i as i64 * step).into());
            SERIES.iter().zip(b).for_each(|(k, v)| {
                p.insert((*k).into(), (*v).into());
            });
            p.into()
        })
        .collect();
    serde_json::json!({"step": step, "points": points})
}

async fn api_timeseries(State(app): State<Arc<App>>, axum::extract::Query(q): axum::extract::Query<SeriesQuery>) -> Response<Body> {
    let step = q.step.as_deref().and_then(|s| s.parse().ok());
    auth::json(axum::http::StatusCode::OK, &timeseries(&app.log, minutes(q.m.as_deref()), step, db::now() as i64))
}

#[derive(serde::Deserialize)]
struct ChartQuery {
    m: Option<String>,
    host: Option<String>,
}

/// One chart over the request window. The aggregation runs off the async threads: an hour of a busy server is a few
/// hundred thousand requests.
async fn chart(app: Arc<App>, q: ChartQuery, f: fn(&App, &[Arc<collector::Event>], &str) -> serde_json::Value) -> Response<Body> {
    let m = minutes(q.m.as_deref());
    let host = q.host.unwrap_or_default().trim().to_lowercase();
    let worker = app.clone();
    match tokio::task::spawn_blocking(move || f(&worker, &worker.log.window(m), &host)).await {
        Ok(v) => auth::json(axum::http::StatusCode::OK, &v),
        Err(e) => auth::json(axum::http::StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": e.to_string()})),
    }
}

type Q = axum::extract::Query<ChartQuery>;

async fn api_geo(State(app): State<Arc<App>>, axum::extract::Query(q): Q) -> Response<Body> {
    chart(app, q, |_, evs, _| charts::geo(evs)).await
}

async fn api_sankey(State(app): State<Arc<App>>, axum::extract::Query(q): Q) -> Response<Body> {
    chart(app, q, |app, evs, _| charts::sankey(evs, &app.asn_names)).await
}

async fn api_treemap(State(app): State<Arc<App>>, axum::extract::Query(q): Q) -> Response<Body> {
    chart(app, q, |_, evs, _| charts::treemap(evs)).await
}

async fn api_sunburst(State(app): State<Arc<App>>, axum::extract::Query(q): Q) -> Response<Body> {
    chart(app, q, |_, evs, _| charts::sunburst(evs)).await
}

async fn api_latency(State(app): State<Arc<App>>, axum::extract::Query(q): Q) -> Response<Body> {
    chart(app, q, |_, evs, host| charts::latency(evs, host)).await
}

/// Rules that acted in the last hour: newest rule first among equal hit counts, at most thirty.
fn busiest_rules(app: &App) -> Vec<serde_json::Value> {
    let list = rules::load(&app.db).unwrap_or_else(|e| {
        eprintln!("serverperimeter: rules not read: {e}");
        Vec::new()
    });
    let hits = rules::Matcher::new(&list).hits(&app.log.window(60));
    let mut rows: Vec<(u64, &rules::Rule)> = list.iter().rev().filter(|r| r.action != "allow").filter_map(|r| Some((hits.get(&r.id)?.0, r))).collect();
    rows.sort_by_key(|(n, _)| std::cmp::Reverse(*n));
    rows.into_iter().take(30).map(|(n, r)| serde_json::json!({"id": r.id, "kind": r.kind, "value": r.value, "action": r.action, "hits": n})).collect()
}

async fn api_blocked(State(app): State<Arc<App>>, axum::extract::Query(q): Q) -> Response<Body> {
    let m = minutes_or(q.m.as_deref(), 60);
    let step = match m {
        1 | 5 => 10,
        15 => 30,
        _ => 60,
    };
    let worker = app.clone();
    let out = tokio::task::spawn_blocking(move || charts::blocked(&worker.log.window(m), m, step, db::now(), &worker.asn_names, busiest_rules(&worker))).await;
    match out {
        Ok(v) => auth::json(axum::http::StatusCode::OK, &v),
        Err(e) => auth::json(axum::http::StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": e.to_string()})),
    }
}

/// The overview of these requests, with the crawlers, names and rules looked up.
fn stats_of(app: &App, list: &[rules::Rule], evs: &[Arc<collector::Event>], m: i64, now: f64) -> serde_json::Value {
    let ruled: Vec<&str> = list
        .iter()
        .filter(|r| matches!(r.kind.as_str(), "ip" | "net") && matches!(r.action.as_str(), "deny" | "challenge") && netset::Net::parse(&r.value).is_some())
        .map(|r| r.value.as_str())
        .collect();
    let protected: Vec<String> = rules::protected_nets(app.cfg.get("server_ip"), app.cfg.get("cloudflare_ips"), &rules::local_addrs()).iter().map(netset::Net::key).collect();
    let cx = charts::StatsContext {
        names: &app.asn_names,
        ruled: &netset::NetSet::new(ruled.iter().copied()),
        ruled_count: ruled.len(),
        protected: &netset::NetSet::new(protected.iter().map(String::as_str)),
        server_ip: app.cfg.get("server_ip"),
        protected_asns: &app.cfg.list("protected_asns"),
        crawlers: &|pairs| app.bots.status_many(&app.db, pairs.iter().copied()).iter().map(bots::Status::json).collect(),
    };
    charts::stats(evs, m, now, &cx)
}

async fn api_stats(State(app): State<Arc<App>>, axum::extract::Query(q): Q) -> Response<Body> {
    let m = minutes(q.m.as_deref());
    let worker = app.clone();
    let out = tokio::task::spawn_blocking(move || {
        let list = rules::load(&worker.db).map_err(|e| e.to_string())?;
        Ok::<_, String>(stats_of(&worker, &list, &worker.log.window(m), m, db::now()))
    })
    .await;
    match out {
        Ok(Ok(v)) => auth::json(axum::http::StatusCode::OK, &v),
        Ok(Err(e)) => auth::json(axum::http::StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": e})),
        Err(e) => auth::json(axum::http::StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": e.to_string()})),
    }
}

#[derive(serde::Deserialize)]
struct BansQuery {
    all: Option<String>,
}

async fn api_bans(State(app): State<Arc<App>>, axum::extract::Query(q): axum::extract::Query<BansQuery>, req: Request) -> Response<Body> {
    use axum::http::StatusCode;
    if let Some(r) = ops::barred(&req) {
        return r;
    }
    let with_allow = q.all.is_some_and(|v| matches!(v.trim().to_lowercase().as_str(), "1" | "true" | "yes" | "on" | "evet"));
    let worker = app.clone();
    let out = tokio::task::spawn_blocking(move || {
        let list = rules::load(&worker.db).map_err(|e| e.to_string())?;
        let hits = rules::Matcher::new(&list).hits(&worker.log.window(60));
        Ok::<_, String>(serde_json::Value::Array(rules::listing(&list, &hits, with_allow)))
    })
    .await;
    match out {
        Ok(Ok(v)) => auth::json(StatusCode::OK, &v),
        Ok(Err(e)) => auth::json(StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": e})),
        Err(e) => auth::json(StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": e.to_string()})),
    }
}

fn protected_set(app: &App) -> netset::NetSet {
    let keys: Vec<String> = rules::protected_nets(app.cfg.get("server_ip"), app.cfg.get("cloudflare_ips"), &rules::local_addrs()).iter().map(netset::Net::key).collect();
    netset::NetSet::new(keys.iter().map(String::as_str))
}

/// The mode switch in the top bar: normal, let everyone through, or let only the listed addresses through.
async fn api_mode(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    if let Some(r) = ops::barred(&req) {
        return r;
    }
    auth::json(axum::http::StatusCode::OK, &mode::state(&app.db, &app.log.own_ips()))
}

/// The decision order with what each layer acted on in the last hour.
async fn api_order(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    use axum::http::StatusCode;
    if let Some(r) = ops::barred(&req) {
        return r;
    }
    let worker = app.clone();
    match tokio::task::spawn_blocking(move || order_public(&worker)).await {
        Ok(Ok(v)) => auth::json(StatusCode::OK, &v),
        Ok(Err(e)) => auth::json(StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": e})),
        Err(e) => auth::json(StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": e.to_string()})),
    }
}

fn order_public(app: &App) -> Result<serde_json::Value, String> {
    let list = rules::load(&app.db).map_err(|e| e.to_string())?;
    let dir = std::path::Path::new(app.cfg.get("map_dir"));
    let keys = |name: &str| -> Vec<String> { std::fs::read_to_string(dir.join(format!("{name}.map"))).unwrap_or_default().lines().filter_map(|l| l.split_whitespace().next().map(str::to_string)).collect() };
    let (bots, rdns) = (keys("bot_allow"), keys("rdns_allow"));
    let allowed = order::Allowed {
        listed: netset::NetSet::new(list.iter().filter(|r| r.action == "allow" && matches!(r.kind.as_str(), "ip" | "net")).map(|r| r.value.as_str())),
        protected: protected_set(app),
        bots: netset::NetSet::new(bots.iter().map(String::as_str)),
        rdns: netset::NetSet::new(rdns.iter().map(String::as_str)),
    };
    Ok(order::public(&app.db, &app.log.window(60), &allowed, &mode::current(&app.db)))
}

/// Rewrites haproxy.cfg with `change` and loads it. `Ok(false)`: nothing to change. `rolled_back`: how the message
/// starts when the reload failed and the previous file came back.
fn cfg_change(app: &App, change: impl Fn(&str) -> Result<String, String>, rolled_back: &str) -> Result<bool, String> {
    for _ in 0..4 {
        let old = cfgfile::read(app.cfg.get("haproxy_cfg")).map_err(|e| format!("haproxy.cfg okunamadı: {e}"))?;
        let new = change(&old)?;
        if new == old {
            return Ok(false);
        }
        match app.haproxy_cfg.replace(&cfgfile::digest(&old), &new) {
            cfgfile::Outcome::Changed => return Ok(true),
            cfgfile::Outcome::Unchanged => return Ok(false),
            cfgfile::Outcome::Stale => continue,
            cfgfile::Outcome::Refused(why) => return Err(format!("haproxy -c başarısız: {why}")),
            cfgfile::Outcome::RolledBack(why) => return Err(format!("{rolled_back}{why}")),
            cfgfile::Outcome::Io(why) => return Err(why),
        }
    }
    Err("haproxy.cfg art arda değişti; yeniden deneyin".into())
}

/// Writes the decision block of haproxy.cfg for the stored order and loads it.
fn order_apply(app: &App) -> Result<bool, String> {
    let (order, off) = order::state(&app.db);
    cfg_change(app, |old| Ok(order::render_cfg(old, &order, &off, app.cfg.get("map_dir"))), "reload başarısız, eski config geri yüklendi: ")
}

fn visitor(headers: &axum::http::HeaderMap, peer: SocketAddr) -> String {
    let forwarded = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|v| v.split(',').next()).map(str::trim).filter(|v| !v.is_empty());
    forwarded.map_or_else(|| peer.ip().to_string(), str::to_string)
}

fn no_store(status: axum::http::StatusCode, v: &serde_json::Value, cookie: Option<String>) -> Response<Body> {
    let mut r = Response::builder().status(status).header("content-type", "application/json").header("cache-control", "no-store");
    if let Some(c) = cookie {
        r = r.header("set-cookie", c);
    }
    r.body(Body::from(v.to_string())).expect("response")
}

async fn chal_nonce(State(app): State<Arc<App>>, axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<SocketAddr>, headers: axum::http::HeaderMap) -> Response<Body> {
    let (n, d) = challenge::issue_nonce(&app.db, &visitor(&headers, peer), db::now());
    no_store(axum::http::StatusCode::OK, &serde_json::json!({"d": d, "n": n}), None)
}

async fn chal_verify(State(app): State<Arc<App>>, axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<SocketAddr>, headers: axum::http::HeaderMap, body: axum::body::Bytes) -> Response<Body> {
    use axum::http::StatusCode;
    use serde_json::json;
    if body.len() > 4096 {
        return no_store(StatusCode::PAYLOAD_TOO_LARGE, &json!({"ok": false}), None);
    }
    // a JSON object, or the fields of a form
    let fields: std::collections::HashMap<String, String> = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(serde_json::Value::Object(o)) => o.into_iter().map(|(k, v)| (k, v.as_str().map_or_else(|| v.to_string(), str::to_string))).collect(),
        _ => String::from_utf8_lossy(&body).split('&').filter_map(|p| p.split_once('=')).map(|(k, v)| (k.to_string(), v.replace('+', " "))).collect(),
    };
    let ip = visitor(&headers, peer);
    let secure = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).is_some_and(|v| v.eq_ignore_ascii_case("https"));
    let get = |k: &str| fields.get(k).cloned().unwrap_or_default();
    let (n, c) = (get("n"), get("c"));
    let out = tokio::task::spawn_blocking(move || {
        let w = &app.writer;
        challenge::check(&app.db, &ip, &n, &c, db::now()).map_err(str::to_string)?;
        challenge::issue_token(&app.db, &w.maps, &ip, db::now()).map_err(|e| e.to_string())
    })
    .await;
    match out {
        Ok(Ok((token, ttl))) => {
            let cookie = format!("{}={token}; Max-Age={ttl}; Path=/; HttpOnly; SameSite=Lax{}", challenge::COOKIE, if secure { "; Secure" } else { "" });
            no_store(StatusCode::OK, &json!({"ok": true}), Some(cookie))
        }
        Ok(Err(e)) => no_store(StatusCode::BAD_REQUEST, &json!({"ok": false, "err": e}), None),
        Err(e) => no_store(StatusCode::INTERNAL_SERVER_ERROR, &json!({"ok": false, "err": e.to_string()}), None),
    }
}

/// How long a solved verification lasts and how hard it is.
async fn api_challenge(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    if let Some(r) = ops::barred(&req) {
        return r;
    }
    auth::json(axum::http::StatusCode::OK, &challenge::settings_json(&app.db))
}

async fn api_challenge_set(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    use axum::http::StatusCode;
    use serde_json::{json, Value};
    if let Some(r) = ops::barred(&req) {
        return r;
    }
    let user = req.extensions().get::<Arc<auth::User>>().map(|u| u.name.clone()).unwrap_or_default();
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 1 << 20).await else {
        return auth::json(StatusCode::BAD_REQUEST, &json!({"ok": false, "err": "istek okunamadı"}));
    };
    let j = serde_json::from_slice::<Value>(&bytes).ok().filter(Value::is_object).unwrap_or_else(|| json!({}));
    let mut now = challenge::settings_json(&app.db);
    let Ok(new) = challenge::wanted(&app.db, &j) else {
        now["ok"] = false.into();
        now["err"] = "ttl_hours 1–720 saat, difficulty 8–26 bit olmalı".into();
        return auth::json(StatusCode::BAD_REQUEST, &now);
    };
    let stored = app.db.setting("challenge");
    if stored.as_ref() != Some(&new) {
        if let Err(e) = app.db.set_setting("challenge", &new) {
            now["ok"] = false.into();
            now["err"] = e.to_string().into();
            return auth::json(StatusCode::BAD_REQUEST, &now);
        }
        let old = stored.unwrap_or(Value::Null);
        enforce::record(&app.db, &user, "setting", &json!({"key": "challenge", "old": old, "new": new}), Some(&json!({"op": "setting", "key": "challenge", "value": old})));
    }
    let mut v = challenge::settings_json(&app.db);
    v["ok"] = true.into();
    auth::json(StatusCode::OK, &v)
}

/// Sites and paths with far more requests than usual.
async fn api_anomalies(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    if let Some(r) = ops::barred(&req) {
        return r;
    }
    let q = axum::extract::Query::<std::collections::HashMap<String, String>>::try_from_uri(req.uri()).map(|q| q.0).unwrap_or_default();
    let factor = q.get("factor").and_then(|f| f.trim().parse::<f64>().ok()).filter(|f| f.is_finite());
    match tokio::task::spawn_blocking(move || anomaly::current(&app, factor)).await {
        Ok(v) => auth::json(axum::http::StatusCode::OK, &v),
        Err(e) => auth::json(axum::http::StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": e.to_string()})),
    }
}

/// A request about an address, taken apart.
struct IpAsked {
    user: String,
    /// decoded
    path: String,
    q: std::collections::HashMap<String, String>,
    /// the JSON of a POST
    body: Option<serde_json::Value>,
}

/// `ours`: is the path (its parts after `/api/`) answered for a POST, for a GET?
async fn ip_asked(req: Request, ours: fn(bool, &[&str]) -> bool) -> Result<IpAsked, Response<Body>> {
    use axum::http::{Method, StatusCode};
    let post = req.method() == Method::POST;
    let path = percent_decoded(req.uri().path()).unwrap_or_default();
    let parts: Vec<&str> = path.split('/').skip(2).collect();
    if limited(&req) {
        return Err(auth::json(StatusCode::FORBIDDEN, &serde_json::json!({"ok": false, "err": "Bu işlem için yetkiniz yok"})));
    }
    if !(post || matches!(*req.method(), Method::GET | Method::HEAD)) || !ours(post, &parts) {
        let known = ours(true, &parts) || ours(false, &parts);
        return Err(auth::json(if known { StatusCode::METHOD_NOT_ALLOWED } else { StatusCode::NOT_FOUND }, &serde_json::json!({"ok": false, "err": "not found"})));
    }
    let user = req.extensions().get::<Arc<auth::User>>().map(|u| u.name.clone()).unwrap_or_default();
    let q = axum::extract::Query::<std::collections::HashMap<String, String>>::try_from_uri(req.uri()).map(|q| q.0).unwrap_or_default();
    let bytes = axum::body::to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
    let j = serde_json::from_slice::<serde_json::Value>(&bytes).ok().filter(serde_json::Value::is_object).unwrap_or_else(|| serde_json::json!({}));
    Ok(IpAsked { user, path, q, body: post.then_some(j) })
}

/// The profile, notes and look-ups of an address, and what is known of its operator (`ipextra`).
async fn api_ip_extra(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    use axum::http::StatusCode;
    let asked = match ip_asked(req, ipextra::ours).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let parts: Vec<&str> = asked.path.split('/').skip(2).collect();
    let (status, v) = ipextra::answer(&app, &asked.user, &parts, &asked.q, asked.body.as_ref()).await;
    auth::json(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), &v)
}

/// Limits for one kind of URL.
async fn api_urlguard(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    use axum::http::{Method, StatusCode};
    if !matches!(*req.method(), Method::GET | Method::POST) {
        return nothing_here();
    }
    let what = req.uri().path().trim_start_matches("/api/urlguard").trim_matches('/').to_string();
    let user = req.extensions().get::<Arc<auth::User>>().map(|u| u.name.clone()).unwrap_or_default();
    let q = axum::extract::Query::<std::collections::HashMap<String, String>>::try_from_uri(req.uri()).map(|q| q.0).unwrap_or_default();
    let post = req.method() == Method::POST;
    let bytes = axum::body::to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
    let j = post.then(|| serde_json::from_slice::<serde_json::Value>(&bytes).ok().filter(serde_json::Value::is_object).unwrap_or_else(|| serde_json::json!({})));
    match tokio::task::spawn_blocking(move || urlguard::answer(&app, &user, &what, &q, j.as_ref())).await {
        Ok(Some((status, v))) => auth::json(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), &v),
        Ok(None) => auth::json(StatusCode::NOT_FOUND, &serde_json::json!({"ok": false, "err": "not found"})),
        Err(e) => auth::json(StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": e.to_string()})),
    }
}

/// `%xx` of a request path turned back into text; `None` when that is not UTF-8.
fn percent_decoded(path: &str) -> Option<String> {
    let (b, mut out, mut i) = (path.as_bytes(), Vec::with_capacity(path.len()), 0);
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
        match (b[i], b.get(i + 1).copied().and_then(hex), b.get(i + 2).copied().and_then(hex)) {
            (b'%', Some(h), Some(l)) => {
                out.push(h << 4 | l);
                i += 3;
            }
            (c, ..) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// The setup screen's calls: administrators only; the work reads files and asks sockets, so it runs off the
/// request threads. `job` gets the user name and the JSON body (an empty object for a GET).
async fn setup_call(app: Arc<App>, req: Request, admin_only: bool, job: fn(&App, &str, &serde_json::Value) -> (u16, serde_json::Value)) -> Response<Body> {
    use axum::http::StatusCode;
    use serde_json::{json, Value};
    let user = req.extensions().get::<Arc<auth::User>>().cloned();
    if admin_only && user.as_ref().is_none_or(|u| u.role != "admin") {
        return auth::json(StatusCode::FORBIDDEN, &json!({"ok": false, "err": "Bu işlem için yetkiniz yok."}));
    }
    let name = user.map(|u| u.name.clone()).unwrap_or_default();
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 1 << 20).await else {
        return auth::json(StatusCode::BAD_REQUEST, &json!({"ok": false, "err": "istek okunamadı"}));
    };
    let j = serde_json::from_slice::<Value>(&bytes).ok().filter(Value::is_object).unwrap_or_else(|| json!({}));
    match tokio::task::spawn_blocking(move || job(&app, &name, &j)).await {
        Ok((status, v)) => auth::json(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), &v),
        Err(e) => auth::json(StatusCode::INTERNAL_SERVER_ERROR, &json!({"ok": false, "err": e.to_string()})),
    }
}

async fn api_setup(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    setup_call(app, req, true, |app, _, _| setup::state(app)).await
}

async fn api_setup_finish(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    setup_call(app, req, true, setup::finish).await
}

async fn api_paths(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    setup_call(app, req, true, |app, _, _| setup::paths(app)).await
}

async fn api_paths_set(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    setup_call(app, req, true, setup::paths_set).await
}

async fn api_paths_check(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    setup_call(app, req, true, |app, _, j| setup::paths_check(app, j)).await
}

async fn api_plugins(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    setup_call(app, req, false, |app, _, _| (200, setup::plugins_get(app))).await
}

async fn api_plugins_set(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    setup_call(app, req, false, setup::plugins_set).await
}

/// Load, CPU, memory, disks and the services beside the web server.
async fn api_server(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    if let Some(r) = ops::barred(&req) {
        return r;
    }
    match tokio::task::spawn_blocking(move || ops::server(&app)).await {
        Ok(v) => auth::json(axum::http::StatusCode::OK, &v),
        Err(e) => auth::json(axum::http::StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": e.to_string()})),
    }
}

fn rl_exempt_map(app: &App) -> String {
    std::path::Path::new(app.cfg.get("map_dir")).join("rl_exempt.map").to_string_lossy().into_owned()
}

/// The rate limit as stored, and whether haproxy.cfg says the same.
async fn api_ratelimit(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    if let Some(r) = ops::barred(&req) {
        return r;
    }
    let limit = ratelimit::Limit::stored(&app.db);
    let mut v = limit.json();
    v["applied"] = cfgfile::read(app.cfg.get("haproxy_cfg")).is_ok_and(|t| limit.render(&t, &rl_exempt_map(&app)).is_ok_and(|n| n == t)).into();
    auth::json(axum::http::StatusCode::OK, &v)
}

/// Changing the rate limit (administrators only; the gate has checked): written to haproxy.cfg first, stored only
/// when HAProxy took it.
async fn api_ratelimit_set(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    use axum::http::StatusCode;
    use serde_json::{json, Value};
    if let Some(r) = ops::barred(&req) {
        return r;
    }
    let user = req.extensions().get::<Arc<auth::User>>().map(|u| u.name.clone()).unwrap_or_default();
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 1 << 20).await else {
        return auth::json(StatusCode::BAD_REQUEST, &json!({"ok": false, "err": "istek okunamadı"}));
    };
    let j = serde_json::from_slice::<Value>(&bytes).ok().filter(Value::is_object).unwrap_or_else(|| json!({}));
    let out = tokio::task::spawn_blocking(move || {
        let stored = app.db.setting("ratelimit");
        let now = ratelimit::Limit::from(stored.as_ref());
        let refused = |err: String| {
            let mut v = now.json();
            v["ok"] = false.into();
            v["err"] = err.into();
            (StatusCode::BAD_REQUEST, v)
        };
        let new = match now.changed_by(&j) {
            Ok(n) => n,
            Err(e) => return refused(e),
        };
        let map = rl_exempt_map(&app);
        if !std::path::Path::new(&map).exists() {
            // the block names this map; HAProxy does not start without the file
            let _ = std::fs::write(&map, "");
        }
        // the same values again still repair a configuration that has drifted
        if let Err(e) = cfg_change(&app, |old| new.render(old, &map), "HAProxy reload başarısız, önceki yapılandırma geri yüklendi: ") {
            return refused(e);
        }
        if new != now || stored.is_none() {
            if let Err(e) = app.db.set_setting("ratelimit", &new.json()) {
                return refused(e.to_string());
            }
            let old = stored.clone().unwrap_or(Value::Null);
            enforce::record(&app.db, &user, "setting", &json!({"key": "ratelimit", "old": old, "new": new.json()}), Some(&json!({"op": "setting", "key": "ratelimit", "value": old})));
        }
        let mut v = new.json();
        v["ok"] = true.into();
        v["applied"] = cfgfile::read(app.cfg.get("haproxy_cfg")).is_ok_and(|t| new.render(&t, &map).is_ok_and(|n| n == t)).into();
        (StatusCode::OK, v)
    })
    .await;
    match out {
        Ok((status, v)) => auth::json(status, &v),
        Err(e) => auth::json(StatusCode::INTERNAL_SERVER_ERROR, &json!({"ok": false, "err": e.to_string()})),
    }
}

/// Saving a new decision order, or going back to the default one (administrators only; the gate has checked).
/// `simulate` only tells what it would change.
async fn api_order_set(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    use axum::http::StatusCode;
    use serde_json::{json, Value};
    if let Some(r) = ops::barred(&req) {
        return r;
    }
    let user = req.extensions().get::<Arc<auth::User>>().map(|u| u.name.clone()).unwrap_or_default();
    let reset = req.uri().path().ends_with("/reset");
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 1 << 20).await else {
        return auth::json(StatusCode::BAD_REQUEST, &json!({"ok": false, "err": "istek okunamadı"}));
    };
    let j = serde_json::from_slice::<Value>(&bytes).ok().filter(Value::is_object).unwrap_or_else(|| json!({}));
    let out = tokio::task::spawn_blocking(move || {
        let (was_order, was_off) = order::state(&app.db);
        let new = if reset {
            order::default_setting()
        } else {
            match order::wanted(&j) {
                Ok(v) => v,
                Err(e) => return (StatusCode::BAD_REQUEST, json!({"ok": false, "err": e})),
            }
        };
        if !reset && setup::truthy(&j["simulate"]) {
            return (StatusCode::OK, order::simulate(&app, &new));
        }
        if let Err(e) = app.db.set_setting("decision_order", &new) {
            return (StatusCode::INTERNAL_SERVER_ERROR, json!({"ok": false, "err": e.to_string()}));
        }
        let applied = order_apply(&app);
        if let (Err(e), false) = (&applied, reset) {
            // a save that HAProxy did not take leaves the stored order as it was
            let _ = app.db.set_setting("decision_order", &json!({"order": was_order, "off": was_off}));
            return (StatusCode::INTERNAL_SERVER_ERROR, json!({"ok": false, "err": e}));
        }
        let mut body = order_public(&app).unwrap_or_else(|_| json!({}));
        match applied {
            Ok(changed) => {
                let (order, off) = order::state(&app.db);
                enforce::record(&app.db, &user, "karar-sırası", &json!({"order": order, "off": off}), None);
                body["ok"] = true.into();
                body["changed"] = changed.into();
            }
            Err(e) => {
                body["ok"] = false.into();
                body["err"] = e.into();
            }
        }
        (StatusCode::OK, body)
    })
    .await;
    match out {
        Ok((status, v)) => auth::json(status, &v),
        Err(e) => auth::json(StatusCode::INTERNAL_SERVER_ERROR, &json!({"ok": false, "err": e.to_string()})),
    }
}

/// Changing the mode or its list of addresses (administrators only; the gate has checked).
async fn api_mode_set(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    use axum::http::StatusCode;
    if let Some(r) = ops::barred(&req) {
        return r;
    }
    let user = req.extensions().get::<Arc<auth::User>>().map(|u| u.name.clone()).unwrap_or_default();
    let forwarded = req.headers().get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|v| v.split(',').next()).map(|v| v.trim().to_string());
    let caller = forwarded.or_else(|| req.extensions().get::<auth::Peer>().map(|p| p.0.to_string())).unwrap_or_default();
    let Ok(body) = axum::body::to_bytes(req.into_body(), 1 << 20).await else {
        return auth::json(StatusCode::BAD_REQUEST, &serde_json::json!({"ok": false, "err": "istek okunamadı"}));
    };
    let j = serde_json::from_slice::<serde_json::Value>(&body).ok().filter(serde_json::Value::is_object).unwrap_or_else(|| serde_json::json!({}));
    let out = tokio::task::spawn_blocking(move || {
        let w = &app.writer;
        let own = app.log.own_ips();
        let prev = mode::current(&app.db);
        let (new, allow) = match mode::wanted(&j, &prev, mode::allow_list(&app.db), &own, &caller) {
            Ok(v) => v,
            Err(e) => return (StatusCode::BAD_REQUEST, serde_json::json!({"ok": false, "err": e})),
        };
        let saved = app.db.set_setting("mode_allow", &serde_json::json!(allow));
        if saved.is_err() || !mode::apply(&w.maps, &own, &new, &allow) {
            return (StatusCode::INTERNAL_SERVER_ERROR, serde_json::json!({"ok": false, "err": "HAProxy haritası güncellenemedi"}));
        }
        let _ = app.db.set_setting("mode", &serde_json::json!(new));
        if new != prev {
            let _ = app.db.set_setting("mode_since", &serde_json::json!(db::now()));
        }
        enforce::record(&app.db, &user, "mode", &serde_json::json!({"mode": new, "prev": prev, "allow": allow}), (new != prev).then(|| serde_json::json!({"mode": prev})).as_ref());
        eprintln!("serverperimeter: MODE {prev} -> {new} by {user} (let through: {allow:?})");
        app.pro.changed(&app, "mode");
        let mut state = mode::state(&app.db, &own);
        state["ok"] = true.into();
        (StatusCode::OK, state)
    })
    .await;
    match out {
        Ok((status, v)) => auth::json(status, &v),
        Err(e) => auth::json(StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": e.to_string()})),
    }
}

async fn api_health(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    if let Some(r) = ops::barred(&req) {
        return r;
    }
    match tokio::task::spawn_blocking(move || ops::health(&app)).await {
        Ok(rows) => auth::json(axum::http::StatusCode::OK, &serde_json::Value::Array(rows)),
        Err(e) => auth::json(axum::http::StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": e.to_string()})),
    }
}

/// Adding and removing rules from the interface or a script.
async fn rule_write(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    use axum::http::StatusCode;
    if let Some(r) = ops::barred(&req) {
        return r;
    }
    let user = req.extensions().get::<Arc<auth::User>>().map(|u| u.name.clone()).unwrap_or_default();
    let path = req.uri().path().to_string();
    let Ok(body) = axum::body::to_bytes(req.into_body(), 4 << 20).await else {
        return auth::json(StatusCode::BAD_REQUEST, &serde_json::json!({"ok": false, "err": "istek okunamadı"}));
    };
    let j = serde_json::from_slice::<serde_json::Value>(&body).ok().filter(serde_json::Value::is_object).unwrap_or_else(|| serde_json::json!({}));
    let out = tokio::task::spawn_blocking(move || {
        let w = &app.writer;
        Some(match path.as_str() {
            "/api/ban" => w.ban_request(&app.db, &j, &user),
            "/api/unban" => w.unban_request(&app.db, &j, &user),
            _ => w.unban_many_request(&app.db, &j, &user),
        })
    })
    .await;
    match out {
        Ok(Some(done)) => auth::json(if done.body["ok"] == true { StatusCode::OK } else { StatusCode::BAD_REQUEST }, &done.body),
        _ => auth::json(StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": "rule writer failed"})),
    }
}

/// What the rules need every half minute: the end of some, the last hit of others, and now and then a look at the maps.
fn look_after_rules(app: &Arc<App>) {
    let app = app.clone();
    tokio::spawn(async move {
        let mut round = 0u64;
        loop {
            let (app, n) = (app.clone(), round);
            let _ = tokio::task::spawn_blocking(move || {
                let w = &app.writer;
                app.answers.forget_old();
                challenge::cleanup(&app.db, &w.maps, db::now());
                if n % 10 == 0 {
                    challenge::reconcile(&app.db, &w.maps);
                }
                if n > 0 {
                    // the first pass after a start covers the hour of log read back, later ones the time since
                    w.note_hits(&app.db, &app.log.window(if n == 1 { 60 } else { 2 }));
                    w.expire(&app.db, db::now());
                }
                if n % 10 == 0 && !(w.reconcile(&app.db) & mode::apply(&w.maps, &app.log.own_ips(), &mode::current(&app.db), &mode::allow_list(&app.db))) {
                    eprintln!("serverperimeter: the running maps could not be brought in line; the files are written");
                }
            })
            .await;
            round += 1;
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        }
    });
}

fn allow_sources(app: &App) -> Result<whitelist::Sources, String> {
    let list = rules::load(&app.db).map_err(|e| e.to_string())?;
    let hits = rules::Matcher::new(&list).hits(&app.log.window(60));
    let own: Vec<std::net::IpAddr> = app.log.own_ips().iter().filter_map(|a| a.parse().ok()).collect();
    Ok(whitelist::Sources::build(&rules::listing(&list, &hits, true), std::path::Path::new(app.cfg.get("map_dir")), app.cfg.get("cloudflare_ips"), &own))
}

#[derive(serde::Deserialize)]
struct AllowQuery {
    m: Option<String>,
    q: Option<String>,
    ip: Option<String>,
}

async fn api_whitelist(State(app): State<Arc<App>>, axum::extract::Query(q): axum::extract::Query<AllowQuery>, req: Request) -> Response<Body> {
    use axum::http::StatusCode;
    if let Some(r) = ops::barred(&req) {
        return r;
    }
    let m = q.m.as_deref().and_then(|m| m.parse::<i64>().ok()).filter(|m| *m != 0).unwrap_or(60).clamp(1, 60);
    let text = q.q.unwrap_or_default().trim().to_lowercase();
    let worker = app.clone();
    match tokio::task::spawn_blocking(move || Ok::<_, String>(allow_sources(&worker)?.listing(&worker.log.window(m), m, &text))).await {
        Ok(Ok(v)) => auth::json(StatusCode::OK, &v),
        Ok(Err(e)) => auth::json(StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": e})),
        Err(e) => auth::json(StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": e.to_string()})),
    }
}

async fn api_whitelist_check(State(app): State<Arc<App>>, axum::extract::Query(q): axum::extract::Query<AllowQuery>, req: Request) -> Response<Body> {
    use axum::http::StatusCode;
    if let Some(r) = ops::barred(&req) {
        return r;
    }
    let text = q.ip.unwrap_or_default().trim().to_string();
    let Ok(ip) = text.parse::<std::net::IpAddr>() else { return auth::json(StatusCode::BAD_REQUEST, &serde_json::json!({"err": "geçersiz IP"})) };
    let worker = app.clone();
    match tokio::task::spawn_blocking(move || Ok::<_, String>(allow_sources(&worker)?.check(ip, &text, protected_set(&worker).contains(ip)))).await {
        Ok(Ok(v)) => auth::json(StatusCode::OK, &v),
        Ok(Err(e)) => auth::json(StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": e})),
        Err(e) => auth::json(StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": e.to_string()})),
    }
}

/// JSON answers of this program in the language of the request: an error message gets its code in every language,
/// other prose is translated outside the source language.
async fn localized(State(app): State<Arc<App>>, req: Request, next: axum::middleware::Next) -> Response<Body> {
    use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
    let lang = app.i18n.request_lang(req.headers());
    let skip = req.uri().path() == "/mcp";
    let resp = next.run(req).await;
    let ours = resp.headers().get("x-gw-by").is_some_and(|v| v == "rust");
    let json = resp.headers().get(CONTENT_TYPE).is_some_and(|v| v == "application/json");
    if skip || !ours || !json {
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    let Ok(raw) = axum::body::to_bytes(body, usize::MAX).await else { return Response::from_parts(parts, Body::empty()) };
    let has_err = raw.len() <= 8192 && raw.windows(5).any(|w| w == b"\"err\"");
    if !has_err && (lang == i18n::SOURCE || raw.len() > i18n::LOCALIZE_MAX) {
        return Response::from_parts(parts, Body::from(raw));
    }
    let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&raw) else { return Response::from_parts(parts, Body::from(raw)) };
    app.i18n.finish(&mut v, &lang, raw.len());
    parts.headers.remove(CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(v.to_string()))
}

async fn api_audit(State(app): State<Arc<App>>, axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>, req: Request) -> Response<Body> {
    use axum::http::StatusCode;
    let Some(user) = req.extensions().get::<Arc<auth::User>>().cloned() else { return auth::error(&app, req.headers(), StatusCode::UNAUTHORIZED, false, "Oturum gerekli.") };
    match tokio::task::spawn_blocking(move || audit::page(&app.db, &q, &user)).await {
        Ok(Ok(v)) => auth::json(StatusCode::OK, &v),
        Ok(Err(audit::Failure(e))) => auth::json(StatusCode::BAD_REQUEST, &serde_json::json!({"ok": false, "err": e})),
        Err(e) => auth::json(StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"ok": false, "err": e.to_string()})),
    }
}

#[derive(serde::Deserialize)]
struct FeedQuery {
    ip: Option<String>,
}

async fn ws_feed(State(app): State<Arc<App>>, axum::extract::Query(q): axum::extract::Query<FeedQuery>, req: Request) -> Response<Body> {
    use axum::extract::FromRequestParts;
    use axum::response::IntoResponse;
    let (mut parts, _) = req.into_parts();
    match axum::extract::ws::WebSocketUpgrade::from_request_parts(&mut parts, &()).await {
        Ok(up) => by_rust(up.on_upgrade(move |ws| live::serve(app, ws, q.ip.filter(|ip| !ip.is_empty())))),
        Err(e) => e.into_response(),
    }
}

async fn api_self(State(app): State<Arc<App>>, axum::extract::Query(q): Q) -> Response<Body> {
    let m = minutes_or(q.m.as_deref(), 60);
    auth::json(axum::http::StatusCode::OK, &charts::own(&app.log.own_window(m), m, db::now(), &app.log.own_ips()))
}

/// The certificate file is renewed by others (the control panel, or our own self-signed one); a changed file is
/// picked up without a restart.
fn follow_certificate(path: PathBuf, tls: axum_server::tls_rustls::RustlsConfig) {
    let stamp = |p: &std::path::Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    tokio::spawn(async move {
        let mut seen = stamp(&path);
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            let now = stamp(&path);
            if now.is_none() || now == seen {
                continue;
            }
            match tokio::fs::read(&path).await {
                Ok(pem) => match tls.reload_from_pem(pem.clone(), pem).await {
                    Ok(()) => {
                        seen = now;
                        eprintln!("serverperimeter: certificate reloaded: {}", path.display());
                    }
                    Err(e) => eprintln!("serverperimeter: new certificate not usable, keeping the old one: {e}"),
                },
                Err(e) => eprintln!("serverperimeter: {}: {e}", path.display()),
            }
        }
    });
}

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("serverperimeter: {msg}");
    std::process::exit(1)
}

fn pages(base: &std::path::Path) -> minijinja::Environment<'static> {
    let mut env = minijinja::Environment::new();
    let dir = base.join("templates");
    for e in std::fs::read_dir(&dir).unwrap_or_else(|e| die(format!("{}: {e}", dir.display()))).flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let text = std::fs::read_to_string(e.path()).unwrap_or_else(|e| die(format!("{name}: {e}")));
        env.add_template_owned(name.clone(), text).unwrap_or_else(|e| die(format!("{name}: {e:#}")));
    }
    env
}

/// The program directory when nothing names it: where the program itself lies, so that a command from cron finds its
/// files; a build in `target/` runs from the current directory.
fn own_directory() -> PathBuf {
    let own = std::env::current_exe().ok().and_then(|p| Some(p.parent()?.to_path_buf())).filter(|d| d.join("templates").is_dir());
    own.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|e| die(e)))
}

/// Everything the panel answers. Two modules with the same path end the program here, at its start.
fn panel_routes() -> Router<Arc<App>> {
    Router::new()
        .route("/static/{*path}", get(statics))
        .route("/api/rs/status", get(status))
        .route("/api/timeseries", get(api_timeseries))
        .route("/api/geo", get(api_geo))
        .route("/api/sankey", get(api_sankey))
        .route("/api/treemap", get(api_treemap))
        .route("/api/sunburst", get(api_sunburst))
        .route("/api/latency", get(api_latency))
        .route("/api/blocked", get(api_blocked))
        .route("/api/self", get(api_self))
        .route("/api/stats", get(api_stats))
        .route("/ws", get(ws_feed))
        .route("/api/live/seconds", get(livescan::api_seconds))
        .route("/api/live/window", get(livescan::api_window))
        .route("/api/live/table", get(livescan::api_table))
        .route("/api/live/base", get(livescan::api_base))
        .route("/api/live/marks", get(livescan::api_marks).post(livescan::api_marks_set))
        .route("/api/audit", get(api_audit))
        .route("/api/bans", get(api_bans))
        .route("/api/ban", axum::routing::post(rule_write))
        .route("/api/unban", axum::routing::post(rule_write))
        .route("/api/unban/bulk", axum::routing::post(rule_write))
        .route("/api/mode", get(api_mode).post(api_mode_set))
        .route("/api/order", get(api_order).post(api_order_set))
        .route("/api/order/reset", axum::routing::post(api_order_set))
        .route("/api/ratelimit", get(api_ratelimit).post(api_ratelimit_set))
        .route("/api/challenge", get(api_challenge).post(api_challenge_set))
        .route("/api/whitelist", get(api_whitelist))
        .route("/api/whitelist/check", get(api_whitelist_check))
        .route("/api/health", get(api_health))
        .route("/api/server", get(api_server))
        .route("/api/anomalies", get(api_anomalies))
        .route("/api/ip/{ip}/{what}", axum::routing::any(api_ip_extra))
        .route("/api/asn/{asn}/{what}", axum::routing::any(api_ip_extra))
        .route("/api/ipfp", get(api_ip_extra))
        .route("/api/abuse/categories", get(api_ip_extra))
        .merge(backup::routes())
        .route("/api/cf/zones", get(cloudflare::api))
        .route("/api/urlguard", get(api_urlguard))
        .route("/api/urlguard/{*what}", axum::routing::any(api_urlguard))
        .route("/api/setup", get(api_setup))
        .route("/api/setup/finish", axum::routing::post(api_setup_finish))
        .route("/api/paths", get(api_paths).post(api_paths_set))
        .route("/api/paths/check", axum::routing::post(api_paths_check))
        .route("/api/plugins", get(api_plugins).post(api_plugins_set))
        .merge(history::routes())
        .merge(ops::routes())
        .merge(users::routes())
        .merge(botpolicy::routes())
        .merge(useragents::routes())
        .merge(countries::routes())
        .merge(pro::routes())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("detect") {
        std::process::exit(webstack::command(&args[1..]));
    }
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let base = std::env::var_os("SERVERPERIMETER_HOME").map_or_else(own_directory, Into::into);
    let cfg = config::Config::load(base).unwrap_or_else(|e| die(e));
    match args.first().map(String::as_str) {
        None => {}
        Some("config") => std::process::exit(cfg.command(&args[1..])),
        Some("migrate") => std::process::exit(schema::command(&args[1..], cfg.get("db_path"), cfg.get("data_dir"))),
        Some("user" | "key") => std::process::exit(users::command(&cfg, &args)),
        Some("snippet") => std::process::exit(snippet::command(&cfg, &args[1..])),
        Some("logsetup") => std::process::exit(logsetup::command(&cfg, &args[1..])),
        Some("geoip") => std::process::exit(geoip::command(&cfg, &args[1..])),
        Some("licence") => std::process::exit(pro::licence_command(&cfg, &args[1..])),
        Some("certsync") => std::process::exit(certsync::command(&cfg, &args[1..])),
        Some("front") => std::process::exit(front::command(&cfg, &args[1..])),
        Some(other) => {
            eprintln!("serverperimeter: unknown command: {other}\nCommands: config, migrate, user, key, detect, snippet, front, certsync, logsetup, geoip, licence. Without one the panel starts.");
            std::process::exit(2);
        }
    }
    let host: std::net::IpAddr = cfg.get("listen_host").parse().unwrap_or_else(|_| die("listen_host is not an address"));
    let addr = SocketAddr::new(host, cfg.port("listen_port"));
    let tls = if cert::off(&cfg) {
        eprintln!("serverperimeter: no certificate set: the panel answers in PLAIN HTTP (for tests only)");
        None
    } else {
        cert::ensure(&cfg).unwrap_or_else(|e| die(format!("certificate: {e}")));
        let pem = std::fs::read(cfg.cert_path()).unwrap_or_else(|e| die(format!("{}: {e}", cfg.cert_path().display())));
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem(pem.clone(), pem).await.unwrap_or_else(|e| die(format!("certificate: {e}")));
        follow_certificate(cfg.cert_path(), tls.clone());
        Some(tls)
    };
    // the programs started from here (haproxy -c …) must not report to systemd in this one's name
    let notify = std::env::var("NOTIFY_SOCKET").ok();
    std::env::remove_var("NOTIFY_SOCKET");
    let db = schema::open(cfg.get("db_path"), cfg.get("data_dir")).unwrap_or_else(|e| die(e));
    let modules = pro::Modules::open(&cfg).unwrap_or_else(|e| die(e));
    let ua = useragents::State::open(cfg.get("db_path")).unwrap_or_else(|e| die(e));
    let auth = auth::Auth::new(&db).unwrap_or_else(|e| die(e));
    let flushed: i64 = db
        .conn()
        .query_row("SELECT MAX(minute) FROM minute_stats WHERE minute <= ?1", [db::now() as i64], |r| r.get::<_, Option<i64>>(0))
        .ok()
        .flatten()
        .unwrap_or(-1);
    let log = Arc::new(collector::Collector::new(collector::own_addresses(cfg.get("server_ip")), flushed));
    {
        logrecv::start(cfg.get("log_listen"), cfg.get("log_file")).unwrap_or_else(|e| die(format!("log_listen {}: {e}", cfg.get("log_listen"))));
        let (log, path) = (log.clone(), cfg.get("log_file").to_string());
        std::thread::Builder::new().name("gw-log".into()).spawn(move || log.run(path)).unwrap_or_else(|e| die(e));
    }
    let asn_names = charts::AsnNames::new(cfg.get("asn_names"));
    let bots = bots::Bots::new(cfg.base.join("botfeeds.json"));
    let live = live::Live::new(cfg.get("map_dir"));
    let sites = sites::Sites::new(cfg.get("cpanel_domains"));
    let netkind = netkind::NetKind::new(&cfg.base);
    let bot_checker = botcheck::Checker::new(&cfg.base);
    let bot_policy = botpolicy::BotPolicy::new(cfg.get("server_ip"));
    let writer = enforce::Writer::new(haproxy::Maps::new(cfg.get("map_dir").into(), cfg.get("stats_socket").into()), cfg.get("server_ip"), cfg.get("cloudflare_ips"), cfg.list("protected_asns"));
    let haproxy_cfg = cfgfile::ConfigFile::new(cfg.get("haproxy_cfg"), cfg.get("haproxy_cfg_dir"));
    let app = Arc::new(App {
        tables: Default::default(),
        server: server::Sources::new(cfg.get("stats_socket")),
        haproxy_cfg,
        extra: ipextra::Extra::new(),
        profiles: ipprofile::Profiles::new(),
        days: Default::default(),
        backups: Default::default(),
        cloudflare: cloudflare::Cloudflare::new(),
        ops: Default::default(),
        i18n: i18n::Catalogs::load(&cfg.base.join("locales")),
        pages: pages(&cfg.base),
        workers: Default::default(),
        cfg, db, auth, log, asn_names, bots, live, sites, netkind, writer,
        pro: modules,
        abuseipdb: abuseipdb::Client::new(),
        denied: Default::default(),
        answers: Default::default(),
        protected: crate::lock::Mutex::new((0.0, Arc::new(netset::NetSet::new(std::iter::empty())))),
        botcheck: bot_checker,
        botpolicy: bot_policy,
        ua,
    });
    minutes::start(&app).unwrap_or_else(|e| die(e));
    // the writer looks after the tokens of the verification
    challenge::ensure(&app.db).unwrap_or_else(|e| die(e));
    app.writer.make_files();
    if let Err(e) = app.writer.adopt_ban_file(&app.db) {
        die(format!("ban.map not taken over: {e}"));
    }
    look_after_rules(&app);
    abuseipdb::start(&app);
    botcheck::start(&app);
    botpolicy::start(&app);
    ipextra::start(&app);
    ipdays::start(&app);
    urlguard::start(&app);
    backup::start(&app);
    cloudflare::start(&app);
    useragents::start(&app);
    netkind::start(&app);
    ops::start(&app);
    pro::start(&app);
    let at = SocketAddr::from(([127, 0, 0, 1], app.cfg.port("challenge_port")));
    let listener = tokio::net::TcpListener::bind(at).await.unwrap_or_else(|e| die(format!("{at}: {e}")));
    let router = Router::new()
        .route("/__hpm/nonce", get(chal_nonce))
        .route("/__hpm/verify", axum::routing::post(chal_verify))
        .merge(pro::visitor_routes())
        .with_state(app.clone());
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await {
            eprintln!("serverperimeter: verification port: {e}");
        }
    });
    eprintln!("serverperimeter: answering visitor verification on http://{at}");
    tokio::spawn(live::run(app.clone()));
    watchdog::start(&app, notify);
    users::start(&app);
    let router = panel_routes()
        .fallback(rest)
        .layer(axum::middleware::from_fn_with_state(app.clone(), setup::plugin_gate))
        .layer(axum::middleware::from_fn_with_state(app.clone(), paid::gate))
        .layer(axum::middleware::from_fn_with_state(app.clone(), scope::gate))
        .layer(axum::middleware::from_fn_with_state(app.clone(), localized))
        .layer(axum::middleware::from_fn_with_state(app.clone(), auth::gate))
        .with_state(app);
    pro::serve_with(&router);
    let service = router.into_make_service_with_connect_info::<SocketAddr>();
    eprintln!("serverperimeter: listening on {}://{addr}", if tls.is_some() { "https" } else { "http" });
    let served = match tls {
        Some(tls) => axum_server::bind_rustls(addr, tls).serve(service).await,
        None => axum_server::bind(addr).serve(service).await,
    };
    if let Err(e) = served {
        die(e);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn no_path_is_answered_twice() {
        let _ = super::panel_routes();
        let _ = super::pro::visitor_routes();
    }
}
