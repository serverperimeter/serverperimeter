//! Keeping an eye on the server: the alerts that go to Telegram, the texts the bot answers with, and the watch rules
//! (a query of the live log whose hits are sent as they come).
//!
//! Every half minute the traffic, the error rate, single busy addresses, unusual sites and the health of the sites
//! are held against the thresholds; the same alert is sent again after a quarter of an hour at the earliest.

use crate::collector::{Event, Sym};
use crate::message::{telegram_missing, Arg};
use crate::util::{bump, most_common, thousands, whole};
use crate::ipextra::change_setting;
use crate::liveq::{More, Query, BLOCKED};
use crate::lock::Mutex;
use crate::netset::NetSet;
use crate::setup::truthy;
use crate::sites::site_key;
use crate::telegram::{s, say, told, THRESHOLDS};
use crate::App;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{Method, Response, StatusCode};
use axum::routing::{get, post};
use indexmap::IndexMap;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const ALERT_EVERY: Duration = Duration::from_secs(30);
/// Seconds before the same alert is sent again.
const ALERT_QUIET: f64 = 900.0;
const SAMPLE_EVERY: Duration = Duration::from_secs(5);
const SEND_MAX: usize = 16000;
const CHECKPOINT_EVERY: Duration = Duration::from_secs(3600);

pub const WATCH_KEY: &str = "alert_watch";
const WATCH_QUIET: i64 = 300;
const WATCH_QUIET_RANGE: std::ops::RangeInclusive<i64> = 30..=86400;
const WATCH_RULES: usize = 50;
/// A change of the settings made elsewhere is noticed after this long.
const WATCH_RECHECK: Duration = Duration::from_secs(15);
const WATCH_BATCH: usize = 2000;

#[derive(Default)]
pub struct Ops {
    /// the bot's settings changed
    pub bot_wake: tokio::sync::Notify,
    watch_wake: tokio::sync::Notify,
    /// CPU ticks of every thread at the last look
    ticks: Mutex<Option<(Instant, HashMap<u32, u64>)>>,
}

impl Ops {
    /// The alert settings, the watch rules or the token changed: they are read again now.
    pub fn wake(&self) {
        self.bot_wake.notify_one();
        self.watch_wake.notify_one();
    }
}

/// How each site with traffic is doing, worst first.
pub fn health(app: &App) -> Vec<Value> {
    let known = app.sites.known(&app.db);
    let workers = app.workers.lock().unwrap_or_else(|e| e.into_inner()).by_user(crate::db::now());
    crate::sites::health(&app.log.window(5), &known, &workers)
}

/// Load, CPU, memory, disks and the services beside the web server.
pub fn server(app: &App) -> Value {
    let workers: u64 = app.workers.lock().unwrap_or_else(|e| e.into_inner()).by_user(crate::db::now()).values().map(|w| w.n).sum();
    app.server.info(workers)
}

// ---------- texts for the bot ----------

fn clock(ts: f64, form: &str) -> String {
    jiff::Timestamp::from_second(ts as i64).map_or_else(|_| String::new(), |t| t.to_zoned(jiff::tz::TimeZone::system()).strftime(form).to_string())
}

fn number(n: impl TryInto<u64>) -> Arg {
    s(thousands(n.try_into().unwrap_or(0) as f64))
}

fn percentile(sorted: &[i64], p: f64) -> i64 {
    match sorted.len() {
        0 => 0,
        n => sorted[(whole(p / 100.0 * (n - 1) as f64) as usize).min(n - 1)],
    }
}

/// Addresses a rule blocks or asks to verify already.
fn ruled(app: &App) -> NetSet {
    let rules = crate::rules::load(&app.db).unwrap_or_default();
    NetSet::new(rules.iter().filter(|r| matches!(r.kind.as_str(), "ip" | "net") && r.action != "allow").map(|r| r.value.as_str()))
}

fn within(set: &NetSet, ip: &str, unreadable: bool) -> bool {
    ip.parse::<IpAddr>().map_or(unreadable, |a| set.contains(a))
}

pub fn text_stats(app: &App, m: i64) -> String {
    let evs = app.log.window(m);
    if evs.is_empty() {
        return say(app, "Son %d dk: kayıt yok.", &[Arg::D(m)]);
    }
    let (mut ips, mut countries): (HashSet<&str>, HashSet<&str>) = Default::default();
    let mut hosts: IndexMap<String, u64> = IndexMap::new();
    let (mut blocked, mut asked, mut errors, mut times) = (0u64, 0u64, 0u64, Vec::new());
    for e in &evs {
        ips.insert(&e.ip);
        countries.insert(&e.cc);
        bump(&mut hosts, site_key(&e.host));
        blocked += u64::from(BLOCKED.contains(&&*e.act));
        asked += u64::from(&*e.act == "chal");
        errors += u64::from(e.st >= 500);
        if matches!(&*e.act, "-" | "chal-ok") {
            times.push(e.ms);
        }
    }
    times.sort_unstable();
    let mut lines = vec![
        say(app, "📊 Son %d dk", &[Arg::D(m)]),
        say(app, "İstek: %s (%.1f/sn)", &[number(evs.len()), Arg::F(evs.len() as f64 / (m as f64 * 60.0))]),
        say(app, "Tekil IP: %s · Ülke: %d", &[number(ips.len()), Arg::D(countries.len() as i64)]),
        say(app, "Engellenen: %s · Challenge: %s · 5xx: %s", &[number(blocked), number(asked), number(errors)]),
        say(app, "Gecikme p50/p95: %d / %d ms", &[Arg::D(percentile(&times, 50.0)), Arg::D(percentile(&times, 95.0))]),
        String::new(),
        say(app, "En yoğun siteler:", &[]),
    ];
    lines.extend(most_common(&hosts).into_iter().take(5).map(|(h, n)| format!("  {h} — {}", thousands(n as f64))));
    lines.join("\n")
}

pub fn text_top(app: &App, m: i64) -> String {
    let (evs, ruled, protected) = (app.log.window(m), ruled(app), crate::protected_set(app));
    let mut counts: IndexMap<Sym, u64> = IndexMap::new();
    let mut latest: HashMap<&str, &Event> = HashMap::new();
    for e in &evs {
        bump(&mut counts, e.ip.clone());
        latest.insert(&e.ip, e);
    }
    let rows: Vec<(Sym, u64)> = most_common(&counts).into_iter().filter(|(ip, _)| !within(&ruled, ip, false)).take(10).collect();
    if rows.is_empty() {
        return say(app, "Son %d dk: kayıt yok.", &[Arg::D(m)]);
    }
    let mut lines = vec![say(app, "🔝 Son %d dk en çok istek yapan 10 IP (banlılar hariç)", &[Arg::D(m)])];
    for (i, (ip, n)) in rows.iter().enumerate() {
        let e = latest[&**ip];
        let name: String = if &*e.asn == "-" { String::new() } else { app.asn_names.name(&e.asn).chars().take(30).collect() };
        let mark = if within(&protected, ip, true) { say(app, " · korumalı", &[]) } else { String::new() };
        lines.push(say(app, "%d. %s %s — %s istek · %s %s%s", &[Arg::D(i as i64 + 1), s(ip), s(&e.cc), number(*n), s(&e.asn), s(name), s(mark)]));
    }
    lines.join("\n")
}

/// "shop.example (account): reason; reason"
fn verdict(app: &App, r: &Value) -> String {
    let host = r["host"].as_str().unwrap_or("");
    let label = r["user"].as_str().filter(|u| !u.is_empty()).map_or_else(|| host.to_string(), |u| format!("{host} ({u})"));
    let reasons: Vec<String> = r["reasons"].as_array().into_iter().flatten().filter_map(Value::as_str).map(|x| told(app, x)).collect();
    format!("{} {label}: {}", if r["status"] == "bad" { "🔴" } else { "🟡" }, reasons.join("; "))
}

pub fn text_health(app: &App) -> String {
    let rows = health(app);
    let bad: Vec<&Value> = rows.iter().filter(|r| r["status"] != "ok").collect();
    let mut lines = vec![say(app, "🩺 Site sağlığı (son 5 dk): %d site, %d sorunlu", &[Arg::D(rows.len() as i64), Arg::D(bad.len() as i64)])];
    lines.extend(bad.iter().take(20).map(|r| verdict(app, r)));
    let srv = server(app);
    if let Some(load) = srv["load"].as_array() {
        let load: Vec<String> = load.iter().map(|x| format!("{:.2}", x.as_f64().unwrap_or(0.0))).collect();
        lines.push(String::new());
        lines.push(say(app, "Sunucu yükü: %s · CPU %%%s · lsphp %s", &[s(load.join(" / ")), s(srv["cpu_pct"].as_f64().map_or("?".into(), |c| c.to_string())), s(&srv["lsphp_total"])]));
    }
    if let (Some(used), Some(total)) = (srv["mem"]["used"].as_u64(), srv["mem"]["total"].as_u64()) {
        lines.push(say(app, "Bellek: %s / %s MB kullanımda", &[number(used), number(total)]));
    }
    lines.extend(srv["errors"].as_object().into_iter().flatten().map(|(k, e)| format!("⚠️ {k}: {}", e.as_str().unwrap_or(""))));
    lines.join("\n")
}

/// One unusual site or path, with the rule that would answer it.
fn anomaly_text(app: &App, template: &str, a: &Value) -> String {
    let f = |k: &str| Arg::F(a[k].as_f64().unwrap_or(0.0));
    let path = a["path"].as_str().filter(|p| *p != "*").unwrap_or("");
    let since = clock(a["since"].as_f64().unwrap_or(0.0), "%H:%M");
    let mut t = say(app, template, &[s(a["host"].as_str().unwrap_or("")), s(path), f("now_rpm"), f("baseline_rpm"), f("factor"), s(since)]);
    let rule = &a["suggestion"];
    if rule.is_object() {
        let part = |k: &str| s(rule[k].as_str().unwrap_or(""));
        t.push('\n');
        t.push_str(&say(app, "   öneri: %s %s %s", &[part("action"), part("kind"), part("value")]));
    }
    t
}

pub fn text_anomalies(app: &App) -> String {
    let found = crate::anomaly::current(app, None);
    let found = found.as_array().map_or(&[][..], Vec::as_slice);
    if found.is_empty() {
        return say(app, "Şu an anomali yok.", &[]);
    }
    let [.., factor] = crate::telegram::settings(&app.db).thresholds;
    let mut lines = vec![say(app, "📈 Anomaliler (eşik ×%.1f)", &[Arg::F(factor)])];
    lines.extend(found.iter().take(15).map(|a| anomaly_text(app, "%s%s: %.1f/dk (normal %.1f, ×%.1f), başlangıç %s", a)));
    lines.join("\n")
}

// ---------- the alerts ----------

/// What is over its threshold now: (what it is about, the message).
fn over(app: &App) -> Vec<(String, String)> {
    let [rps_max, errors_max, ip_max, factor] = crate::telegram::settings(&app.db).thresholds;
    let now = crate::db::now();
    let evs = app.log.window(5);
    let last: Vec<&Arc<Event>> = evs.iter().filter(|e| e.ts >= now - 60.0).collect();
    let mut out = Vec::new();
    let rps = last.len() as f64 / 60.0;
    if rps >= rps_max {
        out.push(("rps".to_string(), say(app, "⚡ Toplam trafik yüksek: %.1f istek/sn (eşik %s)", &[Arg::F(rps), s(rps_max)])));
    }
    let mut hosts: IndexMap<String, (i64, i64)> = IndexMap::new();
    for e in &evs {
        let h = hosts.entry(site_key(&e.host)).or_default();
        *h = (h.0 + 1, h.1 + i64::from(e.st >= 500));
    }
    for (h, (n, errors)) in hosts {
        let share = errors as f64 * 100.0 / n as f64;
        if n >= 20 && errors >= 5 && share >= errors_max {
            let text = say(app, "🔥 %s: 5xx oranı %%%.1f (%d/%d, son 5 dk)", &[s(&h), Arg::F(share), Arg::D(errors), Arg::D(n)]);
            out.push((format!("err5:{h}"), text));
        }
    }
    let mut ips: IndexMap<Sym, u64> = IndexMap::new();
    last.iter().for_each(|e| bump(&mut ips, e.ip.clone()));
    let busy: Vec<(Sym, u64)> = most_common(&ips).into_iter().take(20).take_while(|x| x.1 as f64 >= ip_max).collect();
    if !busy.is_empty() {
        let (ruled, protected) = (ruled(app), crate::protected_set(app));
        for (ip, n) in busy.into_iter().filter(|(ip, _)| !within(&protected, ip, true) && !within(&ruled, ip, false)) {
            let Some(e) = last.iter().rev().find(|e| e.ip == ip) else { continue };
            let args = [s(&ip), s(&e.cc), s(&e.asn), Arg::D(n as i64), s(site_key(&e.host)), s(&ip)];
            out.push((format!("ip:{ip}"), say(app, "🎯 Tek IP yoğun: %s (%s %s) son 1 dk %d istek, en çok %s\n/ban %s", &args)));
        }
    }
    for a in crate::anomaly::current(app, Some(factor)).as_array().into_iter().flatten() {
        let key = format!("anom:{}:{}", a["host"].as_str().unwrap_or(""), a["path"].as_str().unwrap_or(""));
        out.push((key, anomaly_text(app, "📈 Anomali: %s%s %.1f/dk (normal %.1f, ×%.1f), başlangıç %s", a)));
    }
    for r in health(app).iter().filter(|r| r["status"] == "bad") {
        out.push((format!("health:{}", r["host"].as_str().unwrap_or("")), verdict(app, r)));
    }
    out
}

async fn alerts(app: Arc<App>) {
    // the last minutes are judged: not before they have been read back
    while !app.log.caught_up() {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let mut sent: HashMap<String, f64> = HashMap::new();
    loop {
        if crate::telegram::settings(&app.db).enabled && telegram_missing(&app.db).is_none() {
            let (a, now) = (app.clone(), crate::db::now());
            sent.retain(|_, t| now - *t < ALERT_QUIET);
            let mut fresh = tokio::task::spawn_blocking(move || over(&a)).await.unwrap_or_default();
            fresh.retain(|x| !sent.contains_key(&x.0));
            if !fresh.is_empty() {
                let texts: Vec<&str> = std::iter::once("").chain(fresh.iter().map(|x| x.1.as_str())).collect();
                let text = format!("{}{}", say(&app, "🚨 HAProxy uyarıları", &[]), texts.join("\n\n"));
                match crate::telegram::send(&app, &text).await {
                    Ok(()) => sent.extend(fresh.into_iter().map(|x| (x.0, now))),
                    Err(e) => eprintln!("serverperimeter: alerts not sent: {e}"),
                }
            }
        }
        tokio::time::sleep(ALERT_EVERY).await;
    }
}

// ---------- watch rules ----------

fn watch_rules(app: &App) -> Value {
    app.db.setting(WATCH_KEY).filter(Value::is_array).unwrap_or_else(|| json!([]))
}

fn as_text(v: &Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), str::to_string)
}

/// The rules as sent by the interface (a list, or `{rules: […]}`) → as stored, or what is wrong with them.
pub fn normalize_watch(raw: &Value) -> Result<Vec<Value>, String> {
    static ID: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"^[A-Za-z0-9_-]{1,40}$").expect("pattern"));
    let list = raw.get("rules").unwrap_or(raw).as_array().ok_or("Kurallar bir liste olmalı")?;
    if list.len() > WATCH_RULES {
        return Err(format!("En fazla {WATCH_RULES} izleme kuralı tanımlanabilir"));
    }
    let (mut out, mut ids) = (Vec::new(), HashSet::new());
    for (i, r) in (1..).zip(list) {
        if !r.is_object() {
            return Err(format!("Kural {i} bir nesne olmalı"));
        }
        let query = r["query"].as_str().map(str::trim).filter(|q| !q.is_empty()).ok_or_else(|| format!("Kural {i}: sorgu boş"))?;
        let name: String = r["name"].as_str().map(str::trim).filter(|n| !n.is_empty()).unwrap_or(query).chars().take(100).collect();
        let label = format!("Kural {i} ({name})");
        Query::new(query).map_err(|e| format!("{label}: sorgu hatası: {e}"))?;
        let quiet = match &r["cooldown_s"] {
            Value::Null => WATCH_QUIET,
            Value::String(x) if x.is_empty() => WATCH_QUIET,
            v => crate::enforce::whole(v).ok_or_else(|| format!("{label}: bekleme süresi tamsayı olmalı"))?,
        };
        if !WATCH_QUIET_RANGE.contains(&quiet) {
            return Err(format!("{label}: bekleme süresi {}-{} sn arasında olmalı", WATCH_QUIET_RANGE.start(), WATCH_QUIET_RANGE.end()));
        }
        let mut id = if matches!(r["id"], Value::Null | Value::Bool(_)) { String::new() } else { as_text(&r["id"]).trim().to_string() };
        if id.is_empty() {
            while id.is_empty() || ids.contains(&id) {
                let mut raw = [0u8; 4];
                getrandom::getrandom(&mut raw).map_err(|e| e.to_string())?;
                id = data_encoding::HEXLOWER.encode(&raw);
            }
        } else if !ID.is_match(&id) {
            return Err(format!("{label}: geçersiz kimlik (harf, rakam, - ve _; en fazla 40 karakter)"));
        }
        if !ids.insert(id.clone()) {
            return Err(format!("{label}: yinelenen kimlik {id}"));
        }
        out.push(json!({"id": id, "name": name, "query": query, "cooldown_s": quiet, "enabled": r.get("enabled").is_none_or(truthy)}));
    }
    Ok(out)
}

struct Watched {
    id: String,
    name: String,
    query: String,
    quiet: f64,
    matcher: Query,
    /// hits since the last message, the latest of them, and when that message was
    hits: u64,
    example: Option<Arc<Event>>,
    last: f64,
}

/// The rules that are on. Each sends one message in its quiet time at most; hits that gather meanwhile go out
/// together when it is over, whether or not another one comes.
#[derive(Default)]
struct Watch(Vec<Watched>);

impl Watch {
    /// A rule that is still there with the same query keeps what it has gathered.
    fn load(&mut self, rules: &Value) {
        let mut before = std::mem::take(&mut self.0);
        for r in rules.as_array().into_iter().flatten().filter(|r| truthy(&r["enabled"])) {
            let text = |k: &str| r[k].as_str().unwrap_or("").to_string();
            let (id, name, query, quiet) = (text("id"), text("name"), text("query"), r["cooldown_s"].as_f64().unwrap_or(WATCH_QUIET as f64));
            if let Some(i) = before.iter().position(|w| w.id == id && w.query == query) {
                self.0.push(Watched { name, quiet, ..before.swap_remove(i) });
                continue;
            }
            match Query::new(&query) {
                Ok(matcher) => self.0.push(Watched { id, name, query, quiet, matcher, hits: 0, example: None, last: 0.0 }),
                Err(e) => eprintln!("serverperimeter: watch rule {name:?} not usable: {e}"),
            }
        }
    }

    fn take(&mut self, app: &App, batch: &[Arc<Event>]) {
        let more = self.0.iter().any(|w| w.matcher.wants_more());
        let crawlers = if more { app.bots.status_many(&app.db, batch.iter().map(|e| (&*e.ip, &*e.ua))) } else { Vec::new() };
        for (i, e) in batch.iter().enumerate() {
            let known = crawlers.get(i).map_or_else(More::default, |c| More { sus: crate::live::suspicious(e), bot: c.claimed, verified: c.verified.filter(|_| c.claimed.is_some()) });
            let new = app.live.observe(e);
            for w in self.0.iter_mut().filter(|w| w.matcher.fits_live(e, &known, new)) {
                w.hits += 1;
                w.example = Some(e.clone());
            }
        }
    }

    /// The messages that are due.
    fn due(&mut self, app: &App, now: f64) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for w in self.0.iter_mut().filter(|w| w.hits > 0 && now - w.last >= w.quiet) {
            let Some(e) = w.example.take() else { continue };
            let span = say(app, if w.last > 0.0 { "son mesajdan bu yana" } else { "ilk eşleşme" }, &[]);
            let args = [s(&w.name), s(&w.query), number(w.hits), s(span), s(line_of(&e))];
            out.push((w.name.clone(), say(app, "👁 İzleme kuralı: %s\nSorgu: %s\nEşleşme: %s (%s)\nÖrnek: %s", &args)));
            (w.hits, w.last) = (0, now);
        }
        out
    }
}

/// A request in one line: time, address, country, site, path, status, user agent.
fn line_of(e: &Event) -> String {
    let path = if e.query.is_empty() { e.path.to_string() } else { format!("{}?{}", e.path, e.query) };
    let ua = if e.ua.is_empty() { "-" } else { &*e.ua };
    let cut = crate::util::short;
    format!("{} {} {} {} {} {} {}", clock(e.ts, "%H:%M:%S"), e.ip, e.cc, e.host, cut(&path, 300), e.st, cut(ua, 200))
}

async fn watch(app: Arc<App>) {
    use tokio::sync::broadcast::error::{RecvError, TryRecvError};
    let (out, mut waiting) = tokio::sync::mpsc::unbounded_channel::<(String, String)>();
    let sender = app.clone();
    tokio::spawn(async move {
        while let Some((name, text)) = waiting.recv().await {
            if let Err(e) = crate::telegram::send(&sender, &text).await {
                eprintln!("serverperimeter: message of watch rule {name:?} not sent: {e}");
            }
        }
    });
    let (mut rules, mut rx) = (Watch::default(), None);
    let mut look = Instant::now();
    loop {
        if Instant::now() >= look {
            look = Instant::now() + WATCH_RECHECK;
            rules.load(&if telegram_missing(&app.db).is_none() { watch_rules(&app) } else { Value::Null });
            if rules.0.is_empty() {
                rx = None;
            } else if rx.is_none() {
                rx = Some(app.log.subscribe());
            }
        }
        let Some(events) = rx.as_mut() else {
            tokio::select! {
                _ = app.ops.watch_wake.notified() => {}
                _ = tokio::time::sleep(WATCH_RECHECK) => {}
            }
            look = Instant::now();
            continue;
        };
        let mut batch = Vec::new();
        tokio::select! {
            got = events.recv() => match got {
                Ok(e) => {
                    batch.push(e);
                    // requests come one by one: a few are taken together
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                Err(RecvError::Closed) => return,
                Err(RecvError::Lagged(_)) => {}
            },
            _ = app.ops.watch_wake.notified() => look = Instant::now(),
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
        while batch.len() < WATCH_BATCH {
            match events.try_recv() {
                Ok(e) => batch.push(e),
                Err(TryRecvError::Lagged(_)) => {}
                Err(_) => break,
            }
        }
        let a = app.clone();
        let done = tokio::task::spawn_blocking(move || {
            rules.take(&a, &batch);
            let due = rules.due(&a, crate::db::now());
            (rules, due)
        });
        let Ok((back, due)) = done.await else { return };
        rules = back;
        due.into_iter().for_each(|m| drop(out.send(m)));
    }
}

// ---------- what the program itself uses ----------

/// CPU time of every thread of this program: in all, and in percent of one core since the last look.
fn threads(app: &App) -> Value {
    // SAFETY: sysconf only reads a system constant.
    let tick = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
    let mut rows: Vec<(u32, String, u64)> = Vec::new();
    for entry in std::fs::read_dir("/proc/self/task").into_iter().flatten().flatten() {
        let Some(tid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        // a thread may end while it is looked at
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else { continue };
        let (Some(open), Some(close)) = (stat.find('('), stat.rfind(')')) else { continue };
        let fields: Vec<&str> = stat[close + 1..].split_whitespace().collect();
        let ticks = [11, 12].iter().filter_map(|i| fields.get(*i)?.parse::<u64>().ok()).sum();
        rows.push((tid, stat[open + 1..close].to_string(), ticks));
    }
    let now = Instant::now();
    let before = app.ops.ticks.lock().unwrap_or_else(|e| e.into_inner()).replace((now, rows.iter().map(|r| (r.0, r.2)).collect()));
    let span = before.as_ref().map(|b| (now - b.0).as_secs_f64()).filter(|s| *s > 0.0);
    let one = |x: f64| crate::util::r(x, 1);
    let mut out: Vec<(f64, Value)> = rows
        .into_iter()
        .map(|(tid, name, ticks)| {
            let used = ticks.saturating_sub(before.as_ref().and_then(|b| b.1.get(&tid)).copied().unwrap_or(0));
            let (cpu, pct) = (one(ticks as f64 / tick), span.map(|s| one(used as f64 / tick / s * 100.0)));
            (pct.unwrap_or(cpu), json!({"tid": tid, "name": name, "cpu_s": cpu, "pct": pct}))
        })
        .collect();
    out.sort_by(|a, b| b.0.total_cmp(&a.0));
    json!({"interval_s": span.map(one), "threads": out.into_iter().map(|x| x.1).collect::<Vec<_>>(),
           "maps": app.writer.maps.work(), "abuse_sync": app.pro.abuse_sync()})
}

// ---------- the API ----------

fn reply(status: u16, v: &Value) -> Response<Body> {
    crate::auth::json(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), v)
}

pub fn refuse(status: u16, err: &str) -> Response<Body> {
    reply(status, &json!({"ok": false, "err": err}))
}

/// The answer to a user limited to some sites, for calls that tell of all of them.
pub fn barred(req: &Request) -> Option<Response<Body>> {
    crate::limited(req).then(|| refuse(403, "Bu işlem için yetkiniz yok."))
}

fn user_of(req: &Request) -> String {
    req.extensions().get::<Arc<crate::auth::User>>().map(|u| u.name.clone()).unwrap_or_default()
}

async fn body_of(req: Request) -> Value {
    let bytes = axum::body::to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

pub async fn off_thread(job: impl FnOnce() -> (u16, Value) + Send + 'static) -> Response<Body> {
    match tokio::task::spawn_blocking(job).await {
        Ok((status, v)) => reply(status, &v),
        Err(e) => refuse(500, &e.to_string()),
    }
}

fn alert_settings_json(app: &App) -> Value {
    let mut v = crate::telegram::settings(&app.db).json();
    v["telegram_token_set"] = crate::telegram::token(&app.db).is_some().into();
    v
}

fn user_ids(v: &Value) -> Result<Vec<i64>, String> {
    let items: Vec<String> = match v {
        Value::String(t) => t.split([',', ';', ' ']).filter(|x| !x.is_empty()).map(str::to_string).collect(),
        Value::Array(a) => a.iter().map(as_text).collect(),
        _ => return Err("allowed_user_ids bir liste olmalı".into()),
    };
    let ids = items.iter().map(|x| x.trim().parse::<i64>().map_err(|_| format!("Geçersiz kullanıcı kimliği: {x}"))).collect::<Result<BTreeSet<i64>, _>>()?;
    Ok(ids.into_iter().collect())
}

/// The settings a change asks for, and the token when a new one is given.
fn alert_settings_wanted(mut set: crate::telegram::Settings, j: &Value) -> Result<(crate::telegram::Settings, Option<String>), String> {
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    if let Some(v) = j.get("chat_id") {
        let id = if v.is_null() { String::new() } else { as_text(v).trim().to_string() };
        let channel = id.starts_with('@') && id.len() > 1;
        if !id.is_empty() && !channel && !digits(id.strip_prefix('-').unwrap_or(&id)) {
            return Err("chat_id sayısal sohbet kimliği ya da @kanal olmalı".into());
        }
        set.chat_id = id;
    }
    if let Some(v) = j.get("allowed_user_ids") {
        set.allowed = user_ids(v)?;
    }
    match j.get("thresholds") {
        None => {}
        Some(Value::Object(th)) => {
            for (k, v) in th {
                let i = THRESHOLDS.iter().position(|t| t.0 == k).ok_or_else(|| format!("Bilinmeyen eşik: {k}"))?;
                let n = v.as_f64().or_else(|| v.as_str()?.trim().parse().ok()).filter(|n| n.is_finite() && *n > if k == "anomaly_factor" { 1.0 } else { 0.0 });
                set.thresholds[i] = n.ok_or_else(|| format!("Geçersiz eşik değeri: {k}"))?;
            }
        }
        Some(v) if !truthy(v) => {}
        Some(_) => return Err("thresholds bir nesne olmalı".into()),
    }
    if let Some(v) = j.get("enabled") {
        set.enabled = truthy(v);
    }
    let token = j["telegram_token"].as_str().map(str::trim).filter(|t| !t.is_empty());
    if token.is_some_and(|t| !t.split_once(':').is_some_and(|(bot, secret)| digits(bot) && secret.chars().count() >= 20)) {
        return Err("Telegram token biçimi geçersiz (123456:ABC... olmalı)".into());
    }
    Ok((set, token.map(str::to_string)))
}

fn alert_settings_change(app: &App, user: &str, j: &Value) -> (u16, Value) {
    let before = crate::telegram::settings(&app.db);
    let (set, token) = match alert_settings_wanted(before.clone(), j) {
        Ok(v) => v,
        Err(e) => return (400, json!({"ok": false, "err": e})),
    };
    let store = || -> rusqlite::Result<()> {
        if set != before {
            change_setting(app, user, "alerts", &set.json())?;
        }
        let old = crate::telegram::token(&app.db);
        if token.is_none() && !truthy(&j["telegram_token_clear"]) {
            return Ok(());
        }
        app.db.set_setting("telegram_token", &json!(token))?;
        if token != old {
            // the token itself is never written down
            let state = if token.is_some() { "set" } else { "cleared" };
            crate::enforce::record(&app.db, user, "setting", &json!({"key": "telegram_token", "state": state}), None);
        }
        Ok(())
    };
    if let Err(e) = store() {
        return (500, json!({"ok": false, "err": e.to_string()}));
    }
    app.ops.wake();
    let mut v = alert_settings_json(app);
    v["ok"] = true.into();
    (200, v)
}

async fn api_alert_settings(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    if let Some(r) = barred(&req) {
        return r;
    }
    let (user, change) = (user_of(&req), req.method() == Method::POST);
    let j = body_of(req).await;
    off_thread(move || if change { alert_settings_change(&app, &user, &j) } else { (200, alert_settings_json(&app)) }).await
}

async fn api_alert_test(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    if let Some(r) = barred(&req) {
        return r;
    }
    let text = say(&app, "✅ ServerPerimeter test mesajı (%s)", &[s(clock(crate::db::now(), "%d.%m.%Y %H:%M:%S"))]);
    match crate::telegram::send(&app, &text).await {
        Ok(()) => reply(200, &json!({"ok": true})),
        Err(e) => refuse(200, &e),
    }
}

async fn api_alert_send(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    if let Some(r) = barred(&req) {
        return r;
    }
    let j = body_of(req).await;
    let Some(text) = j["text"].as_str().filter(|t| !t.trim().is_empty()) else { return refuse(400, "Gönderilecek metin boş") };
    if text.chars().count() > SEND_MAX {
        return refuse(400, &format!("Metin çok uzun (en fazla {SEND_MAX} karakter)"));
    }
    if let Some(missing) = telegram_missing(&app.db) {
        return refuse(400, missing);
    }
    match crate::telegram::send(&app, text).await {
        Ok(()) => reply(200, &json!({"ok": true})),
        Err(e) => refuse(502, &e),
    }
}

async fn api_alert_watch(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    if let Some(r) = barred(&req) {
        return r;
    }
    let (user, change) = (user_of(&req), req.method() == Method::POST);
    let j = body_of(req).await;
    off_thread(move || {
        if !change {
            return (200, json!({"rules": watch_rules(&app), "telegram_ready": telegram_missing(&app.db).is_none()}));
        }
        let rules = match normalize_watch(&j) {
            Ok(r) => Value::from(r),
            Err(e) => return (400, json!({"ok": false, "err": e})),
        };
        if rules != watch_rules(&app) {
            if let Err(e) = change_setting(&app, &user, WATCH_KEY, &rules) {
                return (500, json!({"ok": false, "err": e.to_string()}));
            }
        }
        app.ops.watch_wake.notify_one();
        (200, json!({"ok": true, "rules": rules}))
    })
    .await
}

async fn api_threads(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    match barred(&req) {
        Some(r) => r,
        None => off_thread(move || (200, threads(&app))).await,
    }
}

/// The sites this server hosts and where they come from; `{list}` stores the names typed by the administrator.
async fn api_sites(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    if let Some(r) = barred(&req) {
        return r;
    }
    let (user, change) = (user_of(&req), req.method() == Method::POST);
    let j = body_of(req).await;
    off_thread(move || {
        if change {
            let refused = |e: String| (400, json!({"ok": false, "err": e}));
            let list = match crate::sites::parse_hosts(&j["list"]) {
                Ok(l) => json!(l),
                Err(e) => return refused(e),
            };
            if let Err(e) = change_setting(&app, &user, crate::sites::SETTING, &list) {
                return refused(e.to_string());
            }
            app.sites.reset();
        }
        let known = app.sites.known(&app.db);
        let mut hosts: Vec<&String> = known.sites.keys().collect();
        hosts.sort();
        let typed = app.db.setting(crate::sites::SETTING).filter(truthy).unwrap_or_else(|| json!([]));
        (200, json!({"ok": true, "source": known.source, "sites": hosts, "list": typed, "days": crate::sites::TRAFFIC_DAYS}))
    })
    .await
}

async fn api_order_trace(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    if let Some(r) = barred(&req) {
        return r;
    }
    let q = axum::extract::Query::<HashMap<String, String>>::try_from_uri(req.uri()).map(|q| q.0).unwrap_or_default();
    let of = |k: &str| q.get(k).cloned().unwrap_or_default();
    let ip = of("ip").trim().to_string();
    if ip.is_empty() {
        return reply(400, &json!({"err": "ip gerekli"}));
    }
    let (ua, host, query, fp) = (of("ua"), of("host").trim().to_lowercase(), of("query"), of("fp"));
    let path = Some(of("path")).filter(|p| !p.is_empty()).unwrap_or_else(|| "/".into());
    off_thread(move || (200, crate::order::trace(&app, &ip, &ua, &host, &path, &query, &fp))).await
}

async fn api_order_conflicts(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    match barred(&req) {
        Some(r) => r,
        None => off_thread(move || (200, crate::order::conflicts(&app))).await,
    }
}

/// `{ips: […]}` → `{ip: {map, val}}` for those that are blocked now (the badge of the live log).
async fn api_ipstate(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    if let Some(r) = barred(&req) {
        return r;
    }
    let j = body_of(req).await;
    off_thread(move || {
        let ips = j["ips"].as_array().into_iter().flatten().take(2000).filter_map(Value::as_str);
        let held = ips.filter_map(|ip| app.denied.state(&app, ip).map(|(map, val)| (ip.to_string(), json!({"map": map, "val": val}))));
        (200, Value::Object(held.collect()))
    })
    .await
}

async fn api_undo(State(app): State<Arc<App>>, Path(id): Path<String>, req: Request) -> Response<Body> {
    if let Some(r) = barred(&req) {
        return r;
    }
    let (Ok(id), Some(user)) = (id.parse::<i64>(), req.extensions().get::<Arc<crate::auth::User>>().cloned()) else { return refuse(404, "audit kaydı bulunamadı") };
    off_thread(move || crate::audit::undo(&app, id, &user)).await
}

pub fn routes() -> axum::Router<Arc<App>> {
    axum::Router::new()
        .route("/api/alerts/settings", get(api_alert_settings).post(api_alert_settings))
        .route("/api/alerts/test", post(api_alert_test))
        .route("/api/alerts/send", post(api_alert_send))
        .route("/api/alerts/watch", get(api_alert_watch).post(api_alert_watch))
        .route("/api/server/threads", get(api_threads))
        .route("/api/sites", get(api_sites).post(api_sites))
        .route("/api/order/trace", get(api_order_trace))
        .route("/api/order/conflicts", get(api_order_conflicts))
        .route("/api/audit/{id}/undo", post(api_undo))
        .route("/api/ipstate", post(api_ipstate))
}

/// Moves what gathered in the database's journal into its file and empties the journal, which never shrinks by
/// itself. On a connection of its own: the panel does not wait for it.
fn checkpoint(path: &str) -> rusqlite::Result<()> {
    let c = rusqlite::Connection::open(path)?;
    c.busy_timeout(Duration::from_secs(5))?;
    c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
}

/// The alerts, the bot's commands, the watch rules, the look at the PHP workers (a stuck one is told by how long it
/// has not moved), the database's journal, and once the decision block of haproxy.cfg.
pub fn start(app: &Arc<App>) {
    let path = app.cfg.get("db_path").to_string();
    std::thread::Builder::new()
        .name("gw-journal".into())
        .spawn(move || loop {
            std::thread::sleep(CHECKPOINT_EVERY);
            if let Err(e) = checkpoint(&path) {
                eprintln!("serverperimeter: database journal: {e}");
            }
        })
        .expect("a thread for the database journal");
    let sampler = app.clone();
    std::thread::Builder::new()
        .name("gw-workers".into())
        .spawn(move || loop {
            sampler.workers.lock().unwrap_or_else(|e| e.into_inner()).by_user(crate::db::now());
            std::thread::sleep(SAMPLE_EVERY);
        })
        .expect("a thread for the PHP workers");
    tokio::spawn(alerts(app.clone()));
    tokio::spawn(watch(app.clone()));
    tokio::spawn(crate::telegram::run(app.clone()));
    let a = app.clone();
    tokio::task::spawn_blocking(move || match crate::order_apply(&a) {
        Ok(changed) => eprintln!("serverperimeter: decision order in haproxy.cfg: {}", if changed { "written" } else { "as it was" }),
        Err(e) => eprintln!("serverperimeter: decision order not written: {e}"),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_as_sent() {
        let rules = normalize_watch(&json!({"rules": [{"query": " st:5xx ", "cooldown_s": "60"}, {"id": 7, "name": "x", "query": "ip:1.2.3.4", "enabled": 0}]})).unwrap();
        assert_eq!((rules[0]["name"].as_str(), rules[0]["cooldown_s"].as_i64(), rules[0]["id"].as_str().map(str::len)), (Some("st:5xx"), Some(60), Some(8)));
        assert_eq!(rules[1], json!({"id": "7", "name": "x", "query": "ip:1.2.3.4", "cooldown_s": 300, "enabled": false}));
        let err = |v: Value| normalize_watch(&v).unwrap_err();
        assert_eq!(err(json!({"a": 1})), "Kurallar bir liste olmalı");
        assert_eq!(err(json!([{"query": ""}])), "Kural 1: sorgu boş");
        assert_eq!(err(json!([{"query": "a", "cooldown_s": 5}])), "Kural 1 (a): bekleme süresi 30-86400 sn arasında olmalı");
        assert_eq!(err(json!([{"query": "a", "cooldown_s": true}])), "Kural 1 (a): bekleme süresi tamsayı olmalı");
        assert_eq!(err(json!([{"query": "a", "id": "k"}, {"query": "b", "id": "k"}])), "Kural 2 (b): yinelenen kimlik k");
        assert!(err(json!([{"query": "st:abc"}])).starts_with("Kural 1 (st:abc): sorgu hatası: "));
    }

    #[test]
    fn alert_settings_as_sent() {
        let set = || crate::telegram::Settings { chat_id: "5".into(), allowed: vec![], thresholds: [150.0, 5.0, 300.0, 3.0], enabled: false };
        let (got, token) = alert_settings_wanted(set(), &json!({"chat_id": -100, "allowed_user_ids": "9; 7,9", "thresholds": {"rps": "20"}, "enabled": true})).map_err(|e| panic!("{e}")).unwrap();
        assert_eq!((got.chat_id.as_str(), got.allowed, got.thresholds[0], got.enabled, token), ("-100", vec![7, 9], 20.0, true, None));
        for bad in [json!({"chat_id": "x"}), json!({"allowed_user_ids": [true]}), json!({"thresholds": {"x": 1}}), json!({"thresholds": {"anomaly_factor": 1}}), json!({"thresholds": {"rps": "nan"}}), json!({"telegram_token": "12:short"})] {
            assert!(alert_settings_wanted(set(), &bad).is_err(), "{bad}");
        }
    }
}
