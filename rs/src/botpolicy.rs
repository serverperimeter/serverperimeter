//! What the administrator decided about each crawler, and the HAProxy maps that carry it out.
//!
//! `bot_policy` holds one word for each verifiable bot: `allow` (its verified addresses pass every rule), `challenge`
//! (whoever only claims to be it is asked to verify), `deny` (every request with its user agent is refused). `bot_cfg`
//! holds the finer settings: another decision for one site, requests a minute, paths, hours of the day, and what is
//! done with forged claims. `robots` adds the prohibitions of robots.txt for bots that do not keep to it.
//!
//! All maps are written by `apply_policy`, which runs once a minute (hours begin and end) and soon after anything they
//! are made of has changed. The addresses come from `botcheck`; the counters and reports are in `bot_track` and
//! `bot_reports`. Bots that cannot be verified are allowed or refused on the User-Agent screen instead.

use crate::bot_info;
use crate::botcheck::{key_of, Checker, Entry, BOTS};
use crate::enforce::{record, switched, whole, Wanted};
use crate::lock::Mutex;
use crate::setup::truthy;
use crate::{auth, robots, App};
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::response::Response;
use axum::routing::get;
use fancy_regex::Regex;
use indexmap::IndexMap;
use jiff::tz::TimeZone;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

const POLICIES: [&str; 4] = ["default", "allow", "challenge", "deny"];
const SITE_POLICIES: [&str; 3] = ["allow", "challenge", "deny"];
const FORGED: [&str; 5] = ["inherit", "tag", "challenge", "deny", "ban"];
const ZONES: [&str; 2] = ["Europe/Istanbul", "UTC"];
const DAY: f64 = 86400.0;
/// Forged Google requests are refused by the "forged Google" layer (`google`): for these bots a forged claim can only
/// be marked or its address banned for a day.
const NOT_IN_FORGED_MAP: [&str; 1] = ["Googlebot"];
/// The maps that came with the finer settings; an older haproxy.cfg may not load them.
const NEW_MAPS: [&str; 8] = ["bot_ua", "bot_ver", "bot_chal", "bot_host", "bot_rl", "bot_rl_site", "bot_path", "bot_fake"];
/// A feature works when HAProxy has loaded all its maps.
const FEATURES: [(&str, &[&str]); 8] = [
    ("challenge", &["bot_chal", "bot_ver"]), ("host", &["bot_host", "bot_ua", "bot_ver"]), ("rl", &["bot_rl", "bot_ua"]), ("path", &["bot_path", "bot_ua"]), ("fake", &["bot_fake", "bot_ua"]),
    ("sched", &["ua_deny"]), ("allow", &["bot_allow"]), ("deny", &["ua_deny"]),
];

fn fixed(p: &str) -> Regex {
    Regex::new(p).expect("a fixed expression")
}
static SITE: LazyLock<Regex> = LazyLock::new(|| fixed(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$"));
static PATH: LazyLock<Regex> = LazyLock::new(|| fixed(r"^[/*][\x21-\x7e]{0,299}$"));
static CLOCK: LazyLock<Regex> = LazyLock::new(|| fixed(r"^([01]?\d|2[0-3]):([0-5]\d)$"));

type Items = Vec<(String, String)>;
type Kept<T> = Mutex<Option<(Instant, Arc<T>)>>;

/// An address that claimed to be a bot and is not.
struct Forged {
    bot: usize,
    act: &'static str,
    ts: f64,
}

struct Written {
    ok: bool,
    n: usize,
    ts: f64,
    sig: u64,
}

pub struct BotPolicy {
    /// the maps are written by one at a time
    writing: Mutex<()>,
    /// from reading a setting to storing the changed one
    saving: Mutex<()>,
    decided: Kept<Vec<&'static str>>,
    configs: Kept<Vec<Config>>,
    forged: Mutex<HashMap<String, Forged>>,
    written: Mutex<IndexMap<&'static str, Written>>,
    loaded: Mutex<Option<(Instant, Map<String, Value>)>>,
    wake: tokio::sync::Notify,
    pub robots: robots::Robots,
    pub track: crate::bot_track::Track,
    pub reports: crate::bot_reports::Reports,
}

impl BotPolicy {
    pub fn new(server_ip: &str) -> BotPolicy {
        BotPolicy {
            writing: Mutex::default(),
            saving: Mutex::default(),
            decided: Mutex::default(),
            configs: Mutex::default(),
            forged: Mutex::default(),
            written: Mutex::default(),
            loaded: Mutex::default(),
            wake: tokio::sync::Notify::new(),
            robots: robots::Robots::new(server_ip),
            track: Default::default(),
            reports: Default::default(),
        }
    }

    /// The maps are written again soon.
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// What was done about a forged claim from this address.
    pub fn handled(&self, ip: &str) -> Option<&'static str> {
        self.forged.lock().unwrap_or_else(|e| e.into_inner()).get(ip).map(|f| f.act)
    }
}

/// Settings are asked for with nearly every request that is looked at; they are read again after two seconds.
fn kept<T>(slot: &Kept<T>, make: impl FnOnce() -> T) -> Arc<T> {
    let mut g = slot.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, v)) = g.as_ref() {
        if at.elapsed() < Duration::from_secs(2) {
            return v.clone();
        }
    }
    let v = Arc::new(make());
    *g = Some((Instant::now(), v.clone()));
    v
}

fn drop_kept<T>(slot: &Kept<T>) {
    *slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

// ---------- the decisions ----------

/// One word for each verifiable bot, in the order of `BOTS`.
pub fn decided(app: &App) -> Arc<Vec<&'static str>> {
    kept(&app.botpolicy.decided, || {
        let v = app.db.setting("bot_policy").unwrap_or(Value::Null);
        BOTS.iter().map(|b| POLICIES.into_iter().find(|p| v[b.0] == *p).unwrap_or("default")).collect()
    })
}

pub fn policy_of(app: &App, name: Option<&str>) -> String {
    name.and_then(|n| BOTS.iter().position(|b| b.0 == n)).map_or("default", |i| decided(app)[i]).to_string()
}

/// (verified bots are put on the allow list, forged ones are banned for a day unless the bot has its own setting)
fn automatic(app: &App) -> (bool, bool) {
    let v = app.db.setting("bots").unwrap_or(Value::Null);
    (truthy(&v["auto_whitelist_verified"]), truthy(&v["auto_ban_fake"]))
}

fn automatic_json(app: &App) -> Value {
    let (allow, ban) = automatic(app);
    json!({"auto_whitelist_verified": allow, "auto_ban_fake": ban})
}

/// A Host header or a typed site → the name without port and `www.`.
pub fn norm_site(host: &str) -> String {
    let h = host.trim().to_lowercase();
    let h = h.split(':').next().unwrap_or("").trim_end_matches('.');
    h.strip_prefix("www.").unwrap_or(h).to_string()
}

pub struct PathRule {
    pub allow: bool,
    pub path: String,
    pub host: String,
}

pub struct Schedule {
    pub on: bool,
    /// from and to, in minutes of the day; one that ends before it begins runs past midnight
    windows: Vec<(i64, i64)>,
    /// Monday is 0
    days: Vec<i64>,
    zone: &'static str,
}

fn minutes_of(v: &Value) -> Option<i64> {
    let m = CLOCK.captures(v.as_str()?.trim()).ok()??;
    Some(m[1].parse::<i64>().ok()? * 60 + m[2].parse::<i64>().ok()?)
}

fn clock(m: i64) -> String {
    format!("{:02}:{:02}", m / 60, m % 60)
}

fn zone(name: &str) -> TimeZone {
    match name {
        "UTC" => TimeZone::UTC,
        // without zone files: Türkiye has kept UTC+3 since 2016
        n => TimeZone::get(n).unwrap_or_else(|_| TimeZone::fixed(jiff::tz::offset(3))),
    }
}

/// The day of a request in Türkiye, as the tables have it.
pub fn day(ts: f64) -> String {
    static HERE: LazyLock<TimeZone> = LazyLock::new(|| zone(ZONES[0]));
    jiff::Timestamp::from_second(ts.floor() as i64).map(|t| t.to_zoned(HERE.clone()).strftime("%Y-%m-%d").to_string()).unwrap_or_default()
}

impl Schedule {
    /// The hours are on and this is not one of them.
    pub fn closed(&self, now: f64) -> bool {
        if !self.on {
            return false;
        }
        let Ok(t) = jiff::Timestamp::from_second(now as i64) else { return false };
        let t = t.to_zoned(zone(self.zone));
        let (at, today) = (i64::from(t.hour()) * 60 + i64::from(t.minute()), i64::from(t.weekday().to_monday_zero_offset()));
        let on = |d: i64| self.days.contains(&d);
        // the part of a window after midnight belongs to the day it began
        !self.windows.iter().any(|&(a, b)| if a < b { a <= at && at < b && on(today) } else { (at >= a && on(today)) || (at < b && on((today + 6) % 7)) })
    }

    pub fn shown(&self) -> String {
        self.windows.iter().map(|w| format!("{}-{}", clock(w.0), clock(w.1))).collect::<Vec<_>>().join(", ")
    }
}

/// The finer settings of one bot.
pub struct Config {
    pub hosts: IndexMap<String, &'static str>,
    /// requests a minute; 0: no limit
    pub rl: i64,
    /// counted for each site by itself
    per_site: bool,
    /// not counted by the general rate limit; not set: all but the SEO tools
    exempt: Option<bool>,
    pub paths: Vec<PathRule>,
    pub sched: Schedule,
    forged: &'static str,
}

impl Config {
    /// `strict`: the first thing that is not valid is the error; otherwise it is left out.
    fn read(bot: usize, v: &Value, strict: bool) -> Result<Config, String> {
        let bad = |msg: String| if strict { Err(msg) } else { Ok(()) };
        let mut hosts = IndexMap::new();
        for (h, p) in v["hosts"].as_object().into_iter().flatten() {
            let site = norm_site(h);
            if !SITE.is_match(&site).unwrap_or(false) {
                bad(format!("geçersiz site: {h}"))?;
                continue;
            }
            let Some(p) = SITE_POLICIES.into_iter().find(|x| *p == **x) else {
                bad(format!("{site}: politika allow, challenge ya da deny olmalı"))?;
                continue;
            };
            if p != "deny" && !bot_info::verifiable(bot) {
                bad(format!("{} doğrulanamıyor: site politikası yalnız 'deny' olabilir (izin/challenge User-Agent sekmesinde)", bot_info::name(bot)))?;
                continue;
            }
            hosts.insert(site, p);
        }
        let mut rl = 0;
        if truthy(&v["rl"]) {
            match whole(&v["rl"]) {
                Some(n) => rl = n,
                None => bad("hız sınırı tam sayı olmalı".into())?,
            }
        }
        if !(0..=100_000).contains(&rl) {
            bad("hız sınırı 0..100000 istek/dk olmalı".into())?;
            rl = rl.clamp(0, 100_000);
        }
        let mut paths = Vec::new();
        for r in v["paths"].as_array().into_iter().flatten().filter(|r| r.is_object()) {
            let (path, host) = (r["p"].as_str().unwrap_or("").trim().to_string(), norm_site(r["host"].as_str().unwrap_or("")));
            let allow = match r["t"].as_str() {
                Some("allow") => true,
                Some("deny") => false,
                _ => {
                    bad("yol kuralı türü allow ya da deny olmalı".into())?;
                    continue;
                }
            };
            if !PATH.is_match(&path).unwrap_or(false) {
                bad(format!("geçersiz yol: '{path}' ('/' ya da '*' ile başlamalı, boşluksuz ASCII, en çok 300 karakter)"))?;
                continue;
            }
            if !host.is_empty() && !SITE.is_match(&host).unwrap_or(false) {
                bad(format!("geçersiz site: {host}"))?;
                continue;
            }
            paths.push(PathRule { allow, path, host });
        }
        if paths.len() > 100 {
            bad("en fazla 100 yol kuralı".into())?;
            paths.truncate(100);
        }
        let s = &v["sched"];
        let mut windows = Vec::new();
        for w in s["win"].as_array().into_iter().flatten() {
            match (minutes_of(&w["from"]), minutes_of(&w["to"])) {
                (Some(a), Some(b)) if a != b => windows.push((a, b)),
                _ => bad("saat penceresi SS:DD biçiminde ve başlangıç ≠ bitiş olmalı".into())?,
            }
        }
        let mut days: Vec<i64> = s["days"].as_array().into_iter().flatten().filter_map(|d| d.as_i64().or_else(|| d.as_str()?.parse().ok())).filter(|d| (0..=6).contains(d)).collect();
        days.sort_unstable();
        days.dedup();
        if days.is_empty() {
            days = (0..=6).collect();
        }
        if truthy(&s["on"]) && windows.is_empty() {
            bad("zamanlama açıkken en az bir saat penceresi gerekli".into())?;
        }
        let on = truthy(&s["on"]) && !windows.is_empty();
        windows.truncate(6);
        let forged = FORGED.into_iter().find(|f| v["fake"] == *f);
        if forged.is_none() && !v["fake"].is_null() {
            bad("sahte bot politikası: inherit, tag, challenge, deny ya da ban".into())?;
        }
        Ok(Config {
            hosts,
            rl,
            per_site: v["rl_scope"] == "site",
            exempt: Some(&v["rl_exempt"]).filter(|x| !x.is_null()).map(truthy),
            paths,
            sched: Schedule { on, windows, days, zone: ZONES.into_iter().find(|z| s["tz"] == *z).unwrap_or(ZONES[0]) },
            forged: forged.filter(|_| bot_info::verifiable(bot)).unwrap_or("inherit"),
        })
    }

    pub fn json(&self) -> Value {
        json!({
            "hosts": self.hosts, "rl": self.rl, "rl_scope": if self.per_site { "site" } else { "total" }, "rl_exempt": self.exempt,
            "paths": self.paths.iter().map(|p| json!({"t": if p.allow { "allow" } else { "deny" }, "p": p.path, "host": p.host})).collect::<Vec<_>>(),
            "sched": {"on": self.sched.on, "win": self.sched.windows.iter().map(|w| json!({"from": clock(w.0), "to": clock(w.1)})).collect::<Vec<_>>(), "days": self.sched.days, "tz": self.sched.zone},
            "fake": self.forged,
        })
    }
}

/// The settings of every bot, by its place.
pub fn configs(app: &App) -> Arc<Vec<Config>> {
    kept(&app.botpolicy.configs, || {
        let v = app.db.setting("bot_cfg").unwrap_or(Value::Null);
        (0..bot_info::COUNT).map(|b| Config::read(b, &v[bot_info::name(b)], false).expect("only a strict reading refuses")).collect()
    })
}

pub fn exempt(bot: usize, c: &Config) -> bool {
    c.exempt.unwrap_or(bot_info::info(bot).cat != "SEO aracı")
}

/// What happens to a forged claim to be this bot.
pub fn forged_policy(app: &App, bot: usize, c: &Config) -> &'static str {
    let own = c.forged;
    if own == "inherit" || (NOT_IN_FORGED_MAP.contains(&bot_info::name(bot)) && matches!(own, "deny" | "challenge")) {
        return if automatic(app).1 { "ban" } else { "tag" };
    }
    own
}

// ---------- what a verification leads to ----------

fn protected(app: &App, ip: &str) -> bool {
    ip.parse().map_or(true, |a| app.protected().contains(a))
}

/// Carries out what is set for forged claims; the same address again only after twelve hours.
pub fn forged(app: &App, ip: &str, bot: usize, why: &str) {
    if ip.is_empty() {
        return;
    }
    let act = forged_policy(app, bot, &configs(app)[bot]);
    let now = crate::db::now();
    let known = |f: Option<&Forged>| f.is_some_and(|f| f.bot == bot && f.act == act && now - f.ts < DAY / 2.0);
    let me = &app.botpolicy;
    let done = known(me.forged.lock().unwrap_or_else(|e| e.into_inner()).get(ip));
    if done || protected(app, ip) {
        return;
    }
    {
        let mut g = me.forged.lock().unwrap_or_else(|e| e.into_inner());
        if known(g.get(ip)) {
            return;
        }
        g.insert(ip.into(), Forged { bot, act, ts: now });
    }
    match act {
        "ban" => day_rule(app, ip, "deny", format!("sahte {} ({why})", bot_info::name(bot))),
        "deny" | "challenge" => me.wake(),
        _ => {}
    }
}

/// A rule for an address that lasts a day.
fn day_rule(app: &App, ip: &str, action: &str, note: String) {
    let w = &app.writer;
    let done = w.add(&app.db, &Wanted { kind: "ip".into(), value: ip.into(), action: action.into(), duration: "24h".into(), note, actor: "bots".into(), ..Default::default() });
    if done.body["ok"] != true {
        eprintln!("serverperimeter: {action} for {ip} after its verification: {}", done.body["err"]);
    }
}

fn reverse(e: &Entry) -> String {
    format!("rDNS: {}", if e.host.is_empty() { "yok" } else { &e.host })
}

/// The reverse name of an address was looked up.
pub fn checked(app: &App, ip: &str, e: &Entry, bot: usize) {
    let ok = Checker::verified(e, bot);
    if !ok {
        forged(app, ip, bot, &reverse(e));
    } else if automatic(app).0 {
        day_rule(app, ip, "allow", format!("{} doğrulandı ({})", bot_info::name(bot), e.host));
    }
    if Checker::genuine(e).is_some() || (ok && (matches!(decided(app)[bot], "allow" | "challenge") || !configs(app)[bot].hosts.is_empty())) {
        app.botpolicy.wake();
    }
}

/// An automatic measure was switched on: the addresses looked up within the last day get it too.
fn catch_up(app: &App, allow: bool, ban: bool) {
    for (ip, e) in app.botcheck.known() {
        let Some(bot) = e.claimed else { continue };
        match Checker::verified(&e, bot) {
            true if allow => day_rule(app, &ip, "allow", format!("{} doğrulandı ({})", bot_info::name(bot), e.host)),
            false if ban => forged(app, &ip, bot, &reverse(&e)),
            _ => {}
        }
    }
}

/// The setting for forged claims of one bot changed: its known ones are dealt with anew.
fn judge_again(app: &App, bot: usize) {
    for (ip, e) in app.botcheck.known() {
        if e.claimed == Some(bot) && !Checker::verified(&e, bot) {
            forged(app, &ip, bot, &reverse(&e));
        }
    }
    if let Some(t) = crate::bot_reports::traffic(app, 60).get(&bot) {
        for (ip, _) in t.ips.iter().filter(|x| x.1.verified == Some(false)) {
            forged(app, ip, bot, "resmî listede yok");
        }
    }
    app.botpolicy.wake();
}

// ---------- the maps ----------

/// The user agent expression of a bot as the key of a map: a blank would end the key.
fn agent_key(bot: usize) -> String {
    format!("(?i){}", bot_info::pattern(bot).replace(' ', "\\x20"))
}

fn key(bot: usize) -> String {
    key_of(bot_info::name(bot))
}

/// The published ranges of the bots that `want` takes, then their verified addresses outside these ranges.
fn addresses(app: &App, want: impl Fn(usize) -> bool, value: impl Fn(usize) -> String, whose: impl Fn(&Entry) -> Option<usize>) -> Items {
    let (mut out, mut seen) = (Items::new(), HashSet::new());
    for (bot, nets) in app.botcheck.listed().into_iter().filter(|l| want(l.0)) {
        for n in nets {
            if seen.insert(n.clone()) {
                out.push((n, value(bot)));
            }
        }
    }
    for (ip, e) in app.botcheck.known() {
        if let Some(bot) = whose(&e).filter(|b| want(*b)) {
            if !app.botcheck.on_list(bot, &ip) && seen.insert(ip.to_string()) {
                out.push((ip.into(), value(bot)));
            }
        }
    }
    out
}

fn proven(e: &Entry) -> Option<usize> {
    e.claimed.filter(|b| Checker::verified(e, *b))
}

/// The addresses of the bots that are allowed: published ranges and those verified by name.
pub fn allow_items(app: &App) -> Items {
    let policy = decided(app);
    addresses(app, |b| policy[b] == "allow", |b| bot_info::name(b).to_string(), proven)
}

fn deny_items(policy: &[&str], cfg: &[Config], now: f64) -> Items {
    (0..bot_info::COUNT)
        .filter_map(|b| {
            if policy.get(b) == Some(&"deny") {
                Some((agent_key(b), key(b)))
            } else {
                cfg[b].sched.closed(now).then(|| (agent_key(b), key(b) + ":saat"))
            }
        })
        .collect()
}

fn host_items(cfg: &[Config]) -> Items {
    let mut out = Items::new();
    for (b, c) in cfg.iter().enumerate() {
        let mut hosts: Vec<_> = c.hosts.iter().collect();
        hosts.sort();
        for (site, p) in hosts {
            let word = if *p == "challenge" { "chal" } else { p };
            out.push((format!("{}|{site}", key(b)), word.into()));
            out.push((format!("{}|www.{site}", key(b)), word.into()));
        }
    }
    out
}

fn site_expression(site: &str) -> String {
    if site.is_empty() { "[^/|]*".into() } else { format!(r"(?:www\.)?{}(?::\d+)?", site.replace('.', r"\.").replace('-', r"\x2d")) }
}

/// The prohibitions among the rules of one bot on one site as keys of the path map. As in robots.txt the longest rule
/// wins and a permission wins over a prohibition of the same length, so each key leaves out what a longer
/// permission lets through.
fn path_keys<'a>(bot: &str, site: &str, rules: impl Iterator<Item = (bool, &'a str)> + Clone, value: &str) -> Items {
    let prohibited = rules.clone().filter(|r| !r.0);
    prohibited
        .map(|(_, p)| {
            let but: Vec<String> = rules.clone().filter(|r| r.0 && r.1.len() >= p.len()).map(|r| robots::expression(r.1)).collect();
            let but = if but.is_empty() { String::new() } else { format!("(?!{})", but.join("|")) };
            (format!(r"^{bot}\|{}{but}{}", site_expression(site), robots::expression(p)), value.to_string())
        })
        .collect()
}

fn path_items(cfg: &[Config], enforced: &[((usize, String), robots::Rules)]) -> Items {
    let mut out = Items::new();
    for (b, c) in cfg.iter().enumerate() {
        let k = key(b);
        let mut by: BTreeMap<&str, Vec<(bool, &str)>> = BTreeMap::new();
        for p in &c.paths {
            by.entry(&p.host).or_default().push((p.allow, &p.path));
        }
        for (site, own) in &by {
            // rules for one site are weighed together with those for every site
            let general = by.get("").filter(|_| !site.is_empty()).map_or(&[][..], Vec::as_slice);
            out.extend(path_keys(&k, site, own.iter().chain(general).copied(), &format!("{k}:{}", if site.is_empty() { "*" } else { site })));
        }
    }
    for ((b, site), rules) in enforced {
        let k = key(*b);
        out.extend(path_keys(&k, site, rules.iter().map(|r| (r.0, r.1.as_str())), &format!("{k}:robots")));
    }
    let mut seen = HashSet::new();
    out.retain(|x| seen.insert(x.0.clone()));
    out
}

fn forged_items(app: &App) -> Items {
    let now = crate::db::now();
    let g = app.botpolicy.forged.lock().unwrap_or_else(|e| e.into_inner());
    let mut v: Items = g
        .iter()
        .filter(|(_, f)| matches!(f.act, "deny" | "challenge") && !NOT_IN_FORGED_MAP.contains(&bot_info::name(f.bot)) && now - f.ts <= DAY)
        .map(|(ip, f)| (ip.clone(), if f.act == "deny" { "deny".into() } else { "chal".into() }))
        .collect();
    drop(g);
    v.retain(|x| !protected(app, &x.0));
    v.sort();
    v
}

/// Writes one map. The same content again is only checked every five minutes.
fn put(app: &App, name: &'static str, items: &Items) -> bool {
    let w = &app.writer;
    let mut h = std::hash::DefaultHasher::new();
    items.hash(&mut h);
    let (sig, now) = (h.finish(), crate::db::now());
    let same = |x: &Written| x.ok && x.sig == sig && now - x.ts < 300.0;
    let me = &app.botpolicy.written;
    if me.lock().unwrap_or_else(|e| e.into_inner()).get(name).is_some_and(same) {
        return true;
    }
    let ok = w.maps.sync(name, items);
    me.lock().unwrap_or_else(|e| e.into_inner()).insert(name, Written { ok, n: items.len(), ts: now, sig });
    ok
}

/// Builds every map of the bots from the settings. `true`: the two that allow and refuse are in place.
pub fn apply_policy(app: &App) -> bool {
    let me = &app.botpolicy;
    let _one = me.writing.lock().unwrap_or_else(|e| e.into_inner());
    // whoever changed a setting calls this next
    drop_kept(&me.decided);
    drop_kept(&me.configs);
    me.robots.forget();
    let (policy, cfg) = (decided(app), configs(app));
    let limits = crate::useragents::limit_items(app);
    let allow = put(app, "bot_allow", &allow_items(app));
    let deny = put(app, "ua_deny", &deny_items(&policy, &cfg, crate::db::now()));
    // the first that matches counts: the known bots before the rules of the User-Agent screen
    put(app, "bot_ua", &(0..bot_info::COUNT).map(|b| (agent_key(b), key(b))).chain(limits.ua).collect());
    put(app, "bot_chal", &(0..BOTS.len()).filter(|b| policy[*b] == "challenge").map(|b| (agent_key(b), key(b))).collect());
    put(app, "bot_ver", &addresses(app, |_| true, key, proven));
    put(app, "bot_host", &host_items(&cfg));
    let limited = || cfg.iter().enumerate().filter(|(_, c)| c.rl > 0);
    put(app, "bot_rl", &limited().map(|(b, c)| (key(b), c.rl.to_string())).chain(limits.rl).collect());
    put(app, "bot_rl_site", &limited().filter(|(_, c)| c.per_site).map(|(b, _)| (key(b), "1".to_string())).chain(limits.rl_site).collect());
    put(app, "ua_quota", &limits.quota);
    put(app, "bot_path", &path_items(&cfg, &me.robots.enforced(app)));
    put(app, "bot_fake", &forged_items(app));
    put(app, "rl_exempt", &addresses(app, |b| exempt(b, &cfg[b]), |_| "bot".into(), Checker::genuine));
    allow && deny
}

/// Which of the maps HAProxy has loaded; `None` when it does not answer.
fn loaded(app: &App) -> Option<Map<String, Value>> {
    let slot = &app.botpolicy.loaded;
    if let Some((_, v)) = slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref().filter(|(at, _)| at.elapsed() < Duration::from_secs(30)) {
        return Some(v.clone());
    }
    let maps = &app.writer.maps;
    let out = maps.socket.command("show map").ok()?;
    let v: Map<String, Value> = NEW_MAPS.into_iter().chain(["bot_allow", "ua_deny", "rl_exempt"]).map(|n| (n.to_string(), out.contains(&*maps.path(n).to_string_lossy()).into())).collect();
    *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), v.clone()));
    Some(v)
}

pub fn features(app: &App) -> Value {
    let maps = loaded(app);
    FEATURES.iter().map(|(f, need)| (f.to_string(), json!(maps.as_ref().map(|m| need.iter().all(|n| m[*n] == true))))).collect::<Map<_, _>>().into()
}

fn integration(app: &App) -> Value {
    let maps = loaded(app);
    let written: Map<String, Value> =
        app.botpolicy.written.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|(k, v)| (k.to_string(), json!({"ok": v.ok, "n": v.n, "ts": v.ts}))).collect();
    json!({"runtime": maps.is_some(), "maps": maps.unwrap_or_default(), "features": features(app), "map_state": written})
}

/// The lines haproxy.cfg needs for these maps, for an installation whose file is kept by hand. The layers stand in the
/// form `order` writes them; everything else goes outside its block, at the place the comment names.
fn snippet(app: &App) -> Value {
    let m = app.cfg.get("map_dir").trim_end_matches('/').to_string() + "/";
    let r = "{ var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found }";
    let allow = format!("http-request set-var(txn.wl) int(1) if {{ req.fhdr(X-Hpm-BVH),map({m}bot_host.map) -m str allow }}");
    let deny = [
        format!("http-request set-var(txn.act) str(bot) if {r} {{ req.fhdr(X-Hpm-BH),map({m}bot_host.map) -m str deny }}"),
        format!("http-request set-var(txn.act) str(bot) if {r} {{ req.fhdr(X-Hpm-BP),map_reg({m}bot_path.map) -m found }}"),
        format!("http-request set-var(txn.act) str(bot) if {r} {{ var(txn.bot) -m found }} {{ var(txn.cip),map_ip({m}bot_fake.map) -m str deny }}"),
    ];
    json!({
        // at the start of the block. The headers are set always, so one sent by the visitor never counts
        "pre": [
            format!("http-request set-var(txn.bot) var(txn.ua),map_reg({m}bot_ua.map)"),
            format!("http-request set-var(txn.bv) var(txn.cip),map_ip({m}bot_ver.map)"),
            "http-request set-header X-Hpm-BH %[var(txn.bot)]|%[var(txn.host)]",
            "http-request set-header X-Hpm-BVH %[var(txn.bv)]|%[var(txn.host)]",
            "http-request set-header X-Hpm-BP %[var(txn.bot)]|%[var(txn.host)]%[var(txn.pq)]",
        ],
        "layers": [
            {"id": "bot_site_allow", "label": "Bot site izni", "kind": "allow", "lines": [&allow],
             "desc": "Botlar sekmesinde site bazında 'İzin ver' denen botların doğrulanmış IP'leri (yalnız o sitede)."},
            {"id": "bot_rules", "label": "Bot site / yol / sahte engeli", "kind": "deny", "act": "bot", "lines": &deny,
             "desc": "Botlar sekmesi: site bazında engel, yol kuralları ve robots.txt zorlaması, sahte bot politikası 'Engelle' (yalnız bot UA'sı taşıyan istekler)."},
        ],
        "allow_layer": [&allow],
        "deny_layer": &deny,
        // right below "# END HPM-RATELIMIT <frontend>"
        "after_ratelimit": [
            format!("http-request set-var(txn.brl) var(txn.bot),map_str_int({m}bot_rl.map) if {{ var(txn.bot) -m found }}"),
            "http-request set-header X-Hpm-BRL %[var(txn.bot)]",
            format!("http-request set-header X-Hpm-BRL %[var(txn.bot)]|%[var(txn.host)] if {{ var(txn.bot),map({m}bot_rl_site.map) -m found }}"),
            "http-request track-sc1 req.fhdr(X-Hpm-BRL) table st_bot if { var(txn.brl) -m found } { var(txn.real) -m found } !{ var(txn.wl) -m found }",
            format!("http-request set-var(txn.act) str(rl) if {{ var(txn.brl) -m found }} {r} {{ sc1_http_req_rate(st_bot),sub(txn.brl) -m int gt 0 }}"),
            "http-request del-header X-Hpm-BRL",
        ],
        // below the other challenge lines, before the one for a visitor who has passed
        "challenge": [
            format!("http-request set-var(txn.chal) int(1) if {r} {{ var(txn.ua),map_reg({m}bot_chal.map) -m found }} !{{ var(txn.bv) -m found }}"),
            format!("http-request set-var(txn.chal) int(1) if {r} {{ req.fhdr(X-Hpm-BH),map({m}bot_host.map) -m str chal }} !{{ var(txn.bv) -m found }}"),
            format!("http-request set-var(txn.chal) int(1) if {r} {{ var(txn.bot) -m found }} {{ var(txn.cip),map_ip({m}bot_fake.map) -m str chal }}"),
        ],
        // next to "del-header X-Hpm-HUA", so that nothing of it reaches the web server
        "post": ["http-request del-header X-Hpm-BH", "http-request del-header X-Hpm-BVH", "http-request del-header X-Hpm-BP"],
        // before the 403 line: a bot over its limit gets 429 and slows down
        "deny_429": ["http-request deny deny_status 429 if { var(txn.act) -m str rl } { var(txn.brl) -m found }"],
        // at the end of the file
        "table": ["backend st_bot", "    stick-table type string len 128 size 20k expire 5m store http_req_rate(60s)"],
    })
}

// ---------- requests ----------

fn refuse(err: impl Into<String>) -> (u16, Value) {
    (400, json!({"ok": false, "err": err.into()}))
}

const NOT_SYNCED: &str = "harita senkronu başarısız";

fn applied(app: &App, mut v: Value) -> (u16, Value) {
    let ok = apply_policy(app);
    v["ok"] = ok.into();
    if !ok {
        v["err"] = NOT_SYNCED.into();
    }
    (200, v)
}

fn stored(app: &App, user: &str, key: &str, new: &Value) -> Result<(), String> {
    crate::ipextra::change_setting(app, user, key, new).map_err(|e| e.to_string())
}

fn set_policy(app: &App, user: &str, j: &Value) -> (u16, Value) {
    let Some(bot) = j["name"].as_str().and_then(bot_info::find).filter(|b| bot_info::verifiable(*b)) else {
        return refuse("bilinmeyen ya da doğrulanamayan bot (politikası User-Agent sekmesinde)");
    };
    let Some(policy) = POLICIES.into_iter().find(|p| j["policy"] == *p) else { return refuse("politika: default, allow, challenge ya da deny") };
    let name = bot_info::name(bot);
    {
        let _one = app.botpolicy.saving.lock().unwrap_or_else(|e| e.into_inner());
        let mut new = app.db.setting("bot_policy").filter(Value::is_object).unwrap_or_else(|| json!({}));
        new[name] = policy.into();
        if let Err(e) = stored(app, user, "bot_policy", &new) {
            return refuse(e);
        }
    }
    applied(app, json!({"ok": true, "name": name, "policy": policy}))
}

fn set_automatic(app: &Arc<App>, user: &str, j: &Value) -> (u16, Value) {
    let before = automatic(app);
    let wanted = |k: &str, now: bool| j.get(k).map_or(now, switched);
    let new = (wanted("auto_whitelist_verified", before.0), wanted("auto_ban_fake", before.1));
    if let Err(e) = stored(app, user, "bots", &json!({"auto_whitelist_verified": new.0, "auto_ban_fake": new.1})) {
        let mut v = automatic_json(app);
        (v["ok"], v["err"]) = (false.into(), e.into());
        return (400, v);
    }
    let (allow, ban) = (new.0 && !before.0, new.1 && !before.1);
    if allow || ban {
        let a = app.clone();
        tokio::task::spawn_blocking(move || catch_up(&a, allow, ban));
    }
    app.botpolicy.wake();
    let mut v = automatic_json(app);
    v["ok"] = true.into();
    (200, v)
}

fn set_config(app: &Arc<App>, user: &str, j: &Value) -> (u16, Value) {
    let Some(bot) = j["name"].as_str().and_then(bot_info::find) else { return refuse("bilinmeyen bot") };
    let name = bot_info::name(bot);
    if j.get("fake").is_some() && !bot_info::verifiable(bot) {
        return refuse("doğrulanamayan botta sahte bot politikası olmaz");
    }
    if matches!(j["fake"].as_str(), Some("deny" | "challenge")) && NOT_IN_FORGED_MAP.contains(&name) {
        return refuse("Sahte Google istekleri Google sekmesindeki 'Sahte Google' katmanında (gfake) engellenir; burada yalnız işaretle ya da 24 saatlik IP banı seçilebilir");
    }
    let me = &app.botpolicy;
    let one = {
        let _one = me.saving.lock().unwrap_or_else(|e| e.into_inner());
        let mut all = app.db.setting("bot_cfg").filter(Value::is_object).unwrap_or_else(|| json!({}));
        let mut new = match Config::read(bot, &all[name], false) {
            Ok(c) => c.json(),
            Err(e) => return refuse(e),
        };
        for k in ["hosts", "rl", "rl_scope", "rl_exempt", "paths", "sched", "fake"] {
            if let Some(v) = j.get(k) {
                new[k] = v.clone();
            }
        }
        let one = match Config::read(bot, &new, true) {
            Ok(c) => c.json(),
            Err(e) => return refuse(e),
        };
        all[name] = one.clone();
        if let Err(e) = stored(app, user, "bot_cfg", &all) {
            return refuse(e);
        }
        one
    };
    if j.get("fake").is_some() {
        drop_kept(&me.configs);
        me.forged.lock().unwrap_or_else(|e| e.into_inner()).retain(|_, f| f.bot != bot);
        let a = app.clone();
        tokio::task::spawn_blocking(move || judge_again(&a, bot));
    }
    applied(app, json!({"ok": true, "name": name, "cfg": one, "integration": features(app)}))
}

fn set_robots(app: &App, user: &str, j: &Value) -> (u16, Value) {
    if let Err(e) = stored(app, user, "bot_robots", &robots::wanted(app, j)) {
        return refuse(e);
    }
    apply_policy(app);
    let mut v = robots::settings_json(app);
    (v["ok"], v["pairs"], v["active"]) = (true.into(), app.botpolicy.robots.enforced(app).len().into(), features(app)["path"].take());
    (200, v)
}

fn overview(app: &App, m: i64) -> Result<Value, String> {
    let conflicts = crate::bot_reports::conflicts(app)?;
    let open: Vec<&Value> = conflicts["items"].as_array().into_iter().flatten().filter(|x| x["suppressed"].is_null()).take(5).collect();
    let mut unverifiable: Vec<Value> = bot_info::TRACKED.iter().map(|t| json!({"name": t.name, "op": t.op, "cat": t.cat, "why": t.why, "doc": t.doc, "tracked": true})).collect();
    let (name, op, cat, why) = bot_info::UNTRACKABLE;
    unverifiable.push(json!({"name": name, "op": op, "cat": cat, "why": why, "doc": null, "tracked": false}));
    let mut sites = app.botpolicy.robots.sites();
    if sites.is_empty() {
        sites = app.sites.known(&app.db).sites.keys().filter(|h| !h.starts_with("*.")).cloned().collect();
        sites.sort();
    }
    let mut alerts = app.botpolicy.track.alerts(app);
    if let Some(recent) = alerts["recent"].as_array_mut() {
        recent.drain(..recent.len().saturating_sub(10));
    }
    Ok(json!({
        "m": m, "bots": crate::bot_reports::list(app, m)?, "queue": app.botcheck.queue_status(), "integration": integration(app), "settings": automatic_json(app),
        "conflicts": {"risk": conflicts["risk"], "suppressed": conflicts["suppressed"], "top": open},
        "unverifiable": unverifiable, "alerts": alerts, "robots": robots::settings_json(app), "tz": ZONES[0], "now": crate::db::now(), "sites": sites, "fake_map_excluded": NOT_IN_FORGED_MAP,
    }))
}

/// `what`: the address after `/api/bots`. `None`: no such address.
fn answer(app: &Arc<App>, user: &str, lang: &str, what: &str, q: &HashMap<String, String>, body: Option<&Value>) -> Option<(u16, Value)> {
    use crate::bot_reports as reports;
    let number = |k: &str, default: i64, most: i64| q.get(k).and_then(|v| v.trim().parse::<i64>().ok()).filter(|n| *n != 0).unwrap_or(default).clamp(1, most);
    let hours = if q.get("hours").is_some_and(|h| h == "168") { 168 } else { 24 };
    let named = |k: &str| q.get(k).and_then(|n| bot_info::find(n));
    let site = |s: Option<&str>| s.map(norm_site).filter(|s| !s.is_empty());
    let m = crate::minutes_or(q.get("m").map(String::as_str), 60);
    let done = |r: Result<Value, String>| match r {
        Ok(v) => (200, v),
        Err(e) => (500, json!({"ok": false, "err": e})),
    };
    Some(match (what, body) {
        ("", None) => done(reports::list(app, m).map(Value::Array)),
        ("overview", None) => done(overview(app, m)),
        ("policy", Some(j)) => set_policy(app, user, j),
        ("settings", None) => (200, automatic_json(app)),
        ("settings", Some(j)) => set_automatic(app, user, j),
        ("cfg", Some(j)) => set_config(app, user, j),
        ("crawl", None) => match named("bot") {
            Some(bot) => (200, reports::budget(app, bot, site(q.get("site").map(String::as_str)).as_deref(), m)),
            None => (400, json!({"err": "bilinmeyen bot"})),
        },
        ("fakes", None) => done(reports::forgeries(app, number("hours", 24, 168))),
        ("fakes/ban", Some(j)) => reports::ban_forgeries(app, user, j),
        ("conflicts", None) => done(reports::conflicts(app).map(|v| (*v).clone())),
        ("health", None) => done(reports::health(app, named("bot").unwrap_or(1), hours)),
        ("robots", None) => done(robots::overview(app, number("days", 7, 30))),
        ("robots/refresh", Some(j)) => {
            let only = site(j["site"].as_str());
            record(&app.db, user, "bots.robots", &only.as_ref().map_or_else(|| json!({}), |s| json!({"host": s})), None);
            let a = app.clone();
            tokio::spawn(async move { robots::refresh(&a, only).await });
            (200, json!({"ok": true, "started": true}))
        }
        ("robots/settings", None) => (200, robots::settings_json(app)),
        ("robots/settings", Some(j)) => set_robots(app, user, j),
        ("robots/gen", None) => match robots::generate(app, &norm_site(q.get("site").map_or("", String::as_str)), lang) {
            Some(v) => (200, v),
            None => (404, json!({"err": "Bu sitenin robots.txt kaydı henüz yok."})),
        },
        ("queue", None) => (200, app.botcheck.queue_status()),
        ("feeds", None) => (200, reports::lists(app)),
        ("feeds", Some(j)) => {
            let only = j["name"].as_str().and_then(bot_info::find).map(bot_info::name);
            record(&app.db, user, "bots.feeds", &only.map_or_else(|| json!({}), |n| json!({"name": n})), None);
            let a = app.clone();
            tokio::spawn(async move {
                a.botcheck.refresh_feeds(only).await;
                a.botpolicy.wake();
            });
            (200, json!({"ok": true, "started": true}))
        }
        ("alerts", None) => (200, app.botpolicy.track.alerts(app)),
        ("alerts", Some(j)) => crate::bot_track::change_alerts(app, user, j),
        ("cost", None) => done(reports::cost(app, number("days", 7, 31))),
        ("weekly", Some(_)) => match crate::bot_track::weekly(app) {
            Ok(Some(text)) => {
                crate::bot_track::send(app, "weekly", &text, &format!("manual-{}", crate::db::now() as i64), 0.0);
                (200, json!({"ok": true, "text": text}))
            }
            Ok(None) => refuse("veri yok"),
            Err(e) => (500, json!({"ok": false, "err": e})),
        },
        ("haproxy", None) => {
            let mut v = json!({"snippet": snippet(app)});
            if let (Value::Object(v), Value::Object(more)) = (&mut v, integration(app)) {
                v.extend(more);
            }
            (200, v)
        }
        (_, None) => match what.strip_prefix("b/").map(bot_info::find)? {
            Some(bot) => done(reports::detail(app, bot, hours)),
            None => (404, json!({"err": "bilinmeyen bot"})),
        },
        _ => return None,
    })
}

async fn api(State(app): State<Arc<App>>, req: Request) -> Response {
    let user = req.extensions().get::<Arc<auth::User>>().cloned();
    if user.as_ref().is_some_and(|u| u.hosts.is_some()) {
        return auth::json(StatusCode::FORBIDDEN, &json!({"ok": false, "err": "Bu işlem için yetkiniz yok"}));
    }
    let name = user.map(|u| u.name.clone()).unwrap_or_default();
    let what = crate::percent_decoded(req.uri().path()).unwrap_or_default().trim_start_matches("/api/bots").trim_matches('/').to_string();
    let q = axum::extract::Query::<HashMap<String, String>>::try_from_uri(req.uri()).map(|q| q.0).unwrap_or_default();
    let (post, lang) = (req.method() == Method::POST, app.i18n.request_lang(req.headers()));
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 1 << 20).await else {
        return auth::json(StatusCode::BAD_REQUEST, &json!({"ok": false, "err": "istek okunamadı"}));
    };
    let j = post.then(|| serde_json::from_slice::<Value>(&bytes).ok().filter(Value::is_object).unwrap_or_else(|| json!({})));
    match tokio::task::spawn_blocking(move || answer(&app, &name, &lang, &what, &q, j.as_ref())).await {
        Ok(Some((status, v))) => auth::json(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), &v),
        Ok(None) => auth::json(StatusCode::NOT_FOUND, &json!({"ok": false, "err": "not found"})),
        Err(e) => auth::json(StatusCode::INTERNAL_SERVER_ERROR, &json!({"ok": false, "err": e.to_string()})),
    }
}

pub fn routes() -> axum::Router<Arc<App>> {
    axum::Router::new().route("/api/bots", get(api)).route("/api/bots/{*what}", get(api).post(api))
}

/// Call after `botcheck::start`: the addresses it read back are what the first maps are made of.
pub fn start(app: &Arc<App>) {
    crate::bot_track::ensure_tables(&app.db);
    robots::start(app);
    // forged claims found before the restart keep what was decided about them
    let cfg = configs(app);
    let known = app.botcheck.known();
    let earlier: Vec<(String, Forged)> = known
        .into_iter()
        .filter_map(|(ip, e)| {
            let bot = e.claimed.filter(|b| !Checker::verified(&e, *b))?;
            let act = forged_policy(app, bot, &cfg[bot]);
            matches!(act, "deny" | "challenge").then(|| (ip.into(), Forged { bot, act, ts: e.checked }))
        })
        .collect();
    app.botpolicy.forged.lock().unwrap_or_else(|e| e.into_inner()).extend(earlier);
    crate::bot_track::start(app);
    app.botpolicy.wake();
    let app = app.clone();
    tokio::spawn(async move {
        loop {
            let _ = tokio::time::timeout(Duration::from_secs(60), app.botpolicy.wake.notified()).await;
            // several verifications in a row are one change
            tokio::time::sleep(Duration::from_secs(1)).await;
            let a = app.clone();
            let _ = tokio::task::spawn_blocking(move || {
                a.botpolicy.forged.lock().unwrap_or_else(|e| e.into_inner()).retain(|_, f| crate::db::now() - f.ts <= DAY);
                a.botpolicy.reports.forget_old();
                apply_policy(&a)
            })
            .await;
        }
    });
}

pub fn robots_rules(app: &App, site: &str, ua: &str) -> Option<Vec<(bool, String)>> {
    app.botpolicy.robots.rules_for(site, ua).map(|r| (*r).clone())
}

pub fn robots_allowed(rules: &[(bool, String)], url: &str) -> bool {
    robots::allowed(rules, url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_of_a_bot() {
        let v = json!({"hosts": {"www.Shop.example": "deny", "x": "deny", "a.example": "maybe"}, "rl": "30", "rl_scope": "site", "paths": [{"t": "deny", "p": "/ara", "host": ""}, {"t": "deny", "p": "ara"}],
                       "sched": {"on": true, "win": [{"from": "22:00", "to": "6:30"}, {"from": "1:00", "to": "01:00"}], "days": [0, "2", 9]}, "fake": "ban"});
        let c = Config::read(0, &v, false).unwrap();
        assert_eq!(c.json(), json!({"hosts": {"shop.example": "deny"}, "rl": 30, "rl_scope": "site", "rl_exempt": null, "paths": [{"t": "deny", "p": "/ara", "host": ""}],
            "sched": {"on": true, "win": [{"from": "22:00", "to": "06:30"}], "days": [0, 2], "tz": "Europe/Istanbul"}, "fake": "ban"}));
        assert!(Config::read(0, &v, true).is_err() && Config::read(0, &c.json(), true).is_ok());
        assert!(Config::read(bot_info::COUNT - 1, &json!({"hosts": {"a.example": "allow"}}), true).is_err());
        // 2026-12-28 is a Monday; Türkiye is three hours ahead
        let at = |s: &str| s.parse::<jiff::Timestamp>().unwrap().as_second() as f64;
        assert!(!c.sched.closed(at("2026-12-28T20:00:00Z")), "Monday 23:00");
        assert!(!c.sched.closed(at("2026-12-29T03:00:00Z")), "Tuesday 06:00 is still Monday's window");
        assert!(c.sched.closed(at("2026-12-29T20:00:00Z")), "Tuesday 23:00");
        assert!(c.sched.closed(at("2026-12-28T10:00:00Z")), "Monday 13:00");
    }

    #[test]
    fn keys_of_the_path_map() {
        let v = json!({"paths": [{"t": "deny", "p": "/a"}, {"t": "allow", "p": "/a/b"}, {"t": "deny", "p": "/x", "host": "s-1.example"}]});
        let cfg = [Config::read(0, &v, true).unwrap()];
        let items = path_items(&cfg, &[]);
        assert_eq!(items[0], (r"^googlebot\|[^/|]*(?!/a/b)/a".to_string(), "googlebot:*".to_string()));
        assert_eq!(items[1], (r"^googlebot\|(?:www\.)?s\x2d1\.example(?::\d+)?(?!/a/b)/x".to_string(), "googlebot:s-1.example".to_string()), "permissions for every site count here too");
        let hit = |s: &str| items.iter().any(|i| Regex::new(&i.0).unwrap().is_match(s).unwrap());
        assert!(hit("googlebot|any.example/a/c") && !hit("googlebot|any.example/a/b") && hit("googlebot|www.s-1.example/x") && !hit("googlebot|any.example/x"));
    }
}
