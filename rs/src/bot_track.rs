//! Counts what the crawlers do: requests by bot, hour and site, their addresses by day, visits that search engines and
//! assistants send, and what a robots.txt prohibits but was fetched. Requests are collected as they come and written
//! once a minute.
//!
//! The same pass looks for what the administrator should hear about: a new AI crawler, errors for the real Googlebot,
//! a wave of forged crawlers. The weekly report goes out on Monday morning.

use crate::bot_info;
use crate::collector::{Event, Sym, BAN_ACTS};
use crate::db::Db;
use crate::message::{format as fill, grouped, Arg};
use crate::enforce::{switched, whole};
use crate::util::most_common;
use crate::lock::Mutex;
use crate::setup::truthy;
use crate::App;
use fancy_regex::Regex;
use indexmap::{IndexMap, IndexSet};
use regex::RegexSet;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

/// The counters of `bot_hour`: all requests, verified, forged, refused, asked to verify, by status, timeouts, bytes,
/// milliseconds; then for the verified ones alone: all, 403, 5xx, timeouts.
const COLUMNS: [&str; 16] = ["n", "ver", "fake", "blk", "chal", "s3", "s404", "s4", "s5", "tmo", "bytes", "ms", "vn", "v403", "v5", "vtmo"];
const WAITING: usize = 400_000;
const AI: [&str; 2] = ["AI botu", "AI ajan/MCP"];

/// Fetchers that act for a person, and link previews: robots.txt is not meant for them.
static FOR_A_PERSON: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)ChatGPT-User|Claude-User|Perplexity-User|MistralAI-User|Amzn-User|Google-InspectionTool|facebookexternalhit|facebookcatalog|meta-externalfetcher|TelegramBot|Twitterbot|Slackbot|Slack-ImgProxy|Pinterest/0\.|LinkedInBot|Discordbot|WhatsApp").expect("pattern")
});

/// Where a visitor comes from → the crawler of the same operator: does a bot bring anybody.
const SENDERS: [(&str, &str); 17] = [
    (r"(?:^|\.)google\.[a-z.]+$|^android-app:", "Googlebot"),
    (r"(?:^|\.)bing\.com$|(?:^|\.)msn\.com$|copilot\.microsoft\.com$", "Bingbot"),
    (r"(?:^|\.)yandex\.[a-z.]+$|(?:^|\.)ya\.ru$", "YandexBot"),
    (r"(?:^|\.)duckduckgo\.com$", "DuckDuckBot"),
    (r"(?:^|\.)baidu\.com$", "Baiduspider"),
    (r"(?:^|\.)naver\.com$", "Naver Yeti"),
    (r"(?:^|\.)seznam\.cz$", "SeznamBot"),
    (r"(?:^|\.)qwant\.com$", "Qwant"),
    (r"(?:^|\.)mojeek\.com$", "MojeekBot"),
    (r"(?:^|\.)petalsearch\.com$", "PetalBot"),
    (r"(?:^|\.)(?:chatgpt\.com|openai\.com)$", "OpenAI"),
    (r"(?:^|\.)perplexity\.ai$", "PerplexityBot"),
    (r"(?:^|\.)claude\.ai$", "ClaudeBot"),
    (r"(?:^|\.)(?:facebook\.com|fb\.com|instagram\.com)$", "facebookexternalhit"),
    (r"(?:^|\.)(?:t\.co|x\.com|twitter\.com)$", "Twitterbot"),
    (r"(?:^|\.)pinterest\.[a-z.]+$", "Pinterestbot"),
    (r"(?:^|\.)(?:t\.me|telegram\.org)$", "TelegramBot"),
];
static SENDER: LazyLock<RegexSet> = LazyLock::new(|| RegexSet::new(SENDERS.map(|s| s.0)).expect("pattern"));

fn sender(referer: &str) -> Option<&'static str> {
    SENDER.matches(referer).iter().next().map(|i| SENDERS[i].1)
}

/// The bots whose visits are counted, by name.
pub fn senders() -> Vec<&'static str> {
    let mut v: Vec<&str> = SENDERS.iter().map(|s| s.1).collect();
    v.sort_unstable();
    v
}

/// Refused, by a rule or by a rate limit.
pub fn refused(act: &str) -> bool {
    BAN_ACTS.contains(&act) || act == "rl"
}

pub fn ensure_tables(db: &Db) {
    let columns: Vec<String> = COLUMNS.iter().map(|c| format!("{c} INTEGER NOT NULL DEFAULT 0")).collect();
    let sql = format!(
        "CREATE TABLE IF NOT EXISTS bot_hour (bot TEXT NOT NULL, hour INTEGER NOT NULL, site TEXT NOT NULL,
           {}, PRIMARY KEY (bot, hour, site));
         CREATE TABLE IF NOT EXISTS bot_ipday (bot TEXT NOT NULL, day TEXT NOT NULL, ip TEXT NOT NULL, v INTEGER,
           n INTEGER NOT NULL, first REAL NOT NULL, last REAL NOT NULL, cc TEXT, asn TEXT, PRIMARY KEY (bot, day, ip));
         CREATE INDEX IF NOT EXISTS bot_ipday_v ON bot_ipday (v, last);
         CREATE TABLE IF NOT EXISTS bot_seen (name TEXT NOT NULL, kind TEXT NOT NULL, first REAL NOT NULL, last REAL NOT NULL,
           n INTEGER NOT NULL DEFAULT 0, info TEXT, PRIMARY KEY (name, kind));
         CREATE TABLE IF NOT EXISTS bot_robots_viol (bot TEXT NOT NULL, site TEXT NOT NULL, day TEXT NOT NULL,
           n INTEGER NOT NULL, paths TEXT, PRIMARY KEY (bot, site, day));
         CREATE TABLE IF NOT EXISTS bot_robots_txt (site TEXT PRIMARY KEY, fetched REAL, src TEXT, status INTEGER, err TEXT,
           body TEXT);
         CREATE TABLE IF NOT EXISTS bot_ref (bot TEXT NOT NULL, site TEXT NOT NULL, day TEXT NOT NULL, n INTEGER NOT NULL,
           PRIMARY KEY (bot, site, day));",
        columns.join(", ")
    );
    if let Err(e) = db.conn().execute_batch(&sql) {
        eprintln!("serverperimeter: tables of the bots: {e}");
    }
}

/// Requests noted since the last pass.
#[derive(Default)]
struct Noted {
    requests: VecDeque<(usize, Arc<Event>)>,
    /// (bot, site, day) → visits it sent
    visits: HashMap<(&'static str, String, String), i64>,
    /// user agents not looked at yet → address and site of the first request
    agents: IndexMap<Sym, (Sym, Sym)>,
    /// looked at already
    known: HashSet<Sym>,
}

struct Message {
    id: u64,
    ts: f64,
    kind: &'static str,
    text: String,
    ok: Option<bool>,
    err: Option<String>,
}

#[derive(Default)]
struct Messages {
    recent: VecDeque<Message>,
    /// (kind, what about) → when last
    last: HashMap<(&'static str, String), f64>,
    next: u64,
}

#[derive(Default)]
pub struct Track {
    pub named: bot_info::Named,
    noted: Mutex<Noted>,
    messages: Mutex<Messages>,
}

impl Track {
    /// The settings and the messages of late.
    pub fn alerts(&self, app: &App) -> Value {
        let g = self.messages.lock().unwrap_or_else(|e| e.into_inner());
        let recent: Vec<Value> = g.recent.iter().map(|m| json!({"ts": m.ts, "kind": m.kind, "text": m.text, "ok": m.ok, "err": m.err})).collect();
        drop(g);
        json!({"settings": Alerts::stored(&app.db).json(), "recent": recent})
    }

    fn note(&self, app: &App, e: &Arc<Event>) {
        let bot = self.named.of(&e.ua);
        if let Some(b) = bot.filter(|b| bot_info::verifiable(*b)) {
            // a bot without reverse names: an address that is not on its list is a forgery right away
            if app.botcheck.look_as(&e.ip, b, true) == Some(false) && crate::botcheck::BOTS[b].2.is_empty() {
                crate::botpolicy::forged(app, &e.ip, b, "resmî IP listesinde yok");
            }
        }
        let from = (bot.is_none() && &*e.act == "-" && (200..400).contains(&e.st) && !matches!(&*e.referer, "" | "-")).then(|| sender(&e.referer)).flatten();
        let visit = from.map(|b| (b, site(&e.host), crate::botpolicy::day(e.ts)));
        let mut g = self.noted.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(v) = visit {
            if g.visits.len() < 200_000 || g.visits.contains_key(&v) {
                *g.visits.entry(v).or_default() += 1;
            }
        }
        if let Some(b) = bot {
            if g.requests.len() >= WAITING {
                g.requests.pop_front();
            }
            g.requests.push_back((b, e.clone()));
        }
        if !matches!(&*e.ua, "" | "-") && g.agents.len() < 5000 && !g.known.contains(&e.ua) && !g.agents.contains_key(&e.ua) {
            g.agents.insert(e.ua.clone(), (e.ip.clone(), e.host.clone()));
        }
    }
}

fn site(host: &str) -> String {
    let s = crate::botpolicy::norm_site(host);
    if s.is_empty() { "-".into() } else { s }
}

// ---------- the pass once a minute ----------

struct Address {
    verified: Option<bool>,
    n: i64,
    first: f64,
    last: f64,
    cc: Sym,
    asn: Sym,
}

/// What the alerts look back on.
#[derive(Default)]
struct Lately {
    /// verified Googlebot: when, site, status
    google: VecDeque<(f64, String, i32)>,
    /// forged claims: when, address, bot, operator
    forged: VecDeque<(f64, Sym, usize, Sym)>,
}

#[derive(Default)]
struct Pass {
    hours: HashMap<(usize, i64, String), [i64; 16]>,
    addresses: HashMap<(usize, String, Sym), Address>,
    seen: HashMap<usize, (f64, f64, i64)>,
    /// (bot, site, day) → how often, and some of the addresses
    violations: HashMap<(usize, String, String), (i64, IndexSet<String>)>,
}

impl Pass {
    fn take(&mut self, app: &App, bot: usize, e: &Event, lately: &mut Lately) {
        let verified = if bot_info::verifiable(bot) { app.botcheck.look_as(&e.ip, bot, true) } else { None };
        let (site, day) = (site(&e.host), crate::botpolicy::day(e.ts));
        let late = matches!(e.st, 408 | 504) || (1..100).contains(&e.st);
        let one = i64::from;
        let real = verified == Some(true);
        let add = [
            1, one(real), one(verified == Some(false)), one(refused(&e.act)), one(&*e.act == "chal"), one((300..400).contains(&e.st)), one(e.st == 404), one((400..500).contains(&e.st)),
            one(e.st >= 500), one(late), e.bytes, e.ms, one(real), one(real && e.st == 403), one(real && e.st >= 500), one(real && late),
        ];
        let h = self.hours.entry((bot, (e.ts / 3600.0).floor() as i64, site.clone())).or_default();
        h.iter_mut().zip(add).for_each(|(a, b)| *a += b);
        if real && bot_info::name(bot) == "Googlebot" {
            keep(&mut lately.google, (e.ts, site, e.st), 50_000);
        } else if verified == Some(false) {
            keep(&mut lately.forged, (e.ts, e.ip.clone(), bot, e.asn.clone()), 100_000);
        }
        let a = self.addresses.entry((bot, day.clone(), e.ip.clone())).or_insert_with(|| Address { verified, n: 0, first: e.ts, last: e.ts, cc: e.cc.clone(), asn: e.asn.clone() });
        a.n += 1;
        (a.first, a.last, a.verified) = (a.first.min(e.ts), a.last.max(e.ts), verified.or(a.verified));
        let s = self.seen.entry(bot).or_insert((e.ts, e.ts, 0));
        *s = (s.0.min(e.ts), s.1.max(e.ts), s.2 + 1);
        // forged and undecided claims say nothing about the bot
        if (real || !bot_info::verifiable(bot)) && &*e.path != "/robots.txt" && !FOR_A_PERSON.is_match(&e.ua).unwrap_or(false) {
            let robots = &app.botpolicy.robots;
            let Some(site) = robots.site_of(&e.host) else { return };
            let Some(rules) = robots.rules_for(&site, &e.ua).filter(|r| !r.is_empty()) else { return };
            let url = if e.query.is_empty() { e.path.to_string() } else { format!("{}?{}", e.path, e.query) };
            if !crate::robots::allowed(&rules, &url) {
                let v = self.violations.entry((bot, site, day)).or_default();
                v.0 += 1;
                if v.1.len() < 5 {
                    v.1.insert(url.chars().take(200).collect());
                }
            }
        }
    }

    fn write(&self, c: &mut Connection, visits: &HashMap<(&'static str, String, String), i64>) -> rusqlite::Result<()> {
        let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        {
            let more: Vec<String> = COLUMNS.iter().map(|c| format!("{c}={c}+excluded.{c}")).collect();
            let mut q = tx.prepare(&format!("INSERT INTO bot_hour(bot, hour, site, {}) VALUES (?,?,?{}) ON CONFLICT(bot, hour, site) DO UPDATE SET {}", COLUMNS.join(","), ",?".repeat(COLUMNS.len()), more.join(",")))?;
            for ((bot, hour, site), n) in &self.hours {
                let name = bot_info::name(*bot);
                let row: Vec<&dyn rusqlite::ToSql> = [&name as &dyn rusqlite::ToSql, hour, site].into_iter().chain(n.iter().map(|x| x as &dyn rusqlite::ToSql)).collect();
                q.execute(&row[..])?;
            }
            let mut q = tx.prepare(
                "INSERT INTO bot_ipday(bot, day, ip, v, n, first, last, cc, asn) VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(bot, day, ip) DO UPDATE SET n=n+excluded.n, first=min(first, excluded.first), \
                 last=max(last, excluded.last), v=COALESCE(excluded.v, v), cc=excluded.cc, asn=excluded.asn",
            )?;
            for ((bot, day, ip), a) in &self.addresses {
                q.execute(params![bot_info::name(*bot), day, &**ip, a.verified.map(i64::from), a.n, a.first, a.last, &*a.cc, &*a.asn])?;
            }
            let mut q = tx.prepare("INSERT INTO bot_seen(name, kind, first, last, n) VALUES (?, 'bot', ?, ?, ?) ON CONFLICT(name, kind) DO UPDATE SET first=min(first, excluded.first), last=max(last, excluded.last), n=n+excluded.n")?;
            for (bot, s) in &self.seen {
                q.execute(params![bot_info::name(*bot), s.0, s.1, s.2])?;
            }
            let mut q = tx.prepare("INSERT INTO bot_ref(bot, site, day, n) VALUES (?,?,?,?) ON CONFLICT(bot, site, day) DO UPDATE SET n=n+excluded.n")?;
            for ((bot, site, day), n) in visits {
                q.execute(params![bot, site, day, n])?;
            }
            let mut old = tx.prepare("SELECT paths FROM bot_robots_viol WHERE bot=? AND site=? AND day=?")?;
            let mut q = tx.prepare("INSERT INTO bot_robots_viol(bot, site, day, n, paths) VALUES (?,?,?,?,?) ON CONFLICT(bot, site, day) DO UPDATE SET n=n+excluded.n, paths=excluded.paths")?;
            for ((bot, site, day), (n, paths)) in &self.violations {
                let name = bot_info::name(*bot);
                let had: Option<String> = old.query_row(params![name, site, day], |r| r.get(0)).optional()?.flatten();
                let mut all: IndexSet<String> = had.and_then(|p| serde_json::from_str(&p).ok()).unwrap_or_default();
                all.extend(paths.iter().cloned());
                all.truncate(5);
                q.execute(params![name, site, day, n, json!(all).to_string()])?;
            }
        }
        tx.commit()
    }
}

fn keep<T>(q: &mut VecDeque<T>, x: T, most: usize) {
    if q.len() >= most {
        q.pop_front();
    }
    q.push_back(x);
}

fn pass(app: &Arc<App>, c: &mut Connection, lately: &mut Lately) {
    let now = crate::db::now();
    let (requests, visits) = {
        let mut g = app.botpolicy.track.noted.lock().unwrap_or_else(|e| e.into_inner());
        (std::mem::take(&mut g.requests), std::mem::take(&mut g.visits))
    };
    if !requests.is_empty() || !visits.is_empty() {
        let mut p = Pass::default();
        requests.iter().for_each(|(bot, e)| p.take(app, *bot, e, lately));
        match p.write(c, &visits) {
            Err(e) => eprintln!("serverperimeter: bot counters not written: {e}"),
            Ok(()) if requests.is_empty() => {}
            Ok(()) => {
                let latest = requests.iter().map(|r| r.1.ts).fold(0.0, f64::max);
                if let Err(e) = app.db.set_setting("bot_track_hw", &json!(latest)) {
                    eprintln!("serverperimeter: bot counters: {e}");
                }
                if !p.violations.is_empty() && crate::robots::enforcing(app) {
                    app.botpolicy.wake();
                }
            }
        }
    }
    let cfg = Alerts::stored(&app.db);
    if let Err(e) = new_agents(app, c, &cfg, now) {
        eprintln!("serverperimeter: new AI crawlers not noted: {e}");
    }
    if cfg.enabled {
        look(app, &cfg, lately, now);
        monday(app, now);
    }
}

fn clean(c: &Connection, now: f64) -> rusqlite::Result<()> {
    c.execute("DELETE FROM bot_hour WHERE hour < ?", [(now / 3600.0) as i64 - 8 * 24])?;
    let before = crate::botpolicy::day(now - 31.0 * 86400.0);
    c.execute("DELETE FROM bot_ipday WHERE day < ?", [&before])?;
    c.execute("DELETE FROM bot_robots_viol WHERE day < ?", [&before])?;
    Ok(())
}

// ---------- alerts ----------

/// When to send a message (`bot_alerts`).
struct Alerts {
    enabled: bool,
    new_ai: bool,
    googlebot: bool,
    fake_wave: bool,
    /// Googlebot: at least so many errors, and so many percent of its requests
    gb_min: i64,
    gb_pct: i64,
    /// a wave: so many addresses within so many minutes
    wave_ips: i64,
    wave_min: i64,
}

impl Alerts {
    fn stored(db: &Db) -> Alerts {
        let v = db.setting("bot_alerts").unwrap_or(Value::Null);
        let on = |k: &str| v.get(k).is_none_or(truthy);
        let n = |k: &str, d: i64| v.get(k).and_then(whole).map_or(d, |n| n.clamp(1, 100_000));
        Alerts { enabled: on("enabled"), new_ai: on("new_ai"), googlebot: on("googlebot"), fake_wave: on("fake_wave"), gb_min: n("gb_min", 5), gb_pct: n("gb_pct", 10), wave_ips: n("wave_ips", 25), wave_min: n("wave_min", 10) }
    }

    fn json(&self) -> Value {
        json!({"enabled": self.enabled, "new_ai": self.new_ai, "googlebot": self.googlebot, "fake_wave": self.fake_wave,
               "gb_min": self.gb_min, "gb_pct": self.gb_pct, "wave_ips": self.wave_ips, "wave_min": self.wave_min})
    }
}

pub fn change_alerts(app: &App, user: &str, j: &Value) -> (u16, Value) {
    let mut new = Alerts::stored(&app.db).json();
    for (k, v) in new.as_object_mut().into_iter().flatten() {
        let Some(want) = j.get(k) else { continue };
        *v = if v.is_boolean() {
            switched(want).into()
        } else {
            match whole(want) {
                Some(n) => n.clamp(1, 100_000).into(),
                None => return (400, json!({"ok": false, "err": format!("{k} tam sayı olmalı")})),
            }
        };
    }
    match crate::ipextra::change_setting(app, user, "bot_alerts", &new) {
        Ok(()) => (200, json!({"settings": new, "ok": true})),
        Err(e) => (400, json!({"ok": false, "err": e.to_string()})),
    }
}

/// Sends a message to Telegram unless one of its kind about the same thing went out within `pause` seconds.
pub fn send(app: &Arc<App>, kind: &'static str, text: &str, about: &str, pause: f64) {
    let now = crate::db::now();
    let me = &app.botpolicy.track.messages;
    let id = {
        let mut g = me.lock().unwrap_or_else(|e| e.into_inner());
        if g.last.get(&(kind, about.to_string())).is_some_and(|t| now - t < pause) {
            return;
        }
        g.last.retain(|_, t| now - *t < 7.0 * 86400.0);
        g.last.insert((kind, about.into()), now);
        g.next += 1;
        let id = g.next;
        keep(&mut g.recent, Message { id, ts: now, kind, text: text.into(), ok: None, err: None }, 60);
        id
    };
    let (app, text) = (app.clone(), text.to_string());
    tokio::spawn(async move {
        let on = app.db.setting("alerts").is_some_and(|a| truthy(&a["enabled"]));
        let done = match crate::message::telegram_missing(&app.db) {
            _ if !on => Err("Telegram uyarıları kapalı (Operasyon → Uyarılar)".to_string()),
            Some(missing) => Err(missing.into()),
            None => crate::message::telegram(&app.db, &app.extra.http, &text).await,
        };
        if let Err(e) = &done {
            eprintln!("serverperimeter: message about bots not sent: {e}");
        }
        let mut g = app.botpolicy.track.messages.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(m) = g.recent.iter_mut().find(|m| m.id == id) {
            (m.ok, m.err) = (Some(done.is_ok()), done.err().map(|e| e.chars().take(300).collect()));
        }
    });
}

/// A message in the language of the notifications.
fn say(app: &App, template: &str, args: &[Arg]) -> String {
    fill(app.i18n.template(template, &crate::message::language(&app.db)), args)
}

fn s(v: &str) -> Arg {
    Arg::S(v.to_string())
}

/// Sorts the user agents not seen before; an AI crawler that is new is noted and reported. The first run after the
/// installation only notes: everything is new then.
fn new_agents(app: &Arc<App>, c: &Connection, cfg: &Alerts, now: f64) -> rusqlite::Result<()> {
    let agents = std::mem::take(&mut app.botpolicy.track.noted.lock().unwrap_or_else(|e| e.into_inner()).agents);
    if agents.is_empty() {
        return Ok(());
    }
    let mut found: IndexMap<String, (String, Option<String>, Sym, Sym, Sym)> = IndexMap::new();
    for (ua, (ip, host)) in &agents {
        let o = crate::useragents::parse(ua);
        if AI.contains(&&*o.cat) && !found.contains_key(&*o.fam) {
            found.insert(o.fam.to_string(), (o.cat.to_string(), o.sub.as_deref().map(str::to_string), ua.clone(), ip.clone(), host.clone()));
        }
    }
    {
        let mut g = app.botpolicy.track.noted.lock().unwrap_or_else(|e| e.into_inner());
        if g.known.len() > 100_000 {
            g.known.clear();
        }
        g.known.extend(agents.into_keys());
    }
    if found.is_empty() {
        return Ok(());
    }
    let seeded = app.db.setting("bot_seen_ai_seeded").is_some_and(|v| truthy(&v));
    let lang = crate::message::language(&app.db);
    for (fam, (cat, sub, ua, ip, host)) in &found {
        let old = c.query_row("SELECT 1 FROM bot_seen WHERE name=? AND kind='ai'", [fam], |_| Ok(())).optional()?.is_some();
        let ua: String = ua.chars().take(300).collect();
        let info = json!({"cat": cat, "sub": sub, "ua": ua, "ip": &**ip, "host": &**host}).to_string();
        c.execute("INSERT INTO bot_seen(name, kind, first, last, n, info) VALUES (?1, 'ai', ?2, ?2, 1, ?3) ON CONFLICT(name, kind) DO UPDATE SET last=excluded.last, n=n+1", params![fam, now, info])?;
        if !old && seeded && cfg.enabled && cfg.new_ai {
            let tr = |t: &str| app.i18n.translate(t, &lang).0;
            let what = tr(fam) + &sub.as_ref().map(|s| format!(" ({})", tr(s))).unwrap_or_default();
            let text = say(app, "🤖 Yeni AI botu görüldü: %s\nIP: %s · site: %s\nUA: %s", &[s(&what), s(ip), s(if host.is_empty() { "-" } else { host }), s(&ua)]);
            send(app, "new_ai", &text, fam, 86400.0);
        }
    }
    if !seeded {
        app.db.set_setting("bot_seen_ai_seeded", &true.into())?;
    }
    Ok(())
}

fn look(app: &Arc<App>, cfg: &Alerts, lately: &Lately, now: f64) {
    if cfg.googlebot {
        // site → requests, 5xx, 403, timeouts of the last five minutes
        let mut per: IndexMap<&str, [i64; 4]> = IndexMap::new();
        for (_, site, st) in lately.google.iter().filter(|g| g.0 >= now - 300.0) {
            let p = per.entry(site).or_default();
            p[0] += 1;
            p[1] += i64::from(*st >= 500);
            p[2] += i64::from(*st == 403);
            p[3] += i64::from(matches!(st, 408 | 504));
        }
        for (site, [n, e5, e403, late]) in per {
            let bad = e5 + e403;
            if bad >= cfg.gb_min && 100 * bad >= cfg.gb_pct * n {
                let late = if late > 0 { say(app, " (%d zaman aşımı)", &[Arg::D(late)]) } else { String::new() };
                let text = say(
                    app,
                    "🚨 KRİTİK: doğrulanmış Googlebot %s sitesinde son 5 dk'da %d istekten %d × 5xx, %d × 403 aldı%s.\nGoogle sekmesine ve Botlar → Çakışmalar'a bakın.",
                    &[s(site), Arg::D(n), Arg::D(e5), Arg::D(e403), s(&late)],
                );
                send(app, "googlebot", &text, site, 3600.0);
            }
        }
    }
    if cfg.fake_wave {
        let recent: Vec<_> = lately.forged.iter().filter(|f| f.0 >= now - cfg.wave_min as f64 * 60.0).collect();
        let ips: HashSet<&Sym> = recent.iter().map(|f| &f.1).collect();
        if ips.len() as i64 >= cfg.wave_ips {
            let (mut bots, mut asns) = (IndexMap::<usize, u64>::new(), IndexMap::<&Sym, u64>::new());
            for f in &recent {
                *bots.entry(f.2).or_default() += 1;
                *asns.entry(&f.3).or_default() += 1;
            }
            let bots: Vec<String> = most_common(&bots).into_iter().take(3).map(|(b, n)| format!("{} ({n})", bot_info::name(b))).collect();
            let asns: Vec<String> = most_common(&asns).into_iter().take(3).map(|(a, n)| format!("{a} {} ({n})", app.asn_names.name(a)).replace("  ", " ")).collect();
            let text = say(
                app,
                "⚠️ Sahte bot dalgası: son %s dk'da %d IP, %d istek \nTaklit edilen: %s\nASN: %s\nBotlar → Sahte botlar sekmesinden toplu ban yapılabilir.",
                &[s(&cfg.wave_min.to_string()), Arg::D(ips.len() as i64), Arg::D(recent.len() as i64), s(&bots.join(", ")), s(&asns.join(", "))],
            );
            send(app, "fake_wave", &text, "wave", 3600.0);
        }
    }
}

/// What the bots cost in the last seven days and whom they sent. `None`: no bot was here.
pub fn weekly(app: &App) -> Result<Option<String>, String> {
    let d = crate::bot_reports::cost(app, 7)?;
    let bots = d["bots"].as_array().map_or(&[][..], Vec::as_slice);
    if bots.is_empty() {
        return Ok(None);
    }
    let n = |x: &Value, k: &str| x[k].as_i64().unwrap_or(0);
    let mut lines = vec![say(app, "📊 Haftalık bot raporu (son 7 gün)", &[])];
    for x in bots.iter().take(8) {
        let visits = x["refs"].as_i64().map(|r| say(app, ", %s ziyaret getirdi", &[Arg::S(grouped(r, "tr"))])).unwrap_or_default();
        lines.push(say(
            app,
            "• %s: %s istek, %.1f GB, sunucu %d dk%s",
            &[s(x["bot"].as_str().unwrap_or("")), Arg::S(grouped(n(x, "n"), "tr")), Arg::F(n(x, "bytes") as f64 / 1e9), Arg::D(n(x, "ms") / 60_000), Arg::S(visits)],
        ));
    }
    let known = senders();
    let idle: Vec<&str> = bots.iter().filter(|x| n(x, "refs") == 0 && n(x, "n") > 1000).filter_map(|x| x["bot"].as_str()).filter(|b| known.contains(b)).take(6).collect();
    // only once visits have been counted for the whole week
    let counted = d["ref_since"].as_str().is_some_and(|day| *day <= *crate::botpolicy::day(crate::db::now() - 6.0 * 86400.0));
    if !idle.is_empty() && counted {
        lines.push(say(app, "Ziyaret getirmeyen yoğun tarayıcılar: %s", &[s(&idle.join(", "))]));
    }
    Ok(Some(lines.join("\n")))
}

/// Once a week, from Monday nine o'clock on.
fn monday(app: &Arc<App>, now: f64) {
    let Ok(t) = jiff::Timestamp::from_second(now as i64) else { return };
    let t = t.to_zoned(jiff::tz::TimeZone::system());
    if t.weekday() != jiff::civil::Weekday::Monday || t.hour() < 9 {
        return;
    }
    let week = t.date().iso_week_date();
    let week = format!("{:04}-{:02}", week.year(), week.week());
    if app.db.setting("bot_weekly_sent").is_some_and(|v| v == week.as_str()) || app.db.set_setting("bot_weekly_sent", &week.as_str().into()).is_err() {
        return;
    }
    match weekly(app) {
        Ok(Some(text)) => send(app, "weekly", &text, &week, 0.0),
        Ok(None) => {}
        Err(e) => eprintln!("serverperimeter: weekly report of the bots: {e}"),
    }
}

// ---------- running ----------

fn follow(app: &App) {
    let mut rx = app.log.subscribe();
    while !app.log.caught_up() {
        std::thread::sleep(Duration::from_millis(200));
    }
    // the last hour, as far as it was not counted before the restart
    let upto = app.db.setting("bot_track_hw").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let past = app.log.window(60);
    let me = &app.botpolicy.track;
    past.iter().filter(|e| e.ts > upto).for_each(|e| me.note(app, e));
    // what came in meanwhile is in both; `past` is held until then, so that no address in memory is used twice
    let mut both = Some((past.iter().map(Arc::as_ptr).collect::<HashSet<_>>(), past));
    loop {
        match rx.blocking_recv() {
            Ok(e) => {
                if both.as_ref().is_some_and(|b| b.0.contains(&Arc::as_ptr(&e))) {
                    continue;
                }
                both = None;
                me.note(app, &e);
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            Err(_) => {}
        }
    }
}

pub fn start(app: &Arc<App>) {
    let feed = app.clone();
    std::thread::spawn(move || follow(&feed));
    let (app, runtime) = (app.clone(), tokio::runtime::Handle::current());
    std::thread::spawn(move || {
        // messages are sent from here
        let _in = runtime.enter();
        let mut c = loop {
            match Connection::open(app.cfg.get("db_path")).and_then(|c| c.busy_timeout(Duration::from_secs(30)).and_then(|()| c.pragma_update(None, "synchronous", "NORMAL")).map(|()| c)) {
                Ok(c) => break c,
                Err(e) => eprintln!("serverperimeter: bot counters: {e}"),
            }
            std::thread::sleep(Duration::from_secs(60));
        };
        let (mut lately, mut cleaned) = (Lately::default(), 0.0);
        loop {
            std::thread::sleep(Duration::from_secs(60));
            pass(&app, &mut c, &mut lately);
            let now = crate::db::now();
            if now - cleaned > 86400.0 {
                cleaned = now;
                if let Err(e) = clean(&c, now) {
                    eprintln!("serverperimeter: old bot counters not removed: {e}");
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_sent_a_visitor() {
        assert_eq!((sender("www.google.com.tr"), sender("copilot.microsoft.com"), sender("t.co"), sender("notgoogle.com"), sender("chatgpt.com")), (Some("Googlebot"), Some("Bingbot"), Some("Twitterbot"), None, Some("OpenAI")));
        assert!(SENDERS.iter().all(|s| bot_info::by_name(s.1).is_some()));
    }
}
