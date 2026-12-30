//! Is a request that names a known crawler in its user agent really that crawler's?
//!
//! The claimed bot is found from the user agent. An address on the bot's published list is genuine without a
//! look-up; otherwise the reverse name of the address must be under one of the bot's domains and lead back to the
//! address (for Facebook's and Twitter's fetchers the operator of the address counts as well). `status` never
//! waits: an address not known yet is queued and the answer is "not known". Certain answers are kept for a day in
//! `bot_rdns`; when the name servers give no answer nothing is stored and the address is tried again after ten
//! minutes.
//!
//! This is the verification only. What follows from it (allow lists, forged bots, the maps) is in `botpolicy`, the
//! counters are in `bot_track`.

use crate::netset::{Net, NetSet};
use crate::App;
use fancy_regex::Regex;
use indexmap::IndexMap;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use crate::lock::Mutex;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::sync::mpsc;

const TTL: f64 = 86400.0;
const RETRY: f64 = 600.0;
const WORKERS: usize = 4;
const WAITING: usize = 5000;
const FEED_EVERY: f64 = 86400.0;
const AGENT: &str = "Mozilla/5.0 (ServerPerimeter bot verifier)";

/// (name, what its user agent holds, the domains of its reverse names). The first that matches is the claim.
pub const BOTS: &[(&str, &str, &[&str])] = &[
    ("Googlebot", r"Googlebot|AdsBot-Google|Mediapartners-Google|Google-InspectionTool|GoogleOther|Storebot-Google", &["googlebot.com", "google.com"]),
    ("Bingbot", r"bingbot|msnbot|BingPreview|adidxbot", &["search.msn.com"]),
    ("YandexBot", r"\bYandex[A-Za-z]*/\d", &["yandex.ru", "yandex.net", "yandex.com"]),
    ("Applebot", r"Applebot", &["applebot.apple.com"]),
    ("DuckDuckBot", r"DuckDuckBot|DuckDuckGo-Favicons-Bot", &["duckduckgo.com"]),
    ("Baiduspider", r"Baiduspider", &["baidu.com", "baidu.jp"]),
    ("facebookexternalhit", r"facebookexternalhit", &["facebook.com", "fbsv.net", "asn:AS32934"]),
    // no reverse names, a published list only
    ("ClaudeBot", r"ClaudeBot|Claude-User|Claude-SearchBot|anthropic-ai", &[]),
    ("OpenAI", r"GPTBot|OAI-SearchBot|ChatGPT-User", &[]),
    ("PerplexityBot", r"PerplexityBot|Perplexity-User", &[]),
    ("Amazonbot", r"Amazonbot|Amzn-SearchBot", &["crawl.amazonbot.amazon"]),
    ("CCBot", r"CCBot", &["crawl.commoncrawl.org"]),
    ("AhrefsBot", r"AhrefsBot|AhrefsSiteAudit", &["ahrefs.com", "ahrefs.net"]),
    ("SeznamBot", r"SeznamBot", &["seznam.cz"]),
    ("Naver Yeti", r"\bYeti/\d", &["naver.com"]),
    ("PetalBot", r"PetalBot|AspiegelBot", &["petalsearch.com", "aspiegel.com"]),
    ("Qwant", r"Qwantbot|Qwantify", &["qwant.com"]),
    ("MojeekBot", r"MojeekBot", &["mojeek.com"]),
    ("Pinterestbot", r"Pinterestbot|Pinterest/0\.", &["pinterest.com", "pinterestcrawler.com"]),
    ("TelegramBot", r"TelegramBot", &[]),
    ("Twitterbot", r"(?<!like )Twitterbot", &["twttr.com", "asn:AS13414"]),
];

/// The address lists the operators publish: Google's JSON form, or one range a line.
pub const FEEDS: &[(&str, &[&str])] = &[
    ("Googlebot", &[
        "https://developers.google.com/static/crawling/ipranges/common-crawlers.json",
        "https://developers.google.com/static/crawling/ipranges/special-crawlers.json",
        "https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers.json",
        "https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json",
        "https://developers.google.com/static/search/apis/ipranges/user-triggered-agents.json",
    ]),
    ("Bingbot", &["https://www.bing.com/toolbox/bingbot.json"]),
    ("ClaudeBot", &["https://claude.com/crawling/bots.json"]),
    ("OpenAI", &["https://openai.com/gptbot.json", "https://openai.com/searchbot.json", "https://openai.com/chatgpt-user.json"]),
    ("PerplexityBot", &["https://www.perplexity.ai/perplexitybot.json", "https://www.perplexity.ai/perplexity-user.json"]),
    ("Applebot", &["https://search.developer.apple.com/applebot.json"]),
    ("DuckDuckBot", &["https://duckduckgo.com/duckduckbot.json"]),
    ("CCBot", &["https://index.commoncrawl.org/ccbot.json"]),
    ("AhrefsBot", &["https://api.ahrefs.com/v3/public/crawler-ip-ranges"]),
    ("SeznamBot", &["https://search.seznam.cz/ipranges/seznambot.json"]),
    ("Naver Yeti", &["https://searchadvisor.naver.com/doc/naverbot.json"]),
    ("Qwant", &["https://help.qwant.com/qwantbot.json"]),
    ("MojeekBot", &["https://www.mojeek.com/mojeekbot.json"]),
    ("TelegramBot", &["https://core.telegram.org/resources/cidr.txt"]),
];
/// Ranges written in the operator's documentation (nothing to fetch).
pub const STATIC_NETS: &[(&str, &[&str])] = &[("Twitterbot", &["199.16.156.0/22", "199.59.148.0/22", "192.133.76.0/22"])];
/// Checker whose reverse names cannot be trusted but which come from one operator's network.
pub const ASN_VERIFY: &[(&str, &str)] = &[("facebookexternalhit", "AS32934"), ("Twitterbot", "AS13414")];

static CLAIMS: LazyLock<Vec<Regex>> = LazyLock::new(|| BOTS.iter().map(|(_, rx, _)| Regex::new(&format!("(?i){rx}")).expect("pattern")).collect());

/// The bot a user agent claims to be: its place in `BOTS`.
pub fn claim(ua: &str) -> Option<usize> {
    if ua.is_empty() || ua == "-" {
        return None;
    }
    CLAIMS.iter().position(|rx| rx.is_match(ua).unwrap_or(false))
}

fn suffix_ok(host: &str, suffixes: &[&str]) -> bool {
    !host.is_empty() && suffixes.iter().any(|s| host == *s || host.ends_with(&format!(".{s}")))
}

/// `Naver Yeti` → `naver-yeti`.
pub fn key_of(name: &str) -> String {
    let mut out = String::new();
    for c in name.to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

/// A range as the list file holds it: `address/length`, the address without bits below the prefix. Ranges wider
/// than /12 (IPv6 /24) are not taken: no crawler has that many addresses, the list is wrong or tampered with.
fn sane(nets: &[String]) -> Vec<String> {
    nets.iter().filter_map(|n| Net::parse(n)).filter(|n| u32::from(n.len) >= if n.first.is_ipv4() { 12 } else { 24 }).map(|n| format!("{}/{}", n.first, n.len)).collect()
}

/// A fetched list → (ranges, the list's own date).
fn parse_feed(bytes: &[u8]) -> Result<(Vec<String>, Option<String>), String> {
    let text = String::from_utf8_lossy(bytes);
    if !text.trim_start().starts_with('{') {
        return Ok((text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_string).collect(), None));
    }
    let d: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let nets = d["prefixes"].as_array().into_iter().flatten().filter_map(|p| p["ipv4Prefix"].as_str().filter(|s| !s.is_empty()).or(p["ipv6Prefix"].as_str().filter(|s| !s.is_empty()))).map(str::to_string).collect();
    let created = d["creationTime"].as_str().filter(|s| !s.is_empty()).map(str::to_string).or_else(|| {
        let ts = &d["creationTimestampSecond"];
        let secs: i64 = ts.as_i64().or_else(|| ts.as_str().filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).and_then(|s| s.parse().ok()))?;
        Some(jiff::Timestamp::from_second(secs).ok()?.strftime("%Y-%m-%dT%H:%M:%SZ").to_string())
    });
    Ok((nets, created))
}

#[derive(Clone)]
pub struct Entry {
    /// the bot it was looked up for: its place in `BOTS`
    pub claimed: Option<usize>,
    pub host: String,
    pub confirmed: bool,
    pub checked: f64,
}

#[derive(Default)]
struct Inner {
    known: HashMap<Box<str>, Entry>,
    asked: HashSet<Box<str>>,
    retry: HashMap<Box<str>, f64>,
    feeds: HashMap<&'static str, NetSet>,
    /// the same ranges as text, in the order of `BOTS`
    listed: Vec<(usize, Vec<String>)>,
    /// bot → {updated, tried, err, created, n}
    meta: Map<String, Value>,
    /// (when done, how long in ms, ok | fake | retry | err, bot)
    done: VecDeque<(f64, i64, &'static str, &'static str)>,
    last_check: Option<f64>,
    last_error: Option<(String, f64)>,
}

pub struct Checker {
    file: PathBuf,
    inner: Mutex<Inner>,
    queue: mpsc::Sender<(String, usize)>,
    waiting: tokio::sync::Mutex<mpsc::Receiver<(String, usize)>>,
    fetching: tokio::sync::Mutex<()>,
    resolver: crate::dns::Resolver,
    http: reqwest::Client,
    /// `SP_BOTFEEDS_FROM`: a base address the lists are fetched from instead (`<base>/<bot key>/<n>`), for the tests
    from: Option<String>,
}

fn round_half_even(x: f64) -> i64 {
    let (f, r) = (x.floor(), x - x.floor());
    (if r > 0.5 || (r == 0.5 && f as i64 % 2 != 0) { f + 1.0 } else { f }) as i64
}

impl Checker {
    pub fn new(base: &std::path::Path) -> Checker {
        let (queue, waiting) = mpsc::channel(WAITING);
        Checker {
            file: base.join("botfeeds.json"),
            inner: Mutex::default(),
            queue,
            waiting: tokio::sync::Mutex::new(waiting),
            fetching: tokio::sync::Mutex::new(()),
            resolver: crate::dns::Resolver::system(),
            http: reqwest::Client::builder().user_agent(AGENT).timeout(Duration::from_secs(20)).build().unwrap_or_default(),
            from: std::env::var("SP_BOTFEEDS_FROM").ok().map(|s| s.trim_end_matches('/').to_string()),
        }
    }

    #[track_caller]
    fn inner(&self) -> crate::lock::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ---------- the published lists ----------

    /// (bot → ranges, bot → {updated, tried, err, created, n}, when the file was written)
    fn read_file(&self) -> (IndexMap<String, Vec<String>>, Map<String, Value>, f64) {
        let d: Value = std::fs::read(&self.file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
        let raw: IndexMap<String, Vec<String>> = d["feeds"].as_object().into_iter().flatten().map(|(k, v)| (k.clone(), v.as_array().into_iter().flatten().filter_map(|n| n.as_str().map(str::to_string)).collect())).collect();
        let mut meta = d["meta"].as_object().cloned().unwrap_or_default();
        if meta.is_empty() && crate::setup::truthy(&d["updated"]) {
            meta = raw.iter().map(|(k, v)| (k.clone(), json!({"updated": d["updated"], "n": v.len()}))).collect();
        }
        (raw, meta, d["updated"].as_f64().unwrap_or(0.0))
    }

    fn set_feeds(&self, raw: &IndexMap<String, Vec<String>>) {
        let (mut feeds, mut listed): (HashMap<&'static str, NetSet>, Vec<(usize, Vec<String>)>) = Default::default();
        for (bot, (name, _, _)) in BOTS.iter().enumerate() {
            let fixed = STATIC_NETS.iter().find(|(n, _)| n == name).map_or(&[][..], |(_, nets)| *nets);
            let mut nets = raw.get(*name).cloned().unwrap_or_default();
            nets.extend(fixed.iter().map(|n| n.to_string()));
            let mut seen = HashSet::new();
            nets.retain(|n| seen.insert(n.clone()));
            if !nets.is_empty() {
                feeds.insert(name, NetSet::new(nets.iter().map(String::as_str)));
                listed.push((bot, nets));
            }
        }
        let mut g = self.inner();
        (g.feeds, g.listed) = (feeds, listed);
    }

    /// Fetches the lists (of one bot, or of all). A bot whose list cannot be fetched keeps the one it had.
    pub async fn refresh_feeds(&self, only: Option<&str>) {
        let _one = self.fetching.lock().await;
        let (mut raw, mut meta, _) = self.read_file();
        for (name, urls) in FEEDS.iter().filter(|(n, _)| only.is_none_or(|o| o == *n)) {
            let (mut nets, mut err, mut created) = (Vec::new(), None, None);
            for (i, url) in urls.iter().enumerate() {
                let from = self.from.as_ref().map_or_else(|| url.to_string(), |b| format!("{b}/{}/{i}", key_of(name)));
                let got: Result<(Vec<String>, Option<String>), String> = async {
                    let r = self.http.get(&from).send().await.map_err(|e| e.without_url().to_string())?;
                    if !r.status().is_success() {
                        return Err(format!("HTTP {}", r.status().as_u16()));
                    }
                    let body = r.bytes().await.map_err(|e| e.without_url().to_string())?;
                    parse_feed(&body[..body.len().min(8 << 20)])
                }
                .await;
                match got {
                    Ok((more, date)) => {
                        nets.extend(more);
                        created = created.or(date);
                    }
                    Err(e) => {
                        let host = url.split('/').nth(2).unwrap_or(url);
                        eprintln!("serverperimeter: bot address list not fetched ({url}): {e}");
                        err = Some(format!("{host}: {e}"));
                    }
                }
            }
            let nets = sane(&nets);
            let now = crate::db::now();
            let m = meta.entry(name.to_string()).or_insert_with(|| json!({}));
            if !m.is_object() {
                *m = json!({});
            }
            m["tried"] = json!(now);
            if err.is_none() && !nets.is_empty() {
                (m["updated"], m["err"], m["created"], m["n"]) = (json!(now), Value::Null, json!(created), json!(nets.len()));
                raw.insert(name.to_string(), nets);
            } else {
                m["err"] = json!(err.unwrap_or_else(|| "liste boş".into()));
            }
        }
        self.set_feeds(&raw);
        self.inner().meta = meta.clone();
        let feeds: Map<String, Value> = raw.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
        let text = json!({"updated": crate::db::now(), "feeds": feeds, "meta": meta}).to_string();
        let tmp = self.file.with_extension("json.tmp");
        if let Err(e) = std::fs::write(&tmp, text).and_then(|_| std::fs::rename(&tmp, &self.file)) {
            eprintln!("serverperimeter: {}: {e}", self.file.display());
        }
        let sizes: Vec<String> = raw.iter().map(|(k, v)| format!("{k} {}", v.len())).collect();
        eprintln!("serverperimeter: bot address lists: {}", sizes.join(", "));
    }

    // ---------- the answer ----------

    pub fn verified(e: &Entry, bot: usize) -> bool {
        e.confirmed && suffix_ok(&e.host, BOTS[bot].2)
    }

    /// The bot whose network an address belongs to, whatever it claimed to be.
    pub fn genuine(e: &Entry) -> Option<usize> {
        BOTS.iter().position(|b| e.confirmed && suffix_ok(&e.host, b.2))
    }

    /// What the name servers said within the last day, by address.
    pub fn known(&self) -> Vec<(Box<str>, Entry)> {
        let now = crate::db::now();
        let mut v: Vec<(Box<str>, Entry)> = self.inner().known.iter().filter(|(_, e)| now - e.checked <= TTL).map(|(ip, e)| (ip.clone(), e.clone())).collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    /// The published ranges of every bot that has a list.
    pub fn listed(&self) -> Vec<(usize, Vec<String>)> {
        self.inner().listed.clone()
    }

    /// How many ranges a bot's list has, and how its last fetch went.
    pub fn list_state(&self, bot: usize) -> (usize, Value) {
        let g = self.inner();
        (g.listed.iter().find(|l| l.0 == bot).map_or(0, |l| l.1.len()), g.meta.get(BOTS[bot].0).cloned().unwrap_or(Value::Null))
    }

    pub fn on_list(&self, bot: usize, ip: &str) -> bool {
        ip.parse().is_ok_and(|a| self.inner().feeds.get(BOTS[bot].0).is_some_and(|s| s.contains(a)))
    }

    /// The bots whose published ranges share an address with a network.
    pub fn overlapping(&self, net: &Net) -> Vec<&'static str> {
        let g = self.inner();
        BOTS.iter().map(|b| b.0).filter(|n| g.feeds.get(n).is_some_and(|s| s.overlaps(net))).collect()
    }

    /// (the bot the user agent claims, whether the address is that bot's: yes, no, or not known yet).
    pub fn status(&self, ip: &str, ua: &str) -> (Option<&'static str>, Option<bool>) {
        self.look(ip, ua, true)
    }

    /// `ask`: an address not known yet is looked up, which in the end may allow or deny it. Without it nothing
    /// follows from asking.
    pub fn look(&self, ip: &str, ua: &str, ask: bool) -> (Option<&'static str>, Option<bool>) {
        let Some(bot) = claim(ua) else { return (None, None) };
        (Some(BOTS[bot].0), self.look_as(ip, bot, ask))
    }

    /// The same for a claim that is known already.
    pub fn look_as(&self, ip: &str, bot: usize, ask: bool) -> Option<bool> {
        let (name, _, suffixes) = BOTS[bot];
        let now = crate::db::now();
        let answer = {
            let g = self.inner();
            let listed = g.feeds.get(name);
            if listed.is_some_and(|s| ip.parse().is_ok_and(|a| s.contains(a))) {
                Some(Some(true))
            } else if suffixes.is_empty() {
                // a bot known by its list alone: not on it is a forgery (not known while there is no list)
                Some(listed.map(|_| false))
            } else {
                g.known.get(ip).filter(|e| now - e.checked <= TTL).map(|e| Some(Self::verified(e, bot)))
            }
        };
        match answer {
            Some(a) => a,
            None => {
                if ask {
                    self.enqueue(ip, bot);
                }
                None
            }
        }
    }

    pub fn enqueue(&self, ip: &str, bot: usize) {
        if ip.is_empty() {
            return;
        }
        let now = crate::db::now();
        let mut g = self.inner();
        if g.asked.contains(ip) || g.retry.get(ip).is_some_and(|t| *t > now) {
            return;
        }
        if self.queue.try_send((ip.to_string(), bot)).is_ok() {
            g.asked.insert(ip.into());
        }
    }

    /// The operator of an address (for the two bots verified by it).
    fn operator_of(app: &App, ip: &str) -> Option<String> {
        runtime_value(app, "asn_map", ip)
    }

    async fn check(&self, app: &Arc<App>, ip: &str, bot: usize) {
        let started = std::time::Instant::now();
        let (name, _, suffixes) = BOTS[bot];
        let found = match ip.parse::<IpAddr>() {
            Ok(a) => self.resolver.name_of(a).await,
            Err(_) => Some((String::new(), false)),
        };
        let (mut host, mut confirmed, mut certain) = match found {
            Some((h, c)) => (h, c, true),
            None => (String::new(), false, false),
        };
        if let Some((_, want)) = ASN_VERIFY.iter().find(|(n, _)| *n == name).filter(|_| !suffix_ok(&host, suffixes)) {
            let (a, addr) = (app.clone(), ip.to_string());
            if tokio::task::spawn_blocking(move || Self::operator_of(&a, &addr)).await.ok().flatten().as_deref() == Some(*want) {
                (host, confirmed, certain) = (format!("asn:{want}"), true, true);
            }
        }
        let (now, took) = (crate::db::now(), started.elapsed().as_millis() as i64);
        let mut g = self.inner();
        g.last_check = Some(now);
        let outcome = if !certain {
            g.retry.insert(ip.into(), now + RETRY);
            g.last_error = Some((format!("{ip} ({name}): DNS geçici hata, 10 dk sonra yeniden"), now));
            "retry"
        } else {
            let e = Entry { claimed: Some(bot), host, confirmed, checked: now };
            let ok = Self::verified(&e, bot);
            drop(g);
            let _ = app.db.conn().execute(
                "INSERT INTO bot_rdns(ip, claimed, host, fcrdns, checked) VALUES (?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET claimed=excluded.claimed, host=excluded.host, fcrdns=excluded.fcrdns, checked=excluded.checked",
                rusqlite::params![ip, name, e.host, e.confirmed as i64, now],
            );
            g = self.inner();
            g.known.insert(ip.into(), e.clone());
            // may write a rule, which takes its time
            let (a, addr) = (app.clone(), ip.to_string());
            tokio::task::spawn_blocking(move || crate::botpolicy::checked(&a, &addr, &e, bot));
            if ok { "ok" } else { "fake" }
        };
        if g.done.len() >= 20000 {
            g.done.pop_front();
        }
        g.done.push_back((now, took, outcome, name));
    }

    async fn worker(app: Arc<App>) {
        let me = &app.botcheck;
        loop {
            let Some((ip, bot)) = me.waiting.lock().await.recv().await else { return };
            me.check(&app, &ip, bot).await;
            me.inner().asked.remove(ip.as_str());
        }
    }

    pub fn queue_status(&self) -> Value {
        let now = crate::db::now();
        let g = self.inner();
        let recent: Vec<&(f64, i64, &str, &str)> = g.done.iter().filter(|x| now - x.0 <= 3600.0).collect();
        let count = |kind: &str| recent.iter().filter(|x| x.2 == kind).count();
        let answered: Vec<i64> = recent.iter().filter(|x| matches!(x.2, "ok" | "fake")).map(|x| x.1).collect();
        let mut by_bot: IndexMap<&str, u64> = IndexMap::new();
        for x in &recent {
            *by_bot.entry(x.3).or_insert(0) += 1;
        }
        let mut by_bot: Vec<(&str, u64)> = by_bot.into_iter().collect();
        by_bot.sort_by(|a, b| b.1.cmp(&a.1));
        let mut pending: Vec<&str> = g.asked.iter().map(|s| &**s).collect();
        pending.sort_unstable();
        pending.truncate(30);
        json!({
            "pending": self.queue.max_capacity() - self.queue.capacity(), "inflight": g.asked.len(), "retry": g.retry.len(), "workers": WORKERS,
            "cache": g.known.len(), "last_check": g.last_check, "checks_1h": answered.len(),
            "ok_1h": count("ok"), "fake_1h": count("fake"), "retry_1h": count("retry"), "errors_1h": count("err"),
            "avg_ms": (!answered.is_empty()).then(|| round_half_even(answered.iter().sum::<i64>() as f64 / answered.len() as f64)),
            "last_error": g.last_error.as_ref().map(|e| &e.0), "last_error_ts": g.last_error.as_ref().map(|e| e.1),
            "by_bot_1h": by_bot.iter().take(12).map(|(b, n)| json!({"bot": b, "n": n})).collect::<Vec<_>>(), "pending_ips": pending,
        })
    }

    fn cleanup(&self, app: &App) {
        let now = crate::db::now();
        {
            let mut g = self.inner();
            g.known.retain(|_, e| now - e.checked <= TTL);
            g.retry.retain(|_, t| *t > now);
        }
        let _ = app.db.conn().execute("DELETE FROM bot_rdns WHERE checked <= ?", [now - TTL]);
    }

}

/// How a bot is verified: by its published addresses, its reverse names, both, or not at all.
pub fn method_of(name: &str) -> &'static str {
    let Some((_, _, suffixes)) = BOTS.iter().find(|b| b.0 == name) else { return "none" };
    let listed = FEEDS.iter().any(|f| f.0 == name) || STATIC_NETS.iter().any(|f| f.0 == name);
    match (listed, suffixes.iter().any(|s| !s.starts_with("asn:"))) {
        (true, true) => "both",
        (true, false) => "ip",
        (false, true) => "rdns",
        _ => "none",
    }
}

/// What one of HAProxy's own maps (`asn_map`, `geoip_map`) says of an address.
pub fn runtime_value(app: &App, map: &str, ip: &str) -> Option<String> {
    app.writer.maps.socket.lookup(app.cfg.get(map), ip)
}

/// What a map HAProxy has loaded (`file`: its path) answers to a key.
pub fn map_value(app: &App, file: &str, key: &str) -> Option<String> {
    app.writer.maps.socket.lookup(file, key)
}

/// Reads what is kept from before and starts the look-ups, the watch on the traffic and the daily fetch.
pub fn start(app: &Arc<App>) {
    let me = &app.botcheck;
    let now = crate::db::now();
    {
        let mut g = me.inner();
        let c = app.db.conn();
        let _ = c.execute("CREATE TABLE IF NOT EXISTS bot_rdns (ip TEXT PRIMARY KEY, claimed TEXT, host TEXT NOT NULL DEFAULT '', fcrdns INTEGER NOT NULL, checked REAL NOT NULL)", []);
        if let Ok(mut q) = c.prepare("SELECT ip, host, fcrdns, checked, claimed FROM bot_rdns WHERE checked > ?") {
            let rows = q.query_map([now - TTL], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, i64>(2)?, r.get::<_, f64>(3)?, r.get::<_, Option<String>>(4)?)));
            for (ip, host, fc, checked, claimed) in rows.into_iter().flatten().flatten() {
                let claimed = claimed.and_then(|c| BOTS.iter().position(|b| b.0 == c));
                g.known.insert(ip.into(), Entry { claimed, host: host.unwrap_or_default(), confirmed: fc != 0, checked });
            }
        };
    }
    let (raw, meta, _) = me.read_file();
    me.set_feeds(&raw);
    me.inner().meta = meta;
    for _ in 0..WORKERS {
        tokio::spawn(Checker::worker(app.clone()));
    }
    let feed = app.clone();
    std::thread::spawn(move || {
        let own: HashSet<String> = feed.log.own_ips().iter().map(|s| s.to_string()).collect();
        let mut rx = feed.log.subscribe();
        loop {
            match rx.blocking_recv() {
                Ok(e) if !own.contains(&*e.ip) => {
                    feed.botcheck.status(&e.ip, &e.ua);
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                _ => {}
            }
        }
    });
    let keeper = app.clone();
    tokio::spawn(async move {
        let mut cleaned = crate::db::now();
        loop {
            if crate::db::now() - keeper.botcheck.read_file().2 > FEED_EVERY {
                keeper.botcheck.refresh_feeds(None).await;
                keeper.botpolicy.wake();
            }
            if crate::db::now() - cleaned >= 600.0 {
                cleaned = crate::db::now();
                let a = keeper.clone();
                let _ = tokio::task::spawn_blocking(move || a.botcheck.cleanup(&a)).await;
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims() {
        let name = |ua: &str| claim(ua).map(|i| BOTS[i].0);
        assert_eq!(name("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"), Some("Googlebot"));
        assert_eq!(name("Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"), Some("Bingbot"));
        assert_eq!(name("mozilla/5.0 (compatible; YANDEXBOT/3.0)"), Some("YandexBot"), "case does not matter");
        assert_eq!(name("Mozilla/5.0 (compatible; Yeti/1.1; +https://naver.me/spd)"), Some("Naver Yeti"));
        assert_eq!(name("Twitterbot/1.0"), Some("Twitterbot"));
        assert_eq!(name("TelegramBot (like Twitterbot)"), Some("TelegramBot"), "the first that matches, and not Twitter's");
        assert_eq!(name("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)"), Some("OpenAI"));
        assert_eq!((name("Mozilla/5.0 Chrome/125"), name("-"), name("")), (None, None, None));
    }

    #[test]
    fn lists_are_read_and_cleaned() {
        let google = br#"{"creationTime": "2026-12-24T15:55:53.000000", "prefixes": [{"ipv6Prefix": "2001:4860:4801:10::/64"}, {"ipv4Prefix": "66.249.64.0/27"}, {"ipv4Prefix": ""}]}"#;
        assert_eq!(parse_feed(google).unwrap(), (vec!["2001:4860:4801:10::/64".to_string(), "66.249.64.0/27".into()], Some("2026-12-24T15:55:53.000000".into())));
        let stamped = br#"{"creationTimestampSecond": "1704276000", "prefixes": []}"#;
        assert_eq!(parse_feed(stamped).unwrap().1.as_deref(), Some("2024-01-03T10:00:00Z"));
        assert_eq!(parse_feed(b"# Telegram\n91.108.4.0/22\n\n 2001:67c:4e8::/48 \n").unwrap().0, ["91.108.4.0/22", "2001:67c:4e8::/48"]);
        assert!(parse_feed(b"{ broken").is_err());
        // a single address gets its length, host bits go, too wide a range and nonsense are dropped
        assert_eq!(sane(&["66.249.64.5/27".into(), "1.2.3.4".into(), "10.0.0.0/8".into(), "2a00::/16".into(), "x".into(), "2001:4860:4801:10::/64".into()]), ["66.249.64.0/27", "1.2.3.4/32", "2001:4860:4801:10::/64"]);
        assert_eq!((key_of("Naver Yeti"), key_of("facebookexternalhit"), key_of("OpenAI")), ("naver-yeti".to_string(), "facebookexternalhit".to_string(), "openai".to_string()));
    }

    #[test]
    fn what_is_known_of_an_address() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let b = Checker::new(std::path::Path::new("/nonexistent"));
        let google = "Mozilla/5.0 (compatible; Googlebot/2.1)";
        let raw: IndexMap<String, Vec<String>> = [("Googlebot".to_string(), vec!["66.249.64.0/19".to_string()]), ("OpenAI".to_string(), vec!["20.171.0.0/16".to_string()])].into_iter().collect();
        b.set_feeds(&raw);
        assert_eq!(b.status("66.249.66.1", google), (Some("Googlebot"), Some(true)), "on the published list");
        assert_eq!(b.status("203.0.113.9", "GPTBot/1.2"), (Some("OpenAI"), Some(false)), "a bot known by its list alone");
        assert_eq!(b.status("203.0.113.9", "ClaudeBot/1.0"), (Some("ClaudeBot"), None), "its list is not there");
        assert_eq!(b.status("199.16.156.9", "Twitterbot/1.0"), (Some("Twitterbot"), Some(true)), "the ranges of the documentation");
        assert_eq!(b.status("203.0.113.9", "Mozilla/5.0 Chrome"), (None, None));
        // not known: queued once, answered later
        assert_eq!(b.status("203.0.113.9", google), (Some("Googlebot"), None));
        assert_eq!(b.status("203.0.113.9", google), (Some("Googlebot"), None));
        assert_eq!(b.queue_status()["pending"], 1);
        let known = |host: &str, confirmed| Entry { claimed: Some(0), host: host.into(), confirmed, checked: crate::db::now() };
        b.inner().known.insert("203.0.113.9".into(), known("crawl-203-0-113-9.googlebot.com", true));
        b.inner().known.insert("203.0.113.10".into(), known("crawl.googlebot.com.evil.example", true));
        b.inner().known.insert("203.0.113.11".into(), known("crawl-1.googlebot.com", false));
        assert_eq!((b.status("203.0.113.9", google).1, b.status("203.0.113.10", google).1, b.status("203.0.113.11", google).1), (Some(true), Some(false), Some(false)));
        assert_eq!(b.status("203.0.113.9", "bingbot/2.0").1, Some(false), "Google's address claiming to be Bing");
        let fb = Entry { claimed: claim("facebookexternalhit"), host: "asn:AS32934".into(), confirmed: true, checked: crate::db::now() };
        b.inner().known.insert("203.0.113.12".into(), fb);
        assert_eq!(b.status("203.0.113.12", "facebookexternalhit/1.1").1, Some(true), "verified by the operator of the address");
    }

}
