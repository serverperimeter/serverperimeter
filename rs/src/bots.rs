//! Which crawler a request claims to be, and whether the claim holds.
//!
//! A claim is verified by the operator's published address list where there is one, otherwise by reverse DNS that
//! resolves forward again to the same address and ends in one of the operator's domains.
//!
//! `botcheck` does the DNS work and downloads the lists; this module reads the results: the
//! `bot_rdns` table and the list cache file.

use crate::db::Db;
use crate::netset::NetSet;
use std::collections::HashMap;
use std::net::IpAddr;
use crate::lock::Mutex;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime};

/// A reverse DNS answer is trusted for a day.
const TTL: f64 = 86400.0;

/// Name, user agent pattern, reverse DNS suffixes. Order matters: the first match wins (Telegram's user agent reads
/// "TelegramBot (like TwitterBot)"). No suffixes: only the published address list verifies the crawler.
const BOTS: [(&str, &str, &[&str]); 21] = [
    ("Googlebot", r"Googlebot|AdsBot-Google|Mediapartners-Google|Google-InspectionTool|GoogleOther|Storebot-Google", &["googlebot.com", "google.com"]),
    ("Bingbot", r"bingbot|msnbot|BingPreview|adidxbot", &["search.msn.com"]),
    ("YandexBot", r"\bYandex[A-Za-z]*/\d", &["yandex.ru", "yandex.net", "yandex.com"]),
    ("Applebot", r"Applebot", &["applebot.apple.com"]),
    ("DuckDuckBot", r"DuckDuckBot|DuckDuckGo-Favicons-Bot", &["duckduckgo.com"]),
    ("Baiduspider", r"Baiduspider", &["baidu.com", "baidu.jp"]),
    ("facebookexternalhit", r"facebookexternalhit", &["facebook.com", "fbsv.net", "asn:AS32934"]),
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

/// Ranges written in the operator's documentation; there is no list to download.
const STATIC_NETS: [(&str, &[&str]); 1] = [("Twitterbot", &["199.16.156.0/22", "199.59.148.0/22", "192.133.76.0/22"])];

static PATTERNS: LazyLock<Vec<(&'static str, fancy_regex::Regex)>> =
    LazyLock::new(|| BOTS.iter().map(|(name, rx, _)| (*name, fancy_regex::Regex::new(&format!("(?i){rx}")).expect("crawler pattern"))).collect());

fn suffixes(name: &str) -> &'static [&'static str] {
    BOTS.iter().find(|(n, _, _)| *n == name).map_or(&[], |(_, _, s)| s)
}

fn suffix_ok(host: &str, list: &[&str]) -> bool {
    !host.is_empty() && list.iter().any(|s| host == *s || host.strip_suffix(s).is_some_and(|rest| rest.ends_with('.')))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub claimed: Option<&'static str>,
    /// `None`: not known yet (not looked up, or the address list is not loaded).
    pub verified: Option<bool>,
}

impl Status {
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({"claimed": self.claimed, "verified": self.verified})
    }
}

struct Looked {
    host: String,
    forward: bool,
    checked: f64,
}

#[derive(Default)]
struct State {
    claims: HashMap<String, Option<&'static str>>,
    lists: Arc<HashMap<String, NetSet>>,
    lists_stamp: Option<SystemTime>,
    lists_read: Option<Instant>,
    looked: HashMap<String, Looked>,
    looked_upto: f64,
    looked_read: Option<Instant>,
}

pub struct Bots {
    cache: std::path::PathBuf,
    state: Mutex<State>,
}

/// The crawler a user agent claims to be.
pub fn claim_of(ua: &str) -> Option<&'static str> {
    if ua.is_empty() || ua == "-" {
        return None;
    }
    PATTERNS.iter().find(|(_, rx)| rx.is_match(ua).unwrap_or(false)).map(|(name, _)| *name)
}

/// Does this user agent claim to be `name`?
pub fn claim_of_known(ua: &str, name: &str) -> bool {
    PATTERNS.iter().find(|(n, _)| *n == name).is_some_and(|(_, rx)| rx.is_match(ua).unwrap_or(false))
}

fn read_lists(path: &std::path::Path) -> HashMap<String, NetSet> {
    let raw: serde_json::Value = std::fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    let mut merged: HashMap<String, Vec<String>> = HashMap::new();
    for (name, nets) in raw.get("feeds").and_then(|f| f.as_object()).into_iter().flatten() {
        let nets: Vec<String> = nets.as_array().into_iter().flatten().filter_map(|n| n.as_str().map(str::to_string)).collect();
        if !nets.is_empty() && BOTS.iter().any(|(n, _, _)| n == name) {
            merged.insert(name.clone(), nets);
        }
    }
    for (name, nets) in STATIC_NETS {
        merged.entry(name.to_string()).or_default().extend(nets.iter().map(|n| n.to_string()));
    }
    merged.into_iter().map(|(name, nets)| (name, NetSet::new(nets.iter().map(String::as_str)))).collect()
}

impl Bots {
    pub fn new(cache: std::path::PathBuf) -> Bots {
        Bots { cache, state: Mutex::default() }
    }

    /// Picks up what was written since the last look: the list file when it changed, new lookups.
    fn refresh(&self, s: &mut State, db: &Db) {
        if s.lists_read.map_or(true, |t| t.elapsed() >= Duration::from_secs(30)) {
            s.lists_read = Some(Instant::now());
            let stamp = std::fs::metadata(&self.cache).and_then(|m| m.modified()).ok();
            if stamp != s.lists_stamp || s.lists.is_empty() {
                s.lists = Arc::new(read_lists(&self.cache));
                s.lists_stamp = stamp;
            }
        }
        if s.looked_read.map_or(true, |t| t.elapsed() >= Duration::from_secs(3)) {
            s.looked_read = Some(Instant::now());
            let since = if s.looked_upto > 0.0 { s.looked_upto } else { crate::db::now() - TTL };
            let c = db.conn();
            let rows: rusqlite::Result<Vec<(String, Option<String>, i64, f64)>> = c
                .prepare_cached("SELECT ip, host, fcrdns, checked FROM bot_rdns WHERE checked > ?1")
                .and_then(|mut q| q.query_map([since], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect());
            match rows {
                Ok(rows) => {
                    for (ip, host, forward, checked) in rows {
                        s.looked_upto = s.looked_upto.max(checked);
                        s.looked.insert(ip, Looked { host: host.unwrap_or_default(), forward: forward != 0, checked });
                    }
                }
                // the table appears with the first lookup stored
                Err(e) => eprintln!("serverperimeter: crawler lookups not read: {e}"),
            }
        }
    }

    /// The claim of each (address, user agent) pair and whether it holds, in the order given.
    pub fn status_many<'a>(&self, db: &Db, pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<Status> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.refresh(&mut s, db);
        let now = crate::db::now();
        pairs
            .into_iter()
            .map(|(ip, ua)| {
                if s.claims.len() > 50_000 {
                    s.claims.clear();
                }
                let claimed = match s.claims.get(ua) {
                    Some(c) => *c,
                    None => {
                        let c = claim_of(ua);
                        s.claims.insert(ua.to_string(), c);
                        c
                    }
                };
                let Some(name) = claimed else { return Status { claimed: None, verified: None } };
                let list = s.lists.get(name);
                if let (Some(list), Ok(addr)) = (list, ip.parse::<IpAddr>()) {
                    if list.contains(addr) {
                        return Status { claimed, verified: Some(true) };
                    }
                }
                let sfx = suffixes(name);
                if sfx.is_empty() {
                    // only the address list can verify this crawler: not on it is a false claim
                    return Status { claimed, verified: list.map(|_| false) };
                }
                let verified = s.looked.get(ip).filter(|l| now - l.checked <= TTL).map(|l| l.forward && suffix_ok(&l.host, sfx));
                Status { claimed, verified }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims() {
        assert_eq!(claim_of("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"), Some("Googlebot"));
        assert_eq!(claim_of("mozilla/5.0 (compatible; BINGBOT/2.0)"), Some("Bingbot"));
        assert_eq!(claim_of("TelegramBot (like TwitterBot)"), Some("TelegramBot"));
        assert_eq!(claim_of("something (like Twitterbot)"), None, "only naming Twitterbot as a comparison is not a claim");
        assert_eq!(claim_of("Twitterbot/1.0"), Some("Twitterbot"));
        assert_eq!(claim_of("Mozilla/5.0 (compatible; YandexBot/3.0)"), Some("YandexBot"));
        assert_eq!(claim_of("Mozilla/5.0 Yandex"), None);
        assert_eq!((claim_of(""), claim_of("-"), claim_of("Mozilla/5.0 (Windows NT 10.0) Chrome/120")), (None, None, None));
    }

    #[test]
    fn reverse_names() {
        assert!(suffix_ok("crawl-66-249-66-1.googlebot.com", suffixes("Googlebot")) && suffix_ok("google.com", suffixes("Googlebot")));
        assert!(!suffix_ok("evilgooglebot.com", suffixes("Googlebot")) && !suffix_ok("googlebot.com.evil.example", suffixes("Googlebot")));
        assert!(!suffix_ok("", suffixes("Googlebot")) && !suffix_ok("x.openai.com", suffixes("OpenAI")));
    }

    #[test]
    fn verification() {
        let dir = std::env::temp_dir().join(format!("gw-bots-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("lists.json"), r#"{"feeds": {"Googlebot": ["66.249.64.0/19"], "OpenAI": ["20.15.240.64/28"], "Unknown": ["1.0.0.0/8"], "Bingbot": []}}"#).unwrap();
        let db = Db::open(dir.join("t.db").to_str().unwrap()).unwrap();
        db.conn().execute_batch("CREATE TABLE bot_rdns (ip TEXT PRIMARY KEY, claimed TEXT, host TEXT NOT NULL DEFAULT '', fcrdns INTEGER NOT NULL, checked REAL NOT NULL)").unwrap();
        let t = crate::db::now();
        for (ip, host, forward, age) in [
            ("40.77.167.1", "msnbot-40-77-167-1.search.msn.com", 1, 10.0),
            ("40.77.167.2", "msnbot-40-77-167-2.search.msn.com", 0, 10.0),
            ("203.0.113.3", "host3.example.net", 1, 10.0),
            ("40.77.167.4", "msnbot-40-77-167-4.search.msn.com", 1, 90000.0),
        ] {
            db.conn().execute("INSERT INTO bot_rdns VALUES (?1, 'Bingbot', ?2, ?3, ?4)", (ip, host, forward, t - age)).unwrap();
        }
        let bots = Bots::new(dir.join("lists.json"));
        let (g, b, o) = ("Googlebot/2.1", "bingbot/2.0", "GPTBot/1.0");
        let got = bots.status_many(
            &db,
            [("66.249.66.1", g), ("203.0.113.9", g), ("40.77.167.1", b), ("40.77.167.2", b), ("203.0.113.3", b), ("40.77.167.4", b), ("20.15.240.70", o), ("203.0.113.9", o), ("199.16.156.9", "Twitterbot/1.0"), ("203.0.113.9", "curl/8"), ("1.2.3.4", "TelegramBot")],
        );
        let v: Vec<Option<bool>> = got.iter().map(|s| s.verified).collect();
        assert_eq!(
            v,
            [Some(true), None, Some(true), Some(false), Some(false), None, Some(true), Some(false), Some(true), None, None],
            "list hit; not looked up yet; name and forward match; forward fails; foreign name; lookup too old; list hit; list-only miss; documented range; no claim; list-only without a list"
        );
        assert_eq!((got[9].claimed, got[10].claimed), (None, Some("TelegramBot")));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
