//! The sites this server hosts, and how each is doing.
//!
//! The list comes from the first source that has any:
//!   cpanel    the control panel's domain file: name, account and folder
//!   settings  names the administrator typed (`*.example.com` covers sub-domains)
//!   web       the virtual hosts of the web server on this machine
//!   traffic   names that got successful answers in the last 7 days
//!
//! A name that only shows up in traffic is not a site while a list of virtual hosts exists: a foreign name pointed at
//! the server gets answers too.

use crate::collector::Event;
use crate::db::Db;
use indexmap::IndexMap;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use crate::lock::Mutex;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

pub const TRAFFIC_DAYS: i64 = 7;
/// A name is a site when successful answers were seen in this many different hours …
const TRAFFIC_HOURS: i64 = 3;
/// … or this many in total (a new installation need not wait for hours).
const TRAFFIC_OK: i64 = 50;
const TRAFFIC_MAX: usize = 500;

/// The last label cannot be a number: an address is not a site.
static HOST: LazyLock<Regex> = LazyLock::new(|| {
    let label = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
    Regex::new(&format!(r"^(?:\*\.)?(?:{label}\.)+{label}$")).expect("pattern")
});

pub fn valid(host: &str) -> bool {
    host.len() <= 253 && HOST.is_match(host) && !host.rsplit('.').next().is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()))
}

/// A Host header → lower case, without port and trailing dot.
fn bare(host: &str) -> String {
    let h = host.trim().to_lowercase();
    let h = if h.matches(':').count() == 1 { h.split(':').next().unwrap_or("").to_string() } else { h };
    h.trim_end_matches('.').to_string()
}

#[derive(Debug, Clone, PartialEq)]
pub struct Site {
    pub user: Option<String>,
    pub docroot: Option<String>,
}

pub struct Known {
    pub source: &'static str,
    pub sites: HashMap<String, Site>,
}

impl Known {
    /// The site a Host header belongs to, `www.` and `*.` entries included.
    pub fn find(&self, host: &str) -> Option<&Site> {
        let h = bare(host);
        if let Some(s) = self.sites.get(&h).or_else(|| self.sites.get(h.strip_prefix("www.").unwrap_or(&h))) {
            return Some(s);
        }
        let parts: Vec<&str> = h.split('.').collect();
        (1..parts.len().saturating_sub(1)).find_map(|i| self.sites.get(&format!("*.{}", parts[i..].join("."))))
    }
}

/// The setting that holds the names typed by the administrator.
pub const SETTING: &str = "site_list";

/// A name as HAProxy sees it in the Host header: `örnek.com` → `xn--rnek-4qa.com`. `None`: not a name.
fn to_ascii(h: &str) -> Option<String> {
    if h.is_ascii() {
        return Some(h.to_string());
    }
    if h.contains(['/', '?', '#', '@', ':', '\\', '%']) {
        return None;
    }
    reqwest::Url::parse(&format!("http://{h}/")).ok()?.host_str().map(str::to_string)
}

/// Names as a list, or as text with blanks, commas or semicolons between them → checked, each once.
pub fn parse_hosts(v: &Value) -> Result<Vec<String>, String> {
    let items: Vec<String> = match v {
        Value::String(s) => s.split(|c: char| c.is_whitespace() || c == ',' || c == ';').map(str::to_string).collect(),
        Value::Array(a) => a.iter().map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string)).collect(),
        _ => return Err("Site listesi bir dizi ya da metin olmalı.".into()),
    };
    let mut out: Vec<String> = Vec::new();
    for raw in &items {
        let h = raw.trim().to_lowercase();
        let h = h.trim_end_matches('.');
        let h = h.strip_prefix("www.").unwrap_or(h);
        if h.is_empty() {
            continue;
        }
        let Some(h) = to_ascii(h).filter(|h| valid(h)) else {
            return Err(format!("Geçersiz site adı: {}", raw.trim().chars().take(253).collect::<String>()));
        };
        if !out.contains(&h) {
            out.push(h);
        }
    }
    Ok(out)
}

/// Lines read `name: account==owner==kind==main name==folder==…` (main, sub, addon and parked names).
fn read_cpanel(text: &str) -> HashMap<String, Site> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let Some((dom, rest)) = line.split_once(": ") else { continue };
        let host = dom.trim().to_lowercase().trim_end_matches('.').to_string();
        let p: Vec<&str> = rest.trim().split("==").collect();
        let user = p[0].trim();
        if !host.is_empty() && !user.is_empty() && user != "nobody" {
            out.insert(host, Site { user: Some(user.to_string()), docroot: p.get(4).filter(|d| d.starts_with('/')).map(|d| d.to_string()) });
        }
    }
    out
}

fn from_traffic(db: &Db, now: i64) -> Vec<String> {
    let c = db.conn();
    let rows: rusqlite::Result<Vec<(String, i64, i64)>> = c
        .prepare_cached(
            "SELECT host, SUM(total - s4 - s403 - s5), COUNT(DISTINCT minute / 3600) FROM minute_stats \
             WHERE minute >= ?1 AND total > s4 + s403 + s5 GROUP BY host",
        )
        .and_then(|mut s| s.query_map([now - TRAFFIC_DAYS * 86400], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect());
    let mut agg: IndexMap<String, (i64, i64)> = IndexMap::new();
    for (host, ok, hours) in rows.unwrap_or_default() {
        let h = bare(&host);
        let v = agg.entry(h.strip_prefix("www.").unwrap_or(&h).to_string()).or_insert((0, 0));
        *v = (v.0 + ok, v.1.max(hours));
    }
    let mut hosts: Vec<(&String, i64)> = agg.iter().filter(|(h, (ok, hours))| (*hours >= TRAFFIC_HOURS || *ok >= TRAFFIC_OK) && valid(h)).map(|(h, v)| (h, v.0)).collect();
    hosts.sort_by_key(|x| std::cmp::Reverse(x.1));
    hosts.into_iter().take(TRAFFIC_MAX).map(|(h, _)| h.clone()).collect()
}

#[derive(Default)]
struct Cache {
    cpanel_stamp: Option<(i64, i64, u64)>,
    cpanel: Option<Arc<Known>>,
    other: Option<(Instant, Arc<Known>)>,
    /// the web server's hosts as last read; read again after a minute
    web: Option<(Instant, HashMap<String, Site>)>,
}

/// The virtual hosts of the running web server. While it restarts, or while a file is half written, the list read
/// last stays. With cPanel the sites come from its own file: httpd.conf there also names mail., webmail. and the like.
fn from_web(c: &mut Cache) -> HashMap<String, Site> {
    let last = |c: &Cache| c.web.as_ref().map(|w| w.1.clone()).unwrap_or_default();
    if std::path::Path::new("/usr/local/cpanel/version").exists() {
        return HashMap::new();
    }
    if c.web.as_ref().is_some_and(|w| w.0.elapsed() < Duration::from_secs(60)) {
        return last(c);
    }
    let Some(web) = crate::webstack::active_web("/").filter(|w| w.running) else { return last(c) };
    let parsed = crate::webstack::vhosts_of(&web, "/");
    let hosts: HashMap<String, Site> = crate::webstack::site_hosts(&parsed.vhosts).into_iter().filter(|(h, _)| valid(h)).map(|(h, docroot)| (h, Site { user: None, docroot })).collect();
    if hosts.is_empty() {
        return last(c);
    }
    c.web = Some((Instant::now(), hosts.clone()));
    hosts
}

pub struct Sites {
    cpanel_file: String,
    cache: Mutex<Cache>,
}

impl Sites {
    pub fn new(cpanel_file: &str) -> Sites {
        Sites { cpanel_file: cpanel_file.to_string(), cache: Mutex::default() }
    }

    /// The typed list changed: the next look reads it again.
    pub fn reset(&self) {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).other = None;
    }

    pub fn known(&self, db: &Db) -> Arc<Known> {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        // A list read once stays valid while the file is being rewritten and is briefly missing or empty.
        if let Ok(m) = std::fs::metadata(&self.cpanel_file) {
            let stamp = (m.mtime_nsec() + m.mtime() * 1_000_000_000, m.ctime_nsec() + m.ctime() * 1_000_000_000, m.size());
            if c.cpanel_stamp != Some(stamp) {
                c.cpanel_stamp = Some(stamp);
                let rows = read_cpanel(&String::from_utf8_lossy(&std::fs::read(&self.cpanel_file).unwrap_or_default()));
                if !rows.is_empty() {
                    c.cpanel = Some(Arc::new(Known { source: "cpanel", sites: rows }));
                }
            }
        }
        if let Some(k) = &c.cpanel {
            return k.clone();
        }
        if let Some((at, k)) = &c.other {
            if at.elapsed() < Duration::from_secs(10) {
                return k.clone();
            }
        }
        let plain = |hosts: Vec<String>| hosts.into_iter().map(|h| (h, Site { user: None, docroot: None })).collect();
        let typed: Vec<String> = db.setting(SETTING).and_then(|v| v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())).unwrap_or_default();
        let known = if !typed.is_empty() {
            Known { source: "settings", sites: plain(typed) }
        } else {
            match from_web(&mut c) {
                hosts if !hosts.is_empty() => Known { source: "web", sites: hosts },
                _ => Known { source: "traffic", sites: plain(from_traffic(db, crate::db::now() as i64)) },
            }
        };
        let known = Arc::new(known);
        c.other = Some((Instant::now(), known.clone()));
        known
    }
}

// ---------------- how each site is doing ----------------

const STUCK_SECONDS: f64 = 120.0;
const STUCK_CPU_PCT: f64 = 1.0;
/// 5xx share that is bad / a warning (percent)
const ERR5: (f64, f64) = (10.0, 2.0);
/// response time, 95th percentile, that is bad / a warning (ms)
const P95: (i64, i64) = (5000, 2000);
const STUCK_BAD: u64 = 3;
const WORKERS_WARN: u64 = 30;
/// forwarded requests needed before the response time is judged
const MIN_FORWARDED: usize = 10;

#[derive(Default, Clone, Copy)]
pub struct Workers {
    pub n: u64,
    pub stuck: u64,
}

/// PHP workers (lsphp) per account, read from /proc. An idle worker is titled `lsphp`; while it serves a request the
/// title is `lsphp:/path/script.php`. Stuck: the same title for two minutes with next to no CPU time.
#[derive(Default)]
pub struct WorkerScan {
    /// (pid, start time) → title, since when, CPU ticks at that moment
    busy: HashMap<(u32, u64), (String, f64, u64)>,
    users: HashMap<u32, String>,
    last: Option<(Instant, HashMap<String, Workers>)>,
}

fn user_name(uid: u32) -> String {
    std::fs::read_to_string("/etc/passwd")
        .unwrap_or_default()
        .lines()
        .find_map(|l| {
            let mut p = l.split(':');
            let name = p.next()?;
            (p.nth(1)?.parse::<u32>().ok()? == uid).then(|| name.to_string())
        })
        .unwrap_or_else(|| uid.to_string())
}

impl WorkerScan {
    pub fn by_user(&mut self, now: f64) -> HashMap<String, Workers> {
        if let Some((at, v)) = &self.last {
            if at.elapsed() < Duration::from_secs(4) {
                return v.clone();
            }
        }
        // SAFETY: sysconf only reads a system constant.
        let tick = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
        let boot = now - std::fs::read_to_string("/proc/uptime").ok().and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok()).unwrap_or(0.0);
        let mut out: HashMap<String, Workers> = HashMap::new();
        let mut seen = std::collections::HashSet::new();
        for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
            let Ok(stat) = std::fs::read(format!("/proc/{pid}/stat")) else { continue };
            let stat = String::from_utf8_lossy(&stat);
            let (Some(lp), Some(rp)) = (stat.find('('), stat.rfind(')')) else { continue };
            if !stat[lp + 1..rp].starts_with("lsphp") {
                continue;
            }
            let f: Vec<&str> = stat[rp + 1..].split_whitespace().collect();
            let (Some(ppid), Some(start), Some(ut), Some(st)) = (
                f.get(1).and_then(|x| x.parse::<u32>().ok()),
                f.get(19).and_then(|x| x.parse::<u64>().ok()),
                f.get(11).and_then(|x| x.parse::<u64>().ok()),
                f.get(12).and_then(|x| x.parse::<u64>().ok()),
            ) else {
                continue;
            };
            let (Ok(title), Ok(meta)) = (std::fs::read(format!("/proc/{pid}/cmdline")), std::fs::metadata(format!("/proc/{pid}"))) else { continue };
            let title = String::from_utf8_lossy(&title).replace('\0', " ").trim().to_string();
            let user = self.users.entry(meta.uid()).or_insert_with(|| user_name(meta.uid())).clone();
            let u = out.entry(user).or_default();
            u.n += 1;
            let key = (pid, start);
            seen.insert(key);
            if !title.starts_with("lsphp:") {
                self.busy.remove(&key);
                continue;
            }
            let ticks = ut + st;
            let started = boot + start as f64 / tick;
            let b = match self.busy.get(&key) {
                Some(b) if b.0 == title => b.clone(),
                // a worker cut loose from the web server has been at it since it started
                _ => {
                    let b = if ppid == 1 { (title.clone(), started.floor(), 0) } else { (title.clone(), now, ticks) };
                    self.busy.insert(key, b.clone());
                    b
                }
            };
            let span = now - b.1;
            if span >= STUCK_SECONDS && (ticks.saturating_sub(b.2)) as f64 / tick / span * 100.0 < STUCK_CPU_PCT {
                u.stuck += 1;
            }
        }
        self.busy.retain(|k, _| seen.contains(k));
        self.last = Some((Instant::now(), out.clone()));
        out
    }
}

fn round_even(x: f64) -> i64 {
    let r = x.round();
    if (x - x.trunc()).abs() == 0.5 && r as i64 % 2 != 0 {
        (r - x.signum()) as i64
    } else {
        r as i64
    }
}

/// The name a site is counted under: lower case, without port and `www.`.
pub(crate) fn site_key(host: &str) -> String {
    let h = host.trim().to_lowercase();
    let h = if h.starts_with('[') || h.matches(':').count() != 1 { h } else { h.rsplit_once(':').map_or(h.clone(), |(a, _)| a.to_string()) };
    h.strip_prefix("www.").unwrap_or(&h).to_string()
}

struct Tally {
    user: Option<String>,
    n: u64,
    errors: u64,
    times: Vec<i64>,
}

/// Each site with traffic in the last five minutes: load, response time, errors, PHP workers, and a verdict with its
/// reasons (in the source language; the answer is translated on the way out). Worst first.
pub fn health(events: &[Arc<Event>], known: &Known, workers: &HashMap<String, Workers>) -> Vec<Value> {
    let mut agg: IndexMap<String, Tally> = IndexMap::new();
    for e in events {
        let h = site_key(&e.host);
        if h.is_empty() {
            continue;
        }
        if !agg.contains_key(&h) {
            let Some(s) = known.find(&h) else { continue };
            agg.insert(h.clone(), Tally { user: s.user.clone(), n: 0, errors: 0, times: Vec::new() });
        }
        let a = agg.get_mut(&h).expect("just inserted");
        a.n += 1;
        if matches!(&*e.act, "-" | "chal-ok") {
            // forwarded to the web server: its response time counts
            a.times.push(e.ms);
        }
        if e.st >= 500 {
            a.errors += 1;
        }
    }
    let mut out: Vec<(u8, f64, Value)> = agg
        .into_iter()
        .map(|(host, mut a)| {
            let w = a.user.as_ref().and_then(|u| workers.get(u)).copied().unwrap_or_default();
            a.times.sort_unstable();
            let p95 = if a.times.is_empty() { 0 } else { a.times[(a.times.len() - 1).min(round_even(0.95 * (a.times.len() - 1) as f64) as usize)] };
            let share = if a.n > 0 { a.errors as f64 * 100.0 / a.n as f64 } else { 0.0 };
            let (mut status, mut reasons) = ("ok", Vec::new());
            let mut flag = |level: &'static str, msg: String| {
                reasons.push(msg);
                if level == "bad" || status == "ok" {
                    status = level;
                }
            };
            if a.errors >= 5 && share >= ERR5.0 {
                flag("bad", format!("5xx oranı yüksek: %{share:.1} ({} hata / {} istek)", a.errors, a.n));
            } else if a.errors >= 3 && share >= ERR5.1 {
                flag("warn", format!("5xx hataları artmış: %{share:.1} ({} hata)", a.errors));
            }
            if a.times.len() >= MIN_FORWARDED && p95 >= P95.0 {
                flag("bad", format!("Yanıt süresi çok yavaş: p95 {p95} ms"));
            } else if a.times.len() >= MIN_FORWARDED && p95 >= P95.1 {
                flag("warn", format!("Yanıt süresi yavaş: p95 {p95} ms"));
            }
            if w.stuck >= STUCK_BAD {
                flag("bad", format!("{} takılı lsphp süreci (120 sn+ meşgul, CPU ~%0)", w.stuck));
            } else if w.stuck > 0 {
                flag("warn", format!("{} takılı lsphp süreci (120 sn+ meşgul, CPU ~%0)", w.stuck));
            }
            if w.n >= WORKERS_WARN {
                flag("warn", format!("lsphp süreç sayısı yüksek: {}", w.n));
            }
            let rps = (a.n as f64 / 300.0 * 100.0).round() / 100.0;
            let rank = match status {
                "bad" => 0,
                "warn" => 1,
                _ => 2,
            };
            let row = json!({
                "host": host, "user": a.user, "rps": rps, "p95": p95, "err5_pct": (share * 100.0).round() / 100.0, "s5_last5m": a.errors,
                "lsphp": w.n, "lsphp_stuck": w.stuck, "status": status, "reasons": reasons,
            });
            (rank, rps, row)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.total_cmp(&a.1)));
    out.into_iter().map(|x| x.2).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known() -> Known {
        let text = "shop.example: ayse==root==main==shop.example==/home/ayse/public_html==1.2.3.4:80\n\
                    blog.example: veli==root==addon==x==relative==\n\
                    parked.example: nobody==root==parked==x==/home/x==\n\
                    *.wild.example: ayse==root==sub==x==/home/ayse/wild==\nbroken line\n";
        Known { source: "cpanel", sites: read_cpanel(text) }
    }

    #[test]
    fn names_that_are_sites() {
        for h in ["example.com", "a.b.example.co.uk", "*.example.com", "xn--rnek-4qa.com"] {
            assert!(valid(h), "{h}");
        }
        for h in ["example", "1.2.3.4", "exa mple.com", "-a.com", "a..com", "a.com.", "*.com", "a.b.123"] {
            assert!(!valid(h), "{h}");
        }
    }

    #[test]
    fn typed_names() {
        assert_eq!(parse_hosts(&json!(" www.Shop.example., örnek.com;*.örnek.com\nshop.example ")).unwrap(), ["shop.example", "xn--rnek-4qa.com", "*.xn--rnek-4qa.com"]);
        assert_eq!(parse_hosts(&json!([])).unwrap(), Vec::<String>::new());
        for bad in [json!("1.2.3.4"), json!(["ö/b.com"]), json!([5]), json!("a_b.com"), json!(null)] {
            assert!(parse_hosts(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn which_site_a_request_belongs_to() {
        let k = known();
        assert_eq!(k.sites.len(), 3, "an entry owned by nobody is not a site");
        assert_eq!(k.find("Shop.Example:443").and_then(|s| s.docroot.as_deref()), Some("/home/ayse/public_html"));
        assert_eq!(k.find("www.shop.example.").and_then(|s| s.user.as_deref()), Some("ayse"));
        assert_eq!(k.find("blog.example").map(|s| s.docroot.clone()), Some(None), "a folder must be an absolute path");
        assert_eq!(k.find("a.b.wild.example").and_then(|s| s.user.as_deref()), Some("ayse"));
        assert!(k.find("wild.example").is_none() && k.find("other.example").is_none() && k.find("parked.example").is_none());
    }

    fn ev(host: &str, st: i32, act: &str, ms: i64) -> Arc<Event> {
        let line = format!(r#"haproxy[1]: 192.0.2.1 TR direct AS1 [25/Dec/2026:00:00:02] web {st} 1 {ms} "GET {host}/" "x" f {act} "-""#);
        Arc::new(crate::collector::parse_line(&line, &mut Default::default()).unwrap())
    }

    #[test]
    fn verdicts() {
        let k = known();
        let mut evs = Vec::new();
        for i in 0..20 {
            evs.push(ev("www.shop.example", if i < 5 { 502 } else { 200 }, "-", if i == 19 { 6000 } else { 100 }));
        }
        for _ in 0..12 {
            evs.push(ev("blog.example:443", 200, "-", 2500));
        }
        evs.push(ev("blog.example", 403, "ban", 0));
        evs.push(ev("other.example", 200, "-", 1));
        evs.push(ev("x.wild.example", 200, "-", 1));
        let workers = HashMap::from([("ayse".to_string(), Workers { n: 31, stuck: 1 }), ("veli".to_string(), Workers { n: 2, stuck: 0 })]);
        let h = health(&evs, &k, &workers);
        let hosts: Vec<&str> = h.iter().map(|r| r["host"].as_str().unwrap()).collect();
        assert_eq!(hosts, ["shop.example", "blog.example", "x.wild.example"], "worst first; a name that is not a site is left out");
        assert_eq!(h[0]["status"], "bad");
        assert_eq!(
            h[0]["reasons"],
            json!(["5xx oranı yüksek: %25.0 (5 hata / 20 istek)", "1 takılı lsphp süreci (120 sn+ meşgul, CPU ~%0)", "lsphp süreç sayısı yüksek: 31"])
        );
        assert_eq!((h[0]["rps"].as_f64(), h[0]["p95"].as_i64(), h[0]["err5_pct"].as_f64(), h[0]["user"].as_str()), (Some(0.07), Some(100), Some(25.0), Some("ayse")));
        assert_eq!((h[1]["status"].as_str(), h[1]["reasons"].clone(), h[1]["lsphp"].as_u64()), (Some("warn"), json!(["Yanıt süresi yavaş: p95 2500 ms"]), Some(2)));
        assert_eq!(h[2]["status"], "warn", "the account's workers count for each of its sites");
    }

    #[test]
    fn sites_from_traffic() {
        let dir = std::env::temp_dir().join(format!("gw-sites-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(dir.join("t.db").to_str().unwrap()).unwrap();
        db.conn()
            .execute_batch(
                "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
                 CREATE TABLE minute_stats (minute INTEGER, host TEXT, total INTEGER, s4 INTEGER, s403 INTEGER, s5 INTEGER, chal INTEGER, ms_sum INTEGER);
                 INSERT INTO minute_stats VALUES (1000000, 'busy.example', 60, 0, 0, 0, 0, 0), (1000060, 'www.busy.example:443', 5, 0, 0, 0, 0, 0),
                  (1000000, 'slow.example', 1, 0, 0, 0, 0, 0), (1003600, 'slow.example', 1, 0, 0, 0, 0, 0), (1007200, 'slow.example', 1, 0, 0, 0, 0, 0),
                  (1000000, 'once.example', 3, 0, 0, 0, 0, 0), (1000000, 'errors.example', 90, 30, 30, 30, 0, 0), (1000000, '203.0.113.9', 80, 0, 0, 0, 0, 0),
                  (100, 'old.example', 500, 0, 0, 0, 0, 0);",
            )
            .unwrap();
        assert_eq!(from_traffic(&db, 1000000 + 86400), ["busy.example", "slow.example"], "many answers, or answers in three different hours; no addresses, no failures only");
        let _ = std::fs::remove_dir_all(dir);
    }
}
