//! The live feed: every request as it is logged, with what the panel knows about it added (crawler claim and
//! whether it holds, allow list, first time seen in a day, the operator's note, suspicious signatures).

use crate::collector::Event;
use crate::db::Db;
use crate::netset::NetSet;
use crate::App;
use regex::Regex;
use rusqlite::OptionalExtension;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use crate::lock::Mutex;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime};

/// An address counts as new when it was not seen for a day.
const NEW_AFTER_MS: i64 = 86_400_000;
const QUERY_MAX: usize = 600;

static SCAN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)/\.env|/\.git|wp-login\.php|xmlrpc\.php|/wp-admin|phpmyadmin|/vendor/phpunit|/cgi-bin/").expect("pattern"));
static INJECT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\.\./|etc/passwd|union(\s|%20|\+)+select|<script|%3Cscript|sleep\(|benchmark\(|'\s*or\s*'1'='1").expect("pattern"));
static TOOL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)sqlmap|nikto|nmap|masscan|zgrab|nuclei|wpscan|dirbuster|gobuster|ffuf|curl/|python-requests|python-urllib|go-http-client|libwww-perl|wget/|httpclient|java/|okhttp")
        .expect("pattern")
});

/// Signature tags of a request, in this order: scan, injection, tool or empty user agent. The tags are the source
/// language words the interface translates.
pub fn suspicious(e: &Event) -> Vec<&'static str> {
    let target = if e.query.is_empty() { e.path.to_string() } else { format!("{}?{}", e.path, e.query) };
    let mut out = Vec::new();
    if SCAN.is_match(&target) {
        out.push("tarama");
    }
    if INJECT.is_match(&target) || e.query.chars().count() > QUERY_MAX {
        out.push("enjeksiyon");
    }
    if TOOL.is_match(&e.ua) {
        out.push("araç");
    } else if e.ua.is_empty() || &*e.ua == "-" {
        out.push("boş UA");
    }
    out
}

/// First and last time (milliseconds) each address was seen.
#[derive(Default)]
struct Seen {
    ips: HashMap<String, (i64, i64)>,
    ready: bool,
}

impl Seen {
    /// Records the request; true when it is the address's first in a day. Calling it again for the same request
    /// gives the same answer.
    fn observe(&mut self, ip: &str, ts: f64) -> bool {
        if !self.ready || ip.is_empty() || ip == "-" {
            return false;
        }
        let t = (ts * 1000.0) as i64;
        match self.ips.get_mut(ip) {
            Some((first, last)) if t - *last < NEW_AFTER_MS => {
                // a request that began before the first one seen, but was logged later
                *first = (*first).min(t);
                *last = (*last).max(t);
                t <= *first
            }
            _ => {
                self.ips.insert(ip.to_string(), (t, t));
                true
            }
        }
    }
}

#[derive(Default)]
struct Known {
    read: Option<Instant>,
    allow_rules: NetSet,
    by_reverse_name: HashSet<String>,
    reverse_stamp: Option<SystemTime>,
    notes: HashMap<String, String>,
    crawler_policy: HashMap<String, String>,
}

pub struct Live {
    seen: Mutex<Seen>,
    known: Mutex<Known>,
    reverse_map: PathBuf,
    /// What every open tab gets, already as text, and the last request it covers.
    feed: tokio::sync::broadcast::Sender<Pack>,
    /// Tabs that want to join; `run` answers between two packs.
    join: tokio::sync::mpsc::UnboundedSender<Join>,
    joining: Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<Join>>>,
}

type Pack = (Arc<str>, Option<Arc<Event>>);
type Join = tokio::sync::oneshot::Sender<(tokio::sync::broadcast::Receiver<Pack>, Option<Arc<Event>>)>;

/// Requests are sent together, this often.
const PACE: Duration = Duration::from_millis(250);
/// More than this in one pack and only a sample is sent (the counters stay exact): 320 rows a second are more than
/// anyone reads, and the cost no longer grows with an attack.
const PACK: usize = 80;
/// Of these, server errors come first.
const PACK_ERRORS: usize = 20;
const SNAPSHOT: usize = 5000;

fn label(note: &str, tags: &str) -> String {
    let t: Vec<&str> = tags.split(',').filter(|x| !x.is_empty()).collect();
    if t.is_empty() {
        note.chars().take(40).collect()
    } else {
        t.join(", ")
    }
}

impl Live {
    pub fn new(map_dir: &str) -> Live {
        let (join, joining) = tokio::sync::mpsc::unbounded_channel();
        Live {
            seen: Mutex::default(),
            known: Mutex::default(),
            reverse_map: PathBuf::from(map_dir).join("rdns_allow.map"),
            feed: tokio::sync::broadcast::channel(64).0,
            join,
            joining: Mutex::new(Some(joining)),
        }
    }

    /// Addresses of the last hour are old from the start; without this everything would be new after a restart.
    pub fn seed(&self, events: &[Arc<Event>]) {
        let mut s = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        for e in events {
            let t = (e.ts * 1000.0) as i64;
            if !e.ip.is_empty() && &*e.ip != "-" {
                let v = s.ips.entry(e.ip.to_string()).or_insert((0, t));
                v.1 = v.1.max(t);
            }
        }
        s.ready = true;
    }

    /// Notes the request; is it the first of its address in a day? The same request gets the same answer again.
    pub fn observe(&self, e: &Event) -> bool {
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).observe(&e.ip, e.ts)
    }

    /// When the address was first seen after a day without it, in milliseconds; 0 when it is not new (or not known yet).
    pub fn first_seen(&self, ip: &str) -> i64 {
        let s = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if s.ready { s.ips.get(ip).map_or(0, |v| v.0) } else { 0 }
    }

    pub fn forget_old(&self) {
        let cutoff = (crate::db::now() * 1000.0) as i64 - NEW_AFTER_MS;
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).ips.retain(|_, v| v.1 >= cutoff);
    }

    /// Rules, notes and policies change rarely; they are read again every two seconds.
    fn refresh(&self, k: &mut Known, db: &Db) {
        if k.read.is_some_and(|t| t.elapsed() < Duration::from_secs(2)) {
            return;
        }
        k.read = Some(Instant::now());
        let c = db.conn();
        let allow: rusqlite::Result<Vec<String>> = c
            .prepare_cached("SELECT value FROM enf_rules WHERE active = 1 AND action = 'allow' AND kind IN ('ip', 'net')")
            .and_then(|mut q| q.query_map([], |r| r.get(0))?.collect());
        if let Ok(allow) = allow {
            k.allow_rules = NetSet::new(allow.iter().map(String::as_str));
        }
        // the notes table appears with the first note
        let notes: rusqlite::Result<Vec<(String, String, String)>> =
            c.prepare_cached("SELECT ip, note, tags FROM ip_note").and_then(|mut q| q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect());
        if let Ok(notes) = notes {
            k.notes = notes.into_iter().map(|(ip, note, tags)| (ip, label(&note, &tags))).collect();
        }
        let policy: Option<String> = c.query_row("SELECT value FROM settings WHERE key = 'bot_policy'", [], |r| r.get(0)).optional().ok().flatten();
        drop(c);
        k.crawler_policy = policy
            .and_then(|p| serde_json::from_str::<HashMap<String, Value>>(&p).ok())
            .map(|m| m.into_iter().filter_map(|(name, v)| Some((name, v.as_str().filter(|p| matches!(*p, "allow" | "challenge" | "deny"))?.to_string()))).collect())
            .unwrap_or_default();
        let stamp = std::fs::metadata(&self.reverse_map).and_then(|m| m.modified()).ok();
        if stamp != k.reverse_stamp {
            k.reverse_stamp = stamp;
            k.by_reverse_name = std::fs::read_to_string(&self.reverse_map).unwrap_or_default().lines().filter_map(|l| l.split(' ').next().map(str::to_string)).collect();
        }
    }

    /// Which of the addresses are on the allow list, by rule or by their verified name.
    pub fn allowed<'a>(&self, db: &Db, ips: impl IntoIterator<Item = &'a str>) -> HashSet<&'a str> {
        let mut k = self.known.lock().unwrap_or_else(|e| e.into_inner());
        self.refresh(&mut k, db);
        ips.into_iter().filter(|ip| k.by_reverse_name.contains(*ip) || ip.parse::<IpAddr>().is_ok_and(|a| k.allow_rules.contains(a))).collect()
    }

    /// The request as the live log shows it. `crawler` is the claim and whether it holds.
    pub fn enrich(&self, db: &Db, e: &Event, crawler: crate::bots::Status) -> Value {
        let mut v = e.json();
        let o = v.as_object_mut().expect("an event is an object");
        let mut k = self.known.lock().unwrap_or_else(|e| e.into_inner());
        self.refresh(&mut k, db);
        if let Some(name) = crawler.claimed {
            o.insert("bot".into(), json!(name));
            o.insert("bv".into(), json!(crawler.verified));
            // "allow" holds for a verified address only; "deny" cuts every request with that user agent
            match k.crawler_policy.get(name).map(String::as_str) {
                Some("deny") => o.insert("bp".into(), json!("deny")),
                Some("allow") if crawler.verified == Some(true) => o.insert("bp".into(), json!("allow")),
                _ => None,
            };
        }
        if e.ip.parse::<IpAddr>().is_ok_and(|a| k.allow_rules.contains(a)) || k.by_reverse_name.contains(&*e.ip) {
            o.insert("wl".into(), json!(true));
        }
        let note = k.notes.get(&*e.ip).filter(|n| !n.is_empty()).cloned();
        drop(k);
        o.insert("new".into(), json!(self.observe(e)));
        if let Some(note) = note {
            o.insert("note".into(), json!(note));
        }
        let sus = suspicious(e);
        if !sus.is_empty() {
            o.insert("sus".into(), json!(sus));
        }
        v
    }
}

/// `{"ev":[…],"n":…}` with these fields added.
fn pack(app: &App, events: &[Arc<Event>], n: usize, more: &str) -> Arc<str> {
    let crawlers = app.bots.status_many(&app.db, events.iter().map(|e| (&*e.ip, &*e.ua)));
    let mut out = String::with_capacity(events.len() * 500 + more.len() + 40);
    out.push_str("{\"ev\":[");
    for (i, (e, c)) in events.iter().zip(crawlers).enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&app.live.enrich(&app.db, e, c).to_string());
    }
    out.push_str(&format!("],\"n\":{n}{more}}}"));
    out.into()
}

/// What is sent of the requests of one pack, in their order: all, or server errors first and an even sample of the rest.
fn sample(all: Vec<Arc<Event>>) -> Vec<Arc<Event>> {
    if all.len() <= PACK {
        return all;
    }
    let errors = all.iter().filter(|e| e.st >= 500).count();
    let first = errors.min(PACK_ERRORS);
    let (mut took, rest, want) = (0, all.len() - first, PACK - first);
    let mut seen = 0;
    all.into_iter()
        .filter(|e| {
            if e.st >= 500 && took < first {
                took += 1;
                return true;
            }
            seen += 1;
            // `want` of `rest`, evenly spread
            seen * want / rest > (seen - 1) * want / rest
        })
        .collect()
}

/// Follows the log for good: every request is noted for "first seen", and sent to the open tabs four times a second.
/// While nobody looks nothing is made into text.
pub async fn run(app: Arc<App>) {
    use tokio::sync::broadcast::error::TryRecvError;
    let Some(mut joining) = app.live.joining.lock().unwrap_or_else(|e| e.into_inner()).take() else { return };
    let mut rx = app.log.subscribe();
    // before the log is read back the window is empty, and every address would count as new
    while !app.log.caught_up() {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let seed = app.log.window(60);
    app.live.seed(&seed);
    let mut last: Option<Arc<Event>> = seed.last().cloned();
    drop(seed);
    let (mut pruned, mut counted) = (Instant::now(), Instant::now());
    let mut tick = tokio::time::interval(PACE);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let watched = app.live.feed.receiver_count() > 0;
        let (mut events, mut n, mut new) = (Vec::new(), 0, Vec::new());
        loop {
            match rx.try_recv() {
                Ok(e) => {
                    n += 1;
                    if app.live.observe(&e) {
                        new.push(e.ts);
                    }
                    if watched {
                        events.push(e.clone());
                    }
                    last = Some(e);
                }
                Err(TryRecvError::Lagged(lost)) => n += lost as usize,
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Closed) => return,
            }
        }
        let mut more = String::new();
        {
            let mut c = app.log.counters();
            new.into_iter().for_each(|ts| c.add_new(ts));
            if !watched {
                c.forget_changed();
            } else if counted.elapsed() >= Duration::from_secs(1) {
                counted = Instant::now();
                let rows = c.take_changed();
                if !rows.is_empty() {
                    more = format!(",\"now\":{:.3},\"sec\":[{rows}]", crate::db::now());
                }
            }
        }
        if watched && (n > 0 || !more.is_empty()) {
            let _ = app.live.feed.send((pack(&app, &sample(events), n, &more), last.clone()));
        }
        while let Ok(tab) = joining.try_recv() {
            let _ = tab.send((app.live.feed.subscribe(), last.clone()));
        }
        if pruned.elapsed() >= Duration::from_secs(600) {
            pruned = Instant::now();
            app.live.forget_old();
        }
    }
}

type Socket = axum::extract::ws::WebSocket;

/// One open tab: the last 5000 requests, then the packs. The tab says `pause` when nobody looks at it and `resume`
/// later: it then gets what it missed. With `only`: just that address's new requests (the address profile).
pub async fn serve(app: Arc<App>, mut ws: Socket, only: Option<String>) {
    use axum::extract::ws::Message;
    use tokio::sync::broadcast::error::RecvError;
    if let Some(ip) = only {
        return serve_one(app, ws, ip).await;
    }
    let mut ping = tokio::time::interval(Duration::from_secs(25));
    let mut had: Option<Arc<Event>> = None;
    let mut rx = None;
    let mut paused = false;
    loop {
        if rx.is_none() && !paused {
            let (tx, answer) = tokio::sync::oneshot::channel();
            if app.live.join.send(tx).is_err() {
                return;
            }
            let Ok((feed, last)) = answer.await else { return };
            let again = had.is_some();
            for text in snapshot(&app, had.as_ref(), last.as_ref()).await {
                if ws.send(Message::Text(text.as_ref().into())).await.is_err() {
                    return;
                }
            }
            if again && ws.send(Message::Text(r#"{"ev":[],"gap":true}"#.into())).await.is_err() {
                return;
            }
            had = last.or(had);
            rx = Some(feed);
        }
        let next = async {
            match rx.as_mut() {
                Some(rx) => rx.recv().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            got = next => match got {
                Ok((text, last)) => {
                    had = last;
                    if ws.send(Message::Text(text.as_ref().into())).await.is_err() {
                        return;
                    }
                }
                // a slow connection: it starts again from the last pack it got
                Err(RecvError::Lagged(_)) => rx = None,
                Err(RecvError::Closed) => return,
            },
            _ = ping.tick() => {
                if ws.send(Message::Ping(Default::default())).await.is_err() {
                    return;
                }
            }
            msg = ws.recv() => match msg {
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return,
                Some(Ok(Message::Text(t))) => match t.as_str() {
                    "pause" => {
                        paused = true;
                        rx = None;
                    }
                    "resume" => paused = false,
                    _ => {}
                },
                Some(Ok(_)) => {}
            },
        }
    }
}

/// The newest requests after `after` up to `upto`, in packs marked `back`.
async fn snapshot(app: &Arc<App>, after: Option<&Arc<Event>>, upto: Option<&Arc<Event>>) -> Vec<Arc<str>> {
    let Some(upto) = upto else { return Vec::new() };
    let mut events = app.log.recent(SNAPSHOT * 2);
    let at = |events: &[Arc<Event>], e: &Arc<Event>| events.iter().rposition(|x| Arc::ptr_eq(x, e));
    let Some(end) = at(&events, upto) else { return Vec::new() };
    events.truncate(end + 1);
    let from = after.and_then(|e| at(&events, e)).map_or(0, |i| i + 1).max(events.len().saturating_sub(SNAPSHOT));
    events.drain(..from);
    let app = app.clone();
    tokio::task::spawn_blocking(move || events.chunks(500).map(|c| pack(&app, c, c.len(), ",\"back\":true")).collect()).await.unwrap_or_default()
}

async fn serve_one(app: Arc<App>, mut ws: Socket, ip: String) {
    use axum::extract::ws::Message;
    use tokio::sync::broadcast::error::TryRecvError;
    let mut rx = app.log.subscribe();
    let mut tick = tokio::time::interval(PACE);
    let mut ping = Instant::now();
    loop {
        tokio::select! {
            _ = tick.tick() => {
                let mut events = Vec::new();
                loop {
                    match rx.try_recv() {
                        Ok(e) if *e.ip == *ip => events.push(e),
                        Ok(_) | Err(TryRecvError::Lagged(_)) => {}
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Closed) => return,
                    }
                }
                let n = events.len();
                if n > 0 && ws.send(Message::Text(pack(&app, &sample(events), n, "").as_ref().into())).await.is_err() {
                    return;
                }
                if ping.elapsed() >= Duration::from_secs(25) {
                    ping = Instant::now();
                    if ws.send(Message::Ping(Default::default())).await.is_err() {
                        return;
                    }
                }
            }
            msg = ws.recv() => match msg {
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return,
                Some(Ok(_)) => {}
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bots::Status;

    fn ev(ip: &str, target: &str, ua: &str) -> Event {
        let line = format!(r#"haproxy[1]: {ip} TR direct AS1 [25/Dec/2026:00:00:02] web 200 1 1 "GET a.com{target}" "{ua}" f - "-""#);
        crate::collector::parse_line(&line, &mut Default::default()).unwrap()
    }

    #[test]
    fn signatures() {
        let tags = |target: &str, ua: &str| suspicious(&ev("192.0.2.1", target, ua));
        assert_eq!(tags("/index.html", "Mozilla/5.0"), [""; 0]);
        assert_eq!(tags("/WP-Login.php", "Mozilla/5.0"), ["tarama"]);
        assert_eq!(tags("/a?id=1%20UNION%20SELECT%201", "sqlmap/1.7"), ["enjeksiyon", "araç"]);
        assert_eq!(tags("/.env?x=../../etc/passwd", "-"), ["tarama", "enjeksiyon", "boş UA"]);
        assert_eq!(tags(&format!("/a?{}", "x".repeat(601)), "Mozilla/5.0"), ["enjeksiyon"]);
        assert_eq!(tags(&format!("/a?{}", "x".repeat(600)), "curl/8.1"), ["araç"]);
    }

    #[test]
    fn a_sample_keeps_errors_and_order() {
        let all: Vec<Arc<Event>> = (0..1000).map(|i| Arc::new(Event { ts: i as f64, st: if i % 100 == 7 { 502 } else { 200 }, ..ev("192.0.2.1", "/", "x") })).collect();
        let s = sample(all.clone());
        assert_eq!((s.len(), s.iter().filter(|e| e.st == 502).count()), (PACK, 10));
        assert!(s.windows(2).all(|w| w[0].ts < w[1].ts) && s[0].ts < 30.0 && s[PACK - 1].ts > 970.0);
        let down = |n: usize| sample(all[..n].iter().map(|e| Arc::new(Event { st: 503, ..(**e).clone() })).collect()).len();
        assert_eq!((down(PACK), down(PACK + 1), down(1000)), (PACK, PACK, PACK));
    }

    #[test]
    fn first_time_in_a_day() {
        let mut s = Seen::default();
        assert!(!s.observe("192.0.2.1", 1000.0), "not ready: nothing is new");
        s.ready = true;
        assert!(s.observe("192.0.2.1", 1000.0));
        assert!(s.observe("192.0.2.1", 1000.0), "asked again about the same request");
        assert!(!s.observe("192.0.2.1", 1001.0));
        assert!(s.observe("192.0.2.1", 999.0), "logged late, but it began before the first one seen");
        assert!(!s.observe("192.0.2.1", 1000.0));
        assert!(s.observe("192.0.2.1", 1001.0 + 86400.0), "back after a day");
        assert!(!s.observe("-", 5.0) && !s.observe("", 5.0));
    }

    #[test]
    fn what_the_live_log_adds() {
        let dir = std::env::temp_dir().join(format!("gw-live-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("rdns_allow.map"), "198.51.100.7 *.crawl.example\n").unwrap();
        let db = Db::open(dir.join("t.db").to_str().unwrap()).unwrap();
        db.conn()
            .execute_batch(
                "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
                 CREATE TABLE enf_rules (value TEXT, kind TEXT, action TEXT, active INTEGER);
                 CREATE TABLE ip_note (ip TEXT PRIMARY KEY, note TEXT, tags TEXT);
                 INSERT INTO enf_rules VALUES ('203.0.113.0/24', 'net', 'allow', 1), ('192.0.2.9', 'ip', 'allow', 0), ('192.0.2.8', 'ip', 'deny', 1);
                 INSERT INTO ip_note VALUES ('203.0.113.5', 'a long note that goes on and on beyond forty characters', ''), ('192.0.2.8', 'n', 'kiracı,izle');
                 INSERT INTO settings VALUES ('bot_policy', '{\"Googlebot\": \"allow\", \"Baiduspider\": \"deny\", \"Bingbot\": \"sometimes\"}');",
            )
            .unwrap();
        let live = Live::new(dir.to_str().unwrap());
        live.seed(&[Arc::new(ev("192.0.2.8", "/", "x"))]);
        let none = Status { claimed: None, verified: None };
        let a = live.enrich(&db, &ev("203.0.113.5", "/wp-admin", "Mozilla/5.0"), none);
        assert_eq!((a["wl"].as_bool(), a["new"].as_bool(), a["note"].as_str(), &a["sus"]), (Some(true), Some(true), Some("a long note that goes on and on beyond f"), &json!(["tarama"])));
        assert!(a.get("bot").is_none() && a.get("bp").is_none());
        let keys: Vec<&String> = a.as_object().unwrap().keys().collect();
        assert_eq!(&keys[keys.len() - 5..], ["ref", "wl", "new", "note", "sus"]);
        let b = live.enrich(&db, &ev("192.0.2.8", "/", "Mozilla/5.0"), none);
        assert_eq!((b.get("wl"), b["new"].as_bool(), b["note"].as_str(), b.get("sus")), (None, Some(false), Some("kiracı, izle"), None));
        assert_eq!(live.enrich(&db, &ev("198.51.100.7", "/", "x"), none)["wl"], true, "allowed by its reverse name");
        assert_eq!(live.enrich(&db, &ev("192.0.2.9", "/", "x"), none).get("wl"), None, "a removed rule");
        let bot = |name, verified| live.enrich(&db, &ev("192.0.2.50", "/", "x"), Status { claimed: Some(name), verified });
        assert_eq!((bot("Googlebot", Some(true))["bp"].as_str(), bot("Googlebot", None).get("bp").cloned(), bot("Googlebot", None)["bv"].clone()), (Some("allow"), None, Value::Null));
        assert_eq!((bot("Baiduspider", Some(false))["bp"].as_str(), bot("Bingbot", Some(true)).get("bp").cloned()), (Some("deny"), None));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
