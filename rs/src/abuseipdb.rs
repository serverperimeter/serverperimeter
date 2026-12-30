//! The client of AbuseIPDB: the keys and what is left of their quotas, the question about one address, a report to the
//! service. Several keys may be stored; the one with quota left is used. Answers are kept three days in `abuse_checks`.

use crate::db::Db;
use crate::lock::{Mutex, MutexGuard};
use crate::netset::NetSet;
use crate::App;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

/// The same address is asked about at most once in three days.
pub const CHECK_TTL: f64 = 3.0 * 86400.0;
const AGENT: &str = "ServerPerimeter/1.0";
const NO_KEY: &str = "Kullanılabilir AbuseIPDB anahtarı yok (kotalar bitti ya da anahtar tanımlı değil)";

#[derive(Clone, Copy, PartialEq)]
pub enum Ep {
    Check,
    Blacklist,
}

impl Ep {
    pub fn name(self) -> &'static str {
        match self {
            Ep::Check => "check",
            Ep::Blacklist => "blacklist",
        }
    }
}

#[derive(Debug)]
pub struct Failure {
    pub msg: String,
    pub code: u16,
}

#[derive(Default, Clone)]
pub struct Quota {
    pub limit: Option<i64>,
    pub remaining: Option<i64>,
    pub reset: Option<f64>,
    pub last: Option<f64>,
}

pub fn whole(x: f64) -> Value {
    if x.fract() == 0.0 && x.abs() < 9e15 { json!(x as i64) } else { json!(x) }
}

impl Quota {
    pub fn json(&self) -> Value {
        let mut m = Map::new();
        m.insert("limit".into(), json!(self.limit));
        m.insert("remaining".into(), json!(self.remaining));
        m.insert("reset".into(), self.reset.map_or(Value::Null, whole));
        if let Some(l) = self.last {
            m.insert("last".into(), json!(l));
        }
        Value::Object(m)
    }

    /// Past its reset time a quota shows as full without another request being made.
    pub fn shown(&self, now: f64) -> Value {
        match self.limit {
            Some(limit) if self.reset.unwrap_or(0.0) <= now => Quota { remaining: Some(limit), reset: None, ..self.clone() }.json(),
            _ => self.json(),
        }
    }

    pub fn spent(&self, now: f64) -> bool {
        self.remaining == Some(0) && self.reset.unwrap_or(0.0) > now
    }
}

#[derive(Default)]
pub struct KeyState {
    pub err: Option<String>,
    /// refused by the service: not tried again before this time
    pub until: f64,
    pub slow: Option<f64>,
    pub slow_err: Option<String>,
    pub check: Option<Quota>,
    pub blacklist: Option<Quota>,
}

impl KeyState {
    pub fn quota(&self, ep: Ep) -> Option<&Quota> {
        match ep {
            Ep::Check => self.check.as_ref(),
            Ep::Blacklist => self.blacklist.as_ref(),
        }
    }

    pub fn quota_mut(&mut self, ep: Ep) -> &mut Quota {
        match ep {
            Ep::Check => self.check.get_or_insert_with(Quota::default),
            Ep::Blacklist => self.blacklist.get_or_insert_with(Quota::default),
        }
    }

    pub fn usable(&self, ep: Ep, now: f64) -> bool {
        self.until <= now && !self.quota(ep).is_some_and(|q| q.spent(now))
    }

    /// (code, word): rejected | error | slow | exhausted | partial (one of the two quotas spent) | ok | unknown.
    pub fn health(&self, now: f64) -> (&'static str, &'static str) {
        if self.until > now {
            return ("rejected", "reddedildi");
        }
        if self.err.is_some() {
            return ("error", "hata");
        }
        if self.slow.unwrap_or(0.0) > now - 600.0 {
            return ("slow", "yavaş");
        }
        let known: Vec<bool> = [Ep::Check, Ep::Blacklist].iter().filter_map(|ep| self.quota(*ep)).filter(|q| q.limit.is_some()).map(|q| q.spent(now)).collect();
        if known.is_empty() {
            ("unknown", "bilinmiyor")
        } else if known.iter().all(|x| *x) {
            ("exhausted", "kota_bitti")
        } else if known.iter().any(|x| *x) {
            ("partial", "kısmi")
        } else {
            ("ok", "sağlam")
        }
    }
}

/// The first key (reports use it too) and the further ones, each once.
pub fn keys(db: &Db) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let first = db.setting("abuseipdb_key").unwrap_or(Value::Null);
    let more = db.setting("abuseipdb_keys").unwrap_or(Value::Null);
    for k in std::iter::once(&first).chain(more.as_array().into_iter().flatten()) {
        let k = match k {
            Value::String(s) => s.trim().to_string(),
            Value::Null | Value::Bool(false) => continue,
            other => other.to_string(),
        };
        if !k.is_empty() && !out.contains(&k) {
            out.push(k);
        }
    }
    out
}

pub fn key_id(k: &str) -> String {
    let c: Vec<char> = k.chars().collect();
    let (head, tail) = (c.iter().take(6).collect::<String>(), c[c.len().saturating_sub(4)..].iter().collect::<String>());
    format!("{head}…{tail}")
}

/// Ranges that are not public addresses of the Internet.
static NOT_GLOBAL: LazyLock<NetSet> = LazyLock::new(|| NetSet::new(crate::netkind::BOGONS.iter().copied().chain(["2001::/23", "2002::/16", "64:ff9b:1::/48"])));

pub fn is_global(ip: IpAddr) -> bool {
    !NOT_GLOBAL.contains(ip)
}

/// What is known of each key.
#[derive(Default)]
pub struct Keys {
    pub of: HashMap<String, KeyState>,
    /// when the quotas were last written to the settings
    saved: f64,
}

impl Keys {
    /// The usable keys: one whose quota is not known first (so it is learnt), then the one with most left.
    pub fn order(&self, keys: &[String], ep: Ep, now: f64) -> Vec<String> {
        let mut ks: Vec<&String> = keys.iter().filter(|k| self.of.get(*k).is_none_or(|s| s.usable(ep, now))).collect();
        ks.sort_by_key(|k| -self.of.get(*k).and_then(|s| s.quota(ep)).and_then(|q| q.remaining).unwrap_or(1_000_000_000));
        ks.into_iter().cloned().collect()
    }

    pub fn note_headers(&mut self, key: &str, ep: Ep, headers: &reqwest::header::HeaderMap) {
        let q = self.of.entry(key.to_string()).or_default().quota_mut(ep);
        let read = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<i64>().ok());
        if let Some(v) = read("X-RateLimit-Limit") {
            q.limit = Some(v);
        }
        if let Some(v) = read("X-RateLimit-Remaining") {
            q.remaining = Some(v);
        }
        if let Some(v) = read("X-RateLimit-Reset") {
            q.reset = Some(v as f64);
        }
    }

    fn quotas_json(&self) -> Value {
        let per_key = |s: &KeyState| Value::Object([Ep::Check, Ep::Blacklist].iter().filter_map(|ep| s.quota(*ep).map(|q| (ep.name().to_string(), q.json()))).collect());
        Value::Object(self.of.iter().map(|(k, s)| (key_id(k), per_key(s))).collect())
    }
}

pub struct Client {
    keys: Mutex<Keys>,
    http: reqwest::Client,
    base: String,
}

impl Client {
    pub fn new() -> Client {
        let base = std::env::var("SP_ABUSE_API").unwrap_or_else(|_| "https://api.abuseipdb.com/api/v2/".into());
        Client { keys: Mutex::default(), http: reqwest::Client::builder().user_agent(AGENT).build().unwrap_or_default(), base }
    }

    #[track_caller]
    pub fn states(&self) -> MutexGuard<'_, Keys> {
        self.keys.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Writes what is known of the quotas to the settings (at most once in 30 seconds), so that after a restart no
    /// fetch is spent on finding out.
    pub fn save_quotas(&self, db: &Db, force: bool) {
        let v = {
            let mut g = self.states();
            let now = crate::db::now();
            if !force && now - g.saved < 30.0 {
                return;
            }
            g.saved = now;
            g.quotas_json()
        };
        let _ = db.set_setting("abuse_kq", &v);
    }

    fn load_quotas(&self, db: &Db) {
        let saved = db.setting("abuse_kq").unwrap_or(Value::Null);
        let ks = keys(db);
        let mut g = self.states();
        for k in ks {
            for ep in [Ep::Check, Ep::Blacklist] {
                let q = &saved[key_id(&k).as_str()][ep.name()];
                if q.is_object() {
                    *g.of.entry(k.clone()).or_default().quota_mut(ep) = Quota { limit: q["limit"].as_i64(), remaining: q["remaining"].as_i64(), reset: q["reset"].as_f64(), last: None };
                }
            }
        }
    }

    pub async fn send(&self, key: &str, ep: Ep, params: &[(&str, String)], timeout: f64) -> Result<reqwest::Response, reqwest::Error> {
        let url = format!("{}{}", self.base, ep.name());
        self.http.get(url).query(params).header("Key", key).header("Accept", "application/json").timeout(Duration::from_secs_f64(timeout)).send().await
    }

    /// One GET. On a spent quota (429), a refused key (401/403) or no answer in time the next key is tried; after
    /// three keys without an answer it gives up.
    pub async fn api_get(&self, db: &Db, ep: Ep, params: &[(&str, String)], timeout: f64) -> Result<Value, Failure> {
        let ks = keys(db);
        let order = self.states().order(&ks, ep, crate::db::now());
        let (mut slow, mut last) = (0, None);
        for k in order {
            let now = crate::db::now();
            self.states().of.entry(k.clone()).or_default().quota_mut(ep).last = Some(now);
            let failed = match self.send(&k, ep, params, timeout).await {
                Ok(r) => {
                    let (status, headers) = (r.status(), r.headers().clone());
                    self.states().note_headers(&k, ep, &headers);
                    self.save_quotas(db, false);
                    let body = r.bytes().await;
                    if status.is_success() {
                        match body.map_err(|e| e.without_url().to_string()).and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|e| e.to_string())) {
                            Ok(d) => {
                                let mut g = self.states();
                                let s = g.of.entry(k).or_default();
                                (s.err, s.slow) = (None, None);
                                return Ok(d);
                            }
                            Err(e) => e,
                        }
                    } else {
                        let text: String = String::from_utf8_lossy(&body.unwrap_or_default()).chars().take(200).collect();
                        let f = Failure { msg: format!("HTTP {}: {text}", status.as_u16()), code: status.as_u16() };
                        let mut g = self.states();
                        let s = g.of.entry(k).or_default();
                        if f.code == 429 {
                            // the daily quota is spent: not an error, it opens again at the reset
                            let q = s.quota_mut(ep);
                            q.remaining = Some(0);
                            if q.reset.unwrap_or(0.0) <= now {
                                q.reset = Some(now + 3600.0);
                            }
                        } else {
                            s.err = Some(f.msg.clone());
                            if f.code != 401 && f.code != 403 {
                                return Err(f);
                            }
                            s.until = now + 3600.0;
                        }
                        last = Some(f);
                        continue;
                    }
                }
                Err(e) => e.without_url().to_string(),
            };
            // no answer in time, a broken connection or an answer that is not JSON
            {
                let mut g = self.states();
                let s = g.of.entry(k).or_default();
                s.slow = Some(crate::db::now());
                s.slow_err = Some(failed.chars().take(200).collect());
            }
            slow += 1;
            last = Some(Failure { msg: failed, code: 0 });
            if slow >= 3 {
                break;
            }
        }
        Err(last.unwrap_or(Failure { msg: NO_KEY.into(), code: 0 }))
    }

    pub fn keys_status(&self, db: &Db) -> Value {
        let (now, ks) = (crate::db::now(), keys(db));
        let g = self.states();
        let none = KeyState::default();
        ks.iter()
            .enumerate()
            .map(|(i, k)| {
                let s = g.of.get(k).unwrap_or(&none);
                let (code, word) = s.health(now);
                json!({"id": key_id(k), "primary": i == 0, "err": s.err, "health": word, "health_code": code, "slow_err": s.slow_err,
                       "disabled_until": Some(s.until).filter(|u| *u > now),
                       "check": s.check.as_ref().map_or(Value::Null, |q| q.shown(now)), "blacklist": s.blacklist.as_ref().map_or(Value::Null, |q| q.shown(now))})
            })
            .collect()
    }

    pub fn add_key(&self, db: &Db, user: &str, key: &str) {
        let mut ks = keys(db);
        let new = !ks.iter().any(|k| k == key);
        if new {
            ks.push(key.to_string());
        }
        let _ = db.set_setting("abuseipdb_key", &json!(ks[0]));
        let _ = db.set_setting("abuseipdb_keys", &json!(ks[1..]));
        if new {
            crate::enforce::record(db, user, "setting", &json!({"key": "abuseipdb_key", "state": "set"}), None);
        }
    }

    pub fn del_key(&self, db: &Db, user: &str, id: &str) {
        let old = keys(db);
        let ks: Vec<&String> = old.iter().filter(|k| key_id(k) != id).collect();
        let _ = db.set_setting("abuseipdb_key", &json!(ks.first().map_or("", |k| k.as_str())));
        let _ = db.set_setting("abuseipdb_keys", &json!(ks.iter().skip(1).collect::<Vec<_>>()));
        if ks.len() != old.len() {
            crate::enforce::record(db, user, "setting", &json!({"key": "abuseipdb_key", "state": "cleared"}), None);
        }
    }

    /// Reports an address → (accepted, status, error, the score the service now gives, seconds it asks to wait)
    pub async fn report(&self, key: &str, ip: &str, cats: &[i64], comment: &str, ts: f64) -> (bool, Option<u16>, Option<String>, Option<i64>, Option<String>) {
        let when = jiff::Timestamp::from_second(ts as i64).map(|t| t.strftime("%Y-%m-%dT%H:%M:%S+00:00").to_string()).unwrap_or_default();
        let form = [("ip", ip.to_string()), ("categories", cats.iter().map(i64::to_string).collect::<Vec<_>>().join(",")), ("comment", comment.to_string()), ("timestamp", when)];
        let r = match self.http.post(format!("{}report", self.base)).timeout(Duration::from_secs(20)).header("Key", key).header("Accept", "application/json").form(&form).send().await {
            Ok(r) => r,
            Err(e) => return (false, None, Some(e.without_url().to_string().chars().take(300).collect()), None, None),
        };
        let (status, retry) = (r.status(), r.headers().get("retry-after").and_then(|v| v.to_str().ok()).map(str::to_string));
        let body = r.bytes().await.unwrap_or_default();
        let j: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        if status.is_success() {
            return (true, Some(status.as_u16()), None, j["data"]["abuseConfidenceScore"].as_i64(), None);
        }
        let text: String = String::from_utf8_lossy(&body).chars().take(500).collect();
        let details: Vec<&str> = j["errors"].as_array().into_iter().flatten().map(|x| x["detail"].as_str().unwrap_or("")).collect();
        let msg = Some(details.join("; ")).filter(|m| !m.is_empty()).unwrap_or(text);
        (false, Some(status.as_u16()), Some(format!("HTTP {}: {msg}", status.as_u16()).chars().take(300).collect()), None, retry)
    }
}

/// An answer not older than three days: score, reports, country, when.
pub fn cached(db: &Db, ip: &str) -> Option<(Option<i64>, Option<i64>, Option<String>, f64)> {
    db.conn().query_row("SELECT score, reports, cc, ts FROM abuse_checks WHERE ip=? AND ts>?", rusqlite::params![ip, crate::db::now() - CHECK_TTL], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).ok()
}

/// Asks the service about one address, keeps the answer and lets the list act on it.
/// → `{score, reports, banned}` or `{score: null, reports: null, err}`.
pub async fn lookup(app: &Arc<App>, ip: &str) -> Value {
    match app.abuseipdb.api_get(&app.db, Ep::Check, &[("ipAddress", ip.to_string()), ("maxAgeInDays", "90".to_string())], 6.0).await {
        Ok(d) if d["data"].is_object() => {
            let data = &d["data"];
            let (score, reports, cc) = (data["abuseConfidenceScore"].as_i64(), data["totalReports"].as_i64(), data["countryCode"].as_str().map(str::to_string));
            let (a, ip) = (app.clone(), ip.to_string());
            let banned = tokio::task::spawn_blocking(move || {
                let _ = a.db.conn().execute("INSERT OR REPLACE INTO abuse_checks(ip, score, reports, cc, ts) VALUES (?,?,?,?,?)", rusqlite::params![ip, score, reports, cc, crate::db::now()]);
                a.pro.answered(&a, &ip, score, cc.as_deref())
            })
            .await
            .unwrap_or(false);
            json!({"score": score, "reports": reports, "banned": banned})
        }
        Ok(_) => json!({"score": null, "reports": null, "err": "AbuseIPDB: 'data'"}),
        Err(e) => json!({"score": null, "reports": null, "err": format!("AbuseIPDB {}", e.msg.chars().take(200).collect::<String>())}),
    }
}

/// The table of the answers, and what was known of the quotas when the panel stopped.
pub fn start(app: &App) {
    {
        let c = app.db.conn();
        let _ = c.execute("CREATE TABLE IF NOT EXISTS abuse_checks (ip TEXT PRIMARY KEY, score INTEGER, reports INTEGER, cc TEXT, ts REAL NOT NULL)", []);
        let _ = c.execute("CREATE INDEX IF NOT EXISTS abuse_checks_ts ON abuse_checks(ts)", []);
        let _ = c.execute("DELETE FROM abuse_checks WHERE ts < ?", [crate::db::now() - CHECK_TTL]);
    }
    app.abuseipdb.load_quotas(&app.db);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_quotas_and_addresses() {
        assert_eq!(key_id("abcdef0123456789abcdef0123456789"), "abcdef…6789");
        let q = Quota { limit: Some(10), remaining: Some(0), reset: Some(500.0), last: None };
        assert_eq!((q.shown(400.0), q.shown(600.0)), (json!({"limit": 10, "remaining": 0, "reset": 500}), json!({"limit": 10, "remaining": 10, "reset": null})));
        for (ip, global) in [("8.8.8.8", true), ("10.1.2.3", false), ("100.64.0.1", false), ("192.168.1.1", false), ("127.0.0.1", false), ("2a00:1450::1", true), ("fe80::1", false), ("::1", false), ("2001:db8::1", false)] {
            assert_eq!(is_global(ip.parse().unwrap()), global, "{ip}");
        }
    }
}
