//! The one writer of the rule table and of the maps built from it.
//!
//! Adding, removing, restoring, expiring and the periodic repair of the maps all pass through `Writer`, one at a time.
//!
//! Messages meant for the administrator are in the source language of the interface; they are translated on the way
//! out, so their wording is part of the catalogue.

use crate::collector::Event;
use crate::db::Db;
use crate::haproxy::Maps;
use crate::netset::Net;
use crate::rules::{self, Rule};
use regex::Regex;
use rusqlite::{Connection, OptionalExtension};
use serde::Serialize;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use crate::lock::Mutex;
use std::sync::{Arc, LazyLock};

const SEL: &str = "SELECT id, kind, value, host, action, note, duration, created, expires, idle_days, last_hit, created_by, push_cf, active FROM enf_rules";
const DEFAULT_DURATION: &str = "idle7d";
/// Networks wider than this need an explicit confirmation (IPv4, IPv6).
const WIDE: (u8, u8) = (8, 16);
const NOT_SYNCED: &str = "HAProxy runtime güncellenemedi; harita dosyası yazıldı (yeniden yüklemede uygulanır)";

pub(crate) static HOST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:\d{1,5})?$").expect("pattern"));
static ASN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?i)(?:AS)?\s*([0-9]{1,10})$").expect("pattern"));
static IDLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^idle([0-9]{1,3})d$").expect("pattern"));
static PCRE_SAYS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"regex '.*' is invalid \(([^)]*)\)").expect("pattern"));

/// JSON the way it always stood in the audit log (`, ` and `: `), so old and new records read alike.
struct Spaced;

impl serde_json::ser::Formatter for Spaced {
    fn begin_array_value<W: ?Sized + std::io::Write>(&mut self, w: &mut W, first: bool) -> std::io::Result<()> {
        if first { Ok(()) } else { w.write_all(b", ") }
    }
    fn begin_object_key<W: ?Sized + std::io::Write>(&mut self, w: &mut W, first: bool) -> std::io::Result<()> {
        if first { Ok(()) } else { w.write_all(b", ") }
    }
    fn begin_object_value<W: ?Sized + std::io::Write>(&mut self, w: &mut W) -> std::io::Result<()> {
        w.write_all(b": ")
    }
}

fn spaced(v: &Value) -> String {
    let mut out = Vec::new();
    v.serialize(&mut serde_json::Serializer::with_formatter(&mut out, Spaced)).expect("a JSON value serialises");
    String::from_utf8(out).expect("JSON is UTF-8")
}

pub(crate) fn audit(c: &Connection, actor: &str, action: &str, payload: &Value, undo: Option<&Value>) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO enf_audit(ts, actor, action, payload, undo) VALUES (?1, ?2, ?3, ?4, ?5)",
        (crate::db::now(), actor, action, spaced(payload), undo.map(spaced)),
    )
    .map(|_| ())
}

/// An audit record for something other than a rule, written in the same form.
pub fn record(db: &Db, actor: &str, action: &str, payload: &Value, undo: Option<&Value>) {
    if let Err(e) = audit(&db.conn(), actor, action, payload, undo) {
        eprintln!("serverperimeter: audit record not written ({action}): {e}");
    }
}

fn tx<T>(c: &Connection, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
    c.execute_batch("BEGIN IMMEDIATE")?;
    match f(c) {
        Ok(v) => c.execute_batch("COMMIT").map(|()| v),
        Err(e) => {
            let _ = c.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// A rule by id, active or not.
fn get(c: &Connection, id: i64) -> rusqlite::Result<Option<(Rule, bool)>> {
    c.query_row(&format!("{SEL} WHERE id = ?1"), [id], |r| Ok((rules::from_row(r)?, r.get::<_, i64>(13)? != 0))).optional()
}

fn deactivate(c: &Connection, id: i64, by: &str, now: f64) -> rusqlite::Result<bool> {
    Ok(c.execute("UPDATE enf_rules SET active = 0, removed = ?1, removed_by = ?2 WHERE id = ?3 AND active = 1", (now, by, id))? == 1)
}

fn payload(r: &Rule) -> serde_json::Map<String, Value> {
    let Value::Object(m) = json!({
        "id": r.id, "kind": r.kind, "value": r.value, "host": r.host, "action": r.action, "duration": r.duration, "note": r.note,
        "push_cf": i64::from(r.push_cf),
    }) else {
        unreachable!()
    };
    m
}

/// The moment a rule would be dropped as things stand; `None`: never.
fn end(expires: Option<f64>, idle_days: Option<i64>, base: f64) -> Option<f64> {
    match idle_days {
        Some(d) => Some(base + d as f64 * 86400.0),
        None => expires,
    }
}

/// "1h", "24h", "7d", "perm", "idle<N>d" → the name, a fixed end, or the days of silence after which the rule goes.
pub(crate) fn parse_duration(d: &str, now: f64) -> Result<(String, Option<f64>, Option<i64>), String> {
    let d = d.trim().to_lowercase();
    let d = if d.is_empty() { DEFAULT_DURATION.to_string() } else { d };
    let fixed = match d.as_str() {
        "perm" => return Ok((d, None, None)),
        "10m" => Some(600.0),
        "15m" => Some(900.0),
        "1h" => Some(3600.0),
        "24h" => Some(86400.0),
        "7d" => Some(7.0 * 86400.0),
        _ => None,
    };
    if let Some(s) = fixed {
        return Ok((d, Some(now + s), None));
    }
    match IDLE.captures(&d).and_then(|m| m[1].parse::<i64>().ok()) {
        Some(days) if (1..=365).contains(&days) => Ok((d, None, Some(days))),
        _ => Err("geçersiz süre (10m, 15m, 1h, 24h, 7d, perm, idle1d, idle7d, idle30d)".into()),
    }
}

/// With a site given, the pattern is pinned to `host+url` (left alone when it already starts with the host).
pub(crate) fn url_key(host: Option<&str>, v: &str) -> String {
    let Some(host) = host else { return v.to_string() };
    let eh = host.replace('.', r"\.");
    if v.starts_with(&format!("^{eh}")) || v.starts_with(&format!("^{host}")) {
        v.to_string()
    } else if let Some(rest) = v.strip_prefix("^/") {
        format!("^{eh}/{rest}")
    } else if v.starts_with('/') {
        format!("^{eh}{v}")
    } else if let Some(rest) = v.strip_prefix('^') {
        format!("^{eh}/{rest}")
    } else {
        format!("^{eh}/.*{v}")
    }
}

fn haproxy_bin() -> Option<&'static str> {
    ["/usr/sbin/haproxy", "/usr/local/sbin/haproxy"].into_iter().find(|p| std::path::Path::new(p).exists())
}

/// Whether HAProxy takes all of these patterns. Without HAProxy on this machine nothing speaks against them.
pub(crate) fn haproxy_takes(list: &[String]) -> bool {
    haproxy_bin().is_none() || pcre_error(&list.join(" 1\n")).is_none()
}

/// Tries the pattern with HAProxy's own compiler (`haproxy -c`); the reason it was refused, or `None`.
pub(crate) fn pcre_error(rx: &str) -> Option<String> {
    let Some(bin) = haproxy_bin() else {
        return Some("haproxy bulunamadı".into());
    };
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!("gw-rx-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    // `create_dir` refuses a path that exists, so nobody else's directory or link is ever written into
    if let Err(e) = std::fs::create_dir(&dir) {
        return Some(e.to_string());
    }
    let (map, cfg) = (dir.join("t.map"), dir.join("t.cfg"));
    let conf = format!(
        "defaults\n    mode http\n    timeout connect 1s\n    timeout client 1s\n    timeout server 1s\nfrontend rxcheck\n    bind 127.0.0.1:9\n    http-request deny if {{ req.hdr(host),map_reg({}) -m found }}\n",
        map.display()
    );
    let out = std::fs::write(&map, format!("{rx} 1\n")).and_then(|()| std::fs::write(&cfg, conf)).and_then(|()| std::process::Command::new("timeout").args(["60", bin, "-c", "-f"]).arg(&cfg).output());
    let _ = std::fs::remove_dir_all(&dir);
    match out {
        Err(e) => Some(e.to_string()),
        Ok(o) if o.status.success() => None,
        Ok(o) => {
            let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            Some(match PCRE_SAYS.captures(&text) {
                Some(m) => m[1].to_string(),
                None => {
                    let t: Vec<char> = text.trim().chars().collect();
                    t[t.len().saturating_sub(600)..].iter().collect()
                }
            })
        }
    }
}

/// Everything about a URL pattern that can be told without asking HAProxy.
fn pattern_form(rx: &str) -> Result<(), String> {
    if rx.is_empty() || rx.chars().count() > 1024 {
        return Err("URL kalıbı boş ya da çok uzun (en fazla 1024 karakter)".into());
    }
    if rx.chars().any(char::is_whitespace) {
        return Err("URL kalıbında boşluk olamaz (\\s ya da %20 kullanın)".into());
    }
    if rx.starts_with('#') {
        return Err("URL kalıbı # ile başlayamaz".into());
    }
    if let Err(e) = fancy_regex::Regex::new(rx) {
        return Err(format!("geçersiz düzenli ifade: {e}"));
    }
    Ok(())
}

pub fn check_pattern(rx: &str) -> Result<(), String> {
    pattern_form(rx)?;
    match pcre_error(rx) {
        Some(e) => Err(format!("HAProxy (PCRE) bu ifadeyi kabul etmedi: {e}")),
        None => Ok(()),
    }
}

fn overlaps(n: &Net, protected: &[Net]) -> bool {
    let hit = |n: &Net| protected.iter().any(|p| p.contains(n.first) || n.contains(p.first));
    if hit(n) {
        return true;
    }
    // an IPv4 address written as IPv6 (::ffff:a.b.c.d) is the same visitor
    match n.first {
        IpAddr::V6(a) if n.len >= 96 && u128::from(a) >> 32 == 0xFFFF => hit(&Net { first: IpAddr::V4(((u128::from(a) & 0xFFFF_FFFF) as u32).into()), len: n.len - 96 }),
        _ => false,
    }
}

/// What a new rule is asked to be, as text from a form or from a job.
#[derive(serde::Deserialize, Default)]
pub struct Wanted {
    pub kind: String,
    pub value: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub duration: String,
    #[serde(default)]
    pub note: String,
    /// recorded as the maker of the rule
    pub actor: String,
    /// the name in the audit log, when it differs (a job acting for the signed-in user)
    #[serde(default)]
    pub audit_actor: Option<String>,
    #[serde(default)]
    pub push_cf: bool,
    #[serde(default)]
    pub force: bool,
}

/// The answer to a caller, and what changed for those who keep their own view of the rules.
pub struct Done {
    pub body: Value,
    /// the set of rules is no longer what it was
    pub changed: bool,
    /// a rule mirrored to Cloudflare is involved
    pub cf: bool,
}

impl Done {
    fn refused(err: impl Into<String>) -> Done {
        Done { body: json!({"ok": false, "err": err.into()}), changed: false, cf: false }
    }
}

pub struct Writer {
    one_at_a_time: Mutex<()>,
    pub maps: Maps,
    server_ip: String,
    cloudflare_file: String,
    protected_asns: Vec<String>,
    /// changes with every change of the rule set / of the rules mirrored to Cloudflare
    version: AtomicU64,
    cf_version: AtomicU64,
}

impl Writer {
    pub fn new(maps: Maps, server_ip: &str, cloudflare_file: &str, protected_asns: Vec<String>) -> Writer {
        // starts at the clock so that a restart never repeats a number a follower has already seen
        let start = (crate::db::now() * 1000.0) as u64;
        Writer {
            one_at_a_time: Mutex::default(),
            maps,
            server_ip: server_ip.into(),
            cloudflare_file: cloudflare_file.into(),
            protected_asns,
            version: AtomicU64::new(start),
            cf_version: AtomicU64::new(start),
        }
    }

    fn protected(&self) -> Vec<Net> {
        rules::protected_nets(&self.server_ip, &self.cloudflare_file, &rules::local_addrs())
    }

    /// The rules mirrored to Cloudflare changed by another way than through this writer.
    pub fn cloudflare_changed(&self) {
        self.cf_version.fetch_add(1, Ordering::Relaxed);
    }

    pub fn cloudflare_version(&self) -> u64 {
        self.cf_version.load(Ordering::Relaxed)
    }

    fn note(&self, d: &Done) {
        if d.changed {
            self.version.fetch_add(1, Ordering::Relaxed);
        }
        if d.cf {
            self.cf_version.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Checks and tidies what was asked for → (kind, value, host, action), or the reason it cannot be. `probe`: has
    /// HAProxy try a URL pattern, which starts a process.
    #[allow(clippy::too_many_arguments)]
    pub fn normalize(&self, kind: &str, value: &str, action: &str, host: Option<&str>, force: bool, push_cf: bool, probe: bool) -> Result<(String, String, Option<String>, String), String> {
        let mut kind = kind.trim().to_lowercase();
        let mut value = value.trim().to_string();
        let action = match action.trim().to_lowercase() {
            a if a.is_empty() => "deny".to_string(),
            a => a,
        };
        if !["ip", "net", "asn", "cc", "fp", "url"].contains(&kind.as_str()) {
            return Err("geçersiz tür (ip, net, asn, cc, fp, url)".into());
        }
        if !["deny", "challenge", "allow"].contains(&action.as_str()) {
            return Err("geçersiz eylem (deny, challenge)".into());
        }
        if value.is_empty() {
            return Err("değer boş".into());
        }
        let host = match host.map(|h| h.trim().to_lowercase().trim_end_matches('.').to_string()).filter(|h| !h.is_empty()) {
            Some(h) if !HOST.is_match(&h) => return Err(format!("geçersiz host: {}", host.unwrap_or_default())),
            h => h,
        };
        if kind == "ip" && value.contains('/') {
            kind = "net".into();
        }
        let addr = kind == "ip" || kind == "net";
        if host.is_some() && kind != "cc" && kind != "url" {
            return Err("host yalnız cc ve url türlerinde kullanılabilir".into());
        }
        if action == "allow" && !addr {
            return Err("whitelist (allow) yalnız ip/ağ için kullanılabilir".into());
        }
        if push_cf && (action != "deny" || !["ip", "net", "asn", "cc"].contains(&kind.as_str())) {
            return Err("Cloudflare'a yalnız ip/ağ/ASN/ülke deny kuralları gönderilebilir".into());
        }
        match kind.as_str() {
            "ip" | "net" => {
                let net = Net::parse(&value).ok_or_else(|| format!("geçersiz IP/ağ: {value}"))?;
                value = net.key();
                kind = if net.is_host() { "ip" } else { "net" }.into();
                if action != "allow" && overlaps(&net, &self.protected()) {
                    return Err(format!("{value} korumalı ağlarla çakışıyor (Cloudflare / sunucu / özel ağ); hedef alınamaz"));
                }
                let (version, wide) = if net.first.is_ipv4() { (4, WIDE.0) } else { (6, WIDE.1) };
                if net.len < wide && !force {
                    return Err(format!("{value} çok geniş (IPv{version}'te /{wide}'den geniş); onaylamak için force:true gönderin"));
                }
            }
            "asn" => {
                let n = ASN.captures(&value).and_then(|m| m[1].parse::<u64>().ok()).filter(|n| *n != 0).ok_or_else(|| format!("geçersiz ASN: {value}"))?;
                value = format!("AS{n}");
                if self.protected_asns.contains(&value) {
                    return Err(format!("{value} korumalı ASN (Cloudflare / sunucunun kendi ağı); hedef alınamaz"));
                }
            }
            "cc" => {
                value = value.to_uppercase();
                let b = value.as_bytes();
                if !(b.len() == 2 && b[0].is_ascii_uppercase() && (b[1].is_ascii_uppercase() || b[1].is_ascii_digit())) {
                    return Err(format!("geçersiz ülke kodu: {value}"));
                }
                if host.is_some() && action != "deny" {
                    return Err("site kapsamlı ülke kuralı yalnız deny olabilir (challenge haritası ülke bazlıdır)".into());
                }
            }
            "fp" => {
                value = value.to_lowercase();
                if !(value.len() == 8 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))) {
                    return Err("parmak izi 8 haneli onaltılık olmalı".into());
                }
                if action != "deny" {
                    return Err("parmak izi için yalnız deny desteklenir".into());
                }
            }
            _ => {
                value = url_key(host.as_deref(), &value);
                if probe { check_pattern(&value) } else { pattern_form(&value) }?;
            }
        }
        Ok((kind, value, host, action))
    }

    /// Brings the named maps, file and running copy, in line with the rule table.
    fn sync(&self, db: &Db, names: &[&str]) -> bool {
        let list = match rules::load(db) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("serverperimeter: rules not read: {e}");
                return false;
            }
        };
        let mut names: Vec<&str> = names.to_vec();
        names.sort_unstable();
        names.dedup();
        let protected = if names.contains(&"wl") { self.protected() } else { Vec::new() };
        // every map is attempted even after one has failed
        names.iter().fold(true, |ok, n| self.maps.sync(n, &rules::desired(n, &list, &protected)) && ok)
    }

    pub fn add(&self, db: &Db, w: &Wanted) -> Done {
        let now = crate::db::now();
        let checked = self.normalize(&w.kind, &w.value, &w.action, w.host.as_deref(), w.force, w.push_cf, true).and_then(|t| Ok((t, parse_duration(&w.duration, now)?)));
        let ((kind, value, host, action), (dur, expires, idle_days)) = match checked {
            Ok(v) => v,
            Err(e) => return Done::refused(e),
        };
        let note: String = w.note.trim().chars().take(200).collect();
        let who = w.audit_actor.as_deref().unwrap_or(&w.actor);
        let _one = self.one_at_a_time.lock().unwrap_or_else(|e| e.into_inner());
        let made = (|| {
            let c = db.conn();
            let same = c
                .query_row(&format!("{SEL} WHERE active = 1 AND kind = ?1 AND value = ?2 AND COALESCE(host, '') = ?3 AND action = ?4"), (&kind, &value, host.as_deref().unwrap_or(""), &action), rules::from_row)
                .optional()?;
            if let Some(r) = same {
                return upgrade(&c, &r, &dur, expires, idle_days, w.push_cf, who, now).map(Err);
            }
            tx(&c, |c| {
                c.execute(
                    "INSERT INTO enf_rules(kind, value, host, action, note, duration, created, expires, idle_days, created_by, push_cf) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    (&kind, &value, &host, &action, &note, &dur, now, expires, idle_days, &w.actor, i64::from(w.push_cf)),
                )?;
                let id = c.last_insert_rowid();
                let r = c.query_row(&format!("{SEL} WHERE id = ?1"), [id], rules::from_row)?;
                audit(c, who, "add", &Value::Object(payload(&r)), Some(&json!({"op": "remove", "id": id})))?;
                Ok(Ok(r))
            })
        })();
        let done = match made {
            Err(e) => Done::refused(e.to_string()),
            Ok(Err(already)) => already,
            Ok(Ok(r)) => {
                let mut body = json!({"ok": true, "id": r.id});
                if !self.sync(db, &[rules::route(&r)]) {
                    body["warn"] = NOT_SYNCED.into();
                }
                Done { body, changed: true, cf: w.push_cf }
            }
        };
        self.note(&done);
        done
    }

    pub fn remove(&self, db: &Db, id: i64, actor: &str, audit_actor: &str) -> Done {
        self.remove_many(db, &[id], actor, audit_actor, true)
    }

    /// Removes several rules with one pass over the maps; each can be taken back from the audit log.
    pub fn remove_many(&self, db: &Db, ids: &[i64], actor: &str, audit_actor: &str, single: bool) -> Done {
        let _one = self.one_at_a_time.lock().unwrap_or_else(|e| e.into_inner());
        let now = crate::db::now();
        let gone = (|| {
            let c = db.conn();
            tx(&c, |c| {
                let mut gone = Vec::new();
                for id in ids {
                    let Some((r, true)) = get(c, *id)? else { continue };
                    if deactivate(c, r.id, actor, now)? {
                        audit(c, audit_actor, "remove", &Value::Object(payload(&r)), Some(&json!({"op": "restore", "id": r.id})))?;
                        gone.push(r);
                    }
                }
                Ok(gone)
            })
        })();
        let done = match gone {
            Err(e) => Done::refused(e.to_string()),
            Ok(gone) if single && gone.is_empty() => Done::refused("aktif kural bulunamadı"),
            Ok(gone) => {
                if !gone.is_empty() {
                    self.sync(db, &gone.iter().map(rules::route).collect::<Vec<_>>());
                }
                let body = if single { json!({"ok": true}) } else { json!({"ok": true, "removed": gone.len()}) };
                Done { body, changed: !gone.is_empty(), cf: gone.iter().any(|r| r.push_cf) }
            }
        };
        self.note(&done);
        done
    }

    /// Makes a removed rule active again; the reason when it cannot be.
    fn restore(&self, db: &Db, id: i64) -> Result<Rule, String> {
        let now = crate::db::now();
        let r = {
            let c = db.conn();
            match get(&c, id).map_err(|e| e.to_string())? {
                None => return Err("kural bulunamadı".into()),
                Some((_, true)) => return Err("kural zaten aktif".into()),
                Some((r, false)) => r,
            }
        };
        if r.expires.is_some_and(|e| e <= now) {
            return Err("kuralın süresi dolmuş; yeniden ekleyin".into());
        }
        // what was allowed then may be protected now
        self.normalize(&r.kind, &r.value, &r.action, r.host.as_deref(), true, r.push_cf, true)?;
        {
            let c = db.conn();
            let twin: Option<i64> = c
                .query_row("SELECT id FROM enf_rules WHERE active = 1 AND kind = ?1 AND value = ?2 AND COALESCE(host, '') = ?3 AND action = ?4", (&r.kind, &r.value, r.host.as_deref().unwrap_or(""), &r.action), |x| x.get(0))
                .optional()
                .map_err(|e| e.to_string())?;
            if let Some(t) = twin {
                return Err(format!("aynı kural zaten aktif (#{t})"));
            }
            // the days of silence count from now, not from before the rule was removed
            c.execute("UPDATE enf_rules SET active = 1, removed = NULL, removed_by = NULL, last_hit = ?1 WHERE id = ?2", (if r.idle_days.is_some() { Some(now) } else { r.last_hit }, id)).map_err(|e| e.to_string())?;
        }
        self.sync(db, &[rules::route(&r)]);
        Ok(r)
    }

    /// The rule half of taking back an audit record: `remove` (of an addition), `restore` (of a removal or an expiry),
    /// `update` (of a prolongation). The caller keeps the audit log.
    pub fn undo(&self, db: &Db, op: &str, id: i64, fields: &Value, actor: &str) -> Done {
        let _one = self.one_at_a_time.lock().unwrap_or_else(|e| e.into_inner());
        let out: Result<(bool, bool), String> = match op {
            "remove" => (|| {
                let found = get(&db.conn(), id).map_err(|e| e.to_string())?;
                let Some((r, true)) = found else { return Err("kural zaten pasif".to_string()) };
                deactivate(&db.conn(), r.id, actor, crate::db::now()).map_err(|e| e.to_string())?;
                self.sync(db, &[rules::route(&r)]);
                Ok((true, r.push_cf))
            })(),
            "restore" => self.restore(db, id).map(|r| (true, r.push_cf)),
            "update" => (|| {
                let c = db.conn();
                let Some((r, _)) = get(&c, id).map_err(|e| e.to_string())? else { return Err("kural bulunamadı".to_string()) };
                let cf = fields["push_cf"].as_i64().unwrap_or(0) != 0;
                c.execute(
                    "UPDATE enf_rules SET duration = ?1, expires = ?2, idle_days = ?3, last_hit = ?4, push_cf = ?5 WHERE id = ?6",
                    (fields["duration"].as_str(), fields["expires"].as_f64(), fields["idle_days"].as_i64(), fields["last_hit"].as_f64(), i64::from(cf), id),
                )
                .map_err(|e| e.to_string())?;
                Ok((true, r.push_cf != cf))
            })(),
            _ => Err("bilinmeyen geri alma işlemi".into()),
        };
        let done = match out {
            Ok((changed, cf)) => Done { body: json!({"ok": true}), changed, cf },
            Err(e) => Done::refused(e),
        };
        self.note(&done);
        done
    }

    /// Drops the rules whose fixed end has passed and those that saw no request for their days of silence.
    pub fn expire(&self, db: &Db, now: f64) -> usize {
        let _one = self.one_at_a_time.lock().unwrap_or_else(|e| e.into_inner());
        let gone = (|| {
            let c = db.conn();
            let due: Vec<Rule> = c
                .prepare_cached(&format!(
                    "{SEL} WHERE active = 1 AND ((expires IS NOT NULL AND expires <= ?1) OR (idle_days IS NOT NULL AND COALESCE(last_hit, created) + idle_days * 86400 <= ?1))"
                ))?
                .query_map([now], rules::from_row)?
                .collect::<rusqlite::Result<_>>()?;
            if due.is_empty() {
                return Ok(due);
            }
            tx(&c, |c| {
                let mut gone = Vec::new();
                for r in due {
                    if deactivate(c, r.id, "expiry", now)? {
                        let mut p = payload(&r);
                        p.insert("last_hit".into(), json!(r.last_hit));
                        // a rule that aged out can be brought back; one whose fixed end passed cannot
                        audit(c, "system", "expire", &Value::Object(p), r.idle_days.map(|_| json!({"op": "restore", "id": r.id})).as_ref())?;
                        gone.push(r);
                    }
                }
                Ok(gone)
            })
        })();
        match gone {
            Err(e) => {
                eprintln!("serverperimeter: expiry: {e}");
                0
            }
            Ok(gone) => {
                if !gone.is_empty() {
                    self.sync(db, &gone.iter().map(rules::route).collect::<Vec<_>>());
                    self.note(&Done { body: Value::Null, changed: true, cf: gone.iter().any(|r| r.push_cf) });
                }
                gone.len()
            }
        }
    }

    /// Rebuilds every rule map, file and running copy, from the table.
    pub fn reconcile(&self, db: &Db) -> bool {
        let _one = self.one_at_a_time.lock().unwrap_or_else(|e| e.into_inner());
        self.sync(db, &rules::RULE_MAPS)
    }

    /// Records when each rule last acted on a request; that is what keeps a rule with days of silence alive.
    pub fn note_hits(&self, db: &Db, events: &[Arc<Event>]) -> usize {
        let _one = self.one_at_a_time.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(list) = rules::load(db) else { return 0 };
        let hits = rules::Matcher::new(&list).hits(events);
        let now = crate::db::now();
        // a request from before the rule existed did not hit it (the log stamps whole seconds)
        let newer: Vec<(f64, i64)> = list.iter().filter_map(|r| hits.get(&r.id).map(|h| (h.1.min(now), r.id)).filter(|(ts, _)| *ts >= r.created.floor() && r.last_hit.is_none_or(|l| *ts > l))).collect();
        if newer.is_empty() {
            return 0;
        }
        let c = db.conn();
        let wrote = tx(&c, |c| {
            let mut s = c.prepare_cached("UPDATE enf_rules SET last_hit = MAX(COALESCE(last_hit, 0), ?1) WHERE id = ?2")?;
            newer.iter().try_for_each(|x| s.execute(*x).map(|_| ()))
        });
        match wrote {
            Ok(()) => newer.len(),
            Err(e) => {
                eprintln!("serverperimeter: last hits not written: {e}");
                0
            }
        }
    }

    /// One operation by its name and its arguments as JSON. The answer carries, beside the result, `changed` (the rules
    /// differ now) and `cf` (the Cloudflare mirror needs a pass).
    pub fn dispatch(&self, db: &Db, op: &str, body: &Value) -> Value {
        let text = |k: &str| body[k].as_str().unwrap_or_default();
        let who = || body["audit_actor"].as_str().unwrap_or_else(|| text("actor"));
        let done = match op {
            "add" => match serde_json::from_value::<Wanted>(body.clone()) {
                Ok(w) => self.add(db, &w),
                Err(e) => Done::refused(e.to_string()),
            },
            "remove" => self.remove(db, body["id"].as_i64().unwrap_or(-1), text("actor"), who()),
            "remove_many" => {
                let ids: Vec<i64> = body["ids"].as_array().map(|a| a.iter().filter_map(Value::as_i64).collect()).unwrap_or_default();
                self.remove_many(db, &ids, text("actor"), who(), false)
            }
            "undo" => self.undo(db, text("op"), body["id"].as_i64().unwrap_or(-1), &body["fields"], text("actor")),
            "reconcile" => Done { body: json!({"ok": self.reconcile(db)}), changed: false, cf: false },
            "state" => Done { body: json!({"ok": true, "rules": self.version.load(Ordering::Relaxed), "cloudflare": self.cf_version.load(Ordering::Relaxed)}), changed: false, cf: false },
            _ => Done::refused(format!("unknown operation: {op}")),
        };
        let mut out = done.body;
        out["changed"] = done.changed.into();
        out["cf"] = done.cf.into();
        out
    }
}

/// Every map haproxy.cfg may name.
const MAP_FILES: [&str; 45] = [
    "wl", "ban", "fp_ban", "asn_ban", "cc_ban", "cc_host_ban", "url_deny", "chal_ip", "chal_asn", "chal_cc", "chal_url", "chal_ok", "rl_exempt", "bot_allow", "ua_deny", "abuse", "feed",
    "trap", "mode", "mode_allow", "rdns_allow", "rdns_deny", "google_ok", "google_ua", "ua_rule_deny", "ua_host_deny", "ua_chal", "ua_host_chal", "ua_path_deny", "ua_path_chal", "ua_tp",
    "ua_quota", "bot_ua", "bot_ver", "bot_chal", "bot_host", "bot_rl", "bot_rl_site", "bot_path", "bot_fake", "url_rl", "url_rlw", "url_rln", "url_rla", "url_rls",
];

impl Writer {
    /// Makes the map files that are missing: HAProxy does not start when one its configuration names is not there.
    pub fn make_files(&self) {
        use std::os::unix::fs::PermissionsExt;
        for path in MAP_FILES.iter().map(|n| self.maps.path(n)) {
            // `create_new`: a file that is there is never touched
            match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(f) => drop(f.set_permissions(std::fs::Permissions::from_mode(0o644))),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => eprintln!("serverperimeter: {}: {e}", path.display()),
            }
        }
    }

    /// Once, at the very first start: the addresses somebody had in `ban.map` before there was a rule table become
    /// rules. Must run before the maps are written from the table.
    pub fn adopt_ban_file(&self, db: &Db) -> rusqlite::Result<()> {
        static WRITTEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}").expect("pattern"));
        if db.setting("enforce_migrated").is_some_and(|v| given(&v)) {
            return Ok(());
        }
        let _one = self.one_at_a_time.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.maps.path("ban");
        let file = std::fs::read(&path).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
        let (protected, now) = (self.protected(), crate::db::now());
        let (mut n, mut skipped) = (0, Vec::new());
        tx(&db.conn(), |c| {
            for line in file.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
                let (key, note) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
                let Some(net) = Net::parse(key).filter(|net| !overlaps(net, &protected)) else {
                    skipped.push(key);
                    continue;
                };
                let (kind, value) = (if net.is_host() { "ip" } else { "net" }, net.key());
                if c.query_row("SELECT 1 FROM enf_rules WHERE active = 1 AND kind = ?1 AND value = ?2 AND action = 'deny'", (kind, &value), |_| Ok(())).optional()?.is_some() {
                    continue;
                }
                let made = WRITTEN.find(note).and_then(|m| format!("{}:00Z", m.as_str()).parse::<jiff::Timestamp>().ok()).map_or(now, |t| now.min(t.as_second() as f64));
                let note: String = note.trim().chars().take(200).collect();
                c.execute(
                    "INSERT INTO enf_rules(kind, value, host, action, note, duration, created, expires, idle_days, created_by, push_cf) VALUES (?1, ?2, NULL, 'deny', ?3, ?4, ?5, NULL, 7, 'migrate', 0)",
                    (kind, value, note, DEFAULT_DURATION, made),
                )?;
                n += 1;
            }
            audit(c, "system", "migrate", &json!({"source": path.to_string_lossy(), "count": n, "skipped": skipped}), None)
        })?;
        db.set_setting("enforce_migrated", &true.into())?;
        eprintln!("serverperimeter: {n} rules taken from {}, left out: {skipped:?}", path.display());
        Ok(())
    }
}

/// A value of a request, as the interface's forms and scripts send it: empty, zero, false and missing all mean
/// "not given".
fn given(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

pub fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// A switch: the words a form may send for "on", or any other value that is given.
pub fn switched(v: &Value) -> bool {
    match v {
        Value::String(s) => matches!(s.trim().to_lowercase().as_str(), "1" | "true" | "yes" | "on" | "evet"),
        other => given(other),
    }
}

pub fn whole(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f.trunc() as i64)),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

impl Writer {
    /// `POST /api/ban`: `{kind, value, host?}` or `{ip, scope?, cc?}`, with `action`, `duration`, `note`, `push_cf`,
    /// `force`. `user` is who is signed in.
    pub fn ban_request(&self, db: &Db, j: &Value, user: &str) -> Done {
        let or = |k: &str, default: &str| if given(&j[k]) { text(&j[k]) } else { default.to_string() };
        let mut w = Wanted {
            action: or("action", "deny"),
            duration: or("duration", DEFAULT_DURATION),
            note: or("note", ""),
            push_cf: switched(&j["push_cf"]),
            force: switched(&j["force"]),
            actor: user.into(),
            ..Default::default()
        };
        if given(&j["kind"]) {
            (w.kind, w.value, w.host) = (text(&j["kind"]), text(&j["value"]), given(&j["host"]).then(|| text(&j["host"])));
        } else if given(&j["ip"]) {
            // an address from a list on screen, alone or with its /24 (/64) network; its country serves as the note
            if w.note.is_empty() && given(&j["cc"]) {
                w.note = text(&j["cc"]);
            }
            let raw = text(&j["ip"]);
            let Ok(a) = raw.trim().parse::<IpAddr>() else { return Done::refused(format!("geçersiz IP: {raw}")) };
            (w.kind, w.value) = if j["scope"] == "net" { ("net".into(), format!("{a}/{}", if a.is_ipv4() { 24 } else { 64 })) } else { ("ip".into(), a.to_string()) };
        } else {
            return Done::refused("kind + value ya da ip gerekli");
        }
        self.add(db, &w)
    }

    /// `POST /api/unban`: `{id}`, or `{net | value}` for the block rule of that address or network.
    pub fn unban_request(&self, db: &Db, j: &Value, user: &str) -> Done {
        let id = if !j["id"].is_null() {
            match whole(&j["id"]) {
                Some(id) => id,
                None => return Done::refused("geçersiz id"),
            }
        } else {
            let target = if given(&j["net"]) { &j["net"] } else { &j["value"] };
            if !given(target) {
                return Done::refused("kural bulunamadı");
            }
            let Some(key) = Net::parse(&text(target)).map(|n| n.key()) else { return Done::refused("geçersiz IP/ağ") };
            let found = rules::load(db).ok().and_then(|l| l.into_iter().find(|r| matches!(r.kind.as_str(), "ip" | "net") && r.value == key && r.action == "deny"));
            match found {
                Some(r) => r.id,
                None => return Done::refused("kural bulunamadı"),
            }
        };
        self.remove(db, id, user, user)
    }

    /// `POST /api/unban/bulk`: `{ids: […]}`.
    pub fn unban_many_request(&self, db: &Db, j: &Value, user: &str) -> Done {
        match j["ids"].as_array().filter(|a| !a.is_empty()) {
            Some(ids) => self.remove_many(db, &ids.iter().take(20000).filter_map(whole).collect::<Vec<_>>(), user, user, false),
            None => Done::refused("ids listesi gerekli"),
        }
    }
}

/// The same rule is already active: it is only ever prolonged or mirrored to Cloudflare, never shortened.
#[allow(clippy::too_many_arguments)]
fn upgrade(c: &Connection, r: &Rule, dur: &str, expires: Option<f64>, idle_days: Option<i64>, push_cf: bool, who: &str, now: f64) -> rusqlite::Result<Done> {
    let old_end = end(r.expires, r.idle_days, r.last_hit.filter(|l| *l != 0.0).unwrap_or(r.created));
    let new_end = end(expires, idle_days, now);
    let longer = old_end.is_some_and(|o| new_end.is_none_or(|n| n > o));
    let cf_up = push_cf && !r.push_cf;
    if !longer && !cf_up {
        return Ok(Done { body: json!({"ok": true, "id": r.id, "already": true}), changed: false, cf: false });
    }
    let prev = json!({"duration": r.duration, "expires": r.expires, "idle_days": r.idle_days, "last_hit": r.last_hit, "push_cf": i64::from(r.push_cf)});
    let mut upd = prev.clone();
    if longer {
        upd["duration"] = dur.into();
        upd["expires"] = json!(expires);
        upd["idle_days"] = json!(idle_days);
        upd["last_hit"] = json!(if idle_days.is_some() { Some(now) } else { r.last_hit });
    }
    if cf_up {
        upd["push_cf"] = 1.into();
    }
    tx(c, |c| {
        c.execute(
            "UPDATE enf_rules SET duration = ?1, expires = ?2, idle_days = ?3, last_hit = ?4, push_cf = ?5 WHERE id = ?6",
            (upd["duration"].as_str(), upd["expires"].as_f64(), upd["idle_days"].as_i64(), upd["last_hit"].as_f64(), upd["push_cf"].as_i64(), r.id),
        )?;
        let mut p = payload(r);
        p.insert("old".into(), prev.clone());
        p.insert("new".into(), upd.clone());
        audit(c, who, "update", &Value::Object(p), Some(&json!({"op": "update", "id": r.id, "fields": prev})))
    })?;
    Ok(Done { body: json!({"ok": true, "id": r.id, "already": true, "updated": true}), changed: true, cf: cf_up })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Bench {
        dir: std::path::PathBuf,
        db: Db,
        w: Writer,
    }

    impl Drop for Bench {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// A rule table of its own and a map directory; no HAProxy answers, so only the files are written.
    fn bench(tag: &str) -> Bench {
        let dir = std::env::temp_dir().join(format!("gw-enf-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(dir.join("t.db").to_str().unwrap()).unwrap();
        db.conn()
            .execute_batch(
                "CREATE TABLE enf_rules (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, value TEXT NOT NULL, host TEXT, action TEXT NOT NULL,
                   note TEXT NOT NULL DEFAULT '', duration TEXT NOT NULL, created REAL NOT NULL, expires REAL, idle_days INTEGER, last_hit REAL,
                   created_by TEXT NOT NULL, push_cf INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1, removed REAL, removed_by TEXT);
                 CREATE TABLE enf_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
                   payload TEXT NOT NULL, undo TEXT, undone INTEGER NOT NULL DEFAULT 0);",
            )
            .unwrap();
        std::fs::write(dir.join("cf.txt"), "173.245.48.0/20\n").unwrap();
        let w = Writer::new(Maps::new(dir.clone(), dir.join("no.sock")), "203.0.113.1", dir.join("cf.txt").to_str().unwrap(), vec!["AS13335".into()]);
        Bench { dir, db, w }
    }

    fn want(kind: &str, value: &str) -> Wanted {
        Wanted { kind: kind.into(), value: value.into(), actor: "ayse".into(), ..Default::default() }
    }

    fn file(b: &Bench, name: &str) -> String {
        std::fs::read_to_string(b.dir.join(format!("{name}.map"))).unwrap_or_default()
    }

    fn audit_rows(b: &Bench) -> Vec<(String, String, String, Option<String>)> {
        let c = b.db.conn();
        let mut s = c.prepare("SELECT actor, action, payload, undo FROM enf_audit ORDER BY id").unwrap();
        let v = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap().collect::<Result<_, _>>().unwrap();
        v
    }

    #[test]
    fn what_is_refused() {
        let b = bench("refuse");
        let err = |w: Wanted| b.w.add(&b.db, &w).body["err"].as_str().unwrap_or("-").to_string();
        assert_eq!(err(want("mac", "x")), "geçersiz tür (ip, net, asn, cc, fp, url)");
        assert_eq!(err(want("ip", " ")), "değer boş");
        assert_eq!(err(want("ip", "999.1.1.1")), "geçersiz IP/ağ: 999.1.1.1");
        assert_eq!(err(want("ip", "10.1.2.3")), "10.1.2.3 korumalı ağlarla çakışıyor (Cloudflare / sunucu / özel ağ); hedef alınamaz");
        assert_eq!(err(want("net", "173.245.0.0/16")), "173.245.0.0/16 korumalı ağlarla çakışıyor (Cloudflare / sunucu / özel ağ); hedef alınamaz", "a network that contains a protected one");
        assert_eq!(err(want("ip", "::ffff:10.1.2.3")), "::ffff:a01:203 korumalı ağlarla çakışıyor (Cloudflare / sunucu / özel ağ); hedef alınamaz");
        assert_eq!(err(want("ip", "203.0.113.1")), "203.0.113.1 korumalı ağlarla çakışıyor (Cloudflare / sunucu / özel ağ); hedef alınamaz", "the server itself");
        assert_eq!(err(want("net", "64.0.0.0/4")), "64.0.0.0/4 çok geniş (IPv4'te /8'den geniş); onaylamak için force:true gönderin");
        assert_eq!(err(want("asn", "AS0")), "geçersiz ASN: AS0");
        assert_eq!(err(want("asn", "as 13335")), "AS13335 korumalı ASN (Cloudflare / sunucunun kendi ağı); hedef alınamaz");
        assert_eq!(err(want("cc", "TUR")), "geçersiz ülke kodu: TUR");
        assert_eq!(err(want("fp", "xyz")), "parmak izi 8 haneli onaltılık olmalı");
        assert_eq!(err(Wanted { host: Some("shop.example".into()), ..want("ip", "198.51.100.1") }), "host yalnız cc ve url türlerinde kullanılabilir");
        assert_eq!(err(Wanted { host: Some("shop_example".into()), ..want("cc", "CN") }), "geçersiz host: shop_example");
        assert_eq!(err(Wanted { action: "allow".into(), ..want("cc", "CN") }), "whitelist (allow) yalnız ip/ağ için kullanılabilir");
        assert_eq!(err(Wanted { action: "challenge".into(), push_cf: true, ..want("cc", "CN") }), "Cloudflare'a yalnız ip/ağ/ASN/ülke deny kuralları gönderilebilir");
        assert_eq!(err(Wanted { duration: "2y".into(), ..want("cc", "CN") }), "geçersiz süre (10m, 15m, 1h, 24h, 7d, perm, idle1d, idle7d, idle30d)");
        assert_eq!(err(Wanted { duration: "idle400d".into(), ..want("cc", "CN") }), "geçersiz süre (10m, 15m, 1h, 24h, 7d, perm, idle1d, idle7d, idle30d)");
        assert_eq!(err(want("url", "/a b")), "URL kalıbında boşluk olamaz (\\s ya da %20 kullanın)");
        assert!(err(want("url", "/a(")).starts_with("geçersiz düzenli ifade: "));
        assert!(audit_rows(&b).is_empty() && rules::load(&b.db).unwrap().is_empty(), "a refusal leaves no trace");
        let ok = b.w.add(&b.db, &Wanted { action: "allow".into(), ..want("ip", "10.1.2.3") });
        assert_eq!(ok.body["ok"], true, "a protected address may be allowed");
        assert!(b.w.add(&b.db, &Wanted { force: true, ..want("net", "64.0.0.0/4") }).body["ok"] == true);
    }

    #[test]
    fn add_prolong_remove_restore() {
        let b = bench("life");
        let a = b.w.add(&b.db, &Wanted { note: "  scanner  ".into(), audit_actor: Some("api:robot".into()), ..want("ip", "198.51.100.77/32") });
        assert_eq!((a.body["id"].as_i64(), a.changed, a.cf), (Some(1), true, false));
        assert_eq!(a.body["warn"], NOT_SYNCED, "no HAProxy answered: the file is written and the caller is told");
        assert_eq!(file(&b, "ban"), "198.51.100.77 id1\n");
        let r = &rules::load(&b.db).unwrap()[0];
        assert_eq!((r.kind.as_str(), r.note.as_str(), r.duration.as_str(), r.idle_days, r.created_by.as_str()), ("ip", "scanner", "idle7d", Some(7), "ayse"));
        let log = audit_rows(&b);
        assert_eq!(
            (log[0].0.as_str(), log[0].1.as_str(), log[0].2.as_str(), log[0].3.as_deref()),
            ("api:robot", "add", r#"{"id": 1, "kind": "ip", "value": "198.51.100.77", "host": null, "action": "deny", "duration": "idle7d", "note": "scanner", "push_cf": 0}"#, Some(r#"{"op": "remove", "id": 1}"#))
        );

        let same = b.w.add(&b.db, &Wanted { duration: "1h".into(), ..want("ip", "198.51.100.77") });
        assert_eq!((same.body["already"].as_bool(), same.body.get("updated"), same.changed), (Some(true), None, false), "never shortened");
        let longer = b.w.add(&b.db, &Wanted { duration: "perm".into(), push_cf: true, ..want("ip", "198.51.100.77") });
        assert_eq!((longer.body["updated"].as_bool(), longer.changed, longer.cf), (Some(true), true, true));
        let r = &rules::load(&b.db).unwrap()[0];
        assert_eq!((r.duration.as_str(), r.idle_days, r.expires, r.push_cf), ("perm", None, None, true));
        let u: Value = serde_json::from_str(audit_rows(&b)[1].3.as_deref().unwrap()).unwrap();
        assert_eq!((u["op"].as_str(), u["fields"]["duration"].as_str(), u["fields"]["idle_days"].as_i64(), u["fields"]["push_cf"].as_i64()), (Some("update"), Some("idle7d"), Some(7), Some(0)));

        let back = b.w.undo(&b.db, "update", 1, &u["fields"], "ayse");
        assert_eq!((back.body["ok"].as_bool(), back.cf), (Some(true), true), "the Cloudflare mirror loses the rule again");
        assert_eq!(rules::load(&b.db).unwrap()[0].duration, "idle7d");

        b.w.add(&b.db, &Wanted { host: Some("Shop.Example.".into()), ..want("cc", "ru") });
        b.w.add(&b.db, &Wanted { action: "challenge".into(), ..want("asn", "64500") });
        assert_eq!((file(&b, "cc_host_ban"), file(&b, "chal_asn")), ("shop.example:RU id2\n".to_string(), "AS64500 id3\n".to_string()));

        assert_eq!(b.w.remove(&b.db, 99, "ayse", "ayse").body["err"], "aktif kural bulunamadı");
        let gone = b.w.remove_many(&b.db, &[1, 3, 1, 42], "ayse", "ayse", false);
        assert_eq!((gone.body["removed"].as_i64(), gone.changed), (Some(2), true));
        assert_eq!((file(&b, "ban"), file(&b, "chal_asn"), file(&b, "cc_host_ban")), (String::new(), String::new(), "shop.example:RU id2\n".to_string()));
        assert_eq!(b.w.undo(&b.db, "remove", 1, &Value::Null, "ayse").body["err"], "kural zaten pasif");

        assert_eq!(b.w.undo(&b.db, "restore", 1, &Value::Null, "ayse").body["ok"], true);
        assert_eq!(file(&b, "ban"), "198.51.100.77 id1\n");
        assert_eq!(b.w.undo(&b.db, "restore", 1, &Value::Null, "ayse").body["err"], "kural zaten aktif");
        b.w.remove(&b.db, 1, "ayse", "ayse");
        let again = b.w.add(&b.db, &want("ip", "198.51.100.77"));
        assert_eq!(b.w.undo(&b.db, "restore", 1, &Value::Null, "ayse").body["err"], format!("aynı kural zaten aktif (#{})", again.body["id"]));
        assert_eq!(b.w.undo(&b.db, "restore", 77, &Value::Null, "ayse").body["err"], "kural bulunamadı");
    }

    #[test]
    fn requests_of_the_interface() {
        let b = bench("forms");
        let ban = |j: Value| b.w.ban_request(&b.db, &j, "ayse").body;
        assert_eq!(ban(json!({}))["err"], "kind + value ya da ip gerekli");
        assert_eq!(ban(json!({"ip": "nope"}))["err"], "geçersiz IP: nope");
        assert_eq!(ban(json!({"kind": "ip"}))["err"], "değer boş");
        assert_eq!(ban(json!({"ip": " 198.51.100.200 ", "scope": "net", "cc": "TR", "push_cf": "evet", "duration": ""}))["id"], 1);
        assert_eq!(ban(json!({"ip": "2001:db8::1", "scope": "net", "note": "v6"}))["id"], 2);
        assert_eq!(ban(json!({"kind": "cc", "value": "cn", "host": "", "action": "challenge", "force": 0}))["id"], 3);
        assert_eq!(ban(json!({"kind": "asn", "value": 64500, "duration": "perm"}))["id"], 4);
        let l = rules::load(&b.db).unwrap();
        assert_eq!((l[0].value.as_str(), l[0].kind.as_str(), l[0].note.as_str(), l[0].push_cf, l[0].duration.as_str()), ("198.51.100.0/24", "net", "TR", true, "idle7d"));
        assert_eq!((l[1].value.as_str(), l[1].note.as_str()), ("2001:db8::/64", "v6"));
        assert_eq!((l[2].value.as_str(), l[2].action.as_str(), &l[2].host), ("CN", "challenge", &None));
        assert_eq!((l[3].value.as_str(), l[3].created_by.as_str()), ("AS64500", "ayse"));

        let unban = |j: Value| b.w.unban_request(&b.db, &j, "veli").body;
        assert_eq!(unban(json!({}))["err"], "kural bulunamadı");
        assert_eq!(unban(json!({"value": "x"}))["err"], "geçersiz IP/ağ");
        assert_eq!(unban(json!({"value": "198.51.100.9"}))["err"], "kural bulunamadı", "inside a blocked network, but not a rule of its own");
        assert_eq!(unban(json!({"id": "x"}))["err"], "geçersiz id");
        assert_eq!(unban(json!({"id": 77}))["err"], "aktif kural bulunamadı");
        assert_eq!(unban(json!({"net": "198.51.100.77/24"}))["ok"], true);
        assert_eq!(unban(json!({"id": "2"}))["ok"], true);
        let by: String = b.db.conn().query_row("SELECT removed_by FROM enf_rules WHERE id = 2", [], |r| r.get(0)).unwrap();
        assert_eq!(by, "veli");
        let many = |j: Value| b.w.unban_many_request(&b.db, &j, "veli").body;
        assert_eq!(many(json!({"ids": []}))["err"], "ids listesi gerekli");
        assert_eq!(many(json!({"ids": [3, "4", "x", null, 2]}))["removed"], 2);
        assert!(rules::load(&b.db).unwrap().is_empty());
    }

    #[test]
    fn rules_end_by_date_or_by_silence() {
        let b = bench("expire");
        let now = crate::db::now();
        for (v, d) in [("198.51.100.1", "1h"), ("198.51.100.2", "idle1d"), ("198.51.100.3", "idle1d"), ("198.51.100.4", "perm")] {
            b.w.add(&b.db, &Wanted { duration: d.into(), ..want("ip", v) });
        }
        b.db.conn().execute("UPDATE enf_rules SET last_hit = ?1 WHERE id = 3", [now + 80000.0]).unwrap();
        assert_eq!(b.w.expire(&b.db, now + 60.0), 0);
        b.db.conn().execute("UPDATE enf_rules SET expires = ?1 WHERE id = 1", [now - 1.0]).unwrap();
        let v0 = b.w.dispatch(&b.db, "state", &Value::Null)["rules"].as_u64();
        assert_eq!(b.w.expire(&b.db, now + 86400.0 + 5.0), 2, "the fixed hour passed; one silent day passed for the rule that saw no request");
        assert_eq!(file(&b, "ban"), "198.51.100.3 id3\n198.51.100.4 id4\n");
        assert_ne!(b.w.dispatch(&b.db, "state", &Value::Null)["rules"].as_u64(), v0, "followers are told the rules changed");
        let log = audit_rows(&b);
        let ends: Vec<_> = log.iter().filter(|r| r.1 == "expire").map(|r| (r.0.as_str(), r.3.as_deref())).collect();
        assert_eq!(ends, [("system", None), ("system", Some(r#"{"op": "restore", "id": 2}"#))], "only a rule that aged out can be brought back");
        assert_eq!(b.w.undo(&b.db, "restore", 1, &Value::Null, "ayse").body["err"], "kuralın süresi dolmuş; yeniden ekleyin");
        assert_eq!(b.w.undo(&b.db, "restore", 2, &Value::Null, "ayse").body["ok"], true);
        assert_eq!(b.w.expire(&b.db, crate::db::now() + 86000.0), 0, "brought back: its silence counts from now");
    }

    #[test]
    fn an_old_ban_file_becomes_rules_once() {
        let b = bench("adopt");
        b.db.conn().execute_batch("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)").unwrap();
        std::fs::write(b.dir.join("ban.map"), "# old\n198.51.100.7 scanner 2025-01-02T03:04\n198.51.101.0/24\n10.0.0.1 x\nnope\n198.51.100.7 again\n").unwrap();
        b.w.adopt_ban_file(&b.db).unwrap();
        b.w.adopt_ban_file(&b.db).unwrap();
        let l = rules::load(&b.db).unwrap();
        assert_eq!(l.iter().map(|r| (r.kind.as_str(), r.value.as_str(), r.idle_days)).collect::<Vec<_>>(), [("ip", "198.51.100.7", Some(7)), ("net", "198.51.101.0/24", Some(7))]);
        assert_eq!((l[0].created, l[0].note.as_str()), (1_735_787_040.0, "scanner 2025-01-02T03:04"));
        let log = audit_rows(&b);
        assert_eq!((log.len(), log[0].1.as_str()), (1, "migrate"));
        assert!(log[0].2.ends_with(r#""count": 2, "skipped": ["10.0.0.1", "nope"]}"#), "{}", log[0].2);
    }

    #[test]
    fn a_hit_keeps_a_rule_alive() {
        let b = bench("hits");
        b.w.add(&b.db, &want("ip", "198.51.100.9"));
        b.w.add(&b.db, &want("cc", "CN"));
        let ev = |ip: &str, act: &str, sec: u8| {
            let line = format!(r#"haproxy[1]: {ip} TR direct AS1 [25/Dec/2025:00:00:0{sec}] web 403 1 1 "GET a.example/" "x" f {act} "-""#);
            Arc::new(crate::collector::parse_line(&line, &mut Default::default()).unwrap())
        };
        let evs = vec![ev("198.51.100.9", "ban", 2), ev("198.51.100.9", "ban", 4), ev("9.9.9.9", "-", 4)];
        b.db.conn().execute("UPDATE enf_rules SET created = ?1", [evs[0].ts + 1.0]).unwrap();
        assert_eq!(b.w.note_hits(&b.db, &evs[..1]), 0, "a request from before the rule existed");
        assert_eq!(b.w.note_hits(&b.db, &evs), 1);
        let l = rules::load(&b.db).unwrap();
        assert!(l[0].last_hit.is_some_and(|t| (t - evs[1].ts).abs() < 0.001) && l[1].last_hit.is_none());
        assert_eq!(b.w.note_hits(&b.db, &evs), 0, "nothing newer: nothing written");
    }
}
