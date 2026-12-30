//! What people write down about an address: notes and tags, "this one is legitimate", the watch list; and the paths that count
//! as a sale. The tables of the case files, the alerts and the incidents are made here too: the page of an address and the
//! backup read them.

use crate::message::{format as fill, Arg};
use crate::pro::hook;
use crate::setup::truthy;
use crate::App;
use rusqlite::{Connection, OptionalExtension, Row};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS ip_note (ip TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '', updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS ip_watch (ip TEXT PRIMARY KEY, rpm INTEGER, on_return INTEGER NOT NULL DEFAULT 1, note TEXT NOT NULL DEFAULT '', created REAL NOT NULL, last_alert REAL, last_seen REAL);
CREATE TABLE IF NOT EXISTS inc_ip (ip TEXT NOT NULL, inc INTEGER NOT NULL, PRIMARY KEY (ip, inc)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ip_fp (ip TEXT PRIMARY KEY, ts REAL NOT NULL, score INTEGER, parts TEXT NOT NULL DEFAULT '[]', why TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS ip_alert (id INTEGER PRIMARY KEY, ts REAL NOT NULL, ip TEXT NOT NULL, rule TEXT NOT NULL, score INTEGER, reason TEXT NOT NULL DEFAULT '', action TEXT NOT NULL DEFAULT 'notify', result TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS ip_alert_ip ON ip_alert(ip, ts);
CREATE TABLE IF NOT EXISTS ip_case (id INTEGER PRIMARY KEY, title TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'açık', note TEXT NOT NULL DEFAULT '', created REAL NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS ip_case_ip (case_id INTEGER NOT NULL, ip TEXT NOT NULL, added REAL NOT NULL, note TEXT NOT NULL DEFAULT '', PRIMARY KEY (case_id, ip)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ip_case_ip_ip ON ip_case_ip(ip);
CREATE TABLE IF NOT EXISTS ip_case_ev (id INTEGER PRIMARY KEY, case_id INTEGER NOT NULL, ts REAL NOT NULL, ip TEXT, text TEXT NOT NULL);
";

const TAGS: usize = 8;
/// A request after this much silence is a return.
const RETURN_GAP: f64 = 1800.0;
/// Between two messages about one address.
const QUIET: f64 = 900.0;
pub(crate) const SALE_PATHS: [&str; 14] = ["/sepet", "/cart", "/checkout", "/odeme", "/siparis", "/order", "/iletisim", "/contact", "/teklif", "/basvuru", "/uye-ol", "/register", "/hesabim", "/my-account"];
/// The parts of the bot score by the label older marks were stored with.
const PART_LABELS: [(&str, &str); 19] = [
    ("attack", "saldırı imzası"), ("bot_ua", "UA kendini bot / araç olarak tanıtıyor"), ("fake_ua", "sahte tarayıcı UA"), ("fake_bot", "doğrulanamayan bot iddiası"), ("empty_ua", "boş UA"),
    ("chal_fail", "challenge'ı geçemiyor"), ("seq_ids", "sıralı ID taraması"), ("regular", "makine gibi düzenli aralık"), ("no_static", "statik dosya almıyor"), ("high_rate", "yüksek hız"),
    ("wide_paths", "geniş yol taraması"), ("err4", "çok sayıda 4xx"), ("login", "giriş/yönetim yollarına istek"), ("multi_ua", "birden çok UA"), ("crawl_files", "robots/sitemap okuyor"),
    ("static", "sayfa kaynaklarını yüklüyor"), ("chal_pass", "challenge'ı geçiyor"), ("cache304", "önbellek (304) kullanıyor"), ("verified_bot", "doğrulanmış bot"),
];

pub struct Extra {
    pub http: reqwest::Client,
    pub look: crate::iplookup::Lookup,
}

impl Extra {
    pub fn new() -> Extra {
        Extra { http: reqwest::Client::builder().user_agent("ServerPerimeter/1.0").timeout(Duration::from_secs(30)).build().unwrap_or_default(), look: crate::iplookup::Lookup::new() }
    }
}

pub(crate) type Reply = (u16, Value);
pub(crate) type Res<T> = rusqlite::Result<T>;

pub(crate) fn refuse(status: u16, err: &str) -> Reply {
    (status, json!({"err": err}))
}

pub(crate) fn text(j: &Value, key: &str, most: usize) -> String {
    match &j[key] {
        Value::String(s) => s.chars().take(most).collect(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

/// What a person wrote, as the audit record holds it: one line, cut.
pub(crate) fn excerpt(s: &str) -> String {
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() <= 120 { s } else { s.chars().take(119).chain(['…']).collect() }
}

pub fn address(s: &str) -> Option<String> {
    s.trim().parse::<IpAddr>().ok().map(|a| a.to_string())
}

pub(crate) fn object(r: &Row) -> Res<Value> {
    let s = r.as_ref();
    let mut m = Map::new();
    for i in 0..s.column_count() {
        let v = match r.get_ref(i)? {
            rusqlite::types::ValueRef::Null => Value::Null,
            rusqlite::types::ValueRef::Integer(n) => n.into(),
            rusqlite::types::ValueRef::Real(f) => json!(f),
            v => v.as_str().unwrap_or("").into(),
        };
        m.insert(s.column_name(i)?.into(), v);
    }
    Ok(m.into())
}

pub(crate) fn list(c: &Connection, sql: &str, args: impl rusqlite::Params) -> Res<Vec<Value>> {
    let mut q = c.prepare(sql)?;
    let v = q.query_map(args, object)?.collect();
    v
}

/// Changes a setting with an audit record that can be taken back; nothing when it is the same.
pub(crate) fn change_setting(app: &App, user: &str, key: &str, new: &Value) -> Res<()> {
    let old = app.db.setting(key).unwrap_or(Value::Null);
    if old != *new {
        app.db.set_setting(key, new)?;
        crate::enforce::record(&app.db, user, "setting", &json!({"key": key, "old": old, "new": new}), Some(&json!({"op": "setting", "key": key, "value": old})));
    }
    Ok(())
}

// ---------- notes and the watch list: rows that can be taken back ----------

#[derive(Clone, Copy, PartialEq)]
enum Kept {
    Note,
    Watch,
}

impl Kept {
    /// (table and undo operation, audit action, its row, what a person wrote of it)
    fn parts(self) -> (&'static str, &'static str, &'static str, &'static [&'static str]) {
        match self {
            Kept::Note => ("ip_note", "ip.note", "note, tags, updated", &["note", "tags"]),
            Kept::Watch => ("ip_watch", "ip.watch", "rpm, on_return, note, created, last_alert, last_seen", &["rpm", "on_return", "note"]),
        }
    }

    fn row(self, c: &Connection, ip: &str) -> Res<Option<Value>> {
        let (table, _, cols, _) = self.parts();
        c.query_row(&format!("SELECT {cols} FROM {table} WHERE ip = ?1"), [ip], object).optional()
    }

    fn written(self, row: &Option<Value>) -> Value {
        row.as_ref().map_or(Value::Null, |r| self.parts().3.iter().map(|k| r[*k].clone()).collect::<Vec<_>>().into())
    }

    /// Runs `write` and records it when the row really changed. The row before stands only in the undo part, which the API never shows.
    fn change(self, app: &App, user: &str, ip: &str, write: impl FnOnce(&Connection) -> Res<()>) -> Res<()> {
        let c = app.db.conn();
        let old = self.row(&c, ip)?;
        write(&c)?;
        let new = self.row(&c, ip)?;
        drop(c);
        if self.written(&old) == self.written(&new) {
            return Ok(());
        }
        let op = match (&old, &new) {
            (None, _) => "add",
            (_, None) => "remove",
            _ => "update",
        };
        let mut p = json!({"ip": ip, "op": op});
        if let Some(n) = &new {
            let note = excerpt(n["note"].as_str().unwrap_or(""));
            match self {
                Kept::Note => (p["note"], p["tags"]) = (note.into(), n["tags"].clone()),
                Kept::Watch => (p["rpm"], p["on_return"], p["note"]) = (n["rpm"].clone(), truthy(&n["on_return"]).into(), note.into()),
            }
        }
        let (table, action, ..) = self.parts();
        crate::enforce::record(&app.db, user, action, &p, Some(&json!({"op": table, "ip": ip, "old": old, "new": self.written(&new)})));
        Ok(())
    }
}

fn stored(v: &Value) -> rusqlite::types::Value {
    use rusqlite::types::Value as Sql;
    match v {
        Value::Null => Sql::Null,
        Value::Bool(b) => Sql::Integer(i64::from(*b)),
        Value::Number(n) => n.as_i64().map_or_else(|| Sql::Real(n.as_f64().unwrap_or(0.0)), Sql::Integer),
        Value::String(s) => Sql::Text(s.clone()),
        other => Sql::Text(other.to_string()),
    }
}

/// Puts a note or a watched address back to what it was before the audit record `u`; left alone when it was changed
/// since. Called from within the runtime.
pub fn undo(app: &Arc<App>, u: &Value) -> Result<(), String> {
    let kept = if u["op"] == "ip_note" { Kept::Note } else { Kept::Watch };
    let ip = u["ip"].as_str().ok_or("geçersiz kayıt")?;
    let old = &u["old"];
    let (table, _, cols, _) = kept.parts();
    let done = (|| {
        let c = app.db.conn();
        let cur = kept.row(&c, ip)?;
        if kept.written(&cur) != u["new"] {
            return Ok(false);
        }
        if old.is_null() {
            c.execute(&format!("DELETE FROM {table} WHERE ip = ?1"), [ip])?;
            return Ok(true);
        }
        let mut row = vec![rusqlite::types::Value::Text(ip.to_string())];
        // when it was last seen and told about goes on from now
        row.extend(cols.split(", ").map(|k| stored(cur.as_ref().filter(|_| matches!(k, "last_alert" | "last_seen")).map_or(&old[k], |c| &c[k]))));
        c.execute(&format!("INSERT OR REPLACE INTO {table}(ip, {cols}) VALUES ({})", vec!["?"; row.len()].join(",")), rusqlite::params_from_iter(row))?;
        Ok(true)
    })()
    .map_err(|e: rusqlite::Error| e.to_string())?;
    if !done {
        return Err("kayıt bu işlemden sonra değişti; elle düzeltin".into());
    }
    match kept {
        Kept::Note => hook(app, "note", json!({"ip": ip, "note": old["note"].as_str().unwrap_or(""), "tags": old["tags"].as_str().unwrap_or("")})),
        Kept::Watch => hook(app, "watch", json!({"ip": ip, "delete": old.is_null(), "rpm": old["rpm"]})),
    }
    Ok(())
}

fn note(app: &Arc<App>, user: &str, ip: &str, j: Option<&Value>) -> Res<Reply> {
    if let Some(j) = j {
        let words = text(j, "note", 1000);
        let mut tags: Vec<String> = Vec::new();
        for t in text(j, "tags", 100_000).split(',').map(|t| t.trim().chars().take(30).collect::<String>()) {
            if !t.is_empty() && !tags.contains(&t) && tags.len() < TAGS {
                tags.push(t);
            }
        }
        let tags = tags.join(",");
        Kept::Note.change(app, user, ip, |c| {
            if words.is_empty() && tags.is_empty() {
                c.execute("DELETE FROM ip_note WHERE ip = ?1", [ip])?;
            } else {
                c.execute("INSERT INTO ip_note(ip, note, tags, updated) VALUES (?1,?2,?3,?4) ON CONFLICT(ip) DO UPDATE SET note=excluded.note, tags=excluded.tags, updated=excluded.updated", (ip, &words, &tags, crate::db::now()))?;
            }
            Ok(())
        })?;
        hook(app, "note", json!({"ip": ip, "note": words, "tags": tags}));
    }
    let r = Kept::Note.row(&app.db.conn(), ip)?.unwrap_or_else(|| json!({"note": "", "tags": "", "updated": null}));
    let tags: Vec<&str> = r["tags"].as_str().unwrap_or("").split(',').filter(|t| !t.is_empty()).collect();
    Ok((200, json!({"note": r["note"], "tags": tags, "updated": r["updated"]})))
}

fn watch(app: &Arc<App>, user: &str, ip: &str, j: Option<&Value>) -> Res<Reply> {
    if let Some(j) = j {
        let gone = truthy(&j["delete"]);
        let given = Some(&j["rpm"]).filter(|v| !v.is_null() && *v != "" && !gone);
        let rpm = match given.map(|v| crate::enforce::whole(v).or_else(|| v.as_str()?.trim().parse().ok())) {
            None => None,
            Some(None) => return Ok(refuse(400, "dakika eşiği sayı olmalı")),
            Some(Some(n)) if !(1..=100_000).contains(&n) => return Ok(refuse(400, "dakika eşiği 1–100000 olmalı")),
            Some(n) => n,
        };
        Kept::Watch.change(app, user, ip, |c| {
            if gone {
                c.execute("DELETE FROM ip_watch WHERE ip = ?1", [ip])?;
            } else {
                let back = j.get("on_return").is_none_or(truthy);
                c.execute(
                    "INSERT INTO ip_watch(ip, rpm, on_return, note, created) VALUES (?1,?2,?3,?4,?5) ON CONFLICT(ip) DO UPDATE SET rpm=excluded.rpm, on_return=excluded.on_return, note=excluded.note",
                    (ip, rpm, back as i64, text(j, "note", 200), crate::db::now()),
                )?;
            }
            Ok(())
        })?;
        hook(app, "watch", json!({"ip": ip, "delete": gone, "rpm": j["rpm"]}));
    }
    let row = Kept::Watch.row(&app.db.conn(), ip)?;
    Ok((200, json!({"watch": row, "telegram": crate::message::telegram_missing(&app.db).is_none()})))
}

// ---------- "this address is legitimate" ----------

fn part_keys(parts: impl Iterator<Item = String>) -> Vec<String> {
    parts.map(|p| PART_LABELS.iter().find(|(_, l)| *l == p).map_or(p, |(k, _)| k.to_string())).collect()
}

fn stored_parts(s: &str) -> Vec<String> {
    part_keys(serde_json::from_str::<Vec<String>>(s).unwrap_or_default().into_iter())
}

fn legitimate(app: &App, user: &str, ip: &str, j: Option<&Value>) -> Res<Reply> {
    if let Some(j) = j {
        if truthy(&j["delete"]) {
            let n = app.db.conn().execute("DELETE FROM ip_fp WHERE ip = ?1", [ip])?;
            if n > 0 {
                crate::enforce::record(&app.db, user, "ip.fp", &json!({"ip": ip, "op": "remove"}), None);
            }
        } else {
            let (score, why) = (crate::enforce::whole(&j["score"]).unwrap_or(0), text(j, "why", 300));
            let parts = part_keys(j["parts"].as_array().into_iter().flatten().take(40).filter_map(|p| p.as_str()).map(|p| p.chars().take(40).collect()));
            app.db.conn().execute(
                "INSERT INTO ip_fp(ip, ts, score, parts, why) VALUES (?1,?2,?3,?4,?5) ON CONFLICT(ip) DO UPDATE SET ts=excluded.ts, score=excluded.score, parts=excluded.parts, why=excluded.why",
                (ip, crate::db::now(), score, json!(parts).to_string(), &why),
            )?;
            crate::enforce::record(&app.db, user, "ip.fp", &json!({"ip": ip, "op": "add", "score": score, "note": excerpt(&why)}), None);
        }
    }
    let mark = app.db.conn().query_row("SELECT ts, score, parts, why FROM ip_fp WHERE ip = ?1", [ip], |r| {
        Ok(json!({"ts": r.get::<_, f64>(0)?, "score": r.get::<_, Option<i64>>(1)?, "parts": stored_parts(&r.get::<_, String>(2)?), "why": r.get::<_, String>(3)?}))
    });
    Ok((200, json!({"mark": mark.optional()?})))
}

/// Which parts of the score hit legitimate addresses, and how often.
fn legitimate_all(c: &Connection) -> Res<Reply> {
    let mut rows = list(c, "SELECT ip, ts, score, parts, why FROM ip_fp ORDER BY ts DESC LIMIT 500", [])?;
    let mut n: indexmap::IndexMap<String, u64> = Default::default();
    for r in &mut rows {
        let parts = stored_parts(r["parts"].as_str().unwrap_or(""));
        for p in &parts {
            *n.entry(p.clone()).or_default() += 1;
        }
        r["parts"] = json!(parts);
    }
    n.sort_by(|_, a, _, b| b.cmp(a));
    let parts: Vec<Value> = n.iter().map(|(k, n)| json!({"k": k, "n": n})).collect();
    Ok((200, json!({"n": rows.len(), "items": &rows[..rows.len().min(100)], "parts": parts})))
}

pub(crate) fn conv_paths(app: &App) -> Value {
    app.db.setting("ip_conv_paths").filter(Value::is_array).unwrap_or_else(|| json!(SALE_PATHS))
}

/// Requests by the hour, in either form they were stored: `3:12;14:5` or 24 numbers.
pub(crate) fn hours(s: &str) -> [i64; 24] {
    let mut h = [0; 24];
    if s.contains(',') {
        s.split(',').take(24).enumerate().for_each(|(i, n)| h[i] = n.trim().parse().unwrap_or(0));
    } else {
        for (k, n) in s.split(';').filter_map(|p| p.split_once(':')) {
            if let Some(x) = k.parse::<usize>().ok().and_then(|k| h.get_mut(k)) {
                *x = n.parse().unwrap_or(0);
            }
        }
    }
    h
}

pub(crate) fn say(app: &App, template: &str, args: &[Arg]) -> String {
    let lang = crate::message::language(&app.db);
    fill(app.i18n.template(template, &lang), args)
}

/// The incidents and what belongs to them.
pub fn incident_tables(c: &Connection) -> rusqlite::Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS inc_campaigns (id TEXT PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL, host TEXT, first_seen REAL NOT NULL, last_seen REAL NOT NULL,
             episodes TEXT NOT NULL DEFAULT '[]', max_ips INTEGER NOT NULL DEFAULT 0, peak_rps REAL NOT NULL DEFAULT 0, incident_id INTEGER);
         CREATE TABLE IF NOT EXISTS inc_incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, ckey TEXT, kind TEXT NOT NULL, mkind TEXT, mvalue TEXT, host TEXT, t_start REAL NOT NULL,
             t_end REAL NOT NULL, t_seen REAL NOT NULL, label TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT '', peak_rps REAL NOT NULL DEFAULT 0, ips INTEGER NOT NULL DEFAULT 0,
             n INTEGER NOT NULL DEFAULT 0, blocked INTEGER NOT NULL DEFAULT 0, rules TEXT NOT NULL DEFAULT '[]', auto INTEGER NOT NULL DEFAULT 0, open INTEGER NOT NULL DEFAULT 1,
             detail TEXT NOT NULL DEFAULT '{}');
         CREATE INDEX IF NOT EXISTS inc_incidents_start ON inc_incidents(t_start);
         CREATE INDEX IF NOT EXISTS inc_incidents_open ON inc_incidents(open);
         CREATE TABLE IF NOT EXISTS inc_hourly (hour INTEGER NOT NULL, dim TEXT NOT NULL, key TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(hour, dim, key));
         CREATE TABLE IF NOT EXISTS inc_autolog (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, rule_id TEXT, rule_name TEXT, kind TEXT, value TEXT, host TEXT, action TEXT,
             duration TEXT, ok INTEGER NOT NULL DEFAULT 0, already INTEGER NOT NULL DEFAULT 0, err TEXT, enf_id INTEGER, reason TEXT, notified INTEGER NOT NULL DEFAULT 0, incident_id INTEGER);
         CREATE INDEX IF NOT EXISTS inc_autolog_ts ON inc_autolog(ts);",
    )
}

// ---------- the running program ----------

/// Is a watched address back, or over its limit?
async fn look_after(app: &Arc<App>) -> Res<()> {
    let rows = list(&app.db.conn(), "SELECT ip, rpm, on_return, note, last_alert, last_seen FROM ip_watch", [])?;
    if rows.is_empty() {
        return Ok(());
    }
    let mut seen: HashMap<&str, (i64, f64)> = rows.iter().filter_map(|r| Some((r["ip"].as_str()?, (0, 0.0)))).collect();
    for e in app.log.window(1) {
        if let Some(s) = seen.get_mut(&*e.ip) {
            *s = (s.0 + 1, s.1.max(e.ts));
        }
    }
    let (now, telegram) = (crate::db::now(), crate::message::telegram_missing(&app.db).is_none());
    for r in &rows {
        let ip = r["ip"].as_str().unwrap_or("");
        let (n, last) = seen[ip];
        let mut msg = match r["rpm"].as_i64().filter(|l| *l > 0) {
            Some(limit) if n >= limit => Some(say(app, "⚠️ İzlenen IP %s son 1 dk'da %d istek (eşik %d)", &[Arg::S(ip.into()), Arg::D(n), Arg::D(limit)])),
            _ if truthy(&r["on_return"]) && n > 0 && r["last_seen"].as_f64().is_none_or(|t| now - t >= RETURN_GAP) => Some(say(app, "👀 İzlenen IP %s geri geldi: son 1 dk'da %d istek", &[Arg::S(ip.into()), Arg::D(n)])),
            _ => None,
        };
        if let Some(m) = msg.as_mut().filter(|_| telegram && r["last_alert"].as_f64().is_none_or(|t| now - t >= QUIET)) {
            if let Some(note) = r["note"].as_str().filter(|n| !n.is_empty()) {
                m.push_str(&say(app, "\nNot: %s", &[Arg::S(note.into())]));
            }
            match crate::message::telegram(&app.db, &app.extra.http, m).await {
                Ok(()) => drop(app.db.conn().execute("UPDATE ip_watch SET last_alert = ?1 WHERE ip = ?2", (now, ip))?),
                Err(e) => eprintln!("serverperimeter: watch message not sent ({ip}): {e}"),
            }
        }
        if n > 0 {
            app.db.conn().execute("UPDATE ip_watch SET last_seen = ?1 WHERE ip = ?2", (last, ip))?;
        }
    }
    Ok(())
}

pub fn start(app: &Arc<App>) {
    let made = {
        let c = app.db.conn();
        c.execute_batch(SCHEMA).and_then(|()| incident_tables(&c))
    };
    if let Err(e) = made {
        eprintln!("serverperimeter: tables of the address notes: {e}");
    }
    let a = app.clone();
    tokio::spawn(async move {
        while !a.log.caught_up() {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        loop {
            if let Err(e) = look_after(&a).await {
                eprintln!("serverperimeter: watch list: {e}");
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
}

// ---------- the API ----------

/// `/api/…`, taken apart: is it answered here?
pub fn ours(post: bool, path: &[&str]) -> bool {
    match path {
        ["ip", _, "note" | "watch" | "fp"] => true,
        ["ip", _, "rdap" | "rdns" | "cloud" | "abuse" | "profile" | "extra" | "days" | "v6" | "events" | "history"] | ["asn", _, "days" | "prefixes"] | ["ipfp"] | ["abuse", "categories"] => !post,
        ["ip", _, "abuse-report"] => post,
        _ => false,
    }
}

pub async fn answer(app: &Arc<App>, user: &str, path: &[&str], q: &HashMap<String, String>, j: Option<&Value>) -> Reply {
    let done = match path {
        ["ip", ip, what] => {
            let Some(ip) = address(ip) else { return refuse(400, "geçersiz IP") };
            match *what {
                "note" => note(app, user, &ip, j),
                "watch" => watch(app, user, &ip, j),
                "fp" => legitimate(app, user, &ip, j),
                "profile" | "extra" | "days" | "v6" | "events" | "history" => return crate::ipprofile::answer(app, &ip, what, q).await,
                _ => return crate::iplookup::answer(app, user, &ip, what, q, j).await,
            }
        }
        ["asn", asn, what] => return crate::ipdays::answer(app, asn, what, q).await,
        ["ipfp"] => legitimate_all(&app.db.conn()),
        _ => return (200, crate::iplookup::categories()),
    };
    done.unwrap_or_else(|e| (500, json!({"err": e.to_string()})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_things() {
        assert_eq!(excerpt("  a \n b  "), "a b");
        assert_eq!(excerpt(&"ş".repeat(200)).chars().count(), 120);
        assert_eq!((address(" 1.2.3.4 ").as_deref(), address("2001:DB8::0001").as_deref(), address("1.2.3")), (Some("1.2.3.4"), Some("2001:db8::1"), None));
        assert_eq!((hours("3:12;14:5")[14], hours(&(0..24).map(|i| i.to_string()).collect::<Vec<_>>().join(","))[23], hours("")[0]), (5, 23, 0));
        assert_eq!(stored_parts(r#"["boş UA","login"]"#), ["empty_ua", "login"]);
        assert!(ours(true, &["ip", "1.2.3.4", "note"]) && !ours(true, &["ip", "1.2.3.4", "rdap"]) && ours(false, &["ip", "1.2.3.4", "profile"]) && !ours(true, &["asn", "AS1", "days"]) && !ours(false, &["ip", "1.2.3.4"]));
    }
}
