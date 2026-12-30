//! The audit log: who changed what. `GET /api/audit` filters, pages (newest first) and classifies the records; the
//! interface builds the sentences.

use crate::auth::User;
use crate::db::Db;
use crate::lock::Mutex;
use crate::App;
use rusqlite::types::Value as Sql;
use rusqlite::OptionalExtension;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

const LIMIT: i64 = 100;
const LIMIT_MAX: i64 = 500;

/// Names of jobs that act by themselves; every other name is a person, an API key, or the tab a person used.
pub const AUTO_ACTORS: [&str; 5] = ["bots", "honeypot", "system", "otosavunma", "eşik-uyarısı"];
/// Tabs that record the acting person and themselves in `payload.via`; old records have the tab as actor.
const VIA: [&str; 3] = ["mem", "mysql", "gbot"];
const RULE_OPS: [&str; 4] = ["add", "update", "remove", "expire"];
/// Records an operator may undo; everything else needs an admin.
const OPERATOR_UNDO: [&str; 6] = ["add", "update", "remove", "expire", "ip.note", "ip.watch"];
/// What undo can put back.
const UNDO_OPS: [&str; 6] = ["remove", "restore", "update", "setting", "ip_note", "ip_watch"];
pub const GROUPS: [&str; 16] =
    ["rule", "allow", "mode", "note", "case", "settings", "undo", "auth", "user", "key", "backup", "agent", "process", "refresh", "data", "other"];

/// action → kind of record
const GROUP: &[(&str, &str)] = &[
    ("add", "rule"), ("update", "rule"), ("remove", "rule"), ("expire", "rule"), ("cc-shadow", "rule"), ("migrate", "rule"), ("csf_deny", "rule"),
    ("urlguard.add", "rule"), ("urlguard.update", "rule"), ("urlguard.delete", "rule"),
    ("mode", "mode"), ("undo", "undo"),
    ("setting", "settings"), ("karar-sırası", "settings"), ("autodefense", "settings"), ("rules", "settings"), ("logcfg", "settings"),
    ("logcfg_restore", "settings"), ("log_error_verbosity", "settings"), ("paths.set", "settings"),
    ("licence.set", "settings"), ("licence.remove", "settings"), ("licence.online", "settings"),
    ("kill", "process"), ("kill_query", "process"), ("kill_conn", "process"), ("service_restart", "process"), ("oom_protect", "process"),
    ("oom_unprotect", "process"), ("mem_limit", "process"), ("lsphp_refresh", "process"), ("swap_zram", "process"), ("swap_file", "process"),
    ("swap_off", "process"),
    ("abuse_clear", "data"), ("auth_clear", "data"), ("scans_clear", "data"), ("slow_rotate", "data"), ("capture", "data"), ("abuse-report", "data"),
    ("indexnow_setup", "data"), ("indexnow_submit", "data"), ("gb.maint", "data"), ("gb.backfill", "data"), ("mem.snapshot", "data"),
    ("google.refresh", "refresh"), ("bots.feeds", "refresh"), ("bots.robots", "refresh"),
];
/// kind → prefix of its actions
const PREFIX: [(&str, &str); 7] = [("auth", "auth."), ("user", "user."), ("key", "key."), ("backup", "backup."), ("agent", "mcp."), ("note", "ip."), ("case", "case.")];

const IS_ALLOW: &str = "COALESCE(json_extract(payload, '$.action'), '') = 'allow'";

fn named() -> impl Iterator<Item = (&'static str, &'static str)> {
    GROUP.iter().copied()
}

pub fn group_of(action: &str, payload: &Value) -> &'static str {
    if RULE_OPS.contains(&action) && payload.get("action").and_then(Value::as_str) == Some("allow") {
        return "allow";
    }
    named().find(|(a, _)| *a == action).map(|(_, g)| g).or_else(|| PREFIX.iter().find(|(_, p)| action.starts_with(p)).map(|(g, _)| *g)).unwrap_or("other")
}

fn marks(n: usize) -> String {
    vec!["?"; n].join(",")
}

fn texts<'a>(v: impl IntoIterator<Item = &'a str>) -> Vec<Sql> {
    v.into_iter().map(|s| Sql::Text(s.to_string())).collect()
}

/// The condition that selects one kind of record, and its values.
fn group_sql(g: &str) -> (String, Vec<Sql>) {
    if g == "allow" {
        return (format!("(action IN ({}) AND {IS_ALLOW})", marks(4)), texts(RULE_OPS));
    }
    if let Some((_, p)) = PREFIX.iter().find(|(k, _)| *k == g) {
        return ("action LIKE ?".into(), vec![Sql::Text(format!("{p}%"))]);
    }
    if g == "other" {
        let names: Vec<&str> = named().map(|(a, _)| a).collect();
        let not_like = vec!["action NOT LIKE ?"; PREFIX.len()].join(" AND ");
        let mut args = texts(names.iter().copied());
        args.extend(PREFIX.iter().map(|(_, p)| Sql::Text(format!("{p}%"))));
        return (format!("(action NOT IN ({}) AND {not_like})", marks(names.len())), args);
    }
    let names: Vec<&str> = named().filter(|(_, x)| *x == g).map(|(a, _)| a).collect();
    if g == "rule" {
        let mut args = texts(names.iter().copied());
        args.extend(texts(RULE_OPS));
        return (format!("(action IN ({}) AND NOT (action IN ({}) AND {IS_ALLOW}))", marks(names.len()), marks(4)), args);
    }
    (format!("action IN ({})", marks(names.len())), texts(names.iter().copied()))
}

pub struct Failure(pub String);

fn number<T: std::str::FromStr>(q: &HashMap<String, String>, key: &str) -> Result<Option<T>, Failure> {
    match q.get(key).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) => v.trim().parse().map(Some).map_err(|_| Failure("limit, before, from ve to sayı olmalı".into())),
    }
}

/// Records about one's own account, seen also by a user limited to some sites.
const ACCOUNT: [&str; 3] = ["auth.%", "user.%", "key.%"];

/// The rows a user limited to some sites may see: those of these sites, and those of their own account.
fn scope(user: &User) -> Option<(String, Vec<Sql>)> {
    let hosts = user.hosts.as_ref()?;
    let bare = |h: &String| h.strip_prefix("www.").unwrap_or(h).to_string();
    let hosts: std::collections::BTreeSet<String> = hosts.iter().map(bare).flat_map(|h| [format!("www.{h}"), h]).collect();
    let of = "COALESCE(json_extract(payload, '$.host'), json_extract(payload, '$.payload.host'))";
    let sql = format!("({of} IN ({}) OR (actor = ? AND ({})))", marks(hosts.len()), ["action LIKE ?"; ACCOUNT.len()].join(" OR "));
    let mut args = texts(hosts.iter().map(String::as_str));
    args.extend(texts([user.name.as_str()].into_iter().chain(ACCOUNT)));
    Some((sql, args))
}

/// One page of records, as far as `user` may see them.
pub fn page(db: &Db, q: &HashMap<String, String>, user: &User) -> Result<Value, Failure> {
    let limited = user.hosts.is_some();
    // whoever is limited to some sites is never an administrator
    let admin = user.role == "admin" && !limited;
    // and is not told who else works here
    let shown = |name: String| if limited && name != user.name && !AUTO_ACTORS.contains(&name.as_str()) { "panel".to_string() } else { name };
    let limit = number::<i64>(q, "limit")?.unwrap_or(LIMIT).clamp(1, LIMIT_MAX);
    let before = number::<i64>(q, "before")?;
    let (from, to) = (number::<f64>(q, "from")?, number::<f64>(q, "to")?);
    let groups: Vec<&str> = q.get("group").map(String::as_str).unwrap_or("").split(',').filter(|g| !g.is_empty()).collect();
    if let Some(bad) = groups.iter().find(|g| !GROUPS.contains(g)) {
        return Err(Failure(format!("bilinmeyen kayıt türü: {bad}")));
    }
    let c = db.conn();
    let fail = |e: rusqlite::Error| Failure(e.to_string());
    let own = scope(user);
    let (mut wheres, mut args): (Vec<String>, Vec<Sql>) = own.clone().map(|(w, a)| (vec![w], a)).unwrap_or_default();
    // A time range becomes an id range: records are written in time order, and reading walks the primary key backwards.
    if let Some(t) = from {
        match c.query_row("SELECT id FROM enf_audit WHERE ts >= ?1 ORDER BY ts, id LIMIT 1", [t], |r| r.get::<_, i64>(0)).optional().map_err(fail)? {
            Some(id) => {
                wheres.push("id >= ?".into());
                args.push(Sql::Integer(id));
            }
            None => wheres.push("0".into()),
        }
    }
    if let Some(t) = to {
        match c.query_row("SELECT id FROM enf_audit WHERE ts <= ?1 ORDER BY ts DESC, id DESC LIMIT 1", [t], |r| r.get::<_, i64>(0)).optional().map_err(fail)? {
            Some(id) => {
                wheres.push("id <= ?".into());
                args.push(Sql::Integer(id));
            }
            None => wheres.push("0".into()),
        }
    }
    if let Some(id) = before {
        wheres.push("id < ?".into());
        args.push(Sql::Integer(id));
    }
    match q.get("actor").map(String::as_str).filter(|a| !a.is_empty()) {
        Some(a) if VIA.contains(&a) => {
            wheres.push("(actor = ? OR json_extract(payload, '$.via') = ?)".into());
            args.extend(texts([a, a]));
        }
        Some(a) => {
            wheres.push("actor = ?".into());
            args.extend(texts([a]));
        }
        None => {}
    }
    if let Some(by) = q.get("by").map(String::as_str).filter(|b| matches!(*b, "people" | "auto")) {
        wheres.push(format!("actor {} ({})", if by == "auto" { "IN" } else { "NOT IN" }, marks(AUTO_ACTORS.len())));
        args.extend(texts(AUTO_ACTORS));
    }
    if let Some(a) = q.get("action").filter(|a| !a.is_empty()) {
        wheres.push("substr(action, 1, ?) = ?".into());
        args.push(Sql::Integer(a.chars().count() as i64));
        args.push(Sql::Text(a.clone()));
    }
    if !groups.is_empty() {
        let parts: Vec<(String, Vec<Sql>)> = groups.iter().map(|g| group_sql(g)).collect();
        wheres.push(format!("({})", parts.iter().map(|p| p.0.as_str()).collect::<Vec<_>>().join(" OR ")));
        args.extend(parts.into_iter().flat_map(|p| p.1));
    }
    if let Some(text) = q.get("q").filter(|t| !t.is_empty()) {
        wheres.push("payload LIKE ? ESCAPE '\\'".into());
        args.push(Sql::Text(format!("%{}%", text.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"))));
    }
    let sql = format!(
        "SELECT id, ts, actor, action, payload, undo, undone FROM enf_audit{} ORDER BY id DESC LIMIT ?",
        if wheres.is_empty() { String::new() } else { format!(" WHERE {}", wheres.join(" AND ")) }
    );
    args.push(Sql::Integer(limit + 1));
    let mut rows: Vec<(i64, f64, String, String, String, Option<String>, i64)> = c
        .prepare(&sql)
        .and_then(|mut s| s.query_map(rusqlite::params_from_iter(args), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))?.collect())
        .map_err(fail)?;
    let more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let next = rows.last().filter(|_| more).map(|r| r.0);
    let items: Vec<Value> = rows
        .into_iter()
        .map(|(id, ts, actor, action, payload, undo, undone)| {
            let payload: Value = serde_json::from_str(&payload).unwrap_or(Value::Null);
            let undo: Value = undo.and_then(|u| serde_json::from_str(&u).ok()).unwrap_or(Value::Null);
            let may = (admin || OPERATOR_UNDO.contains(&action.as_str())) && undo.get("op").and_then(Value::as_str).is_some_and(|op| UNDO_OPS.contains(&op));
            let auto = AUTO_ACTORS.contains(&actor.as_str());
            json!({
                "id": id, "ts": ts, "actor": shown(actor), "auto": auto, "action": action,
                "group": group_of(&action, &payload), "payload": payload, "can_undo": may && undone == 0, "undone": undone != 0,
            })
        })
        .collect();
    // On a failed sign-in the name is whatever was typed; those are not offered as actors.
    let (only, args) = own.map(|(w, a)| (format!(" AND {w}"), a)).unwrap_or_default();
    let mut names: Vec<String> = c
        .prepare_cached(&format!("SELECT DISTINCT actor FROM enf_audit WHERE action != 'auth.fail'{only}"))
        .and_then(|mut s| s.query_map(rusqlite::params_from_iter(args), |r| r.get(0))?.collect())
        .map_err(fail)?;
    names.retain(|n| shown(n.clone()) == *n);
    names.sort();
    let actors: Vec<Value> = names.iter().map(|n| json!({"name": n, "auto": AUTO_ACTORS.contains(&n.as_str())})).collect();
    Ok(json!({"items": items, "actors": actors, "groups": GROUPS, "next": next}))
}

// ---------------- taking a record back ----------------

/// One at a time, so that no record is taken back twice.
static UNDOING: Mutex<()> = Mutex::new(());

/// Stores the value a setting had, and lets the module it belongs to know.
fn restore_setting(app: &App, key: &str, value: &Value) -> Result<(), String> {
    if key.is_empty() {
        return Err("ayar anahtarı yok".into());
    }
    if key == "ratelimit" {
        // HAProxy first: what it does not take is not stored
        let (limit, map) = (crate::ratelimit::Limit::from(Some(value)), crate::rl_exempt_map(app));
        if !std::path::Path::new(&map).exists() {
            // the block names this map; HAProxy does not start without the file
            let _ = std::fs::write(&map, "");
        }
        crate::cfg_change(app, |old| limit.render(old, &map), "HAProxy reload başarısız, önceki yapılandırma geri yüklendi: ")?;
    }
    app.db.set_setting(key, value).map_err(|e| e.to_string())?;
    match key {
        "bot_policy" | "bots" | "bot_cfg" | "bot_robots" => drop(crate::botpolicy::apply_policy(app)),
        crate::sites::SETTING => app.sites.reset(),
        "alerts" | crate::ops::WATCH_KEY => app.ops.wake(),
        _ => app.pro.changed(app, key)
    }
    Ok(())
}

/// `POST /api/audit/<id>/undo`. Rules, notes and the watch list may be taken back by an operator, the rest by an
/// administrator. Blocking; called from within the runtime.
pub fn undo(app: &Arc<App>, id: i64, user: &User) -> (u16, Value) {
    let refuse = |status: u16, err: &str| (status, json!({"ok": false, "err": err}));
    let _one = UNDOING.lock().unwrap_or_else(|e| e.into_inner());
    type Row = (String, String, Option<String>, i64);
    let row: rusqlite::Result<Option<Row>> =
        app.db.conn().query_row("SELECT action, payload, undo, undone FROM enf_audit WHERE id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).optional();
    let (action, payload, back, undone) = match row {
        Ok(Some(r)) => r,
        Ok(None) => return refuse(400, "audit kaydı bulunamadı"),
        Err(e) => return refuse(500, &e.to_string()),
    };
    if user.role != "admin" && !OPERATOR_UNDO.contains(&action.as_str()) {
        return refuse(403, "Bu işlem için yetkiniz yok.");
    }
    if undone != 0 {
        return refuse(400, "bu işlem zaten geri alındı");
    }
    let Some(u) = back.and_then(|b| serde_json::from_str::<Value>(&b).ok()).filter(crate::setup::truthy) else { return refuse(400, "bu işlem geri alınamaz") };
    let done = match u["op"].as_str().unwrap_or("") {
        op @ ("remove" | "restore" | "update") => {
            let r = app.writer.undo(&app.db, op, u["id"].as_i64().unwrap_or(-1), &u["fields"], &user.name).body;
            if r["ok"] == true { Ok(()) } else { Err(r["err"].as_str().unwrap_or("geri alınamadı").to_string()) }
        }
        "setting" => restore_setting(app, u["key"].as_str().unwrap_or(""), &u["value"]),
        "ip_note" | "ip_watch" => crate::ipextra::undo(app, &u),
        _ => Err("bilinmeyen geri alma işlemi".into()),
    };
    if let Err(e) = done {
        return refuse(400, &e);
    }
    if let Err(e) = app.db.conn().execute("UPDATE enf_audit SET undone = 1 WHERE id = ?1", [id]) {
        eprintln!("serverperimeter: audit record {id} taken back but not marked: {e}");
    }
    let payload = serde_json::from_str::<Value>(&payload).unwrap_or(Value::Null);
    crate::enforce::record(&app.db, &user.name, "undo", &json!({"audit_id": id, "of": action, "payload": payload}), None);
    (200, json!({"ok": true}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn who(admin: bool, hosts: Option<&[&str]>) -> User {
        User { id: 1, name: "ayse".into(), role: if admin { "admin" } else { "operator" }.into(), hosts: hosts.map(|h| h.iter().map(|x| x.to_string()).collect()), key: false, sid: None, totp: false }
    }

    #[test]
    fn a_user_limited_to_some_sites() {
        let (db, dir) = db();
        db.conn()
            .execute_batch(
                "INSERT INTO enf_audit(ts, actor, action, payload) VALUES (180, 'veli', 'add', '{\"id\":5,\"host\":\"shop.example\"}'),
                 (190, 'veli', 'undo', '{\"audit_id\":9,\"payload\":{\"host\":\"www.shop.example\"}}'), (200, 'ayse', 'auth.login', '{}'), (210, 'veli', 'auth.login', '{}');",
            )
            .unwrap();
        let v = page(&db, &HashMap::new(), &who(true, Some(&["www.shop.example"]))).unwrap_or_else(|e| panic!("{}", e.0));
        assert_eq!(ids(&v), [11, 10, 9]);
        assert_eq!((v["items"][2]["actor"].as_str(), &v["actors"]), (Some("panel"), &json!([{"name": "ayse", "auto": false}])), "the names of others are not told");
        let _ = std::fs::remove_dir_all(dir);
    }

    fn db() -> (Db, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("gw-audit-{}-{:?}", std::process::id(), std::thread::current().id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(dir.join("t.db").to_str().unwrap()).unwrap();
        db.conn()
            .execute_batch(
                "CREATE TABLE enf_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
                    payload TEXT NOT NULL, undo TEXT, undone INTEGER NOT NULL DEFAULT 0);
                 INSERT INTO enf_audit(ts, actor, action, payload, undo, undone) VALUES
                  (100, 'ayse', 'add', '{\"id\":1,\"action\":\"deny\",\"value\":\"203.0.113.5\"}', '{\"op\":\"remove\",\"id\":1}', 0),
                  (110, 'bots', 'add', '{\"id\":2,\"action\":\"allow\",\"value\":\"66.249.66.1\"}', '{\"op\":\"remove\",\"id\":2}', 0),
                  (120, 'ayse', 'setting', '{\"key\":\"alerts\"}', '{\"op\":\"setting\",\"key\":\"alerts\"}', 0),
                  (130, 'ayse', 'remove', '{\"id\":1,\"action\":\"deny\"}', '{\"op\":\"restore\",\"id\":1}', 1),
                  (140, 'x%y', 'auth.fail', '{\"why\":\"bad\"}', NULL, 0),
                  (150, 'ayse', 'kill', '{\"pid\":7,\"via\":\"mem\"}', NULL, 0),
                  (160, 'mysql', 'kill_query', '{\"id\":9}', NULL, 0),
                  (170, 'ayse', 'gizli.is', '{\"note\":\"100%_tam\"}', NULL, 0);",
            )
            .unwrap();
        (db, dir)
    }

    fn ask(db: &Db, pairs: &[(&str, &str)], admin: bool) -> Value {
        let q: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        page(db, &q, &who(admin, None)).unwrap_or_else(|e| json!({"err": e.0}))
    }

    fn ids(v: &Value) -> Vec<i64> {
        v["items"].as_array().unwrap().iter().map(|i| i["id"].as_i64().unwrap()).collect()
    }

    #[test]
    fn kinds_of_record() {
        assert_eq!(group_of("add", &json!({"action": "deny"})), "rule");
        assert_eq!(group_of("add", &json!({"action": "allow"})), "allow");
        assert_eq!((group_of("auth.login", &json!({})), group_of("ip.note", &json!({})), group_of("mcp.call", &json!({}))), ("auth", "note", "agent"));
        assert_eq!((group_of("bots.robots", &json!({})), group_of("karar-sırası", &json!({})), group_of("something", &json!({}))), ("refresh", "settings", "other"));
    }

    #[test]
    fn filters_and_pages() {
        let (db, dir) = db();
        let all = ask(&db, &[], true);
        assert_eq!(ids(&all), [8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(all["next"], Value::Null);
        let names: Vec<&str> = all["actors"].as_array().unwrap().iter().map(|a| a["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["ayse", "bots", "mysql"], "the name typed at a failed sign-in is not offered");
        assert_eq!(all["actors"][1]["auto"], true);
        let first = ask(&db, &[("limit", "3")], true);
        assert_eq!((ids(&first), first["next"].as_i64()), (vec![8, 7, 6], Some(6)));
        assert_eq!(ids(&ask(&db, &[("limit", "3"), ("before", "6")], true)), [5, 4, 3]);
        assert_eq!(ids(&ask(&db, &[("group", "rule")], true)), [4, 1]);
        assert_eq!(ids(&ask(&db, &[("group", "allow,settings")], true)), [3, 2]);
        assert_eq!(ids(&ask(&db, &[("group", "process")], true)), [7, 6]);
        assert_eq!(ids(&ask(&db, &[("group", "other")], true)), [8]);
        assert_eq!(ids(&ask(&db, &[("group", "auth")], true)), [5]);
        assert_eq!(ids(&ask(&db, &[("by", "auto")], true)), [2]);
        assert_eq!(ids(&ask(&db, &[("by", "people"), ("action", "kill")], true)), [7, 6]);
        assert_eq!(ids(&ask(&db, &[("actor", "mem")], true)), [6], "the tab is in payload.via on new records");
        assert_eq!(ids(&ask(&db, &[("actor", "mysql")], true)), [7], "and in the actor on old ones");
        assert_eq!(ids(&ask(&db, &[("from", "115"), ("to", "135")], true)), [4, 3]);
        assert_eq!(ids(&ask(&db, &[("from", "999")], true)), [0i64; 0]);
        assert_eq!(ids(&ask(&db, &[("q", "100%_")], true)), [8], "% and _ are searched as written");
        assert_eq!(ids(&ask(&db, &[("q", "1__")], true)), [0i64; 0]);
        assert_eq!(ask(&db, &[("limit", "x")], true)["err"], "limit, before, from ve to sayı olmalı");
        assert_eq!(ask(&db, &[("group", "rule,nope")], true)["err"], "bilinmeyen kayıt türü: nope");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn who_may_undo() {
        let (db, dir) = db();
        let undo = |admin| -> Vec<(i64, bool)> { ask(&db, &[], admin)["items"].as_array().unwrap().iter().map(|i| (i["id"].as_i64().unwrap(), i["can_undo"].as_bool().unwrap())).filter(|x| x.1).collect() };
        assert_eq!(undo(true), [(3, true), (2, true), (1, true)], "an undone record cannot be undone again");
        assert_eq!(undo(false), [(2, true), (1, true)], "a setting needs an admin");
        let _ = std::fs::remove_dir_all(dir);
    }
}
