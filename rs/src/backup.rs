//! Backups of the configuration: one file to download, restoring with a look at what would change, a daily copy.
//!
//! What goes in, by section:
//!   rules       denials and verifications in force
//!   whitelist   allowances made by hand; those the panel derives for verified crawlers are left out
//!   protection  decision order, mode, rules for bots, names, user agents and URLs, lists, traps, automatic defence
//!   alerts      thresholds, watch rules, daily digest
//!   access      the addresses that may reach the panel
//!   panel       time zone, language, plugins, settings of the monitoring screens
//!   notes, cases   what was written about addresses
//!   users, api_keys   (when asked for) accounts and the hashes of keys
//!   secrets     (only when asked for) Telegram token, AbuseIPDB keys, webhook, trap token, and the second factor of users
//! Not in it: sessions, signing secrets of this server, statistics, logs, downloaded lists, the audit log and marks of
//! progress (`STATE`).
//!
//! The file is gzip'd JSON: `{format, product_version, created, host, sections}`. Reading, comparing and writing work on
//! a database connection; bringing the running system in line (`resync`) comes after and uses each module's own function.

use crate::auth::User;
use crate::db::Db;
use crate::enforce::whole;
use crate::lock::Mutex;
use crate::netset::{Net, NetSet};
use crate::setup::{host_name, truthy};
use crate::{auth, App};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path as UrlPath, State};
use axum::http::{header, Response, StatusCode};
use axum::routing::{get, post};
use axum::{Extension, Router};
use indexmap::{IndexMap, IndexSet};
use regex::Regex;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashSet};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

const FORMAT: i64 = 1;
const MB: usize = 1 << 20;
const MAX_UPLOAD: usize = 8 * MB;
/// Unpacked; a small file may hold a lot.
const MAX_RAW: usize = 32 * MB;
const UPLOAD_TTL: f64 = 900.0;
const KEEP_AUTO: usize = 14;
const KEEP_RESTORE: usize = 10;

#[derive(Clone, Copy, PartialEq)]
enum Is {
    Dict,
    List,
    Text,
    Flag,
}
use Is::{Dict, Flag, List, Text};

const SETTINGS: [(&str, &[(&str, Is)]); 5] = [
    ("protection", &[
        ("decision_order", Dict), ("mode", Text), ("mode_allow", List), ("ratelimit", Dict), ("challenge", Dict), ("url_guard_rules", List), ("ua_rules", Dict),
        ("ua_auto", Dict), ("bots", Dict), ("bot_policy", Dict), ("bot_cfg", Dict), ("bot_robots", Dict), ("rdns_policy", Dict), ("feeds", Dict),
        ("feeds_traps", Dict), ("abuse", Dict), ("cc_shadow", Dict), ("autodefense", Dict),
    ]),
    ("alerts", &[
        ("alerts", Dict), ("alert_watch", List), ("bot_alerts", Dict), ("incidents", Dict), ("ip_alert_rules", List), ("ip_conv_paths", List), ("ip_digest_on", Flag),
        ("feeds_abusereport", Dict), ("daily_digest", Dict),
    ]),
    ("access", &[("allowlist", List)]),
    ("panel", &[
        ("ui_tz", Text), ("ui_lang", Text), ("brand", Text), ("plugins", Dict), ("mem", Dict), ("mysqlmon", Dict), ("gbot", Dict), ("backup_auto", Dict), ("mcp", Dict),
        ("site_list", List),
    ]),
    ("secrets", &[("telegram_token", Text), ("abuseipdb_key", Text), ("abuseipdb_keys", List), ("feeds_trap_token", Text), ("ip_webhook", Dict)]),
];

/// Settings left out on purpose: secrets and paths of this server, and state. Any other key not listed above is
/// reported on the screen, so that a new one does not stay out unnoticed.
const STATE: [&str; 41] = [
    "session_secret", "challenge_secret", "enforce_migrated", "setup_done", "mode_since", "feeds_state", "schema_version", "abuse_rl_limit", "abuse_last_ok",
    "abuse_cleared_at", "abuse_kq", "abuse_gap", "incidents_backfill", "incidents_hourly_upto", "incidents_weekly_last", "bot_track_hw", "bot_seen_ai_seeded",
    "bot_weekly_sent", "gbot_backfill_auto", "gbot_backfilled", "gb_roll_hw", "gb_maint_log", "ipday_backfill", "ipday_backfill_progress", "ipday_migrate",
    "inc_ip_state", "ip_webhook_last", "ip_digest_sent", "telegram_offset", "cf_created_rulesets", "daily_digest_sent", "daily_digest_last", "gsc_key_files",
    "licence", "licence_seen", "licence_served", "licence_online", "licence_online_last", "licence_instance", "licence_token", "gbot_report_sent",
];

/// Section → what must be ticked for it to be exported.
fn needs(sid: &str) -> Option<&'static str> {
    match sid {
        "users" | "api_keys" => Some("users"),
        "secrets" => Some("secrets"),
        _ => None,
    }
}

const SECTIONS: [&str; 11] = ["rules", "whitelist", "protection", "alerts", "access", "panel", "notes", "cases", "users", "api_keys", "secrets"];

/// Shown to the user as it is.
struct Refused(String);
type Res<T> = Result<T, Refused>;

impl From<rusqlite::Error> for Refused {
    fn from(e: rusqlite::Error) -> Self {
        Refused(e.to_string())
    }
}

fn refuse<T>(why: impl Into<String>) -> Res<T> {
    Err(Refused(why.into()))
}

/// The records of a section by identity. The parts of a key are joined by a character no value holds.
type Records = IndexMap<String, Value>;
const SEP: char = '\u{1}';

fn key_of(parts: &[&str]) -> String {
    parts.join("\u{1}")
}

/// Equal as the settings screens see it: 1 is 1.0, and the order of names does not matter.
fn equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        (Value::Array(a), Value::Array(b)) => a.len() == b.len() && a.iter().zip(b).all(|(a, b)| equal(a, b)),
        (Value::Object(a), Value::Object(b)) => a.len() == b.len() && a.iter().all(|(k, v)| b.get(k).is_some_and(|w| equal(v, w))),
        _ => a == b,
    }
}

// ---------- reading fields ----------

/// A record that is not what it should be is left out and counted.
struct Bad;
type Field<T> = Result<T, Bad>;

fn text(v: &Value) -> Field<&str> {
    v.as_str().ok_or(Bad)
}

fn number(v: &Value) -> Field<f64> {
    v.as_f64().ok_or(Bad)
}

fn number_or(v: &Value, d: f64) -> Field<f64> {
    if v.is_null() { Ok(d) } else { number(v) }
}

fn between(v: &Value, lo: i64, hi: i64) -> Field<i64> {
    whole(v).filter(|n| (lo..=hi).contains(n)).ok_or(Bad)
}

fn address(v: &Value) -> Field<String> {
    text(v)?.trim().parse::<std::net::IpAddr>().map(|a| a.to_string()).map_err(|_| Bad)
}

/// Settings that end up as lines of a map file hold no control characters.
fn plain(v: &Value) -> Field<()> {
    let clean = |s: &str| if s.chars().any(|c| (c as u32) < 32 || c as u32 == 127) { Err(Bad) } else { Ok(()) };
    match v {
        Value::String(s) => clean(s),
        Value::Array(a) => a.iter().try_for_each(plain),
        Value::Object(o) => o.iter().try_for_each(|(k, v)| clean(k).and_then(|()| plain(v))),
        _ => Ok(()),
    }
}

fn rows(v: &Value) -> Res<&Vec<Value>> {
    v.as_array().ok_or_else(|| Refused("Yedek dosyası bozuk: bölüm biçimi beklenen gibi değil.".into()))
}

fn fixed(p: &str) -> Regex {
    Regex::new(p).expect("a fixed expression")
}
static NAME: LazyLock<Regex> = LazyLock::new(|| fixed(r"(?i)^[a-z0-9][a-z0-9._-]{1,31}$"));
static HOST: LazyLock<Regex> = LazyLock::new(|| fixed(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$"));
static HASH: LazyLock<Regex> = LazyLock::new(|| fixed(r"^(scrypt|pbkdf2):[\w:]+\$[^$\s]+\$[0-9a-f]+$"));
static FACTOR: LazyLock<Regex> = LazyLock::new(|| fixed(r"^[A-Z2-7]{16,128}=*$"));
static KEY_HASH: LazyLock<Regex> = LazyLock::new(|| fixed(r"^[0-9a-f]{64}$"));
static FILE: LazyLock<Regex> = LazyLock::new(|| fixed(r"^(auto-\d{4}-\d\d-\d\d|before-restore-\d{8}-\d{6})\.json\.gz$"));

/// Sites a user is limited to; an empty list means none.
fn hosts(v: &Value) -> Field<Value> {
    let items: Vec<String> = match v {
        Value::Null => Vec::new(),
        Value::String(s) => s.split(|c: char| c.is_whitespace() || c == ',' || c == ';').map(str::to_string).collect(),
        Value::Array(a) => a.iter().map(|x| text(x).map(str::to_string)).collect::<Field<_>>()?,
        _ => return Err(Bad),
    };
    let items: IndexSet<String> = items.iter().map(|h| h.trim().to_lowercase()).filter(|h| !h.is_empty()).collect();
    if !items.iter().all(|h| HOST.is_match(h)) {
        return Err(Bad);
    }
    Ok(if items.is_empty() { Value::Null } else { json!(items) })
}

/// A setting as its own module would take it.
fn setting_ok(app: &App, k: &str, v: &Value) -> Field<Value> {
    let every = |v: &Value, f: &mut dyn FnMut(&Value) -> Field<()>| v.as_array().ok_or(Bad)?.iter().try_for_each(f);
    let key = |v: &Value| text(v).and_then(|s| if s.len() >= 32 && s.chars().all(char::is_alphanumeric) { Ok(()) } else { Err(Bad) });
    match k {
        "mode" => text(v).and_then(|m| if crate::mode::MODES.contains(&m) { Ok(()) } else { Err(Bad) })?,
        "mode_allow" => return Ok(v.as_array().ok_or(Bad)?.iter().map(|x| Net::parse(text(x)?).map(|n| n.key().into()).ok_or(Bad)).collect::<Field<Vec<Value>>>()?.into()),
        "allowlist" => {
            let nets = v.as_array().ok_or(Bad)?.iter().map(|x| Net::parse(text(x)?.trim()).map(|n| format!("{}/{}", n.first, n.len)).ok_or(Bad)).collect::<Field<IndexSet<String>>>()?;
            return Ok(json!(nets));
        }
        "ratelimit" => {
            let l = crate::ratelimit::Limit::from(Some(v));
            if !(1..=1_000_000).contains(&l.req_per_min) || !(1..=10_080).contains(&l.block_minutes) {
                return Err(Bad);
            }
            return Ok(l.json());
        }
        "challenge" => {
            for (k, lo, hi) in [("ttl_hours", 1, 720), ("difficulty", 8, 26)] {
                if let Some(x) = v.get(k) {
                    between(x, lo, hi)?;
                }
            }
        }
        "url_guard_rules" => {
            let mut ids = HashSet::new();
            let mut out = Vec::new();
            for r in v.as_array().ok_or(Bad)? {
                let id = between(&r["id"], 1, 1 << 53)?;
                if !ids.insert(id) {
                    return Err(Bad);
                }
                let mut rule = crate::urlguard::checked(r).map_err(|_| Bad)?;
                rule["id"] = id.into();
                rule["created"] = number_or(&r["created"], 0.0)?.into();
                out.push(rule);
            }
            return Ok(out.into());
        }
        "ua_rules" => {
            if let Some(list) = v.get("rules") {
                every(list, &mut |r| ["id", "scope", "value", "action"].iter().try_for_each(|k| text(&r[*k]).map(|_| ())))?;
            }
        }
        "decision_order" => {
            for k in ["order", "off"] {
                if let Some(list) = v.get(k) {
                    every(list, &mut |x| text(x).map(|_| ()))?;
                }
            }
        }
        "feeds_traps" | "autodefense" => {
            if !crate::pro::restorable(k, v) {
                return Err(Bad);
            }
        }
        "alerts" => {
            if let Some(t) = v["thresholds"].as_object() {
                t.values().try_for_each(|x| x.as_f64().or_else(|| x.as_str()?.trim().parse().ok()).map(|_| ()).ok_or(Bad))?;
            }
            if truthy(&v["allowed_user_ids"]) {
                every(&v["allowed_user_ids"], &mut |x| whole(x).map(|_| ()).ok_or(Bad))?;
            }
        }
        "alert_watch" => crate::ops::normalize_watch(v).map(|_| ()).map_err(|_| Bad)?,
        "ip_alert_rules" => every(v, &mut |x| if x.is_object() { Ok(()) } else { Err(Bad) })?,
        "ui_tz" => text(v).and_then(|z| if crate::setup::tz_ok(z) { Ok(()) } else { Err(Bad) })?,
        "ui_lang" => text(v).and_then(|l| if crate::setup::langs(app).iter().any(|x| x == l) { Ok(()) } else { Err(Bad) })?,
        "site_list" => crate::sites::parse_hosts(v).map(|_| ()).map_err(|_| Bad)?,
        "abuseipdb_key" => key(v)?,
        "abuseipdb_keys" => every(v, &mut |x| key(x))?,
        "ip_webhook" => {
            if truthy(&v["url"]) && !text(&v["url"])?.starts_with("http://") && !text(&v["url"])?.starts_with("https://") {
                return Err(Bad);
            }
        }
        _ => {}
    }
    Ok(v.clone())
}

// ---------- sections ----------

/// What was left out while a file was read; the warnings are made from it.
#[derive(Default)]
struct Left {
    rules: u32,
    expired: u32,
    other: u32,
    revoked: u32,
    factor: u32,
    unknown: Vec<String>,
    invalid: Vec<String>,
}

struct Plan {
    add: Records,
    change: Records,
    remove: Vec<String>,
    same: usize,
}

impl Plan {
    fn counts(&self) -> Value {
        json!({"add": self.add.len(), "change": self.change.len(), "remove": self.remove.len(), "same": self.same})
    }
}

const RULE_COLS: [&str; 11] = ["kind", "value", "host", "action", "note", "duration", "created", "expires", "idle_days", "created_by", "push_cf"];
/// table, then column and whether it is text, a number, or a number that may be missing
const NOTES: [(&str, &[(&str, char)]); 3] = [
    ("ip_note", &[("note", 't'), ("tags", 't'), ("updated", 'n')]),
    ("ip_watch", &[("rpm", 'o'), ("on_return", 'n'), ("note", 't'), ("created", 'n')]),
    ("ip_fp", &[("ts", 'n'), ("score", 'o'), ("parts", 'l'), ("why", 't')]),
];

fn has_table(c: &Connection, name: &str) -> bool {
    c.query_row("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1", [name], |_| Ok(())).optional().ok().flatten().is_some()
}

fn cell(r: &rusqlite::Row, i: usize) -> rusqlite::Result<Value> {
    use rusqlite::types::ValueRef;
    Ok(match r.get_ref(i)? {
        ValueRef::Null | ValueRef::Blob(_) => Value::Null,
        ValueRef::Integer(n) => n.into(),
        ValueRef::Real(x) => x.into(),
        ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned().into(),
    })
}

fn sql(v: &Value) -> rusqlite::types::Value {
    use rusqlite::types::Value as S;
    match v {
        Value::Null => S::Null,
        Value::Bool(b) => S::Integer(i64::from(*b)),
        Value::Number(n) => n.as_i64().map_or_else(|| S::Real(n.as_f64().unwrap_or(0.0)), S::Integer),
        Value::String(s) => S::Text(s.clone()),
        v => S::Text(v.to_string()),
    }
}

fn select(c: &Connection, q: &str, names: &[&str]) -> rusqlite::Result<Vec<Value>> {
    let mut s = c.prepare(q)?;
    let v = s.query_map([], |r| names.iter().enumerate().map(|(i, k)| Ok((k.to_string(), cell(r, i)?))).collect::<rusqlite::Result<Map<_, _>>>().map(Value::Object))?.collect();
    v
}

fn setting(c: &Connection, k: &str) -> Option<Value> {
    let raw: String = c.query_row("SELECT value FROM settings WHERE key = ?1", [k], |r| r.get(0)).optional().ok()??;
    serde_json::from_str(&raw).ok().filter(|v: &Value| !v.is_null())
}

fn put_setting(c: &Connection, k: &str, v: Option<&Value>) -> rusqlite::Result<()> {
    match v {
        None => c.execute("DELETE FROM settings WHERE key = ?1", [k]),
        Some(v) => c.execute("INSERT INTO settings(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v.to_string())),
    }
    .map(|_| ())
}

fn settings_of(sid: &str) -> Option<&'static [(&'static str, Is)]> {
    SETTINGS.iter().find(|s| s.0 == sid).map(|s| s.1)
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

fn rule_key(r: &Value) -> String {
    key_of(&[s(r, "kind"), s(r, "value"), s(r, "host"), s(r, "action")])
}

/// The list of sites is kept as JSON text in the database.
fn with_hosts(mut r: Value) -> Value {
    r["hosts"] = r["hosts"].as_str().and_then(|h| serde_json::from_str(h).ok()).unwrap_or(Value::Null);
    r
}

fn load(c: &Connection, sid: &str) -> rusqlite::Result<Records> {
    let table = match sid {
        "rules" | "whitelist" => "enf_rules",
        "notes" => "",
        "cases" => "ip_case",
        "users" => "users",
        "api_keys" => "api_keys",
        _ => "settings",
    };
    if !table.is_empty() && !has_table(c, table) {
        return Ok(Records::new());
    }
    Ok(match sid {
        "rules" | "whitelist" => {
            let which = if sid == "rules" { "action != 'allow'" } else { "action = 'allow' AND created_by != 'bots'" };
            let mut out = Records::new();
            for mut r in select(c, &format!("SELECT {} FROM enf_rules WHERE active = 1 AND {which} ORDER BY id", RULE_COLS.join(", ")), &RULE_COLS)? {
                if r["host"] == "" {
                    r["host"] = Value::Null;
                }
                out.insert(rule_key(&r), r);
            }
            out
        }
        "users" => select(c, "SELECT name, pw_hash, role, created, disabled, hosts, totp_secret FROM users ORDER BY name", &["name", "pw_hash", "role", "created", "disabled", "hosts", "totp_secret"])?
            .into_iter()
            .map(|r| (s(&r, "name").to_lowercase(), with_hosts(r)))
            .collect(),
        "api_keys" => select(c, "SELECT name, prefix, hash, role, hosts, created, by FROM api_keys WHERE revoked = 0 ORDER BY id", &["name", "prefix", "hash", "role", "hosts", "created", "by"])?
            .into_iter()
            .map(|r| (s(&r, "hash").to_string(), with_hosts(r)))
            .collect(),
        "notes" => {
            let mut out = Records::new();
            for (t, cols) in NOTES.iter().filter(|t| has_table(c, t.0)) {
                let names: Vec<&str> = std::iter::once("ip").chain(cols.iter().map(|x| x.0)).collect();
                for r in select(c, &format!("SELECT {} FROM {t} ORDER BY ip", names.join(", ")), &names)? {
                    out.insert(key_of(&[t, s(&r, "ip")]), r);
                }
            }
            out
        }
        "cases" => {
            let mut by_id: IndexMap<i64, Value> = IndexMap::new();
            for mut r in select(c, "SELECT id, title, status, note, created, updated FROM ip_case ORDER BY id", &["id", "title", "status", "note", "created", "updated"])? {
                (r["ips"], r["events"]) = (json!({}), json!([]));
                by_id.insert(r["id"].as_i64().unwrap_or(0), r);
            }
            for r in select(c, "SELECT case_id, ip, added, note FROM ip_case_ip", &["case", "ip", "added", "note"])? {
                if let Some(x) = by_id.get_mut(&r["case"].as_i64().unwrap_or(0)) {
                    x["ips"][s(&r, "ip")] = json!([r["added"], r["note"]]);
                }
            }
            for r in select(c, "SELECT case_id, ts, ip, text FROM ip_case_ev ORDER BY ts, ip, text", &["case", "ts", "ip", "text"])? {
                if let Some(x) = by_id.get_mut(&r["case"].as_i64().unwrap_or(0)) {
                    let e = json!([r["ts"], s(&r, "ip"), r["text"]]);
                    let list = x["events"].as_array_mut().expect("made above");
                    if !list.contains(&e) {
                        list.push(e);
                    }
                }
            }
            by_id.into_values().map(|r| (case_key(&r), r)).collect()
        }
        _ => settings_of(sid).into_iter().flatten().filter_map(|(k, _)| Some((k.to_string(), setting(c, k).filter(|v| sid != "secrets" || truthy(v))?))).collect(),
    })
}

/// A case is known by its title and the moment it was opened.
fn case_key(r: &Value) -> String {
    key_of(&[s(r, "title"), &r["created"].as_f64().unwrap_or(0.0).to_string()])
}

/// The section as it stands in the file.
fn dump(sid: &str, recs: Records, secrets: bool) -> Value {
    match sid {
        "users" => recs
            .into_values()
            .map(|mut r| {
                r["totp"] = truthy(&r["totp_secret"]).into();
                if !secrets {
                    r.as_object_mut().expect("a record").shift_remove("totp_secret");
                }
                r
            })
            .collect(),
        "notes" => {
            let mut out: Map<String, Value> = NOTES.iter().map(|t| (t.0.to_string(), json!([]))).collect();
            for (k, r) in recs {
                let t = k.split(SEP).next().unwrap_or("");
                out[t].as_array_mut().expect("made above").push(r);
            }
            Value::Object(out)
        }
        "cases" => recs
            .into_values()
            .map(|r| {
                json!({
                    "title": r["title"], "status": r["status"], "note": r["note"], "created": r["created"], "updated": r["updated"],
                    "ips": r["ips"].as_object().into_iter().flatten().map(|(ip, x)| json!({"ip": ip, "added": x[0], "note": x[1]})).collect::<Vec<_>>(),
                    "events": r["events"].as_array().into_iter().flatten().map(|e| json!({"ts": e[0], "ip": if e[1] == "" { Value::Null } else { e[1].clone() }, "text": e[2]})).collect::<Vec<_>>(),
                })
            })
            .collect(),
        "rules" | "whitelist" | "api_keys" => recs.into_values().collect(),
        _ => Value::Object(recs.into_iter().collect()),
    }
}

/// → the records of a section of the file, and the settings that could not be read: those stay as they are here.
fn parse(app: &App, sid: &str, raw: &Value, revoked: &HashSet<String>, now: f64, left: &mut Left) -> Res<(Records, HashSet<String>)> {
    let mut out = Records::new();
    let mut bad = HashSet::new();
    match sid {
        "rules" | "whitelist" => {
            let w = &app.writer;
            for r in rows(raw)? {
                let one = (|| {
                    let allow = sid == "whitelist";
                    if (r["action"] == "allow") != allow {
                        return Err(Bad);
                    }
                    let by: String = if truthy(&r["created_by"]) { text(&r["created_by"])?.chars().take(64).collect() } else { "backup".into() };
                    if allow && by == "bots" {
                        return Ok(None);
                    }
                    let cf = truthy(&r["push_cf"]);
                    let host = if r["host"].is_null() { None } else { Some(text(&r["host"])?) };
                    let (kind, value, host, action) = w.normalize(text(&r["kind"])?, text(&r["value"])?, text(&r["action"])?, host, true, cf, true).map_err(|_| Bad)?;
                    let (dur, expires, idle) = crate::enforce::parse_duration(text(&r["duration"])?, now).map_err(|_| Bad)?;
                    let expires = match expires {
                        Some(e) => Some(e.min(number(&r["expires"])?)),
                        None => None,
                    };
                    if expires.is_some_and(|e| e <= now) {
                        return Ok(Some(None));
                    }
                    let note = if truthy(&r["note"]) { text(&r["note"])? } else { "" };
                    let note: String = note.chars().map(|c| if (c as u32) < 32 || c as u32 == 127 { ' ' } else { c }).take(200).collect();
                    Ok(Some(Some(json!({
                        "kind": kind, "value": value, "host": host, "action": action, "note": note, "duration": dur, "created": number_or(&r["created"], now)?,
                        "expires": expires, "idle_days": idle, "created_by": by, "push_cf": i64::from(cf),
                    }))))
                })();
                match one {
                    Ok(Some(Some(r))) => {
                        out.insert(rule_key(&r), r);
                    }
                    Ok(Some(None)) => left.expired += 1,
                    Ok(None) => {}
                    Err(Bad) => left.rules += 1,
                }
            }
        }
        "users" => {
            for r in rows(raw)? {
                let one = (|| {
                    let name = text(&r["name"])?;
                    if !NAME.is_match(name) || name.eq_ignore_ascii_case("panel") || !auth::ROLES.contains(&text(&r["role"])?) || !HASH.is_match(text(&r["pw_hash"])?) {
                        return Err(Bad);
                    }
                    let mut u = json!({"name": name, "pw_hash": r["pw_hash"], "role": r["role"], "created": number_or(&r["created"], now)?, "disabled": i64::from(truthy(&r["disabled"])), "hosts": hosts(&r["hosts"])?});
                    // without the second factor in the file the one here stays; the record then has no such field
                    if truthy(&r["totp_secret"]) {
                        if !FACTOR.is_match(text(&r["totp_secret"])?) {
                            return Err(Bad);
                        }
                        u["totp_secret"] = r["totp_secret"].clone();
                    } else if truthy(&r["totp"]) {
                        left.factor += 1;
                    }
                    Ok((name.to_lowercase(), u))
                })();
                match one {
                    Ok((k, u)) => {
                        out.insert(k, u);
                    }
                    Err(Bad) => left.other += 1,
                }
            }
        }
        "api_keys" => {
            for r in rows(raw)? {
                let one = (|| {
                    let hash = text(&r["hash"])?;
                    if !NAME.is_match(text(&r["name"])?) || !auth::ROLES.contains(&text(&r["role"])?) || !KEY_HASH.is_match(hash) {
                        return Err(Bad);
                    }
                    let by = if truthy(&r["by"]) { text(&r["by"])? } else { "" };
                    Ok((
                        hash.to_string(),
                        json!({"name": r["name"], "prefix": text(&r["prefix"])?.chars().take(12).collect::<String>(), "hash": hash, "role": r["role"], "hosts": hosts(&r["hosts"])?,
                               "created": number_or(&r["created"], now)?, "by": by.chars().take(64).collect::<String>()}),
                    ))
                })();
                match one {
                    // a key taken back here does not open again
                    Ok((k, _)) if revoked.contains(&k) => left.revoked += 1,
                    Ok((k, r)) => {
                        out.insert(k, r);
                    }
                    Err(Bad) => left.other += 1,
                }
            }
        }
        "notes" => {
            let all = raw.as_object().ok_or_else(|| Refused("Yedek dosyası bozuk: bölüm biçimi beklenen gibi değil.".into()))?;
            let none = json!([]);
            for (t, cols) in NOTES {
                for r in rows(all.get(t).unwrap_or(&none))? {
                    let one = (|| {
                        let ip = address(&r["ip"])?;
                        let mut x = json!({"ip": ip});
                        for (k, kind) in cols {
                            let v = r.get(*k).ok_or(Bad)?;
                            match kind {
                                't' => text(v).map(|_| ())?,
                                'l' => serde_json::from_str::<Value>(text(v)?).ok().filter(Value::is_array).map(|_| ()).ok_or(Bad)?,
                                'o' if v.is_null() => {}
                                _ => number(v).map(|_| ())?,
                            }
                            x[*k] = v.clone();
                        }
                        Ok((key_of(&[t, &ip]), x))
                    })();
                    match one {
                        Ok((k, x)) => {
                            out.insert(k, x);
                        }
                        Err(Bad) => left.other += 1,
                    }
                }
            }
        }
        "cases" => {
            for r in rows(raw)? {
                let one = (|| {
                    let mut x = json!({"title": text(&r["title"])?, "status": text(&r["status"])?, "note": text(&r["note"])?, "created": number(&r["created"])?, "updated": number(&r["updated"])?, "ips": {}, "events": []});
                    for i in r["ips"].as_array().ok_or(Bad)? {
                        x["ips"][address(&i["ip"])?] = json!([number(&i["added"])?, if truthy(&i["note"]) { text(&i["note"])? } else { "" }]);
                    }
                    let mut events = Vec::new();
                    for e in r["events"].as_array().ok_or(Bad)? {
                        let e = json!([number(&e["ts"])?, if truthy(&e["ip"]) { address(&e["ip"])? } else { String::new() }, text(&e["text"])?]);
                        if !events.iter().any(|o| equal(o, &e)) {
                            events.push(e);
                        }
                    }
                    x["events"] = events.into();
                    Ok((case_key(&x), x))
                })();
                match one {
                    Ok((k, x)) => {
                        out.insert(k, x);
                    }
                    Err(Bad) => left.other += 1,
                }
            }
        }
        _ => {
            let keys = settings_of(sid).unwrap_or(&[]);
            for (k, v) in raw.as_object().ok_or_else(|| Refused("Yedek dosyası bozuk: bölüm biçimi beklenen gibi değil.".into()))? {
                let Some((_, is)) = keys.iter().find(|x| x.0 == k) else {
                    left.unknown.push(k.chars().take(40).collect());
                    continue;
                };
                if v.is_null() {
                    continue;
                }
                let kind = match is {
                    Dict => v.is_object(),
                    List => v.is_array(),
                    Text => v.is_string(),
                    Flag => v.is_boolean(),
                };
                let one = if !kind { Err(Bad) } else if matches!(sid, "protection" | "secrets") { plain(v).and_then(|()| setting_ok(app, k, v)) } else { setting_ok(app, k, v) };
                match one {
                    Ok(v) => {
                        out.insert(k.clone(), v);
                    }
                    Err(Bad) => {
                        left.invalid.push(k.clone());
                        bad.insert(k.clone());
                    }
                }
            }
        }
    }
    Ok((out, bad))
}

/// A record both sides have, as it will be written. `merge`: addresses and evidence of a case add up.
fn resolve(sid: &str, cur: &Value, new: &Value, merge: bool) -> Value {
    let mut out = new.clone();
    if sid == "users" && new.get("totp_secret").is_none() {
        out["totp_secret"] = cur["totp_secret"].clone();
    }
    if sid == "cases" && merge {
        for (ip, x) in cur["ips"].as_object().into_iter().flatten() {
            if out["ips"].get(ip).is_none() {
                out["ips"][ip] = x.clone();
            }
        }
        let list = out["events"].as_array_mut().expect("a parsed case");
        for e in cur["events"].as_array().into_iter().flatten() {
            if !list.iter().any(|o| equal(o, e)) {
                list.push(e.clone());
            }
        }
    }
    out
}

fn same(sid: &str, a: &Value, b: &Value) -> bool {
    let fields = |f: &[&str]| f.iter().all(|k| equal(&a[*k], &b[*k]));
    match sid {
        "rules" | "whitelist" => fields(&["note", "duration", "expires", "idle_days", "push_cf"]),
        "users" => fields(&["pw_hash", "role", "disabled", "hosts", "totp_secret"]),
        "api_keys" => fields(&["name", "role", "hosts"]),
        "notes" => a.as_object().into_iter().flatten().all(|(k, v)| matches!(k.as_str(), "updated" | "created" | "ts") || equal(v, &b[k])),
        "cases" => {
            let list = |v: &Value| v["events"].as_array().cloned().unwrap_or_default();
            let (x, y) = (list(a), list(b));
            fields(&["status", "note", "ips"]) && x.len() == y.len() && x.iter().all(|e| y.iter().any(|o| equal(o, e)))
        }
        _ => equal(a, b),
    }
}

/// merge: what is new is added, the file wins where both differ, what is only here stays. replace: what is only here
/// goes. What could not be read (`bad`) and the account of the one restoring (`keep`) are not touched.
fn plan(sid: &str, local: &Records, incoming: &Records, bad: &HashSet<String>, merge: bool, keep: Option<&str>) -> Plan {
    let kept = |k: &str| sid == "users" && keep.is_some_and(|u| u == k);
    let mut p = Plan { add: Records::new(), change: Records::new(), remove: Vec::new(), same: 0 };
    for (k, new) in incoming.iter().filter(|(k, _)| !kept(k)) {
        let Some(cur) = local.get(k) else {
            p.add.insert(k.clone(), new.clone());
            continue;
        };
        let new = resolve(sid, cur, new, merge);
        if same(sid, cur, &new) {
            p.same += 1;
        } else {
            p.change.insert(k.clone(), new);
        }
    }
    if !merge {
        p.remove = local.keys().filter(|k| !incoming.contains_key(*k) && !bad.contains(*k) && !kept(k)).cloned().collect();
    }
    p
}

fn write(c: &Connection, sid: &str, p: &Plan, local: &Records, now: f64, actor: &str) -> rusqlite::Result<()> {
    let written = || p.add.iter().chain(&p.change);
    let limited = |r: &Value| if r["hosts"].is_array() { Some(r["hosts"].to_string()) } else { None };
    match sid {
        "rules" | "whitelist" => {
            // a crawler's allowance made by the panel may be there already: it becomes one made by hand
            let mut ids: IndexMap<String, i64> = IndexMap::new();
            for r in select(c, "SELECT id, kind, value, host, action FROM enf_rules WHERE active = 1", &["id", "kind", "value", "host", "action"])? {
                ids.insert(rule_key(&r), r["id"].as_i64().unwrap_or(0));
            }
            for (k, r) in written() {
                // the days of silence count from now
                let hit = r["idle_days"].is_number().then_some(now);
                if let Some(id) = ids.get(k) {
                    c.execute(
                        "UPDATE enf_rules SET note=?1, duration=?2, expires=?3, idle_days=?4, push_cf=?5, created_by=?6, last_hit=COALESCE(?7, last_hit) WHERE id=?8",
                        params![sql(&r["note"]), sql(&r["duration"]), sql(&r["expires"]), sql(&r["idle_days"]), sql(&r["push_cf"]), sql(&r["created_by"]), hit, id],
                    )?;
                } else {
                    let vals = RULE_COLS.iter().map(|k| sql(&r[*k])).chain(std::iter::once(hit.into()));
                    c.execute(&format!("INSERT INTO enf_rules({}, last_hit) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", RULE_COLS.join(", ")), params_from_iter(vals))?;
                }
            }
            for id in p.remove.iter().filter_map(|k| ids.get(k)) {
                c.execute("UPDATE enf_rules SET active=0, removed=?1, removed_by=?2 WHERE id=?3", params![now, actor, id])?;
            }
        }
        "users" => {
            for r in p.add.values() {
                c.execute(
                    "INSERT INTO users(pw_hash, role, disabled, hosts, totp_secret, name, created) VALUES (?1,?2,?3,?4,?5,?6,?7)",
                    params![s(r, "pw_hash"), s(r, "role"), r["disabled"].as_i64(), limited(r), r["totp_secret"].as_str(), s(r, "name"), r["created"].as_f64()],
                )?;
            }
            for k in p.change.keys().chain(&p.remove) {
                // whose account changes signs in again
                c.execute("DELETE FROM sessions WHERE uid = (SELECT id FROM users WHERE name = ?1)", [k])?;
            }
            for (k, r) in &p.change {
                c.execute(
                    "UPDATE users SET pw_hash=?1, role=?2, disabled=?3, hosts=?4, totp_secret=?5, totp_pending=NULL WHERE name = ?6",
                    params![s(r, "pw_hash"), s(r, "role"), r["disabled"].as_i64(), limited(r), r["totp_secret"].as_str(), k],
                )?;
            }
            for k in &p.remove {
                c.execute("DELETE FROM users WHERE name = ?1", [k])?;
            }
        }
        "api_keys" => {
            for r in p.add.values() {
                c.execute(
                    "INSERT INTO api_keys(name, prefix, hash, role, hosts, created, by) VALUES (?1,?2,?3,?4,?5,?6,?7)",
                    params![s(r, "name"), s(r, "prefix"), s(r, "hash"), s(r, "role"), limited(r), r["created"].as_f64(), s(r, "by")],
                )?;
            }
            for (k, r) in &p.change {
                c.execute("UPDATE api_keys SET name=?1, role=?2, hosts=?3 WHERE hash=?4", params![s(r, "name"), s(r, "role"), limited(r), k])?;
            }
            for k in &p.remove {
                c.execute("UPDATE api_keys SET revoked = 1 WHERE hash = ?1", [k])?;
            }
        }
        "notes" => {
            for (k, r) in written() {
                let t = k.split(SEP).next().unwrap_or("");
                let r = r.as_object().expect("a record");
                let cols: Vec<&str> = r.keys().map(String::as_str).collect();
                let set: Vec<String> = cols[1..].iter().map(|x| format!("{x}=excluded.{x}")).collect();
                c.execute(&format!("INSERT INTO {t}({}) VALUES ({}) ON CONFLICT(ip) DO UPDATE SET {}", cols.join(", "), vec!["?"; cols.len()].join(","), set.join(", ")), params_from_iter(r.values().map(sql)))?;
            }
            for k in &p.remove {
                let (t, ip) = k.split_once(SEP).unwrap_or(("ip_note", ""));
                c.execute(&format!("DELETE FROM {t} WHERE ip = ?1"), [ip])?;
            }
        }
        "cases" => {
            let id_of = |k: &String| local[k]["id"].as_i64();
            for k in p.change.keys().chain(&p.remove) {
                c.execute("DELETE FROM ip_case_ip WHERE case_id = ?1", [id_of(k)])?;
                c.execute("DELETE FROM ip_case_ev WHERE case_id = ?1", [id_of(k)])?;
            }
            for k in &p.remove {
                c.execute("DELETE FROM ip_case WHERE id = ?1", [id_of(k)])?;
            }
            for (k, r) in written() {
                let vals = [s(r, "title").to_string(), s(r, "status").to_string(), s(r, "note").to_string()];
                let id = if p.change.contains_key(k) {
                    c.execute("UPDATE ip_case SET title=?1, status=?2, note=?3, created=?4, updated=?5 WHERE id=?6", params![vals[0], vals[1], vals[2], r["created"].as_f64(), r["updated"].as_f64(), id_of(k)])?;
                    id_of(k).unwrap_or(0)
                } else {
                    c.execute("INSERT INTO ip_case(title, status, note, created, updated) VALUES (?1,?2,?3,?4,?5)", params![vals[0], vals[1], vals[2], r["created"].as_f64(), r["updated"].as_f64()])?;
                    c.last_insert_rowid()
                };
                for (ip, x) in r["ips"].as_object().into_iter().flatten() {
                    c.execute("INSERT INTO ip_case_ip(case_id, ip, added, note) VALUES (?1,?2,?3,?4)", params![id, ip, x[0].as_f64(), x[1].as_str()])?;
                }
                for e in r["events"].as_array().into_iter().flatten() {
                    c.execute("INSERT INTO ip_case_ev(case_id, ts, ip, text) VALUES (?1,?2,?3,?4)", params![id, e[0].as_f64(), e[1].as_str().filter(|x| !x.is_empty()), e[2].as_str()])?;
                }
            }
        }
        _ => {
            for (k, v) in written() {
                put_setting(c, k, Some(v))?;
            }
            for k in &p.remove {
                put_setting(c, k, None)?;
            }
        }
    }
    Ok(())
}

// ---------- the file ----------

/// The whole configuration, read in one go so that the sections fit together.
fn collect(db: &Db, secrets: bool, users: bool) -> rusqlite::Result<Value> {
    let c = db.conn();
    c.execute_batch("BEGIN")?;
    let read: rusqlite::Result<Map<String, Value>> = (|| {
        let mut out = Map::new();
        for sid in SECTIONS.into_iter().filter(|s| match needs(s) {
            Some("users") => users,
            Some(_) => secrets,
            None => true,
        }) {
            out.insert(sid.into(), dump(sid, load(&c, sid)?, secrets));
        }
        Ok(out)
    })();
    c.execute_batch("COMMIT")?;
    drop(c);
    Ok(json!({"format": FORMAT, "product_version": env!("CARGO_PKG_VERSION"), "created": crate::db::now(), "host": host_name(), "sections": Value::Object(read?)}))
}

fn pack(doc: &Value) -> Vec<u8> {
    let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(doc.to_string().as_bytes()).and_then(|()| z.finish()).expect("writing to memory")
}

/// Some browsers unpack a .gz while they download it, so plain JSON is read too.
fn unpack(raw: &[u8]) -> Res<Value> {
    if raw.len() > MAX_UPLOAD {
        return refuse(format!("Dosya çok büyük (en fazla {} MB).", MAX_UPLOAD / MB));
    }
    let mut text = Vec::new();
    if raw.starts_with(b"\x1f\x8b") {
        flate2::read::GzDecoder::new(raw).take(MAX_RAW as u64 + 1).read_to_end(&mut text).map_err(|_| Refused("Dosya okunamadı: sıkıştırılmış veri bozuk.".into()))?;
        if text.len() > MAX_RAW {
            return refuse(format!("Dosyanın açılmış hâli çok büyük (en fazla {} MB).", MAX_RAW / MB));
        }
    } else {
        text.extend_from_slice(raw);
    }
    let not_one = || Refused("Bu dosya bir yapılandırma yedeği değil.".into());
    let doc: Value = serde_json::from_slice(&text).map_err(|_| not_one())?;
    let (Some(sections), Some(format)) = (doc["sections"].as_object(), doc["format"].as_i64()) else { return Err(not_one()) };
    if format != FORMAT {
        return refuse(format!("Yedek biçimi desteklenmiyor: {format}. Paneli yedeğin alındığı sürüme güncelleyin."));
    }
    if !SECTIONS.iter().any(|s| sections.contains_key(*s)) {
        return refuse("Yedekte geri yüklenecek bir bölüm yok.");
    }
    Ok(doc)
}

type Parsed = IndexMap<&'static str, (Records, HashSet<String>)>;

/// Reads the sections asked for (`None`: all in the file). HAProxy tries every URL pattern, so no lock is held here.
fn parse_all(app: &App, doc: &Value, only: Option<&[String]>, now: f64) -> Res<(Parsed, Left)> {
    let revoked: HashSet<String> = {
        let c = app.db.conn();
        if has_table(&c, "api_keys") {
            c.prepare("SELECT hash FROM api_keys WHERE revoked = 1")?.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?
        } else {
            HashSet::new()
        }
    };
    let mut left = Left::default();
    let mut out = Parsed::new();
    for sid in SECTIONS {
        if let Some(raw) = doc["sections"].get(sid).filter(|_| only.is_none_or(|o| o.iter().any(|x| x == sid))) {
            out.insert(sid, parse(app, sid, raw, &revoked, now, &mut left)?);
        }
    }
    left.unknown.extend(doc["sections"].as_object().into_iter().flatten().filter(|(k, _)| !SECTIONS.contains(&k.as_str())).map(|(k, _)| k.chars().take(40).collect::<String>()));
    Ok((out, left))
}

fn has_admin(users: &Records) -> bool {
    users.values().any(|u| u["role"] == "admin" && !truthy(&u["disabled"]))
}

fn covers(nets: &Value, ip: std::net::IpAddr) -> bool {
    ip.is_loopback() || NetSet::new(nets.as_array().into_iter().flatten().filter_map(Value::as_str)).contains(ip)
}

fn known_host(host: &str, known: &HashSet<String>) -> bool {
    let h = host.split(':').next().unwrap_or("");
    known.contains(h) || known.contains(h.strip_prefix("www.").unwrap_or(h)) || known.iter().any(|k| k.strip_prefix('*').is_some_and(|tail| tail.starts_with('.') && h.ends_with(tail)))
}

/// The sites of this server: the ones known, and those asked for within a day.
fn known_hosts(app: &App) -> HashSet<String> {
    let mut out: HashSet<String> = app.sites.known(&app.db).sites.iter().map(|(h, _)| h.clone()).collect();
    let c = app.db.conn();
    if let Ok(mut q) = c.prepare("SELECT DISTINCT host FROM minute_stats WHERE minute >= ?1") {
        if let Ok(rows) = q.query_map([crate::db::now() as i64 - 86400], |r| r.get::<_, String>(0)) {
            out.extend(rows.flatten().filter_map(|h| h.split(':').next().filter(|h| !h.is_empty()).map(str::to_string)));
        }
    }
    out
}

/// What restoring would do to each section, both ways, and what the user should know. Nothing is changed.
fn preview(app: &App, doc: &Value, user: &str, ip: std::net::IpAddr) -> Res<Value> {
    let (parsed, left) = parse_all(app, doc, None, crate::db::now())?;
    let me = user.to_lowercase();
    let mut list = Vec::new();
    {
        let c = app.db.conn();
        for (sid, (inc, bad)) in &parsed {
            let local = load(&c, sid)?;
            let count = |merge| plan(sid, &local, inc, bad, merge, Some(&me)).counts();
            list.push(json!({"id": sid, "total": inc.len(), "merge": count(true), "replace": count(false)}));
        }
    }
    let cut = |v: &Value, n: usize| v.as_str().unwrap_or("").chars().take(n).collect::<String>();
    Ok(json!({
        "file": {"created": doc["created"].as_f64(), "host": cut(&doc["host"], 255), "version": cut(&doc["product_version"], 40)},
        "sections": list, "warnings": warnings(app, doc, &parsed, left, user, ip),
    }))
}

fn warnings(app: &App, doc: &Value, parsed: &Parsed, mut left: Left, user: &str, ip: std::net::IpAddr) -> Vec<String> {
    let none = Records::new();
    let recs = |sid: &str| parsed.get(sid).map_or(&none, |p| &p.0);
    let mut out = Vec::new();
    let from = doc["host"].as_str().unwrap_or("");
    if !from.is_empty() && from != host_name() {
        out.push(format!("Yedek başka bir sunucudan alınmış: {}", from.chars().take(100).collect::<String>()));
    }
    let known = known_hosts(app);
    if !known.is_empty() {
        let named = ["rules", "whitelist"].iter().flat_map(|s| recs(s).values()).chain(recs("protection").get("url_guard_rules").and_then(Value::as_array).into_iter().flatten());
        let n = named.filter(|r| r["host"].as_str().is_some_and(|h| !h.is_empty() && !known_host(h, &known))).count();
        if n > 0 {
            out.push(format!("Bu sunucuda bulunmayan sitelere ait kural sayısı: {n}"));
        }
    }
    for (n, text) in [
        (left.rules, format!("Bu sunucuda geçerli olmadığı için atlanacak kural sayısı: {}", left.rules)),
        (left.expired, format!("Süresi dolduğu için atlanacak kural sayısı: {}", left.expired)),
        (left.other, format!("Okunamadığı için atlanacak kullanıcı, anahtar, not ya da vaka sayısı: {}", left.other)),
        (left.revoked, format!("Bu sunucuda iptal edildiği için atlanacak API anahtarı sayısı: {}", left.revoked)),
        (left.factor, format!("İki adımlı doğrulama sırrı yedekte olmayan kullanıcı sayısı: {}. Bu sunucuda yeni açılacak hesaplar doğrulamayı yeniden kurmalı.", left.factor)),
    ] {
        if n > 0 {
            out.push(text);
        }
    }
    let mut names = |v: &mut Vec<String>, text: &str| {
        if !v.is_empty() {
            v.sort();
            v.truncate(20);
            out.push(format!("{text}: {}", v.join(", ")));
        }
    };
    names(&mut left.invalid, "Geçersiz olduğu için atlanacak ayarlar");
    names(&mut left.unknown, "Bu sürümün tanımadığı, atlanacak alanlar");
    if parsed.contains_key("users") {
        if !has_admin(recs("users")) {
            out.push("Bu yedekte etkin bir yönetici hesabı yok. Kullanıcılar bölümü yalnız birleştirme ile yüklenebilir.".into());
        }
        out.push(format!("Geri yüklemeyi yapan hesap ({user}) değiştirilmez ve silinmez."));
    }
    if !parsed.contains_key("secrets") {
        out.push("Yedekte gizli anahtarlar yok. Bu sunucudaki anahtarlar olduğu gibi kalır.".into());
    }
    if recs("access").get("allowlist").is_some_and(|a| truthy(a) && !covers(a, ip)) {
        out.push(format!("Yedekteki panel izin listesi şu anki IP adresinizi ({ip}) içermiyor. Panel erişimi bölümü yüklenemez."));
    }
    match recs("protection").get("mode").and_then(Value::as_str) {
        Some("deny") => out.push("Yedekte genel mod \"herkesi engelle\". Koruma bölümü yüklenirse izinli IP'ler dışında kimse sitelere giremez.".into()),
        Some("permit") => out.push("Yedekte genel mod \"herkese izin ver\". Koruma bölümü yüklenirse hiçbir engel uygulanmaz.".into()),
        _ => {}
    }
    out
}

// ---------- restoring ----------

struct By<'a> {
    user: &'a str,
    ip: std::net::IpAddr,
}

/// Writes the chosen sections within the caller's transaction → what happened to each, and the sections and settings
/// that changed.
fn apply(c: &Connection, parsed: &Parsed, sections: &[String], merge: bool, by: &By, now: f64) -> Res<(Map<String, Value>, BTreeSet<String>)> {
    let missing: Vec<&str> = sections.iter().filter(|s| !parsed.contains_key(s.as_str())).map(String::as_str).collect();
    if !missing.is_empty() {
        return refuse(format!("Yedekte olmayan bölüm: {}", missing.join(", ")));
    }
    if !merge && parsed.get("users").is_some_and(|u| !has_admin(&u.0)) {
        return refuse("Bu yedekte etkin bir yönetici hesabı yok; kullanıcılar değiştirilemez.");
    }
    let me = by.user.to_lowercase();
    let (mut counts, mut touched) = (Map::new(), BTreeSet::new());
    for (sid, (inc, bad)) in parsed {
        let local = load(c, sid)?;
        let p = plan(sid, &local, inc, bad, merge, Some(&me));
        write(c, sid, &p, &local, now, by.user)?;
        counts.insert(sid.to_string(), p.counts());
        let mut hit = p.add.keys().chain(p.change.keys()).chain(&p.remove).peekable();
        if settings_of(sid).is_some() {
            touched.extend(hit.cloned());
        } else if hit.peek().is_some() {
            touched.insert(sid.to_string());
        }
    }
    if touched.contains("users") && c.query_row("SELECT 1 FROM users WHERE role = 'admin' AND disabled = 0 LIMIT 1", [], |_| Ok(())).optional()?.is_none() {
        return refuse("Geri yükleme panelde etkin bir yönetici bırakmıyor.");
    }
    if touched.contains("allowlist") && setting(c, "allowlist").is_some_and(|a| truthy(&a) && !covers(&a, by.ip)) {
        return refuse(format!("Yedekteki panel izin listesi şu anki IP adresinizi ({}) içermiyor; yüklenirse panele erişiminiz kesilir.", by.ip));
    }
    if touched.contains("mode") || touched.contains("mode_allow") {
        if touched.contains("mode") {
            put_setting(c, "mode_since", Some(&json!(now)))?;
        }
        if setting(c, "mode").is_some_and(|m| m == "deny") {
            // as when the mode is switched on by hand: whoever does it stays in
            let mut allow = setting(c, "mode_allow").filter(Value::is_array).unwrap_or_else(|| json!([]));
            if !covers(&allow, by.ip) {
                allow.as_array_mut().expect("a list").push(by.ip.to_string().into());
                put_setting(c, "mode_allow", Some(&allow))?;
            }
        }
    }
    Ok((counts, touched))
}

/// What has to be done for a changed section or setting.
fn step_of(k: &str) -> Option<&'static str> {
    Some(match k {
        "rules" | "whitelist" => "rules",
        "mode" | "mode_allow" => "mode",
        "ua_rules" => "ua",
        "bots" | "bot_policy" | "bot_cfg" | "bot_robots" => "bots",
        "rdns_policy" => "rdns",
        "feeds" | "feeds_traps" | "feeds_abusereport" => "feeds",
        "abuse" | "abuseipdb_key" | "abuseipdb_keys" => "abuse",
        "url_guard_rules" => "urlguard",
        "ratelimit" => "ratelimit",
        "decision_order" => "order",
        "alerts" | "alert_watch" | "telegram_token" => "alerts",
        _ => return None,
    })
}

const NOT_SYNCED: &str = "HAProxy haritası güncellenemedi";

fn step(app: &App, name: &str) -> Result<(), String> {
    let w = &app.writer;
    let synced = |ok: bool| if ok { Ok(()) } else { Err(NOT_SYNCED.to_string()) };
    match name {
        "rules" => {
            w.cloudflare_changed();
            synced(w.reconcile(&app.db))
        }
        "mode" => synced(crate::mode::apply(&w.maps, &app.log.own_ips(), &crate::mode::current(&app.db), &crate::mode::allow_list(&app.db))),
        "bots" => synced(crate::botpolicy::apply_policy(app)),
        "ua" => {
            w.cloudflare_changed();
            crate::useragents::sync(app)
        }
        "rdns" | "feeds" | "abuse" => synced(app.pro.resync(app, name)),
        "alerts" => {
            app.ops.wake();
            Ok(())
        }
        "urlguard" => {
            let r = crate::urlguard::apply(app);
            if r["ok"] == true { Ok(()) } else { Err(r["err"].as_str().unwrap_or(NOT_SYNCED).to_string()) }
        }
        "ratelimit" => {
            let (limit, map) = (crate::ratelimit::Limit::stored(&app.db), crate::rl_exempt_map(app));
            crate::cfg_change(app, |old| limit.render(old, &map), "HAProxy reload başarısız, önceki yapılandırma geri yüklendi: ").map(|_| ())
        }
        _ => crate::order_apply(app).map(|_| ()),
    }
}

/// Brings the running system in line → what could not be done. The maps come first, the steps that reload HAProxy last.
fn resync(app: &App, touched: &BTreeSet<String>, before: &[(&str, &str, Option<Value>)]) -> Vec<Value> {
    let want: HashSet<&str> = touched.iter().filter_map(|t| step_of(t)).collect();
    let mut problems = Vec::new();
    for name in ["rules", "mode", "bots", "ua", "rdns", "feeds", "abuse", "alerts", "urlguard", "ratelimit", "order"] {
        if !want.contains(name) {
            continue;
        }
        if let Err(e) = step(app, name) {
            // what HAProxy did not take goes back to what it was, as on its own screen
            if let Some((_, key, old)) = before.iter().find(|b| b.0 == name) {
                let _ = put_setting(&app.db.conn(), key, old.as_ref());
            }
            problems.push(json!({"step": name, "err": e.chars().take(400).collect::<String>()}));
        }
    }
    problems
}

// ---------- copies on the server ----------

struct Upload {
    token: String,
    path: PathBuf,
    until: f64,
    user: String,
}

/// One restore at a time, and the files waiting for one.
#[derive(Default)]
pub struct Backups {
    restoring: Mutex<()>,
    uploads: Mutex<Vec<Upload>>,
}

fn dir(app: &App) -> std::io::Result<PathBuf> {
    let d = std::path::Path::new(app.cfg.get("data_dir")).join("backups");
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&d)?;
    Ok(d)
}

fn write_file(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

fn files(app: &App) -> std::io::Result<Vec<String>> {
    let mut v: Vec<String> = std::fs::read_dir(dir(app)?)?.flatten().filter_map(|f| f.file_name().into_string().ok()).filter(|f| FILE.is_match(f)).collect();
    v.sort();
    Ok(v)
}

/// Writes the configuration as it is now and drops the oldest copies of the kind → the name of the file.
fn save_copy(app: &App, kind: &str, stamp: &str, secrets: bool) -> Result<String, String> {
    let name = format!("{kind}-{stamp}.json.gz");
    let doc = collect(&app.db, secrets, true).map_err(|e| e.to_string())?;
    let d = dir(app).map_err(|e| e.to_string())?;
    write_file(&d.join(&name), &pack(&doc)).map_err(|e| e.to_string())?;
    let mine: Vec<String> = files(app).map_err(|e| e.to_string())?.into_iter().filter(|f| f.starts_with(&format!("{kind}-"))).collect();
    let keep = if kind == "auto" { KEEP_AUTO } else { KEEP_RESTORE };
    for f in &mine[..mine.len().saturating_sub(keep)] {
        let _ = std::fs::remove_file(d.join(f));
    }
    Ok(name)
}

fn auto_on(db: &Db) -> bool {
    db.setting("backup_auto").and_then(|v| v.get("on").map(truthy)).unwrap_or(true)
}

fn auto_json(db: &Db) -> Value {
    json!({"on": auto_on(db), "keep": KEEP_AUTO})
}

fn stamp(f: &str) -> String {
    jiff::Zoned::now().strftime(f).to_string()
}

impl Backups {
    /// Drops uploads whose time is over, and those `also` names.
    fn purge(&self, also: impl Fn(&Upload) -> bool) {
        let now = crate::db::now();
        self.uploads.lock().unwrap_or_else(|e| e.into_inner()).retain(|u| {
            let stays = u.until > now && !also(u);
            if !stays {
                let _ = std::fs::remove_file(&u.path);
            }
            stays
        });
    }
}

pub fn start(app: &Arc<App>) {
    let app = app.clone();
    std::thread::spawn(move || {
        if let Ok(d) = dir(&app) {
            // uploads of an earlier run have no token any more
            for f in std::fs::read_dir(d).into_iter().flatten().flatten().filter(|f| f.file_name().to_string_lossy().starts_with(".upload-")) {
                let _ = std::fs::remove_file(f.path());
            }
        }
        std::thread::sleep(Duration::from_secs(180));
        loop {
            app.backups.purge(|_| false);
            let day = stamp("%Y-%m-%d");
            if auto_on(&app.db) && dir(&app).is_ok_and(|d| !d.join(format!("auto-{day}.json.gz")).exists()) {
                match save_copy(&app, "auto", &day, false) {
                    Ok(f) => eprintln!("serverperimeter: daily backup: {f}"),
                    Err(e) => eprintln!("serverperimeter: daily backup: {e}"),
                }
            }
            std::thread::sleep(Duration::from_secs(300));
        }
    });
}

// ---------- requests ----------

type Reply = Response<Body>;

fn fail(status: StatusCode, err: impl Into<String>) -> Reply {
    auth::json(status, &json!({"ok": false, "err": err.into()}))
}

/// Reading included, only an admin who sees all sites; an API key only looks, and exports without secrets and accounts.
fn admin(u: &User, by_key: bool) -> Result<(), Reply> {
    if u.role != "admin" || u.hosts.is_some() {
        return Err(fail(StatusCode::FORBIDDEN, "Bu işlem için yetkiniz yok."));
    }
    if u.key && !by_key {
        return Err(fail(StatusCode::FORBIDDEN, "Bu işlem API anahtarıyla yapılamaz; kullanıcı girişi gerekir."));
    }
    Ok(())
}

async fn work(f: impl FnOnce() -> Result<Reply, String> + Send + 'static) -> Reply {
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => fail(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => fail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

fn body(raw: &[u8]) -> Value {
    serde_json::from_slice(raw).ok().filter(Value::is_object).unwrap_or_else(|| json!({}))
}

fn download(data: Vec<u8>, name: &str) -> Reply {
    Response::builder()
        .header(header::CONTENT_TYPE, "application/gzip")
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""))
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-gw-by", "rust")
        .body(Body::from(data))
        .expect("plain headers")
}

async fn info(State(app): State<Arc<App>>, Extension(u): Extension<Arc<User>>) -> Reply {
    if let Err(r) = admin(&u, true) {
        return r;
    }
    work(move || {
        let size = pack(&collect(&app.db, false, true).map_err(|e| e.to_string())?).len();
        let (mut list, mut unlisted) = (Vec::new(), Vec::new());
        {
            let c = app.db.conn();
            for sid in SECTIONS {
                list.push(json!({"id": sid, "n": load(&c, sid).map_err(|e| e.to_string())?.len(), "needs": needs(sid)}));
            }
            let known: HashSet<&str> = STATE.into_iter().chain(SETTINGS.iter().flat_map(|s| s.1.iter().map(|k| k.0))).collect();
            let mut q = c.prepare("SELECT key FROM settings ORDER BY key").map_err(|e| e.to_string())?;
            for k in q.query_map([], |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?.flatten() {
                if !known.contains(k.as_str()) {
                    unlisted.push(k);
                }
            }
        }
        Ok(auth::json(StatusCode::OK, &json!({
            "host": host_name(), "version": env!("CARGO_PKG_VERSION"), "format": FORMAT, "sections": list, "size": size, "auto": auto_json(&app.db), "keep_restore": KEEP_RESTORE,
            "max_upload": MAX_UPLOAD, "dir": dir(&app).map_err(|e| e.to_string())?.to_string_lossy(), "unlisted": unlisted,
        })))
    })
    .await
}

async fn export(State(app): State<Arc<App>>, Extension(u): Extension<Arc<User>>, raw: axum::body::Bytes) -> Reply {
    if let Err(r) = admin(&u, true) {
        return r;
    }
    let j = body(&raw);
    let (secrets, users) = (truthy(&j["secrets"]), truthy(&j["users"]));
    if u.key && (secrets || users) {
        return fail(StatusCode::FORBIDDEN, "API anahtarıyla gizli anahtarlar ve kullanıcılar dışa aktarılamaz.");
    }
    work(move || {
        let data = pack(&collect(&app.db, secrets, users).map_err(|e| e.to_string())?);
        crate::enforce::record(&app.db, &u.name, "backup.export", &json!({"secrets": secrets, "users": users, "size": data.len()}), None);
        let host: String = host_name().chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '-' }).collect();
        Ok(download(data, &format!("serverperimeter-backup-{host}-{}.json.gz", stamp("%Y-%m-%d"))))
    })
    .await
}

async fn look(State(app): State<Arc<App>>, Extension(u): Extension<Arc<User>>, Extension(peer): Extension<auth::Peer>, mut form: Multipart) -> Reply {
    if let Err(r) = admin(&u, false) {
        return r;
    }
    let too_big = || fail(StatusCode::PAYLOAD_TOO_LARGE, format!("Dosya çok büyük (en fazla {} MB).", MAX_UPLOAD / MB));
    let raw = loop {
        match form.next_field().await {
            Ok(Some(f)) if f.name() == Some("file") => match f.bytes().await {
                Ok(b) => break b,
                Err(_) => return too_big(),
            },
            Ok(Some(_)) => {}
            Ok(None) => return fail(StatusCode::BAD_REQUEST, "Yedek dosyası seçilmedi."),
            Err(e) if e.status() == StatusCode::PAYLOAD_TOO_LARGE => return too_big(),
            Err(_) => return fail(StatusCode::BAD_REQUEST, "Yedek dosyası seçilmedi."),
        }
    };
    work(move || {
        let mut v = match unpack(&raw).and_then(|doc| preview(&app, &doc, &u.name, peer.0)) {
            Ok(v) => v,
            Err(Refused(e)) => return Ok(fail(StatusCode::BAD_REQUEST, e)),
        };
        let (token, until) = (auth::token(), crate::db::now() + UPLOAD_TTL);
        let path = dir(&app).map_err(|e| e.to_string())?.join(format!(".upload-{token}"));
        write_file(&path, &raw).map_err(|e| e.to_string())?;
        app.backups.purge(|x| x.user == u.name); // one waiting file for each user
        app.backups.uploads.lock().unwrap_or_else(|e| e.into_inner()).push(Upload { token: token.clone(), path, until, user: u.name.clone() });
        (v["ok"], v["token"], v["expires"]) = (true.into(), token.into(), until.into());
        Ok(auth::json(StatusCode::OK, &v))
    })
    .await
}

async fn restore(State(app): State<Arc<App>>, Extension(u): Extension<Arc<User>>, Extension(peer): Extension<auth::Peer>, raw: axum::body::Bytes) -> Reply {
    if let Err(r) = admin(&u, false) {
        return r;
    }
    let j = body(&raw);
    let sections: Option<Vec<String>> = j["sections"].as_array().and_then(|a| a.iter().map(|s| s.as_str().map(str::to_string)).collect());
    let Some(sections) = sections.filter(|s| !s.is_empty()) else { return fail(StatusCode::BAD_REQUEST, "En az bir bölüm seçin.") };
    let merge = match j["mode"].as_str() {
        Some("merge") => true,
        Some("replace") => false,
        _ => return fail(StatusCode::BAD_REQUEST, "Geçersiz yükleme biçimi."),
    };
    work(move || {
        let _one = app.backups.restoring.lock().unwrap_or_else(|e| e.into_inner());
        let token = j["token"].as_str().unwrap_or("").to_string();
        let path = app.backups.uploads.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|x| x.token == token && x.until > crate::db::now() && x.user == u.name).map(|x| x.path.clone());
        let Some(path) = path else { return Ok(fail(StatusCode::GONE, "Yüklenen dosyanın süresi doldu; dosyayı yeniden seçin.")) };
        let now = crate::db::now();
        let read = std::fs::read(&path).map_err(|e| e.to_string())?;
        let (doc, parsed) = match unpack(&read).and_then(|d| parse_all(&app, &d, Some(&sections), now).map(|p| (d, p.0))) {
            Ok(x) => x,
            Err(Refused(e)) => return Ok(fail(StatusCode::BAD_REQUEST, e)),
        };
        let copy = save_copy(&app, "before-restore", &stamp("%Y%m%d-%H%M%S"), truthy(&j["snapshot_secrets"]))?;
        let before = [("ratelimit", "ratelimit", app.db.setting("ratelimit")), ("order", "decision_order", app.db.setting("decision_order"))];
        let done = {
            let c = app.db.conn();
            c.execute_batch("BEGIN IMMEDIATE").map_err(|e| e.to_string())?;
            let r = apply(&c, &parsed, &sections, merge, &By { user: &u.name, ip: peer.0 }, now).and_then(|(counts, touched)| {
                let from: String = doc["host"].as_str().unwrap_or("").chars().take(255).collect();
                let p = json!({"from": from, "created": doc["created"], "mode": if merge { "merge" } else { "replace" }, "sections": counts, "copy": copy});
                crate::enforce::audit(&c, &u.name, "backup.restore", &p, None)?;
                c.execute_batch("COMMIT")?;
                Ok((counts, touched))
            });
            if r.is_err() {
                let _ = c.execute_batch("ROLLBACK");
            }
            r
        };
        let (counts, touched) = match done {
            Ok(x) => x,
            Err(Refused(e)) => {
                // nothing has changed: the copy need not take the place of an older one
                let _ = std::fs::remove_file(dir(&app).map_err(|e| e.to_string())?.join(&copy));
                return Ok(fail(StatusCode::BAD_REQUEST, e));
            }
        };
        app.backups.purge(|x| x.token == token);
        let problems = resync(&app, &touched, &before);
        eprintln!("serverperimeter: configuration restored by {}: {}; problems: {}", u.name, Value::Object(counts.clone()), json!(problems));
        let list: Vec<Value> = counts
            .into_iter()
            .map(|(k, mut v)| {
                v["id"] = k.into();
                v
            })
            .collect();
        Ok(auth::json(StatusCode::OK, &json!({"ok": true, "sections": list, "problems": problems, "copy": copy, "restart": touched.contains("plugins")})))
    })
    .await
}

async fn list(State(app): State<Arc<App>>, Extension(u): Extension<Arc<User>>) -> Reply {
    if let Err(r) = admin(&u, true) {
        return r;
    }
    work(move || {
        let d = dir(&app).map_err(|e| e.to_string())?;
        let mut out: Vec<(i64, Value)> = files(&app)
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter_map(|f| {
                let m = std::fs::metadata(d.join(&f)).ok()?;
                Some((m.mtime(), json!({"name": f, "kind": if f.starts_with("auto-") { "auto" } else { "restore" }, "created": m.mtime(), "size": m.size()})))
            })
            .collect();
        out.sort_by_key(|x| std::cmp::Reverse(x.0));
        Ok(auth::json(StatusCode::OK, &json!({"files": out.into_iter().map(|x| x.1).collect::<Vec<_>>()})))
    })
    .await
}

async fn file(State(app): State<Arc<App>>, Extension(u): Extension<Arc<User>>, UrlPath(name): UrlPath<String>) -> Reply {
    if let Err(r) = admin(&u, false) {
        return r;
    }
    work(move || {
        let data = if FILE.is_match(&name) { std::fs::read(dir(&app).map_err(|e| e.to_string())?.join(&name)).ok() } else { None };
        let Some(data) = data else { return Ok(fail(StatusCode::NOT_FOUND, "Yedek bulunamadı.")) };
        crate::enforce::record(&app.db, &u.name, "backup.download", &json!({"file": name}), None);
        Ok(download(data, &name))
    })
    .await
}

async fn change(State(app): State<Arc<App>>, Extension(u): Extension<Arc<User>>, raw: axum::body::Bytes) -> Reply {
    if let Err(r) = admin(&u, false) {
        return r;
    }
    let Some(on) = body(&raw)["auto"].as_bool() else { return fail(StatusCode::BAD_REQUEST, "auto alanı true ya da false olmalı.") };
    work(move || {
        let (old, new) = (app.db.setting("backup_auto").unwrap_or(Value::Null), json!({"on": on}));
        app.db.set_setting("backup_auto", &new).map_err(|e| e.to_string())?;
        crate::setup::audit_changes(&app, &u.name, "backup_auto", &old, &new);
        Ok(auth::json(StatusCode::OK, &json!({"ok": true, "auto": auto_json(&app.db)})))
    })
    .await
}

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/backup/info", get(info))
        .route("/api/backup/export", post(export))
        // the parts of the form around the file need a little room
        .route("/api/backup/preview", post(look).layer(DefaultBodyLimit::max(MAX_UPLOAD + 65536)))
        .route("/api/backup/restore", post(restore))
        .route("/api/backup/list", get(list))
        .route("/api/backup/file/{name}", get(file))
        .route("/api/backup/settings", post(change))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merging_and_replacing() {
        let rec = |v: &str| json!({"name": v, "role": "admin", "disabled": 0, "hosts": null, "pw_hash": v, "totp_secret": "S"});
        let local: Records = [("a".to_string(), rec("a")), ("b".to_string(), rec("b")), ("me".to_string(), rec("me"))].into_iter().collect();
        let mut changed = rec("x");
        changed.as_object_mut().unwrap().shift_remove("totp_secret");
        let file: Records = [("a".to_string(), changed), ("c".to_string(), rec("c")), ("me".to_string(), rec("other"))].into_iter().collect();
        let p = plan("users", &local, &file, &HashSet::new(), true, Some("me"));
        assert_eq!((p.add.len(), p.change.len(), p.remove.len()), (1, 1, 0));
        assert_eq!(p.change["a"]["totp_secret"], "S", "a second factor missing in the file stays");
        assert_eq!(plan("users", &local, &file, &HashSet::new(), false, Some("me")).remove, ["b"], "never the own account");
    }

    #[test]
    fn a_file_goes_out_and_comes_in() {
        let doc = json!({"format": 1, "sections": {"access": {"allowlist": []}}});
        assert_eq!(unpack(&pack(&doc)).ok().unwrap(), doc);
        assert!(unpack(b"{}").is_err() && unpack(b"\x1f\x8bxx").is_err() && unpack(json!({"format": 2, "sections": {"access": {}}}).to_string().as_bytes()).is_err());
        assert!(equal(&json!({"a": 1, "b": [2.0]}), &json!({"b": [2], "a": 1.0})));
        assert!(plain(&json!({"a": ["x\ny"]})).is_err());
    }
}
