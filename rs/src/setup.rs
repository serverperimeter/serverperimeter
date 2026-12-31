//! The setup screen: the paths and ports the panel uses, a check of each, what runs on this server, the optional
//! parts (plugins), the last step of the first-run wizard, and the settings of the interface (`/api/ui`).
//!
//! Values are written to the configuration file only; the running programs read them at their next start.

use crate::config::{self, Source};
use crate::{webstack, App};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{Response, StatusCode};
use axum::middleware::Next;
use regex::bytes::Regex as BytesRegex;
use serde_json::{json, Map, Value};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq)]
enum Check {
    Socket,
    Log,
    Dir,
    File,
    Cpanel,
    Cert,
    Port,
    Db,
}

/// row key, configuration key, check, required, can be changed here
const PATHS: &[(&str, &str, Check, bool, bool)] = &[
    ("socket", "stats_socket", Check::Socket, true, true),
    ("log", "log_file", Check::Log, true, true),
    ("maps", "map_dir", Check::Dir, true, true),
    ("cfg", "haproxy_cfg", Check::File, true, true),
    ("geoip", "geoip_map", Check::File, false, true),
    ("asn", "asn_map", Check::File, false, true),
    ("asnnames", "asn_names", Check::File, false, true),
    ("cf", "cloudflare_ips", Check::File, false, true),
    ("cpanel", "cpanel_domains", Check::Cpanel, false, true),
    ("cert", "cert", Check::Cert, true, true),
    ("port", "listen_port", Check::Port, true, true),
    ("chalport", "challenge_port", Check::Port, true, true),
    // another file would open an empty panel: moving it is done from the command line, with the panel stopped
    ("db", "db_path", Check::Db, true, false),
];
/// the path is right, its content not yet: does not stop saving
const SOFT: [&str; 2] = ["format", "clock"];

fn access(path: &str, mode: libc::c_int) -> bool {
    std::ffi::CString::new(path).is_ok_and(|c| unsafe { libc::access(c.as_ptr(), mode) } == 0)
}

fn check_file(path: &str) -> (bool, String) {
    let p = Path::new(path);
    let (ok, d) = match () {
        () if !p.exists() => (false, "missing"),
        () if !p.is_file() => (false, "notfile"),
        () if access(path, libc::R_OK) => (true, "ok"),
        () => (false, "denied"),
    };
    (ok, d.into())
}

fn check_dir(path: &str) -> (bool, String) {
    let p = Path::new(path);
    let (ok, d) = match () {
        () if !p.exists() => (false, "missing"),
        () if !p.is_dir() => (false, "notdir"),
        () if access(path, libc::W_OK | libc::X_OK) => (true, "ok"),
        () => (false, "denied"),
    };
    (ok, d.into())
}

fn check_socket(path: &str) -> (bool, String) {
    let ask = || -> std::io::Result<String> {
        let mut s = std::os::unix::net::UnixStream::connect(path)?;
        s.set_read_timeout(Some(Duration::from_secs(3)))?;
        s.set_write_timeout(Some(Duration::from_secs(3)))?;
        s.write_all(b"show info\n")?;
        let mut out = Vec::new();
        s.read_to_end(&mut out)?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    };
    match ask() {
        Ok(out) => match out.lines().find_map(|l| l.strip_prefix("Version:")) {
            Some(v) => (true, format!("HAProxy {}", v.trim())),
            None => (false, "nothaproxy".into()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (false, "missing".into()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => (false, "denied".into()),
        Err(e) => (false, e.to_string().chars().take(160).collect()),
    }
}

/// Is the file readable, are its last lines in the panel's log format, does HAProxy write UTC.
fn check_log(path: &str) -> (bool, String) {
    static REQUEST: LazyLock<BytesRegex> = LazyLock::new(|| BytesRegex::new(r"haproxy\[\d+\]: \S+:\d+ \[").expect("pattern"));
    let first = check_file(path);
    if !first.0 {
        return first;
    }
    let tail = || -> std::io::Result<(f64, Vec<u8>)> {
        let mut f = std::fs::File::open(path)?;
        let m = f.metadata()?;
        f.seek(SeekFrom::Start(m.size().saturating_sub(65536)))?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        Ok((m.mtime() as f64 + m.mtime_nsec() as f64 / 1e9, buf))
    };
    let Ok((written, buf)) = tail() else { return (false, "denied".into()) };
    let lines: Vec<&[u8]> = buf.split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l)).collect();
    let lines = match lines.split_last() {
        Some((last, rest)) if last.is_empty() => rest,
        _ => &lines[..],
    };
    if lines.is_empty() {
        return (true, "empty".into());
    }
    let mut names = crate::collector::Interner::default();
    let mut parse = |l: &[u8]| crate::collector::parse_line(&String::from_utf8_lossy(l), &mut names);
    if !lines.iter().rev().any(|l| parse(l).is_some()) {
        // only HAProxy's own status lines (server DOWN, proxy started): no request has come yet; a request written
        // in another format starts with "client:port [date]"
        let other = lines.iter().any(|l| REQUEST.is_match(l));
        return if other { (false, "format".into()) } else { (true, "empty".into()) };
    }
    // the request written last is hours away from the moment the file was written: HAProxy's clock is not UTC
    match parse(lines[lines.len() - 1]) {
        Some(e) if (written - e.ts - e.ms.max(0) as f64 / 1000.0).abs() > 1500.0 => (false, "clock".into()),
        _ => (true, "ok".into()),
    }
}

fn check_cert(v: &str) -> (bool, String) {
    match v.to_lowercase().as_str() {
        "auto" => return (true, "auto".into()),
        "off" | "none" => return (false, "off".into()),
        _ => {}
    }
    let first = check_file(v);
    if first.0 {
        let loads = std::fs::read(v).is_ok_and(|pem| tokio::runtime::Handle::current().block_on(axum_server::tls_rustls::RustlsConfig::from_pem(pem.clone(), pem)).is_ok());
        if !loads {
            return (false, "badcert".into());
        }
    }
    first
}

fn check_db(path: &str) -> (bool, String) {
    match check_file(path) {
        (true, _) if access(path, libc::W_OK) => (true, "ok".into()),
        (true, _) => (false, "denied".into()),
        no => no,
    }
}

fn run_check(app: &App, key: &str, check: Check, v: &Value) -> (bool, String) {
    let s = v.as_str().unwrap_or("");
    match check {
        Check::Socket => check_socket(s),
        Check::Log => check_log(s),
        Check::Dir => check_dir(s),
        Check::File => check_file(s),
        // without cPanel the default file is not missing: it is simply not there; a path typed by hand must exist
        Check::Cpanel if s == config::default_of("cpanel_domains", &app.cfg.base) && !Path::new(s).exists() => (true, "nocpanel".into()),
        Check::Cpanel => check_file(s),
        Check::Cert => check_cert(s),
        Check::Db => check_db(s),
        Check::Port => {
            let port = v.as_u64().unwrap_or(0) as u16;
            if port == app.cfg.port(key) {
                return (true, "ok".into()); // this process listens there already
            }
            if port == app.cfg.port("listen_port") || port == app.cfg.port("challenge_port") {
                return (false, "busy".into());
            }
            let host = if key == "listen_port" { app.cfg.get("listen_host") } else { "127.0.0.1" };
            let free = host.parse::<std::net::IpAddr>().is_ok_and(|ip| std::net::TcpListener::bind((ip, port)).is_ok());
            (free, if free { "ok" } else { "busy" }.into())
        }
    }
}

/// The value this process runs with, in the type the file holds it in.
fn running(app: &App, key: &str) -> Value {
    match key {
        "listen_port" | "challenge_port" => app.cfg.port(key).into(),
        _ => app.cfg.get(key).into(),
    }
}

fn source_name(s: Source) -> &'static str {
    match s {
        Source::Env => "env",
        Source::File => "file",
        Source::Default => "default",
    }
}

fn checks(app: &App) -> Result<Vec<Value>, String> {
    let saved = config::resolve(&config::read_file(&config::Config::file_path(&app.cfg.base))?, &app.cfg.base)?;
    let mut out = Vec::new();
    for &(key, ck, check, required, editable) in PATHS {
        let (v, src) = (running(app, ck), app.cfg.source(ck));
        let (ok, detail) = run_check(app, ck, check, &v);
        let default = if ck == "db_path" { Value::Null } else { config::default_of(ck, &app.cfg.base) };
        // a value waiting in the file, not read yet
        let waiting = Some(&saved[ck]).filter(|s| **s != v).cloned();
        out.push(json!({"key": key, "path": v, "ok": ok, "detail": detail, "env": config::env_name(ck), "required": required,
            "source": source_name(src), "default": default, "editable": editable && src != Source::Env, "saved": waiting}));
    }
    Ok(out)
}

/// The systemd unit running this process (`serverperimeter.service`), if any.
pub fn service_unit() -> Option<String> {
    static UNIT: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"/system\.slice/([^/\n]+)\.service").expect("pattern"));
    let text = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    Some(UNIT.captures(&text)?[1].to_string())
}

/// What the administrator runs after a change.
fn restart_command() -> String {
    if cfg!(target_os = "freebsd") {
        return "configctl serverperimeter restart".into();
    }
    format!("systemctl restart {}", service_unit().unwrap_or_else(|| "serverperimeter".into()))
}

fn paths_state(app: &App) -> Result<Value, String> {
    let rows = checks(app)?;
    let waiting = rows.iter().any(|r| !r["saved"].is_null());
    Ok(json!({"paths": rows, "file": config::Config::file_path(&app.cfg.base).to_string_lossy(), "restart": restart_command(), "restart_required": waiting}))
}

/// (configuration key, value to store or `None` for the default, ok, detail)
fn try_value(app: &App, key: &Value, value: &Value) -> Result<(&'static str, Option<Value>, bool, String), String> {
    let Some(&(_, ck, check, _, editable)) = key.as_str().and_then(|k| PATHS.iter().find(|p| p.0 == k)) else {
        return Err(format!("Bilinmeyen yapılandırma anahtarı: {}", key.as_str().map_or_else(|| key.to_string(), str::to_string)));
    };
    if app.cfg.source(ck) == Source::Env {
        return Err(format!("Bu değer {} ortam değişkeniyle veriliyor; servis biriminde değiştirin.", config::env_name(ck)));
    }
    if !editable {
        return Err("Bu değer panelden değiştirilemez.".into());
    }
    if value.is_null() || value == "" {
        let (ok, d) = run_check(app, ck, check, &config::default_of(ck, &app.cfg.base));
        return Ok((ck, None, ok, d));
    }
    let v = config::parse(ck, value)?;
    let (ok, d) = run_check(app, ck, check, &v);
    Ok((ck, Some(v), ok, d))
}

pub fn paths(app: &App) -> (u16, Value) {
    match paths_state(app) {
        Ok(v) => (200, v),
        Err(e) => (400, json!({"ok": false, "err": e})),
    }
}

/// `{key, value}` → `{ok, detail}`; writes nothing.
pub fn paths_check(app: &App, j: &Value) -> (u16, Value) {
    match try_value(app, &j["key"], &j["value"]) {
        Ok((_, _, ok, detail)) => (200, json!({"ok": ok, "soft": SOFT.contains(&detail.as_str()), "detail": detail})),
        Err(e) => (400, json!({"ok": false, "err": e})),
    }
}

/// `{set: {row: value | null}}`: checks, then writes the configuration file; null returns a row to its default.
pub fn paths_set(app: &App, actor: &str, j: &Value) -> (u16, Value) {
    let Some(want) = j["set"].as_object().filter(|w| !w.is_empty()) else {
        return (400, json!({"ok": false, "err": "set alanı bekleniyor."}));
    };
    let bad = |e: String| (400, json!({"ok": false, "err": e}));
    let mut changes: Vec<(&'static str, Option<Value>)> = Vec::new();
    for (key, value) in want {
        match try_value(app, &Value::String(key.clone()), value) {
            Ok((_, _, false, detail)) if !SOFT.contains(&detail.as_str()) => {
                return (400, json!({"ok": false, "err": "Denetim başarısız, kaydedilmedi.", "key": key, "detail": detail}));
            }
            Ok((ck, v, ..)) => changes.push((ck, v)),
            Err(e) => return bad(e),
        }
    }
    let file = config::Config::file_path(&app.cfg.base);
    let mut next = match config::read_file(&file) {
        Ok(m) => m,
        Err(e) => return bad(e),
    };
    for (k, v) in &changes {
        match v {
            Some(v) => next.insert((*k).to_string(), v.clone()),
            None => next.shift_remove(*k),
        };
    }
    match config::resolve(&next, &app.cfg.base) {
        Ok(r) if r["listen_port"] == r["challenge_port"] => return bad("Panel ve doğrulama portu aynı olamaz.".into()),
        Ok(_) => {}
        Err(e) => return bad(e),
    }
    if let Err(e) = config::write_file(&file, &next) {
        return (500, json!({"ok": false, "err": format!("Yapılandırma dosyası yazılamadı: {e}")}));
    }
    let set: Map<String, Value> = changes.into_iter().map(|(k, v)| (k.to_string(), v.unwrap_or(Value::Null))).collect();
    app.db.audit(actor, "paths.set", &json!({"file": file.to_string_lossy(), "set": set}));
    match paths_state(app) {
        Ok(mut v) => {
            v["ok"] = true.into();
            (200, v)
        }
        Err(e) => bad(e),
    }
}

// ---------------- plugins ----------------

/// key, has a module of its own (a change needs a restart), tabs
const PLUGINS: &[(&str, bool, &[&str])] = if cfg!(feature = "pro") {
    &[("memory", true, &["bellek"]), ("mysql", true, &["mysql"]), ("server", false, &["operasyon", "sunucu"])]
} else {
    &[("server", false, &["operasyon", "sunucu"])]
};
/// The endpoints of a plugin; they answer 404 while it is off.
const PLUGIN_API: [(&str, &str); 3] = [("/api/mem/", "memory"), ("/api/memory", "memory"), ("/api/my/", "mysql")];

/// Is what the plugin watches present on this server (looked at once per process).
fn found(key: &str) -> bool {
    static MYSQL: LazyLock<bool> = LazyLock::new(|| {
        let on_path = |name: &str| std::env::var("PATH").unwrap_or_default().split(':').any(|d| access(&format!("{d}/{name}"), libc::X_OK) && Path::new(d).join(name).is_file());
        on_path("mysqld") || on_path("mariadbd") || Path::new("/var/lib/mysql/mysql.sock").exists()
    });
    match key {
        "memory" => Path::new("/proc/meminfo").exists(),
        "mysql" => *MYSQL,
        _ => true,
    }
}

/// plugin → on. Without a stored choice only those with something to watch here are on.
pub fn plugins(app: &App) -> Vec<(&'static str, bool)> {
    let saved = app.db.setting("plugins").unwrap_or(Value::Null);
    PLUGINS.iter().map(|&(k, ..)| (k, saved.get(k).map_or_else(|| found(k), truthy))).collect()
}

/// Is this plugin on. The background work of one that is off is not started.
pub fn plugin_on(app: &App, key: &str) -> bool {
    plugins(app).iter().any(|&(k, on)| k == key && on)
}

pub async fn plugin_gate(State(app): State<Arc<App>>, req: Request, next: Next) -> Response<Body> {
    let path = req.uri().path();
    match PLUGIN_API.iter().find(|(p, _)| path.starts_with(p)) {
        Some((_, key)) if !plugin_on(&app, key) => crate::auth::json(StatusCode::NOT_FOUND, &json!({"err": "Bu eklenti kapalı."})),
        _ => next.run(req).await,
    }
}

/// The tabs the interface leaves out: those of plugins that are off, and MySQL's where there is none.
pub fn hidden_tabs(app: &App) -> String {
    let mut out: Vec<&str> = plugins(app).iter().filter(|(_, on)| !on).flat_map(|(k, _)| PLUGINS.iter().find(|p| p.0 == *k).map_or(&[][..], |p| p.2)).copied().collect();
    if !out.contains(&"mysql") && !crate::server::installed("mysql") {
        out.push("mysql");
    }
    out.join(",")
}

pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn plugins_json(app: &App, restart: bool) -> Vec<Value> {
    plugins(app)
        .into_iter()
        .map(|(k, on)| {
            let &(_, module, tabs) = PLUGINS.iter().find(|p| p.0 == k).expect("same list");
            let mut row = json!({"key": k, "on": on, "found": found(k), "tabs": tabs});
            if restart {
                row["restart"] = module.into();
            }
            row
        })
        .collect()
}

fn plugins_value(list: &[(&'static str, bool)]) -> Value {
    Value::Object(list.iter().map(|&(k, on)| (k.to_string(), on.into())).collect())
}

/// What is stored: only the switches that differ from what the server suggests. A page that is off because its service
/// is missing comes up on its own once the service is installed.
fn plugins_stored(list: &[(&'static str, bool)]) -> Value {
    Value::Object(list.iter().filter(|(k, on)| *on != found(k)).map(|&(k, on)| (k.to_string(), on.into())).collect())
}

pub fn plugins_get(app: &App) -> Value {
    json!({"plugins": plugins_json(app, true)})
}

pub fn plugins_set(app: &App, user: &str, j: &Value) -> (u16, Value) {
    let mut cur = plugins(app);
    for (k, on) in &mut cur {
        if let Some(v) = j.get(*k) {
            *on = truthy(v);
        }
    }
    let new = plugins_value(&cur);
    if let Err(e) = app.db.set_setting("plugins", &plugins_stored(&cur)) {
        return (500, json!({"ok": false, "err": e.to_string()}));
    }
    app.db.audit(user, "setting", &json!({"key": "plugins", "new": new}));
    (200, plugins_get(app))
}

// ---------------- the wizard ----------------

const LANG_SOURCE: &str = "tr";

/// The server's time zone name (from where /etc/localtime points); UTC when it cannot be told.
pub fn server_tz() -> String {
    if let Some(tz) = std::env::var("TZ").ok().filter(|t| t.contains('/')) {
        return tz;
    }
    let p = std::fs::canonicalize("/etc/localtime").map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    p.split_once("/zoneinfo/").map_or_else(|| "UTC".into(), |(_, z)| z.to_string())
}

pub fn tz_ok(z: &str) -> bool {
    !z.is_empty() && !z.starts_with('/') && !z.split('/').any(|p| p == ".." || p.is_empty()) && Path::new("/usr/share/zoneinfo").join(z).is_file()
}

pub fn langs(app: &App) -> Vec<String> {
    let mut found: Vec<String> = std::fs::read_dir(app.cfg.base.join("locales")).into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.strip_suffix(".json").map(str::to_string)).collect();
    found.sort();
    found.insert(0, LANG_SOURCE.into());
    found
}

/// What the interface is set to: time zone, language, name.
pub fn ui(app: &App) -> Value {
    let text = |k: &str| app.db.setting(k).and_then(|v| v.as_str().map(str::to_string)).filter(|s| !s.is_empty());
    let all = langs(app);
    let lang = text("ui_lang").filter(|l| all.contains(l)).unwrap_or_else(|| LANG_SOURCE.into());
    json!({"tz": text("ui_tz").unwrap_or_else(server_tz), "server_tz": server_tz(), "lang": lang, "brand": text("brand").unwrap_or_else(|| "ServerPerimeter".into()),
        "langs": all, "version": env!("CARGO_PKG_VERSION"), "server_ip": app.cfg.get("server_ip"), "protected_asns": app.cfg.list("protected_asns").join(",")})
}

fn ui_now(app: &App) -> (u16, Value) {
    let mut v = ui(app);
    v["now"] = crate::db::now().into();
    (200, v)
}

/// `/api/ui`: `{tz?, lang?, brand?}` changes what is given (an empty time zone or name goes back to the default);
/// without `j` the settings are only read. Everything is checked before anything is stored.
pub fn ui_answer(app: &App, user: &str, j: Option<&Value>) -> (u16, Value) {
    let Some(j) = j else { return ui_now(app) };
    let given = |k: &str| j.get(k).map(|v| if truthy(v) { crate::enforce::text(v).trim().to_string() } else { String::new() });
    let (tz, lang, brand) = (given("tz"), given("lang"), given("brand"));
    if let Some(z) = tz.as_deref().filter(|z| !z.is_empty() && !tz_ok(z)) {
        return (400, json!({"err": format!("geçersiz saat dilimi: {z}")}));
    }
    if let Some(l) = lang.as_ref().filter(|l| !langs(app).contains(l)) {
        return (400, json!({"err": format!("desteklenmeyen dil: {l}")}));
    }
    let brand = brand.map(|b| b.chars().take(40).collect::<String>());
    for (key, v) in [("ui_tz", tz), ("ui_lang", lang), ("brand", brand)] {
        let Some(v) = v else { continue };
        if let Err(e) = app.db.set_setting(key, &if v.is_empty() { Value::Null } else { v.into() }) {
            return (500, json!({"ok": false, "err": e.to_string()}));
        }
    }
    let new: Map<String, Value> = ["tz", "lang", "brand"].iter().filter_map(|k| Some(((*k).to_string(), j.get(*k)?.clone()))).collect();
    crate::enforce::record(&app.db, user, "setting", &json!({"key": "ui", "new": new}), None);
    ui_now(app)
}

pub fn user_count(app: &App) -> i64 {
    app.db.conn().query_row("SELECT COUNT(*) FROM users WHERE disabled = 0", [], |r| r.get(0)).unwrap_or(0)
}

/// Is the first-run wizard due: never finished, and this is an empty installation (no rule, no user).
pub fn needed(app: &App) -> bool {
    if app.db.setting("setup_done").is_some_and(|v| truthy(&v)) {
        return false;
    }
    let has_rules = app.db.conn().query_row("SELECT 1 FROM enf_rules LIMIT 1", [], |_| Ok(())).is_ok();
    if has_rules || user_count(app) > 0 {
        let _ = app.db.set_setting("setup_done", &json!({"at": crate::db::now(), "by": "mevcut kurulum"}));
        return false;
    }
    true
}

/// What was found on this server (information only): `[{key, value}]`; a null value means none.
fn stack_info() -> Vec<Value> {
    let (d, _) = webstack::detect("/");
    let named = |x: &Value| (!x.is_null()).then(|| format!("{} {}", x["name"].as_str().unwrap_or(""), x["version"].as_str().unwrap_or("")).trim().to_string());
    let owner = |port: &str| {
        let o = &d["ports"][port];
        (!o.is_null()).then(|| o["process"].as_str().unwrap_or("?").to_string())
    };
    let h = &d["haproxy"];
    let mut back: Vec<&str> = if h["owns"].as_array().is_some_and(|o| !o.is_empty()) { h["backends"].as_object().into_iter().flat_map(|b| b.values()).filter_map(Value::as_array).flatten().filter_map(Value::as_str).collect() } else { Vec::new() };
    back.sort_unstable();
    back.dedup();
    vec![
        json!({"key": "os", "value": d["os"]["name"]}),
        json!({"key": "panel", "value": named(&d["panel"])}),
        json!({"key": "web", "value": named(&d["web"])}),
        json!({"key": "http", "value": owner("80")}),
        json!({"key": "https", "value": owner("443")}),
        json!({"key": "backend", "value": (!back.is_empty()).then(|| back.join(", "))}),
    ]
}

pub fn host_name() -> String {
    let run = |args: &[&str]| std::process::Command::new("hostname").args(args).output().ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).filter(|s| !s.is_empty());
    run(&["-f"]).or_else(|| run(&[])).unwrap_or_else(|| "localhost".into())
}

pub fn state(app: &App) -> (u16, Value) {
    let mut v = match paths_state(app) {
        Ok(v) => v,
        Err(e) => return (500, json!({"ok": false, "err": e})),
    };
    v["users"] = user_count(app).into();
    v["ui"] = ui(app);
    v["host"] = host_name().into();
    v["plugins"] = plugins_json(app, false).into();
    v["stack"] = stack_info().into();
    v["done"] = app.db.setting("setup_done").unwrap_or(Value::Null);
    v["needed"] = needed(app).into();
    (200, v)
}

/// A setting record without an undo: only the fields that changed, old → new. Nothing changed, nothing written.
pub fn audit_changes(app: &App, user: &str, key: &str, old: &Value, new: &Value) {
    let changed: Vec<&String> = new.as_object().into_iter().flatten().filter(|(k, v)| old.get(k.as_str()) != Some(*v)).map(|(k, _)| k).collect();
    if changed.is_empty() {
        return;
    }
    let pick = |from: &Value| Value::Object(changed.iter().map(|k| ((*k).clone(), from.get(k.as_str()).cloned().unwrap_or(Value::Null))).collect());
    app.db.audit(user, "setting", &json!({"key": key, "old": pick(old), "new": pick(new)}));
}

/// The last step of the wizard: interface settings, plugins, and the mark that setup is done.
pub fn finish(app: &App, actor: &str, j: &Value) -> (u16, Value) {
    let ui_in = &j["ui"];
    let (old_ui, old_plugins) = (ui(app), plugins_value(&plugins(app)));
    let store = |k: &str, v: Value| {
        let r = if v.is_null() { app.db.conn().execute("DELETE FROM settings WHERE key = ?1", [k]).map(|_| ()) } else { app.db.set_setting(k, &v) };
        if let Err(e) = r {
            eprintln!("serverperimeter: setting {k} not stored: {e}");
        }
    };
    if let Some(tz) = ui_in["tz"].as_str().filter(|t| !t.is_empty()) {
        if !tz_ok(tz) {
            return (400, json!({"ok": false, "err": format!("geçersiz saat dilimi: {tz}")}));
        }
        store("ui_tz", tz.into());
    }
    if let Some(lang) = ui_in["lang"].as_str().filter(|l| langs(app).iter().any(|x| x == l)) {
        store("ui_lang", lang.into());
    }
    if let Some(brand) = ui_in.get("brand") {
        let name: String = brand.as_str().unwrap_or("").trim().chars().take(40).collect();
        store("brand", if name.is_empty() { Value::Null } else { name.into() });
    }
    if let Some(want) = j["plugins"].as_object() {
        let chosen: Vec<(&'static str, bool)> = PLUGINS.iter().map(|&(k, ..)| (k, want.get(k).map_or_else(|| found(k), truthy))).collect();
        store("plugins", plugins_stored(&chosen));
    }
    store("setup_done", json!({"at": crate::db::now(), "by": actor}));
    let new_ui = ui(app);
    audit_changes(app, actor, "ui", &old_ui, &json!({"tz": new_ui["tz"], "lang": new_ui["lang"], "brand": new_ui["brand"]}));
    audit_changes(app, actor, "plugins", &old_plugins, &plugins_value(&plugins(app)));
    (200, json!({"ok": true}))
}
