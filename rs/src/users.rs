//! Accounts: a user's own password, one-time codes and sessions; for administrators the users, API keys and the
//! address allow list. Also the pages of the interface and the command line (`serverperimeter user …`, `serverperimeter key …`).
//!
//! Signing in and what each role may do is in `auth`.

use crate::auth::{self, User};
use crate::db::{now, Db};
use crate::enforce::{record, text, whole};
use crate::netset::{Net, NetSet};
use crate::setup::{self, truthy};
use crate::{abuseipdb, App};
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{header, HeaderValue, Method, Response, StatusCode};
use axum::routing::get;
use axum::Router;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use qrcodegen::{QrCode, QrCodeEcc};
use rusqlite::{Connection, OptionalExtension};
use serde_json::{json, Value};
use std::io::{IsTerminal, Read, Write};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

const FORBIDDEN: &str = "Bu işlem için yetkiniz yok.";
const NO_USER: &str = "Kullanıcı bulunamadı.";
const LAST_ADMIN: &str = "Son yönetici silinemez.";

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/", get(index))
        .route("/ip/{ip}", get(ip_page))
        .route("/setup", get(setup_page))
        .route("/login", get(auth::login_form).post(auth::login))
        .route("/logout", get(auth::logout))
        .route("/api/me", get(me))
        .route("/api/me/password", axum::routing::post(|State(app): State<Arc<App>>, req: Request| call(app, req, true, own_password)))
        .route("/api/me/totp", axum::routing::post(|State(app): State<Arc<App>>, req: Request| call(app, req, true, own_totp)))
        .route("/api/sessions", get(api_sessions).post(api_sessions))
        .route("/api/keys", get(api_keys).post(api_keys))
        .route("/api/users", get(api_users).post(api_users))
        .route("/api/security", get(api_security).post(api_security))
        .route("/api/ui", get(api_ui).post(api_ui))
}

pub fn start(app: &Arc<App>) {
    if setup::user_count(app) == 0 {
        eprintln!("serverperimeter: no user yet: `serverperimeter user add admin` creates the first administrator");
    }
}

// ---------------- requests ----------------

/// What a call is about: who asks, from where, and the JSON body (null when there is none).
struct Asked {
    user: Arc<User>,
    ip: IpAddr,
    post: bool,
    /// `?all=1`
    all: bool,
    j: Value,
}

struct Fail(u16, String);

impl From<&str> for Fail {
    fn from(e: &str) -> Fail {
        Fail(400, e.to_string())
    }
}

impl From<String> for Fail {
    fn from(e: String) -> Fail {
        Fail(400, e)
    }
}

impl From<rusqlite::Error> for Fail {
    fn from(e: rusqlite::Error) -> Fail {
        Fail(500, e.to_string())
    }
}

type Res<T> = Result<T, Fail>;

impl Asked {
    fn op(&self) -> &str {
        self.j["op"].as_str().unwrap_or("")
    }

    fn unknown_op(&self) -> Fail {
        format!("Bilinmeyen işlem: {}", shown(&self.j["op"])).into()
    }

    /// Account events go to the shared audit log, with the address they came from.
    fn note(&self, app: &App, action: &str, mut payload: Value) {
        payload["ip"] = self.ip.to_string().into();
        record(&app.db, &self.user.name, action, &payload, None);
    }
}

/// A value named in a message; a missing one reads "None", as scripts know it.
fn shown(v: &Value) -> String {
    if v.is_null() { "None".into() } else { text(v) }
}

/// `own`: the call concerns the account of whoever asks, so a user limited to some sites may make it too.
async fn call(app: Arc<App>, req: Request, own: bool, job: fn(&App, &Asked) -> Res<Value>) -> Response<Body> {
    let ext = req.extensions();
    let (Some(user), Some(auth::Peer(ip))) = (ext.get::<Arc<User>>().cloned(), ext.get().copied()) else {
        return auth::json(StatusCode::UNAUTHORIZED, &json!({"err": "Oturum gerekli."}));
    };
    if !own && user.hosts.is_some() {
        return auth::json(StatusCode::FORBIDDEN, &json!({"ok": false, "err": FORBIDDEN}));
    }
    let post = req.method() == Method::POST;
    let all = req.uri().query().is_some_and(|q| q.split('&').any(|p| p == "all=1"));
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 1 << 20).await else {
        return auth::json(StatusCode::BAD_REQUEST, &json!({"ok": false, "err": "istek okunamadı"}));
    };
    let asked = Asked { user, ip, post, all, j: serde_json::from_slice(&bytes).unwrap_or_default() };
    let (status, v) = match tokio::task::spawn_blocking(move || job(&app, &asked)).await {
        Ok(Ok(v)) => (200, v),
        Ok(Err(Fail(status, e))) => (status, json!({"ok": false, "err": e})),
        Err(e) => (500, json!({"ok": false, "err": e.to_string()})),
    };
    auth::json(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), &v)
}

async fn me(axum::Extension(user): axum::Extension<Arc<User>>) -> Response<Body> {
    auth::me(&user)
}

async fn api_sessions(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    call(app, req, true, sessions).await
}

async fn api_keys(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    call(app, req, false, keys).await
}

async fn api_users(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    call(app, req, false, users).await
}

async fn api_security(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    call(app, req, false, security).await
}

async fn api_ui(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    call(app, req, false, |app, a| {
        let (status, v) = setup::ui_answer(app, &a.user.name, a.post.then_some(&a.j));
        if status == 200 { Ok(v) } else { Err(Fail(status, text(&v["err"]))) }
    })
    .await
}

// ---------------- pages ----------------

/// The version in the address of the built files: when the newer of the two was written.
fn asset_version(app: &App) -> Option<u64> {
    let dist = app.cfg.base.join("static/dist");
    let stamp = |f: &str| std::fs::metadata(dist.join(f)).ok()?.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs());
    Some(stamp("bundle.wasm")?.max(stamp("bundle.css")?))
}

async fn page(app: Arc<App>, user: Arc<User>, name: &'static str, status: StatusCode, ip: String) -> Response<Body> {
    const HTML: &str = "text/html; charset=utf-8";
    let made = tokio::task::spawn_blocking(move || {
        let version = asset_version(&app)?;
        Some(app.render(
            name,
            minijinja::context! {
                ui => setup::ui(&app), asset_v => version, ip => ip, hidden_tabs => setup::hidden_tabs(&app),
                me => minijinja::context! { name => &user.name, role => &user.role },
                scope => minijinja::context! { scoped => user.hosts.is_some(), hosts => user.hosts.clone().unwrap_or_default() },
            },
        ))
    })
    .await;
    match made {
        Ok(Some(html)) => auth::respond(status, HTML, html),
        Ok(None) => auth::respond(StatusCode::INTERNAL_SERVER_ERROR, "text/plain; charset=utf-8", "static/dist yok: `cd web && npm ci && npm run build` çalıştırın\n".into()),
        Err(e) => auth::respond(StatusCode::INTERNAL_SERVER_ERROR, "text/plain; charset=utf-8", format!("{e}\n")),
    }
}

/// The pages name the built files by version, so they are asked for anew at every visit.
fn fresh(mut r: Response<Body>) -> Response<Body> {
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    r
}

fn home() -> Response<Body> {
    auth::redirect("/").body(Body::empty()).expect("response")
}

type Who = axum::Extension<Arc<User>>;

async fn index(State(app): State<Arc<App>>, axum::Extension(user): Who) -> Response<Body> {
    fresh(page(app, user, "index.html", StatusCode::OK, String::new()).await)
}

/// The profile of an address, opened in a window of its own.
async fn ip_page(State(app): State<Arc<App>>, axum::Extension(user): Who, Path(ip): Path<String>) -> Response<Body> {
    if user.hosts.is_some() {
        return home();
    }
    fresh(page(app, user, "ip.html", StatusCode::OK, ip).await)
}

/// The first-run wizard; whoever is not an administrator gets the interface instead.
async fn setup_page(State(app): State<Arc<App>>, axum::Extension(user): Who) -> Response<Body> {
    if user.hosts.is_some() {
        return home();
    }
    if user.role == "admin" {
        page(app, user, "setup.html", StatusCode::OK, String::new()).await
    } else {
        page(app, user, "index.html", StatusCode::FORBIDDEN, String::new()).await
    }
}

// ---------------- rules for names, passwords, roles and sites ----------------

/// 2 to 32 letters, digits, dots, dashes and underscores, the first one a letter or digit.
fn name_ok(name: &str) -> bool {
    (2..=32).contains(&name.len()) && name.as_bytes()[0].is_ascii_alphanumeric() && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn password_long_enough(pw: &str) -> Res<()> {
    if pw.chars().count() < 10 { Err("Parola en az 10 karakter olmalı.".into()) } else { Ok(()) }
}

fn role_known(role: &str) -> Res<()> {
    if auth::ROLES.contains(&role) { Ok(()) } else { Err(format!("Bilinmeyen rol: {role}").into()) }
}

fn words(s: &str) -> impl Iterator<Item = String> + '_ {
    s.split(|c: char| c.is_whitespace() || c == ',' || c == ';').filter(|p| !p.is_empty()).map(str::to_string)
}

/// The entries of a list given as an array or as text with blanks, commas or semicolons between them.
fn entries(v: &Value) -> Option<Vec<String>> {
    match v {
        Value::String(s) => Some(words(s).collect()),
        Value::Array(a) => Some(a.iter().map(|x| text(x).trim().to_string()).filter(|x| !x.is_empty()).collect()),
        other => (!truthy(other)).then(Vec::new),
    }
}

/// The sites a user or key is limited to, as stored; `None`: every site.
fn hosts_of(v: &Value) -> Res<Option<String>> {
    let wrong = |h: &str| Fail::from(format!("Geçersiz site adı: {h}"));
    let mut out: Vec<String> = Vec::new();
    // a value that is no list must not turn into "every site"
    for h in entries(v).ok_or_else(|| wrong(&text(v)))? {
        let h = h.to_lowercase();
        let ends = |b: Option<&u8>| b.is_some_and(u8::is_ascii_alphanumeric);
        let b = h.as_bytes();
        if b.len() > 253 || !ends(b.first()) || !ends(b.last()) || !b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-')) {
            return Err(wrong(&h));
        }
        if !out.contains(&h) {
            out.push(h);
        }
    }
    Ok((!out.is_empty()).then(|| json!(out).to_string()))
}

fn hosts_json(raw: Option<String>) -> Value {
    raw.filter(|r| !r.is_empty()).map_or(Value::Null, |r| serde_json::from_str(&r).unwrap_or_else(|_| json!([])))
}

/// Administrators of the whole panel who can sign in, not counting `except`.
fn other_admins(c: &Connection, except: i64) -> rusqlite::Result<i64> {
    c.query_row("SELECT COUNT(*) FROM users WHERE disabled = 0 AND role = 'admin' AND hosts IS NULL AND id != ?1", [except], |r| r.get(0))
}

/// The user's row, and whether it is an administrator of the whole panel who can sign in.
fn find_user(c: &Connection, column: &'static str, key: impl rusqlite::ToSql) -> rusqlite::Result<Option<(i64, String, String, bool)>> {
    c.query_row(&format!("SELECT id, name, role, role = 'admin' AND disabled = 0 AND hosts IS NULL FROM users WHERE {column} = ?1"), [key], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).optional()
}

fn create_user(db: &Db, name: &str, pw: &str, role: &str, hosts: Option<String>) -> Res<()> {
    let name = name.trim();
    if !name_ok(name) || name.eq_ignore_ascii_case("panel") {
        return Err("Kullanıcı adı 2–32 karakter olmalı: harf, rakam, nokta, tire, alt çizgi.".into());
    }
    role_known(role)?;
    password_long_enough(pw)?;
    let taken = || Fail::from(format!("Bu kullanıcı adı zaten var: {name}"));
    if find_user(&db.conn(), "name", name)?.is_some() {
        return Err(taken());
    }
    let hash = auth::password_hash(pw);
    match db.conn().execute("INSERT OR IGNORE INTO users(name, pw_hash, role, created, hosts) VALUES (?1, ?2, ?3, ?4, ?5)", (name, hash, role, now(), hosts))? {
        0 => Err(taken()),
        _ => Ok(()),
    }
}

/// Changes the password and ends every session of the user.
fn set_password(db: &Db, name: &str, pw: &str) -> Res<i64> {
    password_long_enough(pw)?;
    let (id, ..) = find_user(&db.conn(), "name", name.trim())?.ok_or(NO_USER)?;
    let hash = auth::password_hash(pw);
    let c = db.conn();
    c.execute("UPDATE users SET pw_hash = ?1 WHERE id = ?2", (hash, id))?;
    c.execute("DELETE FROM sessions WHERE uid = ?1", [id])?;
    Ok(id)
}

fn delete_user(c: &Connection, id: i64, admin: bool) -> Res<()> {
    if admin && other_admins(c, id)? == 0 {
        return Err(LAST_ADMIN.into());
    }
    c.execute("DELETE FROM users WHERE id = ?1", [id])?;
    c.execute("DELETE FROM sessions WHERE uid = ?1", [id])?;
    Ok(())
}

/// A new API key: its number and the key itself, which is shown only now; the database keeps its hash.
fn create_key(db: &Db, name: &str, role: &str, hosts: Option<String>, by: &str) -> Res<(i64, String)> {
    let name = name.trim();
    if !name_ok(name) {
        return Err("Anahtar adı 2–32 karakter olmalı: harf, rakam, nokta, tire, alt çizgi.".into());
    }
    role_known(role)?;
    let key = format!("{}{}", auth::KEY_PREFIX, auth::token());
    let c = db.conn();
    c.execute("INSERT INTO api_keys(name, prefix, hash, role, hosts, created, by) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)", (name, &key[..8], auth::h(&key), role, hosts, now(), by))?;
    Ok((c.last_insert_rowid(), key))
}

// ---------------- one's own account ----------------

fn end_other_sessions(c: &Connection, u: &User) -> rusqlite::Result<usize> {
    c.execute("DELETE FROM sessions WHERE uid = ?1 AND id != ?2", (u.id, u.sid.as_deref().unwrap_or("")))
}

fn own_password(app: &App, a: &Asked) -> Res<Value> {
    if a.user.key {
        return Err("API anahtarının parolası yoktur.".into());
    }
    let stored: Option<String> = app.db.conn().query_row("SELECT pw_hash FROM users WHERE id = ?1", [a.user.id], |r| r.get(0)).optional()?;
    if !stored.is_some_and(|s| auth::password_ok(&s, &text(&a.j["old"]))) {
        std::thread::sleep(Duration::from_secs(1));
        return Err("Mevcut parola hatalı.".into());
    }
    let new = text(&a.j["new"]);
    password_long_enough(&new)?;
    let hash = auth::password_hash(&new);
    {
        let c = app.db.conn();
        c.execute("UPDATE users SET pw_hash = ?1 WHERE id = ?2", (hash, a.user.id))?;
        end_other_sessions(&c, &a.user)?;
    }
    a.note(app, "auth.password", json!({}));
    Ok(json!({"ok": true}))
}

const PLAIN: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');
const LABEL: &AsciiSet = &PLAIN.remove(b'/');

/// What an authenticator app reads from the QR code.
fn otpauth_uri(secret: &str, account: &str, issuer: &str) -> String {
    let q = |s, set| utf8_percent_encode(s, set).to_string();
    format!("otpauth://totp/{}:{}?secret={secret}&issuer={}", q(issuer, LABEL), q(account, LABEL), q(issuer, PLAIN))
}

/// The QR code as an SVG for the page: five units per module, two modules of margin, one stroke per run of dark modules.
fn qr_svg(data: &str) -> Res<String> {
    const MARGIN: i32 = 2;
    let qr = QrCode::encode_text(data, QrCodeEcc::Medium).map_err(|e| e.to_string())?;
    let n = qr.size() + 2 * MARGIN;
    let mut path = String::new();
    let mut pen = 0;
    for y in 0..qr.size() {
        let mut x = 0;
        let mut first = true;
        while x < qr.size() {
            let from = x;
            while x < qr.size() && qr.get_module(x, y) {
                x += 1;
            }
            if x == from {
                x += 1;
                continue;
            }
            if path.is_empty() {
                path = format!("M{MARGIN} {MARGIN}.5");
            } else {
                path.push_str(&format!("m{} {}", from - pen, u8::from(first)));
            }
            path.push_str(&format!("h{}", x - from));
            pen = x;
            first = false;
        }
    }
    let side = n * 5;
    Ok(format!(r##"<svg width="{side}" height="{side}" class="segno"><g transform="scale(5)"><path fill="#fff" d="M0 0h{n}v{n}h-{n}z"/><path class="qrline" stroke="#000" d="{path}"/></g></svg>"##))
}

/// Two-step verification of one's own account: `enable` gives the QR code, `confirm` and `disable` ask for a code.
fn own_totp(app: &App, a: &Asked) -> Res<Value> {
    if a.user.key {
        return Err("API anahtarıyla iki adımlı doğrulama ayarlanamaz.".into());
    }
    let (id, code) = (a.user.id, text(&a.j["code"]));
    let row = app.db.conn().query_row("SELECT totp_secret, totp_pending FROM users WHERE id = ?1", [id], |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<String>>(1)?))).optional()?;
    let (secret, pending) = row.ok_or(NO_USER)?;
    let (secret, pending) = (secret.filter(|s| !s.is_empty()), pending.filter(|s| !s.is_empty()));
    let on = match a.op() {
        "enable" => {
            if secret.is_some() {
                return Err("İki adımlı doğrulama zaten açık; yenilemek için önce kapatın.".into());
            }
            let new = auth::random_chars(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 32);
            let uri = otpauth_uri(&new, &format!("{}@{}", a.user.name, setup::host_name()), &auth::brand(&app.db));
            let svg = qr_svg(&uri)?;
            app.db.conn().execute("UPDATE users SET totp_pending = ?1 WHERE id = ?2", (new, id))?;
            a.note(app, "auth.totp_start", json!({}));
            return Ok(json!({"ok": true, "otpauth_uri": uri, "qr_svg": svg}));
        }
        "confirm" => {
            let pending = pending.ok_or("Önce iki adımlı doğrulamayı başlatın.")?;
            if !auth::totp_ok(&pending, &code, now()) {
                return Err("Doğrulama kodu hatalı.".into());
            }
            app.db.conn().execute("UPDATE users SET totp_secret = ?1, totp_pending = NULL WHERE id = ?2", (pending, id))?;
            true
        }
        "disable" => {
            let secret = secret.ok_or("İki adımlı doğrulama zaten kapalı.")?;
            if !auth::totp_ok(&secret, &code, now()) {
                return Err("Doğrulama kodu hatalı.".into());
            }
            app.db.conn().execute("UPDATE users SET totp_secret = NULL, totp_pending = NULL WHERE id = ?1", [id])?;
            false
        }
        _ => return Err(a.unknown_op()),
    };
    end_other_sessions(&app.db.conn(), &a.user)?;
    a.note(app, if on { "auth.totp_on" } else { "auth.totp_off" }, json!({}));
    Ok(json!({"ok": true, "totp": on}))
}

/// Open sessions: everyone sees and ends their own; an administrator, with `all=1`, those of every user.
fn sessions(app: &App, a: &Asked) -> Res<Value> {
    let admin = a.user.role == "admin";
    let sid = a.user.sid.as_deref().unwrap_or("");
    if a.post {
        let n = match a.op() {
            "revoke_others" => end_other_sessions(&app.db.conn(), &a.user)?,
            "revoke" => {
                // the interface knows the first 16 characters
                let id = text(&a.j["id"]);
                let n = if id.len() < 12 { 0 } else { app.db.conn().execute("DELETE FROM sessions WHERE substr(id, 1, length(?1)) = ?1 AND (uid = ?2 OR ?3)", (id, a.user.id, admin))? };
                if n == 0 {
                    return Err("Oturum bulunamadı.".into());
                }
                n
            }
            _ => return Err(a.unknown_op()),
        };
        if n > 0 {
            a.note(app, "auth.sessions", json!({"n": n}));
        }
    }
    let everyone = admin && (a.all || truthy(&a.j["all"]));
    let c = app.db.conn();
    let mut q = c.prepare(
        "SELECT s.id, u.name, s.created, s.seen, s.exp, s.ip, s.ua FROM sessions s JOIN users u ON u.id = s.uid \
         WHERE s.exp > ?1 AND (s.uid = ?2 OR ?3) ORDER BY s.seen DESC",
    )?;
    let rows = q.query_map((now(), a.user.id, everyone), |r| {
        let id: String = r.get(0)?;
        Ok(json!({"id": id.get(..16).unwrap_or(&id), "user": r.get::<_, String>(1)?, "created": r.get::<_, f64>(2)?, "seen": r.get::<_, f64>(3)?,
            "exp": r.get::<_, f64>(4)?, "ip": r.get::<_, Option<String>>(5)?, "ua": r.get::<_, Option<String>>(6)?, "current": id == sid}))
    })?;
    Ok(json!({"ok": true, "sessions": rows.collect::<rusqlite::Result<Vec<Value>>>()?}))
}

// ---------------- for administrators ----------------

/// API keys: `create {name, role, hosts}` shows the new key once; `revoke {id}`. A key cannot make further keys.
fn keys(app: &App, a: &Asked) -> Res<Value> {
    if a.user.role != "admin" || a.user.key {
        return Err(Fail(403, FORBIDDEN.into()));
    }
    let mut secret = None;
    if a.post {
        let j = &a.j;
        match a.op() {
            "create" => {
                let role = if truthy(&j["role"]) { text(&j["role"]) } else { "viewer".into() };
                secret = Some(create_key(&app.db, &text(&j["name"]), &role, hosts_of(&j["hosts"])?, &a.user.name)?.1);
            }
            "revoke" => {
                let id = whole(&j["id"]).unwrap_or(0);
                if app.db.conn().execute("UPDATE api_keys SET revoked = 1 WHERE id = ?1 AND revoked = 0", [id])? == 0 {
                    return Err("Anahtar bulunamadı.".into());
                }
            }
            _ => return Err(a.unknown_op()),
        }
        a.note(app, &format!("key.{}", a.op()), json!({"name": j["name"], "id": j["id"], "role": j["role"]}));
    }
    let c = app.db.conn();
    let mut q = c.prepare("SELECT id, name, prefix, role, hosts, created, by, last_used, last_ip FROM api_keys WHERE revoked = 0 ORDER BY created DESC")?;
    let rows = q.query_map([], |r| {
        Ok(json!({"id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "prefix": r.get::<_, String>(2)?, "role": r.get::<_, String>(3)?,
            "hosts": hosts_json(r.get(4)?), "created": r.get::<_, f64>(5)?, "by": r.get::<_, Option<String>>(6)?,
            "last_used": r.get::<_, Option<f64>>(7)?, "last_ip": r.get::<_, Option<String>>(8)?}))
    })?;
    let mut out = json!({"ok": true, "keys": rows.collect::<rusqlite::Result<Vec<Value>>>()?});
    if let Some(s) = secret {
        out["secret"] = s.into();
    }
    Ok(out)
}

fn change_user(app: &App, j: &Value, op: &str) -> Res<()> {
    let id = whole(&j["id"]).unwrap_or(0);
    let (id, name, role, admin) = find_user(&app.db.conn(), "id", id)?.ok_or(NO_USER)?;
    match op {
        "password" => set_password(&app.db, &name, &text(&j["password"])).map(|_| ()),
        "totp_off" => {
            app.db.conn().execute("UPDATE users SET totp_secret = NULL, totp_pending = NULL WHERE id = ?1", [id])?;
            Ok(())
        }
        "delete" => delete_user(&app.db.conn(), id, admin),
        _ => {
            let role = j.get("role").map_or(role, shown);
            role_known(&role)?;
            let hosts = j.get("hosts").map(hosts_of).transpose()?;
            let off = truthy(&j["disabled"]);
            let c = app.db.conn();
            if admin && (role != "admin" || off || matches!(hosts, Some(Some(_)))) && other_admins(&c, id)? == 0 {
                return Err("Son yöneticinin rolü düşürülemez ve hesabı kapatılamaz.".into());
            }
            c.execute("UPDATE users SET role = ?1, disabled = ?2 WHERE id = ?3", (role, off, id))?;
            if let Some(h) = hosts {
                c.execute("UPDATE users SET hosts = ?1 WHERE id = ?2", (h, id))?;
            }
            if off {
                c.execute("DELETE FROM sessions WHERE uid = ?1", [id])?;
            }
            Ok(())
        }
    }
}

fn users(app: &App, a: &Asked) -> Res<Value> {
    if a.user.role != "admin" {
        return Err(Fail(403, FORBIDDEN.into()));
    }
    if a.post {
        let j = &a.j;
        match a.op() {
            "create" => create_user(&app.db, &text(&j["name"]), &text(&j["password"]), &shown(&j["role"]), hosts_of(&j["hosts"])?)?,
            op @ ("update" | "password" | "delete" | "totp_off") => change_user(app, j, op)?,
            _ => return Err(a.unknown_op()),
        }
        a.note(app, &format!("user.{}", a.op()), json!({"name": j["name"], "id": j["id"], "role": j["role"]}));
    }
    let c = app.db.conn();
    let mut q = c.prepare("SELECT id, name, role, created, last_login, disabled, totp_secret, hosts FROM users ORDER BY name")?;
    let rows = q.query_map([], |r| {
        Ok(json!({"id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "role": r.get::<_, String>(2)?, "created": r.get::<_, f64>(3)?,
            "last_login": r.get::<_, Option<f64>>(4)?, "disabled": r.get::<_, i64>(5)?,
            "totp": r.get::<_, Option<String>>(6)?.is_some_and(|s| !s.is_empty()), "hosts": hosts_json(r.get(7)?)}))
    })?;
    Ok(json!({"ok": true, "users": rows.collect::<rusqlite::Result<Vec<Value>>>()?, "roles": auth::ROLES}))
}

/// `address/length`, always with the length. The length may be written as a mask (255.255.0.0 or 0.0.255.255).
fn network(s: &str) -> Option<String> {
    let masked = s.split_once('/').and_then(|(a, m)| {
        let m = u32::from(m.parse::<std::net::Ipv4Addr>().ok()?);
        let len = if m.leading_ones() + m.trailing_zeros() == 32 { m.leading_ones() } else { (m.leading_zeros() + m.trailing_ones() == 32).then(|| m.leading_zeros())? };
        a.parse::<std::net::Ipv4Addr>().ok().map(|a| format!("{a}/{len}"))
    });
    let net = Net::parse(masked.as_deref().unwrap_or(s))?;
    let key = net.key();
    Some(if net.is_host() { format!("{key}/{}", net.len) } else { key })
}

fn allow_list(v: &Value) -> Res<Vec<String>> {
    let wrong = |s: &str| Fail::from(format!("Geçersiz IP/ağ: {s}"));
    let mut out = Vec::new();
    for s in entries(v).ok_or_else(|| wrong(&text(v)))? {
        let net = network(&s).ok_or_else(|| wrong(&s))?;
        if !out.contains(&net) {
            out.push(net);
        }
    }
    Ok(out)
}

fn security_state(app: &App) -> Value {
    let ks = app.abuseipdb.keys_status(&app.db);
    let ks = ks.as_array().map_or(&[][..], Vec::as_slice);
    json!({
        "allowlist": app.db.setting("allowlist").filter(Value::is_array).unwrap_or_else(|| json!([])),
        "abuseipdb_key_set": app.db.setting("abuseipdb_key").is_some_and(|v| truthy(&v)),
        "abuseipdb_keys": ks.len(),
        "abuseipdb_keys_active": ks.iter().filter(|k| !truthy(&k["disabled_until"]) && !truthy(&k["err"])).count(),
    })
}

/// The address allow list and the first AbuseIPDB key. Both are checked before either is stored.
fn security(app: &App, a: &Asked) -> Res<Value> {
    if !a.post {
        return Ok(security_state(app));
    }
    let j = a.j.as_object().ok_or("JSON gövde bekleniyor.")?;
    let nets = j.get("allowlist").map(allow_list).transpose()?;
    let key = j.get("abuseipdb_key").map(|k| text(k).trim().to_string());
    if nets.is_none() && key.is_none() {
        return Err("allowlist ya da abuseipdb_key alanı bekleniyor.".into());
    }
    if nets.as_ref().is_some_and(|n| !n.is_empty() && !a.ip.is_loopback() && !NetSet::new(n.iter().map(String::as_str)).contains(a.ip)) {
        return Err(format!("Mevcut IP adresiniz ({}) listede yok; kaydedilirse panele erişiminiz kesilir.", a.ip).into());
    }
    if key.as_ref().is_some_and(|k| !k.is_empty() && (k.chars().count() < 32 || !k.chars().all(char::is_alphanumeric))) {
        return Err("Geçersiz AbuseIPDB anahtarı biçimi.".into());
    }
    if let Some(n) = nets {
        app.db.set_setting("allowlist", &json!(n))?;
        app.auth.allow_changed();
        a.note(app, "setting", json!({"key": "allowlist", "new": n}));
    }
    if let Some(k) = key {
        if !k.is_empty() {
            app.abuseipdb.add_key(&app.db, &a.user.name, &k); // joins the others, replaces none
        } else if let Some(first) = abuseipdb::keys(&app.db).first() {
            app.abuseipdb.del_key(&app.db, &a.user.name, &abuseipdb::key_id(first));
        }
        app.pro.changed(app, "abuseipdb_key");
    }
    let mut v = security_state(app);
    v["ok"] = true.into();
    Ok(v)
}

// ---------------- command line ----------------

const USAGE: &str = "serverperimeter user add <name> [--role admin|operator|viewer] [--password P]
serverperimeter user passwd <name> [--password P] [--reset-2fa]   ends the user's sessions
serverperimeter user del <name>                                   the last administrator cannot be deleted
serverperimeter user list
serverperimeter key add <name> [--role viewer|operator|admin] [--hosts a.com,b.com]
serverperimeter key list
serverperimeter key revoke <id>

Without --password it is asked for; without a terminal a random one is made and printed once.";

/// The terminal answers no echo and passes on every key while this lives.
struct Silent(libc::termios, i32);

impl Silent {
    fn new(fd: i32) -> std::io::Result<Silent> {
        let mut t = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: tcgetattr fills the structure when it returns 0
        let before = unsafe {
            if libc::tcgetattr(fd, t.as_mut_ptr()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            t.assume_init()
        };
        let mut quiet = before;
        // without ISIG Ctrl-C arrives as a key: the terminal is never left without echo
        quiet.c_lflag &= !(libc::ECHO | libc::ICANON | libc::ISIG);
        quiet.c_cc[libc::VMIN] = 1;
        quiet.c_cc[libc::VTIME] = 0;
        // SAFETY: a structure the system itself filled
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &quiet) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Silent(before, fd))
    }
}

impl Drop for Silent {
    fn drop(&mut self) {
        // SAFETY: the state read in `new`
        unsafe { libc::tcsetattr(self.1, libc::TCSAFLUSH, &self.0) };
    }
}

/// One line typed at the terminal, not shown.
fn ask(prompt: &str) -> Result<String, String> {
    let mut tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(|e| format!("/dev/tty: {e}"))?;
    let _ = tty.write_all(prompt.as_bytes());
    let silent = Silent::new(tty.as_raw_fd()).map_err(|e| e.to_string())?;
    let (mut line, mut b) = (Vec::new(), [0u8; 1]);
    let done = loop {
        match tty.read(&mut b) {
            Ok(0) => break Err("cancelled".to_string()),
            Ok(_) => match b[0] {
                b'\n' | b'\r' => break Ok(()),
                3 | 4 => break Err("cancelled".to_string()),
                21 => line.clear(),
                8 | 127 => {
                    // one character, all of its bytes
                    while line.pop().is_some_and(|x| x & 0xc0 == 0x80) {}
                }
                x => line.push(x),
            },
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => break Err(e.to_string()),
        }
    };
    drop(silent);
    let _ = tty.write_all(b"\n");
    done.and_then(|()| String::from_utf8(line).map_err(|e| e.to_string()))
}

/// The password, and whether it was made here and has to be shown.
fn wanted_password(given: Option<String>) -> Result<(String, bool), String> {
    if let Some(p) = given.filter(|p| !p.is_empty()) {
        return Ok((p, false));
    }
    if !std::io::stdin().is_terminal() {
        return Ok((auth::token()[..19].to_string(), true));
    }
    let p = ask("Parola / Password: ")?;
    if p != ask("Tekrar / Again: ")? {
        return Err("Parolalar eşleşmiyor.".into());
    }
    Ok((p, false))
}

struct Args {
    words: Vec<String>,
    role: Option<String>,
    password: Option<String>,
    hosts: Option<String>,
    reset_2fa: bool,
}

fn parse_args(args: &[String]) -> Option<Args> {
    let mut out = Args { words: Vec::new(), role: None, password: None, hosts: None, reset_2fa: false };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let (name, inline) = a.split_once('=').map_or((a.as_str(), None), |(n, v)| (n, Some(v.to_string())));
        let into = match name {
            "--reset-2fa" if inline.is_none() => {
                out.reset_2fa = true;
                continue;
            }
            "--role" => &mut out.role,
            "--password" => &mut out.password,
            "--hosts" => &mut out.hosts,
            _ if a.starts_with('-') => return None,
            _ => {
                out.words.push(a.clone());
                continue;
            }
        };
        *into = Some(inline.or_else(|| it.next().cloned())?);
    }
    Some(out)
}

/// `serverperimeter user …` and `serverperimeter key …`; `args` starts with that word. Works beside a running panel. Returns the
/// exit status.
pub fn command(cfg: &crate::config::Config, args: &[String]) -> i32 {
    let usage = || {
        eprintln!("{USAGE}");
        2
    };
    let Some(a) = parse_args(args) else { return usage() };
    let words: Vec<&str> = a.words.iter().map(String::as_str).collect();
    // an option the command does not know is a mistake, not something to pass over
    let fits = match words[..] {
        ["user", "add", _] => a.hosts.is_none() && !a.reset_2fa,
        ["user", "passwd", _] => a.role.is_none() && a.hosts.is_none(),
        ["key", "add", _] => a.password.is_none() && !a.reset_2fa,
        ["user", "del", _] | ["user", "list"] | ["key", "list"] => a.role.is_none() && a.password.is_none() && a.hosts.is_none() && !a.reset_2fa,
        ["key", "revoke", id] => id.parse::<i64>().is_ok() && a.role.is_none() && a.password.is_none() && a.hosts.is_none() && !a.reset_2fa,
        _ => false,
    };
    if !fits || a.role.as_deref().is_some_and(|r| !auth::ROLES.contains(&r)) {
        return usage();
    }
    let done = crate::schema::open(cfg.get("db_path"), cfg.get("data_dir")).and_then(|db| {
        auth::Auth::new(&db)?;
        run(&db, &words, &a)
    });
    match done {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn run(db: &Db, words: &[&str], a: &Args) -> Result<(), String> {
    let plain = |f: Fail| f.1;
    let sql = |e: rusqlite::Error| e.to_string();
    let shown_once = |made: bool, pw: &str| if made { format!("; password: {pw}") } else { String::new() };
    match *words {
        ["user", "add", name] => {
            let role = a.role.as_deref().unwrap_or("admin");
            let (pw, made) = wanted_password(a.password.clone())?;
            create_user(db, name, &pw, role, None).map_err(plain)?;
            println!("user {name} ({role}) created{}", shown_once(made, &pw));
        }
        ["user", "passwd", name] => {
            let (pw, made) = wanted_password(a.password.clone())?;
            let id = set_password(db, name, &pw).map_err(plain)?;
            if a.reset_2fa {
                db.conn().execute("UPDATE users SET totp_secret = NULL, totp_pending = NULL WHERE id = ?1", [id]).map_err(sql)?;
            }
            println!("password changed for {name}{}", shown_once(made, &pw));
        }
        ["user", "del", name] => {
            let c = db.conn();
            let (id, name, _, admin) = find_user(&c, "name", name).map_err(sql)?.ok_or(NO_USER)?;
            delete_user(&c, id, admin).map_err(plain)?;
            println!("user {name} deleted");
        }
        ["user", _] => {
            let c = db.conn();
            let mut q = c.prepare("SELECT name, role, disabled, totp_secret IS NOT NULL FROM users ORDER BY name").map_err(sql)?;
            let rows = q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, bool>(2)?, r.get::<_, bool>(3)?))).map_err(sql)?;
            for r in rows {
                let (name, role, off, totp) = r.map_err(sql)?;
                println!("{name:<24} {role:<9} {}{}", if off { "disabled " } else { "" }, if totp { "2fa" } else { "" });
            }
        }
        ["key", "add", name] => {
            let role = a.role.as_deref().unwrap_or("viewer");
            let hosts = hosts_of(&a.hosts.as_deref().unwrap_or("").into()).map_err(plain)?;
            let (id, key) = create_key(db, name, role, hosts, "cli").map_err(plain)?;
            println!("key {id} ({name}, {role}): {key}\nshown once; store it now");
        }
        ["key", "revoke", id] => {
            let n = db.conn().execute("UPDATE api_keys SET revoked = 1 WHERE id = ?1", [id.parse::<i64>().unwrap_or(0)]).map_err(sql)?;
            println!("{}", if n > 0 { "revoked" } else { "no such key" });
        }
        _ => {
            let c = db.conn();
            let mut q = c.prepare("SELECT id, name, prefix, role, revoked FROM api_keys ORDER BY id").map_err(sql)?;
            let rows = q.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, bool>(4)?))).map_err(sql)?;
            for r in rows {
                let (id, name, prefix, role, revoked) = r.map_err(sql)?;
                println!("{id:<4} {name:<24} {prefix}…  {role:<9} {}", if revoked { "revoked" } else { "" });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_setup_in_its_known_form() {
        // pyotp 2.12 provisioning_uri
        let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
        assert_eq!(otpauth_uri(secret, "admin@srv.example.com", "ServerPerimeter"), "otpauth://totp/ServerPerimeter:admin%40srv.example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=ServerPerimeter");
        assert_eq!(
            otpauth_uri(secret, "ali.v-x_1@srv 1.example.com", "Gate & wärden/Ü"),
            "otpauth://totp/Gate%20%26%20w%C3%A4rden/%C3%9C:ali.v-x_1%40srv%201.example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Gate%20%26%20w%C3%A4rden%2F%C3%9C"
        );
    }
}
