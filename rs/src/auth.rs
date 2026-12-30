//! Who may reach the panel: the address allow list, sign-in with user name and password (and a one-time code when the
//! user turned it on), sessions, API keys and what each role may write.
//!
//! viewer reads only. operator adds and removes rules, writes notes and cases. admin does everything.

use crate::db::{now, Db};
use crate::netset::NetSet;
use crate::{i18n, App};
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, Method, Response, StatusCode};
use axum::middleware::Next;
use axum::Form;
use hmac::{Hmac, Mac};
use rusqlite::OptionalExtension;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use crate::lock::Mutex;
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

pub const COOKIE: &str = "hpm";
const SESSION_TTL: i64 = 30 * 86400;
pub const KEY_PREFIX: &str = "gw_";
/// 5 failed attempts within 15 minutes lock the name and the address for 15 minutes.
const LOCK_FAILS: usize = 5;
const LOCK_WINDOW: f64 = 900.0;
pub const ROLES: [&str; 3] = ["viewer", "operator", "admin"];

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    pw_hash TEXT NOT NULL, role TEXT NOT NULL, created REAL NOT NULL, last_login REAL, disabled INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, uid INTEGER NOT NULL, created REAL NOT NULL, seen REAL NOT NULL,
    exp REAL NOT NULL, ip TEXT, ua TEXT);
CREATE INDEX IF NOT EXISTS sessions_uid ON sessions(uid);
CREATE TABLE IF NOT EXISTS api_keys (id INTEGER PRIMARY KEY, name TEXT NOT NULL, prefix TEXT NOT NULL, hash TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL, hosts TEXT, created REAL NOT NULL, by TEXT, last_used REAL, last_ip TEXT, revoked INTEGER NOT NULL DEFAULT 0);";

/// Writes every role may do for its own account.
const SELF_POST: [&str; 2] = ["/api/me/", "/api/sessions"];
/// POST endpoints that only read or try something; a viewer may call them.
const READ_POST: [&str; 8] = ["simulate", "explain", "ipstate", "ipclass", "scores", "trace", "preview", "check"];
/// Endpoints only an admin may write to.
const ADMIN_POST: [&str; 29] = [
    "/api/security", "/api/users", "/api/keys", "/api/backup", "/api/paths", "/api/ui", "/api/setup", "/api/plugins", "/api/sites",
    "/api/mode", "/api/alerts/settings", "/api/mcp", "/api/digest", "/api/order", "/api/ipauto/webhook", "/api/ipauto/rules",
    "/api/ipauto/digest", "/api/mem/", "/api/my/", "/api/bots/settings", "/api/challenge", "/api/ratelimit", "/api/feeds", "/api/abuse",
    "/api/ua/auto", "/api/threat/autodefense", "/api/gb/settings", "/api/gb/maint", "/api/gb/gsc/keys",
];

#[derive(Debug, Clone)]
pub struct User {
    /// The row in `users`; 0 for an API key.
    pub id: i64,
    pub name: String,
    pub role: String,
    /// `None`: every site. An unreadable stored value is the empty set, so a restriction never drops silently.
    pub hosts: Option<BTreeSet<String>>,
    pub key: bool,
    pub sid: Option<String>,
    pub totp: bool,
}

/// The address the request came from, for the handlers.
#[derive(Debug, Clone, Copy)]
pub struct Peer(pub IpAddr);

pub struct Auth {
    fails: Mutex<HashMap<String, Vec<f64>>>,
    allow: Mutex<(Option<Instant>, Option<Arc<NetSet>>)>,
}

/// The form sessions and API keys are stored in.
pub fn h(secret: &str) -> String {
    data_encoding::HEXLOWER.encode(&Sha256::digest(secret.as_bytes()))
}

fn lock<T>(m: &Mutex<T>) -> crate::lock::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn hosts_load(raw: Option<String>) -> Option<BTreeSet<String>> {
    let raw = raw.filter(|r| !r.is_empty())?;
    match serde_json::from_str::<Value>(&raw) {
        Ok(Value::Array(v)) if !v.is_empty() => Some(v.iter().map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string)).collect()),
        _ => Some(BTreeSet::new()),
    }
}

/// `/(simulate|explain|…)(/|$)` anywhere in the path.
fn read_post(path: &str) -> bool {
    let mut parts = path.split('/');
    parts.next();
    parts.any(|p| READ_POST.contains(&p))
}

/// True when the role may not make this write.
pub fn role_denied(method: &Method, path: &str, role: &str) -> bool {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) || role == "admin" {
        return false;
    }
    // /mcp applies permissions per tool itself
    if read_post(path) || SELF_POST.iter().any(|p| path.starts_with(p)) || path == "/mcp" {
        return false;
    }
    role == "viewer" || (ADMIN_POST.iter().any(|p| path.starts_with(p)) && !path.ends_with("/explain"))
}

fn is_api(path: &str) -> bool {
    path.starts_with("/api/") || path == "/ws" || path == "/mcp"
}

// ---------------- passwords and codes ----------------

/// Stored form: `scrypt:N:r:p$salt$hex` or `pbkdf2:sha256:rounds$salt$hex`.
pub fn password_ok(stored: &str, password: &str) -> bool {
    let mut it = stored.splitn(3, '$');
    let (Some(method), Some(salt), Some(hex)) = (it.next(), it.next(), it.next()) else { return false };
    let Ok(want) = data_encoding::HEXLOWER_PERMISSIVE.decode(hex.as_bytes()) else { return false };
    let m: Vec<&str> = method.split(':').collect();
    let mut got = vec![0u8; want.len()];
    match m.as_slice() {
        ["scrypt", n, r, p] => {
            let (Ok(n), Ok(r), Ok(p)) = (n.parse::<u64>(), r.parse::<u32>(), p.parse::<u32>()) else { return false };
            if !n.is_power_of_two() || n < 2 || got.is_empty() {
                return false;
            }
            let Ok(params) = scrypt::Params::new(n.trailing_zeros() as u8, r, p, got.len()) else { return false };
            if scrypt::scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut got).is_err() {
                return false;
            }
        }
        ["pbkdf2", "sha256", rounds] => {
            let Ok(rounds) = rounds.parse::<u32>() else { return false };
            if rounds == 0 || got.is_empty() || pbkdf2::pbkdf2::<Hmac<Sha256>>(password.as_bytes(), salt.as_bytes(), rounds, &mut got).is_err() {
                return false;
            }
        }
        _ => return false,
    }
    got.ct_eq(&want).into()
}

/// A new password in the stored form: scrypt with 16 random letters and digits as salt.
pub fn password_hash(password: &str) -> String {
    let salt = random_chars(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 16);
    let mut out = [0u8; 64];
    let params = scrypt::Params::new(15, 8, 1, out.len()).expect("fixed parameters");
    scrypt::scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut out).expect("fixed output length");
    format!("scrypt:32768:8:1${salt}${}", data_encoding::HEXLOWER.encode(&out))
}

/// `n` characters of `alphabet`, every one equally likely.
pub fn random_chars(alphabet: &[u8], n: usize) -> String {
    let fair = 256 - 256 % alphabet.len();
    let (mut out, mut b) = (String::with_capacity(n), [0u8; 32]);
    while out.len() < n {
        getrandom::getrandom(&mut b).expect("the system random source");
        out.extend(b.iter().map(|x| usize::from(*x)).filter(|x| *x < fair).take(n - out.len()).map(|x| char::from(alphabet[x % alphabet.len()])));
    }
    out
}

/// What a sign-in for an unknown name costs, so it takes as long as one for a real user.
const DUMMY_HASH: &str = "scrypt:32768:8:1$serverperimeter$00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

fn totp_at(secret: &[u8], step: u64) -> Option<u32> {
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(secret).ok()?;
    mac.update(&step.to_be_bytes());
    let d = mac.finalize().into_bytes();
    let o = (d[19] & 0x0f) as usize;
    Some((u32::from_be_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]) & 0x7fff_ffff) % 1_000_000)
}

/// Six digits, 30 second steps, SHA-1; the step before and after the current one also pass.
pub fn totp_ok(secret: &str, code: &str, at: f64) -> bool {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if secret.is_empty() || code.is_empty() || !code.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut b32 = secret.trim().to_ascii_uppercase().replace('=', "");
    while b32.len() % 8 != 0 {
        b32.push('=');
    }
    let Ok(key) = data_encoding::BASE32.decode(b32.as_bytes()) else { return false };
    let Ok(code) = code.parse::<u32>() else { return false };
    let step = (at / 30.0) as u64;
    (step.saturating_sub(1)..=step + 1).any(|s| totp_at(&key, s) == Some(code))
}

pub fn token() -> String {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).expect("the system random source");
    data_encoding::BASE64URL_NOPAD.encode(&b)
}

// ---------------- state ----------------

impl Auth {
    pub fn new(db: &Db) -> Result<Auth, String> {
        let c = db.conn();
        c.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
        let have: Vec<String> = c
            .prepare("SELECT name FROM pragma_table_info('users')")
            .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect())
            .map_err(|e| e.to_string())?;
        for col in ["totp_secret", "totp_pending", "hosts"] {
            if !have.iter().any(|h| h == col) {
                c.execute(&format!("ALTER TABLE users ADD COLUMN {col} TEXT"), []).map_err(|e| e.to_string())?;
            }
        }
        c.execute("DELETE FROM sessions WHERE exp < ?1", [now()]).map_err(|e| e.to_string())?;
        Ok(Auth { fails: Mutex::default(), allow: Mutex::new((None, None)) })
    }

    /// An empty allow list admits everyone; otherwise its entries and the loopback addresses (the local way back in).
    pub fn ip_allowed(&self, db: &Db, ip: IpAddr) -> bool {
        if ip.is_loopback() {
            return true;
        }
        let set = {
            let mut a = lock(&self.allow);
            if a.0.map_or(true, |t| t.elapsed() >= Duration::from_secs(2)) {
                let nets: Vec<String> = db
                    .setting("allowlist")
                    .and_then(|v| v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()))
                    .unwrap_or_default();
                *a = (Some(Instant::now()), (!nets.is_empty()).then(|| Arc::new(NetSet::new(nets.iter().map(String::as_str)))));
            }
            a.1.clone()
        };
        set.map_or(true, |s| s.contains(ip))
    }

    /// The allow list was changed: the next request reads it again.
    pub fn allow_changed(&self) {
        lock(&self.allow).0 = None;
    }

    /// Session cookie (`session`) or API key → identity. Looked up on every request: a session ended or a key
    /// revoked anywhere, here or on the command line, stops working at once. Someone limited to some sites is never an
    /// administrator: with that role it counts as operator.
    fn identify(&self, db: &Db, session: bool, secret: &str, ip: IpAddr) -> Option<Arc<User>> {
        let hid = h(secret);
        let wall = now();
        let ip = ip.to_string();
        let role_of = |role: String, hosts: &Option<BTreeSet<String>>| if hosts.is_some() && role == "admin" { "operator".to_string() } else { role };
        let c = db.conn();
        let user = if session {
            c.query_row(
                "SELECT s.seen, u.name, u.role, u.hosts, u.totp_secret, u.id FROM sessions s JOIN users u ON u.id = s.uid \
                 WHERE s.id = ?1 AND s.exp > ?2 AND u.disabled = 0",
                (&hid, wall),
                |r| Ok((r.get::<_, f64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, Option<String>>(3)?, r.get::<_, Option<String>>(4)?, r.get::<_, i64>(5)?)),
            )
            .optional()
            .ok()
            .flatten()
            .map(|(seen, name, role, hosts, totp, id)| {
                if wall - seen > 60.0 {
                    let _ = c.execute("UPDATE sessions SET seen = ?1, ip = ?2 WHERE id = ?3", (wall, &ip, &hid));
                }
                let hosts = hosts_load(hosts);
                User { id, name, role: role_of(role, &hosts), hosts, key: false, sid: Some(hid.clone()), totp: totp.is_some_and(|t| !t.is_empty()) }
            })
        } else {
            c.query_row("SELECT id, name, role, hosts, last_used FROM api_keys WHERE hash = ?1 AND revoked = 0", [&hid], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, Option<String>>(3)?, r.get::<_, Option<f64>>(4)?))
            })
            .optional()
            .ok()
            .flatten()
            .map(|(id, name, role, hosts, used)| {
                if wall - used.unwrap_or(0.0) > 60.0 {
                    let _ = c.execute("UPDATE api_keys SET last_used = ?1, last_ip = ?2 WHERE id = ?3", (wall, &ip, id));
                }
                let hosts = hosts_load(hosts);
                User { id: 0, name: format!("api:{name}"), role: role_of(role, &hosts), hosts, key: true, sid: None, totp: false }
            })
        };
        user.map(Arc::new)
    }

    pub fn authed(&self, db: &Db, headers: &HeaderMap, ip: IpAddr) -> Option<Arc<User>> {
        if let Some(u) = i18n::cookie(headers, COOKIE).and_then(|c| self.identify(db, true, c, ip)) {
            return Some(u);
        }
        let a = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
        let key = a.get(..7).filter(|p| p.eq_ignore_ascii_case("bearer ")).and_then(|_| a.get(7..))?.trim();
        key.starts_with(KEY_PREFIX).then(|| self.identify(db, false, key, ip)).flatten()
    }

    /// Seconds left if one of the keys is locked, else 0.
    fn locked_for(&self, keys: &[String]) -> u64 {
        let t = now();
        let mut fails = lock(&self.fails);
        let mut left = 0u64;
        for k in keys {
            let recent: Vec<f64> = fails.get(k).map(|v| v.iter().copied().filter(|x| t - x < LOCK_WINDOW).collect()).unwrap_or_default();
            if recent.len() >= LOCK_FAILS {
                left = left.max((LOCK_WINDOW - (t - recent[recent.len() - LOCK_FAILS])) as u64 + 1);
            }
            if recent.is_empty() {
                fails.remove(k);
            } else {
                fails.insert(k.clone(), recent);
            }
        }
        left
    }

    fn fail_note(&self, keys: &[String]) {
        let t = now();
        let mut fails = lock(&self.fails);
        if fails.len() > 20000 {
            fails.clear();
        }
        for k in keys {
            fails.entry(k.clone()).or_default().push(t);
        }
    }

    fn fail_clear(&self, keys: &[String]) {
        let mut fails = lock(&self.fails);
        for k in keys {
            fails.remove(k);
        }
    }
}

// ---------------- responses ----------------

pub fn respond(status: StatusCode, kind: &'static str, body: String) -> Response<Body> {
    Response::builder().status(status).header(header::CONTENT_TYPE, kind).header("x-gw-by", "rust").body(Body::from(body)).expect("response")
}

pub fn json(status: StatusCode, v: &Value) -> Response<Body> {
    respond(status, "application/json", v.to_string())
}

/// An error in the language of the request, with the code that is the same in every language.
pub fn error(app: &App, headers: &HeaderMap, status: StatusCode, ok_field: bool, msg: &str) -> Response<Body> {
    let lang = app.i18n.request_lang(headers);
    let mut v = serde_json::Map::new();
    if ok_field {
        v.insert("ok".into(), json!(false));
    }
    v.insert("err".into(), json!(app.i18n.text(msg, &lang)));
    v.insert("err_code".into(), json!(i18n::code_of(msg)));
    json(status, &Value::Object(v))
}

pub fn redirect(to: &str) -> axum::http::response::Builder {
    Response::builder().status(StatusCode::FOUND).header(header::LOCATION, to).header("x-gw-by", "rust")
}

pub fn brand(db: &Db) -> String {
    db.setting("brand").and_then(|v| v.as_str().filter(|s| !s.is_empty()).map(str::to_string)).unwrap_or_else(|| "ServerPerimeter".into())
}

fn denied(app: &App, headers: &HeaderMap, path: &str, ip: IpAddr) -> Response<Body> {
    const MSG: &str = "Erişim reddedildi: IP adresiniz izin listesinde değil.";
    if is_api(path) {
        return error(app, headers, StatusCode::FORBIDDEN, true, MSG);
    }
    let lang = app.i18n.request_lang(headers);
    let t = |m: &'static str| app.i18n.text(m, &lang).to_string();
    let page = app.render(
        "denied.html",
        minijinja::context! {
            lang => lang, ip => ip.to_string(), message => t(MSG), ip_label => t("IP adresiniz"),
            hint => t("Erişmeniz gerekiyorsa bir yöneticiden bu adresi panelin izin listesine eklemesini isteyin."),
            ui => minijinja::context! { brand => brand(&app.db) },
        },
    );
    let mut r = respond(StatusCode::FORBIDDEN, "text/html; charset=utf-8", page);
    r.headers_mut().insert(header::CACHE_CONTROL, "no-store".parse().expect("static value"));
    r.headers_mut().insert("x-robots-tag", "noindex, nofollow".parse().expect("static value"));
    r
}

// ---------------- the gate ----------------

pub async fn gate(State(app): State<Arc<App>>, ConnectInfo(addr): ConnectInfo<SocketAddr>, mut req: Request, next: Next) -> Response<Body> {
    let ip = addr.ip().to_canonical();
    let path = req.uri().path().to_string();
    if !app.auth.ip_allowed(&app.db, ip) {
        eprintln!("serverperimeter: refused, not on the allow list: {ip} {path}");
        return denied(&app, req.headers(), &path, ip);
    }
    req.extensions_mut().insert(Peer(ip));
    if path == "/login" || path.starts_with("/static/") {
        return next.run(req).await;
    }
    match app.auth.authed(&app.db, req.headers(), ip) {
        Some(user) => {
            if is_api(&path) && role_denied(req.method(), &path, &user.role) {
                return error(&app, req.headers(), StatusCode::FORBIDDEN, true, "Bu işlem için yetkiniz yok.");
            }
            req.extensions_mut().insert(user);
            next.run(req).await
        }
        None if is_api(&path) => error(&app, req.headers(), StatusCode::UNAUTHORIZED, false, "Oturum gerekli."),
        None => redirect("/login").body(Body::empty()).expect("response"),
    }
}

// ---------------- sign-in ----------------

struct LoginText {
    title: &'static str,
    sub: &'static str,
    user: &'static str,
    pass: &'static str,
    code: &'static str,
    code_hint: &'static str,
    submit: &'static str,
    error: &'static str,
    error_code: &'static str,
    /// `{}` is the number of minutes
    locked: &'static str,
    no_users: &'static str,
}

const LOGIN_TEXT: [(&str, LoginText); 3] = [
    ("tr", LoginText {
        title: "Giriş", sub: "Kullanıcı adınız ve parolanızla girin.", user: "Kullanıcı adı", pass: "Parola", code: "Doğrulama kodu",
        code_hint: "Yalnız iki adımlı doğrulamayı açtıysanız", submit: "Giriş yap", error: "Kullanıcı adı ya da parola hatalı.",
        error_code: "Doğrulama kodu hatalı ya da eksik.", locked: "Çok fazla hatalı deneme. Yaklaşık {} dakika sonra yeniden deneyin.",
        no_users: "Henüz kullanıcı yok. Sunucuda şu komutla ilk yöneticiyi oluşturun:",
    }),
    ("en", LoginText {
        title: "Sign in", sub: "Sign in with your user name and password.", user: "User name", pass: "Password", code: "Verification code",
        code_hint: "Only if you turned on two-step verification", submit: "Sign in", error: "The user name or password is wrong.",
        error_code: "The verification code is wrong or missing.", locked: "Too many failed attempts. Try again in about {} minutes.",
        no_users: "There are no users yet. Create the first admin on the server with:",
    }),
    ("de", LoginText {
        title: "Anmelden", sub: "Melden Sie sich mit Benutzername und Passwort an.", user: "Benutzername", pass: "Passwort", code: "Bestätigungscode",
        code_hint: "Nur wenn Sie die Zwei-Schritt-Bestätigung aktiviert haben", submit: "Anmelden", error: "Benutzername oder Passwort ist falsch.",
        error_code: "Der Bestätigungscode ist falsch oder fehlt.", locked: "Zu viele Fehlversuche. Versuchen Sie es in etwa {} Minuten erneut.",
        no_users: "Es gibt noch keine Benutzer. Legen Sie den ersten Administrator auf dem Server an mit:",
    }),
];

fn login_text(headers: &HeaderMap) -> (&'static str, &'static LoginText) {
    let want: String = i18n::cookie(headers, "hpm_lang").map(|c| c.chars().take(2).collect()).unwrap_or_default();
    let lang = if want.is_empty() { i18n::accepted(headers, &["tr", "en", "de"]).unwrap_or("en") } else { want.as_str() };
    // an unknown language reads English
    LOGIN_TEXT.iter().find(|(l, _)| *l == lang).map_or(("en", &LOGIN_TEXT[1].1), |(l, t)| (*l, t))
}

fn login_page(app: &App, headers: &HeaderMap, status: StatusCode, name: &str, error: Option<String>) -> Response<Body> {
    let (lang, tx) = login_text(headers);
    let c = app.db.conn();
    let totp = c.query_row("SELECT 1 FROM users WHERE totp_secret IS NOT NULL AND disabled = 0 LIMIT 1", [], |_| Ok(())).optional().ok().flatten().is_some();
    let users = c.query_row("SELECT COUNT(*) FROM users WHERE disabled = 0", [], |r| r.get::<_, i64>(0)).unwrap_or(0) > 0;
    drop(c);
    let page = app.render(
        "login.html",
        minijinja::context! {
            tx => minijinja::context! {
                lang => lang, title => tx.title, sub => tx.sub, user => tx.user, pass => tx.pass, code => tx.code,
                code_hint => tx.code_hint, submit => tx.submit, no_users => tx.no_users,
            },
            ui => minijinja::context! { brand => brand(&app.db) },
            totp => totp, users => users, error => error, name => name,
        },
    );
    respond(status, "text/html; charset=utf-8", page)
}

pub async fn login_form(State(app): State<Arc<App>>, headers: HeaderMap) -> Response<Body> {
    login_page(&app, &headers, StatusCode::OK, "", None)
}

#[derive(serde::Deserialize)]
pub struct LoginForm {
    #[serde(default)]
    user: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    code: String,
}

enum Refused {
    Bad,
    Code,
}

/// The stored row is read first; the slow comparison runs off the async threads.
async fn check_user(app: &Arc<App>, name: &str, password: String, code: &str) -> Result<i64, Refused> {
    let row = app
        .db
        .conn()
        .query_row("SELECT id, pw_hash, totp_secret FROM users WHERE name = ?1 AND disabled = 0", [name], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?))
        })
        .optional()
        .ok()
        .flatten();
    let stored = row.as_ref().map_or_else(|| DUMMY_HASH.to_string(), |r| r.1.clone());
    let ok = tokio::task::spawn_blocking(move || password_ok(&stored, &password)).await.unwrap_or(false);
    let Some((id, _, totp)) = row.filter(|_| ok) else { return Err(Refused::Bad) };
    if let Some(secret) = totp.filter(|s| !s.is_empty()) {
        if !totp_ok(&secret, code, now()) {
            return Err(Refused::Code);
        }
    }
    let _ = app.db.conn().execute("UPDATE users SET last_login = ?1 WHERE id = ?2", (now(), id));
    Ok(id)
}

pub async fn login(State(app): State<Arc<App>>, axum::Extension(Peer(ip)): axum::Extension<Peer>, headers: HeaderMap, Form(f): Form<LoginForm>) -> Response<Body> {
    let (_, tx) = login_text(&headers);
    let name = f.user.trim().to_string();
    let mut keys = vec![format!("u:{}", name.to_lowercase())];
    if !ip.is_loopback() {
        keys.push(format!("ip:{ip}"));
    }
    let left = app.auth.locked_for(&keys);
    if left > 0 {
        eprintln!("serverperimeter: sign-in attempt while locked: {ip} ({name})");
        let minutes = ((left as f64 / 60.0).round() as u64).max(1);
        return login_page(&app, &headers, StatusCode::TOO_MANY_REQUESTS, &name, Some(tx.locked.replace("{}", &minutes.to_string())));
    }
    let uid = match check_user(&app, &name, f.password, &f.code).await {
        Ok(uid) => uid,
        Err(why) => {
            app.auth.fail_note(&keys);
            eprintln!("serverperimeter: failed sign-in: {ip} ({name})");
            let (why, msg) = match why {
                Refused::Bad => ("bad", tx.error),
                Refused::Code => ("code", tx.error_code),
            };
            let actor: String = name.chars().take(40).collect();
            app.db.audit(if actor.is_empty() { "?" } else { &actor }, "auth.fail", &json!({"why": why, "ip": ip.to_string()}));
            tokio::time::sleep(Duration::from_secs(1)).await;
            return login_page(&app, &headers, StatusCode::UNAUTHORIZED, &name, Some(msg.to_string()));
        }
    };
    app.auth.fail_clear(&keys);
    app.db.audit(&name, "auth.login", &json!({"ip": ip.to_string()}));
    let tok = token();
    let t = now();
    let ua: String = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("").chars().take(200).collect();
    let stored = app.db.conn().execute(
        "INSERT INTO sessions(id, uid, created, seen, exp, ip, ua) VALUES (?1, ?2, ?3, ?3, ?4, ?5, ?6)",
        (h(&tok), uid, t, t + SESSION_TTL as f64, ip.to_string(), ua),
    );
    if let Err(e) = stored {
        eprintln!("serverperimeter: session not stored: {e}");
        return respond(StatusCode::INTERNAL_SERVER_ERROR, "text/plain; charset=utf-8", "session not stored\n".into());
    }
    let role: String = app.db.conn().query_row("SELECT role FROM users WHERE id = ?1", [uid], |r| r.get(0)).unwrap_or_default();
    let to = if role == "admin" && crate::setup::needed(&app) { "/setup" } else { "/" };
    let secure = if crate::cert::off(&app.cfg) { "" } else { "Secure; " };
    redirect(to)
        .header(header::SET_COOKIE, format!("{COOKIE}={tok}; Max-Age={SESSION_TTL}; Path=/; {secure}HttpOnly; SameSite=Strict"))
        .body(Body::empty())
        .expect("response")
}

pub async fn logout(State(app): State<Arc<App>>, axum::Extension(Peer(ip)): axum::Extension<Peer>, axum::Extension(user): axum::Extension<Arc<User>>, headers: HeaderMap) -> Response<Body> {
    if let Some(tok) = i18n::cookie(&headers, COOKIE) {
        let hid = h(tok);
        let ended = app.db.conn().execute("DELETE FROM sessions WHERE id = ?1", [&hid]).unwrap_or(0);
        if ended > 0 {
            app.db.audit(&user.name, "auth.logout", &json!({"ip": ip.to_string()}));
        }
    }
    redirect("/login")
        .header(header::SET_COOKIE, format!("{COOKIE}=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Path=/"))
        .body(Body::empty())
        .expect("response")
}

pub fn me(user: &User) -> Response<Body> {
    json(
        StatusCode::OK,
        &json!({
            "name": user.name, "role": user.role, "key": user.key, "totp": user.totp,
            "hosts": user.hosts.as_ref().filter(|h| !h.is_empty()), "roles": ROLES,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hashes_of_earlier_versions() {
        assert!(!password_ok("plain$x$00", "x") && !password_ok("scrypt:3:8:1$s$00", "x") && !password_ok("", ""));
        // RFC 7914 §12, second vector: N=1024 r=8 p=16, "password" / "NaCl"
        let rfc = "scrypt:1024:8:16$NaCl$fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640";
        assert!(password_ok(rfc, "password") && !password_ok(rfc, "Password"));
        // RFC 7914 §11: PBKDF2-HMAC-SHA256, "passwd" / "salt", 1 round, 64 bytes
        let pb = "pbkdf2:sha256:1$salt$55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783";
        assert!(password_ok(pb, "passwd") && !password_ok(pb, "passwd "));
        // werkzeug 3.1.9: generate_password_hash(pw) and generate_password_hash(pw, "pbkdf2:sha256:1000")
        let sc = "scrypt:32768:8:1$ACDqc4gHU6SRrOrx$2d18c1b825501bff3542fddb227c9523b46a7095fe39a220af260849ea7f4610c0085e6c878488bde937712a87f7a64b293f4cb5575174899b9fbc2574d38be6";
        let pb = "pbkdf2:sha256:1000$sqaIsBdpQ3xRlEWa$e4d97ef48355a529ba9b4aa0cad64a4d3f489e0985148a50dd068d3fcf182454";
        for stored in [sc, pb] {
            assert!(password_ok(stored, "Şifre-örnek 12") && !password_ok(stored, "Şifre-örnek 13"));
        }
        let new = password_hash("Şifre-örnek 12");
        assert!(password_ok(&new, "Şifre-örnek 12") && !password_ok(&new, ""));
        assert_eq!((new.len(), new.rsplit_once('$').map(|p| p.0.len())), (sc.len(), sc.rsplit_once('$').map(|p| p.0.len())), "the same form");
    }

    #[test]
    fn one_time_codes() {
        // RFC 6238 appendix B, SHA-1, secret "12345678901234567890"; the vectors are 8 digits, the panel uses the last 6
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert!(totp_ok(secret, "287082", 59.0));
        assert!(totp_ok(secret, "081804", 1111111109.0));
        assert!(totp_ok(secret, "081 804", 1111111109.0 + 30.0), "one step late still passes");
        assert!(!totp_ok(secret, "081804", 1111111109.0 + 90.0));
        assert!(!totp_ok(secret, "", 59.0) && !totp_ok("", "287082", 59.0) && !totp_ok(secret, "28708a", 59.0));
        assert!(totp_ok("gezdgnbvgy3tqojqgezdgnbvgy3tqojq", "287082", 59.0), "lower case secret");
        // pyotp 2.12: TOTP(secret).at(…)
        let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
        assert!(totp_ok(secret, "406058", 1_700_000_000.0) && totp_ok(secret, "503347", 59.0));
    }

    #[test]
    fn what_each_role_may_write() {
        let post = Method::POST;
        assert!(!role_denied(&Method::GET, "/api/users", "viewer"));
        assert!(role_denied(&post, "/api/rules", "viewer"));
        assert!(!role_denied(&post, "/api/rules/simulate", "viewer") && !role_denied(&post, "/api/x/check/7", "viewer"));
        assert!(role_denied(&post, "/api/x/checker", "viewer"), "a longer word is not the read-only endpoint");
        assert!(!role_denied(&post, "/api/me/password", "viewer") && !role_denied(&post, "/mcp", "viewer"));
        assert!(!role_denied(&post, "/api/rules", "operator"));
        assert!(role_denied(&post, "/api/users", "operator") && role_denied(&post, "/api/gb/settings", "operator"));
        assert!(!role_denied(&post, "/api/gb/query", "operator") && !role_denied(&post, "/api/order/explain", "operator"));
        assert!(!role_denied(&post, "/api/users", "admin"));
    }

    #[test]
    fn stored_site_restrictions() {
        assert_eq!(hosts_load(None), None);
        assert_eq!(hosts_load(Some(String::new())), None);
        assert_eq!(hosts_load(Some("[\"a.com\",\"b.com\"]".into())).map(|s| s.len()), Some(2));
        assert_eq!(hosts_load(Some("{broken".into())), Some(BTreeSet::new()));
        assert_eq!(hosts_load(Some("[]".into())), Some(BTreeSet::new()));
    }
}
