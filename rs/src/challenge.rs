//! Verification of visitors that a rule asks to prove they run a real browser.
//!
//! HAProxy sends `/__hpm/*` here, with the visitor's address in X-Forwarded-For.
//!   GET  /__hpm/nonce  → {n, d}: a nonce bound to the address, signed, valid for five minutes; `d` is the difficulty
//!   POST /__hpm/verify → {n, c}: when sha256(n + ":" + c) starts with at least `d` zero bits the nonce is spent, a
//!        random token is made, `token expiry` goes into chal_ok.map (file and running HAProxy) and the visitor gets
//!        the token as a cookie.
//! Tokens past their time are removed from the table and the map once a minute.

use crate::db::Db;
use crate::haproxy::Maps;
use hmac::{Hmac, Mac};
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use crate::lock::Mutex;
use std::sync::LazyLock;
use subtle::ConstantTimeEq;

const NONCE_TTL: f64 = 300.0;
pub const COOKIE: &str = "hpm_c";
static NONCE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([0-9]{10})\.([0-9]{1,2})\.([0-9a-f]{16})\.([0-9a-f]{32})$").expect("pattern"));

/// Serialises changes of the token table and its map.
static TOKENS: Mutex<()> = Mutex::new(());

pub fn ensure(db: &Db) -> rusqlite::Result<()> {
    db.conn().execute_batch(
        "CREATE TABLE IF NOT EXISTS chal_tokens (token TEXT PRIMARY KEY, ip TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL);
         CREATE TABLE IF NOT EXISTS chal_used (nonce TEXT PRIMARY KEY, expires REAL NOT NULL);",
    )
}

/// (hours a solved verification lasts, difficulty in bits)
pub fn settings(db: &Db) -> (i64, i64) {
    let v = db.setting("challenge");
    let get = |k: &str, d: i64| v.as_ref().and_then(|v| v.get(k)).and_then(crate::enforce::whole).unwrap_or(d);
    (get("ttl_hours", 24), get("difficulty", 16))
}

pub fn settings_json(db: &Db) -> Value {
    let (ttl, d) = settings(db);
    json!({"ttl_hours": ttl, "difficulty": d})
}

/// What a change request asks for; `Err` when a value is out of range.
pub fn wanted(db: &Db, j: &Value) -> Result<Value, ()> {
    let (mut ttl, mut d) = settings(db);
    if let Some(v) = j.get("ttl_hours") {
        ttl = crate::enforce::whole(v).filter(|n| (1..=720).contains(n)).ok_or(())?;
    }
    if let Some(v) = j.get("difficulty") {
        d = crate::enforce::whole(v).filter(|n| (8..=26).contains(n)).ok_or(())?;
    }
    Ok(json!({"ttl_hours": ttl, "difficulty": d}))
}

fn random_hex(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    getrandom::getrandom(&mut b).expect("the system's random source");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The signing secret, made on first use and kept in the settings.
fn secret(db: &Db) -> Vec<u8> {
    if let Some(s) = db.setting("challenge_secret").and_then(|v| v.as_str().filter(|s| !s.is_empty()).map(str::to_string)) {
        return s.into_bytes();
    }
    let s = random_hex(32);
    let _ = db.set_setting("challenge_secret", &json!(s));
    s.into_bytes()
}

fn sign(db: &Db, body: &str, ip: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(&secret(db)).expect("any key length");
    mac.update(format!("{body}|{ip}").as_bytes());
    mac.finalize().into_bytes().iter().take(16).map(|b| format!("{b:02x}")).collect()
}

pub fn issue_nonce(db: &Db, ip: &str, now: f64) -> (String, i64) {
    let d = settings(db).1;
    let body = format!("{}.{d}.{}", now as i64, random_hex(8));
    (format!("{body}.{}", sign(db, &body, ip)), d)
}

fn zero_bits(h: &[u8]) -> u32 {
    let mut n = 0;
    for b in h {
        if *b != 0 {
            return n + b.leading_zeros();
        }
        n += 8;
    }
    n
}

/// Checks a solution and spends the nonce; the reason when it is refused.
pub fn check(db: &Db, ip: &str, n: &str, c: &str, now: f64) -> Result<(), &'static str> {
    let Some(m) = NONCE.captures(n) else { return Err("geçersiz doğrulama isteği") };
    let (ts, d): (f64, u32) = (m[1].parse().unwrap_or(0.0), m[2].parse().unwrap_or(99));
    let body = n.rsplit_once('.').map_or("", |x| x.0);
    if !bool::from(m[4].as_bytes().ct_eq(sign(db, body, ip).as_bytes())) {
        return Err("doğrulama bu bağlantıya ait değil");
    }
    let age = now - ts;
    if !(-60.0..=NONCE_TTL).contains(&age) {
        return Err("doğrulamanın süresi doldu");
    }
    if c.is_empty() || c.len() > 15 || !c.bytes().all(|b| b.is_ascii_digit()) {
        return Err("geçersiz çözüm");
    }
    if zero_bits(&Sha256::digest(format!("{n}:{c}").as_bytes())) < d {
        return Err("çözüm hatalı");
    }
    match db.conn().execute("INSERT INTO chal_used(nonce, expires) VALUES (?1, ?2)", (n, ts + NONCE_TTL + 60.0)) {
        Ok(_) => Ok(()),
        Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::ConstraintViolation => Err("bu doğrulama zaten kullanıldı"),
        Err(e) => {
            eprintln!("serverperimeter: spent nonce not recorded: {e}");
            Err("geçersiz doğrulama isteği")
        }
    }
}

/// The tokens still valid, oldest first, as map lines.
fn tokens(db: &Db, now: f64) -> Vec<(String, String)> {
    let c = db.conn();
    let rows = c.prepare_cached("SELECT token, expires FROM chal_tokens WHERE expires > ?1 ORDER BY created").and_then(|mut s| s.query_map([now], |r| Ok((r.get::<_, String>(0)?, (r.get::<_, f64>(1)? as i64).to_string())))?.collect::<rusqlite::Result<Vec<_>>>());
    rows.unwrap_or_default()
}

/// A new token for a visitor who solved the verification → (token, seconds it lasts).
pub fn issue_token(db: &Db, maps: &Maps, ip: &str, now: f64) -> rusqlite::Result<(String, i64)> {
    let ttl = settings(db).0 * 3600;
    let mut raw = [0u8; 24];
    getrandom::getrandom(&mut raw).expect("the system's random source");
    let token = data_encoding::BASE64URL_NOPAD.encode(&raw);
    let _one = TOKENS.lock().unwrap_or_else(|e| e.into_inner());
    db.conn().execute("INSERT INTO chal_tokens(token, ip, created, expires) VALUES (?1, ?2, ?3, ?4)", (&token, ip, now, (now + ttl as f64).trunc()))?;
    if !maps.sync("chal_ok", &tokens(db, now)) {
        eprintln!("serverperimeter: chal_ok.map: the running copy was not updated");
    }
    Ok((token, ttl))
}

/// Drops tokens past their time and the record of spent nonces; the number of tokens dropped.
pub fn cleanup(db: &Db, maps: &Maps, now: f64) -> usize {
    let _one = TOKENS.lock().unwrap_or_else(|e| e.into_inner());
    let gone = {
        let c = db.conn();
        let _ = c.execute("DELETE FROM chal_used WHERE expires <= ?1", [now]);
        c.execute("DELETE FROM chal_tokens WHERE expires <= ?1", [now]).unwrap_or(0)
    };
    if gone > 0 {
        maps.sync("chal_ok", &tokens(db, now));
    }
    gone
}

pub fn reconcile(db: &Db, maps: &Maps) -> bool {
    let _one = TOKENS.lock().unwrap_or_else(|e| e.into_inner());
    maps.sync("chal_ok", &tokens(db, crate::db::now()))
}

/// Whether the token is one this server gave out and still honours (for checks).
#[cfg(test)]
fn known(db: &Db, token: &str) -> bool {
    db.conn().query_row("SELECT 1 FROM chal_tokens WHERE token = ?1", [token], |_| Ok(())).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bench(tag: &str) -> (Db, Maps, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("gw-chal-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(dir.join("t.db").to_str().unwrap()).unwrap();
        db.conn().execute_batch("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)").unwrap();
        ensure(&db).unwrap();
        db.set_setting("challenge", &json!({"difficulty": 8, "ttl_hours": 2})).unwrap();
        (db, Maps::new(dir.clone(), dir.join("no.sock")), dir)
    }

    fn solve(n: &str, d: u32) -> String {
        (0u64..).map(|c| c.to_string()).find(|c| zero_bits(&Sha256::digest(format!("{n}:{c}").as_bytes())) >= d).unwrap()
    }

    #[test]
    fn a_solution_is_bound_to_the_address_and_spent_once() {
        let (db, maps, dir) = bench("check");
        let now = 1_800_000_000.0;
        let (n, d) = issue_nonce(&db, "198.51.100.7", now);
        assert_eq!((d, NONCE.is_match(&n)), (8, true));
        let c = solve(&n, 8);
        assert_eq!(check(&db, "198.51.100.8", &n, &c, now + 1.0), Err("doğrulama bu bağlantıya ait değil"));
        assert_eq!(check(&db, "198.51.100.7", &n, &c, now + 301.0), Err("doğrulamanın süresi doldu"));
        assert_eq!(check(&db, "198.51.100.7", &n, "12x", now + 1.0), Err("geçersiz çözüm"));
        assert_eq!(check(&db, "198.51.100.7", "nonsense", &c, now + 1.0), Err("geçersiz doğrulama isteği"));
        let wrong = (0u64..).map(|c| c.to_string()).find(|c| zero_bits(&Sha256::digest(format!("{n}:{c}").as_bytes())) < 8).unwrap();
        assert_eq!(check(&db, "198.51.100.7", &n, &wrong, now + 1.0), Err("çözüm hatalı"));
        let forged = format!("{}.{}", n.rsplit_once('.').unwrap().0.replacen(".8.", ".1.", 1), n.rsplit_once('.').unwrap().1);
        assert_eq!(check(&db, "198.51.100.7", &forged, "0", now + 1.0), Err("doğrulama bu bağlantıya ait değil"), "an easier difficulty cannot be written in");
        assert_eq!(check(&db, "198.51.100.7", &n, &c, now + 1.0), Ok(()));
        assert_eq!(check(&db, "198.51.100.7", &n, &c, now + 2.0), Err("bu doğrulama zaten kullanıldı"));

        let (token, ttl) = issue_token(&db, &maps, "198.51.100.7", now).unwrap();
        assert_eq!((ttl, token.len(), known(&db, &token)), (7200, 32, true));
        assert_eq!(std::fs::read_to_string(dir.join("chal_ok.map")).unwrap(), format!("{token} {}\n", 1_800_007_200i64));
        assert_eq!(cleanup(&db, &maps, now + 7000.0), 0);
        assert_eq!(cleanup(&db, &maps, now + 7201.0), 1);
        assert_eq!(std::fs::read_to_string(dir.join("chal_ok.map")).unwrap(), "");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn settings_and_their_limits() {
        let (db, _maps, dir) = bench("set");
        assert_eq!(settings(&db), (2, 8));
        assert_eq!(wanted(&db, &json!({"difficulty": "20"})), Ok(json!({"ttl_hours": 2, "difficulty": 20})));
        assert_eq!(wanted(&db, &json!({"ttl_hours": 721})), Err(()));
        assert_eq!(wanted(&db, &json!({"difficulty": 7})), Err(()));
        assert_eq!(wanted(&db, &json!({"difficulty": "x"})), Err(()));
        assert_eq!((zero_bits(&[0, 0, 0x1f]), zero_bits(&[0x80]), zero_bits(&[0, 0])), (19, 0, 16));
        let _ = std::fs::remove_dir_all(dir);
    }
}
