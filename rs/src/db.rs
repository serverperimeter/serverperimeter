//! The panel database (SQLite).

use rusqlite::{Connection, OptionalExtension};
use serde_json::Value;
use crate::lock::{Mutex, MutexGuard};

pub struct Db(Mutex<Connection>);

pub fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}

impl Db {
    pub fn open(path: &str) -> Result<Db, String> {
        let c = Connection::open(path).map_err(|e| format!("{path}: {e}"))?;
        c.busy_timeout(std::time::Duration::from_secs(30)).map_err(|e| e.to_string())?;
        c.pragma_update(None, "journal_mode", "WAL").map_err(|e| format!("{path}: {e}"))?;
        c.pragma_update(None, "synchronous", "NORMAL").map_err(|e| e.to_string())?;
        #[cfg(debug_assertions)]
        return Ok(Db(Mutex::last(c)));
        #[cfg(not(debug_assertions))]
        Ok(Db(Mutex::new(c)))
    }

    /// Queries are short; a panic while holding the lock leaves the connection usable. Always the last lock: nothing
    /// else is locked while it is held (`crate::lock` checks it).
    #[track_caller]
    pub fn conn(&self) -> MutexGuard<'_, Connection> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A stored setting; `None` when it is missing or not JSON.
    pub fn setting(&self, key: &str) -> Option<Value> {
        let raw: Option<String> = self.conn().query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| r.get(0)).optional().ok()?;
        serde_json::from_str(&raw?).ok()
    }

    pub fn set_setting(&self, key: &str, value: &Value) -> rusqlite::Result<()> {
        self.conn()
            .execute(
                "INSERT INTO settings(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value.to_string()),
            )
            .map(|_| ())
    }

    /// The shared audit log. `actor` is the user name, `api:<name>` for a key.
    pub fn audit(&self, actor: &str, action: &str, payload: &Value) {
        let r = self.conn().execute(
            "INSERT INTO enf_audit(ts, actor, action, payload, undo) VALUES (?1, ?2, ?3, ?4, NULL)",
            (now(), actor, action, payload.to_string()),
        );
        if let Err(e) = r {
            eprintln!("serverperimeter: audit record not written ({action}): {e}");
        }
    }
}

/// A connection of its own, for reading only: a search through what was kept reads a lot, and would hold up everyone
/// else's.
pub fn reader(app: &crate::App) -> Result<Connection, String> {
    let c = Connection::open_with_flags(app.cfg.get("db_path"), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(|e| e.to_string())?;
    c.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
    Ok(c)
}
