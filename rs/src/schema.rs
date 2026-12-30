//! The panel database at the start: the tables everything else builds on, and the version of its layout.
//!
//! Each module still makes its own tables when it starts. `STEPS` is for work that changes the shape or the data of a
//! table that exists already. A step is added at the end and never changed once it was released; it can run again, and
//! it passes when its table is not there yet (a new installation makes its tables later). Each runs in one transaction.
//!
//! Before the first step the small tables of the configuration are copied to `<data_dir>/backups`. The statistics and
//! logs can be gigabytes and are not: a step that changes a large table has to keep its own copy.

use crate::db::Db;
use rusqlite::{Connection, OptionalExtension};
use serde_json::Value;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const KEY: &str = "schema_version";
const KEEP: usize = 10;

const BASE: &str = "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS minute_stats ( minute INTEGER, host TEXT, total INTEGER DEFAULT 0, s4 INTEGER DEFAULT 0,
    s403 INTEGER DEFAULT 0, s5 INTEGER DEFAULT 0, chal INTEGER DEFAULT 0, ms_sum INTEGER DEFAULT 0, PRIMARY KEY(minute, host));
CREATE TABLE IF NOT EXISTS enf_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    host TEXT,
    action TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    duration TEXT NOT NULL,
    created REAL NOT NULL,
    expires REAL,
    idle_days INTEGER,
    last_hit REAL,
    created_by TEXT NOT NULL,
    push_cf INTEGER NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 1,
    removed REAL,
    removed_by TEXT
);
CREATE INDEX IF NOT EXISTS enf_rules_active ON enf_rules(active);
CREATE TABLE IF NOT EXISTS enf_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    payload TEXT NOT NULL,
    undo TEXT,
    undone INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS enf_audit_ts ON enf_audit(ts);";

/// Table → the rows that are copied before a step runs.
const CONFIG_TABLES: [(&str, &str); 10] = [
    ("settings", "1"), ("users", "1"), ("api_keys", "1"), ("enf_rules", "active = 1"), ("ip_note", "1"), ("ip_watch", "1"), ("ip_fp", "1"), ("ip_case", "1"),
    ("ip_case_ip", "1"), ("ip_case_ev", "1"),
];

struct Step {
    num: i64,
    name: &'static str,
    run: fn(&Connection) -> rusqlite::Result<()>,
}

/// Numbered from 1 without gaps.
const STEPS: &[Step] = &[Step { num: 1, name: "baseline 1.0.0", run: |_| Ok(()) }];

struct Done {
    from: i64,
    to: i64,
    applied: Vec<&'static str>,
    backup: Option<PathBuf>,
}

/// Opens the database, or makes it, and brings it to the layout this version works with.
pub fn open(path: &str, data_dir: &str) -> Result<Db, String> {
    prepare(path, data_dir).map(|(db, _)| db)
}

fn prepare(path: &str, data_dir: &str) -> Result<(Db, Done), String> {
    // It holds secrets (one-time codes, session and API keys): for root alone from the first byte on. SQLite gives
    // the files beside it (-wal, -shm) the same mode.
    std::fs::OpenOptions::new().append(true).create(true).mode(0o600).open(path).map_err(|e| format!("{path}: {e}"))?;
    let db = Db::open(path)?;
    let done = {
        let c = db.conn();
        c.execute_batch(BASE).map_err(|e| format!("{path}: {e}"))?;
        up(&c, &Path::new(data_dir).join("backups"), STEPS)?
    };
    for suffix in ["", "-wal", "-shm"] {
        // one that is not there needs no mode
        let _ = std::fs::set_permissions(format!("{path}{suffix}"), std::fs::Permissions::from_mode(0o600));
    }
    if !done.applied.is_empty() {
        eprintln!("serverperimeter: database layout {} -> {} ({})", done.from, done.to, done.applied.join(", "));
    }
    Ok((db, done))
}

fn has_table(c: &Connection, name: &str) -> rusqlite::Result<bool> {
    c.query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", [name], |_| Ok(())).optional().map(|r| r.is_some())
}

/// The recorded version; 0 when none was ever recorded.
fn version(c: &Connection) -> Result<i64, String> {
    let read = || -> rusqlite::Result<Option<String>> {
        if !has_table(c, "settings")? {
            return Ok(None);
        }
        c.query_row("SELECT value FROM settings WHERE key = ?1", [KEY], |r| r.get(0)).optional()
    };
    match read().map_err(|e| e.to_string())? {
        None => Ok(0),
        Some(v) => serde_json::from_str::<Value>(&v).ok().as_ref().and_then(crate::enforce::whole).ok_or_else(|| format!("{KEY}: {v}")),
    }
}

fn pending<'a>(have: i64, steps: &'a [Step]) -> Result<&'a [Step], String> {
    let latest = steps.last().map_or(0, |s| s.num);
    if have > latest {
        return Err(format!("Veritabanı daha yeni bir sürüme ait (şema {have}, bu sürüm {latest}). Ürünü yükseltin."));
    }
    Ok(&steps[steps.partition_point(|s| s.num <= have)..])
}

/// Copies the tables of the configuration, as they are at one moment, into a new SQLite file.
fn backup(c: &Connection, dir: &Path, have: i64) -> Result<PathBuf, String> {
    let io = |e: std::io::Error| format!("{}: {e}", dir.display());
    if !dir.is_dir() {
        std::fs::create_dir_all(dir).map_err(io)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(io)?;
    }
    let path = dir.join(format!("pre-migrate-v{have}-{}.db", jiff::Zoned::now().strftime("%Y%m%d-%H%M%S")));
    // password hashes and secrets are in it
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).map_err(io)?;
    let sql = |e: rusqlite::Error| format!("{}: {e}", path.display());
    c.execute("ATTACH DATABASE ?1 AS bak", [path.to_string_lossy()]).map_err(sql)?;
    let copied = (|| {
        let tx = c.unchecked_transaction()?;
        for (table, rows) in CONFIG_TABLES {
            if has_table(&tx, table)? {
                tx.execute_batch(&format!(r#"CREATE TABLE bak."{table}" AS SELECT * FROM main."{table}" WHERE {rows}"#))?;
            }
        }
        tx.commit()
    })();
    let detached = c.execute_batch("DETACH DATABASE bak");
    copied.and(detached).map_err(sql)?;
    let mut old: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(dir)
        .map_err(io)?
        .flatten()
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with("pre-migrate-") && n.ends_with(".db")))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    old.sort();
    for (_, p) in &old[..old.len().saturating_sub(KEEP)] {
        std::fs::remove_file(p).map_err(io)?;
    }
    Ok(path)
}

/// Runs the steps that are due. A step that fails is undone and ends it; the ones before it stay.
fn up(c: &Connection, dir: &Path, steps: &[Step]) -> Result<Done, String> {
    let from = version(c)?;
    let todo = pending(from, steps)?;
    let mut done = Done { from, to: from, applied: Vec::new(), backup: None };
    if todo.is_empty() {
        return Ok(done);
    }
    // a new database has nothing to copy
    if c.query_row("SELECT 1 FROM settings LIMIT 1", [], |_| Ok(())).optional().map_err(|e| e.to_string())?.is_some() {
        done.backup = Some(backup(c, dir, from)?);
    }
    for s in todo {
        let run = || {
            let tx = rusqlite::Transaction::new_unchecked(c, rusqlite::TransactionBehavior::Immediate)?;
            (s.run)(&tx)?;
            tx.execute("INSERT INTO settings(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value", (KEY, s.num.to_string()))?;
            tx.commit()
        };
        run().map_err(|e| format!("Göç adımı {} ({}) başarısız: {e}", s.num, s.name))?;
        done.to = s.num;
        done.applied.push(s.name);
    }
    Ok(done)
}

/// `serverperimeter migrate status|up`: the version and the steps that are due (only reads), or carries them out.
pub fn command(args: &[String], path: &str, data_dir: &str) -> i32 {
    let result = match args {
        [a] if a == "status" => status(path),
        [a] if a == "up" => prepare(path, data_dir).map(|(_, d)| {
            let copy = d.backup.map_or(String::new(), |b| format!(", copy of the settings tables: {}", b.display()));
            println!("schema {} -> {}{copy}", d.from, d.to);
        }),
        _ => {
            eprintln!("serverperimeter migrate status|up");
            return 2;
        }
    };
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("migrate: {e}");
            1
        }
    }
}

fn status(path: &str) -> Result<(), String> {
    if !Path::new(path).exists() {
        println!("no database yet: {path}");
        return Ok(());
    }
    let c = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(|e| e.to_string())?;
    c.busy_timeout(std::time::Duration::from_secs(30)).map_err(|e| e.to_string())?;
    let have = version(&c)?;
    let todo = pending(have, STEPS)?;
    println!("product {}, database {path}, schema {have} of {}", env!("CARGO_PKG_VERSION"), STEPS.last().map_or(0, |s| s.num));
    for s in todo {
        println!("pending {}: {}", s.num, s.name);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_steps() {
        let dir = std::env::temp_dir().join(format!("gw-schema-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hpm.db").to_string_lossy().into_owned();
        let (db, d) = prepare(&path, dir.to_str().unwrap()).unwrap();
        assert_eq!((d.from, d.to, d.backup), (0, 1, None), "a new database: nothing to copy");
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let c = db.conn();
        assert!(up(&c, &dir, STEPS).unwrap().applied.is_empty());
        let later = [
            Step { num: 1, name: "a", run: |_| Ok(()) },
            Step { num: 2, name: "b", run: |c| c.execute_batch("CREATE TABLE extra (x)") },
            Step { num: 3, name: "c", run: |c| c.execute_batch("CREATE TABLE half (x); SELECT nothing FROM nowhere") },
        ];
        assert!(up(&c, &dir.join("backups"), &later).is_err());
        assert_eq!((version(&c).unwrap(), has_table(&c, "extra").unwrap(), has_table(&c, "half").unwrap()), (2, true, false));
        let copy = std::fs::read_dir(dir.join("backups")).unwrap().next().unwrap().unwrap().path();
        let old = Connection::open(copy).unwrap();
        assert_eq!(old.query_row("SELECT value FROM settings WHERE key = ?1", [KEY], |r| r.get::<_, String>(0)).unwrap(), "1");
        assert!(up(&c, &dir, STEPS).is_err(), "made by a newer version");
        drop(c);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
