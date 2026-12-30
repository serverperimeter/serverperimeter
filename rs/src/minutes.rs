//! Writes the finished minutes of the request counters to `minute_stats` (one row for each minute and site, kept for
//! eight days) and keeps the database's write-ahead file short.
//!
//! No minute is counted twice: at the start the collector is told the last minute in the table and counts only later
//! ones from the hour of log it reads back. For the same reason the running minute is not written when the program
//! ends: half a minute in the table would keep the rest of it out after the start. The log still has it.

use crate::collector::MinuteCounts;
use crate::db::{now, Db};
use crate::App;
use std::sync::Arc;
use std::time::Duration;

const KEEP: i64 = 8 * 86400;
const HOUR: f64 = 3600.0;

const UPSERT: &str = "INSERT INTO minute_stats(minute, host, total, s4, s403, s5, chal, ms_sum) VALUES(?,?,?,?,?,?,?,?)
    ON CONFLICT(minute, host) DO UPDATE SET total=total+excluded.total, s4=s4+excluded.s4,
    s403=s403+excluded.s403, s5=s5+excluded.s5, chal=chal+excluded.chal, ms_sum=ms_sum+excluded.ms_sum";

fn write(db: &Db, rows: &[((i64, String), MinuteCounts)]) -> rusqlite::Result<()> {
    let mut c = db.conn();
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    {
        let mut q = tx.prepare_cached(UPSERT)?;
        for ((minute, host), [total, s4, s403, s5, chal, ms]) in rows {
            q.execute(rusqlite::params![minute, host, total, s4, s403, s5, chal, ms])?;
        }
    }
    tx.commit()
}

/// Late requests of a minute already written are added to its row.
fn flush(app: &App, db: &Db) -> rusqlite::Result<()> {
    let rows = app.log.take_minutes(false);
    if rows.is_empty() {
        return Ok(());
    }
    let done = write(db, &rows);
    if done.is_err() {
        // not lost: the next round tries again
        app.log.put_back(rows);
    }
    done
}

pub fn start(app: &Arc<App>) -> Result<(), String> {
    // a connection of its own, so that nobody waits for these writes
    let db = Db::open(app.cfg.get("db_path"))?;
    let app = app.clone();
    let run = move || {
        let say = |what: &str, r: rusqlite::Result<()>| {
            if let Err(e) = r {
                eprintln!("serverperimeter: {what}: {e}");
            }
        };
        let (mut minute, mut cleaned) = (now() as i64 / 60, 0.0);
        loop {
            std::thread::sleep(Duration::from_secs(2));
            let t = now();
            if t as i64 / 60 != minute {
                minute = t as i64 / 60;
                say("minute table not written", flush(&app, &db));
            }
            if t - cleaned > HOUR {
                cleaned = t;
                say("minute table not cleaned", db.conn().execute("DELETE FROM minute_stats WHERE minute < ?1", [t as i64 - KEEP]).map(|_| ()));
            }
        }
    };
    std::thread::Builder::new().name("gw-minutes".into()).spawn(run).map(|_| ()).map_err(|e| e.to_string())
}
