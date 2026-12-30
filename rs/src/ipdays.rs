//! What is kept of every address for each day (`ip_day`): requests, blocked ones, errors, traffic, by the hour. Counted from
//! the running log and added to the table once a minute; on the first start the log files of the last month are read once.
//! Days and hours are those of the server's clock. From it: the days of an address, of an operator, of an IPv6 network; with
//! what RIPEstat knows of an operator's networks.

use crate::collector::{parse_bytes, repeats, Event, Interner, Sym};
use crate::ipextra::{hours, list};
use crate::ipprofile::blocked;
use crate::lock::Mutex;
use crate::netset::Net;
use crate::App;
use indexmap::IndexMap;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::BufRead;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const KEEP_DAYS: i64 = 30;
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS ip_day (
    ip TEXT NOT NULL, day INTEGER NOT NULL, n INTEGER NOT NULL, blk INTEGER NOT NULL, chal INTEGER NOT NULL,
    e4 INTEGER NOT NULL, e5 INTEGER NOT NULL, bytes INTEGER NOT NULL, ms INTEGER NOT NULL,
    first REAL NOT NULL, last REAL NOT NULL, hrs TEXT NOT NULL, PRIMARY KEY (ip, day)) WITHOUT ROWID";
const ADD: &str = "INSERT INTO ip_day(ip, day, n, blk, chal, e4, e5, bytes, ms, first, last, hrs, asn) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
    ON CONFLICT(ip, day) DO UPDATE SET n=n+excluded.n, blk=blk+excluded.blk, chal=chal+excluded.chal, e4=e4+excluded.e4, e5=e5+excluded.e5, bytes=bytes+excluded.bytes, ms=ms+excluded.ms,
    first=MIN(first, excluded.first), last=MAX(last, excluded.last), hrs=excluded.hrs, asn=excluded.asn";
/// The columns that are sums, as the API names them.
const SUMS: [&str; 7] = ["n", "blk", "chal", "e4", "e5", "bytes", "ms"];
const PROGRESS: &str = "ipday_backfill_progress";
const DONE: &str = "ipday_backfill";
const MIGRATION: &str = "ipday_migrate";

type Res<T> = rusqlite::Result<T>;

// ---------- counting ----------

#[derive(Clone)]
struct Day {
    sums: [i64; 7],
    first: f64,
    last: f64,
    hours: [i64; 24],
    asn: Sym,
}

impl Day {
    fn merge(&mut self, o: &Day) {
        self.sums.iter_mut().zip(o.sums).for_each(|(a, b)| *a += b);
        self.hours.iter_mut().zip(o.hours).for_each(|(a, b)| *a += b);
        (self.first, self.last) = (self.first.min(o.first), self.last.max(o.last));
    }
}

fn day_of(d: jiff::civil::Date) -> i64 {
    i64::from(d.year()) * 10000 + i64::from(d.month()) * 100 + i64::from(d.day())
}

/// Only the hours with requests: `3:12;14:5`. Most addresses are seen in one to three hours of a day.
fn packed(h: &[i64; 24]) -> String {
    h.iter().enumerate().filter(|(_, n)| **n > 0).map(|(i, n)| format!("{i}:{n}")).collect::<Vec<_>>().join(";")
}

struct Counting {
    days: HashMap<(i64, Sym), Day>,
    /// hours since 1970 → (day, hour) here
    clock: HashMap<i64, (i64, usize)>,
    tz: jiff::tz::TimeZone,
}

impl Default for Counting {
    fn default() -> Counting {
        Counting { days: HashMap::new(), clock: HashMap::new(), tz: jiff::tz::TimeZone::system() }
    }
}

impl Counting {
    fn add(&mut self, e: &Event) {
        if &*e.ip == "-" {
            return;
        }
        if self.clock.len() > 2000 {
            self.clock.clear();
        }
        let k = (e.ts / 3600.0).floor() as i64;
        let tz = &self.tz;
        let (day, hour) = *self.clock.entry(k).or_insert_with(|| {
            let z = jiff::Timestamp::from_second(k * 3600).unwrap_or_default().to_zoned(tz.clone());
            (day_of(z.date()), z.hour() as usize)
        });
        let d = self.days.entry((day, e.ip.clone())).or_insert_with(|| Day { sums: [0; 7], first: e.ts, last: e.ts, hours: [0; 24], asn: e.asn.clone() });
        let n = [
            1, blocked(e).into(), (&*e.act == "chal").into(), (400..500).contains(&e.st).into(), (e.st >= 500).into(), e.bytes.max(0),
            // a WebSocket (101) is as long as it stood open
            if e.st == 101 { 0 } else { e.ms.max(0) },
        ];
        d.sums.iter_mut().zip(n).for_each(|(a, b)| *a += b);
        (d.first, d.last) = (d.first.min(e.ts), d.last.max(e.ts));
        d.hours[hour] += 1;
    }
}

#[derive(Default)]
pub struct Days {
    /// not in the table yet
    waiting: Mutex<Counting>,
}

/// A connection of its own: these writes are large and must not hold up the panel's.
fn writer(app: &App) -> Res<Connection> {
    let c = Connection::open(app.cfg.get("db_path"))?;
    c.busy_timeout(Duration::from_secs(30))?;
    c.pragma_update(None, "synchronous", "NORMAL")?;
    Ok(c)
}

fn store_setting(c: &Connection, key: &str, v: &Value) -> Res<()> {
    c.execute("INSERT INTO settings(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, v.to_string())).map(drop)
}

/// Adds the counts to the table; all or nothing, together with how far the reading of old logs has come.
fn flush(c: &mut Connection, days: &HashMap<(i64, Sym), Day>, progress: Option<&Value>) -> Res<()> {
    if days.is_empty() && progress.is_none() {
        return Ok(());
    }
    // the write lock from the start: the hours are read, added up here and written back
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    {
        let mut old = tx.prepare_cached("SELECT hrs FROM ip_day WHERE ip = ?1 AND day = ?2")?;
        let mut add = tx.prepare_cached(ADD)?;
        // in the order of the table, so that its pages are gone through once
        let mut rows: Vec<_> = days.iter().collect();
        rows.sort_unstable_by(|a, b| (&a.0 .1, a.0 .0).cmp(&(&b.0 .1, b.0 .0)));
        for ((day, ip), d) in rows {
            let mut h = d.hours;
            if let Some(s) = old.query_row((&**ip, day), |r| r.get::<_, String>(0)).optional()? {
                h.iter_mut().zip(hours(&s)).for_each(|(a, b)| *a += b);
            }
            let s = d.sums;
            add.execute(rusqlite::params![&**ip, day, s[0], s[1], s[2], s[3], s[4], s[5], s[6], d.first, d.last, packed(&h), &*d.asn])?;
        }
    }
    if let Some(v) = progress {
        store_setting(&tx, PROGRESS, v)?;
    }
    tx.commit()
}

fn flush_waiting(app: &App, c: &mut Connection) {
    let days = std::mem::take(&mut app.days.waiting.lock().unwrap_or_else(|e| e.into_inner()).days);
    if let Err(e) = flush(c, &days, None) {
        eprintln!("serverperimeter: days of the addresses not written: {e}");
        // nothing is lost: with the next round
        let mut g = app.days.waiting.lock().unwrap_or_else(|e| e.into_inner());
        for (k, d) in days {
            match g.days.get_mut(&k) {
                Some(x) => x.merge(&d),
                None => drop(g.days.insert(k, d)),
            }
        }
    }
}

fn clean(c: &Connection) -> Res<()> {
    let oldest = jiff::Zoned::now().checked_sub(jiff::Span::new().days(KEEP_DAYS)).map(|z| day_of(z.date())).unwrap_or(0);
    c.execute("DELETE FROM ip_day WHERE day < ?1", [oldest]).map(drop)
}

// ---------- the logs from before ----------

/// Reads the logs of the last month once, up to the first start (`cut`; from there on the running log was counted). Works half
/// of the time. Interrupted, it goes on at the file and line it had stored.
fn read_past(app: &App, cut: f64) -> Result<(), String> {
    if app.db.setting(DONE).is_some_and(|v| crate::setup::truthy(&v)) {
        return Ok(());
    }
    let say = |e: rusqlite::Error| e.to_string();
    let mut c = writer(app).map_err(say)?;
    let before = app.db.setting(PROGRESS).unwrap_or_default();
    let cut = before["cut"].as_f64().unwrap_or(cut);
    let since = cut - KEEP_DAYS as f64 * 86400.0;
    let mut done: Vec<String> = before["files"].as_array().into_iter().flatten().filter_map(|f| f.as_str().map(str::to_string)).collect();
    let mut lines = before["lines"].as_u64().unwrap_or(0);
    let log = app.cfg.get("log_file");
    let recent = |p: &std::path::Path| std::fs::metadata(p).and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).is_some_and(|t| t.as_secs_f64() >= since);
    let mut files: Vec<std::path::PathBuf> = glob::glob(&format!("{}-*.gz", glob::Pattern::escape(log))).map_err(|e| e.to_string())?.flatten().filter(|p| recent(p)).collect();
    files.sort();
    files.push(log.into());
    for path in &files {
        let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        if done.contains(&name) {
            continue;
        }
        let skip = if before["cur"] == *name { before["at_line"].as_u64().unwrap_or(0) } else { 0 };
        let Ok(f) = std::fs::File::open(path) else { continue };
        let mut r: Box<dyn BufRead> = if name.ends_with(".gz") {
            Box::new(std::io::BufReader::with_capacity(1 << 20, flate2::read::MultiGzDecoder::new(f)))
        } else {
            Box::new(std::io::BufReader::with_capacity(1 << 20, f))
        };
        let (mut counting, mut names, mut raw, mut at, mut worked) = (Counting::default(), Interner::default(), Vec::new(), 0u64, Instant::now());
        while r.read_until(b'\n', &mut raw).map_err(|e| format!("{}: {e}", path.display()))? > 0 {
            at += 1;
            let e = if at > skip { parse_bytes(raw.strip_suffix(b"\n").unwrap_or(&raw), &mut names) } else { None };
            let times = repeats(&raw);
            raw.clear();
            let Some(e) = e.filter(|e| e.ts >= since && e.ts < cut) else { continue };
            (0..times).for_each(|_| counting.add(&e));
            lines += 1;
            if lines % 50_000 == 0 {
                std::thread::sleep(worked.elapsed());
                if counting.days.len() > 100_000 {
                    flush(&mut c, &counting.days, Some(&json!({"cut": cut, "files": done, "lines": lines, "cur": name, "at_line": at}))).map_err(say)?;
                    counting.days.clear();
                }
                worked = Instant::now();
            }
        }
        done.push(name);
        flush(&mut c, &counting.days, Some(&json!({"cut": cut, "files": done, "lines": lines, "cur": null, "at_line": 0}))).map_err(say)?;
    }
    store_setting(&c, DONE, &json!({"at": crate::db::now(), "cut": cut, "files": done, "lines": lines})).map_err(say)?;
    eprintln!("serverperimeter: days of the addresses: {} log files read, {lines} requests", done.len());
    Ok(())
}

// ---------- rows of older versions ----------

/// The operator of an address by the file HAProxy loads: a million questions would keep HAProxy busy.
struct Operators {
    names: Vec<String>,
    by_length: BTreeMap<(bool, u8), HashMap<u128, usize>>,
}

impl Operators {
    fn read(text: &str) -> Operators {
        let (mut names, mut ids, mut by_length): (Vec<String>, HashMap<&str, usize>, BTreeMap<(bool, u8), HashMap<u128, usize>>) = Default::default();
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let mut p = line.split_whitespace();
            let Some((net, asn)) = p.next().and_then(Net::parse).zip(p.next()) else { continue };
            let id = *ids.entry(asn).or_insert_with(|| {
                names.push(asn.to_string());
                names.len() - 1
            });
            by_length.entry((net.first.is_ipv6(), net.len)).or_default().insert(net.bits().0, id);
        }
        Operators { names, by_length }
    }

    fn of(&self, ip: &str) -> &str {
        let Some(a) = Net::parse(ip) else { return "-" };
        let ((x, width), v6) = (a.bits(), a.first.is_ipv6());
        // the longest prefix first
        self.by_length
            .range((v6, 0)..=(v6, 128))
            .rev()
            .find_map(|((_, len), nets)| {
                let shift = width - u32::from(*len);
                nets.get(&if shift >= 128 { 0 } else { x >> shift << shift })
            })
            .map_or("-", |i| &self.names[*i])
    }
}

/// Once: fills in the operator and packs the hours, 5000 rows at a time, half of the time. Goes on where it had stopped.
fn migrate(app: &App, c: &mut Connection) -> Result<(), String> {
    let state = app.db.setting(MIGRATION).unwrap_or_default();
    if crate::setup::truthy(&state["done"]) {
        return Ok(());
    }
    let say = |e: rusqlite::Error| e.to_string();
    let mut last = (state["last"][0].as_str().unwrap_or("").to_string(), state["last"][1].as_i64().unwrap_or(0));
    let mut n = state["rows"].as_u64().unwrap_or(0);
    let mut operators: Option<Operators> = None;
    loop {
        let started = Instant::now();
        // read and written under one lock: the running count adds to the same rows
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(say)?;
        type Row = (String, i64, String, Option<String>);
        let rows: Vec<Row> = tx
            .prepare_cached("SELECT ip, day, hrs, asn FROM ip_day WHERE (ip, day) > (?1, ?2) ORDER BY ip, day LIMIT 5000")
            .and_then(|mut q| q.query_map((&last.0, last.1), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect())
            .map_err(say)?;
        let Some(end) = rows.last().map(|r| (r.0.clone(), r.1)) else { break };
        if operators.is_none() && rows.iter().any(|r| r.3.is_none()) {
            // large, and only this once
            drop(tx);
            let file = app.cfg.get("asn_map");
            operators = Some(Operators::read(&std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?));
            continue;
        }
        {
            let mut q = tx.prepare_cached("UPDATE ip_day SET hrs = ?1, asn = ?2 WHERE ip = ?3 AND day = ?4").map_err(say)?;
            for (ip, day, hrs, asn) in rows.iter().filter(|r| r.3.is_none() || r.2.contains(',')) {
                let asn = asn.as_deref().or_else(|| operators.as_ref().map(|o| o.of(ip)));
                q.execute((packed(&hours(hrs)), asn, ip, day)).map_err(say)?;
            }
        }
        n += rows.len() as u64;
        store_setting(&tx, MIGRATION, &json!({"last": [end.0, end.1], "rows": n})).map_err(say)?;
        tx.commit().map_err(say)?;
        last = end;
        std::thread::sleep(started.elapsed().max(Duration::from_millis(200)));
    }
    c.execute("CREATE INDEX IF NOT EXISTS ip_day_asn ON ip_day(asn, day)", []).map_err(say)?;
    store_setting(c, MIGRATION, &json!({"done": true, "rows": n, "at": crate::db::now()})).map_err(say)
}

pub fn start(app: &Arc<App>) {
    {
        let c = app.db.conn();
        if let Err(e) = c.execute_batch(SCHEMA) {
            eprintln!("serverperimeter: table of the days of the addresses: {e}");
        }
        // fails when the column is there
        let _ = c.execute("ALTER TABLE ip_day ADD COLUMN asn TEXT", []);
    }
    let (mut rx, cut) = (app.log.subscribe(), crate::db::now());
    let a = app.clone();
    std::thread::spawn(move || {
        use tokio::sync::broadcast::error::RecvError;
        loop {
            match rx.blocking_recv() {
                Ok(e) => {
                    let mut g = a.days.waiting.lock().unwrap_or_else(|e| e.into_inner());
                    g.add(&e);
                    while let Ok(e) = rx.try_recv() {
                        g.add(&e);
                    }
                }
                Err(RecvError::Lagged(n)) => eprintln!("serverperimeter: days of the addresses: {n} requests passed over"),
                Err(RecvError::Closed) => return,
            }
        }
    });
    // apart from the counting, which must not wait for the disk
    let a = app.clone();
    std::thread::spawn(move || {
        let mut c = loop {
            match writer(&a) {
                Ok(c) => break c,
                Err(e) => eprintln!("serverperimeter: days of the addresses: {e}"),
            }
            std::thread::sleep(Duration::from_secs(60));
        };
        let mut cleaned: Option<Instant> = None;
        loop {
            std::thread::sleep(Duration::from_secs(60));
            flush_waiting(&a, &mut c);
            if cleaned.is_none_or(|t| t.elapsed() >= Duration::from_secs(86400)) {
                cleaned = Some(Instant::now());
                if let Err(e) = clean(&c) {
                    eprintln!("serverperimeter: old days of the addresses not removed: {e}");
                }
            }
        }
    });
    let a = app.clone();
    std::thread::spawn(move || {
        let done = writer(&a).map_err(|e| e.to_string()).and_then(|mut c| {
            // the history of an address looks for it in these; a table is there once its module has run
            let _ = c.execute("CREATE INDEX IF NOT EXISTS gb_r_ip ON gb_r(ip)", []);
            let _ = c.execute("CREATE INDEX IF NOT EXISTS my_login_ip ON my_login(ip)", []);
            migrate(&a, &mut c)
        });
        if let Err(e) = done {
            eprintln!("serverperimeter: days of the addresses, older rows: {e}");
        }
    });
    let a = app.clone();
    std::thread::spawn(move || {
        if let Err(e) = read_past(&a, cut) {
            eprintln!("serverperimeter: days of the addresses, older logs: {e}");
        }
    });
}

// ---------- the days of an address, of an IPv6 network, of an operator ----------

pub fn days(app: &App, ip: &str) -> (u16, Value) {
    let rows = crate::db::reader(app).and_then(|c| list(&c, "SELECT day, n, blk, chal, e4, e5, bytes, ms, first, last, hrs FROM ip_day WHERE ip = ?1 ORDER BY day", [ip]).map_err(|e| e.to_string()));
    let mut rows = match rows {
        Ok(r) => r,
        Err(e) => return (500, json!({"err": e})),
    };
    for r in &mut rows {
        r["hrs"] = json!(hours(r["hrs"].as_str().unwrap_or("")));
    }
    // the last minute is not in the table yet
    let fresh: Vec<(i64, Day)> = app.days.waiting.lock().unwrap_or_else(|e| e.into_inner()).days.iter().filter(|(k, _)| *k.1 == *ip).map(|(k, d)| (k.0, d.clone())).collect();
    for (day, mut d) in fresh {
        let at = rows.iter().position(|r| r["day"] == day);
        if let Some(r) = at.map(|i| &rows[i]) {
            let whole = |v: &Value| v.as_i64().unwrap_or(0);
            let (first, last) = (r["first"].as_f64().unwrap_or(d.first), r["last"].as_f64().unwrap_or(d.last));
            d.merge(&Day { sums: SUMS.map(|k| whole(&r[k])), first, last, hours: std::array::from_fn(|i| whole(&r["hrs"][i])), asn: d.asn.clone() });
        }
        let mut r = json!({"day": day});
        SUMS.iter().zip(d.sums).for_each(|(k, n)| r[*k] = n.into());
        (r["first"], r["last"], r["hrs"]) = (d.first.into(), d.last.into(), json!(d.hours));
        match at {
            Some(i) => rows[i] = r,
            None => rows.push(r),
        }
    }
    rows.sort_by_key(|r| r["day"].as_i64());
    (200, json!({"days": rows, "keep_days": KEEP_DAYS, "backfill": app.db.setting(DONE)}))
}

/// How the text of every address in the network begins. A group of zeros may be written `::`, so it ends before the first one.
fn beginning(net: &Net) -> String {
    let IpAddr::V6(a) = net.first else { return String::new() };
    let groups: Vec<String> = a.segments().iter().take(usize::from(net.len / 16)).take_while(|g| **g != 0).map(|g| format!("{g:x}")).collect();
    if groups.is_empty() { "::".into() } else { groups.join(":") + ":" }
}

/// `GET /api/ip/<ip>/v6`: the addresses of its /64 and /48. A client that changes its address stays inside one /64.
pub fn v6(app: &App, ip: &str) -> (u16, Value) {
    if !ip.contains(':') {
        return (400, json!({"err": "IPv6 değil"}));
    }
    let (c, evs) = match crate::db::reader(app) {
        Ok(c) => (c, app.log.window(60)),
        Err(e) => return (500, json!({"err": e})),
    };
    let mut out = json!({});
    for len in [64, 48] {
        let Some(net) = Net::parse(&format!("{ip}/{len}")) else { continue };
        let mut mem: IndexMap<&str, (u64, u64)> = IndexMap::new();
        let mut inside: HashMap<&str, bool> = HashMap::new();
        for e in &evs {
            if *inside.entry(&e.ip).or_insert_with(|| e.ip.parse().is_ok_and(|a| net.contains(a))) {
                let x = mem.entry(&e.ip).or_default();
                *x = (x.0 + 1, x.1 + u64::from(blocked(e)));
            }
        }
        let start = beginning(&net);
        let mut days: BTreeMap<i64, (u64, i64, i64)> = BTreeMap::new();
        let read = (|| {
            let mut q = c.prepare("SELECT ip, day, n, blk FROM ip_day WHERE ip >= ?1 AND ip < ?2")?;
            let mut rows = q.query((&start, format!("{start}\u{ffff}")))?;
            while let Some(r) = rows.next()? {
                if r.get_ref(0)?.as_str()?.parse().is_ok_and(|a| net.contains(a)) {
                    let x = days.entry(r.get(1)?).or_default();
                    *x = (x.0 + 1, x.1 + r.get::<_, i64>(2)?, x.2 + r.get::<_, i64>(3)?);
                }
            }
            Res::Ok(())
        })();
        if let Err(e) = read {
            return (500, json!({"err": e.to_string()}));
        }
        let sum = |f: fn(&(u64, u64)) -> u64| mem.values().map(f).sum::<u64>();
        let (n, blk) = (sum(|x| x.0), sum(|x| x.1));
        mem.sort_by(|_, a, _, b| b.0.cmp(&a.0));
        out[len.to_string()] = json!({"net": net.key(), "ips": mem.len(), "n": n, "blk": blk, "top": mem.iter().take(30).map(|(ip, x)| json!({"ip": ip, "n": x.0, "blk": x.1})).collect::<Vec<_>>(),
                                      "days": days.iter().map(|(d, x)| json!({"day": d, "ips": x.0, "n": x.1, "blk": x.2})).collect::<Vec<_>>()});
    }
    (200, out)
}

fn asn_days(app: &App, asn: &str) -> Result<Value, String> {
    let c = crate::db::reader(app)?;
    let days = list(
        &c,
        "SELECT day, SUM(n) AS n, SUM(blk) AS blk, SUM(chal) AS chal, SUM(e4) AS e4, COUNT(*) AS ips, SUM(blk * 2 >= n) AS bad_ips FROM ip_day WHERE asn = ?1 GROUP BY day ORDER BY day",
        [asn],
    )
    .map_err(|e| e.to_string())?;
    let rules = list(&c, "SELECT id, action, created, removed, active, note, created_by FROM enf_rules WHERE kind = 'asn' AND value = ?1 ORDER BY created DESC LIMIT 20", [asn]).map_err(|e| e.to_string())?;
    let state = app.db.setting(MIGRATION).unwrap_or_default();
    Ok(json!({"asn": asn, "name": app.asn_names.name(asn), "days": days, "rules": rules, "partial": !crate::setup::truthy(&state["done"]), "migrated_rows": state["rows"].as_u64().unwrap_or(0), "keep_days": KEEP_DAYS}))
}

// ---------- the networks of an operator ----------

/// An answer of the RIPEstat Data API, kept under `feedcache/` for `ttl` seconds.
async fn ripe(app: &App, path: &str, ttl: f64) -> Result<Value, String> {
    use sha1::{Digest, Sha1};
    let key = data_encoding::HEXLOWER.encode(&Sha1::digest(path.as_bytes()));
    let file = app.cfg.base.join("feedcache").join(format!("ripe_{}.json", &key[..16]));
    let fresh = std::fs::metadata(&file).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|a| a.as_secs_f64() < ttl);
    if let Some(v) = fresh.then(|| serde_json::from_slice(&std::fs::read(&file).ok()?).ok()).flatten() {
        return Ok(v);
    }
    let say = |e: reqwest::Error| e.without_url().to_string();
    let r = app.extra.http.get(format!("https://stat.ripe.net/data/{path}")).timeout(Duration::from_secs(20)).send().await.and_then(|r| r.error_for_status()).map_err(say)?;
    let b = r.bytes().await.map_err(say)?;
    let v = serde_json::from_slice(&b).map_err(|e| e.to_string())?;
    let tmp = file.with_extension("json.tmp");
    let kept = std::fs::create_dir_all(app.cfg.base.join("feedcache")).and_then(|_| std::fs::write(&tmp, &b)).and_then(|_| std::fs::rename(&tmp, &file));
    if let Err(e) = kept {
        eprintln!("serverperimeter: {}: {e}", file.display());
    }
    Ok(v)
}

fn text(n: &Net) -> String {
    format!("{}/{}", n.first, n.len)
}

/// The narrowest network that holds all of them.
fn covering(ips: &[IpAddr]) -> Option<Net> {
    let one = |a: &IpAddr| Net::parse(&a.to_string());
    let (low, high) = (one(ips.iter().min()?)?, one(ips.iter().max()?)?);
    let ((a, width), (b, _)) = (low.bits(), high.bits());
    Net::parse(&format!("{}/{}", low.first, width - (128 - (a ^ b).leading_zeros())))
}

const UNANNOUNCED: &str = "(duyurulmamış)";

/// The traffic of the last hour by the networks announced, and the narrowest network around those blocked in each.
fn by_network(app: &App, asn: &str, nets: &[Net]) -> Value {
    let evs = app.log.window(60);
    let mut of: HashMap<&str, String> = HashMap::new();
    let mut agg: IndexMap<String, (u64, u64, HashSet<IpAddr>, HashSet<IpAddr>)> = IndexMap::new();
    for e in evs.iter().filter(|e| &*e.asn == asn) {
        let Ok(a) = e.ip.parse::<IpAddr>() else { continue };
        let net = of.entry(&e.ip).or_insert_with(|| nets.iter().find(|n| n.contains(a)).map_or_else(|| UNANNOUNCED.into(), text));
        if !agg.contains_key(net) {
            agg.insert(net.clone(), Default::default());
        }
        let x = &mut agg[net.as_str()];
        x.0 += 1;
        x.2.insert(a);
        if blocked(e) {
            x.1 += 1;
            x.3.insert(a);
        }
    }
    agg.sort_by(|_, a, _, b| b.0.cmp(&a.0));
    let mut narrow: Vec<(usize, Value)> = agg
        .iter()
        .filter(|(p, _)| *p != UNANNOUNCED)
        .filter_map(|(p, x)| {
            let net = covering(&x.3.iter().copied().collect::<Vec<_>>())?;
            Some((x.3.len(), json!({"net": text(&net), "in_prefix": p, "bad_ips": x.3.len(), "clean_ips": x.2.difference(&x.3).filter(|a| net.contains(**a)).count()})))
        })
        .collect();
    narrow.sort_by_key(|x| std::cmp::Reverse(x.0));
    let v4 = nets.iter().filter(|n| n.first.is_ipv4()).count();
    json!({
        "asn": asn, "announced": nets.len(), "v4": v4, "v6": nets.len() - v4,
        "rows": agg.iter().take(50).map(|(p, x)| json!({"prefix": p, "n": x.0, "blk": x.1, "ips": x.2.len(), "bad_ips": x.3.len()})).collect::<Vec<_>>(),
        "narrow": narrow.into_iter().map(|x| x.1).collect::<Vec<_>>(), "prefixes": nets.iter().take(300).map(text).collect::<Vec<_>>(),
    })
}

/// How the network of an address stands in the routing: since when, seen by how many, announced by whom, signed (RPKI)?
async fn routing(app: &App, asn: &str, nets: &[Net], ip: &str) -> Result<Value, String> {
    let a: IpAddr = ip.trim().parse().map_err(|_| "geçersiz IP".to_string())?;
    let net = nets.iter().find(|n| n.contains(a)).map(text);
    let v = ripe(app, &format!("routing-status/data.json?resource={}", net.clone().unwrap_or_else(|| a.to_string())), 3600.0).await?;
    let d = &v["data"];
    let origins: Vec<&Value> = d["origins"].as_array().into_iter().flatten().map(|o| &o["origin"]).collect();
    let mut out = json!({"prefix": net, "first_seen": d["first_seen"]["time"], "visibility": d["visibility"], "origins": origins});
    if let Some(net) = &net {
        let v = ripe(app, &format!("rpki-validation/data.json?resource={asn}&prefix={net}"), 3600.0).await?;
        out["rpki"] = v["data"]["status"].clone();
        out["roas"] = v["data"]["validating_roas"].as_array().into_iter().flatten().take(5).cloned().collect::<Vec<_>>().into();
    }
    Ok(out)
}

async fn prefixes(app: &Arc<App>, asn: String, ip: Option<&String>) -> (u16, Value) {
    let announced = ripe(app, &format!("announced-prefixes/data.json?resource={asn}"), 86400.0).await.and_then(|v| {
        let l = v["data"]["prefixes"].as_array().ok_or("'data'")?;
        Ok(l.iter().filter_map(|p| Net::parse(p["prefix"].as_str()?)).collect::<Vec<_>>())
    });
    let mut nets = match announced {
        Ok(n) => n,
        Err(e) => return (502, json!({"err": format!("RIPEstat alınamadı: {}", e.chars().take(120).collect::<String>())})),
    };
    // the most specific first
    nets.sort_by_key(|n| (n.first.is_ipv6(), std::cmp::Reverse(n.len)));
    let nets = Arc::new(nets);
    let (a, n, of) = (app.clone(), nets.clone(), asn.clone());
    let mut out = match tokio::task::spawn_blocking(move || by_network(&a, &of, &n)).await {
        Ok(v) => v,
        Err(e) => return (500, json!({"err": e.to_string()})),
    };
    if let Some(ip) = ip.filter(|i| !i.is_empty()) {
        out["bgp"] = routing(app, &asn, &nets, ip).await.unwrap_or_else(|e| json!({"err": e.chars().take(160).collect::<String>()}));
    }
    (200, out)
}

/// `GET /api/asn/<asn>/days|prefixes`.
pub async fn answer(app: &Arc<App>, asn: &str, what: &str, q: &HashMap<String, String>) -> (u16, Value) {
    let up = asn.trim().to_uppercase();
    let digits = up.strip_prefix("AS").unwrap_or(&up);
    // it becomes part of an address at RIPE
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return (400, json!({"err": "geçersiz ASN"}));
    }
    let asn = format!("AS{digits}");
    if what == "prefixes" {
        return prefixes(app, asn, q.get("ip")).await;
    }
    let a = app.clone();
    match tokio::task::spawn_blocking(move || asn_days(&a, &asn)).await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(v) => (200, v),
        Err(e) => (500, json!({"err": e})),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hours_networks_operators() {
        let mut h = [0; 24];
        (h[3], h[14]) = (12, 5);
        assert_eq!((packed(&h).as_str(), hours(&packed(&h)), packed(&[0; 24]).as_str()), ("3:12;14:5", h, ""));
        let net = |s: &str| Net::parse(s).unwrap();
        assert_eq!((beginning(&net("2001:db8:1:2::5/64")).as_str(), beginning(&net("2001:db8::5/64")).as_str(), beginning(&net("::5/64")).as_str()), ("2001:db8:1:2:", "2001:db8:", "::"));
        let around = |l: &[&str]| covering(&l.iter().map(|a| a.parse().unwrap()).collect::<Vec<_>>()).map(|n| text(&n));
        assert_eq!((around(&["10.0.0.5"]).as_deref(), around(&["10.0.0.5", "10.0.0.6", "10.0.0.1"]).as_deref(), around(&[])), (Some("10.0.0.5/32"), Some("10.0.0.0/29"), None));
        assert_eq!(around(&["2001:db8::1", "2001:db8::2"]).as_deref(), Some("2001:db8::/126"));
        let o = Operators::read("# x\n1.0.0.0/8 AS1\n1.2.0.0/16 AS2\n2001:db8::/32 AS3\n0.0.0.0/0 AS4\n");
        assert_eq!((o.of("1.2.3.4"), o.of("1.3.3.4"), o.of("2001:db8::1"), o.of("9.9.9.9"), o.of("::1"), o.of("x")), ("AS2", "AS1", "AS3", "AS4", "-", "-"));
    }

    #[test]
    fn counts_add_up_in_the_table() {
        let mut c = Connection::open_in_memory().unwrap();
        c.execute_batch(&format!("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT); {SCHEMA}; ALTER TABLE ip_day ADD COLUMN asn TEXT")).unwrap();
        let line = r#"haproxy[1]: 192.0.2.1 TR cf AS1 [17/Nov/2026:22:00:01] web 403 10 5 "GET a.example/" "x" fp1 ban "-""#;
        let e = parse_bytes(line.as_bytes(), &mut Interner::default()).unwrap();
        let mut n = Counting::default();
        n.add(&e);
        n.add(&e);
        flush(&mut c, &n.days, None).unwrap();
        flush(&mut c, &n.days, Some(&json!({"at_line": 7}))).unwrap();
        let (sum, blk, e4, hrs, asn): (i64, i64, i64, String, String) = c.query_row("SELECT n, blk, e4, hrs, asn FROM ip_day", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).unwrap();
        assert_eq!((sum, blk, e4, hours(&hrs).iter().sum::<i64>(), asn.as_str()), (4, 4, 4, 4, "AS1"));
        assert_eq!(c.query_row("SELECT value FROM settings WHERE key = ?1", [PROGRESS], |r| r.get::<_, String>(0)).unwrap(), r#"{"at_line":7}"#);
    }
}
