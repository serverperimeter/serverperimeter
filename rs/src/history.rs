//! Search through the request log on disk, the rotated and compressed files too (`/api/history`, and as a table for a
//! spreadsheet `/api/history.csv`), and the addresses of the other views of past traffic (`traffic`).
//!
//! Newest first, until there are enough requests or the time is up. Reading a line in full is the expensive part, so
//! a block is first searched for the most telling of the given values, and only the lines with it are read.

use crate::collector::{parse_bytes, raw_ts, Event, Interner};
use crate::netset::Net;
use crate::{auth, traffic, App};
use axum::body::Body;
use axum::extract::{Path as Part, Request, State};
use axum::http::{Response, StatusCode};
use axum::routing::get;
use memchr::memmem::Finder;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::Read;
use std::net::IpAddr;
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

const BLOCK: u64 = 1 << 20;
/// Unpacked bytes of a compressed file looked at in one go.
const BLOCK_GZ: u64 = 4 << 20;
/// Seconds by which the order of the lines and the time of the requests may differ: a line is written at the end.
const SLACK: f64 = 300.0;
const BUDGET: Duration = Duration::from_secs(25);
const WAIT: Duration = Duration::from_secs(30);

/// Each search keeps a core and the disk busy: two at a time.
static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

pub type Args = HashMap<String, String>;

// ---------- what is looked for ----------

enum Who {
    One(String),
    Net(Net),
}

/// How the lines worth reading are found in a block.
enum Sieve {
    All,
    Text(Finder<'static>),
    /// upper and lower case are the same
    AnyCase(Finder<'static>),
    Pattern(regex::bytes::Regex),
}

struct Filter {
    ip: Option<Who>,
    cc: String,
    asn: String,
    host: String,
    path: String,
    act: String,
    text: Option<Finder<'static>>,
    from: Option<f64>,
    to: Option<f64>,
    status: Option<(i32, i32)>,
    sieve: Sieve,
}

fn finder(s: &str) -> Finder<'static> {
    Finder::new(s.as_bytes()).into_owned()
}

/// Seconds since 1970, or a date with or without a time, which is meant as the server's clock shows it.
fn parse_time(v: Option<&String>) -> Result<Option<f64>, String> {
    let v = v.map_or("", |v| v.trim());
    if v.is_empty() {
        return Ok(None);
    }
    if let Ok(t) = v.parse::<f64>() {
        return Ok(Some(t));
    }
    let v = v.replace(' ', "T");
    ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"]
        .iter()
        .find_map(|f| jiff::civil::DateTime::strptime(f, &v).ok())
        .and_then(|d| d.to_zoned(jiff::tz::TimeZone::system()).ok())
        .map(|z| Some(z.timestamp().as_second() as f64))
        .ok_or_else(|| format!("geçersiz zaman: {v} (epoch saniye ya da YYYY-MM-DDTHH:MM)"))
}

/// "403" or "5xx" → the first and last status, and the expression for it in a line.
fn parse_status(s: &str) -> Option<((i32, i32), String)> {
    if let Some(d) = s.strip_suffix("xx").filter(|d| d.len() == 1 && matches!(d.as_bytes()[0], b'1'..=b'5')) {
        let first = d.parse::<i32>().ok()? * 100;
        return Some(((first, first + 99), format!("{d}[0-9][0-9]")));
    }
    let digits = s.strip_prefix('-').unwrap_or(s);
    if !(1..=3).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n = s.parse().ok()?;
    Some(((n, n), s.to_string()))
}

impl Filter {
    fn read(q: &Args) -> Result<Filter, String> {
        let get = |k: &str| q.get(k).map_or("", |v| v.trim());
        let ip = match get("ip") {
            "" => None,
            s if s.contains('/') => Some(Who::Net(Net::parse(s).ok_or_else(|| format!("geçersiz ağ: {s}"))?)),
            s => Some(Who::One(crate::ipextra::address(s).unwrap_or_else(|| s.to_string()))),
        };
        let (cc, asn, host) = (get("cc").to_uppercase(), crate::charts::norm_asn(get("asn")), get("host").to_lowercase());
        let (path, act, text) = (get("path").to_string(), get("act").to_string(), get("q").to_lowercase());
        let (from, to) = (parse_time(q.get("from"))?, parse_time(q.get("to"))?);
        let status = match get("status").to_lowercase() {
            s if s.is_empty() => None,
            s => Some(parse_status(&s).ok_or_else(|| format!("geçersiz status: {s} (ör. 403 ya da 5xx)"))?),
        };
        // An address stands at the start of a line, or at its end when the request could not be read. The blank
        // before it is in both.
        let address = match &ip {
            Some(Who::One(ip)) => Some(format!(" {ip}")),
            Some(Who::Net(n)) if n.first.is_ipv4() && matches!(n.len, 8 | 16 | 24) => {
                let ip = n.first.to_string();
                Some(ip.split('.').take(usize::from(n.len / 8)).fold(String::from(" "), |s, part| s + part + "."))
            }
            _ => None,
        };
        let pattern = |p: String| regex::bytes::Regex::new(&format!("(?-u){p}")).map(Sieve::Pattern).map_err(|e| e.to_string());
        let sieve = match (address, &status) {
            (Some(a), _) => Sieve::Text(finder(&a)),
            _ if !asn.is_empty() => Sieve::Text(finder(&format!(" {asn} ["))),
            // no slash after it: a request may name the site twice ("shop.examplehttps://shop.example/")
            _ if !host.is_empty() => Sieve::Text(finder(&format!(" {host}"))),
            _ if !path.is_empty() => Sieve::Text(finder(&path)),
            _ if !act.is_empty() => Sieve::Text(finder(&format!(" {act} \""))),
            _ if !text.is_empty() => Sieve::AnyCase(finder(&text)),
            _ if !cc.is_empty() => pattern(format!(r"\]: [^\s]+ {} ", regex::escape(&cc)))?,
            (_, Some((_, rx))) => pattern(format!(r"\] [^\s]+ {rx} "))?,
            _ => Sieve::All,
        };
        let text = (!text.is_empty()).then(|| finder(&text));
        Ok(Filter { ip, cc, asn, host, path, act, text, from, to, status: status.map(|s| s.0), sieve })
    }

    /// `own`: the server's own addresses, whose requests are shown only when one of them is asked for.
    fn fits(&self, e: &Event, raw: &[u8], own: &[&str]) -> bool {
        let who = match &self.ip {
            None => !own.contains(&&*e.ip),
            Some(Who::One(ip)) => *e.ip == **ip,
            Some(Who::Net(n)) => e.ip.parse::<IpAddr>().is_ok_and(|a| n.contains(a)),
        };
        let same = |want: &str, have: &str| want.is_empty() || want == have;
        who && same(&self.cc, &e.cc)
            && same(&self.asn, &e.asn)
            && same(&self.host, &e.host)
            && same(&self.act, &e.act)
            && self.status.is_none_or(|(a, b)| (a..=b).contains(&e.st))
            && self.from.is_none_or(|t| e.ts >= t)
            && self.to.is_none_or(|t| e.ts <= t)
            && (self.path.is_empty() || e.path.contains(&self.path) || (!e.query.is_empty() && format!("{}?{}", e.path, e.query).contains(&self.path)))
            && self.text.as_ref().is_none_or(|t| t.find(&raw.to_ascii_lowercase()).is_some())
    }

    fn ends_before(&self, t: Option<f64>) -> bool {
        matches!((self.from, t), (Some(from), Some(t)) if t < from - SLACK)
    }

    fn starts_after(&self, t: Option<f64>) -> bool {
        matches!((self.to, t), (Some(to), Some(t)) if t > to + SLACK)
    }
}

/// The lines of a block that pass the sieve, in the order of the file.
fn candidates(data: &[u8], sieve: &Sieve) -> Vec<Range<usize>> {
    let lowered = matches!(sieve, Sieve::AnyCase(_)).then(|| data.to_ascii_lowercase());
    let hay = lowered.as_deref().unwrap_or(data);
    let (mut out, mut pos) = (Vec::new(), 0);
    while pos < hay.len() {
        let at = match sieve {
            Sieve::All => Some(pos),
            Sieve::Text(f) | Sieve::AnyCase(f) => f.find(&hay[pos..]).map(|i| pos + i),
            Sieve::Pattern(rx) => rx.find_at(hay, pos).map(|m| m.start()),
        };
        let Some(at) = at else { break };
        let start = memchr::memrchr(b'\n', &data[..at]).map_or(0, |i| i + 1);
        let end = memchr::memchr(b'\n', &data[at..]).map_or(data.len(), |i| at + i);
        out.push(start..end);
        pos = end + 1;
    }
    out
}

// ---------- the files ----------

enum Stop {
    /// the time is up
    Late,
    Unreadable(std::io::Error),
}

impl From<std::io::Error> for Stop {
    fn from(e: std::io::Error) -> Stop {
        Stop::Unreadable(e)
    }
}

/// The time of the first and of the last line of a block.
fn edges(data: &[u8]) -> (Option<f64>, Option<f64>) {
    let first = &data[..memchr::memchr(b'\n', data).unwrap_or(data.len())];
    let body = data.strip_suffix(b"\n").unwrap_or(data);
    (raw_ts(first), raw_ts(&body[memchr::memrchr(b'\n', body).map_or(0, |i| i + 1)..]))
}

struct Search<'a> {
    filter: Filter,
    own: Vec<&'a str>,
    end: Instant,
    names: Interner,
    /// newest first
    found: Vec<Event>,
    need: usize,
}

impl Search<'_> {
    fn event(&mut self, raw: &[u8]) -> Option<Event> {
        parse_bytes(raw, &mut self.names).filter(|e| self.filter.fits(e, raw, &self.own))
    }

    /// Reads a plain file from its end. `true`: past the start of the time asked for, older files need no look.
    fn plain(&mut self, path: &str) -> Result<bool, Stop> {
        let f = File::open(path)?;
        let mut pos = f.metadata()?.len();
        let mut carry: Vec<u8> = Vec::new();
        while pos > 0 && self.found.len() < self.need {
            if Instant::now() > self.end {
                return Err(Stop::Late);
            }
            let from = pos.saturating_sub(BLOCK);
            let mut data = vec![0; (pos - from) as usize];
            f.read_exact_at(&mut data, from)?;
            data.append(&mut carry);
            pos = from;
            let mut body = 0;
            if from > 0 {
                let Some(i) = memchr::memchr(b'\n', &data) else {
                    carry = data;
                    continue;
                };
                carry = data[..i].to_vec();
                body = i + 1;
            }
            let data = &data[body..];
            if data.is_empty() {
                continue;
            }
            let (first, last) = edges(data);
            if self.filter.ends_before(last) {
                return Ok(true);
            }
            if self.filter.starts_after(first) {
                continue;
            }
            for line in candidates(data, &self.filter.sieve).into_iter().rev() {
                if let Some(e) = self.event(&data[line]) {
                    self.found.push(e);
                    if self.found.len() >= self.need {
                        break;
                    }
                }
            }
            if self.filter.ends_before(first) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// A compressed file can only be read from its start: the newest requests are kept as it goes on.
    fn packed(&mut self, path: &str) -> Result<(), Stop> {
        let need = self.need - self.found.len();
        let mut kept: VecDeque<Event> = VecDeque::new();
        let mut unpacked = flate2::read::MultiGzDecoder::new(File::open(path)?);
        let mut data: Vec<u8> = Vec::new();
        loop {
            if Instant::now() > self.end {
                return Err(Stop::Late);
            }
            let more = unpacked.by_ref().take(BLOCK_GZ).read_to_end(&mut data)? > 0;
            let whole = if more { memchr::memrchr(b'\n', &data).map_or(0, |i| i + 1) } else { data.len() };
            if whole > 0 {
                let block = &data[..whole];
                let (first, last) = edges(block);
                if self.filter.starts_after(first) {
                    break;
                }
                if !self.filter.ends_before(last) {
                    for line in candidates(block, &self.filter.sieve) {
                        if let Some(e) = self.event(&block[line]) {
                            if kept.len() == need {
                                kept.pop_front();
                            }
                            kept.push_back(e);
                        }
                    }
                }
                data.drain(..whole);
            }
            if !more {
                break;
            }
        }
        self.found.extend(kept.into_iter().rev());
        Ok(())
    }

    /// Goes through the files. `true`: the time was up before the end.
    fn run(&mut self, log: &str) -> bool {
        let files = std::iter::once(log.to_string()).chain(crate::collector::rotated_files(log));
        for path in files {
            if self.found.len() >= self.need {
                break;
            }
            let Ok(written) = std::fs::metadata(&path).and_then(|m| m.modified()) else { continue };
            if self.filter.ends_before(written.duration_since(SystemTime::UNIX_EPOCH).ok().map(|d| d.as_secs_f64())) {
                break;
            }
            let done = if !path.ends_with(".gz") {
                self.plain(&path)
            } else {
                self.packed(&path).map(|_| false)
            };
            match done {
                Ok(true) => break,
                Ok(false) => {}
                Err(Stop::Late) => return true,
                Err(Stop::Unreadable(e)) => eprintln!("serverperimeter: history: {path}: {e}"),
            }
        }
        false
    }
}

fn slot() -> Option<tokio::sync::SemaphorePermit<'static>> {
    let end = Instant::now() + WAIT;
    loop {
        if let Ok(p) = SLOTS.try_acquire() {
            return Some(p);
        }
        if Instant::now() > end {
            return None;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The newest `limit` requests that fit, oldest first, and whether there may be more. `q` has the names of the
/// address (`ip`, `cc`, `asn`, `host`, `path`, `act`, `status`, `q`, `from`, `to`). It blocks, for up to a minute.
pub fn search(app: &App, q: &Args, limit: usize) -> Result<(Vec<Event>, bool), (u16, String)> {
    let filter = Filter::read(q).map_err(|e| (400, e))?;
    let _slot = slot().ok_or_else(|| (503, "Başka history sorguları sürüyor; biraz sonra tekrar deneyin.".to_string()))?;
    let mut s = Search { filter, own: app.log.own_ips(), end: Instant::now() + BUDGET, names: Interner::default(), found: Vec::new(), need: limit + 1 };
    let late = s.run(app.cfg.get("log_file"));
    let more = s.found.len() > limit;
    s.found.truncate(limit);
    s.found.reverse();
    Ok((s.found, late || more))
}

// ---------- the table ----------

const COLUMNS: &str = "time,ts,ip,cc,via,asn,fe,st,bytes,ms,method,host,path,query,ua,fp,act,al\r\n";

/// A text cell. Visitors choose what is in it: one that a spreadsheet would run as a formula gets a `'` before it.
fn cell(out: &mut String, s: &str) {
    let formula = s.starts_with(['=', '+', '@', '\t', '\r']) || (s.starts_with('-') && s.len() > 1);
    let quoted = s.contains([',', '"', '\r', '\n']);
    if quoted {
        out.push('"');
    }
    if formula {
        out.push('\'');
    }
    if quoted {
        out.push_str(&s.replace('"', "\"\""));
        out.push('"');
    } else {
        out.push_str(s);
    }
}

fn table(events: &[Event]) -> String {
    use std::fmt::Write;
    let tz = jiff::tz::TimeZone::system();
    // the mark at the start tells spreadsheets that it is UTF-8
    let mut out = String::with_capacity(events.len() * 256 + 128);
    out.push('\u{feff}');
    out.push_str(COLUMNS);
    for e in events {
        let time = jiff::Timestamp::from_second(e.ts.floor() as i64).unwrap_or_default().to_zoned(tz.clone());
        let _ = write!(out, "{},{:?}", time.strftime("%Y-%m-%d %H:%M:%S"), e.ts);
        let text = |out: &mut String, list: &[&str]| {
            for s in list {
                out.push(',');
                cell(out, s);
            }
        };
        text(&mut out, &[&e.ip, &e.cc, &e.via, &e.asn, &e.fe]);
        let _ = write!(out, ",{},{},{}", e.st, e.bytes, e.ms);
        text(&mut out, &[&e.method, &e.host, &e.path, &e.query, &e.ua, &e.fp, &e.act, &e.al]);
        out.push_str("\r\n");
    }
    out
}

// ---------- requests ----------

pub fn routes() -> axum::Router<Arc<App>> {
    axum::Router::new()
        .route("/api/history", get(api_history))
        .route("/api/history.csv", get(api_table))
        .route("/api/ipspace", get(|State(app): State<Arc<App>>, req: Request| answer(app, req, traffic::ipspace_now)))
        .route("/api/graph", get(|State(app): State<Arc<App>>, req: Request| answer(app, req, traffic::graph_now)))
        .route("/api/heatmap", get(|State(app): State<Arc<App>>, req: Request| answer(app, req, traffic::heatmap_now)))
        .route("/api/asn/{asn}", get(|State(app): State<Arc<App>>, Part(asn): Part<String>, req: Request| answer(app, req, move |app, q| traffic::operator(app, &asn, q))))
        .route("/api/ip/{ip}", get(api_ip))
}

fn reply(status: u16, v: &Value) -> Response<Body> {
    auth::json(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), v)
}

fn args(req: &Request) -> Args {
    axum::extract::Query::<Args>::try_from_uri(req.uri()).map(|q| q.0).unwrap_or_default()
}

fn forbidden() -> Response<Body> {
    reply(403, &json!({"ok": false, "err": "Bu işlem için yetkiniz yok"}))
}

fn broken(e: impl std::fmt::Display) -> Response<Body> {
    reply(500, &json!({"ok": false, "err": e.to_string()}))
}

/// Runs `work` off the async threads and sends what it says.
async fn answer(app: Arc<App>, req: Request, work: impl FnOnce(&App, &Args) -> (u16, Value) + Send + 'static) -> Response<Body> {
    if crate::limited(&req) {
        return forbidden();
    }
    let q = args(&req);
    match tokio::task::spawn_blocking(move || work(&app, &q)).await {
        Ok((status, v)) => reply(status, &v),
        Err(e) => broken(e),
    }
}

fn limit(q: &Args, most: usize) -> usize {
    q.get("limit").and_then(|v| v.trim().parse::<i64>().ok()).unwrap_or(500).clamp(1, most as i64) as usize
}

async fn api_history(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    answer(app, req, |app, q| match search(app, q, limit(q, 5000)) {
        Ok((events, more)) => (200, json!({"events": events.iter().map(Event::json).collect::<Vec<_>>(), "truncated": more})),
        Err((status, e)) => (status, json!({"err": e})),
    })
    .await
}

async fn api_table(State(app): State<Arc<App>>, req: Request) -> Response<Body> {
    if crate::limited(&req) {
        return forbidden();
    }
    let q = args(&req);
    match tokio::task::spawn_blocking(move || search(&app, &q, limit(&q, 100_000)).map(|(events, more)| (table(&events), more))).await {
        Ok(Ok((text, more))) => crate::by_rust(
            Response::builder()
                .header("Content-Type", "text/csv; charset=utf-8")
                .header("Content-Disposition", format!("attachment; filename=\"hpm-history-{}.csv\"", jiff::Zoned::now().strftime("%Y%m%d-%H%M%S")))
                .header("X-SP-Truncated", if more { "1" } else { "0" })
                .body(Body::from(text))
                .expect("plain headers"),
        ),
        Ok(Err((status, e))) => reply(status, &json!({"err": e})),
        Err(e) => broken(e),
    }
}

async fn api_ip(State(app): State<Arc<App>>, Part(ip): Part<String>, req: Request) -> Response<Body> {
    if crate::limited(&req) {
        return forbidden();
    }
    let Ok(ip) = ip.trim().parse::<IpAddr>() else { return reply(400, &json!({"err": "geçersiz IP"})) };
    let m = crate::minutes_or(args(&req).get("m").map(String::as_str), 60);
    let worker = app.clone();
    // its name and its reports come from outside, and are asked for while the requests are counted
    let (seen, (name, reports)) = tokio::join!(tokio::task::spawn_blocking(move || traffic::address(&worker, ip, m)), crate::ipprofile::ip_info(&app, ip));
    match seen {
        Ok(Ok(mut v)) => {
            v["rdns"] = json!(name);
            v["abuse"] = reports;
            reply(200, &v)
        }
        Ok(Err(e)) => broken(e),
        Err(e) => broken(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args_of(list: &[(&str, &str)]) -> Args {
        list.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn history_filters() {
        assert_eq!(parse_time(Some(&" 1798156801.5 ".into())), Ok(Some(1798156801.5)));
        let day = parse_time(Some(&"2026-12-25".into())).unwrap().unwrap();
        for (text, more) in [("2026-12-25 10:30", 37800.0), ("2026-12-25T10:30:05", 37805.0)] {
            assert_eq!(parse_time(Some(&text.into())).unwrap().unwrap() - day, more, "{text}");
        }
        assert!(parse_time(Some(&"yesterday".into())).unwrap_err().starts_with("geçersiz zaman: yesterday (epoch"));
        assert_eq!((parse_status("5xx").unwrap().0, parse_status("-1").unwrap().0, parse_status("403").unwrap().0), ((500, 599), (-1, -1), (403, 403)));
        assert!(parse_status("6xx").is_none() && parse_status("4000").is_none() && parse_status("-").is_none() && parse_status("ok").is_none());

        let line = |ip: &str, cc: &str, st: i32, target: &str, tail: &str| format!(r#"haproxy[1]: {ip} {cc} cf AS9 [25/Dec/2026:00:00:01.250] web {st} 1 2 "GET {target}" "UA-x" f - "-"{tail}"#);
        let lines = [
            line("192.0.2.7", "TR", 200, "a.com/x?q=1", ""),
            line("192.0.2.71", "DE", 503, "a.comhttps://a.com/y", ""),
            line("-", "--", 400, "b.com/", " 192.0.2.7"),
            line("10.0.0.1", "TR", 200, "b.com/own", ""),
        ];
        let data = lines.join("\n") + "\n";
        let hits = |q: &[(&str, &str)]| {
            let f = Filter::read(&args_of(q)).unwrap();
            candidates(data.as_bytes(), &f.sieve)
                .into_iter()
                .filter(|r| parse_bytes(&data.as_bytes()[r.clone()], &mut Interner::default()).is_some_and(|e| f.fits(&e, &data.as_bytes()[r.clone()], &["10.0.0.1"])))
                .map(|r| lines.iter().position(|l| *l == data[r.clone()]).unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(hits(&[]), [0, 1, 2], "the server's own request only when asked for");
        assert_eq!(hits(&[("ip", "10.0.0.1")]), [3]);
        assert_eq!(hits(&[("ip", "192.0.2.7")]), [0, 2], "also where the address is only at the end of the line");
        assert_eq!(hits(&[("ip", "192.0.2.0/24")]), [0, 1, 2]);
        assert_eq!(hits(&[("ip", "192.0.2.64/26")]), [1]);
        assert_eq!(hits(&[("host", "A.com")]), [0, 1]);
        assert_eq!(hits(&[("status", "5xx")]), [1]);
        assert_eq!(hits(&[("cc", "tr")]), [0]);
        assert_eq!(hits(&[("asn", "9"), ("path", "x?q")]), [0]);
        assert_eq!(hits(&[("q", "ua-X"), ("status", "200")]), [0]);
        assert_eq!(hits(&[("to", "100")]), [0; 0]);
    }

    #[test]
    fn history_reads_newest_first_across_files() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("gw-history-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("haproxy.log").to_string_lossy().into_owned();
        let lines = |range: Range<usize>| -> String {
            range.map(|i| format!("haproxy[1]: 192.0.2.{} TR cf AS9 [25/Dec/2026:{:02}:{:02}:{:02}.000] web 200 1 2 \"GET a.com/{i}\" \"{}\" f - \"-\"\n", i % 3, i / 3600, i / 60 % 60, i % 60, "x".repeat(200))).collect()
        };
        let mut gz = flate2::write::GzEncoder::new(File::create(format!("{log}-20261225.gz")).unwrap(), flate2::Compression::fast());
        gz.write_all(lines(0..20_000).as_bytes()).unwrap();
        gz.finish().unwrap();
        std::fs::write(&log, lines(20_000..30_000)).unwrap();
        let run = |q: &[(&str, &str)], need: usize| {
            let mut s = Search { filter: Filter::read(&args_of(q)).unwrap(), own: Vec::new(), end: Instant::now() + BUDGET, names: Interner::default(), found: Vec::new(), need };
            assert!(!s.run(&log));
            s.found.iter().map(|e| e.path[1..].parse::<usize>().unwrap()).collect::<Vec<_>>()
        };
        let all = run(&[], usize::MAX);
        assert_eq!(all, (0..30_000).rev().collect::<Vec<_>>(), "every line once, whatever the blocks cut");
        assert_eq!(run(&[("ip", "192.0.2.1")], 4000), (0..30_000).rev().filter(|i| i % 3 == 1).take(4000).collect::<Vec<_>>());
        let at = |i: usize| (1798156800 + i).to_string();
        assert_eq!(run(&[("from", &at(19_990)), ("to", &at(20_005))], usize::MAX), (19_990..=20_005).rev().collect::<Vec<_>>());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn history_table_cells() {
        let show = |s: &str| {
            let mut out = String::new();
            cell(&mut out, s);
            out
        };
        assert_eq!((show("a b"), show("-"), show("-1+2"), show("=A1,\"x\"")), ("a b".into(), "-".into(), "'-1+2".into(), "\"'=A1,\"\"x\"\"\"".to_string()));
    }
}
