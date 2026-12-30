//! Request log → the last 60 minutes of requests in memory, counters per second, and per minute and site.
//!
//! Lines come in three generations, all are read:
//!   new : IP CC via ASN [ts] fe st bytes ms "METHOD host/path?q" "UA" fp act "al" [ci] [ref]
//!   mid : IP CC via [ts] fe st bytes ms "METHOD host/path?q" "UA"
//!   old : IP via [ts] fe st bytes ms "METHOD host/path?q" "UA"
//! Missing fields: cc "--", asn/fp/act/al/ref "-".

use regex::Regex;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use crate::lock::{Mutex, MutexGuard};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use crate::livecount::Counters;

/// seconds kept in memory
pub const WINDOW: f64 = 3600.0;
pub const MAX_EVENTS: usize = 2_000_000;
/// tolerance for the order in which syslog writes lines
const SKEW: f64 = 2.0;
const BLOCK: usize = 4 << 20;

pub const BAN_ACTS: [&str; 14] = ["ban", "abuse", "feed", "trap", "lock", "rdns", "ua", "uatp", "bot", "fp", "asn", "cc", "url", "gfake"];

pub type Sym = Arc<str>;

#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub ts: f64,
    pub st: i32,
    pub ms: i64,
    pub bytes: i64,
    pub ip: Sym,
    pub cc: Sym,
    pub via: Sym,
    pub asn: Sym,
    pub fe: Sym,
    pub method: Sym,
    pub host: Sym,
    pub path: Box<str>,
    pub query: Box<str>,
    pub ua: Sym,
    pub fp: Sym,
    pub act: Sym,
    pub al: Sym,
    pub referer: Sym,
}

impl Event {
    /// The request as the interface receives it.
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "ts": self.ts, "ip": &*self.ip, "cc": &*self.cc, "via": &*self.via, "asn": &*self.asn, "fe": &*self.fe, "st": self.st,
            "bytes": self.bytes, "ms": self.ms, "method": &*self.method, "host": &*self.host, "path": &*self.path, "query": &*self.query,
            "ua": &*self.ua, "fp": &*self.fp, "act": &*self.act, "al": &*self.al, "ref": &*self.referer,
        })
    }
    /// When the request finished, which is when it was logged: the file is in this order.
    pub fn done(&self) -> f64 {
        if self.ms > 0 {
            self.ts + self.ms as f64 / 1000.0
        } else {
            self.ts
        }
    }
}

/// Repeated values (addresses, sites, user agents) are stored once.
#[derive(Default)]
pub struct Interner(HashSet<Sym>);

impl Interner {
    fn get(&mut self, s: &str) -> Sym {
        if let Some(v) = self.0.get(s) {
            return v.clone();
        }
        if self.0.len() > 300_000 {
            self.0.clear();
        }
        let v: Sym = Arc::from(s);
        self.0.insert(v.clone());
        v
    }
}

static LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"haproxy\[\d+\]: (?:message repeated \d+ times: \[ )?(?P<pre>[^\[\]"]+) \[(?P<ts>\d\d/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d(?:\.\d+)?)\] "#,
        r#"(?P<fe>\S+) (?P<st>-?\d+) (?P<bytes>-?\d+) (?P<ms>-?\d+) "(?P<req>.*?)" "(?P<ua>.*?)""#,
        r#"(?: (?P<fp>\S+) (?P<act>\S+) "(?P<al>[^"]*)")?(?: (?P<ci>[0-9a-fA-F.:]+))?(?: (?P<ref>[^\s"]+))?\s*$"#
    ))
    .expect("log line pattern")
});

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468
}

/// "17/Nov/2026:22:26:38.860" (HAProxy writes UTC) → seconds since 1970.
pub fn parse_ts(s: &str) -> Option<f64> {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let b = s.as_bytes();
    if b.len() < 20 || !s.is_ascii() {
        return None;
    }
    let day: i64 = s[0..2].parse().ok()?;
    let month = MONTHS.iter().position(|m| *m == &s[3..6])? as i64 + 1;
    let year: i64 = s[7..11].parse().ok()?;
    let hour: i64 = s[12..14].parse().ok()?;
    let minute: i64 = s[15..17].parse().ok()?;
    let second: f64 = s[18..].parse().ok()?;
    Some((days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60) as f64 + second)
}

/// rsyslog may write equal lines that follow each other once more only, as `message repeated 4 times: [ … ]`
/// (`$RepeatedMsgReduction`, on by default on Ubuntu).
const REPEATED: &[u8] = b"]: message repeated ";

/// For how many requests a line stands.
pub fn repeats(line: &[u8]) -> usize {
    let Some(i) = memchr::memmem::find(&line[..line.len().min(200)], REPEATED) else { return 1 };
    let digits = line[i + REPEATED.len()..].iter().take(7).take_while(|b| b.is_ascii_digit());
    digits.fold(0, |n, b| n * 10 + usize::from(b - b'0')).max(1)
}

/// The time stamp of a raw line without parsing the rest.
pub fn raw_ts(line: &[u8]) -> Option<f64> {
    let mut i = find(line, b"]: ")?;
    if line[i..].starts_with(REPEATED) {
        i += find(&line[i..], b": [ ")? + 4;
    }
    let j = i + find(&line[i..], b" [")?;
    let end = (j + 26).min(line.len());
    let s = std::str::from_utf8(&line[j + 2..end]).ok()?;
    parse_ts(s.split(']').next()?)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// One log line → a request; `None` when the line is not a request.
pub fn parse_line(line: &str, names: &mut Interner) -> Option<Event> {
    let line = if memchr::memmem::find(line.as_bytes(), REPEATED).is_some() { line.trim_end().strip_suffix(']').unwrap_or(line) } else { line };
    let m = LINE_RE.captures(line)?;
    let pre: Vec<&str> = m.name("pre")?.as_str().split_whitespace().collect();
    let (mut ip, cc, via, asn) = match pre.as_slice() {
        [ip, cc, via, asn] => (*ip, *cc, *via, *asn),
        [ip, cc, via] => (*ip, *cc, *via, "-"),
        [ip, via] => (*ip, "--", *via, "-"),
        _ => return None,
    };
    if ip == "-" {
        // A request that could not be parsed (<BADREQ>, a connection cut early): the rules did not run, so the
        // visitor address is empty; the connection address at the end of the line stands in.
        if let Some(ci) = m.name("ci") {
            ip = ci.as_str();
        }
    }
    let ts = parse_ts(m.name("ts")?.as_str())?;
    let req = m.name("req")?.as_str();
    let (method, rest) = req.split_once(' ').unwrap_or((req, ""));
    let owned;
    let (host, uri): (&str, &str) = if method.starts_with('<') {
        ("-", rest)
    } else {
        match rest.find('/') {
            Some(i) if rest[i..].starts_with("//") && (rest[..i].ends_with("http:") || rest[..i].ends_with("https:")) => {
                // absolute form ("GET http://host/path", and HTTP/2 on HAProxy 2.x): host + "https://host/path"
                let host = &rest[..rest[..i].rfind("http").unwrap_or(0)];
                let after = &rest[i + 2..];
                let uri = &after[after.find(['/', '?']).unwrap_or(after.len())..];
                if uri.starts_with('/') {
                    (host, uri)
                } else {
                    owned = format!("/{uri}");
                    (host, owned.as_str())
                }
            }
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        }
    };
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    let fp = m.name("fp").map(|x| x.as_str());
    let opt = |name: &str| if fp.is_some() { m.name(name).map_or("-", |x| x.as_str()) } else { "-" };
    Some(Event {
        ts,
        st: m.name("st")?.as_str().parse().ok()?,
        bytes: m.name("bytes")?.as_str().parse().ok()?,
        ms: m.name("ms")?.as_str().parse().ok()?,
        ip: names.get(ip),
        cc: names.get(cc),
        via: names.get(via),
        asn: names.get(asn),
        fe: names.get(m.name("fe")?.as_str()),
        method: names.get(method),
        host: names.get(host),
        path: path.into(),
        query: query.into(),
        ua: names.get(m.name("ua")?.as_str()),
        fp: names.get(fp.unwrap_or("-")),
        act: names.get(opt("act")),
        al: names.get(opt("al")),
        referer: names.get(m.name("ref").map_or("-", |x| x.as_str())),
    })
}

pub fn parse_bytes(raw: &[u8], names: &mut Interner) -> Option<Event> {
    parse_line(&String::from_utf8_lossy(raw), names)
}

/// Every request of these lines, in their order.
pub fn requests<'a>(data: &'a [u8], names: &'a mut Interner) -> impl Iterator<Item = Event> + 'a {
    data.split(|b| *b == b'\n').filter(|l| !l.is_empty()).filter_map(|l| parse_bytes(l, names).map(|e| std::iter::repeat_n(e, repeats(l)))).flatten()
}

// ---------------- state ----------------

/// total, 2xx, 3xx, 4xx without 403, 403, 5xx, blocked, asked to verify, rate limited
pub type SecondCounts = [u32; 9];
/// total, 4xx without 403, 403, 5xx, asked to verify, sum of response times
pub type MinuteCounts = [i64; 6];

#[derive(Default)]
struct Inner {
    events: VecDeque<Arc<Event>>,
    /// Requests from the server's own addresses: kept out of the statistics, shown on the Server screen only.
    own: VecDeque<Arc<Event>>,
    seconds: HashMap<i64, SecondCounts>,
    pending: HashMap<(i64, String), MinuteCounts>,
    /// Last minute already in `minute_stats`; later arrivals for it are not counted twice.
    flushed_upto: i64,
    last_prune: f64,
}

pub struct Collector {
    inner: Mutex<Inner>,
    counters: Mutex<Counters>,
    own_ips: HashSet<String>,
    /// New requests as they are read; a listener that falls 5000 behind loses the oldest.
    live: tokio::sync::broadcast::Sender<Arc<Event>>,
    /// Set once the last hour of the log has been read back at the start.
    caught_up: std::sync::atomic::AtomicBool,
}

fn now() -> f64 {
    crate::db::now()
}

fn count(inner: &mut Inner, e: &Event) {
    let s = e.ts.floor() as i64;
    let c = inner.seconds.entry(s).or_default();
    c[0] += 1;
    match e.st {
        200..=299 => c[1] += 1,
        300..=399 => c[2] += 1,
        403 => c[4] += 1,
        400..=499 => c[3] += 1,
        500.. => c[5] += 1,
        _ => {}
    }
    let act: &str = &e.act;
    if BAN_ACTS.contains(&act) {
        c[6] += 1;
    } else if act == "chal" {
        c[7] += 1;
    } else if act == "rl" {
        c[8] += 1;
    }
    let minute = s - s.rem_euclid(60);
    if minute <= inner.flushed_upto {
        return;
    }
    let host: String = e.host.chars().take(200).collect();
    let r = inner.pending.entry((minute, host)).or_default();
    r[0] += 1;
    match e.st {
        403 => r[2] += 1,
        400..=499 => r[1] += 1,
        500.. => r[3] += 1,
        _ => {}
    }
    if act == "chal" {
        r[4] += 1;
    }
    if e.ms > 0 {
        r[5] += e.ms;
    }
}

fn push(q: &mut VecDeque<Arc<Event>>, e: Arc<Event>, cap: usize) {
    if q.len() >= cap {
        q.pop_front();
    }
    q.push_back(e);
}

fn drop_old(q: &mut VecDeque<Arc<Event>>, limit: f64) {
    while q.front().is_some_and(|e| e.done() < limit) {
        q.pop_front();
    }
}

/// The server's own addresses: the configured one, loopback, and what the interfaces carry.
pub fn own_addresses(server_ip: &str) -> HashSet<String> {
    let mut out: HashSet<String> = [server_ip, "127.0.0.1", "::1"].iter().map(|s| s.to_string()).collect();
    for line in std::fs::read_to_string("/proc/net/if_inet6").unwrap_or_default().lines() {
        if let Some(a) = line.split_whitespace().next().and_then(|h| u128::from_str_radix(h, 16).ok()) {
            let a = std::net::Ipv6Addr::from(a).to_string();
            if !a.starts_with("fe80") {
                out.insert(a);
            }
        }
    }
    let mut prev: Option<&str> = None;
    let trie = std::fs::read_to_string("/proc/net/fib_trie").unwrap_or_default();
    for line in trie.lines() {
        let s = line.trim();
        if let Some(a) = s.strip_prefix("|--") {
            prev = Some(a.trim());
        } else if s.contains("/32 host LOCAL") {
            if let Some(a) = prev {
                out.insert(a.to_string());
            }
        }
    }
    out
}

impl Collector {
    pub fn new(own_ips: HashSet<String>, flushed_upto: i64) -> Collector {
        Collector { inner: Mutex::new(Inner { flushed_upto, ..Inner::default() }), counters: Mutex::default(), own_ips, live: tokio::sync::broadcast::channel(5000).0, caught_up: Default::default() }
    }

    /// The last hour of the log is in memory: `window` answers for the whole of it.
    pub fn caught_up(&self) -> bool {
        self.caught_up.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<Arc<Event>> {
        self.live.subscribe()
    }

    /// The newest `n` requests, oldest first.
    pub fn recent(&self, n: usize) -> Vec<Arc<Event>> {
        let g = self.lock();
        g.events.iter().skip(g.events.len().saturating_sub(n)).cloned().collect()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn ingest(&self, batch: Vec<Event>) {
        let limit = now() - WINDOW - SKEW;
        let mut fresh = Vec::with_capacity(batch.len());
        let mut g = self.lock();
        for e in batch {
            let e = Arc::new(e);
            if self.own_ips.contains(&*e.ip) {
                push(&mut g.own, e, 200_000);
            } else {
                count(&mut g, &e);
                push(&mut g.events, e.clone(), MAX_EVENTS);
                fresh.push(e);
            }
        }
        drop_old(&mut g.events, limit);
        drop_old(&mut g.own, limit);
        drop(g);
        {
            let mut c = self.counters();
            fresh.iter().for_each(|e| c.add(e));
        }
        for e in fresh {
            // an error only says that nobody listens
            let _ = self.live.send(e);
        }
    }

    fn housekeep(&self) {
        let t = now();
        let mut g = self.lock();
        if t - g.last_prune < 5.0 {
            return;
        }
        g.last_prune = t;
        drop_old(&mut g.events, t - WINDOW - SKEW);
        let old = t as i64 - WINDOW as i64 - 600;
        g.seconds.retain(|s, _| *s >= old);
    }

    /// Requests of the last `minutes` (1..60), oldest first.
    pub fn window(&self, minutes: i64) -> Vec<Arc<Event>> {
        let minutes = minutes.clamp(1, 60);
        let cutoff = now() - minutes as f64 * 60.0;
        let g = self.lock();
        if minutes >= 60 {
            return g.events.iter().filter(|e| e.ts >= cutoff).cloned().collect();
        }
        let limit = cutoff - SKEW;
        let mut out = Vec::new();
        for e in g.events.iter().rev() {
            if e.ts >= cutoff {
                out.push(e.clone());
            } else if e.done() < limit {
                break;
            }
        }
        out.reverse();
        out
    }

    /// Requests of the last `minutes` that came from the server's own addresses, oldest first.
    pub fn own_window(&self, minutes: i64) -> Vec<Arc<Event>> {
        let cutoff = now() - minutes.clamp(1, 60) as f64 * 60.0;
        self.lock().own.iter().filter(|e| e.ts >= cutoff).cloned().collect()
    }

    pub fn touch(&self) {
        drop(self.inner.lock());
    }

    pub fn own_ips(&self) -> Vec<&str> {
        let mut v: Vec<&str> = self.own_ips.iter().map(String::as_str).collect();
        v.sort_unstable();
        v
    }

    /// Counters of every second from `t0` on.
    pub fn second_counts(&self, t0: i64) -> Vec<(i64, SecondCounts)> {
        self.lock().seconds.iter().filter(|(s, _)| **s >= t0).map(|(s, c)| (*s, *c)).collect()
    }

    pub fn counters(&self) -> MutexGuard<'_, Counters> {
        self.counters.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Requests that began between the two times, oldest first, and from when on they are all in memory.
    pub fn span(&self, from: f64, to: f64) -> (Vec<Arc<Event>>, i64) {
        let since = self.counters().since;
        let g = self.lock();
        let mut out: Vec<Arc<Event>> = g.events.iter().rev().take_while(|e| e.done() >= from - SKEW).filter(|e| e.ts >= from && e.ts < to).cloned().collect();
        let first = g.events.front().map_or(0, |e| e.done() as i64);
        let kept = if g.events.len() >= MAX_EVENTS { first } else { since.max((now() - WINDOW) as i64) };
        drop(g);
        out.reverse();
        (out, kept)
    }

    pub fn len(&self) -> usize {
        self.lock().events.len()
    }

    /// Finished minutes, taken out for writing to `minute_stats` (`force`: the running minute too).
    pub fn take_minutes(&self, force: bool) -> Vec<((i64, String), MinuteCounts)> {
        let cur = now() as i64 / 60 * 60;
        let mut g = self.lock();
        let keys: Vec<(i64, String)> = g.pending.keys().filter(|k| force || k.0 < cur).cloned().collect();
        keys.into_iter().filter_map(|k| g.pending.remove(&k).map(|v| (k, v))).collect()
    }

    /// Counters from `take_minutes` that could not be written.
    pub fn put_back(&self, rows: Vec<((i64, String), MinuteCounts)>) {
        let mut g = self.lock();
        for (k, v) in rows {
            g.pending.entry(k).or_default().iter_mut().zip(v).for_each(|(x, y)| *x += y);
        }
    }

    // ---------------- reading the file ----------------

    fn process(&self, buf: &mut Vec<u8>, names: &mut Interner) {
        let Some(cut) = buf.iter().rposition(|b| *b == b'\n') else { return };
        let batch: Vec<Event> = requests(&buf[..cut], names).collect();
        buf.drain(..=cut);
        if !batch.is_empty() {
            self.ingest(batch);
        }
    }

    /// Loads the last 60 minutes, then follows the file for good. Runs on its own thread.
    pub fn run(self: Arc<Self>, path: String) {
        let mut names = Interner::default();
        let (mut file, mut buf) = self.backfill(&path, &mut names);
        let mut rotated_since: Option<f64> = None;
        let mut chunk = vec![0u8; BLOCK];
        let pause = |ms| std::thread::sleep(Duration::from_millis(ms));
        loop {
            let Some(f) = file.as_mut() else {
                match File::open(&path) {
                    Ok(f) => {
                        file = Some(f);
                        buf.clear();
                    }
                    Err(_) => pause(1000),
                }
                continue;
            };
            match f.read(&mut chunk) {
                Ok(n) if n > 0 => {
                    buf.extend_from_slice(&chunk[..n]);
                    self.process(&mut buf, &mut names);
                    continue;
                }
                Ok(_) => {}
                Err(e) => {
                    eprintln!("serverperimeter: request log: {e}");
                    pause(1000);
                    continue;
                }
            }
            self.housekeep();
            let (Ok(on_disk), Ok(open)) = (std::fs::metadata(&path), f.metadata()) else {
                pause(250);
                continue;
            };
            if (on_disk.ino(), on_disk.dev()) != (open.ino(), open.dev()) {
                // logrotate made a new file; syslog may keep writing to the old one until it is told to reopen
                let t = now();
                if t - *rotated_since.get_or_insert(t) < 3.0 {
                    pause(250);
                    continue;
                }
                let _ = f.read_to_end(&mut buf);
                buf.push(b'\n');
                self.process(&mut buf, &mut names);
                file = None;
                rotated_since = None;
                eprintln!("serverperimeter: the request log was rotated, following the new file: {path}");
                continue;
            }
            rotated_since = None;
            if on_disk.size() < f.stream_position().unwrap_or(0) {
                // copytruncate
                let _ = f.seek(SeekFrom::Start(0));
                buf.clear();
                continue;
            }
            pause(250);
        }
    }

    fn backfill(&self, path: &str, names: &mut Interner) -> (Option<File>, Vec<u8>) {
        let cutoff = now() - WINDOW - SKEW;
        let mut events: Vec<Event> = Vec::new();
        let mut file = File::open(path).map_err(|_| eprintln!("serverperimeter: no request log yet: {path} (it is read once it exists)")).ok();
        let first = file.as_mut().and_then(first_ts);
        if first.map_or(true, |t| t > cutoff) {
            // the file starts inside the window: the end of the rotated file belongs to it too
            if let Some(p) = rotated_files(path).first() {
                match rotated_tail(p, cutoff, names) {
                    Ok(mut evs) => events.append(&mut evs),
                    Err(e) => eprintln!("serverperimeter: rotated log not read ({p}): {e}"),
                }
            }
        }
        let mut carry = Vec::new();
        if let Some(f) = file.as_mut() {
            let size = f.metadata().map_or(0, |m| m.len());
            let start = seek_time(f, size, cutoff, names);
            let mut data = Vec::with_capacity((size - start) as usize);
            let _ = f.seek(SeekFrom::Start(start));
            let _ = f.take(size - start).read_to_end(&mut data);
            let cut = data.iter().rposition(|b| *b == b'\n').map_or(0, |c| c + 1);
            carry = data.split_off(cut);
            let mut whole: &[u8] = &data;
            if start > 0 {
                // the seek landed inside a line
                whole = data.iter().position(|b| *b == b'\n').map_or(&[][..], |i| &data[i + 1..]);
            }
            events.extend(lines_events(whole, cutoff, names));
        }
        let n = events.len();
        {
            let mut c = self.counters();
            c.since = events.iter().map(|e| e.ts as i64).filter(|t| *t >= cutoff as i64).min().unwrap_or(now() as i64);
            events.iter().filter(|e| !self.own_ips.contains(&*e.ip)).for_each(|e| c.add(e));
        }
        {
            let mut g = self.lock();
            for e in events {
                let e = Arc::new(e);
                if self.own_ips.contains(&*e.ip) {
                    push(&mut g.own, e, 200_000);
                } else {
                    count(&mut g, &e);
                    push(&mut g.events, e, MAX_EVENTS);
                }
            }
        }
        eprintln!("serverperimeter: loaded {n} requests of the last 60 minutes");
        self.caught_up.store(true, std::sync::atomic::Ordering::Relaxed);
        (file, carry)
    }
}

fn lines_events(data: &[u8], cutoff: f64, names: &mut Interner) -> Vec<Event> {
    requests(data, names).filter(|e| e.done() >= cutoff).collect()
}

fn read_line(f: &mut File, out: &mut Vec<u8>) -> bool {
    out.clear();
    let mut b = [0u8; 4096];
    let start = f.stream_position().unwrap_or(0);
    loop {
        let n = f.read(&mut b).unwrap_or(0);
        if n == 0 {
            return !out.is_empty();
        }
        if let Some(i) = b[..n].iter().position(|c| *c == b'\n') {
            out.extend_from_slice(&b[..i]);
            let _ = f.seek(SeekFrom::Start(start + out.len() as u64 + 1));
            return true;
        }
        out.extend_from_slice(&b[..n]);
    }
}

fn first_ts(f: &mut File) -> Option<f64> {
    let _ = f.seek(SeekFrom::Start(0));
    let mut line = Vec::new();
    for _ in 0..200 {
        if !read_line(f, &mut line) {
            return None;
        }
        if let Some(t) = raw_ts(&line) {
            return Some(t);
        }
    }
    None
}

/// Binary search for a position near the first line that finished at `target` or later.
fn seek_time(f: &mut File, size: u64, target: f64, names: &mut Interner) -> u64 {
    let (mut lo, mut hi) = (0u64, size);
    let mut line = Vec::new();
    while hi - lo > 256 * 1024 {
        let mid = (lo + hi) / 2;
        let _ = f.seek(SeekFrom::Start(mid));
        read_line(f, &mut line);
        let mut t = None;
        for _ in 0..100 {
            if !read_line(f, &mut line) {
                break;
            }
            if let Some(e) = parse_bytes(&line, names) {
                t = Some(e.done());
                break;
            }
        }
        if t.map_or(true, |t| t >= target) {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    lo
}

/// Rotated copies of the log (`name-20261225`, `name.1`, with or without `.gz`), newest first.
pub(crate) fn rotated_files(path: &str) -> Vec<String> {
    let p = std::path::Path::new(path);
    let (Some(dir), Some(base)) = (p.parent(), p.file_name().and_then(|b| b.to_str())) else { return Vec::new() };
    let mut out: Vec<(std::time::SystemTime, String)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let rest = name.strip_prefix(base)?;
            let digits = rest.strip_prefix(['.', '-'])?.strip_suffix(".gz").unwrap_or(&rest[1..]);
            (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then_some(())?;
            Some((e.metadata().ok()?.modified().ok()?, e.path().to_string_lossy().into_owned()))
        })
        .collect();
    out.sort_by(|a, b| b.0.cmp(&a.0));
    out.into_iter().map(|(_, p)| p).collect()
}

fn rotated_tail(p: &str, cutoff: f64, names: &mut Interner) -> std::io::Result<Vec<Event>> {
    let mut f = File::open(p)?;
    if p.ends_with(".gz") {
        let mut data = Vec::new();
        flate2::read::MultiGzDecoder::new(f).read_to_end(&mut data)?;
        // only the end can be inside the window; skip whole megabytes whose last line is far older
        let mut from = 0;
        while data.len() - from > BLOCK {
            let block_end = from + BLOCK;
            let last = data[..block_end].iter().rposition(|b| *b == b'\n').unwrap_or(from);
            let prev = data[..last].iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
            if raw_ts(&data[prev..last]).is_some_and(|t| t < cutoff - 600.0) {
                from = last + 1;
            } else {
                break;
            }
        }
        return Ok(lines_events(&data[from..], cutoff, names));
    }
    let size = f.metadata()?.len();
    let start = seek_time(&mut f, size, cutoff, names);
    f.seek(SeekFrom::Start(start))?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;
    Ok(lines_events(&data, cutoff, names))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(line: &str) -> Option<Event> {
        parse_line(line, &mut Interner::default())
    }

    const NEW: &str = r#"Dec 25 03:00:01 host haproxy[123]: 203.0.113.9 TR cf AS9121 [25/Dec/2026:00:00:01.250] web~ 200 5120 37 "GET example.com/a/b?x=1&y=2" "Mozilla/5.0 (X11)" fp1a - "tr-TR" 172.70.1.1 https://ref.example/"#;

    #[test]
    fn time_stamps() {
        assert_eq!(parse_ts("01/Jan/1970:00:00:00"), Some(0.0));
        assert_eq!(parse_ts("25/Dec/2026:00:00:01.250"), Some(1798156801.25));
        assert_eq!(parse_ts("29/Feb/2028:23:59:59"), Some(1835481599.0));
        assert_eq!(parse_ts("25/Xyz/2026:00:00:01"), None);
        assert_eq!(raw_ts(NEW.as_bytes()), Some(1798156801.25));
    }

    #[test]
    fn newest_line_format() {
        let e = p(NEW).unwrap();
        assert_eq!((&*e.ip, &*e.cc, &*e.via, &*e.asn, &*e.fe), ("203.0.113.9", "TR", "cf", "AS9121", "web~"));
        assert_eq!((e.st, e.bytes, e.ms, e.ts), (200, 5120, 37, 1798156801.25));
        assert_eq!((&*e.method, &*e.host, &*e.path, &*e.query), ("GET", "example.com", "/a/b", "x=1&y=2"));
        assert_eq!((&*e.ua, &*e.fp, &*e.act, &*e.al, &*e.referer), ("Mozilla/5.0 (X11)", "fp1a", "-", "tr-TR", "https://ref.example/"));
        assert_eq!(e.done(), 1798156801.25 + 0.037);
    }

    #[test]
    fn lines_that_stand_for_several_requests() {
        let (head, rest) = NEW.split_once("]: ").unwrap();
        let line = format!("{head}]: message repeated 4 times: [ {rest}]");
        assert_eq!(p(&line), p(NEW));
        assert_eq!((repeats(line.as_bytes()), repeats(NEW.as_bytes()), raw_ts(line.as_bytes())), (4, 1, raw_ts(NEW.as_bytes())));
        let short = r#"haproxy[1]: message repeated 2 times: [ 198.51.100.2 DE direct AS1 [25/Dec/2026:00:00:02] web 403 10 0 "GET a.com/x" "x" f ban "-" 198.51.100.2 -]"#;
        assert_eq!((&*p(short).unwrap().referer, &*p(short).unwrap().act), ("-", "ban"));
        let all = format!("{NEW}\n{line}\n\nno request\n{NEW}");
        assert_eq!(requests(all.as_bytes(), &mut Interner::default()).count(), 6);
    }

    #[test]
    fn older_line_formats() {
        let mid = p(r#"haproxy[1]: 198.51.100.2 DE direct [25/Dec/2026:00:00:02] web 404 10 -1 "POST a.com/x" "curl/8""#).unwrap();
        assert_eq!((&*mid.cc, &*mid.asn, &*mid.fp, &*mid.act, &*mid.al, &*mid.referer), ("DE", "-", "-", "-", "-", "-"));
        assert_eq!((mid.ms, mid.done()), (-1, mid.ts));
        let old = p(r#"haproxy[1]: 198.51.100.2 direct [25/Dec/2026:00:00:02] web 200 10 5 "GET a.com" "x""#).unwrap();
        assert_eq!((&*old.cc, &*old.host, &*old.path, &*old.query), ("--", "a.com", "", ""));
    }

    #[test]
    fn unusual_requests() {
        let bad = p(r#"haproxy[1]: - -- - - [25/Dec/2026:00:00:02] web 400 0 -1 "<BADREQ>" "-" - - "-" 192.0.2.44"#).unwrap();
        assert_eq!((&*bad.ip, &*bad.method, &*bad.host, &*bad.path), ("192.0.2.44", "<BADREQ>", "-", ""));
        let abs = p(r#"haproxy[1]: 192.0.2.1 TR direct AS1 [25/Dec/2026:00:00:02] web 200 1 1 "GET a.comhttps://a.com/p?q=1" "x" f - "-""#).unwrap();
        assert_eq!((&*abs.host, &*abs.path, &*abs.query), ("a.com", "/p", "q=1"));
        let bare = p(r#"haproxy[1]: 192.0.2.1 TR direct AS1 [25/Dec/2026:00:00:02] web 200 1 1 "GET a.comhttp://a.com?q=1" "x" f - "-""#).unwrap();
        assert_eq!((&*bare.host, &*bare.path, &*bare.query), ("a.com", "/", "q=1"));
        let quote = p(r#"haproxy[1]: 192.0.2.1 TR direct AS1 [25/Dec/2026:00:00:02] web 200 1 1 "GET a.com/x" "say "hi" there" f ban "-""#).unwrap();
        assert_eq!((&*quote.ua, &*quote.act), (r#"say "hi" there"#, "ban"));
        assert!(p("Dec 25 03:00:01 host haproxy[123]: Proxy web started.").is_none());
        assert!(p(r#"haproxy[1]: a b c d e [25/Dec/2026:00:00:02] web 200 1 1 "GET a.com/x" "x""#).is_none());
    }

    #[test]
    fn counters_and_window() {
        let c = Collector::new(HashSet::from(["10.0.0.1".to_string()]), -1);
        let t = now();
        let mk = |ip: &str, st: i32, act: &str, ms: i64, age: f64| {
            let mut e = p(NEW).unwrap();
            e.ip = Arc::from(ip);
            e.st = st;
            e.act = Arc::from(act);
            e.ms = ms;
            e.ts = t - age;
            e
        };
        c.ingest(vec![
            mk("1.1.1.1", 200, "-", 10, 4000.0),
            mk("1.1.1.1", 200, "-", 10, 200.0),
            mk("2.2.2.2", 403, "ban", 0, 100.0),
            mk("2.2.2.2", 403, "chal", 5, 100.0),
            mk("3.3.3.3", 404, "-", 0, 50.0),
            mk("3.3.3.3", 502, "rl", 7, 50.0),
            mk("10.0.0.1", 200, "-", 1, 10.0),
        ]);
        assert_eq!(c.len(), 5, "the hour-old request is dropped, the server's own request is kept apart");
        assert_eq!(c.window(1).len(), 2);
        assert_eq!(c.window(5).len(), 5);
        let total: [u32; 9] = c.second_counts(0).iter().fold([0; 9], |mut a, (_, s)| {
            a.iter_mut().zip(s).for_each(|(x, y)| *x += y);
            a
        });
        assert_eq!(total, [6, 2, 0, 1, 2, 1, 1, 1, 1], "per second counters include the request that then left the window");
        let minutes = c.take_minutes(true);
        let sum = minutes.iter().fold([0i64; 6], |mut a, (_, m)| {
            a.iter_mut().zip(m).for_each(|(x, y)| *x += y);
            a
        });
        assert_eq!(sum, [6, 1, 2, 1, 1, 32]);
        assert!(c.take_minutes(true).is_empty());
    }
}
