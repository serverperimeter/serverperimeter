//! Window over the event stream: buckets per second (two minutes, for "rising"), the last 5 seconds per address (flood),
//! outcomes of the check page, addresses that hit a rule or look suspicious for the first time.
//! One instance for the live stream, one per replay. When the stream is a sample (`gap`), nothing is concluded from what is
//! missing: "did not pass" and "rising" are left out. The flood mark stays right, since only requests seen are counted.
use super::place::is_asset;
use super::query::is_blocked;
use super::signs::signs;
use crate::json::{Jx, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::{Rc, Weak};

/// This many requests of one address within FLOOD_S seconds are a flood.
pub const FLOOD_N: usize = 10;
const FLOOD_S: f64 = 5.0;
/// Without a pass this long after the check page it may be a bot.
const CHAL_WAIT: f64 = 60.0;
const KEEP: i64 = 125;
const E5_S: f64 = 10.0;
/// The same address is news again after this many seconds.
const RENEW: f64 = 600.0;

#[derive(Default)]
struct Bucket {
    ip: HashMap<String, u32>,
    asn: HashMap<String, u32>,
    path: HashMap<String, u32>,
}
/// What the last event brought.
#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub struct Flags {
    pub flood: bool,
    pub flood_new: bool,
    pub ban_new: bool,
    pub sus_new: bool,
    /// 5xx answers of the last 10 seconds, when this is one.
    pub e5n: usize,
}
#[derive(Debug, PartialEq)]
pub struct Rise {
    pub kind: &'static str,
    /// `host \t path` for pages
    pub key: String,
    pub cur: u32,
    pub prev: u32,
}
impl Rise {
    pub fn d(&self) -> i64 {
        self.cur as i64 - self.prev as i64
    }
}
#[derive(Default)]
pub struct Win {
    b: HashMap<i64, Bucket>,
    ip_t: HashMap<String, VecDeque<f64>>,
    /// Events over the limit. A weak pointer keeps the address from being used again.
    flood_ev: HashMap<*const Value, Weak<Value>>,
    flood_ip: HashMap<String, f64>,
    chal_ok: HashMap<String, f64>,
    seen_ban: HashSet<Rc<str>>,
    ban_order: VecDeque<Rc<str>>,
    seen_sus: HashMap<String, f64>,
    e5: VecDeque<f64>,
    /// When the last incomplete packet came.
    pub hole: f64,
    first: f64,
    last: f64,
    count: usize,
}

fn inc(m: &mut HashMap<String, u32>, k: &str) {
    match m.get_mut(k) {
        Some(n) => *n += 1,
        None => {
            m.insert(k.into(), 1);
        }
    }
}
fn put(m: &mut HashMap<String, f64>, k: &str, v: f64) -> Option<f64> {
    match m.get_mut(k) {
        Some(x) => Some(std::mem::replace(x, v)),
        None => m.insert(k.into(), v),
    }
}

impl Win {
    /// The packet at `t` did not hold every request.
    pub fn gap(&mut self, t: f64) {
        self.hole = self.hole.max(t)
    }
    pub fn ingest(&mut self, ev: &Rc<Value>) -> Flags {
        let (t, ip, act) = (ev.g("ts").f(), ev.g("ip").s(), ev.g("act").s());
        let s = t.floor() as i64;
        let mut f = Flags::default();
        if self.first == 0.0 || t < self.first {
            self.first = t;
        }
        self.last = self.last.max(t);

        if s > self.last.floor() as i64 - KEEP {
            let b = self.b.entry(s).or_default();
            inc(&mut b.ip, ip);
            let asn = ev.g("asn").s();
            if !asn.is_empty() && asn != "-" {
                inc(&mut b.asn, asn);
            }
            inc(&mut b.path, &format!("{}\t{}", ev.g("host").s(), ev.g("path").s()));
        }

        // pictures and styles of one page are no flood
        if !is_asset(ev) {
            match self.ip_t.get_mut(ip) {
                Some(a) => a.push_back(t),
                None => {
                    self.ip_t.insert(ip.into(), VecDeque::from([t]));
                }
            }
        }
        if let Some(a) = self.ip_t.get_mut(ip) {
            while a.front().is_some_and(|x| *x <= t - FLOOD_S) {
                a.pop_front();
            }
            f.flood = a.len() >= FLOOD_N;
        }
        if f.flood {
            self.flood_ev.insert(Rc::as_ptr(ev), Rc::downgrade(ev));
            f.flood_new = put(&mut self.flood_ip, ip, t).is_none_or(|p| t - p > RENEW);
        }

        if act == "chal-ok" && t > self.chal_ok.get(ip).copied().unwrap_or(0.0) {
            put(&mut self.chal_ok, ip, t);
        }
        if is_blocked(act) && !self.seen_ban.contains(ip) {
            f.ban_new = true;
            let k: Rc<str> = ip.into();
            self.seen_ban.insert(k.clone());
            self.ban_order.push_back(k);
            if self.ban_order.len() > 50_000 {
                self.ban_order.pop_front().map(|k| self.seen_ban.remove(&k));
            }
        }
        if !signs(ev).is_empty() {
            f.sus_new = put(&mut self.seen_sus, ip, t).is_none_or(|p| t - p > RENEW);
        }
        if ev.g("st").f() >= 500.0 {
            self.e5.push_back(t);
            while self.e5.front().is_some_and(|x| *x <= t - E5_S) {
                self.e5.pop_front();
            }
            f.e5n = self.e5.len();
        }
        self.count += 1;
        if self.count % 512 == 0 {
            self.prune()
        }
        f
    }
    fn prune(&mut self) {
        let (last, s0) = (self.last, self.last.floor() as i64 - KEEP);
        self.b.retain(|k, _| *k >= s0);
        self.ip_t.retain(|_, a| a.back().is_some_and(|x| *x > last - FLOOD_S));
        self.flood_ev.retain(|_, w| w.strong_count() > 0);
        self.flood_ip.retain(|_, t| *t >= last - RENEW);
        self.seen_sus.retain(|_, t| *t >= last - RENEW);
        if self.chal_ok.len() > 20_000 {
            self.chal_ok.retain(|_, t| *t >= last - 3600.0);
        }
    }
    pub fn is_flood(&self, ev: &Rc<Value>) -> bool {
        self.flood_ev.contains_key(&Rc::as_ptr(ev))
    }
    /// For a request that got the check page: "ok" (passed later), "bot" (a minute without a pass), "wait".
    /// `None`: the stream was incomplete since then, a pass may have been missed.
    pub fn chal(&self, ev: &Value, now: f64) -> Option<&'static str> {
        if ev.g("act").s() != "chal" {
            return None;
        }
        let ts = ev.g("ts").f();
        if self.chal_ok.get(ev.g("ip").s()).is_some_and(|t| *t > ts) {
            return Some("ok");
        }
        if now - ts < CHAL_WAIT {
            return Some("wait");
        }
        (self.hole < ts).then_some("bot")
    }
    /// Addresses, networks and pages that grew most in the last minute against the one before; empty when data is short.
    pub fn rising(&self, now: i64, k: usize) -> Vec<Rise> {
        if self.hole > (now - 120) as f64 || self.first == 0.0 || (now as f64) - self.first < 119.0 {
            return vec![];
        }
        let mut out = vec![];
        let kinds: [(&'static str, fn(&Bucket) -> &HashMap<String, u32>); 3] = [("ip", |b| &b.ip), ("asn", |b| &b.asn), ("path", |b| &b.path)];
        for (kind, of) in kinds {
            let mut m: HashMap<&str, (u32, u32)> = HashMap::new();
            for s in now - 119..=now {
                for (key, n) in self.b.get(&s).map(of).into_iter().flatten() {
                    let x = m.entry(key).or_default();
                    *(if s > now - 60 { &mut x.0 } else { &mut x.1 }) += n;
                }
            }
            out.extend(m.into_iter().filter(|(_, (c, p))| *c >= 5 && *c as i64 - *p as i64 >= 3).map(|(key, (cur, prev))| Rise { kind, key: key.into(), cur, prev }));
        }
        // the key last, so that equal ones do not change places every time
        out.sort_by(|a, b| b.d().cmp(&a.d()).then(b.cur.cmp(&a.cur)).then_with(|| a.key.cmp(&b.key)));
        out.truncate(k);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;
    fn ev(ts: f64, ip: &str, act: &str, path: &str) -> Rc<Value> {
        Rc::new(json!({"ts": ts, "ip": ip, "act": act, "path": path, "host": "h", "asn": "-", "st": 200, "method": "GET", "ua": "Mozilla"}))
    }
    #[test]
    fn flood_counts_five_seconds_without_page_files() {
        let mut w = Win::default();
        for i in 0..9 {
            assert!(!w.ingest(&ev(100.0 + i as f64 * 0.1, "a", "-", "/")).flood);
        }
        assert!(!w.ingest(&ev(101.0, "a", "-", "/x.PNG")).flood);
        let e = ev(101.0, "a", "-", "/");
        let f = w.ingest(&e);
        assert!(f.flood && f.flood_new && w.is_flood(&e));
        assert!(!w.ingest(&ev(101.0, "a", "-", "/")).flood_new);
        assert!(!w.ingest(&ev(105.95, "a", "-", "/")).flood);
    }
    #[test]
    fn check_page() {
        let mut w = Win::default();
        let e = ev(100.0, "a", "chal", "/");
        w.ingest(&e);
        assert_eq!(w.chal(&e, 130.0), Some("wait"));
        assert_eq!(w.chal(&e, 160.0), Some("bot"));
        w.gap(110.0);
        assert_eq!(w.chal(&e, 160.0), None);
        w.ingest(&ev(120.0, "a", "chal-ok", "/"));
        assert_eq!(w.chal(&e, 160.0), Some("ok"));
        assert_eq!(w.chal(&ev(1.0, "a", "-", "/"), 2.0), None);
    }
    #[test]
    fn rising_compares_two_minutes() {
        let mut w = Win::default();
        for s in 1000..1120 {
            w.ingest(&ev(s as f64, "steady", "-", "/a"));
        }
        for s in 1100..1106 {
            w.ingest(&ev(s as f64, "new", "-", "/b"));
        }
        assert!(w.rising(1118, 6).is_empty());
        let r = w.rising(1119, 6);
        assert_eq!(r.iter().map(|x| (x.kind, x.key.as_str(), x.cur, x.prev)).collect::<Vec<_>>(), [("path", "h\t/b", 6, 0), ("ip", "new", 6, 0)]);
        w.gap(1050.0);
        assert!(w.rising(1119, 6).is_empty());
    }
    #[test]
    fn news_once() {
        let mut w = Win::default();
        assert!(w.ingest(&ev(1.0, "a", "ban", "/")).ban_new);
        assert!(!w.ingest(&ev(2.0, "a", "rl", "/")).ban_new);
        assert!(w.ingest(&ev(3.0, "a", "-", "/.env")).sus_new);
        assert!(!w.ingest(&ev(4.0, "a", "-", "/.env")).sus_new);
        assert!(w.ingest(&ev(700.0, "a", "-", "/.env")).sus_new);
    }
}
