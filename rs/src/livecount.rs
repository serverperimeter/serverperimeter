//! Counters behind the live screen, of a fixed size however much traffic there is (about 1.7 MB):
//! every second of the last two hours, and for the last hour in steps of ten seconds the response times and the
//! number of different addresses (estimates). The browser adds the seconds up itself for the period it shows.

use crate::collector::{Event, BAN_ACTS};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub const SECONDS: i64 = 7200;
const STEP: i64 = 10;
const STEPS: usize = 366;
/// Registers of one address estimate: about 3 % error.
const REGISTERS: usize = 1024;
/// Upper ends of the response time classes, in milliseconds; the last class is open.
const CLASSES: [i64; 24] = [1, 2, 3, 5, 7, 10, 15, 20, 30, 50, 70, 100, 150, 200, 300, 500, 700, 1000, 1500, 2000, 3000, 5000, 10_000, 60_000];

/// Where a request ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum End {
    /// reached the site; `true`: after a passed verification
    Passed(bool),
    /// was shown the verification page
    Held,
    /// stopped by the layer `BAN_ACTS[i]`
    Blocked(usize),
    Limited,
}

pub fn end_of(e: &Event) -> End {
    match &*e.act {
        "-" | "" => End::Passed(false),
        "chal-ok" => End::Passed(true),
        "chal" => End::Held,
        "rl" => End::Limited,
        act => BAN_ACTS.iter().position(|a| *a == act).map_or(End::Passed(false), End::Blocked),
    }
}

#[derive(Clone, Default)]
struct Second {
    t: i64,
    /// n, passed, held, passed after verification, 2xx, 3xx, 4xx without 403, 403, 5xx, new addresses
    c: [u32; 10],
    /// one for each of `BAN_ACTS`, then the rate limit
    why: [u32; BAN_ACTS.len() + 1],
    bytes: u64,
    /// response times of the requests that reached the site
    ms: u64,
}

impl Second {
    fn row(&self, out: &mut String) {
        use std::fmt::Write;
        let _ = write!(out, "[{}", self.t);
        for v in self.c {
            let _ = write!(out, ",{v}");
        }
        let _ = write!(out, ",{},{}", self.bytes, self.ms);
        for v in self.why {
            let _ = write!(out, ",{v}");
        }
        out.push(']');
    }
}

#[derive(Clone)]
struct Step {
    t: i64,
    times: [u32; CLASSES.len()],
    ips: [u8; REGISTERS],
    blocked: [u8; REGISTERS],
}

pub struct Counters {
    seconds: Vec<Second>,
    steps: Vec<Step>,
    /// Seconds changed since `take_changed`.
    changed: BTreeSet<i64>,
    /// First second the counters are complete from.
    pub since: i64,
}

fn hash(s: &str) -> u64 {
    let mut h = s.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3));
    // the finish of MurmurHash3: FNV alone leaves the high bits of short texts alike
    h = (h ^ (h >> 33)).wrapping_mul(0xff51_afd7_ed55_8ccd);
    h = (h ^ (h >> 33)).wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^ (h >> 33)
}

fn note(registers: &mut [u8; REGISTERS], h: u64) {
    let i = (h as usize) & (REGISTERS - 1);
    let rank = ((h >> 10) | 1 << 54).trailing_zeros() as u8 + 1;
    registers[i] = registers[i].max(rank);
}

/// HyperLogLog, with the exact-ish count of empty registers for small numbers.
fn estimate(r: &[u8; REGISTERS]) -> u64 {
    let m = REGISTERS as f64;
    let sum: f64 = r.iter().map(|x| 0.5f64.powi(i32::from(*x))).sum();
    let raw = 0.7213 / (1.0 + 1.079 / m) * m * m / sum;
    let empty = r.iter().filter(|x| **x == 0).count();
    (if raw <= 2.5 * m && empty > 0 { m * (m / empty as f64).ln() } else { raw }).round() as u64
}

/// The time below which the share `q` of the requests was answered: linear inside its class.
fn quantile(times: &[u64; CLASSES.len()], q: f64) -> Option<i64> {
    let all: u64 = times.iter().sum();
    if all == 0 {
        return None;
    }
    let want = q * all as f64;
    let mut below = 0.0;
    for (i, n) in times.iter().enumerate().filter(|(_, n)| **n > 0) {
        let n = *n as f64;
        if below + n >= want {
            let low = if i == 0 { 0 } else { CLASSES[i - 1] } as f64;
            return Some((low + (CLASSES[i] as f64 - low) * (want - below) / n).round() as i64);
        }
        below += n;
    }
    CLASSES.last().copied()
}

impl Default for Counters {
    fn default() -> Counters {
        Counters {
            seconds: vec![Second::default(); SECONDS as usize],
            steps: vec![Step { t: 0, times: [0; CLASSES.len()], ips: [0; REGISTERS], blocked: [0; REGISTERS] }; STEPS],
            changed: BTreeSet::new(),
            since: i64::MAX,
        }
    }
}

impl Counters {
    /// The counters of second `t`; `None` when its place already belongs to a later one.
    fn at(&mut self, t: i64) -> Option<&mut Second> {
        let s = &mut self.seconds[t.rem_euclid(SECONDS) as usize];
        if s.t > t {
            return None;
        }
        if s.t < t {
            *s = Second { t, ..Second::default() };
        }
        self.changed.insert(t);
        if self.changed.len() > 1000 {
            self.changed.pop_first();
        }
        Some(s)
    }

    pub fn add(&mut self, e: &Event) {
        let t = e.ts.floor() as i64;
        let end = end_of(e);
        let Some(s) = self.at(t) else { return };
        s.c[0] += 1;
        match end {
            End::Passed(verified) => {
                s.c[1] += 1;
                s.c[3] += u32::from(verified);
                s.ms += e.ms.max(0) as u64;
            }
            End::Held => s.c[2] += 1,
            End::Blocked(i) => s.why[i] += 1,
            End::Limited => s.why[BAN_ACTS.len()] += 1,
        }
        match e.st {
            200..=299 => s.c[4] += 1,
            300..=399 => s.c[5] += 1,
            403 => s.c[7] += 1,
            400..=499 => s.c[6] += 1,
            500.. => s.c[8] += 1,
            _ => {}
        }
        s.bytes += e.bytes.max(0) as u64;

        let at = t.div_euclid(STEP);
        let step = &mut self.steps[at.rem_euclid(STEPS as i64) as usize];
        if step.t > at {
            return;
        }
        if step.t < at {
            *step = Step { t: at, times: [0; CLASSES.len()], ips: [0; REGISTERS], blocked: [0; REGISTERS] };
        }
        let h = hash(&e.ip);
        note(&mut step.ips, h);
        match end {
            End::Passed(_) if e.ms >= 0 => step.times[CLASSES.partition_point(|c| *c < e.ms).min(CLASSES.len() - 1)] += 1,
            End::Blocked(_) | End::Limited => note(&mut step.blocked, h),
            _ => {}
        }
    }

    /// An address seen for the first time in a day.
    pub fn add_new(&mut self, ts: f64) {
        if let Some(s) = self.at(ts.floor() as i64) {
            s.c[9] += 1;
        }
    }

    /// Every second that had requests, as the answer of `/api/live/seconds`.
    pub fn all(&self, now: i64) -> String {
        let mut out = format!("{{\"now\":{now},\"since\":{},\"rows\":[", self.since.min(now));
        for (i, s) in self.seconds.iter().filter(|s| s.t > now - SECONDS && s.c[0] > 0).enumerate() {
            if i > 0 {
                out.push(',');
            }
            s.row(&mut out);
        }
        out.push_str("]}");
        out
    }

    /// The rows of the seconds that changed since the last call, as the inside of a JSON list.
    pub fn take_changed(&mut self) -> String {
        let mut out = String::new();
        for t in std::mem::take(&mut self.changed) {
            let s = &self.seconds[t.rem_euclid(SECONDS) as usize];
            if s.t == t {
                if !out.is_empty() {
                    out.push(',');
                }
                s.row(&mut out);
            }
        }
        out
    }

    pub fn forget_changed(&mut self) {
        self.changed.clear();
    }

    pub fn window(&self, from: i64, to: i64) -> Value {
        let (a, b) = (from.div_euclid(STEP), to.div_euclid(STEP));
        let (mut times, mut ips, mut blocked) = ([0u64; CLASSES.len()], [0u8; REGISTERS], [0u8; REGISTERS]);
        for s in self.steps.iter().filter(|s| s.t >= a && s.t <= b) {
            times.iter_mut().zip(s.times).for_each(|(x, y)| *x += u64::from(y));
            ips.iter_mut().zip(s.ips).for_each(|(x, y)| *x = (*x).max(y));
            blocked.iter_mut().zip(s.blocked).for_each(|(x, y)| *x = (*x).max(y));
        }
        // before that the steps are gone
        let known = from >= self.since.max(to - STEP * (STEPS as i64 - 2));
        let or = |v: u64| known.then_some(v);
        json!({"from": from, "to": to, "ips": or(estimate(&ips)), "ips_blocked": or(estimate(&blocked)),
            "p50": quantile(&times, 0.5), "p95": quantile(&times, 0.95), "p99": quantile(&times, 0.99)})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(ts: i64, ip: &str, st: i32, ms: i64, act: &str) -> Event {
        let line = format!(r#"haproxy[1]: {ip} TR direct AS1 [25/Dec/2026:00:00:02] web {st} 100 {ms} "GET a.com/" "x" f {act} "-""#);
        Event { ts: ts as f64 + 0.5, ..crate::collector::parse_line(&line, &mut Default::default()).unwrap() }
    }

    #[test]
    fn every_request_ends_in_one_place() {
        let mut c = Counters::default();
        for (act, st) in [("-", 200), ("chal-ok", 404), ("chal", 200), ("ban", 403), ("rl", 429), ("gfake", 403), ("-", 502)] {
            c.add(&ev(1000, "192.0.2.1", st, 20, act));
        }
        c.add_new(1000.9);
        // t, n, passed, held, verified, 2xx, 3xx, 4xx, 403, 5xx, new, bytes, ms, then the reasons
        assert_eq!(c.take_changed(), "[1000,7,3,1,1,2,0,2,2,1,1,700,60,1,0,0,0,0,0,0,0,0,0,0,0,0,1,1]");
        assert_eq!(c.take_changed(), "", "told once");
    }

    #[test]
    fn old_seconds_make_room_and_never_come_back() {
        let mut c = Counters::default();
        c.add(&ev(1000, "192.0.2.1", 200, 1, "-"));
        c.add(&ev(1000 + SECONDS, "192.0.2.1", 200, 1, "-"));
        c.take_changed();
        c.add(&ev(1000, "192.0.2.1", 200, 1, "-"));
        assert_eq!(c.take_changed(), "", "two hours late: its place is taken");
        assert!(c.all(1000 + SECONDS).matches("],[").count() == 0 && c.all(1000 + SECONDS).contains("[[8200,1,"));
    }

    #[test]
    fn addresses_and_times_are_estimated_closely() {
        let mut c = Counters { since: 0, ..Counters::default() };
        for i in 0..20_000i64 {
            c.add(&ev(5000 + i / 100, &format!("10.{}.{}.{}", i % 5, i / 250 % 200, i % 250), 200, i % 100, "-"));
        }
        let mut real = std::collections::HashSet::new();
        (0..20_000i64).for_each(|i| { real.insert((i % 5, i / 250 % 200, i % 250)); });
        let w = c.window(5000, 5199);
        let near = |k: &str, want: f64, off: f64| assert!((w[k].as_f64().unwrap() - want).abs() <= want * off, "{k}: {} instead of {want}", w[k]);
        near("ips", real.len() as f64, 0.1);
        near("p50", 50.0, 0.1);
        near("p95", 95.0, 0.1);
        assert_eq!((w["ips_blocked"].as_u64(), c.window(9000, 9010)["p50"].is_null()), (Some(0), true));
    }
}
