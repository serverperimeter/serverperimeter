//! Counters per second: the last two hours in one array of fixed size. Filled once from /api/live/seconds, then kept up to
//! date by the `sec` rows of the packets (absolute values). Period, chart and sums are worked out here; the server is not
//! asked again. Sampling does not touch them.
use crate::core::api;
use crate::dom::*;
use crate::json::{Jx, Value};
use crate::ws::{on_pack, server_now, Pack};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

pub const SPAN: i64 = 7200;
/// Layout of a row, as in livecount.rs. pass + held + bl + rl = n.
/// t second · n came · pass reached the site · held on the check page · ok requests of those who passed it (within pass)
/// s2 s3 s4 (without 403) s403 s5 · fresh first seen in 24 hours · bytes · ms sum of times · then the reasons of a stop
pub const REASONS: [&str; 15] = ["ban", "abuse", "feed", "trap", "lock", "rdns", "ua", "uatp", "bot", "fp", "asn", "cc", "url", "gfake", "rl"];
const HEAD: [&str; 13] = ["t", "n", "pass", "held", "ok", "s2", "s3", "s4", "s403", "s5", "fresh", "bytes", "ms"];
const W: usize = HEAD.len() + REASONS.len();
const N: usize = 1;
const PASS: usize = 2;
const HELD: usize = 3;
const S5: usize = 9;

pub struct Sum {
    v: [f64; W],
    /// Busiest second: (requests, when)
    pub peak: (f64, i64),
}
impl Sum {
    /// A field by its name; "out" is everything stopped.
    pub fn get(&self, k: &str) -> f64 {
        match k {
            "out" => self.v[HEAD.len()..].iter().sum(),
            _ => HEAD.iter().chain(&REASONS).position(|x| *x == k).map_or(0.0, |i| self.v[i]),
        }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Part {
    pub t0: i64,
    pub t1: i64,
    pub n: f64,
    pub pass: f64,
    pub held: f64,
    /// Everything stopped, "too many requests" included.
    pub out: f64,
    pub s5: f64,
}
impl Part {
    pub fn get(&self, k: &str) -> f64 {
        match k {
            "n" => self.n,
            "pass" => self.pass,
            "held" => self.held,
            "s5" => self.s5,
            _ => self.out,
        }
    }
    pub fn secs(&self) -> f64 {
        (self.t1 - self.t0 + 1) as f64
    }
}

pub struct Ring(Vec<f64>);
impl Ring {
    pub fn new() -> Ring {
        Ring(vec![0.0; SPAN as usize * W])
    }
    fn at(&self, t: i64) -> Option<&[f64]> {
        let o = t.rem_euclid(SPAN) as usize * W;
        let r = &self.0[o..o + W];
        (r[0] == t as f64).then_some(r)
    }
    pub fn put(&mut self, row: &Value) {
        let row = row.arr();
        let Some(t) = row.first().map(|x| x.f()) else { return };
        let o = (t as i64).rem_euclid(SPAN) as usize * W;
        // the place already belongs to a later second
        if self.0[o] > t {
            return;
        }
        for (i, x) in self.0[o..o + W].iter_mut().enumerate() {
            *x = row.get(i).map_or(0.0, |v| v.f());
        }
    }
    /// Both ends included.
    pub fn sum(&self, from: i64, to: i64) -> Sum {
        let mut o = Sum { v: [0.0; W], peak: (0.0, 0) };
        for t in from.max(to - SPAN + 1)..=to {
            let Some(r) = self.at(t) else { continue };
            o.v.iter_mut().zip(r).for_each(|(a, b)| *a += b);
            if r[N] > o.peak.0 {
                o.peak = (r[N], t);
            }
        }
        o
    }
    /// The period in at most `points` equal parts.
    pub fn series(&self, from: i64, to: i64, points: i64) -> Vec<Part> {
        let step = ((to - from + points) / points.max(1)).max(1);
        let mut out = Vec::with_capacity(points.max(0) as usize);
        let mut a = from;
        while a <= to {
            let mut z = Part { t0: a, t1: to.min(a + step - 1), ..Part::default() };
            for r in (a..=z.t1).filter_map(|t| self.at(t)) {
                z.n += r[N];
                z.pass += r[PASS];
                z.held += r[HELD];
                z.s5 += r[S5];
            }
            z.out = z.n - z.pass - z.held;
            out.push(z);
            a += step;
        }
        out
    }
}

type Sub = Rc<dyn Fn()>;
thread_local! {
    static D: RefCell<Ring> = RefCell::new(Ring::new());
    static SUBS: RefCell<Vec<(u64, Sub)>> = const { RefCell::new(Vec::new()) };
    static ID: Cell<u64> = const { Cell::new(1) };
    static SINCE: Cell<i64> = const { Cell::new(0) };
    static WANTED: Cell<bool> = const { Cell::new(false) };
    static LOADING: Cell<bool> = const { Cell::new(false) };
    static WIRED: Cell<bool> = const { Cell::new(false) };
    static MISSED: RefCell<Vec<Rc<Vec<Value>>>> = const { RefCell::new(Vec::new()) };
}
fn fire() {
    let l: Vec<Sub> = SUBS.with_borrow(|s| s.iter().map(|x| x.1.clone()).collect());
    l.iter().for_each(|f| f())
}
fn load() {
    if LOADING.replace(true) {
        return;
    }
    MISSED.with_borrow_mut(Vec::clear);
    spawn(async {
        match api("/api/live/seconds").await {
            Ok(r) => D.with_borrow_mut(|d| {
                d.0.fill(0.0);
                SINCE.set(r.g("since").i());
                r.g("rows").arr().iter().for_each(|x| d.put(x));
                MISSED.with_borrow(|m| m.iter().flat_map(|l| l.iter()).for_each(|x| d.put(x)));
            }),
            Err(_) => {
                SINCE.set(0);
                after(5000, || {
                    if WANTED.get() && SINCE.get() == 0 {
                        load()
                    }
                });
            }
        }
        MISSED.with_borrow_mut(Vec::clear);
        LOADING.set(false);
        fire()
    })
}
fn pack(p: &Pack) {
    if !WANTED.get() {
        return;
    }
    match p {
        Pack::Gap => load(),
        Pack::Data { sec, .. } if !sec.is_empty() => {
            D.with_borrow_mut(|d| sec.iter().for_each(|x| d.put(x)));
            if LOADING.get() {
                MISSED.with_borrow_mut(|m| m.push(sec.clone()))
            } else {
                fire()
            }
        }
        _ => {}
    }
}

/// Subscription to the counters; `off` ends it. While there is none, nothing is kept.
pub struct Watch(u64);
impl Watch {
    pub fn off(&self) {
        let none = SUBS.with_borrow_mut(|s| {
            s.retain(|x| x.0 != self.0);
            s.is_empty()
        });
        if none {
            WANTED.set(false);
            SINCE.set(0);
        }
    }
}
/// The first caller loads the counters; `f` runs on every change (once a second).
pub fn on_seconds(f: impl Fn() + 'static) -> Watch {
    let id = ID.replace(ID.get() + 1);
    let f: Sub = Rc::new(f);
    SUBS.with_borrow_mut(|s| s.push((id, f.clone())));
    if !WIRED.replace(true) {
        on_pack(pack);
    }
    if !WANTED.replace(true) {
        load()
    } else if ready() {
        f()
    }
    Watch(id)
}
pub fn ready() -> bool {
    SINCE.get() > 0
}
/// The second the counters begin with; before it there is no data (the panel may have started just now).
pub fn covered_from() -> i64 {
    SINCE.get()
}
/// The last whole second.
pub fn last_second() -> i64 {
    server_now().floor() as i64 - 1
}
pub fn sum(from: i64, to: i64) -> Sum {
    D.with_borrow(|d| d.sum(from, to))
}
pub fn series(from: i64, to: i64, points: i64) -> Vec<Part> {
    D.with_borrow(|d| d.series(from, to, points))
}

#[cfg(test)]
mod tests {
    use super::*;
    const RL: usize = W - 1;
    fn row(t: i64, n: i64, pass: i64, held: i64, ban: i64, rl: i64) -> Value {
        let mut v = vec![0; W];
        (v[0], v[N], v[PASS], v[HELD], v[HEAD.len()], v[RL]) = (t, n, pass, held, ban, rl);
        v.into()
    }
    #[test]
    fn sums_are_exact_and_know_their_seconds() {
        let mut r = Ring::new();
        for t in 7000..7400 {
            r.put(&row(t, 10, 5, 2, 2, 1));
        }
        r.put(&row(7200, 30, 30, 0, 0, 0));
        // an absolute value replaces the earlier one
        r.put(&row(7201, 1, 1, 0, 0, 0));
        let s = r.sum(7195, 7204);
        assert_eq!((s.get("n"), s.get("pass"), s.get("held"), s.get("ban"), s.get("rl"), s.get("out")), (111.0, 71.0, 16.0, 16.0, 8.0, 24.0));
        assert_eq!(s.peak, (30.0, 7200));
        // seconds without data count nothing, on both sides
        assert_eq!(r.sum(6990, 7001).get("n"), 20.0);
        assert_eq!(r.sum(7398, 7500).get("n"), 20.0);
    }
    #[test]
    fn a_place_is_never_taken_back_by_an_older_second() {
        let mut r = Ring::new();
        r.put(&row(SPAN + 5, 7, 7, 0, 0, 0));
        r.put(&row(5, 9, 9, 0, 0, 0));
        assert_eq!((r.sum(5, 5).get("n"), r.sum(SPAN + 5, SPAN + 5).get("n")), (0.0, 7.0));
        // a sum over more than the array holds counts nothing twice
        assert_eq!(r.sum(0, 3 * SPAN).get("n"), 0.0);
        assert_eq!(r.sum(0, SPAN + 5).get("n"), 7.0);
    }
    #[test]
    fn series_covers_the_period_once() {
        let mut r = Ring::new();
        for t in 100..=110 {
            r.put(&row(t, 4, 1, 1, 1, 1));
        }
        let p = r.series(100, 110, 4);
        assert_eq!(p.iter().map(|x| (x.t0, x.t1, x.n, x.out)).collect::<Vec<_>>(), [(100, 102, 12.0, 6.0), (103, 105, 12.0, 6.0), (106, 108, 12.0, 6.0), (109, 110, 8.0, 4.0)]);
        assert_eq!(r.series(100, 110, 11).len(), 11);
    }
}
