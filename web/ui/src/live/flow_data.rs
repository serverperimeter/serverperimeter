//! What the flow, its chart and the wall view share: coverage, sums of a period, event marks, sampling, and what became of
//! those who got the check page.
use super::flow_math::{detect, rule_marks, step_for, Mark};
use super::range::Range;
use super::seconds::{covered_from, last_second, ready, series, sum, Part, Sum, SPAN};
use crate::prelude::*;
use crate::ws::{self, Pack};
use std::collections::{HashMap, VecDeque};

pub fn brief(from: i64, to: i64) -> Part {
    series(from, to, 1).first().copied().unwrap_or_default()
}
/// The oldest second at hand.
pub fn cov() -> i64 {
    covered_from().max(last_second() - SPAN + 1)
}
pub struct Snap {
    pub o: Sum,
    /// The period of the same length before it.
    pub prev: Option<Part>,
    /// Seconds with data.
    pub secs: f64,
    pub partial: bool,
}
/// `None` without any data.
pub fn snap(r: &Range) -> Option<Snap> {
    let c = cov();
    if !ready() || c > r.to {
        return None;
    }
    let span = r.to - r.from + 1;
    let prev = (r.from - span >= c).then(|| brief(r.from - span, r.from - 1));
    Some(Snap { o: sum(r.from, r.to), prev, secs: (r.to - r.from.max(c) + 1) as f64, partial: c > r.from })
}

fn found(from: i64, to: i64) -> Vec<Mark> {
    let (a, b) = ((from - 60).div_euclid(10) * 10, (to + 1).div_euclid(10) * 10 - 1);
    let mut l = detect(&series(a, b, (b - a + 1) / 10), cov());
    l.retain(|m| m.t1 >= from);
    l
}
#[derive(Default)]
struct Memo {
    of: Option<Rc<Value>>,
    rules: Vec<(f64, String)>,
    key: (i64, i64, i64, i64),
    list: Rc<Vec<Mark>>,
}
#[derive(Default)]
struct Asked {
    /// address → (check page shown last, passed last, number of the entry in `order`)
    m: HashMap<String, (f64, f64, u64)>,
    /// From the one shown longest ago; entries that were renewed are skipped.
    order: VecDeque<(u64, String)>,
    n: u64,
    /// Since when nothing was missed.
    from: f64,
}
const MAX: usize = 20_000;
thread_local! {
    static MEMO: RefCell<Memo> = RefCell::default();
    static ASKED: RefCell<Asked> = RefCell::default();
    static SAMPLED: Cell<f64> = const { Cell::new(0.0) };
    static STARTED: Cell<bool> = const { Cell::new(false) };
}
pub fn marks(from: i64, to: i64) -> Rc<Vec<Mark>> {
    if !ready() {
        return Rc::default();
    }
    let bans = bans();
    MEMO.with_borrow_mut(|m| {
        let same = match (&m.of, &bans) {
            (Some(a), Some(b)) => Rc::ptr_eq(a, b),
            (a, b) => a.is_none() && b.is_none(),
        };
        if !same {
            m.rules = bans
                .iter()
                .flat_map(|b| b.arr())
                .filter_map(|b| {
                    let k = b.g("kind").s();
                    Some((to_epoch(b.g("created")).filter(|x| *x > 0.0)?, format!("{}: {}", kind_label(k).unwrap_or_else(|| k.into()), b.g("value").text())))
                })
                .collect();
            m.of = bans;
            m.key = (0, 0, 0, 0);
        }
        // the result changes only with a new part of 10 seconds
        let key = (from.div_euclid(10), (to + 1).div_euclid(10), to - from, covered_from());
        if key != m.key {
            let mut l = found(from, to);
            l.extend(rule_marks(&m.rules, from, to, step_for(to - from + 1, 40).max(10)));
            (m.key, m.list) = (key, Rc::new(l));
        }
        m.list.clone()
    })
}
/// The newest alarm of the last two minutes. `None`: no data; `Some(None)`: calm.
pub fn alarm() -> Option<Option<Mark>> {
    let to = last_second();
    (ready() && cov() <= to - 119).then(|| found(to - 119, to).into_iter().rev().max_by_key(|m| m.t1))
}

// ---------- sampling and the check page (from the events; only those of the check page cost anything) ----------
pub fn sampled_at() -> f64 {
    SAMPLED.get()
}
fn see(e: &Value) {
    let act = e.g("act").s();
    ASKED.with_borrow_mut(|a| {
        let ts = e.g("ts").f();
        if a.from == 0.0 {
            a.from = ts
        }
        let ip = e.g("ip").s();
        if act == "chal" {
            a.n += 1;
            let n = a.n;
            let x = a.m.entry(ip.into()).or_default();
            (x.0, x.2) = (x.0.max(ts), n);
            a.order.push_back((n, ip.into()));
            while a.m.len() > MAX || a.order.len() > 2 * MAX {
                let Some((n, ip)) = a.order.pop_front() else { break };
                if a.m.get(&ip).is_some_and(|x| x.2 == n) {
                    if a.m.len() <= MAX {
                        a.order.push_front((n, ip));
                        a.order.retain(|(n, ip)| a.m.get(ip).is_some_and(|x| x.2 == *n));
                        break;
                    }
                    if let Some(x) = a.m.remove(&ip) {
                        a.from = a.from.max(x.0)
                    }
                }
            }
        } else if act == "chal-ok" {
            if let Some(x) = a.m.get_mut(ip) {
                x.1 = x.1.max(ts)
            }
        }
    })
}
pub fn start_watch() {
    if STARTED.replace(true) {
        return;
    }
    ws::ring().iter().for_each(|e| see(e));
    ws::on_event(|e, _| see(e));
    ws::on_pack(|p| match p {
        // something may have been missed: the count begins again with the next event
        Pack::Gap => ASKED.with_borrow_mut(|a| a.from = 0.0),
        Pack::Data { n, sent, .. } if n > sent => SAMPLED.set(ws::server_now()),
        _ => {}
    });
}
/// Addresses that got the check page: passed after it, a minute without an answer, still time to answer.
#[derive(Default)]
pub struct Answers {
    pub n: usize,
    pub ok: usize,
    pub none: usize,
    pub wait: usize,
}
/// The error says why it is not known: fixed | sampled | short
pub fn answers(r: &Range) -> Result<Answers, &'static str> {
    if r.to < last_second() - 2 {
        return Err("fixed");
    }
    let from = r.from as f64;
    if SAMPLED.get() >= from {
        return Err("sampled");
    }
    ASKED.with_borrow(|x| {
        if x.from == 0.0 || x.from > from {
            return Err("short");
        }
        let mut a = Answers::default();
        for (c, o, _) in x.m.values().filter(|v| v.0 >= from) {
            a.n += 1;
            *(if *o >= from {
                &mut a.ok
            } else if *c > r.to as f64 - 60.0 {
                &mut a.wait
            } else {
                &mut a.none
            }) += 1
        }
        Ok(a)
    })
}
