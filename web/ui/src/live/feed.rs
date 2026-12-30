//! Questions to /api/live/table: only the tables that are wanted, one at a time, as often as the server says (`every`).
//! While the document is hidden or nobody wants anything there is neither a timer nor a question.
use super::range::{is_fixed, on_range, range, range_qs};
use crate::prelude::*;
use std::collections::HashMap;

const SCORE_EVERY: f64 = 10_000.0;
const RETRY: f64 = 10_000.0;
const SETTLE: i32 = 300;

pub struct Data {
    pub rows: Vec<Rc<Value>>,
    pub from: i64,
    pub to: i64,
    pub covered: i64,
    pub every: f64,
}
#[derive(Clone)]
pub struct Answer {
    /// Stays there while newer ones fail.
    pub data: Option<Rc<Data>>,
    pub err: Option<String>,
    /// Period of the data, and the one asked for last.
    qs: String,
    asked: String,
    at: f64,
    next: f64,
    every: f64,
}
type Sub = Rc<dyn Fn(&str)>;
#[derive(Default)]
struct F {
    cache: HashMap<&'static str, Answer>,
    subs: Vec<Sub>,
    open: &'static [&'static str],
    scores: bool,
    busy: bool,
}
thread_local! {
    static F_: RefCell<F> = RefCell::default();
    static NEXT: Timer = Timer::default();
    static SETTLED: Timer = Timer::default();
}
pub fn answer(by: &str) -> Option<Answer> {
    F_.with_borrow(|f| f.cache.get(by).cloned())
}
pub fn data(by: &str) -> Option<Rc<Data>> {
    answer(by)?.data
}
/// Rows of a table, without copying them.
pub fn rows(by: &str) -> Vec<Rc<Value>> {
    data(by).map(|d| d.rows.clone()).unwrap_or_default()
}
/// Is the data of the period chosen now? If not, newer data is on its way and the old one is shown pale.
pub fn is_current(by: &str) -> bool {
    let qs = range_qs();
    F_.with_borrow(|f| f.cache.get(by).is_some_and(|a| a.qs == qs))
}
pub fn on_answer(f: impl Fn(&str) + 'static) {
    F_.with_borrow_mut(|x| x.subs.push(Rc::new(f)))
}
/// Tables of the open tab; none: the panel is closed.
pub fn want(l: &'static [&'static str]) {
    F_.with_borrow_mut(|f| f.open = l);
    plan()
}
pub fn want_scores(on: bool) {
    if F_.with_borrow_mut(|f| std::mem::replace(&mut f.scores, on)) != on {
        plan()
    }
}
pub fn retry(by: &str) {
    F_.with_borrow_mut(|f| {
        if let Some(a) = f.cache.get_mut(by) {
            (a.next, a.asked) = (0.0, String::new())
        }
    });
    plan()
}
/// While a stretch is dragged in the chart, not every step is asked for.
pub fn start() {
    on_range(|| {
        NEXT.with(Timer::clear);
        SETTLED.with(|s| s.set(SETTLE, plan))
    });
    listen(&document(), "visibilitychange", |_| plan())
}

impl F {
    fn due(&self, by: &str, qs: &str) -> f64 {
        let Some(a) = self.cache.get(by) else { return 0.0 };
        let same = a.asked == qs;
        if self.open.contains(&by) {
            return if same { a.next } else { 0.0 };
        }
        // only for the score column of the log: never more often than every 10 seconds, even when the period changes
        (if same { a.next } else { a.at + a.every }).max(a.at + SCORE_EVERY)
    }
}
fn plan() {
    NEXT.with(Timer::clear);
    if document().hidden() {
        return;
    }
    let qs = range_qs();
    let first = F_.with_borrow(|f| {
        if f.busy {
            return None;
        }
        let scores = (f.scores && !f.open.contains(&"ip")).then_some("ip");
        f.open.iter().copied().chain(scores).map(|by| (by, f.due(by, &qs))).min_by(|a, b| a.1.total_cmp(&b.1))
    });
    if let Some((by, at)) = first.filter(|x| x.1.is_finite()) {
        // a timer holds 24 days at most
        let ms = (at - now_ms()).clamp(0.0, 1e9) as i32;
        NEXT.with(|n| n.set(ms, move || spawn(ask(by))))
    }
}
async fn ask(by: &'static str) {
    F_.with_borrow_mut(|f| f.busy = true);
    let qs = range_qs();
    // a period that is over: the answer never changes again
    let past = is_fixed() && (range().to as f64) < crate::ws::server_now() - 5.0;
    let r = api(&format!("/api/live/table?by={by}&{qs}")).await.map_err(|e| e.message).and_then(|mut d| match d.get_mut("rows").map(Value::take) {
        Some(Value::Array(l)) => {
            let every = d.g("every").n().filter(|x| *x > 0.0).unwrap_or(5.0);
            Ok(Data { rows: l.into_iter().map(Rc::new).collect(), from: d.g("from").i(), to: d.g("to").i(), covered: d.g("covered_from").i(), every })
        }
        _ => Err(t("livetab.bad_answer")),
    });
    let at = now_ms();
    let subs = F_.with_borrow_mut(|f| {
        let old = f.cache.remove(by);
        let a = match r {
            Ok(d) => {
                let every = d.every.max(1.0) * 1000.0;
                Answer { data: Some(Rc::new(d)), err: None, qs: qs.clone(), asked: qs, at, next: if past { f64::INFINITY } else { at + every }, every }
            }
            Err(e) => {
                let (data, of) = old.map(|o| (o.data, o.qs)).unwrap_or_default();
                Answer { data, err: Some(e), qs: of, asked: qs, at, next: at + RETRY, every: RETRY }
            }
        };
        f.cache.insert(by, a);
        f.busy = false;
        f.subs.clone()
    });
    subs.iter().for_each(|f| f(by));
    plan()
}
