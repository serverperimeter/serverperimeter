//! Pure sums of the live flow: event marks, width of a column, change, "is this usual".
use super::seconds::Part;
use crate::json::{Jx, Value};

/// Sudden rise: requests of 10 seconds are at least RISE_X times the 10-second average of the minute before, and RISE_MORE more.
pub const RISE_X: f64 = 3.0;
pub const RISE_MORE: f64 = 50.0;
/// Burst of 5xx: at least this many in 10 seconds, and at least this share (%) of what reached the site.
pub const BURST_N: f64 = 10.0;
pub const BURST_SHARE: f64 = 5.0;
/// Six parts of 10 seconds: the minute before, and the longest one mark lasts.
const LEAD: usize = 6;
const EPISODE: usize = 6;

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Mark {
    /// rise | e5 | rule
    pub kind: &'static str,
    /// What the mark is known by from one drawing to the next.
    pub key: i64,
    /// Where it stands.
    pub at: f64,
    /// The stretch that a click picks.
    pub t0: i64,
    pub t1: i64,
    pub n: f64,
    pub base: f64,
    pub list: Vec<String>,
}

/// `b`: consecutive parts of 10 seconds; `cov`: second the data begins with.
pub fn detect(b: &[Part], cov: i64) -> Vec<Mark> {
    let mut out = vec![];
    // how many parts from `i` on fit, at most one episode
    let run = |i: usize, hit: &dyn Fn(&Part) -> bool| b[i..].iter().take(EPISODE).take_while(|x| hit(x)).count();
    let mark = |kind, i: usize, len: usize, n, base| Mark { kind, key: b[i].t0, at: b[i].t0 as f64, t0: b[i].t0, t1: b[i + len - 1].t1, n, base, list: vec![] };
    let mut i = LEAD;
    while i < b.len() {
        let base = b[i - LEAD..i].iter().map(|x| x.n).sum::<f64>() / LEAD as f64;
        let len = if b[i - LEAD].t0 < cov { 0 } else { run(i, &|x| x.n >= RISE_X * base && x.n - base >= RISE_MORE) };
        if len > 0 {
            out.push(mark("rise", i, len, b[i..i + len].iter().fold(0.0, |a, x| a.max(x.n)), base));
        }
        i += len.max(1);
    }
    let mut i = 0;
    while i < b.len() {
        let len = run(i, &|x| x.t0 >= cov && x.s5 >= BURST_N && x.s5 * 100.0 >= BURST_SHARE * x.pass);
        if len > 0 {
            out.push(mark("e5", i, len, b[i..i + len].iter().map(|x| x.s5).sum(), 0.0));
        }
        i += len.max(1);
    }
    out
}

/// Rules (time, text) added within the period, joined in absolute stretches of `size` seconds.
pub fn rule_marks(rules: &[(f64, String)], from: i64, to: i64, size: i64) -> Vec<Mark> {
    let mut g: Vec<(Mark, f64)> = vec![];
    for (at, text) in rules {
        if !(*at >= from as f64 && *at <= (to + 1) as f64) {
            continue;
        }
        let key = at.floor() as i64 / size * size;
        let i = g.iter().position(|(m, _)| m.key == key).unwrap_or_else(|| {
            g.push((Mark { kind: "rule", key, at: *at, ..Mark::default() }, *at));
            g.len() - 1
        });
        let (m, last) = &mut g[i];
        m.at = m.at.min(*at);
        *last = last.max(*at);
        m.n += 1.0;
        if m.list.len() < 3 {
            m.list.push(text.clone());
        }
    }
    // a click shows what was before and after the rule: 30 seconds on each side
    g.into_iter().map(|(m, last)| Mark { t0: m.at.floor() as i64 - 30, t1: last.floor() as i64 + 30, ..m }).collect()
}

const STEPS: [i64; 14] = [1, 2, 5, 10, 15, 20, 30, 60, 120, 300, 600, 900, 1200, 1800];
/// Smallest round step that cuts `span` seconds into at most `max` parts.
pub fn step_for(span: i64, max: i64) -> i64 {
    STEPS.into_iter().find(|s| span <= max * s).unwrap_or(STEPS[STEPS.len() - 1])
}

/// Columns of a period. Their edges sit on the absolute clock, so they do not tremble while the window moves; the first and
/// last one are cut to the period, and all of them together are exactly its sum.
pub fn columns(series: impl Fn(i64, i64, i64) -> Vec<Part>, from: i64, to: i64, max: i64) -> Vec<Part> {
    let step = step_for(to - from + 1, max.max(1));
    if step == 1 {
        return series(from, to, to - from + 1);
    }
    let a = from.div_euclid(step) * step;
    let k = to.div_euclid(step) - a / step + 1;
    let mut p = series(a, a + k * step - 1, k);
    if let Some(x) = p.first_mut().filter(|_| a < from) {
        *x = series(from, to.min(x.t1), 1)[0];
    }
    if let Some(x) = p.last_mut().filter(|x| x.t1 > to) {
        *x = series(from.max(x.t0), to, 1)[0];
    }
    p
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Change {
    Same,
    New,
    Up { p: f64, x: f64 },
    Down { p: f64, x: f64 },
}
/// Against the period before: p percent, x times.
pub fn change(n: f64, prev: f64) -> Change {
    if n == prev {
        return Change::Same;
    }
    if prev == 0.0 {
        return Change::New;
    }
    let d = 100.0 * (n - prev) / prev;
    match d {
        d if d.abs() < 0.5 => Change::Same,
        d if d > 0.0 => Change::Up { p: d, x: n / prev },
        d => Change::Down { p: -d, x: n / prev },
    }
}

/// Answer of /api/live/base → none (nothing to compare with) · few (too few requests) · normal · up · high · down · low.
/// Yesterday and last week have to differ in the same direction; the nearer one decides.
pub fn verdict(b: &Value) -> &'static str {
    let refs: Vec<f64> = [b.g("day"), b.g("week")].into_iter().filter(|x| x.on()).map(|x| x.g("n").f()).collect();
    if !b.g("now").on() || refs.is_empty() {
        return "none";
    }
    let now = b.g("now").g("n").f();
    if now < 50.0 && refs.iter().all(|r| *r < 50.0) {
        return "few";
    }
    let mut r: Vec<f64> = refs.iter().map(|x| now / x.max(1.0)).collect();
    let far = |x: f64| (if x == 0.0 { 1e-9 } else { x }).ln().abs();
    r.sort_by(|a, b| far(*a).total_cmp(&far(*b)));
    if r.len() > 1 && (r[0] > 1.0) != (r[1] > 1.0) {
        return "normal";
    }
    match r[0] {
        x if x >= 2.0 => "high",
        x if x >= 1.25 => "up",
        x if x <= 0.4 => "low",
        x if x <= 0.75 => "down",
        _ => "normal",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;
    fn parts(n: &[f64], s5: &[f64]) -> Vec<Part> {
        n.iter().enumerate().map(|(i, n)| Part { t0: i as i64 * 10, t1: i as i64 * 10 + 9, n: *n, pass: *n, s5: s5.get(i).copied().unwrap_or(0.0), ..Part::default() }).collect()
    }
    #[test]
    fn marks() {
        let b = parts(&[10., 10., 10., 10., 10., 10., 100., 120., 10.], &[0., 10., 0., 0., 0., 0., 4.]);
        let m = detect(&b, 0);
        assert_eq!(m.iter().map(|m| (m.kind, m.t0, m.t1, m.n)).collect::<Vec<_>>(), [("rise", 60, 79, 120.0), ("e5", 10, 19, 10.0)]);
        assert!(detect(&b, 20).is_empty());
    }
    #[test]
    fn rules_join() {
        let r = [(100.5, "a".to_string()), (109.0, "b".into()), (125.0, "c".into()), (500.0, "d".into())];
        let m = rule_marks(&r, 90, 200, 20);
        assert_eq!(m.iter().map(|m| (m.key, m.at, m.n, m.t0, m.t1)).collect::<Vec<_>>(), [(100, 100.5, 2.0, 70, 139), (120, 125.0, 1.0, 95, 155)]);
    }
    #[test]
    fn columns_add_up_to_the_period() {
        let s = |a: i64, b: i64, k: i64| {
            let step = ((b - a + k) / k).max(1);
            (0..).map(|i| a + i * step).take_while(|t| *t <= b).map(|t| Part { t0: t, t1: (t + step - 1).min(b), n: ((t + step - 1).min(b) - t + 1) as f64, ..Part::default() }).collect()
        };
        for (from, to, max) in [(103, 402, 40), (100, 109, 40), (7, 12, 2), (0, 3599, 300)] {
            let c = columns(s, from, to, max);
            assert!(c.len() as i64 <= max + 1);
            assert_eq!((c[0].t0, c[c.len() - 1].t1), (from, to));
            assert_eq!(c.iter().map(|x| x.n).sum::<f64>(), (to - from + 1) as f64);
            assert!(c.windows(2).all(|w| w[0].t1 + 1 == w[1].t0));
        }
    }
    #[test]
    fn verdicts() {
        let v = |now: i64, day: Value, week: Value| verdict(&json!({"now": {"n": now}, "day": day, "week": week}));
        let n = |n: i64| json!({"n": n});
        assert_eq!(v(100, Value::Null, Value::Null), "none");
        assert_eq!(v(10, n(20), n(5)), "few");
        assert_eq!(v(300, n(100), n(200)), "up");
        assert_eq!(v(400, n(100), n(200)), "high");
        assert_eq!(v(100, n(50), n(400)), "normal");
        assert_eq!(v(0, n(100), n(400)), "low");
        assert_eq!(v(70, n(100), Value::Null), "down");
    }
}
