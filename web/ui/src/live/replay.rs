//! Replay: a period read with /api/history (the last minutes or a recording), played at 1x, 4x or 16x. Silence of more than
//! three seconds is skipped. This file holds the clock; `play` draws it.
use super::win::Win;
use super::{play, side, table};
use crate::prelude::*;

pub struct Tape {
    pub evs: Vec<Rc<Value>>,
    pub t0: f64,
    pub t1: f64,
    /// The server gave only the newest 5000 events.
    pub truncated: bool,
}
#[derive(Default)]
struct Run {
    tape: Option<Rc<Tape>>,
    /// Events played so far.
    i: usize,
    t: f64,
    wall: f64,
}
thread_local! {
    static R: RefCell<Run> = RefCell::default();
    static W: RefCell<Win> = RefCell::default();
    static SPEED: Cell<f64> = const { Cell::new(1.0) };
    static CLOCK: Interval = Interval::default();
    static ON: Cell<bool> = const { Cell::new(false) };
}
/// Does the screen show a replay?
pub fn on() -> bool {
    ON.get()
}
pub fn window<X>(f: impl FnOnce(&Win) -> X) -> X {
    W.with_borrow(f)
}
pub fn time() -> f64 {
    R.with_borrow(|r| r.t)
}
pub fn speed() -> f64 {
    SPEED.get()
}
pub fn playing() -> bool {
    CLOCK.with(Interval::running)
}
pub fn tape() -> Option<Rc<Tape>> {
    R.with_borrow(|r| r.tape.clone())
}
pub fn played() -> Vec<Rc<Value>> {
    R.with_borrow(|r| r.tape.as_ref().map(|t| t.evs[..r.i].to_vec()).unwrap_or_default())
}

/// First and last second of the period.
pub async fn load(from: i64, to: i64) -> Res<Tape> {
    let mut d = api(&format!("/api/history{}", qs(&[("from", &from.to_string()), ("to", &to.to_string()), ("limit", "5000")]))).await?;
    let truncated = d.g("truncated").on();
    let evs = match d.get_mut("events").map(Value::take) {
        Some(Value::Array(a)) => a,
        _ => vec![],
    };
    let mut evs: Vec<Rc<Value>> = evs.into_iter().filter(|e| e.g("ip").on()).map(Rc::new).collect();
    evs.sort_by(|a, b| a.g("ts").f().total_cmp(&b.g("ts").f()));
    let ts = |e: Option<&Rc<Value>>| e.map(|e| e.g("ts").f());
    Ok(Tape { t0: ts(evs.first()).filter(|_| truncated).unwrap_or(from as f64), t1: ts(evs.last()).unwrap_or(0.0).max(to as f64), evs, truncated })
}
pub fn put_in(t: Tape) {
    pause();
    SPEED.set(1.0);
    R.with_borrow_mut(|r| *r = Run { t: t.t0, tape: Some(Rc::new(t)), i: 0, wall: 0.0 });
    ON.set(true);
}
pub fn take_out() {
    pause();
    ON.set(false);
    R.with_borrow_mut(|r| *r = Run::default());
    W.with_borrow_mut(|w| *w = Win::default());
}
pub fn play() {
    let Some(t) = tape().filter(|t| !t.evs.is_empty() && !playing()) else { return };
    if R.with_borrow(|r| r.i) >= t.evs.len() {
        seek(t.t0)
    }
    R.with_borrow_mut(|r| r.wall = now_ms());
    CLOCK.with(|c| c.set(100, step));
    play::paint()
}
pub fn pause() {
    if playing() {
        CLOCK.with(Interval::clear);
        play::paint()
    }
}
pub fn toggle() {
    if playing() { pause() } else { play() }
}
pub fn set_speed(s: f64) {
    SPEED.set(s);
    play::paint()
}
fn step() {
    let Some(tape) = tape() else { return pause() };
    let (from, to, at) = R.with_borrow_mut(|r| {
        let now = now_ms();
        let dt = ((now - r.wall) / 1000.0).min(1.0);
        r.wall = now;
        let mut t = r.t + dt * SPEED.get();
        if let Some(next) = tape.evs.get(r.i).map(|e| e.g("ts").f()).filter(|x| *x > t + 3.0) {
            t = next - 0.5
        }
        r.t = t.min(tape.t1);
        let from = r.i;
        while tape.evs.get(r.i).is_some_and(|e| e.g("ts").f() <= r.t) {
            r.i += 1
        }
        if r.i >= tape.evs.len() {
            r.t = tape.t1
        }
        (from, r.i, r.t)
    });
    for e in &tape.evs[from..to] {
        W.with_borrow_mut(|w| w.ingest(e));
        side::push(e);
        table::feed(e);
    }
    if to >= tape.evs.len() {
        pause();
        play::ended()
    }
    play::tick(&tape, at)
}
/// To a moment: everything before it is worked through again.
pub fn seek(t: f64) {
    let Some(tape) = tape() else { return };
    let t = t.max(tape.t0).min(tape.t1);
    let i = tape.evs.partition_point(|e| e.g("ts").f() <= t);
    R.with_borrow_mut(|r| (r.t, r.i, r.wall) = (t, i, now_ms()));
    W.with_borrow_mut(|w| {
        *w = Win::default();
        for e in &tape.evs[..i] {
            w.ingest(e);
        }
    });
    side::fill();
    table::rebuild();
    play::tick(&tape, t)
}
