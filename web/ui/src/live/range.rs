//! Period of the live screen: the 1/5/15/30/60 minute buttons of the header, or a stretch marked in the chart.
use super::seconds::last_second;
use crate::core::state;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

/// Seconds, both ends included; `m` is 0 for a marked stretch.
#[derive(Clone, Copy, PartialEq)]
pub struct Range {
    pub from: i64,
    pub to: i64,
    pub m: i64,
}
thread_local! {
    static SUBS: RefCell<Vec<Rc<dyn Fn()>>> = const { RefCell::new(Vec::new()) };
    static FIXED: Cell<Option<(i64, i64)>> = const { Cell::new(None) };
    static WIRED: Cell<bool> = const { Cell::new(false) };
}
pub fn is_fixed() -> bool {
    FIXED.get().is_some()
}
pub fn range() -> Range {
    if let Some((from, to)) = FIXED.get() {
        return Range { from, to, m: 0 };
    }
    let (to, m) = (last_second(), state().m);
    Range { from: to - m * 60 + 1, to, m }
}
/// For the server: `m=5` or `from=…&to=…`
pub fn range_qs() -> String {
    match FIXED.get() {
        Some((from, to)) => format!("from={from}&to={to}"),
        None => format!("m={}", state().m),
    }
}
pub fn set_fixed(a: i64, b: i64) {
    FIXED.set(Some((a.min(b), a.max(b))));
    fire()
}
pub fn clear_fixed() {
    if FIXED.take().is_some() {
        fire()
    }
}
pub fn on_range(f: impl Fn() + 'static) {
    SUBS.with_borrow_mut(|s| s.push(Rc::new(f)));
    if !WIRED.replace(true) {
        crate::core::on("window", |_| {
            FIXED.set(None);
            fire()
        });
    }
}
fn fire() {
    let l = SUBS.with_borrow(|s| s.clone());
    l.iter().for_each(|f| f())
}
