//! State of the log and its fixed elements. Take what is needed out of `st` and let go of it before touching anything that
//! may fire an event (focus, removing or replacing elements, dialogs).
use super::bulk::Pick;
use super::filter::{Filter, Snap, Sort, HIDES};
use super::place::{Placer, Row, Rows};
use crate::prelude::*;
use crate::pro::facts;
use crate::screens::merged;
use std::sync::LazyLock;

/// Rows on screen.
pub const MAX: usize = 300;

#[derive(Clone, Copy)]
pub struct Col {
    pub id: &'static str,
    /// Text or its key.
    pub label: &'static str,
    pub title: &'static str,
    pub cls: &'static str,
    /// Not shown unless chosen.
    pub off: bool,
}
pub(crate) const fn col(id: &'static str, label: &'static str, title: &'static str, cls: &'static str, off: bool) -> Col {
    Col { id, label, title, cls, off }
}
const OPEN: [Col; 17] = [
    col("ts", "live.col.ts", "", "", false),
    col("ip", "IP", "", "", false),
    col("cc", "live.col.cc", "", "", false),
    col("asn", "ASN", "", "", false),
    col("via", "live.col.via", "live.col.via_tip", "", false),
    col("st", "live.col.st", "", "num", false),
    col("ms", "live.col.ms", "", "num", false),
    col("bytes", "live.col.bytes", "", "num", false),
    col("req", "live.col.req", "", "", false),
    col("ref", "liverow.col.ref", "liverow.col.ref_tip", "", true),
    col("ua", "User-Agent", "", "", false),
    col("fp", "fp", "", "", false),
    col("act", "live.col.act", "", "", false),
    col("flags", "live.col.flags", "live.col.flags_tip", "", false),
    col("score", "liverow.col.score", "liverow.col.score_tip", "num", true),
    col("al", "live.col.al", "Accept-Language", "", true),
    col("fe", "Frontend", "", "", true),
];
static COLS: LazyLock<Vec<Col>> = LazyLock::new(|| merged(&OPEN, &facts::COLS.map(|(after, c, _)| (after, c)), |c| c.id));
/// All columns; the paid modules add theirs.
pub fn cols() -> &'static [Col] {
    &COLS
}
/// Known columns in their order; the time is always there.
pub fn ok_cols(ids: &[&str]) -> Vec<&'static str> {
    cols().iter().map(|c| c.id).filter(|id| *id == "ts" || ids.contains(id)).collect()
}
pub fn def_cols() -> Vec<&'static str> {
    cols().iter().filter(|c| !c.off).map(|c| c.id).collect()
}

pub struct St {
    pub visible: bool,
    pub paused: bool,
    pub missed: usize,
    pub pending: Vec<Rc<Value>>,
    /// Too much waited: build the table again instead of adding rows.
    pub stale: bool,
    pub rows: Vec<u32>,
    pub by_id: Rows,
    pub placer: Placer,
    /// Row whose detail is open, and the detail.
    pub open: u32,
    pub det: Option<HtmlElement>,
    /// Row the keyboard stands on.
    pub cur: u32,
    pub f: Filter,
    pub sel: Vec<Pick>,
    pub view: &'static str,
    pub own: Snap,
    pub cols: Vec<&'static str>,
    pub sort: Option<Sort>,
    pub group: bool,
    pub fold: bool,
    pub comfy: bool,
    pub stats_on: bool,
    pub filters_on: bool,
    pub sound: bool,
    pub notify: bool,
    pub full: bool,
    pub phone: bool,
    pub last_flush: f64,
    pub sort_at: f64,
    pub tick_n: u32,
}
impl St {
    fn new() -> St {
        let texts = |k: &str| pref(k).arr().iter().map(|x| x.text()).collect::<Vec<_>>();
        let f = Filter {
            hide: HIDES.map(|(id, ..)| match id {
                "l-hidechal" | "l-hidebots" => pref(id) == Value::Bool(true),
                _ => pref(id) != Value::Bool(false),
            }),
            ban_st: Some(pref("l-banst").text()).filter(|x| x == "only" || x == "hide").unwrap_or_default(),
            nets: texts("l-netonly"),
            methods: texts("l-methods"),
            ..Filter::default()
        };
        St {
            visible: false,
            paused: false,
            missed: 0,
            pending: vec![],
            stale: false,
            rows: vec![],
            by_id: Rows::new(),
            placer: Placer::default(),
            open: 0,
            det: None,
            cur: 0,
            f,
            sel: vec![],
            view: "all",
            own: Snap::default(),
            cols: first_cols(),
            sort: Sort::read(&pref("l-sort")),
            group: pref("l-group") == Value::Bool(true),
            fold: pref("l-fold") == Value::Bool(true),
            comfy: pref("l-dense").s() == "comfy",
            stats_on: pref("l-stats") != Value::Bool(false),
            filters_on: false,
            sound: pref("l-sound") == Value::Bool(true),
            notify: pref("l-notify") == Value::Bool(true) && super::alerts::granted(),
            full: false,
            phone: false,
            last_flush: 0.0,
            sort_at: 0.0,
            tick_n: 0,
        }
    }
    pub fn row(&self, id: u32) -> Option<&Row> {
        self.by_id.get(&id)
    }
    pub fn list(&self) -> impl Iterator<Item = &Row> {
        self.rows.iter().filter_map(|id| self.by_id.get(id))
    }
    pub fn picked(&self, ip: &str) -> bool {
        self.sel.iter().any(|p| p.ip == ip)
    }
    pub fn pick(&mut self, e: &Value, on: bool) {
        let ip = e.g("ip").s();
        if !on {
            self.sel.retain(|p| p.ip != ip)
        } else if !self.picked(ip) {
            self.sel.push(Pick::of(e))
        }
    }
}
/// Columns that came later are added once to a saved choice.
fn first_cols() -> Vec<&'static str> {
    let saved = pref("l-cols");
    let mut l: Vec<String> = match &saved {
        Value::Array(a) => a.iter().map(|x| x.text()).collect(),
        _ => def_cols().into_iter().map(String::from).collect(),
    };
    for (_, Col { id, .. }, flag) in facts::COLS {
        if pref(flag).on() {
            continue;
        }
        let new = !l.iter().any(|x| x == id);
        if new {
            l.push(id.into());
        }
        if new || id == "net" {
            set_pref(flag, true);
            set_pref("l-cols", l.clone());
        }
    }
    ok_cols(&l.iter().map(String::as_str).collect::<Vec<_>>())
}

pub struct Dom {
    pub el: HtmlElement,
    pub panel: HtmlElement,
    pub tb: HtmlElement,
    pub thead: HtmlElement,
    pub wrap: HtmlElement,
    pub split: HtmlElement,
}
impl Dom {
    /// Part of the screen's own markup, by its id.
    pub fn id(&self, id: &str) -> HtmlElement {
        self.el.must(&format!("#{id}"))
    }
    pub fn opt(&self, id: &str) -> Option<HtmlElement> {
        self.el.q(&format!("#{id}"))
    }
}
thread_local! {
    static S: RefCell<St> = RefCell::new(St::new());
    static D: RefCell<Option<Rc<Dom>>> = const { RefCell::new(None) };
}
pub fn st<R>(f: impl FnOnce(&mut St) -> R) -> R {
    S.with_borrow_mut(f)
}
/// `None` until the tab was opened once.
pub fn dom() -> Option<Rc<Dom>> {
    D.with_borrow(|d| d.clone())
}
pub fn set_dom(d: Dom) -> Rc<Dom> {
    let d = Rc::new(d);
    D.with_borrow_mut(|x| *x = Some(d.clone()));
    d
}
/// A preference is kept only in the "All" view: what is changed in a ready-made one leaves the reader's settings alone.
pub fn keep(k: &str, v: impl Into<Value>) {
    if st(|s| s.view == "all") {
        set_pref(k, v)
    }
}
