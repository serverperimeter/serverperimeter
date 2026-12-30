//! The IP page and the history search.
//!
//! The page (/ip/<ip>, a window of its own) shows who an address is, what it does, when, its neighbours and its past.
//! Data: GET /api/ip/<ip>/profile (last 60 minutes from memory, or a range of the archive) and one request per slower
//! section. A new answer draws the whole page again; parts that come alone repaint their own box.
mod actions;
mod behave;
mod charts;
mod decide;
pub(crate) mod dialogs;
pub(crate) mod export;
mod gecmis;
pub(crate) mod history;
pub(crate) mod html;
mod live;
pub(crate) mod load;
mod nav;
mod net;
pub(crate) mod page;
mod play;
mod vis;

use crate::prelude::*;

pub(crate) use gecmis::Search;

/// Shown period: the last `m` minutes from memory, or `arch` (from, to) from the archive.
#[derive(Clone, PartialEq)]
struct Range {
    m: i64,
    arch: Option<(f64, f64)>,
    /// "24h", "7d", "date"
    key: String,
    label: String,
    /// Value of the date field.
    date: String,
}
impl Range {
    fn minutes(m: i64) -> Range {
        Range { m, arch: None, key: String::new(), label: String::new(), date: String::new() }
    }
    fn archive(&self) -> bool {
        self.arch.is_some()
    }
}

pub(crate) type Doc = Option<Rc<Value>>;
/// Everything the page knows. Drawing works on a copy (`st()`), which costs a few counters, so nothing stays borrowed.
/// Answers that failed are kept as `{err}` where the section shows the error.
#[derive(Clone)]
pub(crate) struct Page {
    pub(crate) ip: Rc<str>,
    /// Profile without its events, which `events` holds, oldest first.
    pub(crate) p: Doc,
    events: Rc<Vec<Rc<Value>>>,
    h: Doc,
    days: Doc,
    note: Doc,
    watch: Doc,
    rdns: Doc,
    cloud: Doc,
    rdap: Doc,
    /// The other address of the comparison.
    vs: Doc,
    /// Heavy comparisons (/extra).
    x: Doc,
    fpm: Doc,
    fps: Doc,
    asnh: Doc,
    pfx: Doc,
    v6: Doc,
    range: Range,
    ev_filter: String,
    /// Start of the chosen column of the chart, and its events.
    ev_min: Option<f64>,
    min_evs: Doc,
    ev_page: usize,
    live_on: bool,
    live_n: f64,
}
impl Page {
    fn new() -> Page {
        Page {
            ip: body().data("ip").into(),
            p: None,
            events: Rc::default(),
            h: None,
            days: None,
            note: None,
            watch: None,
            rdns: None,
            cloud: None,
            rdap: None,
            vs: None,
            x: None,
            fpm: None,
            fps: None,
            asnh: None,
            pfx: None,
            v6: None,
            range: Range::minutes(60),
            ev_filter: String::new(),
            ev_min: None,
            min_evs: None,
            ev_page: 1,
            live_on: true,
            live_n: 0.0,
        }
    }
}
thread_local! {
    static PAGE: RefCell<Option<Page>> = const { RefCell::new(None) };
}
/// A copy of the state.
pub(crate) fn st() -> Page {
    PAGE.with_borrow_mut(|p| p.get_or_insert_with(Page::new).clone())
}
fn up<T>(f: impl FnOnce(&mut Page) -> T) -> T {
    PAGE.with_borrow_mut(|p| f(p.get_or_insert_with(Page::new)))
}
pub(crate) fn ip() -> Rc<str> {
    up(|p| p.ip.clone())
}
fn root_el() -> HtmlElement {
    el("#ipp")
}
/// `/api/ip/<ip>/<what>`
pub(crate) fn own_api(what: &str) -> String {
    format!("/api/ip/{}/{what}", encode(&ip()))
}

/// The IP page (ippage.js), page "ip".
pub fn start_page() {
    if ls_get("hpm.ippSum").is_some_and(|v| !v.is_empty()) {
        body().cls("ipp-sum", true)
    }
    actions::listen_all();
    on("banned", |_| after(800, load::refresh));
    load::read_url();
    spawn(async {
        load::refresh_all().await;
        live::connect()
    });
}
