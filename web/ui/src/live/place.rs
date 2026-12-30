//! Puts events into rows (no DOM): "Group" joins the same request in a row, "Fold files" turns the pictures, styles,
//! scripts and fonts of a page into a number on the page's row of the same address.
use crate::dom::HtmlElement;
use crate::json::{Jx, Value};
use std::collections::HashMap;
use std::rc::Rc;

const FILES: [&str; 18] = ["png", "jpg", "jpeg", "gif", "webp", "avif", "svg", "ico", "bmp", "css", "js", "mjs", "map", "woff", "woff2", "ttf", "otf", "eot"];
/// Seconds between two files of one page load.
const GAP: f64 = 10.0;

pub fn is_asset(e: &Value) -> bool {
    let ext = e.g("path").s().rsplit_once('.').map_or("", |x| x.1);
    FILES.iter().any(|x| x.eq_ignore_ascii_case(ext))
        && (200.0..400.0).contains(&e.g("st").f())
        && matches!(e.g("act").s(), "" | "-" | "chal-ok")
        && matches!(e.g("method").s(), "GET" | "HEAD")
}
/// Two requests are the same when these are.
fn same(a: &Value, b: &Value) -> bool {
    ["path", "ip", "method", "host"].iter().all(|k| a.g(k) == b.g(k))
}

pub struct Row {
    pub id: u32,
    pub ev: Rc<Value>,
    /// Time of the first request of the group.
    pub first: f64,
    pub n: usize,
    pub flood: bool,
    pub files: usize,
    pub fbytes: f64,
    file_ts: f64,
    pub tr: Option<HtmlElement>,
}
pub type Rows = HashMap<u32, Row>;

#[derive(Default)]
pub struct Placer {
    pub group: bool,
    pub fold: bool,
    seq: u32,
    last: u32,
    /// Row that takes the files of an address.
    page: HashMap<String, u32>,
}
impl Placer {
    /// Starts over; row numbers go on.
    pub fn reset(&mut self, group: bool, fold: bool) {
        *self = Placer { group, fold, seq: self.seq, ..Placer::default() }
    }
    /// (row, true) for a new one, (row, false) when an existing one grew.
    pub fn place(&mut self, ev: &Rc<Value>, flood: bool, rows: &mut Rows) -> (u32, bool) {
        let ts = ev.g("ts").f();
        if self.fold && is_asset(ev) {
            if let Some(p) = self.page.get(ev.g("ip").s()).and_then(|id| rows.get_mut(id)).filter(|p| ts - p.file_ts <= GAP) {
                p.files += 1;
                p.fbytes += ev.g("bytes").f();
                p.file_ts = p.file_ts.max(ts);
                p.flood |= flood;
                return (p.id, false);
            }
            return (self.open(ev, ts, flood, rows), true);
        }
        if self.group {
            if let Some(l) = rows.get_mut(&self.last).filter(|l| same(&l.ev, ev)) {
                l.n += 1;
                l.ev = ev.clone();
                l.file_ts = ts;
                l.flood |= flood;
                return (l.id, false);
            }
        }
        self.last = self.open(ev, ts, flood, rows);
        (self.last, true)
    }
    fn open(&mut self, ev: &Rc<Value>, ts: f64, flood: bool, rows: &mut Rows) -> u32 {
        self.seq += 1;
        let id = self.seq;
        rows.insert(id, Row { id, ev: ev.clone(), first: ts, n: 1, flood, files: 0, fbytes: 0.0, file_ts: ts, tr: None });
        if self.fold {
            if self.page.len() > 5000 {
                self.page.clear();
            }
            self.page.insert(ev.g("ip").text(), id);
        }
        id
    }
}

/// From the end: as many fitting events as fill the table, oldest first. Files and repeated requests open no row.
pub fn tail(src: &[Rc<Value>], fits: impl Fn(&Value) -> bool, max: usize, group: bool, fold: bool) -> Vec<Rc<Value>> {
    let (mut out, mut rows, mut prev): (Vec<Rc<Value>>, usize, Option<&Rc<Value>>) = (vec![], 0, None);
    for ev in src.iter().rev() {
        if rows >= max {
            break;
        }
        if !fits(ev) {
            continue;
        }
        out.push(ev.clone());
        if fold && is_asset(ev) {
            continue;
        }
        if !group || prev.is_none_or(|p| !same(p, ev)) {
            rows += 1;
        }
        prev = Some(ev);
    }
    out.reverse();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;
    fn ev(ts: f64, ip: &str, path: &str) -> Rc<Value> {
        Rc::new(json!({"ts": ts, "ip": ip, "path": path, "host": "h", "method": "GET", "st": 200, "act": "-", "bytes": 5}))
    }
    #[test]
    fn groups_and_folds() {
        let (mut p, mut rows) = (Placer::default(), Rows::new());
        p.reset(true, true);
        let src = [ev(1.0, "a", "/"), ev(2.0, "a", "/x.css"), ev(2.5, "b", "/y.js"), ev(3.0, "a", "/"), ev(12.9, "a", "/z.png"), ev(30.0, "a", "/z.png")];
        let got: Vec<_> = src.iter().map(|e| p.place(e, false, &mut rows)).collect();
        assert_eq!(got, [(1, true), (1, false), (2, true), (1, false), (1, false), (3, true)]);
        assert_eq!((rows[&1].n, rows[&1].files, rows[&1].fbytes), (2, 2, 10.0));
        // a row that left the table takes nothing more
        rows.remove(&3);
        assert_eq!(p.place(&ev(31.0, "a", "/z.png"), false, &mut rows), (4, true));
        assert_eq!(tail(&src, |_| true, 1, true, true).len(), 3);
        assert_eq!(tail(&src, |_| true, 2, false, false).len(), 2);
    }
}
