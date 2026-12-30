//! Sites by time: the last two minutes of the events in arrays of fixed size. Works only while it is open.
use super::card::tip_at;
use super::controls::add_filter;
use super::flow_data::sampled_at;
use super::query::fmt_term;
use super::seconds::last_second;
use crate::prelude::*;
use crate::viz::{color, fit_canvas};
use crate::ws::{self, Off, Pack};
use std::collections::HashMap;

pub const SEC: i64 = 120;
const LEN: usize = SEC as usize;
/// Sites followed at most; a new one takes the place of the one with the fewest requests.
const CAP: usize = 64;
const TOP: usize = 12;
/// Seconds of a column, and how many columns there are.
const CELL: i64 = 2;
const COLS: i64 = SEC / CELL;
const ROW: f64 = 20.0;

#[derive(Clone)]
struct Site {
    c: [u32; LEN],
    n: u32,
}
#[derive(Default)]
struct Data {
    h: HashMap<String, Site>,
    head: i64,
    /// The first second seen.
    first: i64,
}
impl Data {
    fn advance(&mut self, s: i64) {
        if s <= self.head {
            return;
        }
        if self.head > 0 {
            let (head, gap) = (self.head, SEC.min(s - self.head));
            self.h.retain(|_, v| {
                for i in 1..=gap {
                    let old = std::mem::take(&mut v.c[((head + i) % SEC) as usize]);
                    v.n -= old
                }
                v.n > 0
            })
        }
        self.head = s
    }
    fn add(&mut self, host: &str, ts: f64) {
        let s = ts.floor() as i64;
        if self.first == 0 {
            self.first = s
        }
        self.advance(s);
        if host.is_empty() || s <= self.head - SEC {
            return;
        }
        if !self.h.contains_key(host) {
            if self.h.len() >= CAP {
                let least = self.h.iter().min_by_key(|(_, v)| v.n).map(|(k, _)| k.clone());
                least.map(|k| self.h.remove(&k));
            }
            self.h.insert(host.into(), Site { c: [0; LEN], n: 0 });
        }
        if let Some(v) = self.h.get_mut(host) {
            v.c[(s % SEC) as usize] += 1;
            v.n += 1
        }
    }
    fn top(&self, k: usize) -> Vec<(String, u32)> {
        let mut l: Vec<_> = self.h.iter().map(|(h, v)| (h.clone(), v.n)).collect();
        l.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        l.truncate(k);
        l
    }
}
/// The window of one screen; fed by the socket between `start` and `stop`.
#[derive(Default)]
pub struct HostWin {
    d: Rc<RefCell<Data>>,
    offs: RefCell<Vec<Off>>,
}
impl HostWin {
    pub fn start(&self) {
        if !self.offs.borrow().is_empty() {
            return;
        }
        let mut d = Data::default();
        // after a reconnect old events are in memory a second time: those that go back in time do not count
        let mut top = 0.0;
        for e in ws::ring() {
            let ts = e.g("ts").f();
            if ts >= top - 5.0 {
                d.add(e.g("host").s(), ts)
            }
            top = ts.max(top)
        }
        *self.d.borrow_mut() = d;
        let (a, b) = (self.d.clone(), self.d.clone());
        *self.offs.borrow_mut() = vec![
            ws::on_event(move |e, _| a.borrow_mut().add(e.g("host").s(), e.g("ts").f())),
            ws::on_pack(move |p| {
                if matches!(p, Pack::Gap) {
                    *b.borrow_mut() = Data::default()
                }
            }),
        ];
    }
    pub fn stop(&self) {
        self.offs.take().iter().for_each(Off::off);
        *self.d.borrow_mut() = Data::default()
    }
    pub fn advance(&self, to: i64) {
        self.d.borrow_mut().advance(to)
    }
    pub fn first(&self) -> i64 {
        self.d.borrow().first
    }
    pub fn top(&self, k: usize) -> Vec<(String, u32)> {
        self.d.borrow().top(k)
    }
}

#[derive(Default)]
struct S {
    rows: Vec<(String, Site)>,
    order: Vec<String>,
    order_at: f64,
    to: i64,
    moved: Option<(f64, f64)>,
}
pub struct Heat {
    win: HostWin,
    note: HtmlElement,
    names: Vec<HtmlElement>,
    cv: HtmlElement,
    ends: (HtmlElement, HtmlElement),
    s: RefCell<S>,
}
fn cell(r: &Site, to: i64, i: i64) -> u32 {
    (0..CELL).map(|k| r.c[(to - SEC + 1 + i * CELL + k).rem_euclid(SEC) as usize]).sum()
}
impl Heat {
    pub fn new(el: &HtmlElement) -> Rc<Heat> {
        el.html(&format!(
            "<p class=\"hint lf-hn\"></p><div class=\"lf-heat\"><div class=\"lf-hl\">{}</div><div class=\"lf-hc\"><canvas role=\"img\" aria-label=\"{}\"></canvas></div></div>
    <div class=\"lf-hx mut small\"><span></span><span>{}</span><span></span></div>",
            "<button type=\"button\" class=\"lv-tb\" hidden></button>".repeat(TOP),
            te("liveflow.heat.aria"),
            te("liveflow.heat.scale")
        ));
        let h = Rc::new(Heat {
            win: HostWin::default(),
            note: el.must(".lf-hn"),
            names: el.qa(".lf-hl button"),
            cv: el.must("canvas"),
            ends: (el.must(".lf-hx span:first-child"), el.must(".lf-hx span:last-child")),
            s: RefCell::default(),
        });
        for (i, b) in h.names.iter().enumerate() {
            let me = h.clone();
            b.on("click", move |_| {
                let host = me.s.borrow().rows.get(i).map(|r| r.0.clone());
                if let Some(x) = host {
                    add_filter(fmt_term("host", &x, false))
                }
            })
        }
        let me = h.clone();
        h.cv.on("pointermove", move |e| me.hover(e.mouse().client_x() as f64, e.mouse().client_y() as f64));
        let me = h.clone();
        h.cv.on("pointerleave", move |_| me.leave());
        h
    }
    fn leave(&self) {
        let had = self.s.borrow_mut().moved.take().is_some();
        if had {
            tip::hide()
        }
    }
    fn hover(&self, x: f64, y: f64) {
        self.s.borrow_mut().moved = Some((x, y));
        let b = self.cv.get_bounding_client_rect();
        let (row, i) = (((y - b.top()) / ROW).floor(), ((x - b.left()) / b.width() * COLS as f64).floor() as i64);
        let html = {
            let s = self.s.borrow();
            let r = (row >= 0.0 && (0..COLS).contains(&i)).then(|| s.rows.get(row as usize)).flatten();
            r.map(|(host, r)| {
                let a = s.to - SEC + 1 + i * CELL;
                let n = if a + CELL <= self.win.first() { "—".into() } else { esc(super::tn("liveflow.n_req", cell(r, s.to, i) as usize)) };
                format!("<div class=\"tt-h\">{}</div><div class=\"tt-row\">{} – {}<b>{n}</b></div>", esc(host), hms(a), hms(a + CELL - 1))
            })
        };
        match html {
            Some(h) => tip_at(&h, x, y),
            None => tip::hide(),
        }
    }
    pub fn start(&self) {
        self.win.start();
        self.s.borrow_mut().order_at = 0.0
    }
    pub fn stop(&self) {
        self.win.stop();
        self.leave()
    }
    pub fn paint(&self) {
        let to = last_second();
        self.win.advance(to);
        let (rows, moved) = {
            let mut s = self.s.borrow_mut();
            s.to = to;
            // the order is renewed every five seconds, so that rows do not change places all the time
            if now_ms() - s.order_at > 5000.0 || s.order.is_empty() {
                s.order = self.win.top(TOP).into_iter().map(|x| x.0).collect();
                s.order_at = now_ms()
            }
            let d = self.win.d.borrow();
            s.rows = s.order.iter().filter_map(|h| Some((h.clone(), d.h.get(h)?.clone()))).collect();
            (s.rows.clone(), s.moved)
        };
        let first = self.win.first();
        let mut said = t("liveflow.heat.note");
        if sampled_at() > (to - SEC) as f64 {
            said += &format!(" {}", t("liveflow.heat.sampled"))
        }
        if first > to - SEC + 1 {
            said += &format!(" {}", tf("liveflow.heat.since", &[("v", &hms(first))]))
        }
        if self.note.get_txt() != said {
            self.note.txt(&said)
        }
        for (i, b) in self.names.iter().enumerate() {
            let r = rows.get(i);
            b.hide(r.is_none());
            let Some((host, r)) = r else { continue };
            let s = format!("{host} · {}", fmt(r.n));
            if b.get_txt() != s {
                b.txt(&s);
                b.set("title", &tf("liveflow.heat.pick", &[("v", host)]))
            }
        }
        self.ends.0.txt(&hms(to - SEC + 1));
        self.ends.1.txt(&hms(to));
        let w = self.cv.parent_element().map_or(0, |b| b.client_width()) as f64;
        if w == 0.0 {
            return;
        }
        let (c, cw) = (fit_canvas(self.cv.unchecked_ref(), w, rows.len() as f64 * ROW), w / COLS as f64);
        c.clear_rect(0.0, 0.0, w, rows.len() as f64 * ROW);
        let max = rows.iter().flat_map(|(_, r)| (0..COLS).map(move |i| cell(r, to, i))).max().unwrap_or(0).max(1);
        let (bg, acc) = (color("bg3"), color("acc"));
        for (y, (_, r)) in rows.iter().enumerate() {
            let top = y as f64 * ROW + 1.0;
            c.set_global_alpha(1.0);
            c.set_fill_style_str(&bg);
            c.fill_rect(0.0, top, w, ROW - 2.0);
            c.set_fill_style_str(&acc);
            for i in 0..COLS {
                let n = cell(r, to, i);
                if n > 0 {
                    c.set_global_alpha(0.12 + 0.88 * (n as f64 / max as f64).sqrt());
                    c.fill_rect(i as f64 * cw, top, cw, ROW - 2.0)
                }
            }
        }
        c.set_global_alpha(1.0);
        if let Some((x, y)) = moved {
            self.hover(x, y)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn window_of_two_minutes() {
        let mut d = Data::default();
        d.add("a", 1000.2);
        d.add("a", 1000.9);
        d.add("b", 1050.0);
        assert_eq!(d.top(5), [("a".to_string(), 2), ("b".to_string(), 1)]);
        assert_eq!(cell(&d.h["a"], 1001, COLS - 1), 2);
        // too old
        d.add("c", 930.0);
        assert_eq!(d.h.len(), 2);
        d.advance(1120);
        assert_eq!(d.top(5), [("b".to_string(), 1)]);
        d.advance(9000);
        assert!(d.h.is_empty());
    }
    #[test]
    fn a_new_site_takes_the_place_of_the_smallest() {
        let mut d = Data::default();
        for i in 0..CAP {
            d.add(&format!("s{i}"), 100.0);
            if i != 7 {
                d.add(&format!("s{i}"), 100.0)
            }
        }
        d.add("new", 100.0);
        assert!(d.h.len() == CAP && !d.h.contains_key("s7") && d.h["new"].n == 1);
    }
}
