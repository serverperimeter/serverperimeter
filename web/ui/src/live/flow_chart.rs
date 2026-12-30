//! Chart of the flow (canvas): passed + held + stopped, a strip of 5xx below, event marks above. A stretch is marked with the
//! pointer or the keyboard. The canvas is drawn only by `draw`, once a second; cursor and selection are layers of their own.
use super::card::tip_at;
use super::flow_data::cov;
use super::flow_math::{columns, step_for, Mark, BURST_N, BURST_SHARE, RISE_MORE, RISE_X};
use super::focus_still;
use super::range::{clear_fixed, is_fixed, set_fixed};
use super::seconds::{last_second, series, Part};
use crate::prelude::*;
use crate::viz::{color, fit_canvas, Linear};
use std::collections::HashMap;

struct View {
    from: i64,
    to: i64,
    pts: Vec<Part>,
    w: f64,
    h: f64,
}
#[derive(Clone, Copy)]
struct Drag {
    x: f64,
    i: usize,
    j: usize,
    on: bool,
}
struct Sign {
    el: HtmlElement,
    m: Mark,
    label: String,
}
#[derive(Default)]
struct S {
    /// What was drawn last.
    v: Option<Rc<View>>,
    drag: Option<Drag>,
    /// Pointer over the chart.
    moved: Option<(f64, f64)>,
    /// Second of the column under the keyboard, and where its selection began.
    key: Option<i64>,
    anchor: Option<i64>,
    mark_at: f64,
    tip: bool,
    signs: HashMap<(&'static str, i64), Sign>,
}
pub struct Chart {
    wrap: HtmlElement,
    cv: HtmlElement,
    sel: HtmlElement,
    cur: HtmlElement,
    marks: HtmlElement,
    say: HtmlElement,
    /// Only to look at (wall view).
    passive: bool,
    font: f64,
    left: f64,
    bottom: f64,
    s: RefCell<S>,
}
const RIGHT: f64 = 8.0;
const TOP: f64 = 22.0;

fn when(p: &Part) -> String {
    if p.t0 == p.t1 { hms(p.t0) } else { format!("{} – {}", hms(p.t0), hms(p.t1)) }
}
fn mark_tip(m: &Mark) -> String {
    let row = |k: &str, v: String| format!("<div class=\"tt-row\">{}<b>{}</b></div>", te(k), esc(v));
    let small = |s: String| format!("<div class=\"mut small\">{}</div>", esc(s));
    let body = match m.kind {
        "rise" => {
            row("liveflow.mark.rise_now", fmt1(m.n / 10.0)) + &row("liveflow.mark.rise_before", fmt1(m.base / 10.0)) + &small(tf("liveflow.mark.rise_rule", &[("x", &RISE_X), ("m", &RISE_MORE)]))
        }
        "e5" => row("liveflow.s5", fmt(m.n)) + &small(tf("liveflow.mark.e5_rule", &[("m", &BURST_N), ("p", &BURST_SHARE)])),
        _ => {
            let more = m.n as usize - m.list.len();
            let l: String = m.list.iter().map(|x| format!("<div class=\"clip\">{}</div>", esc(x))).collect();
            l + &if more > 0 { format!("<div class=\"mut\">{}</div>", esc(tf("liveflow.mark.more", &[("v", &fmt(more))]))) } else { String::new() }
        }
    };
    let pick = t(if m.kind == "rule" { "liveflow.mark.pick_rule" } else { "liveflow.mark.pick" });
    format!("<div class=\"tt-h\">{} · {}</div>{body}{}", hms(m.at), te(&format!("liveflow.mark.{}", m.kind)), small(pick))
}

impl View {
    /// Column that holds a second.
    fn col(&self, s: i64) -> usize {
        self.pts.iter().position(|p| p.t1 >= s).unwrap_or(self.pts.len() - 1)
    }
}
impl Chart {
    pub fn new(host: &HtmlElement, passive: bool, font: f64) -> Rc<Chart> {
        host.html(&format!(
            "<div class=\"lf-cw{}\" role=\"group\"{} aria-label=\"{}\">
    <canvas aria-hidden=\"true\"></canvas><i class=\"lf-sel\" hidden></i><i class=\"lf-cur\" hidden></i><div class=\"lf-mks\"></div></div><span class=\"lv-vh\" role=\"status\" aria-live=\"polite\"></span>",
            if passive { " passive" } else { "" },
            if passive { "" } else { " tabindex=\"0\"" },
            te(if passive { "liveflow.chart.aria" } else { "liveflow.chart.keys" })
        ));
        let c = Rc::new(Chart {
            wrap: host.must(".lf-cw"),
            cv: host.must("canvas"),
            sel: host.must(".lf-sel"),
            cur: host.must(".lf-cur"),
            marks: host.must(".lf-mks"),
            say: host.must("[role=\"status\"]"),
            passive,
            font,
            left: (font * 3.4).round(),
            bottom: (font * 1.4).round() + 8.0,
            s: RefCell::default(),
        });
        if !passive {
            c.wire()
        }
        c
    }
    fn view(&self) -> Option<Rc<View>> {
        self.s.borrow().v.clone()
    }
    fn x(&self, v: &View, s: f64) -> f64 {
        self.left + (s - v.from as f64) / (v.to - v.from + 1) as f64 * (v.w - self.left - RIGHT)
    }
    /// Puts a layer over the seconds from `a` to `b`.
    fn place(&self, v: &View, el: &HtmlElement, a: i64, b: i64) {
        let (x0, x1) = (self.x(v, a as f64), self.x(v, (b + 1) as f64));
        el.css("left", &format!("{x0}px"));
        el.css("width", &format!("{}px", (x1 - x0).max(1.0)));
        el.hide(false)
    }
    fn col_at(&self, v: &View, cx: f64) -> usize {
        let f = (cx - self.wrap.get_bounding_client_rect().left() - self.left) / (v.w - self.left - RIGHT);
        let s = v.from as f64 + f.clamp(0.0, 0.9999) * (v.to - v.from + 1) as f64;
        v.pts.iter().position(|p| s < (p.t1 + 1) as f64).unwrap_or(v.pts.len() - 1)
    }
    fn tip(&self, html: &str, x: f64, y: f64) {
        self.s.borrow_mut().tip = true;
        tip_at(html, x, y)
    }
    fn hide_tip(&self) {
        if std::mem::take(&mut self.s.borrow_mut().tip) {
            tip::hide()
        }
    }
    /// Nothing is pointed at or marked any more.
    fn clear(&self) {
        {
            let mut s = self.s.borrow_mut();
            (s.key, s.anchor, s.moved) = (None, None, None);
        }
        self.cur.hide(true);
        self.sel.hide(true);
        self.hide_tip()
    }
    fn show_col(&self, v: &View, i: usize, x: f64, y: f64) {
        let (p, c) = (&v.pts[i], cov());
        self.place(v, &self.cur, p.t0, p.t1);
        if c > p.t1 {
            return self.tip(&format!("<div class=\"tt-h\">{}</div><div class=\"mut\">{}</div>", when(p), esc(tf("liveflow.no_data", &[("v", &hms(c))]))), x, y);
        }
        let rows = [("lf-pass", "liveflow.fig.pass", p.pass), ("lf-held", "liveflow.fig.held", p.held), ("lf-out", "liveflow.fig.out", p.out), ("lf-e5", "liveflow.s5", p.s5)]
            .map(|(cls, k, n)| {
                let part = if n > 0.0 && p.n > 0.0 { format!(" · {}", pct(100.0 * n / p.n)) } else { String::new() };
                format!("<div class=\"tt-row\"><i class=\"sw {cls}\"></i>{}<b>{}{part}</b></div>", te(k), fmt(n))
            })
            .concat();
        self.tip(&format!("<div class=\"tt-h\">{}</div><div class=\"tt-row tt-total\">{}<b>{}</b></div>{rows}", when(p), te("liveflow.fig.n"), fmt(p.n)), x, y)
    }
    fn paint_sel(&self, v: &View) {
        let (drag, anchor, key) = {
            let s = self.s.borrow();
            (s.drag, s.anchor, s.key)
        };
        let span = match (drag, anchor.zip(key)) {
            (Some(d), _) => Some((d.i.min(d.j), d.i.max(d.j))),
            (_, Some((a, k))) => {
                let (i, j) = (v.col(a), v.col(k));
                Some((i.min(j), i.max(j)))
            }
            _ => None,
        };
        match span.and_then(|(i, j)| v.pts.get(i).zip(v.pts.get(j))) {
            Some((a, b)) => self.place(v, &self.sel, a.t0, b.t1),
            None => self.sel.hide(true),
        }
    }

    // ---------- pointer and keyboard ----------
    fn wire(self: &Rc<Self>) {
        let on = |ev: &str, f: fn(&Rc<Chart>, &Event)| {
            let me = self.clone();
            self.wrap.on(ev, move |e| f(&me, &e))
        };
        on("pointerdown", |c, e| {
            let m = e.mouse();
            let Some(v) = c.view().filter(|_| m.button() == 0 && e.hit(".lf-mk").is_none()) else { return };
            c.clear();
            let x = m.client_x() as f64;
            let i = c.col_at(&v, x);
            c.s.borrow_mut().drag = Some(Drag { x, i, j: i, on: false });
            let _ = c.wrap.set_pointer_capture(e.unchecked_ref::<web_sys::PointerEvent>().pointer_id());
        });
        on("pointermove", |c, e| {
            let Some(v) = c.view() else { return };
            let dragging = c.s.borrow().drag.is_some();
            if !dragging && e.hit(".lf-mk").is_some() {
                return;
            }
            let (x, y) = (e.mouse().client_x() as f64, e.mouse().client_y() as f64);
            let i = c.col_at(&v, x).min(v.pts.len() - 1);
            let paint = {
                let mut s = c.s.borrow_mut();
                s.moved = Some((x, y));
                match &mut s.drag {
                    Some(d) => {
                        d.j = i;
                        d.on |= (x - d.x).abs() >= 4.0;
                        d.on
                    }
                    None => {
                        (s.key, s.anchor) = (None, None);
                        false
                    }
                }
            };
            if paint {
                c.paint_sel(&v)
            } else if !dragging {
                c.sel.hide(true)
            }
            c.show_col(&v, i, x, y)
        });
        on("pointerup", |c, _| {
            let d = c.s.borrow_mut().drag.take();
            let Some((d, v)) = d.filter(|d| d.on).zip(c.view()) else { return };
            let (a, b) = (v.pts[d.i.min(d.j)].t0, v.pts[d.i.max(d.j)].t1);
            c.clear();
            set_fixed(a, b)
        });
        on("pointercancel", |c, _| {
            c.s.borrow_mut().drag = None;
            c.clear()
        });
        on("pointerleave", |c, _| {
            let idle = {
                let s = c.s.borrow();
                s.drag.is_none() && s.key.is_none()
            };
            if idle {
                c.clear()
            }
        });
        // a press on a mark chooses its stretch; a double click right after it must not take that back
        on("dblclick", |c, _| {
            let late = now_ms() - c.s.borrow().mark_at > 600.0;
            if late {
                clear_fixed()
            }
        });
        on("blur", |c, _| {
            let had = c.s.borrow().key.is_some();
            if had {
                c.clear()
            }
        });
        on("keydown", |c, e| c.press(e));
    }
    fn press(&self, e: &Event) {
        let (Some(v), k) = (self.view(), e.kbd()) else { return };
        if k.ctrl_key() || k.meta_key() || k.alt_key() {
            return;
        }
        if k.key() == "Escape" {
            let had = {
                let mut s = self.s.borrow_mut();
                s.drag.take().is_some() || s.anchor.is_some() || s.key.is_some()
            };
            if had {
                self.clear()
            } else if is_fixed() {
                clear_fixed()
            } else {
                return;
            }
            e.prevent_default();
            return e.stop_propagation();
        }
        if e.target_el().as_ref() != Some(&self.wrap) {
            return;
        }
        let last = v.pts.len() as i64 - 1;
        let (key, anchor) = {
            let s = self.s.borrow();
            (s.key, s.anchor)
        };
        let by = match k.key().as_str() {
            "ArrowLeft" => -1,
            "ArrowRight" => 1,
            "PageUp" => -10,
            "PageDown" => 10,
            "Home" => -last - 1,
            "End" => last + 1,
            "Enter" => {
                let Some(key) = key else { return };
                e.prevent_default();
                let (i, j) = (v.col(anchor.unwrap_or(key)), v.col(key));
                self.clear();
                return set_fixed(v.pts[i.min(j)].t0, v.pts[i.max(j)].t1);
            }
            _ => return,
        };
        e.prevent_default();
        // from nowhere, a step to the left lands on the last column
        let i = key.map_or(last + (by < 0) as i64, |k| v.col(k) as i64);
        let j = (i + by).clamp(0, last) as usize;
        {
            let mut s = self.s.borrow_mut();
            s.moved = None;
            s.anchor = k.shift_key().then(|| anchor.or(key).unwrap_or(v.pts[last as usize].t0));
            s.key = Some(v.pts[j].t0);
        }
        let (p, r) = (&v.pts[j], self.wrap.get_bounding_client_rect());
        self.show_col(&v, j, r.left() + self.x(&v, (p.t1 + 1) as f64), r.top() + TOP);
        self.paint_sel(&v);
        self.say.txt(&tf("liveflow.chart.say", &[("at", &when(p)), ("n", &fmt(p.n)), ("pass", &fmt(p.pass)), ("held", &fmt(p.held)), ("out", &fmt(p.out)), ("e5", &fmt(p.s5))]))
    }

    // ---------- marks ----------
    fn sign(self: &Rc<Self>, m: &Mark) -> HtmlElement {
        let b = create(if self.passive { "span" } else { "button" }, &format!("lf-mk {}", m.kind));
        b.txt(match m.kind {
            "rise" => "▲",
            "e5" => "5xx",
            _ => "+",
        });
        if self.passive {
            return b;
        }
        b.set("type", "button");
        let id = (m.kind, m.key);
        let mark = move |c: &Chart| c.s.borrow().signs.get(&id).map(|x| x.m.clone());
        let me = self.clone();
        b.on("click", move |_| {
            let Some(m) = mark(&me) else { return };
            me.s.borrow_mut().mark_at = now_ms();
            me.clear();
            focus_still(&me.wrap);
            set_fixed(m.t0, m.t1.min(last_second()))
        });
        let me = self.clone();
        b.on("pointerenter", move |e| {
            let Some(m) = mark(&me) else { return };
            me.cur.hide(true);
            me.s.borrow_mut().moved = None;
            me.tip(&mark_tip(&m), e.mouse().client_x() as f64, e.mouse().client_y() as f64)
        });
        let (me, el) = (self.clone(), b.clone());
        b.on("focus", move |_| {
            let Some(m) = mark(&me) else { return };
            let r = el.get_bounding_client_rect();
            me.tip(&mark_tip(&m), r.right(), r.bottom())
        });
        for ev in ["pointerleave", "blur"] {
            let me = self.clone();
            b.on(ev, move |_| me.hide_tip())
        }
        b
    }
    fn paint_marks(self: &Rc<Self>, v: &View, l: &[Mark]) {
        let mut seen = vec![];
        for m in l.iter().filter(|m| m.at >= (v.from - 9) as f64 && m.at <= (v.to + 1) as f64) {
            let id = (m.kind, m.key);
            seen.push(id);
            let had = self.s.borrow().signs.contains_key(&id);
            if !had {
                let el = self.sign(m);
                self.marks.add(&el);
                self.s.borrow_mut().signs.insert(id, Sign { el, m: m.clone(), label: String::new() });
            }
            let label = format!("{} {}", hms(m.at), t(&format!("liveflow.mark.{}", m.kind)));
            let mut s = self.s.borrow_mut();
            let Some(x) = s.signs.get_mut(&id) else { continue };
            x.m = m.clone();
            if !self.passive && x.label != label {
                x.el.set("aria-label", &label);
                x.label = label
            }
            x.el.css("left", &format!("{}px", self.x(v, m.at.max(v.from as f64))))
        }
        let gone: Vec<Sign> = {
            let mut s = self.s.borrow_mut();
            let ids: Vec<_> = s.signs.keys().copied().filter(|id| !seen.contains(id)).collect();
            ids.iter().filter_map(|id| s.signs.remove(id)).collect()
        };
        for x in gone {
            if x.el.is(":hover, :focus") {
                self.hide_tip()
            }
            x.el.remove()
        }
    }

    // ---------- drawing ----------
    pub fn draw(self: &Rc<Self>, from: i64, to: i64, marks: &[Mark]) {
        // the picture stands still while a stretch is dragged
        if self.s.borrow().drag.is_some() {
            return;
        }
        let (w, h) = (self.wrap.client_width() as f64, self.wrap.client_height() as f64);
        if w < 80.0 || h < 60.0 {
            return;
        }
        let inner = w - self.left - RIGHT;
        let pts = columns(series, from, to, (inner / 3.0) as i64);
        if pts.is_empty() {
            return;
        }
        let v = Rc::new(View { from, to, pts, w, h });
        self.s.borrow_mut().v = Some(v.clone());
        self.paint(&v);
        self.paint_marks(&v, marks);
        let (key, anchor, moved) = {
            let s = self.s.borrow();
            (s.key, s.anchor, s.moved)
        };
        if let Some(k) = key {
            if k < from || anchor.is_some_and(|a| a < from) {
                return self.clear();
            }
            let p = &v.pts[v.col(k)];
            self.place(&v, &self.cur, p.t0, p.t1);
            self.paint_sel(&v)
        } else if let Some((x, y)) = moved {
            self.show_col(&v, self.col_at(&v, x), x, y)
        }
    }
    fn paint(&self, v: &View) {
        let (w, h, left, font) = (v.w, v.h, self.left, self.font);
        let c = fit_canvas(self.cv.unchecked_ref(), w, h);
        let y0 = h - self.bottom;
        c.clear_rect(0.0, 0.0, w, h);
        let max = v.pts.iter().map(|p| p.n / p.secs()).fold(1.0, f64::max);
        let y = Linear::new((0.0, max), (y0, TOP)).nice(3);
        let family = window().get_computed_style(&self.wrap).ok().flatten().and_then(|s| s.get_property_value("font-family").ok()).unwrap_or_else(|| "sans-serif".into());
        c.set_font(&format!("{font}px {family}"));
        c.set_line_width(1.0);
        c.set_text_baseline("middle");
        c.set_text_align("right");
        let (line, mut_) = (color("line"), color("mut"));
        for k in y.ticks(3) {
            let yy = y.at(k).round() + 0.5;
            c.set_stroke_style_str(&line);
            c.begin_path();
            c.move_to(left, yy);
            c.line_to(w - RIGHT, yy);
            c.stroke();
            c.set_fill_style_str(&mut_);
            let _ = c.fill_text(&compact(k), left - 6.0, yy);
        }
        let start = cov();
        if start > v.from {
            let x = self.x(v, start.min(v.to + 1) as f64);
            c.set_fill_style_str(&color("bg3"));
            c.fill_rect(left, TOP, x - left, y0 - TOP);
            c.set_fill_style_str(&mut_);
            c.set_text_align("left");
            let s = t("liveflow.chart.none");
            if c.measure_text(&s).is_ok_and(|m| m.width() < x - left - 12.0) {
                let _ = c.fill_text(&s, left + 6.0, (TOP + y0) / 2.0);
            }
        }
        // layers from the bottom: passed, held, stopped
        let gap = if (w - left - RIGHT) / v.pts.len() as f64 > 4.0 { 1.0 } else { 0.0 };
        let mut base = vec![0.0; v.pts.len()];
        for (name, k) in [("acc", "pass"), ("chal", "held"), ("deny", "out")] {
            c.set_fill_style_str(&color(name));
            for (p, b) in v.pts.iter().zip(&mut base) {
                let n = p.get(k) / p.secs();
                if n == 0.0 {
                    continue;
                }
                let (x, a) = (self.x(v, p.t0 as f64), y.at(*b));
                *b += n;
                let top = y.at(*b);
                c.fill_rect(x, top, self.x(v, (p.t1 + 1) as f64) - x - gap, (a - top).max(0.5))
            }
        }
        c.set_fill_style_str(&color("e5"));
        for p in v.pts.iter().filter(|p| p.s5 > 0.0) {
            let x = self.x(v, p.t0 as f64);
            c.fill_rect(x, y0 + 1.0, (self.x(v, (p.t1 + 1) as f64) - x - gap).max(2.0), 4.0)
        }
        c.set_fill_style_str(&mut_);
        c.set_text_align("center");
        c.set_text_baseline("alphabetic");
        let step = step_for(v.to - v.from + 1, (((w - left - RIGHT) / (font * 7.0)) as i64).max(2));
        let mut s = (v.from + step - 1).div_euclid(step) * step;
        while s <= v.to {
            let (x, half) = (self.x(v, s as f64), font * 2.2);
            if x > left + half / 2.0 && x < w - half {
                let _ = c.fill_text(&if step < 60 { hms(s) } else { hm(s) }, x, h - 4.0);
            }
            s += step
        }
    }
    pub fn hide(&self) {
        self.s.borrow_mut().drag = None;
        self.clear()
    }
}
