//! Live time series: status classes as stacked areas (2xx/3xx/4xx/403/5xx), lines for challenges, rate limit and
//! rules, a brush for a range and a tooltip.
use super::brush::Brush;
use super::{area, axis, color, line, stack, time_ticks, Linear, Side};
use crate::prelude::*;
use std::fmt::Write;

pub struct Series {
    pub k: &'static str,
    label: &'static str,
    pub c: &'static str,
    /// Opacity of the area; None: a line.
    fill: Option<f64>,
    dash: bool,
}
impl Series {
    pub fn label(&self) -> String {
        if self.label.contains('.') { t(self.label) } else { self.label.into() }
    }
    pub fn is_line(&self) -> bool {
        self.fill.is_none()
    }
}
const fn s(k: &'static str, label: &'static str, c: &'static str, fill: Option<f64>, dash: bool) -> Series {
    Series { k, label, c, fill, dash }
}
pub const SERIES: [Series; 8] = [
    s("s2", "2xx", "acc", Some(0.42), false),
    s("s3", "3xx", "s3", Some(0.5), false),
    s("s4", "4xx", "s4", Some(0.6), false),
    s("s403", "403", "deny", Some(0.72), false),
    s("s5", "5xx", "e5", Some(0.9), false),
    s("chal", "challenge", "chal", None, false),
    s("rl", "dash.chart.rate_limit", "rl", None, false),
    s("ban", "dash.chart.rule", "deny", None, true),
];
/// Counters of one step, in the order of `SERIES`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Point {
    pub t: f64,
    pub total: f64,
    pub v: [f64; 8],
}
impl Point {
    pub fn read(p: &Value) -> Option<Point> {
        Some(Point { t: to_epoch(p.g("t"))?, total: p.g("total").f(), v: SERIES.map(|s| p.g(s.k).f()) })
    }
}
/// Index of the point nearest to `t` (d3.bisector.center).
fn nearest(pts: &[Point], t: f64) -> usize {
    let i = pts.partition_point(|p| p.t < t).min(pts.len() - 1);
    if i > 0 && t - pts[i - 1].t < pts[i].t - t { i - 1 } else { i }
}

const TOP: f64 = 10.0;
const RIGHT: f64 = 12.0;
const BOTTOM: f64 = 22.0;
const LEFT: f64 = 44.0;
struct Inner {
    el: HtmlElement,
    svg: HtmlElement,
    h: f64,
    hidden: RefCell<Vec<String>>,
    pts: RefCell<Vec<Point>>,
    step: Cell<f64>,
    x: Cell<Option<Linear>>,
    sel: Cell<Option<(f64, f64)>>,
    brush: RefCell<Option<Brush>>,
}
#[derive(Clone)]
pub struct Timeseries(Rc<Inner>);
impl Timeseries {
    /// `on_brush` gets the chosen range in whole seconds, None once it is gone.
    pub fn new(el: &HtmlElement, height: f64, on_brush: impl Fn(Option<(f64, f64)>) + 'static) -> Timeseries {
        el.insert(
            "beforeend",
            &format!("<svg class=\"ts-svg\" height=\"{height}\"><g class=\"grid\"></g><g class=\"areas\"></g><g class=\"lines\"></g><g class=\"ax x\"></g><g class=\"ax y\"></g><g class=\"hover\" style=\"display:none\"><line class=\"rule\"></line></g><g class=\"brush\"></g></svg>"),
        );
        let svg = el.must(".ts-svg");
        let ts = Timeseries(Rc::new(Inner {
            el: el.clone(),
            svg: svg.clone(),
            h: height,
            hidden: RefCell::new(pref("tsHidden").arr().iter().map(|v| v.text()).collect()),
            pts: RefCell::default(),
            step: Cell::new(5.0),
            x: Cell::new(None),
            sel: Cell::new(None),
            brush: RefCell::new(None),
        }));
        let me = ts.clone();
        let brush = Brush::new(&svg, &svg.must(".brush"), move |r| {
            let sel = r.zip(me.0.x.get()).map(|((a, b), x)| (x.invert(a).floor(), x.invert(b).ceil()));
            me.0.sel.set(sel);
            on_brush(sel)
        });
        *ts.0.brush.borrow_mut() = Some(brush);
        let me = ts.clone();
        svg.on("mousemove", move |e| me.hover(e.mouse()));
        let g = svg.must(".hover");
        svg.on("mouseleave", move |_| {
            g.css("display", "none");
            tip::hide()
        });
        ts
    }
    pub fn update(&self, pts: Vec<Point>, step: f64) {
        *self.0.pts.borrow_mut() = pts;
        if step > 0.0 {
            self.0.step.set(step);
        }
        self.render()
    }
    pub fn resize(&self) {
        self.render()
    }
    pub fn toggle(&self, k: &str) {
        let l = {
            let mut h = self.0.hidden.borrow_mut();
            match h.iter().position(|x| x == k) {
                Some(i) => drop(h.remove(i)),
                None => h.push(k.into()),
            }
            json!(*h)
        };
        set_pref("tsHidden", l);
        self.render()
    }
    pub fn is_hidden(&self, k: &str) -> bool {
        self.0.hidden.borrow().iter().any(|x| x == k)
    }
    pub fn clear_brush(&self) {
        self.0.sel.set(None);
        self.brush().put(None)
    }
    fn brush(&self) -> Brush {
        self.0.brush.borrow().clone().expect("brush")
    }
    fn render(&self) {
        let me = &self.0;
        let w = me.el.client_width() as f64;
        if w == 0.0 {
            return;
        }
        let (pts, step, now) = (me.pts.borrow(), me.step.get(), now());
        let (right, bottom) = (w - RIGHT, me.h - BOTTOM);
        let x = Linear::new((pts.first().map_or(now - 300.0, |p| p.t), pts.last().map_or(now, |p| p.t + step)), (LEFT, right));
        me.x.set(Some(x));
        let shown: Vec<(usize, &Series)> = SERIES.iter().enumerate().filter(|s| !self.is_hidden(s.1.k)).collect();
        let (lines, areas): (Vec<_>, Vec<_>) = shown.into_iter().partition(|s| s.1.is_line());
        let rows: Vec<Vec<f64>> = pts.iter().map(|p| areas.iter().map(|s| p.v[s.0]).collect()).collect();
        let stacked = stack(&rows);
        let most = stacked.last().into_iter().flatten().map(|y| y.1).chain(lines.iter().flat_map(|s| pts.iter().map(|p| p.v[s.0]))).fold(0.0, f64::max);
        let y = Linear::new((0.0, most.max(4.0)), (bottom, TOP)).nice(4);
        let marks = y.ticks(4);
        let tx = |p: &Point| x.at(p.t + step / 2.0);

        me.svg.set("width", &w.to_string());
        let put = |sel: &str, s: &str| me.svg.must(sel).html(s);
        let mut s = String::new();
        for v in &marks {
            let _ = write!(s, "<line x1=\"{LEFT}\" x2=\"{right}\" y1=\"{0}\" y2=\"{0}\"></line>", y.at(*v));
        }
        put(".grid", &s);
        s.clear();
        for ((_, d), l) in areas.iter().zip(&stacked) {
            let p: Vec<_> = pts.iter().zip(l).map(|(p, v)| (tx(p), y.at(v.0), y.at(v.1))).collect();
            let _ = write!(s, "<path fill=\"{}\" fill-opacity=\"{}\" d=\"{}\"></path>", color(d.c), d.fill.unwrap_or(1.0), area(&p, true));
        }
        put(".areas", &s);
        s.clear();
        for (i, d) in &lines {
            let p: Vec<_> = pts.iter().map(|p| (tx(p), y.at(p.v[*i]))).collect();
            let (width, dash) = if d.dash { ("1", " stroke-dasharray=\"3 3\"") } else { ("1.6", "") };
            let _ = write!(s, "<path fill=\"none\" stroke=\"{}\" stroke-width=\"{width}\"{dash} d=\"{}\"></path>", color(d.c), line(&p, true));
        }
        put(".lines", &s);
        let ticks: Vec<_> = time_ticks(x.d.0, x.d.1, ((w / 110.0) as usize).max(3)).into_iter().map(|t| (x.at(t), hm(t))).collect();
        put(".ax.x", &axis(Side::Bottom, &ticks, x.r, 6.0));
        me.svg.must(".ax.x").set("transform", &format!("translate(0,{bottom})"));
        let ticks: Vec<_> = marks.iter().map(|v| (y.at(*v), compact(*v))).collect();
        put(".ax.y", &axis(Side::Left, &ticks, y.r, 6.0));
        me.svg.must(".ax.y").set("transform", &format!("translate({LEFT},0)"));

        let b = self.brush();
        b.area(LEFT, TOP, right, bottom);
        if let Some(r) = me.sel.get() {
            let r = (x.at(r.0).max(LEFT), x.at(r.1).min(right));
            b.put(Some(r).filter(|r| r.1 > r.0));
        }
    }
    fn hover(&self, e: &MouseEvent) {
        let me = &self.0;
        let Some(x) = me.x.get() else { return };
        let step = me.step.get();
        let p = {
            let pts = me.pts.borrow();
            if pts.is_empty() {
                return;
            }
            pts[nearest(&pts, x.invert(e.client_x() as f64 - me.svg.get_bounding_client_rect().left()) - step / 2.0)]
        };
        let px = x.at(p.t + step / 2.0).to_string();
        me.svg.must(".hover").css("display", "");
        let rule = me.svg.must(".rule");
        for (k, v) in [("x1", px.as_str()), ("x2", &px), ("y1", &TOP.to_string()), ("y2", &(me.h - BOTTOM).to_string())] {
            rule.set(k, v);
        }
        let mut s = format!("<div class=\"tt-h\">{} – {}</div><div class=\"tt-row tt-total\">{}<b>{}</b></div>", hms(p.t), hms(p.t + step), t("dash.w.total"), fmt(p.total));
        for (d, v) in SERIES.iter().zip(p.v) {
            let _ = write!(s, "<div class=\"tt-row\"><i class=\"sw\" style=\"background:{}\"></i>{}<b>{}</b></div>", color(d.c), d.label(), fmt(v));
        }
        tip::show(&s, e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nearest_point() {
        let l = [0.0, 5.0, 10.0].map(|t| Point { t, ..Point::default() });
        assert_eq!([-9.0, 2.4, 2.5, 2.6, 7.4, 99.0].map(|t| nearest(&l, t)), [0, 0, 1, 1, 1, 2]);
    }
}
