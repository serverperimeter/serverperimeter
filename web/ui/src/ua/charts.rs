//! Charts of the overview, part one: drawing on sight, category ring, stacked areas, versions of one family.
//! A chart is written as one SVG text; its tooltips hang on that SVG and go with it.
use super::common::*;
use super::data::{Cat, Fam, Series};
use super::labels::*;
use crate::prelude::*;
use crate::viz;
use wasm_bindgen::closure::Closure;

// ---------- drawing on sight ----------
struct Card {
    el: HtmlElement,
    draw: Box<dyn Fn(&HtmlElement)>,
    dirty: Cell<bool>,
    seen: Cell<bool>,
    width: Cell<i32>,
}
/// Draws only while the card is on the screen (or 160 px near it), and again when its width changed.
#[derive(Clone)]
pub struct Lazy {
    card: Rc<Card>,
    raf: RafOnce,
}
impl Lazy {
    pub fn new(el: HtmlElement, draw: impl Fn(&HtmlElement) + 'static) -> Lazy {
        let card = Rc::new(Card { el, draw: Box::new(draw), dirty: Cell::new(true), seen: Cell::default(), width: Cell::default() });
        let c = card.clone();
        let raf = RafOnce::new(move || {
            let w = c.el.client_width();
            if !c.el.is_connected() || w == 0 {
                return;
            }
            c.dirty.set(false);
            c.width.set(w);
            (c.draw)(&c.el)
        });
        let me = Lazy { card, raf };
        let c = me.clone();
        let f = Closure::<dyn FnMut(js_sys::Array)>::new(move |l: js_sys::Array| {
            if let Some(e) = l.iter().last() {
                c.card.seen.set(e.unchecked_ref::<web_sys::IntersectionObserverEntry>().is_intersecting());
                c.draw()
            }
        })
        .into_js_value();
        let o = web_sys::IntersectionObserverInit::new();
        o.set_root_margin("160px 0px");
        if let Ok(io) = web_sys::IntersectionObserver::new_with_options(f.unchecked_ref(), &o) {
            io.observe(&me.card.el)
        }
        let c = me.clone();
        on_resize_forever(&me.card.el, move || {
            if c.card.el.client_width() != c.card.width.get() {
                c.invalidate()
            }
        });
        me
    }
    fn draw(&self) {
        if self.card.seen.get() && self.card.dirty.get() {
            self.raf.call()
        }
    }
    pub fn invalidate(&self) {
        self.card.dirty.set(true);
        self.draw()
    }
}

// ---------- helpers ----------
/// Width and height inside the padding.
pub fn inner(el: &HtmlElement) -> (f64, f64) {
    let cs = window().get_computed_style(el).ok().flatten();
    let px = |k: &str| cs.as_ref().and_then(|c| c.get_property_value(k).ok()).and_then(|v| v.trim_end_matches("px").parse::<f64>().ok()).unwrap_or(0.0);
    let w = el.client_width() as f64 - px("padding-left") - px("padding-right");
    let h = el.client_height() as f64 - px("padding-top") - px("padding-bottom");
    (w.floor().max(0.0), h.floor().max(0.0))
}
/// Cuts a text to roughly `px` pixels at `cw` pixels a letter.
pub fn fit(s: &str, px: f64, cw: f64) -> String {
    let max = (px / cw).floor();
    if max < 2.0 {
        return String::new();
    }
    let max = max as usize;
    if s.chars().count() > max { s.chars().take(max - 1).chain(['…']).collect() } else { s.into() }
}
/// Tooltip rows.
pub fn tt_head(html: &str) -> String {
    format!("<div class=\"tt-h\">{html}</div>")
}
pub fn tt_row(name: &str, value: &str) -> String {
    format!("<div class=\"tt-row\">{name}<b>{value}</b></div>")
}
pub fn tt_note(key: &str) -> String {
    format!("<div class=\"mut small\">{}</div>", t(key))
}
/// Shows `text(i)` over every shape that carries `data-i`.
pub fn tips(svg: &HtmlElement, text: impl Fn(usize) -> Option<String> + 'static) {
    svg.on("mousemove", move |e| match e.hit("[data-i]").and_then(|x| text(x.data("i").parse().ok()?)) {
        Some(h) => tip::show(&h, e.mouse()),
        None => tip::hide(),
    });
    svg.on("mouseleave", |_| tip::hide());
}
/// Grid lines, left axis and bottom axis; `paint_axes` colours them once they are in the document.
fn frame(w: f64, h: f64, m: &Margin, y: &viz::Linear, bottom: &[(f64, String)]) -> (String, String) {
    let ticks = y.ticks(4);
    let line = viz::color("line");
    let grid: String = ticks.iter().map(|v| format!("<line x1=\"{}\" x2=\"{}\" y1=\"{2:.1}\" y2=\"{2:.1}\" stroke=\"{line}\" shape-rendering=\"crispEdges\"/>", m.l, w - m.r, y.at(*v))).collect();
    let left: Vec<(f64, String)> = ticks.iter().map(|v| (y.at(*v), compact(*v))).collect();
    let axes = format!(
        "<g class=\"ua-ax\" transform=\"translate(0,{})\">{}</g><g class=\"ua-ax\" transform=\"translate({},0)\">{}</g>",
        h - m.b,
        viz::axis(viz::Side::Bottom, bottom, (m.l, w - m.r), 6.0),
        m.l,
        viz::axis(viz::Side::Left, &left, (h - m.b, m.t), 6.0)
    );
    (format!("<g>{grid}</g>"), axes)
}
fn paint_axes(svg: &HtmlElement) {
    let (mut_, line) = (viz::color("mut"), viz::color("line2"));
    for x in svg.qa(".ua-ax text") {
        x.set("fill", &mut_);
        x.set("font-size", "11");
    }
    for x in svg.qa(".ua-ax path, .ua-ax line") {
        x.set("stroke", &line)
    }
}
struct Margin {
    t: f64,
    r: f64,
    b: f64,
    l: f64,
}
fn or(h: f64, miss: f64) -> f64 {
    if h != 0.0 { h } else { miss }
}

// ---------- category ring ----------
pub fn donut(el: &HtmlElement, cats: &[Cat], sel: &str, total: f64) {
    let (w, h) = inner(el);
    let mut data: Vec<Cat> = cats.iter().filter(|c| c.n > 0.0).cloned().collect();
    data.sort_by(|a, b| b.n.total_cmp(&a.n));
    if w == 0.0 || data.is_empty() {
        return el.html(&empty(&t("ua.chart.no_data")));
    }
    let tot = or(total, data.iter().map(|c| c.n).sum());
    let size = or(h, 230.0).min((w * 0.48).floor()).max(140.0);
    let r = size / 2.0 - 7.0;
    let (bg, fg, mu) = (viz::color("bg2"), viz::color("fg"), viz::color("mut"));
    let angles = viz::pie(&data.iter().map(|c| c.n).collect::<Vec<_>>(), 0.0);
    let ring: String = data
        .iter()
        .zip(angles)
        .enumerate()
        .map(|(i, (c, (a0, a1)))| {
            let on = sel == c.cat;
            format!(
                "<path d=\"{}\" fill=\"{}\" opacity=\"{}\" stroke=\"{bg}\" stroke-width=\"1.5\" data-cat=\"{}\" data-i=\"{i}\" style=\"cursor:pointer\"/>",
                viz::arc(r * 0.6, if on { r + 6.0 } else { r }, a0, a1, 0.006, 0.0),
                cat_color(&c.cat),
                if sel.is_empty() || on { "1" } else { "0.28" },
                esc(&c.cat)
            )
        })
        .collect();
    let cur = data.iter().find(|c| !sel.is_empty() && c.cat == sel);
    let legend: String = data
        .iter()
        .map(|c| {
            let cls = if sel.is_empty() { "" } else if sel == c.cat { " on" } else { " off" };
            let name = esc(cat_label(&c.cat));
            format!(
                "<button type=\"button\" class=\"ua-dl{cls}\" data-cat=\"{}\" title=\"{name}: {}\">{}<span class=\"clip\">{name}</span><b>{}</b></button>",
                esc(&c.cat),
                cnt("reqs", c.n),
                swatch(cat_color(&c.cat)),
                pct(100.0 * c.n / tot)
            )
        })
        .collect();
    el.html(&format!(
        "<div class=\"ua-donut\"><svg width=\"{size}\" height=\"{size}\"><g transform=\"translate({half},{half})\">{ring}\
<text text-anchor=\"middle\" dy=\"-0.1em\" fill=\"{fg}\" font-size=\"20\" font-weight=\"600\">{}</text><text text-anchor=\"middle\" dy=\"1.35em\" fill=\"{mu}\" font-size=\"11.5\">{}</text></g></svg><div class=\"ua-dleg\">{legend}</div></div>",
        compact(cur.map_or(tot, |c| c.n)),
        esc(cur.map_or_else(|| t("ua.lc.req"), |c| fit(&cat_label(&c.cat), r * 1.1, 6.0))),
        half = size / 2.0,
    ));
    let sel = sel.to_string();
    tips(&el.must("svg"), move |i| {
        let c = data.get(i)?;
        Some(
            tt_head(&(swatch(cat_color(&c.cat)) + &esc(cat_label(&c.cat))))
                + &tt_row(&t("ua.lc.req"), &fmt(c.n))
                + &tt_row(&t("ua.lc.share"), &pct(100.0 * c.n / tot))
                + &tt_row("IP", &fmt(c.ips))
                + &format!("<div class=\"tt-row\">{}<b class=\"c-deny\">{}</b></div>", t("ua.lc.blocked"), pct(share(c.blocked, c.n)))
                + &tt_note(if sel == c.cat { "ua.chart.filter_off" } else { "ua.chart.filter_on" }),
        )
    });
}

// ---------- categories over time ----------
pub fn stack(el: &HtmlElement, ts: &Series, sel: &str) {
    let (w, h) = inner(el);
    let h = or(h, 230.0);
    let keep: Vec<usize> = (0..ts.cats.len()).filter(|i| sel.is_empty() || ts.cats[*i] == sel).collect();
    if w == 0.0 || ts.rows.is_empty() || keep.is_empty() {
        return el.html(&empty(&t(if sel.is_empty() { "ua.chart.no_ts" } else { "ua.chart.no_ts_cat" })));
    }
    let cats: Vec<String> = keep.iter().map(|i| ts.cats[*i].clone()).collect();
    let rows: Vec<Vec<f64>> = ts.rows.iter().map(|r| keep.iter().map(|i| r.1[*i]).collect()).collect();
    let times: Vec<f64> = ts.rows.iter().map(|r| r.0).collect();
    let (t0, last) = (times[0], times[times.len() - 1]);
    let step = or(or(ts.step, times.get(1).map_or(60.0, |b| b - t0)), 60.0);
    let m = Margin { t: 8.0, r: 10.0, b: 22.0, l: 44.0 };
    let x = viz::Linear::new((t0, last + step), (m.l, w - m.r));
    let top = rows.iter().map(|r| r.iter().sum::<f64>()).fold(4.0, f64::max);
    let y = viz::Linear::new((0.0, top), (h - m.b, m.t)).nice(4);
    let mid = move |v: f64| x.at(v + step / 2.0);
    let areas: String = viz::stack(&rows)
        .iter()
        .zip(&cats)
        .map(|(s, c)| {
            let pts: Vec<(f64, f64, f64)> = s.iter().zip(&times).map(|((a, b), at)| (mid(*at), y.at(*a), y.at(*b))).collect();
            let c = cat_color(c);
            format!("<path d=\"{}\" fill=\"{c}\" fill-opacity=\"0.72\" stroke=\"{c}\" stroke-width=\"0.8\"/>", viz::area(&pts, true))
        })
        .collect();
    let ticks: Vec<(f64, String)> = viz::time_ticks(t0, last + step, ((w / 110.0) as usize).max(3)).into_iter().map(|v| (x.at(v), hm(v))).collect();
    let (grid, axes) = frame(w, h, &m, &y, &ticks);
    el.html(&format!(
        "<svg width=\"{w}\" height=\"{h}\">{grid}<g>{areas}</g>{axes}<line class=\"ua-rule\" stroke=\"{}\" stroke-dasharray=\"2 3\" y1=\"{}\" y2=\"{}\" style=\"display:none\"/>\
<rect class=\"ua-hit\" x=\"{}\" y=\"{1}\" width=\"{}\" height=\"{}\" fill=\"transparent\"/></svg>",
        viz::color("fg2"),
        m.t,
        h - m.b,
        m.l,
        (w - m.l - m.r).max(0.0),
        (h - m.t - m.b).max(0.0),
    ));
    let svg = el.must("svg");
    paint_axes(&svg);
    let hit = svg.must(".ua-hit");
    let rule = |e: &Event| e.target_el().and_then(|x| x.up("svg")).and_then(|s| s.q(".ua-rule"));
    hit.on("mousemove", move |e| {
        let Some(svg) = e.target_el().and_then(|x| x.up("svg")) else { return };
        let at = x.invert(e.mouse().client_x() as f64 - svg.get_bounding_client_rect().left()) - step / 2.0;
        // the nearest point
        let i = times.partition_point(|v| *v < at).min(times.len() - 1);
        let i = if i > 0 && at - times[i - 1] < times[i] - at { i - 1 } else { i };
        if let Some(r) = rule(&e) {
            let p = format!("{:.1}", mid(times[i]));
            r.set("x1", &p);
            r.set("x2", &p);
            r.css("display", "");
        }
        let list: String = cats.iter().zip(&rows[i]).rev().map(|(c, v)| tt_row(&(swatch(cat_color(c)) + &esc(cat_label(c))), &fmt(*v))).collect();
        let head = tt_head(&format!("{} · {} {}", hm(times[i]), fmt(step), unit("s")));
        let sum = format!("<div class=\"tt-row tt-total\">{}<b>{}</b></div>", t("ua.lc.total"), fmt(rows[i].iter().sum::<f64>()));
        tip::show(&(head + &sum + &list), e.mouse());
    });
    hit.on("mouseleave", move |e| {
        if let Some(r) = rule(&e) {
            r.css("display", "none")
        }
        tip::hide()
    });
}

// ---------- versions of one family ----------
pub fn versions(el: &HtmlElement, fam: Option<&Fam>) {
    let (w, h) = inner(el);
    let h = or(h, 270.0);
    let mut vs: Vec<_> = fam.map(|f| f.versions.iter().filter(|v| v.n > 0.0).cloned().collect()).unwrap_or_default();
    let Some(fam) = fam.filter(|_| w != 0.0 && !vs.is_empty()) else {
        return el.html(&empty(&fam.map_or_else(|| t("ua.chart.no_vd"), |f| tf("ua.chart.no_vd_fam", &[("fam", &esc(fam_label(&f.fam)))]))));
    };
    let max_bars = (((w - 50.0) / 9.0).max(8.0)) as usize;
    if vs.len() > max_bars {
        // only the largest stay, in the order of the versions
        let mut by: Vec<usize> = (0..vs.len()).collect();
        by.sort_by(|a, b| vs[*b].n.total_cmp(&vs[*a].n));
        let mut keep = vec![false; vs.len()];
        by[..max_bars].iter().for_each(|i| keep[*i] = true);
        let mut k = keep.into_iter();
        vs.retain(|_| k.next() == Some(true));
    }
    let tot = or(fam.versions.iter().map(|v| v.n).sum(), 1.0);
    let old: f64 = fam.versions.iter().filter(|v| v.old).map(|v| v.n).sum();
    let m = Margin { t: 22.0, r: 8.0, b: 24.0, l: 44.0 };
    let x = viz::Band::new(vs.len(), (m.l, w - m.r), 0.18, 0.18);
    let y = viz::Linear::new((0.0, vs.iter().map(|v| v.n).fold(0.0, f64::max)), (h - m.b, m.t)).nice(4);
    let (deny, acc) = (viz::color("deny"), viz::color("acc"));
    let cols: String = vs
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let (fill, op) = if v.old { (&deny, 0.85) } else { (&acc, 0.7) };
            format!(
                "<rect x=\"{:.1}\" width=\"{:.1}\" y=\"{:.1}\" height=\"{:.1}\" rx=\"1.5\" fill=\"{fill}\" fill-opacity=\"{op}\" data-i=\"{i}\"/>",
                x.at(i),
                x.width,
                y.at(v.n),
                (y.at(0.0) - y.at(v.n)).max(1.0)
            )
        })
        .collect();
    let longest = vs.iter().map(|v| v.v.chars().count()).max().unwrap_or(0) as f64;
    let every = (((longest * 6.4 + 6.0) / x.step.max(1.0)).ceil() as usize).max(1);
    let ticks: Vec<(f64, String)> = vs.iter().enumerate().step_by(every).map(|(i, v)| (x.at(i) + x.width / 2.0, v.v.clone())).collect();
    let (grid, axes) = frame(w, h, &m, &y, &ticks);
    let name = fam_label(&fam.fam);
    el.html(&format!(
        "<svg width=\"{w}\" height=\"{h}\">{grid}<g>{cols}</g>{axes}<text x=\"{}\" y=\"12\" text-anchor=\"end\" font-size=\"11.5\" fill=\"{}\">{}</text><text x=\"{}\" y=\"12\" font-size=\"11.5\" fill=\"{}\">{}</text></svg>",
        w - m.r,
        if old != 0.0 { deny } else { viz::color("mut") },
        esc(format!("{} · {}", cnt("vers", fam.versions.len()), tf("ua.chart.old_share", &[("p", &pct(100.0 * old / tot))]))),
        m.l,
        viz::color("fg2"),
        esc(fit(&format!("{name} · {}", cnt("reqs", tot)), (w - m.l) / 2.0, 6.6)),
    ));
    let svg = el.must("svg");
    paint_axes(&svg);
    tips(&svg, move |i| {
        let v = vs.get(i)?;
        Some(tt_head(&format!("{} {}", esc(&name), esc(&v.v))) + &tt_row(&t("ua.lc.req"), &fmt(v.n)) + &tt_row(&t("ua.lc.share_fam"), &pct(100.0 * v.n / tot)) + &old_note(v.old))
    });
}
pub fn old_note(old: bool) -> String {
    if old { format!("<div class=\"c-deny small\">{}</div>", t("ua.lc.old_ver")) } else { String::new() }
}
