//! Sunburst that opens a segment on click: status class → host → first part of the path.
use super::common::{above, empty_state, node_name, node_of, tips};
use super::zoom::animate;
use super::{arc_pad, partition, status_color, Placed};
use crate::prelude::*;
use std::f64::consts::TAU;
use std::fmt::Write;

/// Angles and rings of a segment: x0, x1, y0, y1.
type Seg = [f64; 4];
struct Sun {
    l: Vec<Placed>,
    kids: Vec<bool>,
    now: RefCell<Vec<Seg>>,
    rings: f64,
    ring: f64,
    paths: Vec<HtmlElement>,
    center: Cell<usize>,
    turn: Cell<u32>,
    t1: HtmlElement,
    t2: HtmlElement,
}
impl Sun {
    fn trail(&self, mut i: usize) -> String {
        let mut names = vec![];
        while let Some(p) = self.l[i].parent {
            names.push(node_name(&self.l[i].name));
            i = p;
        }
        names.reverse();
        names.join(" › ")
    }
    fn title(&self, i: usize) {
        let s = if i == 0 { t("common.all") } else { self.trail(i) };
        self.t1.txt(&s.chars().skip(s.chars().count().saturating_sub(38)).collect::<String>());
        self.t2.txt(&fmt(self.l[i].value));
    }
}
fn shown(s: &Seg, rings: f64) -> bool {
    s[3] <= rings + 1.0 && s[2] >= 1.0 && s[1] > s[0]
}
fn shape(s: &Seg, ring: f64, r: f64) -> String {
    arc_pad(s[2] * ring, (s[2] * ring).max(s[3] * ring - 1.0), s[0], s[1], ((s[1] - s[0]) / 2.0).min(0.004), 0.0, Some(r * 1.5))
}
/// Opacity of a ring, the first one below the centre = 1.
fn strength(level: f64) -> f64 {
    (0.9 - (level - 1.0) * 0.22).max(0.28)
}

pub fn draw_sunburst(el: &HtmlElement, data: &Value) {
    let w = el.client_width() as f64;
    if w == 0.0 {
        return;
    }
    let root = node_of(data);
    let height = {
        fn deep(n: &super::Node) -> usize {
            n.children.iter().map(|c| deep(c) + 1).max().unwrap_or(0)
        }
        deep(&root)
    };
    let rings = height.max(1) as f64;
    let l = partition(&root, TAU, height as f64 + 1.0);
    if l[0].value == 0.0 {
        return empty_state(el, &t("dash.msg.no_data_win"));
    }
    let size = w.min(430.0);
    let r = size / 2.0;
    let ring = r / (rings + 1.0);
    let now: Vec<Seg> = l.iter().map(|p| [p.r.x0, p.r.x1, p.r.y0, p.r.y1]).collect();
    let kids: Vec<bool> = (0..l.len()).map(|i| l.get(i + 1).is_some_and(|n| n.parent == Some(i))).collect();
    let mut s = format!("<svg width=\"{w}\" height=\"{size}\" class=\"sunburst\"><g transform=\"translate({},{})\"><g>", w / 2.0, size / 2.0);
    for (i, p) in l.iter().enumerate().skip(1) {
        let on = shown(&now[i], rings);
        let _ = write!(
            s,
            "<path data-i=\"{i}\" fill=\"{}\" fill-opacity=\"{}\" pointer-events=\"{}\" d=\"{}\" style=\"cursor:{}\"></path>",
            status_color(&l[above(&l, i, 1)].name),
            if on { strength(p.depth as f64) } else { 0.0 },
            if on { "auto" } else { "none" },
            shape(&now[i], ring, r),
            if kids[i] { "pointer" } else { "default" }
        );
    }
    let _ = write!(
        s,
        "</g><text class=\"sb-center\" text-anchor=\"middle\"><tspan x=\"0\" dy=\"-0.2em\"></tspan><tspan x=\"0\" dy=\"1.3em\" class=\"mut\"></tspan></text><circle r=\"{ring}\" fill=\"transparent\" style=\"cursor:pointer\"></circle></g></svg>"
    );
    el.html(&s);
    let svg = el.must("svg");
    let sun = Rc::new(Sun {
        l,
        kids,
        now: RefCell::new(now),
        rings,
        ring,
        paths: svg.qa("path[data-i]"),
        center: Cell::new(0),
        turn: Cell::new(0),
        t1: svg.must("tspan"),
        t2: svg.must("tspan.mut"),
    });
    sun.title(0);
    let s1 = sun.clone();
    tips(&svg, move |i| {
        let p = s1.l.get(i)?;
        Some(format!(
            "<div class=\"tt-h\">{}</div><div class=\"tt-row\">{}<b>{}</b></div><div class=\"tt-row\">{}<b>{}</b></div>",
            esc(s1.trail(i)),
            t("dash.w.requests"),
            fmt(p.value),
            t("dash.w.share"),
            pct(100.0 * p.value / s1.l[0].value)
        ))
    });
    svg.on("click", move |e| {
        if e.hit("circle").is_some() {
            open(&sun, sun.l[sun.center.get()].parent.unwrap_or(0), r)
        } else if let Some(i) = e.hit("[data-i]").and_then(|x| x.data("i").parse::<usize>().ok()).filter(|i| sun.kids.get(*i) == Some(&true)) {
            open(&sun, i, r)
        }
    });
}
/// Puts segment `c` in the middle.
fn open(sun: &Rc<Sun>, c: usize, r: f64) {
    tip::hide();
    let turn = sun.turn.get() + 1;
    sun.turn.set(turn);
    sun.center.set(c);
    sun.title(c);
    let (m, depth) = (sun.l[c].r, sun.l[c].depth as f64);
    let goal: Vec<Seg> = sun
        .l
        .iter()
        .map(|p| {
            let x = |v: f64| ((v - m.x0) / m.w()).clamp(0.0, 1.0) * TAU;
            [x(p.r.x0), x(p.r.x1), (p.r.y0 - depth).max(0.0), (p.r.y1 - depth).max(0.0)]
        })
        .collect();
    let from = sun.now.borrow().clone();
    let fades: Vec<Option<(f64, f64)>> = (0..sun.l.len())
        .map(|i| {
            let path = sun.paths.get(i.checked_sub(1)?)?;
            let old = path.attr("fill-opacity").and_then(|v| v.parse().ok()).unwrap_or(0.0);
            let on = shown(&goal[i], sun.rings);
            if old == 0.0 && !on {
                return None; // was not to be seen and stays so
            }
            path.set("pointer-events", if on { "auto" } else { "none" });
            Some((old, if on { strength(sun.l[i].depth as f64 - depth) } else { 0.0 }))
        })
        .collect();
    let sun = sun.clone();
    animate(if reduced_motion() { 0.0 } else { 450.0 }, move |t| {
        if sun.turn.get() != turn {
            return false;
        }
        let mut now = sun.now.borrow_mut();
        for i in 0..sun.l.len() {
            now[i] = [0, 1, 2, 3].map(|k| from[i][k] + (goal[i][k] - from[i][k]) * t);
            if let Some((a, b)) = fades[i] {
                let p = &sun.paths[i - 1];
                p.set("d", &shape(&now[i], sun.ring, r));
                p.set("fill-opacity", &(a + (b - a) * t).to_string());
            }
        }
        true
    });
}
