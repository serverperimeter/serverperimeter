//! Charts of the blocked list: reasons over time, ring of reasons, reason → country areas.
use super::blocked::{color, label};
use super::*;
use crate::viz;

fn tip_row(color: &str, name: &str, v: String) -> String {
    let sw = if color.is_empty() { String::new() } else { format!("<i class=\"sw\" style=\"background:{color}\"></i>") };
    format!("<div class=\"tt-row\">{sw}{name}<b>{v}</b></div>")
}

pub fn stack(el: &HtmlElement, d: &Rc<Value>, act: &str) {
    let (w, h) = (el.client_width() as f64, 240.0);
    let acts: Vec<String> = d.g("series").entries().into_iter().map(|x| x.0).filter(|a| act.is_empty() || *a == act).map(String::from).collect();
    let n = acts.first().map_or(0, |a| d.g("series").g(a).arr().len());
    if w == 0.0 || n == 0 {
        return el.html(&empty(&t("dash.blk.no_requests")));
    }
    let (t0, step) = (d.g("t0").f(), d.g("step").f());
    let rows: Vec<Vec<f64>> = (0..n).map(|i| acts.iter().map(|a| d.g("series").g(a).at(i).f()).collect()).collect();
    let layers = viz::stack(&rows);
    let max = rows.iter().map(|r| r.iter().sum()).fold(0.0, f64::max);
    let (l, r, top, bottom) = (40.0, 8.0, 8.0, 22.0);
    let last = t0 + (n - 1) as f64 * step;
    let x = viz::Linear::new((t0, last), (l, w - r));
    let y = viz::Linear::new((0.0, if max > 0.0 { max } else { 1.0 }), (h - bottom, top)).nice(10);
    let xt: Vec<(f64, String)> = viz::time_ticks(t0, last, ((w / 110.0) as usize).max(2)).into_iter().map(|s| (x.at(s), hm(s))).collect();
    let yt: Vec<(f64, String)> = y.ticks(4).into_iter().map(|v| (y.at(v), fmt1(v))).collect();
    let mut o = format!(
        "<svg width=\"{w}\" height=\"{h}\"><g font-size=\"10\" font-family=\"sans-serif\"><g class=\"axis\" transform=\"translate(0,{})\">{}</g><g class=\"axis\" transform=\"translate({l},0)\">{}</g></g>",
        h - bottom,
        viz::axis(viz::Side::Bottom, &xt, (l, w - r), 6.0),
        viz::axis(viz::Side::Left, &yt, (h - bottom, top), 6.0)
    );
    for (a, s) in acts.iter().zip(&layers) {
        let pts: Vec<(f64, f64, f64)> = s.iter().enumerate().map(|(i, p)| (x.at(t0 + i as f64 * step), y.at(p.0), y.at(p.1))).collect();
        o += &format!("<path class=\"layer\" d=\"{}\" fill=\"{}\" fill-opacity=\"0.85\"/>", viz::area(&pts, true), color(a));
    }
    el.html(&(o + "</svg>"));
    let Some(svg) = el.q("svg") else { return };
    let s2 = svg.clone();
    svg.on("mousemove", move |e| {
        if e.hit(".layer").is_none() {
            return tip::hide();
        }
        let at = x.invert(e.mouse().client_x() as f64 - s2.get_bounding_client_rect().left());
        let i = (((at - t0) / step).round().max(0.0) as usize).min(n - 1);
        let list: String = acts.iter().zip(&rows[i]).map(|(a, v)| tip_row(color(a), &esc(label(a)), fmt(*v))).collect();
        tip::show(&format!("<div class=\"tt-h\">{}</div>{list}", hms(t0 + i as f64 * step)), e.mouse())
    });
    svg.on("mouseleave", |_| tip::hide());
}

pub fn donut(el: &HtmlElement, d: &Rc<Value>, act: &str) {
    let (w, h, l) = (el.client_width() as f64, 260.0, d.g("by_act").arr());
    if w == 0.0 || l.is_empty() {
        return el.html(&empty(&t("dash.msg.no_data")));
    }
    let r = w.min(h) / 2.0 - 8.0;
    let mut o = format!("<svg width=\"{w}\" height=\"{h}\"><g transform=\"translate({},{})\">", w / 2.0, h / 2.0);
    let vals: Vec<f64> = l.iter().map(|a| a.g("n").f()).collect();
    for (i, (a, (a0, a1))) in l.iter().zip(viz::pie(&vals, 0.0)).enumerate() {
        let k = a.g("act").s();
        o += &format!(
            "<path d=\"{}\" fill=\"{}\" opacity=\"{}\" stroke=\"var(--bg2)\" stroke-width=\"1.5\" style=\"cursor:pointer\" data-eact=\"{}\" data-n=\"{i}\"/>",
            viz::arc(r * 0.58, if k == act { r + 6.0 } else { r }, a0, a1, 0.0, 0.0),
            color(k),
            if act.is_empty() || k == act { "1" } else { "0.35" },
            esc(k)
        );
    }
    let shown = if act.is_empty() { d.g("total").f() } else { l.iter().find(|a| a.g("act").s() == act).map_or(0.0, |a| a.g("n").f()) };
    let name = if act.is_empty() { t("dash.w.blocked") } else { label(act) };
    o += &format!("<text text-anchor=\"middle\" dy=\"-0.1em\" class=\"donut-v\">{}</text><text text-anchor=\"middle\" dy=\"1.3em\" class=\"donut-k\">{}</text></g></svg>", fmt(shown), esc(name));
    el.html(&o);
    let (Some(svg), d) = (el.q("svg"), d.clone()) else { return };
    svg.on("mousemove", move |e| {
        let Some(i) = e.hit("[data-n]").and_then(|p| p.data("n").parse::<usize>().ok()) else { return tip::hide() };
        let a = d.g("by_act").at(i);
        let html = format!(
            "<div class=\"tt-h\">{}</div>{}{}{}",
            esc(label(a.g("act").s())),
            tip_row("", &t("dash.w.requests"), fmt(a.g("n"))),
            tip_row("", "IP", fmt(a.g("ips"))),
            tip_row("", &t("dash.w.share"), pct(100.0 * a.g("n").f() / d.g("total").f()))
        );
        tip::show(&html, e.mouse())
    });
    svg.on("mouseleave", |_| tip::hide());
}

/// The layout adds the values up and puts the largest first.
fn node(v: &Value) -> viz::Node {
    viz::Node { name: v.g("name").text(), value: v.g("value").f(), data: Value::Null, children: v.g("children").arr().iter().map(node).collect() }
}
pub fn tree(el: &HtmlElement, d: &Rc<Value>, act: &str) {
    let (w, h) = (el.client_width() as f64, 300.0);
    let mut root = node(d.g("tree"));
    root.children.retain(|c| act.is_empty() || c.name == act);
    if w == 0.0 || root.children.is_empty() {
        return el.html(&empty(&t("dash.msg.no_data")));
    }
    let l = viz::treemap_tree(&root, w, h, 2.0, 0.0, 16.0);
    // reason a node belongs to
    let reason = |x: &viz::Placed| if x.depth == 1 { x.name.clone() } else { x.parent.and_then(|p| l.get(p)).map(|p| p.name.clone()).unwrap_or_default() };
    let mut o = format!("<svg width=\"{w}\" height=\"{h}\">");
    for (i, x) in l.iter().enumerate().filter(|x| x.1.depth > 0) {
        let (x0, y0) = (x.r.x0.round(), x.r.y0.round());
        let (cw, ch) = ((x.r.x1.round() - x0).max(0.0), (x.r.y1.round() - y0).max(0.0));
        o += &format!("<g transform=\"translate({x0},{y0})\"><rect data-n=\"{i}\" width=\"{cw}\" height=\"{ch}\" fill=\"{}\" fill-opacity=\"{}\"/>", color(&reason(x)), if x.depth == 1 { "0.18" } else { "0.75" });
        if x.depth == 1 {
            o += &format!("<text x=\"4\" y=\"12\" class=\"tm-h\">{} · {}</text>", esc(label(&x.name)), fmt(x.value));
        } else if cw > 28.0 && ch > 14.0 {
            o += &format!("<text x=\"3\" y=\"12\" class=\"tm-l\">{}</text>", esc(&x.name));
        }
        o += "</g>";
    }
    let tips: Vec<String> = l
        .iter()
        .map(|x| {
            if x.depth <= 1 {
                return format!("<div class=\"tt-h\">{}</div>{}", esc(label(&x.name)), tip_row("", &t("dash.w.requests"), fmt(x.value)));
            }
            format!("<div class=\"tt-h\">{} · {}</div>{}", esc(&x.name), esc(cc_name(&x.name)), tip_row("", &esc(label(&reason(x))), fmt(x.value)))
        })
        .collect();
    el.html(&(o + "</svg>"));
    let Some(svg) = el.q("svg") else { return };
    svg.on("mousemove", move |e| match e.hit("[data-n]").and_then(|p| tips.get(p.data("n").parse::<usize>().ok()?)) {
        Some(h) => tip::show(h, e.mouse()),
        None => tip::hide(),
    });
    svg.on("mouseleave", |_| tip::hide());
}
