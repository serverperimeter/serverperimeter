//! Treemap: host → path (first two parts) → query pattern. A click on a leaf proposes a URL rule.
use super::common::{above, empty_state, head, node_name, node_of, tips};
use super::{treemap_by, Pads};
use crate::prelude::*;
use std::fmt::Write;

/// Calm colours of like saturation that tell the hosts apart.
const HOST_HUES: [&str; 10] = ["#4f87ab", "#5b8f78", "#8a7bab", "#a48660", "#5f8f9f", "#7f9a5f", "#a37083", "#6b7fa8", "#9a8a55", "#5e9a92"];
/// Value of the server; `node_name` translates it.
pub const NOQUERY: &str = "(sorgusuz)";

#[derive(Clone)]
struct Leaf {
    host: String,
    path: String,
    query: String,
    value: f64,
}
/// `on_pick(host, path, pattern)`
pub fn draw_treemap(el: &HtmlElement, data: &Value, on_pick: impl Fn(&str, &str, &str) + 'static) {
    let w = el.client_width() as f64;
    if w == 0.0 {
        return;
    }
    const H: f64 = 430.0;
    let l = treemap_by(&node_of(data), w, H, true, &|d| match d {
        0 => Pads { inner: 3.0, outer: 0.0, top: 0.0 },
        1 => Pads { inner: 1.0, outer: 2.0, top: 18.0 },
        2 => Pads { inner: 1.0, outer: 1.0, top: 1.0 },
        _ => Pads { inner: 1.0, outer: 0.0, top: 0.0 },
    });
    let total = l[0].value;
    if total == 0.0 {
        return empty_state(el, &t("dash.chart.no_urls"));
    }
    let mut s = format!("<svg width=\"{w}\" height=\"{H}\" class=\"treemap\"><g>");
    let mut hue = vec![0; l.len()];
    for (k, (i, p)) in l.iter().enumerate().filter(|x| x.1.depth == 1).enumerate() {
        hue[i] = k % HOST_HUES.len();
        let pw = p.r.w();
        let name = node_name(&p.name);
        let full = format!("{name}  {}", fmt(p.value));
        let label = if pw < 40.0 {
            String::new()
        } else if full.chars().count() as f64 * 6.4 > pw - 8.0 {
            head(&name, ((pw - 14.0) / 6.4) as usize) + "…"
        } else {
            full
        };
        let _ = write!(
            s,
            "<g><rect class=\"tm-host\" x=\"{}\" y=\"{}\" width=\"{pw}\" height=\"{}\"></rect><text class=\"tm-hl\" x=\"{}\" y=\"{}\">{}</text></g>",
            p.r.x0,
            p.r.y0,
            p.r.h(),
            p.r.x0 + 5.0,
            p.r.y0 + 13.0,
            esc(label)
        );
    }
    s += "</g><g>";
    let mut leaves = vec![];
    for (i, p) in l.iter().enumerate() {
        // in depth-first order a branch is followed by its first child
        if p.depth < 2 || l.get(i + 1).is_some_and(|n| n.parent == Some(i)) {
            continue;
        }
        let deep = p.depth == 3;
        let (pw, ph) = (p.r.w(), p.r.h());
        let raw = if deep && p.name.is_empty() { NOQUERY } else { &p.name };
        let name = if pw < 56.0 || ph < 17.0 {
            String::new()
        } else {
            let (n, max) = (node_name(raw), ((pw - 8.0) / 6.2) as usize);
            if n.chars().count() > max { head(&n, max.saturating_sub(1).max(1)) + "…" } else { n }
        };
        let host = above(&l, i, 1);
        let _ = write!(
            s,
            "<g class=\"tm-leaf\" data-i=\"{}\" transform=\"translate({},{})\"><rect width=\"{}\" height=\"{}\" fill=\"{}\" fill-opacity=\"{}\"></rect><text x=\"4\" y=\"13\">{}</text><text class=\"tm-v\" x=\"4\" y=\"26\">{}</text></g>",
            leaves.len(),
            p.r.x0,
            p.r.y0,
            pw.max(0.0),
            ph.max(0.0),
            HOST_HUES[hue[host]],
            if deep { 0.62 } else { 0.45 },
            esc(name),
            if pw >= 56.0 && ph >= 32.0 { fmt(p.value) } else { String::new() }
        );
        leaves.push(Leaf {
            host: l[host].name.clone(),
            path: l[above(&l, i, 2)].name.clone(),
            query: if deep { p.name.clone() } else { String::new() },
            value: p.value,
        });
    }
    el.html(&(s + "</g></svg>"));
    let svg = el.must("svg");
    let leaves = Rc::new(leaves);
    let l2 = leaves.clone();
    tips(&svg, move |i| {
        let d = l2.get(i)?;
        Some(format!(
            "<div class=\"tt-h\">{}{}</div><div class=\"mono small\">{}</div><div class=\"tt-row\">{}<b>{}</b></div><div class=\"tt-row\">{}<b>{}</b></div><div class=\"mut small\">{}</div>",
            esc(node_name(&d.host)),
            esc(node_name(&d.path)),
            esc(node_name(if d.query.is_empty() { NOQUERY } else { &d.query })),
            t("dash.w.requests"),
            fmt(d.value),
            t("dash.w.share"),
            pct(100.0 * d.value / total),
            t("dash.chart.click_rule")
        ))
    });
    svg.on("click", move |e| {
        if let Some(d) = e.hit("[data-i]").and_then(|x| leaves.get(x.data("i").parse::<usize>().ok()?).cloned()) {
            tip::hide();
            on_pick(&d.host, &d.path, &d.query)
        }
    });
}
