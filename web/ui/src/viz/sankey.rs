//! Sankey: country → ASN → host → status.
use super::common::{empty_err, empty_state, head, node_name};
use super::{color, sankey, status_color, Rect};
use crate::prelude::*;
use std::collections::HashMap;
use std::fmt::Write;

struct Item {
    name: String,
    kind: String,
}
impl Item {
    fn label(&self) -> String {
        let name = node_name(&self.name);
        if self.kind == "cc" && name.len() == 2 && name.bytes().all(|c| c.is_ascii_uppercase()) {
            return format!("{name} {}", cc_name(&name));
        }
        if name.chars().count() > 34 { head(&name, 33) + "…" } else { name }
    }
    fn color(&self) -> String {
        match self.kind.as_str() {
            "status" => status_color(&self.name),
            "cc" => color("acc"),
            "asn" => color("s3"),
            _ => color("fg2"),
        }
    }
}

/// charts/sankey.js drawSankey(el, data)
pub fn draw_sankey(el: &HtmlElement, data: &Value) {
    let w = el.client_width() as f64;
    if w == 0.0 {
        return;
    }
    let all = data.g("nodes").arr();
    let ids: HashMap<String, usize> = all.iter().enumerate().map(|(i, n)| (n.g("id").text(), i)).collect();
    let raw: Vec<(usize, usize, f64)> = data
        .g("links")
        .arr()
        .iter()
        .filter_map(|l| Some((*ids.get(&l.g("source").text())?, *ids.get(&l.g("target").text())?, l.g("value").f())))
        .filter(|l| l.0 != l.1 && l.2 > 0.0)
        .collect();
    if raw.is_empty() {
        return empty_state(el, &t("dash.chart.no_flow"));
    }
    // only nodes that something flows through
    let mut place = vec![usize::MAX; all.len()];
    raw.iter().for_each(|l| (place[l.0], place[l.1]) = (0, 0));
    let mut items = vec![];
    let mut per: HashMap<String, usize> = HashMap::new();
    for (p, n) in place.iter_mut().zip(all).filter(|x| *x.0 == 0) {
        *p = items.len();
        let name = if n.g("name").is_null() { n.g("id") } else { n.g("name") };
        items.push(Item { name: name.text(), kind: n.g("kind").text() });
        *per.entry(n.g("kind").text()).or_default() += 1;
    }
    let links: Vec<_> = raw.iter().map(|l| (place[l.0], place[l.1], l.2)).collect();
    let h = (per.values().max().copied().unwrap_or(1) as f64 * 30.0 + 20.0).clamp(340.0, 620.0);
    let (nodes, links) = sankey(items.len(), &links, 10.0, 10.0, Rect { x0: 1.0, y0: 8.0, x1: w - 1.0, y1: h - 8.0 });
    if nodes.is_empty() {
        return empty_err(el, &t("dash.chart.flow_loop"));
    }
    let total: f64 = nodes.iter().filter(|n| n.depth == 0).map(|n| n.value).sum::<f64>().max(f64::MIN_POSITIVE);
    let grey = color("line2");
    let mut s = format!("<svg width=\"{w}\" height=\"{h}\" class=\"sankey\"><g fill=\"none\">");
    for (i, l) in links.iter().enumerate() {
        let to = &items[l.target];
        let c = if to.kind == "status" { status_color(&to.name) } else { grey.clone() };
        let _ = write!(s, "<path class=\"sk-link\" data-i=\"{i}\" d=\"{}\" stroke=\"{c}\" stroke-width=\"{}\"></path>", l.d, l.width.max(1.0));
    }
    s += "</g><g>";
    for (i, (n, it)) in nodes.iter().zip(&items).enumerate() {
        let r = n.r;
        let left = r.x0 < w / 2.0;
        let _ = write!(
            s,
            "<g class=\"sk-node\"><rect data-n=\"{i}\" x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"{}\"></rect><text x=\"{}\" y=\"{}\" dy=\"0.35em\" text-anchor=\"{}\">{}</text></g>",
            r.x0,
            r.y0,
            r.w(),
            r.h().max(1.0),
            it.color(),
            if left { r.x1 + 6.0 } else { r.x0 - 6.0 },
            (r.y0 + r.y1) / 2.0,
            if left { "start" } else { "end" },
            if r.h() >= 7.0 { esc(format!("{}  {}", it.label(), fmt(n.value))) } else { String::new() }
        );
    }
    el.html(&(s + "</g></svg>"));

    let svg = el.must("svg");
    let paths = svg.qa(".sk-link");
    let ends: Vec<(usize, usize)> = links.iter().map(|l| (l.source, l.target)).collect();
    let lit = Rc::new(Cell::new(None::<usize>));
    let light = Rc::new(move |n: Option<usize>| {
        if lit.replace(n) == n {
            return;
        }
        for (p, (a, b)) in paths.iter().zip(&ends) {
            let own = n.is_some_and(|n| n == *a || n == *b);
            p.cls("hl", own);
            p.cls("dim", n.is_some() && !own);
        }
    });
    let l2 = light.clone();
    svg.on("mousemove", move |e| {
        let at = |k: &str| e.hit(&format!("[data-{k}]")).and_then(|x| x.data(k).parse::<usize>().ok());
        let n = at("n").filter(|n| *n < items.len());
        light(n);
        if let Some(n) = n {
            let kind = match items[n].kind.as_str() {
                "cc" => t("dash.w.country"),
                "asn" => "ASN".into(),
                "host" => "host".into(),
                "status" => t("dash.w.status"),
                _ => String::new(),
            };
            tip::show(&format!("<div class=\"tt-h\">{}</div><div class=\"tt-row\">{kind}<b>{}</b></div>", esc(items[n].label()), fmt(nodes[n].value)), e.mouse());
        } else if let Some(l) = at("i").and_then(|i| links.get(i)) {
            tip::show(
                &format!(
                    "<div class=\"tt-h\">{} → {}</div><div class=\"tt-row\">{}<b>{}</b></div><div class=\"tt-row\">{}<b>{}%</b></div>",
                    esc(items[l.source].label()),
                    esc(items[l.target].label()),
                    t("dash.w.requests"),
                    fmt(l.value),
                    t("dash.w.share"),
                    fmt_n(100.0 * l.value / total, 1)
                ),
                e.mouse(),
            );
        } else {
            tip::hide()
        }
    });
    svg.on("mouseleave", move |_| {
        l2(None);
        tip::hide()
    });
}
