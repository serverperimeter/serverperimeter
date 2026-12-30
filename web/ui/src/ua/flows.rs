//! Charts of the overview, part two: version treemap, heat tables, flow from category to outcome.
use super::charts::*;
use super::common::*;
use super::data::{Flow, FlowNode, Heat, HeatCell, VerFam};
use super::labels::*;
use crate::prelude::*;
use crate::viz::{self, color, Rect};
use std::collections::{HashMap, HashSet};

fn rounded(r: Rect, dx: f64, dy: f64) -> Rect {
    Rect { x0: (r.x0 + dx).round(), y0: (r.y0 + dy).round(), x1: (r.x1 + dx).round(), y1: (r.y1 + dy).round() }
}

// ---------- versions of all families (old ones in red) ----------
/// `pick`: the family whose versions are shown next to it.
pub fn version_tree(el: &HtmlElement, tree: &[VerFam], sel: &str, pick: &str) {
    let (w, h) = inner(el);
    let h = if h != 0.0 { h } else { 290.0 };
    let sum = |f: &VerFam| f.versions.iter().map(|v| v.n).sum::<f64>();
    let mut fams: Vec<(&VerFam, f64)> = tree.iter().filter(|f| sel.is_empty() || f.cat == sel).map(|f| (f, sum(f))).filter(|f| f.1 > 0.0).collect();
    fams.sort_by(|a, b| b.1.total_cmp(&a.1));
    let total: f64 = fams.iter().map(|f| f.1).sum();
    if w <= 4.0 || h <= 2.0 || total == 0.0 {
        return el.html(&empty(&t(if sel.is_empty() { "ua.chart.no_ver" } else { "ua.chart.no_ver_cat" })));
    }
    let (acc, bg2, bg3, line2, fg, deny) = (color("acc"), color("bg2"), color("bg3"), color("line2"), color("fg"), color("deny"));
    let (mut boxes, mut leaves) = (String::new(), String::new());
    let mut hover: Vec<(String, String, f64, f64, bool)> = vec![];
    // the frame leaves 2 px at the sides and below; a family has 17 px on top for its name
    for ((f, n), r) in fams.iter().zip(viz::treemap(&fams.iter().map(|f| f.1).collect::<Vec<_>>(), w - 4.0, h - 2.0, 1.0)) {
        let r = rounded(r, 2.0, 0.0);
        let on = pick == f.fam;
        let name = fam_label(&f.fam);
        boxes += &format!(
            "<g><rect x=\"{x}\" y=\"{y}\" width=\"{bw}\" height=\"{}\" fill=\"{bg3}\" stroke=\"{}\" stroke-width=\"{}\"/><text x=\"{}\" y=\"{}\" fill=\"{fg}\" font-size=\"11\" font-weight=\"600\" pointer-events=\"none\">{}</text></g>",
            r.y1 - r.y0,
            if on { &acc } else { &line2 },
            if on { 1.5 } else { 1.0 },
            r.x0 + 4.0,
            r.y0 + 12.0,
            esc(fit(&format!("{name} · {}", compact(*n)), r.x1 - r.x0 - 8.0, 6.6)),
            x = r.x0,
            y = r.y0,
            bw = r.x1 - r.x0,
        );
        let (iw, ih) = (r.x1 - r.x0 - 4.0, r.y1 - r.y0 - 19.0);
        if iw <= 0.0 || ih <= 0.0 {
            continue;
        }
        let mut vs: Vec<_> = f.versions.iter().filter(|v| v.n > 0.0).collect();
        vs.sort_by(|a, b| b.n.total_cmp(&a.n));
        for (v, c) in vs.iter().zip(viz::treemap(&vs.iter().map(|v| v.n).collect::<Vec<_>>(), iw, ih, 1.0)) {
            let c = rounded(c, r.x0 + 2.0, r.y0 + 17.0);
            let (cw, ch) = ((c.x1 - c.x0).max(0.0), (c.y1 - c.y0).max(0.0));
            let (fill, op) = if v.old { (deny.as_str(), 0.8) } else { (cat_color(&f.cat), 0.5) };
            leaves += &format!(
                "<g transform=\"translate({},{})\" data-vfam=\"{}\" data-i=\"{}\" style=\"cursor:pointer\"><rect width=\"{cw}\" height=\"{ch}\" fill=\"{fill}\" fill-opacity=\"{op}\" stroke=\"{bg2}\" stroke-width=\"0.5\"/>",
                c.x0,
                c.y0,
                esc(&f.fam),
                hover.len()
            );
            if cw >= 22.0 && ch >= 14.0 {
                leaves += &format!("<text x=\"3\" y=\"12\" fill=\"var(--fg)\" font-size=\"10.5\" pointer-events=\"none\">{}</text>", esc(fit(&v.v, cw - 5.0, 6.2)));
            }
            if cw >= 36.0 && ch >= 28.0 {
                leaves += &format!("<text x=\"3\" y=\"24\" fill=\"var(--fg2)\" font-size=\"10\" pointer-events=\"none\">{}</text>", compact(v.n));
            }
            leaves += "</g>";
            hover.push((name.clone(), v.v.clone(), v.n, *n, v.old));
        }
    }
    el.html(&format!("<svg width=\"{w}\" height=\"{h}\"><g>{boxes}</g><g>{leaves}</g></svg>"));
    tips(&el.must("svg"), move |i| {
        let (fam, v, n, of, old) = hover.get(i)?;
        Some(
            tt_head(&format!("{} {}", esc(fam), esc(v)))
                + &tt_row(&t("ua.lc.req"), &fmt(*n))
                + &tt_row(&t("ua.lc.share_fam"), &pct(100.0 * n / of))
                + &tt_row(&t("ua.lc.share_total"), &pct(100.0 * n / total))
                + &old_note(*old)
                + &tt_note("ua.chart.open_vd"),
        )
    });
}

// ---------- heat table: pattern × host or category × country ----------
/// Largest first by the sum of their cells.
fn by_total(cells: &[HeatCell], key: impl Fn(&HeatCell) -> usize) -> (Vec<usize>, HashMap<usize, f64>) {
    let mut sum: HashMap<usize, f64> = HashMap::new();
    let mut order = vec![];
    for x in cells {
        *sum.entry(key(x)).or_insert_with(|| {
            order.push(key(x));
            0.0
        }) += x.n;
    }
    order.sort_by(|a, b| sum[b].total_cmp(&sum[a]));
    (order, sum)
}
/// `keep(id, label)` filters the rows, `title` is the tooltip of a row's name.
pub fn heat(el: &HtmlElement, map: &Heat, countries: bool, keep: impl Fn(&str, &str) -> bool, title: impl Fn(&str, &str) -> String) {
    let (w, _) = inner(el);
    if w == 0.0 || map.cells.is_empty() {
        return el.html(&empty(&t("ua.chart.no_heat")));
    }
    let (mut rows, row_sum) = by_total(&map.cells, |x| x.r);
    rows.retain(|r| keep(&map.rows[*r].0, &map.rows[*r].1));
    rows.truncate(30);
    if rows.is_empty() {
        return el.html(&empty(&t("ua.chart.no_heat_row")));
    }
    let left = if countries { 150.0 } else { (w * 0.3).clamp(150.0, 330.0).round() };
    let (mut cols, _) = by_total(&map.cells, |x| x.c);
    cols.truncate((((w - left - 8.0) / 26.0).floor().max(4.0)) as usize);
    let cw = ((w - left - 8.0) / cols.len() as f64).max(1.0);
    let row_label = |r: usize| if countries { cat_label(&map.rows[r].1) } else { map.rows[r].1.clone() };
    let longest = cols.iter().map(|c| map.cols[*c].chars().count()).max().unwrap_or(4).max(1) as f64;
    let turn = cw < longest * 6.4 + 8.0;
    let top = if turn { (18.0 + longest.min(22.0) * 5.0).min(118.0).round() } else { 20.0 };
    const RH: f64 = 20.0;
    let h = top + rows.len() as f64 * RH + 4.0;
    let pos = |l: &[usize]| -> HashMap<usize, f64> { l.iter().enumerate().map(|(i, x)| (*x, i as f64)).collect() };
    let (row_at, col_at) = (pos(&rows), pos(&cols));
    let cells: Vec<HeatCell> = map.cells.iter().filter(|x| row_at.contains_key(&x.r) && col_at.contains_key(&x.c)).copied().collect();
    let max = cells.iter().map(|x| x.n).fold(1.0, f64::max);
    let (mu, fg2, deny) = (color("mut"), color("fg2"), color("deny"));
    let mut s = format!("<svg width=\"{w}\" height=\"{h}\"><g>");
    for c in &cols {
        let label = &map.cols[*c];
        let x = left + col_at[c] * cw + cw / 2.0;
        let place = if turn { format!("transform=\"translate({:.1},{}) rotate(-50)\" text-anchor=\"start\"", x + 3.0, top - 6.0) } else { format!("x=\"{x:.1}\" y=\"{}\" text-anchor=\"middle\"", top - 6.0) };
        let tip = if countries { format!("{label} · {}", cc_name(label)) } else { label.clone() };
        s += &format!("<text fill=\"{mu}\" font-size=\"11\" {place}>{}<title>{}</title></text>", esc(fit(label, if turn { 22.0 * 6.2 } else { cw - 4.0 }, 6.2)), esc(tip));
    }
    s += "</g><g>";
    for r in &rows {
        let (id, label) = &map.rows[*r];
        let (font, letter) = if countries { ("", 6.3) } else { (" style=\"font-family:var(--mono)\"", 6.7) };
        s += &format!(
            "<g transform=\"translate(0,{})\" class=\"ua-hrow\" data-hrow=\"{}\" style=\"cursor:pointer\"><rect width=\"{}\" height=\"{}\" fill=\"transparent\"/><text x=\"2\" y=\"{}\" fill=\"{fg2}\" font-size=\"11\"{font}>{}</text><title>{}</title></g>",
            top + row_at[r] * RH,
            esc(id),
            left - 6.0,
            RH - 2.0,
            RH / 2.0 + 3.0,
            esc(fit(&row_label(*r), left - 12.0, letter)),
            esc(format!("{}\n{} · {}", title(id, label), cnt("reqs", row_sum[r]), t("ua.chart.click")))
        );
    }
    s += "</g><g>";
    for (i, x) in cells.iter().enumerate() {
        s += &format!(
            "<g transform=\"translate({:.1},{})\" data-hrow=\"{}\" data-i=\"{i}\" style=\"cursor:pointer\"><rect x=\"1\" y=\"1\" width=\"{:.1}\" height=\"{}\" rx=\"2\" fill=\"{}\"/>",
            left + col_at[&x.c] * cw,
            top + row_at[&x.r] * RH,
            esc(&map.rows[x.r].0),
            (cw - 2.0).max(1.0),
            RH - 2.0,
            viz::traffic_color(max, x.n)
        );
        if x.blocked > 0.0 {
            s += &format!("<rect x=\"1\" y=\"{}\" width=\"{:.1}\" height=\"3\" fill=\"{deny}\"/>", RH - 4.0, ((cw - 2.0) * (x.blocked / x.n).min(1.0)).max(1.0));
        }
        s += "</g>";
    }
    el.html(&(s + "</g></svg>"));
    let names: Vec<(String, String)> = cells.iter().map(|x| (row_label(x.r), if countries { format!("{0} {1}", map.cols[x.c], cc_name(&map.cols[x.c])) } else { map.cols[x.c].clone() })).collect();
    tips(&el.must("svg"), move |i| {
        let (x, (row, col)) = (cells.get(i)?, names.get(i)?);
        Some(
            tt_head(&esc(row))
                + &tt_row(&esc(col), "")
                + &tt_row(&t("ua.lc.req"), &fmt(x.n))
                + &format!("<div class=\"tt-row\">{}<b class=\"c-deny\">{} · {}</b></div>", t("ua.lc.blocked"), fmt(x.blocked), pct(share(x.blocked, x.n))),
        )
    });
}

// ---------- flow: category → country → network → outcome ----------
fn node_label(n: &FlowNode) -> String {
    match n.kind.as_str() {
        "cc" if n.name.len() == 2 && n.name.bytes().all(|b| b.is_ascii_uppercase()) => format!("{} {}", n.name, cc_name(&n.name)),
        "act" if n.name.is_empty() || n.name == "-" => t("ua.lc.passed"),
        "act" => act_label(&n.name).unwrap_or_else(|| n.name.clone()),
        "cat" => cat_label(&n.name),
        _ => viz::node_name(&n.name),
    }
}
fn node_color(n: &FlowNode) -> String {
    color(match (n.kind.as_str(), n.name.as_str()) {
        ("cat", c) => return cat_color(c).into(),
        ("cc", _) => "acc",
        ("asn", _) => "s3",
        ("act", "" | "-" | "chal-ok") => "ok",
        ("act", "chal") => "chal",
        ("act", _) => "deny",
        _ => "fg2",
    })
}
fn kind_name(k: &str) -> String {
    match k {
        "cat" => t("ua.lc.category"),
        "cc" => t("ua.lc.country"),
        "asn" => "ASN".into(),
        "act" => t("ua.lc.result"),
        _ => String::new(),
    }
}
/// True when following the links leads back to a node; such data has no columns.
fn has_cycle(n: usize, links: &[(usize, usize, f64)]) -> bool {
    let mut incoming = vec![0usize; n];
    let mut out = vec![vec![]; n];
    for (a, b, _) in links {
        incoming[*b] += 1;
        out[*a].push(*b);
    }
    let mut free: Vec<usize> = (0..n).filter(|i| incoming[*i] == 0).collect();
    let mut seen = 0;
    while let Some(i) = free.pop() {
        seen += 1;
        for b in &out[i] {
            incoming[*b] -= 1;
            if incoming[*b] == 0 {
                free.push(*b)
            }
        }
    }
    seen < n
}
pub fn flow(el: &HtmlElement, data: &Flow, sel: &str) {
    let (w, _) = inner(el);
    // nodes without a link are left out
    let used: HashSet<usize> = data.links.iter().flat_map(|l| [l.0, l.1]).collect();
    if w == 0.0 || used.is_empty() {
        return el.html(&empty(&t("ua.chart.no_flow")));
    }
    let mut place = HashMap::new();
    let mut nodes: Vec<FlowNode> = vec![];
    for (i, n) in data.nodes.iter().enumerate().filter(|x| used.contains(&x.0)) {
        place.insert(i, nodes.len());
        nodes.push(n.clone());
    }
    let links: Vec<(usize, usize, f64)> = data.links.iter().map(|l| (place[&l.0], place[&l.1], l.2)).collect();
    if has_cycle(nodes.len(), &links) {
        return el.html(&format!("<div class=\"empty err\">{}</div>", t("ua.chart.flow_err")));
    }
    let per_col = nodes.iter().map(|n| nodes.iter().filter(|m| m.kind == n.kind).count()).max().unwrap_or(1) as f64;
    let h = (per_col * 28.0 + 20.0).clamp(300.0, 600.0);
    let (at, ribbons) = viz::sankey(nodes.len(), &links, 10.0, 9.0, Rect { x0: 1.0, y0: 6.0, x1: w - 1.0, y1: h - 6.0 });
    let total = at.iter().filter(|n| n.depth == 0).map(|n| n.value).sum::<f64>().max(1.0);
    let chosen = (!sel.is_empty()).then(|| nodes.iter().position(|n| n.kind == "cat" && n.name == sel)).flatten();
    let rest = |source: usize| match chosen {
        Some(c) if nodes[source].kind == "cat" => if source == c { "0.6" } else { "0.06" },
        _ => "0.28",
    };
    let (line2, fg2) = (color("line2"), color("fg2"));
    let labels: Vec<String> = nodes.iter().map(node_label).collect();
    let mut s = format!("<svg width=\"{w}\" height=\"{h}\"><g fill=\"none\">");
    for (i, l) in ribbons.iter().enumerate() {
        let c = if nodes[l.target].kind == "act" {
            node_color(&nodes[l.target])
        } else if nodes[l.source].kind == "cat" {
            node_color(&nodes[l.source])
        } else {
            line2.clone()
        };
        s += &format!("<path class=\"ua-fl\" d=\"{}\" stroke=\"{c}\" stroke-width=\"{:.2}\" stroke-opacity=\"{}\" data-i=\"{i}\"/>", l.d, l.width.max(1.0), rest(l.source));
    }
    s += "</g><g>";
    for (i, (n, a)) in nodes.iter().zip(&at).enumerate() {
        let r = a.r;
        let cat = if n.kind == "cat" { format!(" data-cat=\"{}\" style=\"cursor:pointer\"", esc(&n.name)) } else { String::new() };
        let (x, anchor) = if r.x0 < w / 2.0 { (r.x1 + 6.0, "start") } else { (r.x0 - 6.0, "end") };
        let text = if r.y1 - r.y0 >= 7.0 { fit(&format!("{}  {}", labels[i], compact(a.value)), w / 4.0 - 12.0, 6.4) } else { String::new() };
        s += &format!(
            "<g><rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\" fill=\"{}\" data-i=\"{}\"{cat}/><text x=\"{x:.1}\" y=\"{:.1}\" dy=\"0.35em\" text-anchor=\"{anchor}\" fill=\"{fg2}\" font-size=\"11.5\" pointer-events=\"none\">{}</text></g>",
            r.x0,
            r.y0,
            r.x1 - r.x0,
            (r.y1 - r.y0).max(1.0),
            node_color(n),
            ribbons.len() + i,
            (r.y0 + r.y1) / 2.0,
            esc(text)
        );
    }
    el.html(&(s + "</g></svg>"));
    let svg = el.must("svg");
    let opacity: Vec<&'static str> = ribbons.iter().map(|l| rest(l.source)).collect();
    let ends: Vec<(usize, usize, f64)> = ribbons.iter().map(|l| (l.source, l.target, l.value)).collect();
    // hovering a node lights its links up
    let (pairs, lit) = (ends.clone(), Cell::new(None));
    let light = Rc::new(move |e: Event, over: bool| {
        let node = e.hit("rect[data-i]").filter(|_| over).and_then(|x| x.data("i").parse::<usize>().ok()).map(|i| i - pairs.len());
        if lit.replace(node) == node {
            return;
        }
        let Some(svg) = e.hit("svg") else { return };
        for (i, p) in svg.qa(".ua-fl").iter().enumerate() {
            let on = node.map(|n| pairs[i].0 == n || pairs[i].1 == n);
            p.set("stroke-opacity", match on {
                Some(true) => "0.7",
                Some(false) => "0.06",
                None => opacity[i],
            });
        }
    });
    let off = light.clone();
    svg.on("mouseover", move |e| light(e, true));
    svg.on("mouseleave", move |e| off(e, false));
    let kinds: Vec<(String, f64)> = nodes.iter().zip(&at).map(|(n, a)| (n.kind.clone(), a.value)).collect();
    tips(&svg, move |i| {
        if let Some((a, b, v)) = ends.get(i) {
            return Some(tt_head(&format!("{} → {}", esc(&labels[*a]), esc(&labels[*b]))) + &tt_row(&t("ua.lc.req"), &fmt(*v)) + &tt_row(&t("ua.lc.share"), &pct(100.0 * v / total)));
        }
        let (kind, v) = kinds.get(i - ends.len())?;
        let note = if kind == "cat" { tt_note("ua.chart.filter_on") } else { String::new() };
        Some(tt_head(&esc(&labels[i - ends.len()])) + &tt_row(&kind_name(kind), &fmt(*v)) + &note)
    });
}

#[cfg(test)]
mod tests {
    use super::has_cycle;
    #[test]
    fn cycles_are_found() {
        assert!(!has_cycle(4, &[(0, 1, 1.0), (1, 2, 1.0), (0, 2, 1.0), (2, 3, 1.0)]));
        assert!(has_cycle(3, &[(0, 1, 1.0), (1, 2, 1.0), (2, 1, 1.0)]));
    }
}
