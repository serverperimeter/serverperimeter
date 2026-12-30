//! Pictures: path tree, response times, status heat map, /24 grid, relationship graph.
use super::charts::heat;
use super::html::*;
use super::Page;
use crate::prelude::*;
use crate::viz;
use std::collections::HashMap;

pub fn vis_html(s: &Page) -> String {
    let p = val(&s.p);
    let grid = if p.g("version").i() == 4 {
        sec(&format!("{} · {}", t("ip.sec.grid"), ev(p.g("neighbors").g("net"))), &grid_html(s, p), &t("ip.sub.grid"), "24-izgarasi")
    } else {
        String::new()
    };
    cols(sec(&t("ip.sec.tree"), "<div id=\"ipp-tree\" class=\"ipp-vis\"></div>", &t("ip.sub.tree"), "yol-agaci") + &sect("ip.sec.mshist", &ms_hist(s), "yanit-suresi-dagilimi"))
        + &sec(&t("ip.sec.stheat"), &status_heat(s, p), &t("ip.sub.stheat"), "durum-kodu-zaman")
        + &cols(grid + &sec(&t("ip.sec.graph"), "<div id=\"ipp-graph\" class=\"ipp-vis\"></div>", &t("ip.sub.graph"), "i-liski-cizimi"))
}

const EDGES: [f64; 8] = [50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0];
fn ms_hist(s: &Page) -> String {
    let (sn, d5, d25) = (unit("s"), fmt1(0.5), fmt1(2.5));
    let lab = ["≤50 ms".into(), "50–100".into(), "100–250".into(), "250–500".into(), format!("{d5}–1 {sn}"), format!("1–{d25}"), format!("{d25}–5"), "5–10".into(), format!("> 10 {sn}")];
    let mut h = [0.0; EDGES.len() + 1];
    for e in s.events.iter() {
        let ms = e.g("ms").f();
        // an open WebSocket is no response time
        if ms >= 0.0 && e.g("st").i() != 101 {
            h[EDGES.partition_point(|x| *x < ms)] += 1.0;
        }
    }
    let rows: Vec<(String, f64)> = lab.into_iter().zip(h).filter(|x| x.1 > 0.0).collect();
    bars(&rows) + &format!("<div class=\"mut small ipp-note\">{}</div>", tx!("ip.vis.ms_note", v = fmt(s.events.len())))
}

fn status_heat(s: &Page, p: &Value) -> String {
    let first = p.g("behavior").g("series").at(0);
    let (w, t0) = (first.g("w").f(), first.g("t").f());
    let mut m: std::collections::BTreeMap<String, [f64; 60]> = Default::default();
    for e in s.events.iter() {
        let row = m.entry(e.g("st").text()).or_insert([0.0; 60]);
        let i = ((e.g("ts").f() - t0) / w).floor();
        if (0.0..60.0).contains(&i) {
            row[i as usize] += 1.0;
        }
    }
    if m.is_empty() {
        return empty(t("ip.vis.no_ev"));
    }
    let max = m.values().flatten().fold(1.0, |a: f64, b| a.max(*b));
    let at: Vec<String> = (0..60).map(|i| hms(t0 + i as f64 * w)).collect();
    let rows = join(&m, "", |(c, row)| {
        let tds = join(row.iter().zip(&at), "", |(n, at)| format!("<td style=\"--a:{}\" title=\"{} · {at} · {n}\"></td>", heat(*n, max), esc(c)));
        format!("<tr><th>{}</th>{tds}</tr>", stc(c))
    });
    format!("<table class=\"ipp-heat\"><tbody>{rows}</tbody></table><div class=\"mut small ipp-note\">{}</div>", tx!("ip.vis.from_n", v = fmt(s.events.len())))
}

fn grid_html(s: &Page, p: &Value) -> String {
    let g = p.g("neighbors").g("grid");
    let Some((pre, me)) = s.ip.rsplit_once('.') else { return String::new() };
    let (me, b) = (me.parse::<usize>().unwrap_or(256), p.g("behavior"));
    let mine = (b.g("n").f(), b.g("blocked").f());
    let max = g.entries().iter().map(|x| x.1.at(0).f()).fold(mine.0.max(1.0), f64::max);
    let mut h = String::from("<div class=\"ipp-grid\">");
    for i in 0..256usize {
        let v = if i == me { Some(mine) } else { Some(g.g(&i.to_string())).filter(|v| v.on()).map(|v| (v.at(0).f(), v.at(1).f())) };
        let a = v.map_or("0".into(), |v| format!("{:.2}", 0.2 + 0.8 * (v.0 / max).sqrt()));
        let tip = v.map(|v| format!(" · {}", tx!("ip.vis.grid_tip", n = v.0, b = v.1))).unwrap_or_default();
        let link = if v.is_some() && i != me { format!(" data-goip=\"{pre}.{i}\"") } else { String::new() };
        h += &format!("<span class=\"{}{}\" style=\"--a:{a}\" title=\"{pre}.{i}{tip}\"{link}></span>", if i == me { "me" } else { "" }, if v.is_some_and(|v| v.1 > 0.0) { " blk" } else { "" });
    }
    h + "</div>"
}

/// Draws what needs the measured width; the sections have to be in the page.
pub fn draw(s: &Page) {
    if let Some(e) = find("#ipp-tree").filter(|_| !s.events.is_empty()) {
        draw_tree(&e, s)
    }
    if let Some(e) = find("#ipp-graph").filter(|_| s.x.is_some()) {
        draw_graph(&e, s)
    }
}

/// First two directory levels, the busiest first. Inner nodes carry no value of their own.
fn path_tree<'a>(paths: impl Iterator<Item = &'a str>, itself: &str) -> viz::Node {
    let mut root = viz::Node { name: "/".into(), ..Default::default() };
    let mut idx: HashMap<String, (usize, HashMap<String, usize>)> = HashMap::new();
    for p in paths {
        let mut seg = p.split('/').filter(|x| !x.is_empty());
        let a = format!("/{}", seg.next().unwrap_or(""));
        let b = seg.next().map_or_else(|| format!("{a} {itself}"), |x| format!("{a}/{x}"));
        let (i, kids) = idx.entry(a).or_insert_with_key(|a| {
            root.children.push(viz::Node { name: a.clone(), ..Default::default() });
            (root.children.len() - 1, HashMap::new())
        });
        let list = &mut root.children[*i].children;
        let j = *kids.entry(b).or_insert_with_key(|b| {
            list.push(viz::Node { name: b.clone(), ..Default::default() });
            list.len() - 1
        });
        list[j].value += 1.0;
    }
    let sum = |n: &viz::Node| n.children.iter().map(|c| c.value).sum::<f64>();
    root.children.iter_mut().for_each(|c| c.children.sort_by(|a, b| b.value.total_cmp(&a.value)));
    root.children.sort_by(|a, b| sum(b).total_cmp(&sum(a)));
    root
}

const COLORS: [&str; 7] = ["#5aa6d1", "#62b389", "#e0a64b", "#a68bd6", "#e05f8e", "#b39b66", "#7a8899"];
fn width(e: &HtmlElement) -> f64 {
    match e.client_width() {
        0 => 600.0,
        w => w as f64,
    }
}
fn draw_tree(e: &HtmlElement, s: &Page) {
    let (w, h) = (width(e), 260.0);
    let root = path_tree(s.events.iter().map(|e| e.g("path").s()), &t("ip.vis.self"));
    let l = viz::treemap_tree(&root, w, h, 1.0, 0.0, 14.0);
    // colours follow the order of the top directories
    let (mut heads, mut cells, mut names, mut tops) = (String::new(), String::new(), String::new(), 0);
    let name = |n: &str, chars: f64| esc(cut(n, chars.max(0.0) as usize));
    for n in &l {
        let (r, cw, ch) = (&n.r, n.r.x1 - n.r.x0, n.r.y1 - n.r.y0);
        match n.depth {
            0 => {}
            1 => {
                tops += 1;
                heads += &format!("<g class=\"d\"><text x=\"{:.2}\" y=\"{:.2}\" class=\"ipp-ax\">{}</text></g>", r.x0 + 3.0, r.y0 + 10.0, name(&n.name, (cw / 6.0).max(3.0)));
            }
            _ => {
                cells += &format!(
                    "<rect class=\"l\" x=\"{:.2}\" y=\"{:.2}\" width=\"{cw:.2}\" height=\"{ch:.2}\" fill=\"{}\" opacity=\"0.75\"><title>{} · {}</title></rect>",
                    r.x0,
                    r.y0,
                    COLORS[(tops + COLORS.len() - 1) % COLORS.len()],
                    esc(&n.name),
                    n.value
                );
                if cw > 60.0 && ch > 14.0 {
                    names += &format!("<text class=\"ipp-ax l\" x=\"{:.2}\" y=\"{:.2}\" style=\"fill:#0c1a23\">{}</text>", r.x0 + 3.0, r.y0 + 11.0, name(&n.name, cw / 6.0));
                }
            }
        }
    }
    e.html(&format!("<svg viewBox=\"0 0 {w} {h}\" width=\"100%\">{heads}{cells}{names}</svg>"));
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Me,
    Print,
    Agent,
    Ip,
    Blocked,
}
#[derive(Default)]
struct Graph {
    /// id, label, kind
    nodes: Vec<(String, String, Kind)>,
    links: Vec<(usize, usize)>,
}
impl Graph {
    fn at(&self, id: &str) -> Option<usize> {
        self.nodes.iter().position(|n| n.0 == id)
    }
    fn add(&mut self, id: String, label: &str, k: Kind) -> usize {
        self.at(&id).unwrap_or_else(|| {
            self.nodes.push((id, label.into(), k));
            self.nodes.len() - 1
        })
    }
}
/// This address, its fingerprints, its user agent, and at most 40 addresses sharing them.
fn draw_graph(e: &HtmlElement, s: &Page) {
    let f = val(&s.x).g("fpnet");
    let mut g = Graph::default();
    let me = g.add(format!("ip:{}", s.ip), &s.ip, Kind::Me);
    for x in f.g("fps").arr() {
        let x = x.text();
        let i = g.add(format!("fp:{x}"), &x, Kind::Print);
        g.links.push((me, i));
    }
    if f.g("ua").on() {
        let i = g.add("ua".into(), cut(&f.g("ua").text(), 40), Kind::Agent);
        g.links.push((me, i));
    }
    for r in f.g("top").arr().iter().take(40) {
        let ip = r.g("ip").text();
        let i = g.add(format!("ip:{ip}"), &ip, if r.g("blocked").on() { Kind::Blocked } else { Kind::Ip });
        let shared = r.g("fp").arr().iter().map(|x| format!("fp:{}", x.text())).chain(r.g("ua").on().then(|| "ua".into()));
        for to in shared.filter_map(|id| g.at(&id)).collect::<Vec<_>>() {
            g.links.push((i, to));
        }
    }
    if g.nodes.len() < 2 {
        return e.html(&empty(t("ip.vis.no_shared")));
    }
    let (w, h) = (width(e), 300.0);
    let lines = "<line></line>".repeat(g.links.len());
    let mut dots = String::new();
    let mut labels = String::new();
    for (_, label, k) in &g.nodes {
        let (r, color, name) = match k {
            Kind::Me => (8, "#e0a64b", t("ip.w.this_ip")),
            Kind::Print => (6, "#a68bd6", t("ip.w.fp_l")),
            Kind::Agent => (6, "#5aa6d1", "User-Agent".into()),
            Kind::Ip => (4, "#62b389", "IP".into()),
            Kind::Blocked => (4, "#e0675a", t("ip.vis.ip_blk")),
        };
        let label = esc(label);
        let open = matches!(k, Kind::Ip | Kind::Blocked);
        // a click on [data-goip] opens the page of that address
        let link = if open { format!(" data-goip=\"{label}\"") } else { String::new() };
        dots += &format!("<circle r=\"{r}\" fill=\"{color}\" style=\"cursor:{}\"{link}><title>{}: {label}</title></circle>", if open { "pointer" } else { "default" }, esc(name));
        if !open {
            labels += &format!("<text class=\"ipp-ax\">{label}</text>");
        }
    }
    e.html(&format!("<svg viewBox=\"0 0 {w} {h}\" width=\"100%\"><g stroke=\"var(--line2)\">{lines}</g><g>{dots}</g><g>{labels}</g></svg>"));

    let mut deg = vec![0.0; g.nodes.len()];
    for (a, b) in &g.links {
        deg[*a] += 1.0;
        deg[*b] += 1.0;
    }
    let mut force = viz::Force::new(g.nodes.len());
    force.links = g.links.iter().map(|(a, b)| (*a, *b, 50.0, 1.0 / f64::min(deg[*a], deg[*b]))).collect();
    force.charge = -60.0;
    force.center = (w / 2.0, h / 2.0, 0.0);
    force.gravity = (0.05, 0.08);
    force.collide = false;
    let named = g.nodes.iter().enumerate().filter(|x| !matches!(x.1.2, Kind::Ip | Kind::Blocked)).map(|x| x.0).collect();
    run(Sim { force, box_: e.clone(), lines: e.qa("line"), dots: e.qa("circle"), labels: e.qa("text"), named, w, h, end: now_ms() + 4000.0 })
}

struct Sim {
    force: viz::Force,
    box_: HtmlElement,
    lines: Vec<HtmlElement>,
    dots: Vec<HtmlElement>,
    labels: Vec<HtmlElement>,
    /// Bodies the labels belong to.
    named: Vec<usize>,
    w: f64,
    h: f64,
    end: f64,
}
/// One step per frame until the bodies rest, four seconds passed, or the picture is gone.
fn run(mut s: Sim) {
    raf(move |_| {
        if !s.box_.is_connected() {
            return;
        }
        let moving = s.force.tick();
        for b in &mut s.force.bodies {
            b.x = b.x.min(s.w - 8.0).max(8.0);
            b.y = b.y.min(s.h - 8.0).max(8.0);
        }
        let at = |i: usize| (s.force.bodies[i].x, s.force.bodies[i].y);
        let set = |e: &HtmlElement, k: &str, v: f64| e.set(k, &format!("{v:.1}"));
        for (l, x) in s.lines.iter().zip(&s.force.links) {
            let (a, b) = (at(x.0), at(x.1));
            set(l, "x1", a.0);
            set(l, "y1", a.1);
            set(l, "x2", b.0);
            set(l, "y2", b.1);
        }
        for (i, d) in s.dots.iter().enumerate() {
            set(d, "cx", at(i).0);
            set(d, "cy", at(i).1);
        }
        for (l, i) in s.labels.iter().zip(&s.named) {
            set(l, "x", at(*i).0 + 8.0);
            set(l, "y", at(*i).1 + 3.0);
        }
        if moving && now_ms() < s.end {
            run(s)
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tree_groups_two_levels() {
        let r = path_tree(["/", "/a", "/a/b/c", "/a/b", "//x/", "/a/d"].into_iter(), "(self)");
        let l: Vec<(&str, Vec<(&str, f64)>)> = r.children.iter().map(|c| (c.name.as_str(), c.children.iter().map(|x| (x.name.as_str(), x.value)).collect())).collect();
        assert_eq!(l, [("/a", vec![("/a/b", 2.0), ("/a (self)", 1.0), ("/a/d", 1.0)]), ("/", vec![("/ (self)", 1.0)]), ("/x", vec![("/x (self)", 1.0)])]);
    }
}
