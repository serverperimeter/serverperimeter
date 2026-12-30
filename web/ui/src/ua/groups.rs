//! Tree category → family → pattern: requests, addresses, blocked share, score, signals and the policy of every row.
//! Policies apply to the host chosen above the table.
use super::common::*;
use super::data::{Rule, *};
use super::detail;
use super::labels::*;
use super::policy::{apply, Target};
use crate::prelude::*;
use crate::threat::{colgroup, score_html};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Default)]
pub struct G {
    pub open: HashSet<String>,
    pub q: String,
    /// "" / "all", "rules", "sig", "blocked"
    pub only: String,
    /// "n", "ips", "score", "blocked"
    pub sort: String,
    pub all: bool,
}
thread_local! {
    pub static G_: RefCell<G> = RefCell::default();
}

struct FamNode<'a> {
    fam: &'a str,
    n: f64,
    ips: f64,
    blocked: f64,
    score: f64,
    policy: &'a str,
    meta: Option<&'a Meta>,
    sigs: Vec<Signal>,
    pats: Vec<&'a Pat>,
    /// Only its patterns are known, so its numbers are their sum.
    synth: bool,
}
struct CatNode<'a> {
    cat: &'a str,
    n: f64,
    ips: f64,
    blocked: f64,
    score: f64,
    policy: &'a str,
    sigs: Vec<Signal>,
    fams: Vec<FamNode<'a>>,
    ix: HashMap<&'a str, usize>,
    synth: bool,
}
/// Signals of several rows with the number of rows that have them, most frequent first.
fn sum_signals<'a>(l: impl Iterator<Item = &'a Signal>) -> Vec<Signal> {
    let mut out: Vec<Signal> = vec![];
    let mut ix: HashMap<&str, usize> = HashMap::new();
    for s in l {
        let n = s.n.max(1.0);
        match ix.get(s.label.as_str()) {
            Some(i) => out[*i].n += n,
            None => {
                ix.insert(&s.label, out.len());
                out.push(Signal { label: s.label.clone(), n })
            }
        }
    }
    out.sort_by(|a, b| b.n.total_cmp(&a.n));
    out
}
fn node(cat: &str, synth: bool) -> CatNode<'_> {
    CatNode { cat, n: 0.0, ips: 0.0, blocked: 0.0, score: 0.0, policy: "default", sigs: vec![], fams: vec![], ix: HashMap::new(), synth }
}
/// Place of a category in the tree; one that /api/ua did not list is added.
fn place<'a>(out: &mut Vec<CatNode<'a>>, ix: &mut HashMap<&'a str, usize>, cat: &'a str) -> usize {
    *ix.entry(cat).or_insert_with(|| {
        out.push(node(cat, true));
        out.len() - 1
    })
}
fn tree(d: &Ua) -> Vec<CatNode<'_>> {
    let mut out: Vec<CatNode> = vec![];
    let mut ix: HashMap<&str, usize> = HashMap::new();
    for c in &d.categories {
        ix.insert(&c.cat, out.len());
        out.push(CatNode { n: c.n, ips: c.ips, blocked: c.blocked, policy: &c.policy, ..node(&c.cat, false) });
    }
    for f in &d.families {
        let i = place(&mut out, &mut ix, &f.cat);
        let c = &mut out[i];
        c.ix.insert(&f.fam, c.fams.len());
        c.fams.push(FamNode { fam: &f.fam, n: f.n, ips: f.ips, blocked: f.blocked, score: 0.0, policy: &f.policy, meta: f.meta.as_ref(), sigs: vec![], pats: vec![], synth: false });
    }
    for p in &d.patterns {
        let i = place(&mut out, &mut ix, &p.cat);
        let CatNode { ix, fams, .. } = &mut out[i];
        let i = *ix.entry(&p.fam).or_insert_with(|| {
            fams.push(FamNode { fam: &p.fam, n: 0.0, ips: 0.0, blocked: 0.0, score: 0.0, policy: "default", meta: None, sigs: vec![], pats: vec![], synth: true });
            fams.len() - 1
        });
        fams[i].pats.push(p);
    }
    for c in &mut out {
        for f in &mut c.fams {
            for p in &f.pats {
                f.score = f.score.max(p.score);
                f.meta = f.meta.or(p.meta.as_ref());
                if f.synth {
                    f.n += p.n;
                    f.ips += p.ips;
                    f.blocked += p.blocked;
                }
            }
            f.sigs = sum_signals(f.pats.iter().flat_map(|p| &p.signals));
            c.score = c.score.max(f.score);
            if c.synth {
                c.n += f.n;
                c.ips += f.ips;
                c.blocked += f.blocked;
            }
        }
        c.sigs = sum_signals(c.fams.iter().flat_map(|f| &f.sigs));
    }
    out
}
/// Sort keys of a row, both descending.
fn key(sort: &str, n: f64, ips: f64, score: f64, blocked: f64) -> (f64, f64) {
    match sort {
        "ips" => (ips, n),
        "score" => (score, n),
        "blocked" => (share(blocked, n), n),
        _ => (n, 0.0),
    }
}
fn desc(a: (f64, f64), b: (f64, f64)) -> std::cmp::Ordering {
    b.0.total_cmp(&a.0).then(b.1.total_cmp(&a.1))
}

/// Hint under a row without a policy of its own: which wider rule applies to it.
fn inherited(s: &St, levels: &[(&str, &str, &str)]) -> String {
    let rules: &[Rule] = s.rules.as_ref().map_or(&[], |r| r);
    for (scope, value, level) in levels {
        let Some(r) = rule_for(rules, scope, value, &s.host).or_else(|| rule_for(rules, scope, value, "")) else { continue };
        let (name, pol) = (t(level), pol_label(&r.action));
        let host = super::policy::at_host(&r.host);
        return format!("<span class=\"ua-inh pol-{}\" title=\"{}\">↳ {}: {}</span>", esc(&r.action), esc(tf("ua.grp.inh_tip", &[("name", &name), ("pol", &pol), ("host", &host)])), esc(&name), esc(&pol));
    }
    String::new()
}
/// Built-in rules for a part of the row, like "Chrome<100".
fn builtin(s: &St, scope: &str, value: &str) -> String {
    let rules: &[Rule] = s.rules.as_ref().map_or(&[], |r| r);
    rules
        .iter()
        .filter(|r| r.builtin && r.enabled && r.scope == scope && r.value.strip_prefix(value).is_some_and(|x| x.starts_with('<')))
        .map(|r| {
            let rule = format!("{} → {}", val_label(&r.scope, &r.value), pol_label(&r.action));
            format!("<span class=\"ua-inh pol-{}\" title=\"{}\">{}</span>", esc(&r.action), esc(tf("ua.pol.builtin_tip", &[("name", &rule_name(r))])), esc(tf("ua.grp.builtin", &[("rule", &rule)])))
        })
        .collect()
}
/// Button that opens a branch; `attr` is the data attribute with its key.
pub fn toggle(attr: &str, key: &str, open: bool, off: bool) -> String {
    format!(
        "<button type=\"button\" class=\"btn xs ghost ua-tg\" data-{attr}=\"{}\" aria-expanded=\"{open}\" aria-label=\"{}\"{}>{}</button>",
        esc(key),
        te(if open { "ua.tog.close" } else { "ua.tog.open" }),
        when(off, " disabled"),
        if open && !off { "▾" } else { "▸" }
    )
}
fn num_cells(n: f64, ips: f64, blocked: f64) -> String {
    format!("<td class=\"num\">{}</td><td class=\"num\">{}</td><td>{}</td>", fmt(n), fmt(ips), blocked_html(blocked, n))
}
fn score_or_dash(s: f64) -> String {
    if s != 0.0 { score_html(&json!(s)) } else { DASH.into() }
}

pub fn render(el: &HtmlElement) {
    let s = st();
    let Some(d) = s.d.clone() else { return el.html(&loading()) };
    let g = G_.with_borrow(G::clone);
    let q = g.q.as_str();
    let active = !q.is_empty() || !(g.only.is_empty() || g.only == "all");
    let has = |text: String| q.is_empty() || text.to_lowercase().contains(q);
    let rules: &[Rule] = s.rules.as_ref().map_or(&[], |r| r);
    let only = |scope: &str, value: &str, own: &str, sigs: &[Signal], blocked: f64| match g.only.as_str() {
        "rules" if s.rules.is_some() => rules.iter().any(|r| r.enabled && r.scope == scope && r.value == value),
        "rules" => own != "default",
        "sig" => !sigs.is_empty(),
        "blocked" => blocked > 0.0,
        _ => true,
    };
    let sort = g.sort.as_str();
    let scroll = el.scroll_top();
    let mut h = String::new();
    let mut cats = tree(&d);
    cats.sort_by(|a, b| desc(key(sort, a.n, a.ips, a.score, a.blocked), key(sort, b.n, b.ips, b.score, b.blocked)));
    for c in &mut cats {
        if !s.cat.is_empty() && c.cat != s.cat {
            continue;
        }
        let cname = cat_label(c.cat);
        let npat: usize = c.fams.iter().map(|f| f.pats.len()).sum();
        c.fams.sort_by(|a, b| desc(key(sort, a.n, a.ips, a.score, a.blocked), key(sort, b.n, b.ips, b.score, b.blocked)));
        let mut fams: Vec<(&FamNode, Vec<&Pat>)> = vec![];
        for f in &c.fams {
            let fname = fam_label(f.fam);
            let mut pats: Vec<&Pat> = f.pats.clone();
            if active {
                pats.retain(|p| has(format!("{}\n{}\n{fname}\n{}\n{cname}\n{}", p.pattern, p.fam, p.cat, p.samples.join("\n"))) && only("pattern", &p.pattern, &p.policy, &p.signals, p.blocked));
            }
            if active && pats.is_empty() && !(has(format!("{}\n{fname}\n{}\n{cname}", f.fam, c.cat)) && only("family", f.fam, f.policy, &f.sigs, f.blocked)) {
                continue;
            }
            pats.sort_by(|a, b| desc(key(sort, a.n, a.ips, a.score, a.blocked), key(sort, b.n, b.ips, b.score, b.blocked)));
            fams.push((f, pats));
        }
        if active && fams.is_empty() && !(has(format!("{}\n{cname}", c.cat)) && only("category", c.cat, c.policy, &c.sigs, c.blocked)) {
            continue;
        }
        let ckey = format!("c|{}", c.cat);
        let copen = active || g.open.contains(&ckey);
        let fake = when(c.cat == FAKE_CAT, " ua-fake");
        let (pol, seg) = pol_seg(&s, "category", c.cat, c.cat, &s.host, c.policy);
        h += &format!(
            "<tr class=\"ua-gc pol-{pol}{fake}\" {}><td><div class=\"ua-nm\">{}{}<b class=\"clip\">{}</b><span class=\"mut small ua-cnt\">{} · {}</span>{}</div></td>{}<td>{}</td><td>{}</td><td>{seg}</td><td></td></tr>",
            row_attrs("category", c.cat, c.cat, &cname),
            toggle("tog", &ckey, copen, false),
            swatch(cat_color(c.cat)),
            esc(&cname),
            cnt("fams", c.fams.len()),
            cnt("pats", npat),
            builtin(&s, "category", c.cat),
            num_cells(c.n, c.ips, c.blocked),
            score_or_dash(c.score),
            sig_html(&c.sigs, 2)
        );
        if !copen {
            continue;
        }
        for (f, pats) in fams {
            let fkey = format!("f|{}|{}", c.cat, f.fam);
            let fopen = active || g.open.contains(&fkey);
            let fname = fam_label(f.fam);
            // wider levels, nearest first
            let sub = f.meta.map_or("", |m| m.subtype.as_str());
            let mut wider = vec![("family", f.fam, "ua.lvl.family")];
            if !sub.is_empty() {
                wider.push(("subtype", sub, "ua.lvl.subtype"));
            }
            wider.push(("category", c.cat, "ua.lvl.category"));
            let (pol, seg) = pol_seg(&s, "family", f.fam, c.cat, &s.host, f.policy);
            let desc = f.meta.map_or("", |m| m.desc.as_str());
            h += &format!(
                "<tr class=\"ua-gf pol-{pol}{fake}\" {}><td><div class=\"ua-nm\">{}<b class=\"clip\" title=\"{}\">{}</b>{}<span class=\"mut small ua-cnt\">{}</span>{}{}</div></td>{}<td>{}</td><td>{}</td><td>{seg}</td><td></td></tr>",
                row_attrs("family", f.fam, c.cat, &fname),
                toggle("tog", &fkey, fopen, f.pats.is_empty()),
                esc(if desc.is_empty() { fname.clone() } else { format!("{fname}: {desc}") }),
                esc(&fname),
                meta_html(f.meta),
                if f.pats.is_empty() { t("ua.grp.beyond") } else { cnt("pats", f.pats.len()) },
                if pol == "default" { inherited(&s, &wider[1..]) } else { String::new() },
                builtin(&s, "family", f.fam),
                num_cells(f.n, f.ips, f.blocked),
                score_or_dash(f.score),
                sig_html(&f.sigs, 2)
            );
            if !fopen {
                continue;
            }
            for p in pats {
                let (pol, seg) = pol_seg(&s, "pattern", &p.pattern, c.cat, &s.host, &p.policy);
                let mut title = p.pattern.clone();
                if !p.samples.is_empty() {
                    title += &format!("\n\n{}\n{}", t("ua.grp.sample"), p.samples[..p.samples.len().min(3)].join("\n"));
                }
                h += &format!(
                    "<tr class=\"ua-gp pol-{pol}{fake}\" {}><td><div class=\"ua-nm\"><button type=\"button\" class=\"ua-pl\" data-pid=\"{id}\" title=\"{}\">{}</button>{}</div></td>{}<td>{}</td><td>{}</td><td>{seg}</td><td class=\"acts\"><button type=\"button\" class=\"btn xs ghost\" data-pid=\"{id}\">{}</button></td></tr>",
                    row_attrs("pattern", &p.pattern, c.cat, &p.pattern),
                    esc(title),
                    esc(if p.pattern.is_empty() { t("ua.lc.empty_ua") } else { p.pattern.clone() }),
                    if pol == "default" { inherited(&s, &wider) } else { String::new() },
                    num_cells(p.n, p.ips, p.blocked),
                    score_html(&json!(p.score)),
                    sig_html(&p.signals, 2),
                    t("ua.grp.detail"),
                    id = esc(&p.id),
                );
            }
        }
    }
    if h.is_empty() {
        h = tr_empty(8, &t(if active || !s.cat.is_empty() { "ua.grp.no_match" } else { "ua.grp.no_data" }));
    }
    el.html(&format!(
        "<table class=\"tbl ua-gt\">{}<thead><tr>{}{}<th></th></tr></thead><tbody>{h}</tbody></table>",
        colgroup(&[0, 76, 62, 104, 78, 18, 336, 76]),
        ths("ua.col.tree|#ua.col.req|#IP|ua.col.blocked|ua.col.score|ua.col.signals"),
        policy_head(&s.host)
    ));
    el.set_scroll_top(scroll);
}
pub fn policy_head(host: &str) -> String {
    let at = if host.is_empty() { String::new() } else { format!(" <span class=\"mut\">@ {}</span>", esc(host)) };
    format!("<th>{}{at}</th>", t("ua.col.policy"))
}

pub fn expand_all(open: bool) {
    let mut keys = HashSet::new();
    if let Some(d) = st().d.filter(|_| open) {
        keys.extend(d.categories.iter().map(|c| format!("c|{}", c.cat)));
        keys.extend(d.families.iter().map(|f| format!("f|{}|{}", f.cat, f.fam)));
        keys.extend(d.patterns.iter().flat_map(|p| [format!("c|{}", p.cat), format!("f|{}|{}", p.cat, p.fam)]));
    }
    G_.with_borrow_mut(|g| g.open = keys);
}
/// Opens or closes `k` in a set of open branches.
pub fn flip(open: &mut HashSet<String>, k: String) {
    if !open.remove(&k) {
        open.insert(k);
    }
}
/// True when the table has to be drawn again.
pub fn click(e: &Event) -> bool {
    if let Some(b) = e.hit("[data-tog]") {
        G_.with_borrow_mut(|g| flip(&mut g.open, b.data("tog")));
        return true;
    }
    if let Some(b) = e.hit("[data-pid]") {
        detail::open(&b.data("pid"));
        return false;
    }
    if let Some((b, tr)) = e.hit("[data-pol]").filter(|b| !b.disabled() && !b.has_cls("on")).and_then(|b| Some((b.clone(), b.up("tr")?))) {
        let sub = if tr.data("scope") == "category" { String::new() } else { cat_label(&tr.data("cat")) };
        let (target, pol) = (Target::of(&tr, sub, st().host), b.data("pol"));
        spawn(async move {
            apply(target, pol).await;
        });
    }
    false
}
