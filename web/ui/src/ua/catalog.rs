//! Catalogue of all known bots, seen or not: category → (AI bots) subtype → bot, with company, address, description,
//! traffic of the last hour and policy. A policy on a category or subtype covers the whole group, and a bot that has
//! not come yet can get one too (a family rule is written).
use super::common::*;
use super::data::*;
use super::groups::{flip, policy_head, toggle};
use super::labels::*;
use super::policy::{apply, Target};
use crate::prelude::*;
use crate::threat::colgroup;
use std::collections::{HashMap, HashSet};

const PAGE: usize = 150;

#[derive(Clone, Default)]
struct K {
    el: Option<HtmlElement>,
    q: String,
    /// Only bots with traffic.
    traffic: bool,
    open: HashSet<String>,
    all: bool,
    /// Rows shown in a long group.
    more: HashMap<String, usize>,
    host: String,
}
thread_local! {
    static K_: RefCell<K> = RefCell::default();
}
fn set(f: impl FnOnce(&mut K)) {
    K_.with_borrow_mut(f);
    render()
}

pub fn init(el: HtmlElement) {
    el.html(&format!(
        r#"<div class="panel">
<div class="ph wrap"><h3>{title}</h3><span class="sub" id="ua-k-sub"></span><span class="sp"></span>
<input class="in" id="ua-k-q" type="search" placeholder="{search}" spellcheck="false">
<label class="chk"><input type="checkbox" id="ua-k-traf"> {traffic}</label>
<label class="lbl" for="ua-k-host">{scope}</label><select class="in sm ua-hsel" id="ua-k-host"></select>
<button type="button" class="btn xs ghost" data-kall aria-pressed="false">{expand}</button></div>
<div class="tablewrap tall" id="ua-k-tbl">{loading}</div>
<div class="legend foot static"><span class="lg">{lg1}</span><span class="lg">{lg2}</span><span class="lg">{lg3}</span></div></div>"#,
        title = t("ua.tab.katalog"),
        search = te("ua.kat.search"),
        traffic = t("ua.kat.traffic"),
        scope = t("ua.col.scope"),
        expand = t("ua.expand_all"),
        loading = loading(),
        lg1 = t("ua.kat.lg_win"),
        lg2 = t("ua.kat.lg_group"),
        lg3 = t("ua.kat.lg_none"),
    ));
    let q = el.must("#ua-k-q");
    let input = q.clone();
    let run = debounce(200, move || set(|k| k.q = input.val().trim().to_lowercase()));
    q.on("input", move |_| run());
    el.must("#ua-k-traf").on("change", |e| set(|k| k.traffic = e.target_el().is_some_and(|x| x.checked())));
    el.must("#ua-k-host").on("change", |e| set(|k| k.host = ev_val(&e)));
    el.on("click", on_click);
    K_.with_borrow_mut(|k| k.el = Some(el));
}

fn bot_text(b: &Bot) -> String {
    let m = &b.meta;
    format!("{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}", b.fam, fam_label(&b.fam), b.cat, cat_label(&b.cat), b.subtype, sub_label(&b.subtype), m.operator, m.desc, m.url).to_lowercase()
}
fn source(s: &str) -> String {
    match s {
        "tablo" => t("ua.kat.src_table"),
        "ai.robots.txt" | "crawler-user-agents" => tf("ua.kat.src_catalog", &[("v", &s)]),
        s => s.into(),
    }
}
/// Count and description cells of a group.
fn group_cells(desc: &str, n: f64, ips: f64) -> String {
    format!("<td class=\"mut small\" title=\"{0}\">{0}</td><td class=\"num\">{1}</td><td class=\"num\">{2}</td>", esc(desc), fmt(n), fmt(ips))
}
fn bot_rows(s: &St, k: &K, list: &[&Bot], key: &str, cat: &str, deep: bool) -> String {
    let lim = k.more.get(key).copied().unwrap_or(PAGE);
    let mut out = String::new();
    for b in list.iter().take(lim) {
        let (pol, seg) = pol_seg(s, "family", &b.fam, cat, &k.host, &b.policy);
        let fam = fam_label(&b.fam);
        let title = if b.source.is_empty() { fam.clone() } else { format!("{fam}\n{}", tf("ua.kat.source", &[("v", &source(&b.source))])) };
        let num = |v: f64| format!("<td class=\"num{}\">{}</td>", when(v == 0.0, " mut"), fmt(v));
        out += &format!(
            "<tr class=\"ua-kb{}{} pol-{pol}\" {}><td><div class=\"ua-nm\"><b class=\"clip\" title=\"{}\">{}</b>{}{}{}</div></td><td class=\"mut\" title=\"{}\">{}</td>{}{}<td>{seg}</td></tr>",
            when(deep, " deep"),
            when(cat == FAKE_CAT, " ua-fake"),
            row_attrs("family", &b.fam, cat, &fam),
            esc(title),
            esc(&fam),
            if b.verified { format!("<span class=\"botbadge ok\" title=\"{}\">✓</span>", te("ua.kat.verified")) } else { String::new() },
            op_html(&b.meta.operator),
            ext_link(&b.meta.url),
            esc(&b.meta.desc),
            esc(if b.meta.desc.is_empty() { "—" } else { &b.meta.desc }),
            num(b.n),
            num(b.ips)
        );
    }
    if list.len() > lim {
        out += &format!("<tr class=\"ua-kmore\"><td colspan=\"5\"><button type=\"button\" class=\"btn xs ghost\" data-kmore=\"{}\">{}</button></td></tr>", esc(key), cnt("more_bots", list.len() - lim));
    }
    out
}
fn sub_of(b: &Bot) -> &str {
    if b.subtype.is_empty() { AI_OTHER } else { &b.subtype }
}
/// Known names first, then those only the data has.
fn ordered<'a>(known: impl Iterator<Item = &'a str>, more: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut seen = HashSet::new();
    known.chain(more).filter(|x| seen.insert(*x)).collect()
}
fn sums(l: &[&Bot]) -> (f64, f64) {
    l.iter().fold((0.0, 0.0), |a, b| (a.0 + b.n, a.1 + b.ips))
}

pub fn render() {
    let k = K_.with_borrow(K::clone);
    let Some(el) = &k.el else { return };
    let s = st();
    let hosts = el.must("#ua-k-host");
    if !focused(&hosts) {
        hosts.html(&host_options(&k.host, &t("ua.lc.all_hosts")));
    }
    let tbl = el.must("#ua-k-tbl");
    let Some(kat) = &s.kat else {
        return tbl.html(&if s.kat_err.is_empty() { loading() } else { err_box("ua.kat.err", &s.kat_err) });
    };
    let q = k.q.as_str();
    let active = !q.is_empty() || k.traffic;
    let mut by_cat: HashMap<&str, Vec<&Bot>> = HashMap::new();
    for b in &kat.bots {
        by_cat.entry(&b.cat).or_default().push(b);
    }
    let info: HashMap<&str, &Group> = kat.cats.iter().map(|c| (c.name.as_str(), c)).collect();
    let subs: HashMap<&str, &Group> = kat.subtypes.iter().map(|c| (c.name.as_str(), c)).collect();
    let order = ordered(CATS.into_iter().filter(|c| by_cat.contains_key(c) || info.contains_key(c)), kat.cats.iter().map(|c| c.name.as_str()).chain(kat.bots.iter().map(|b| b.cat.as_str())));
    let mut h = String::new();
    let mut shown = 0;
    for cat in order {
        if !s.cat.is_empty() && cat != s.cat {
            continue;
        }
        let all: &[&Bot] = by_cat.get(cat).map_or(&[], |l| l);
        let mut list: Vec<&Bot> = all.iter().copied().filter(|b| (!k.traffic || b.n > 0.0) && (q.is_empty() || bot_text(b).contains(q))).collect();
        list.sort_by(|a, b| b.n.total_cmp(&a.n).then_with(|| collate(&a.fam, &b.fam)));
        let g = info.get(cat);
        let (n, ips) = g.map_or_else(|| sums(all), |g| (g.n, g.ips));
        let (name, desc) = (cat_label(cat), cat_desc(cat));
        // with a filter: categories with a matching bot, or whose own name or description matches
        let own = !q.is_empty() && (!k.traffic || n > 0.0) && format!("{cat}\n{name}\n{desc}").to_lowercase().contains(q);
        if active && list.is_empty() && !own {
            continue;
        }
        shown += list.len();
        let key = format!("c|{cat}");
        let open = (active && !list.is_empty()) || k.open.contains(&key);
        let (pol, seg) = pol_seg(&s, "category", cat, cat, &k.host, g.map_or("default", |g| &g.policy));
        let count = g.map(|g| g.bots).filter(|n| *n != 0.0).unwrap_or(all.len() as f64);
        h += &format!(
            "<tr class=\"ua-kc pol-{pol}{}\" {}><td><div class=\"ua-nm\">{}{}<b class=\"clip\">{}</b><span class=\"mut small ua-cnt\">{}{}</span></div></td>{}<td>{seg}</td></tr>",
            when(cat == FAKE_CAT, " ua-fake"),
            row_attrs("category", cat, cat, &name),
            toggle("ktog", &key, open, all.is_empty()),
            swatch(cat_color(cat)),
            esc(&name),
            if active { format!("{} / ", fmt(list.len())) } else { String::new() },
            cnt("bots", count),
            group_cells(&desc, n, ips)
        );
        if !open || list.is_empty() {
            continue;
        }
        if cat != AI_CAT {
            h += &bot_rows(&s, &k, &list, &key, cat, false);
            continue;
        }
        for sub in ordered(AI_SUBS.into_iter(), list.iter().map(|b| sub_of(b))) {
            let l: Vec<&Bot> = list.iter().copied().filter(|b| sub_of(b) == sub).collect();
            let g = subs.get(sub);
            if l.is_empty() && (active || g.is_none()) {
                continue;
            }
            let key = format!("s|{sub}");
            let open = (active && !l.is_empty()) || k.open.contains(&key);
            let (pol, seg) = pol_seg(&s, "subtype", sub, AI_CAT, &k.host, g.map_or("default", |g| &g.policy));
            let (n, ips) = g.map_or_else(|| sums(&l), |g| (g.n, g.ips));
            h += &format!(
                "<tr class=\"ua-ks pol-{pol}\" {}><td><div class=\"ua-nm\">{}{}<span class=\"mut small ua-cnt\">{}</span></div></td>{}<td>{seg}</td></tr>",
                row_attrs("subtype", sub, AI_CAT, &sub_label(sub)),
                toggle("ktog", &key, open, l.is_empty()),
                sub_badge(sub),
                cnt("bots", l.len()),
                group_cells(&sub_desc(sub), n, ips)
            );
            if open {
                h += &bot_rows(&s, &k, &l, &key, AI_CAT, true);
            }
        }
    }
    let mut line = tf("ua.kat.sum", &[("v", &fmt(kat.bots.len())), ("w", &fmt(kat.bots.iter().filter(|b| b.n > 0.0).count()))]);
    if active {
        line += &format!(" · {}", cnt("matches", shown));
    }
    if let Some((updated, fams, pats)) = &kat.info {
        line += &format!(" · {}", tf("ua.kat.info", &[("f", &cnt("fams", *fams)), ("p", &cnt("pats", *pats))]));
        if updated.on() {
            line += &format!(", {}", tf("ua.kat.updated", &[("ago", &ago(updated))]));
        }
    }
    let sub = el.must("#ua-k-sub");
    sub.txt(&line);
    sub.set("title", &line);
    if h.is_empty() {
        h = tr_empty(5, &t(if active || !s.cat.is_empty() { "ua.kat.no_match" } else { "ua.kat.empty" }));
    }
    let scroll = tbl.scroll_top();
    tbl.html(&format!(
        "<table class=\"tbl ua-kt\">{}<thead><tr>{}{}</tr></thead><tbody>{h}</tbody></table>",
        colgroup(&[0, 30, 72, 64, 336]),
        ths("ua.col.kat|ua.col.desc|#ua.col.req|#IP"),
        policy_head(&k.host)
    ));
    tbl.set_scroll_top(scroll);
}

fn on_click(e: Event) {
    if let Some(b) = e.hit("[data-kall]") {
        let kat = st().kat;
        set(|k| {
            k.all = !k.all;
            k.open.clear();
            if let Some(kat) = kat.filter(|_| k.all) {
                k.open.extend(AI_SUBS.iter().map(|x| format!("s|{x}")));
                k.open.extend(kat.bots.iter().map(|b| format!("c|{}", b.cat)));
                k.open.extend(kat.bots.iter().filter(|b| !b.subtype.is_empty()).map(|b| format!("s|{}", b.subtype)));
            }
        });
        let all = K_.with_borrow(|k| k.all);
        b.txt(&t(if all { "ua.collapse_all" } else { "ua.expand_all" }));
        b.set("aria-pressed", if all { "true" } else { "false" });
        return;
    }
    if let Some(b) = e.hit("[data-ktog]") {
        return set(|k| flip(&mut k.open, b.data("ktog")));
    }
    if let Some(b) = e.hit("[data-kmore]") {
        return set(|k| *k.more.entry(b.data("kmore")).or_insert(PAGE) += PAGE);
    }
    let Some(b) = e.hit("[data-pol]").filter(|b| !b.disabled() && !b.has_cls("on")) else { return };
    let Some(tr) = b.up("tr") else { return };
    let sub = match tr.data("scope").as_str() {
        "category" => String::new(),
        "subtype" => cat_label(AI_CAT),
        _ => cat_label(&tr.data("cat")),
    };
    let (target, pol) = (Target::of(&tr, sub, K_.with_borrow(|k| k.host.clone())), b.data("pol"));
    spawn(async move {
        apply(target, pol).await;
    })
}
