//! Drawer with everything about one pattern: sample UAs, addresses, hosts, paths, versions, fingerprints,
//! Accept-Language. The IP drawer opens above it.
use super::common::*;
use super::data::*;
use super::labels::*;
use super::policy::{apply, Target};
use crate::prelude::*;
use crate::threat::{asn_cell, colgroup, ip_cell, pairs, score_html};

#[derive(Default)]
struct D {
    el: Option<HtmlElement>,
    host: String,
    last: Option<Rc<Value>>,
}
thread_local! {
    static D_: RefCell<D> = RefCell::default();
    static SEQ: Cell<u32> = const { Cell::new(0) };
}
fn el() -> Option<HtmlElement> {
    D_.with_borrow(|d| d.el.clone())
}
fn last() -> Option<Rc<Value>> {
    D_.with_borrow(|d| d.last.clone())
}

pub fn init(el: HtmlElement) {
    el.on("click", on_click);
    el.on("change", |e| {
        if e.target_el().is_some_and(|x| x.id() == "ua-dt-host") {
            D_.with_borrow_mut(|d| d.host = ev_val(&e));
            repaint()
        }
    });
    // Escape closes the IP drawer or a dialog above first, then this one
    Listener::new(&document(), "keydown", true, |e| {
        if e.key() != "Escape" || st().det_id.is_empty() || find("#modal").is_some_and(|m| !m.has_attribute("hidden")) || find("#drawer").is_some_and(|d| d.has_cls("open")) {
            return;
        }
        e.stop_propagation();
        close()
    });
    D_.with_borrow_mut(|d| d.el = Some(el));
}

pub fn open(id: &str) {
    let Some(el) = el().filter(|_| !id.is_empty()) else { return };
    up(|s| s.det_id = id.into());
    D_.with_borrow_mut(|d| {
        d.host = st().host;
        d.last = None;
    });
    el.hide(false);
    let b = el.clone();
    raf(move |_| b.cls("open", true));
    el.html(&(head(None) + &body(&loading())));
    let o = web_sys::FocusOptions::new();
    o.set_prevent_scroll(true);
    let _ = el.focus_with_options(&o);
    spawn(load());
}
pub fn close() {
    let Some(el) = el() else { return };
    up(|s| s.det_id.clear());
    el.cls("open", false);
    after(180, move || {
        if st().det_id.is_empty() {
            el.hide(true);
            el.html("");
            D_.with_borrow_mut(|d| d.last = None);
        }
    });
}
pub async fn load() {
    let id = st().det_id;
    let Some(el) = el().filter(|_| !id.is_empty()) else { return };
    let my = SEQ.get() + 1;
    SEQ.set(my);
    let r = api(&format!("/api/ua/pattern/{}?m={}", encode(&id), state().m)).await;
    let s = st();
    if my != SEQ.get() || s.det_id != id {
        return;
    }
    match r {
        Ok(d) => {
            D_.with_borrow_mut(|x| x.last = Some(Rc::new(d)));
            repaint()
        }
        Err(e) => {
            let gone = if e.status == 404 { format!(" {}", t("ua.dt.gone")) } else { String::new() };
            let known = s.d.as_ref().and_then(|d| d.pat(&id)).map(|p| (p.cat.as_str(), p.fam.as_str()));
            el.html(&(head(known) + &body(&format!("<div class=\"empty err\">{}{gone}</div>", tf("ua.dt.err", &[("err", &esc(&e.message))])))));
        }
    }
}
/// Draws the open pattern again, from what was read last.
pub fn repaint() {
    if let (Some(el), Some(d)) = (el(), last()) {
        if !st().det_id.is_empty() {
            render(&el, &d)
        }
    }
}

fn body(html: &str) -> String {
    format!("<div class=\"dr-body\">{html}</div>")
}
/// `p`: category and family.
fn head(p: Option<(&str, &str)>) -> String {
    let title = p.map_or_else(|| format!("<b>{}</b>", t("ua.dt.title")), |(cat, fam)| format!("{} <b>{}</b>", cat_tag(cat), esc(fam_label(fam))));
    format!(
        "<div class=\"dr-head\"><div class=\"dr-title\">{title}<span class=\"mut small\">{}</span></div><button type=\"button\" class=\"btn ghost x\" data-uaclose aria-label=\"{}\">✕</button></div>",
        tf("ua.dt.sub", &[("m", &state().m)]),
        te("common.close")
    )
}
fn sec(title: &str, sub: &str, body: &str) -> String {
    let sub = if sub.is_empty() { String::new() } else { format!(" <span class=\"mut\">{sub}</span>") };
    format!("<div class=\"dr-sec\"><h5>{title}{sub}</h5>{body}</div>")
}
fn note(key: &str) -> String {
    format!("<div class=\"mut small\">{}</div>", t(key))
}
fn ban_btn(attrs: &str) -> String {
    format!("<button type=\"button\" class=\"btn xs danger\" data-do=\"ban\" {attrs}>{}</button>", t("ua.dt.ban"))
}

fn ip_table(ips: &[Value]) -> String {
    if ips.is_empty() {
        return empty(&t("ua.dt.no_ip"));
    }
    let rows: String = ips
        .iter()
        .map(|r| {
            let (ip, cc) = (r.g("ip").s(), r.g("cc").s());
            let bot = bot_badge(r.g("bot"));
            format!(
                "<tr><td>{}</td><td title=\"{}\">{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num {}\">{}</td><td>{}</td><td class=\"acts\">{}</td></tr>",
                ip_cell(ip),
                esc(cc_name(cc)),
                esc(if cc.is_empty() { "—" } else { cc }),
                asn_cell(r.g("asn").s(), r.g("asn_name").s()),
                fmt(r.g("n")),
                if r.g("blocked").f() != 0.0 { "c-deny" } else { "mut" },
                fmt(r.g("blocked")),
                if bot.is_empty() { DASH } else { &bot },
                if ip.is_empty() { String::new() } else { ban_btn(&format!("data-ip=\"{}\" data-scope=\"ip\"", esc(ip))) }
            )
        })
        .collect();
    format!(
        "<div class=\"tablewrap ua-dtw\"><table class=\"tbl compact\">{}<thead><tr>{}</tr></thead><tbody>{rows}</tbody></table></div>",
        colgroup(&[0, 56, 32, 64, 86, 96, 64]),
        ths("IP|ua.col.country|ASN|#ua.col.req|#ua.col.blocked|Bot|")
    )
}
fn version_bars(fam: &str, vs: &[Version]) -> String {
    if vs.is_empty() {
        return note("ua.dt.no_ver");
    }
    let mut l: Vec<&Version> = vs.iter().collect();
    l.sort_by(|a, b| b.n.total_cmp(&a.n));
    let max = l[0].n.max(1.0);
    let name = esc(fam_label(fam));
    let rows: String = l
        .iter()
        .take(12)
        .map(|v| {
            format!(
                "<div class=\"tx-bar\"><span class=\"clip\">{name} {}{}</span><span class=\"track\"><i style=\"width:{:.1}%;{}\"></i></span><span class=\"num\">{}</span></div>",
                esc(&v.v),
                if v.old { format!(" <span class=\"tag deny\">{}</span>", t("ua.lc.old")) } else { String::new() },
                (100.0 * v.n / max).max(1.0),
                when(v.old, "background:var(--deny)"),
                fmt(v.n)
            )
        })
        .collect();
    format!("<div class=\"tx-bars\">{rows}</div>")
}
fn fp_table(fps: &[Value]) -> String {
    if fps.is_empty() {
        return note("ua.dt.no_fp");
    }
    let rows: String = fps
        .iter()
        .take(40)
        .map(|f| {
            let fp = if f.is_object() { f.g("fp").text() } else { f.text() };
            let fams: Vec<String> = f.g("fams").arr().iter().map(|x| fam_label(&x.text())).collect();
            let all = fams.join(", ");
            format!(
                "<tr><td class=\"mono\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"clip\" title=\"{}\">{}{}</td><td class=\"acts\">{}</td></tr>",
                esc(if fp.is_empty() { "—" } else { &fp }),
                fmt(f.g("n")),
                fmt(f.g("ips")),
                esc(&all),
                if fams.len() > 1 { format!("<span class=\"tag deny\">{}</span> ", cnt("fams", fams.len())) } else { String::new() },
                esc(if all.is_empty() { "—" } else { &all }),
                if fp.is_empty() || fp == "-" { String::new() } else { ban_btn(&format!("data-kind=\"fp\" data-value=\"{}\"", esc(&fp))) }
            )
        })
        .collect();
    format!("<table class=\"tbl compact\">{}<thead><tr>{}</tr></thead><tbody>{rows}</tbody></table>", colgroup(&[96, 70, 56, 0, 74]), ths("ua.col.fp|#ua.col.req|#IP|ua.col.fams|"))
}

fn render(el: &HtmlElement, d: &Value) {
    let keep = el.scroll_top();
    let s = st();
    let host = D_.with_borrow(|x| x.host.clone());
    let known = s.d.as_ref().and_then(|u| u.pat(&s.det_id));
    let text = |k: &str, own: Option<&str>, miss: &str| if d.g(k).is_null() { own.unwrap_or(miss).to_string() } else { d.g(k).text() };
    let num = |k: &str, own: Option<f64>| if d.g(k).is_null() { own.unwrap_or(0.0) } else { d.g(k).f() };
    let pattern = text("pattern", known.map(|k| &*k.pattern), "");
    let fam = text("fam", known.map(|k| &*k.fam), "?");
    let cat = text("cat", known.map(|k| &*k.cat), UNKNOWN);
    let (n, blocked, score) = (num("n", known.map(|k| k.n)), num("blocked", known.map(|k| k.blocked)), num("score", known.map(|k| k.score)));
    let ips = d.g("ips").arr();
    let ips_n = if d.g("ips_n").is_null() { d.g("ips").as_f64().or(known.map(|k| k.ips)).unwrap_or(0.0) } else { d.g("ips_n").f() };
    let sigs = if d.g("signals").is_null() { known.map(|k| k.signals.clone()).unwrap_or_default() } else { signals(d.g("signals")) };
    let info = meta(d.g("meta")).or_else(|| known.and_then(|k| k.meta.clone()));
    let samples: Vec<String> = if d.g("samples").is_null() { known.map(|k| k.samples.clone()).unwrap_or_default() } else { d.g("samples").arr().iter().map(Jx::text).collect() };
    let own = if d.g("policy").is_null() { known.map_or("default".into(), |k| k.policy.clone()) } else { pol_of(d.g("policy")) };
    let vs = versions(d.g("versions"), &fam);
    let al = d.g("al");
    let langs = pairs(if al.is_object() { al.g("top") } else { al }, "al");
    let missing = al.g("missing_pct").n();
    let fps = d.g("fps").arr();
    let count = |n: usize| if n > 0 { fmt(n) } else { String::new() };

    let mut h = format!("<code class=\"ua-pat\">{}</code>", esc(if pattern.is_empty() { t("ua.lc.empty_ua") } else { pattern.clone() }));
    if let Some(m) = &info {
        let desc = if m.desc.is_empty() { String::new() } else { format!("<span class=\"ua-desc\">{}</span>", esc(&m.desc)) };
        h += &format!("<div class=\"ua-dmeta\">{}{desc}</div>", meta_html(Some(m)));
    }
    const DOT: &str = "<span class=\"dot-sep\"></span>";
    h += &format!(
        "<div class=\"dr-meta\"><span>{}</span>{DOT}<span>{}</span>{DOT}<span>{} {}</span>{DOT}<span class=\"ua-sc\">{} {}</span></div><div class=\"ua-dsig\">{}</div>",
        tf("ua.dt.req", &[("n", &n), ("v", &fmt(n))]),
        tf("ua.dt.ip", &[("n", &ips_n), ("v", &fmt(ips_n))]),
        t("ua.lc.blocked"),
        blocked_html(blocked, n),
        t("ua.lc.score"),
        score_html(&json!(score)),
        sig_html(&sigs, 8)
    );
    h += &format!(
        "<div class=\"ua-dpol\" {}><span class=\"lbl\">{}</span>{}<select class=\"in sm\" id=\"ua-dt-host\" aria-label=\"{}\">{}</select></div>",
        row_attrs("pattern", &pattern, &cat, &pattern),
        t("ua.col.policy"),
        pol_seg(&s, "pattern", &pattern, &cat, &host, &own).1,
        te("ua.dt.host_aria"),
        host_options(&host, &t("ua.all_hosts"))
    );
    h += &format!(
        "<div class=\"dr-actions\"><button type=\"button\" class=\"btn\" data-live=\"{}\">{}</button><button type=\"button\" class=\"btn\" data-copy=\"{}\">{}</button></div>",
        esc(ua_query(&pattern)),
        t("ua.dt.live"),
        esc(&pattern),
        t("ua.dt.copy")
    );
    if !samples.is_empty() {
        let l: String = samples.iter().take(8).map(|u| format!("<li class=\"mono\" title=\"{0}\">{0}</li>", esc(u))).collect();
        h += &sec(&t("ua.dt.samples"), &fmt(samples.len()), &format!("<ul class=\"ua-samples\">{l}</ul>"));
    }
    let of = if ips_n > ips.len() as f64 { format!(" / {}", fmt(ips_n)) } else { String::new() };
    h += &sec(&t("ua.dt.ips"), &format!("{}{of} · {}", fmt(ips.len()), t("ua.dt.ips_sub")), &ip_table(ips));
    h += &format!(
        "<div class=\"dr-cols\">{}{}</div>",
        sec(&t("ua.dt.hosts"), "", &bars(&pairs(d.g("hosts"), "host"), 10)),
        sec(&t("ua.dt.paths"), "", &bars_as(&pairs(d.g("paths"), "path"), 10, &mono))
    );
    let warn = if missing.is_some_and(|m| m >= 50.0) { format!("<div class=\"warnline\">{}</div>", t("ua.dt.al_warn")) } else { String::new() };
    let langs = bars_as(&langs, 10, &|x| if x.is_empty() || x == "-" { format!("<span class=\"mut\">{}</span>", t("ua.lc.none")) } else { mono(x) });
    h += &format!(
        "<div class=\"dr-cols\">{}{}</div>",
        sec(&t("ua.dt.versions"), &count(vs.len()), &version_bars(&fam, &vs)),
        sec("Accept-Language", &missing.map(|m| tf("ua.dt.al_missing", &[("p", &esc(pct(m)))])).unwrap_or_default(), &(warn + &langs))
    );
    h += &sec(&t("ua.dt.fps"), &count(fps.len()), &fp_table(fps));
    el.html(&(head(Some((&cat, &fam))) + &body(&h)));
    el.set_scroll_top(keep);
}

fn on_click(e: Event) {
    if e.hit("[data-uaclose]").is_some() {
        return close();
    }
    if let Some(b) = e.hit("[data-live]") {
        close();
        return go("canli", json!({ "q": b.data("live") }));
    }
    if let Some(b) = e.hit("[data-copy]") {
        return spawn(async move {
            b.txt(&t(if copy(&b.data("copy")).await { "ua.dt.copied" } else { "ua.dt.copy_err" }));
            sleep(1500).await;
            if b.is_connected() {
                b.txt(&t("ua.dt.copy"))
            }
        });
    }
    if let Some(b) = e.hit("[data-pol]").filter(|b| !b.disabled() && !b.has_cls("on")) {
        if let Some(row) = b.up("[data-scope]") {
            let host = D_.with_borrow(|d| d.host.clone());
            let target = Target::of(&row, cat_label(&row.data("cat")), host);
            let pol = b.data("pol");
            spawn(async move {
                apply(target, pol).await;
            })
        }
    }
}
