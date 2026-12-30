//! Clusters: the same client on many addresses.
use super::bulk::{bulk_ban, Pick};
use super::controls::add_filter;
use super::grid::{Col, Grid, Spec};
use super::query::fmt_term;
use super::tables_ip::btn;
use super::tables_logic::Key;
use super::tables_views::{c_n, c_pass, none, plain_num, View};
use super::{active, is_true, tn};
use crate::prelude::*;

fn real<'a>(r: &'a Value, k: &str) -> Option<&'a str> {
    Some(r.g(k).s()).filter(|v| !v.is_empty() && *v != "-")
}
fn target(r: &Value) -> String {
    format!("{}{}", r.g("host").s(), r.g("pattern").s())
}
fn act(a: &str, r: &Rc<Value>) {
    match a {
        "all" => {
            let l = r.g("list").arr();
            let what = [target(r), r.g("ua").text(), r.g("fp").text()].into_iter().find(|x| !x.is_empty()).unwrap_or_default();
            bulk_ban(l.iter().map(Pick::of).collect(), &tf("livetab.cl.ban_title", &[("v", &fmt(l.len())), ("what", &what)]))
        }
        "fp" => {
            let o = Rule { warn: t("livetab.cl.fp_warn"), ..Rule::of("fp", r.g("fp").s()) };
            spawn(async { drop(action_dialog(o).await) })
        }
        "log" => {
            add_filter(match (real(r, "fp"), real(r, "ua")) {
                (Some(f), _) => fmt_term("fp", f, false),
                (_, Some(u)) => fmt_term("ua", u, false),
                _ => Some("sus:\"boş UA\"".into()),
            });
            if let Some(h) = real(r, "host") {
                add_filter(fmt_term("host", h, false))
            }
        }
        _ => {}
    }
}
fn detail(r: &Rc<Value>, el: &HtmlElement) {
    let l = r.g("list").arr();
    let key = l.iter().map(|x| x.g("ip").s()).collect::<Vec<_>>().join(" ");
    let fresh = el.first_element_child().is_none();
    // not drawn again while the list is the same or the focus is in it
    if !fresh && (el.data("v") == key || active().is_some_and(|a| el.contains(Some(&a)))) {
        return;
    }
    let top = el.q(".lt-scroll").map_or(0, |b| b.scroll_top());
    el.set_data("v", &key);
    let (w, fp) = (crate::shell::can_write(), real(r, "fp"));
    let ok = l.iter().filter(|x| is_true(x.g("bv"))).count();
    let mut acts = String::new();
    if w {
        acts += &btn("all", "ban_all", " danger");
        if fp.is_some() {
            acts += &btn("fp", "ban_fp", " warn")
        }
    }
    acts += &btn("log", "log", "");
    let ips = r.g("ips").f();
    let mut said = if ips > l.len() as f64 { tf("livetab.cl.part", &[("v", &fmt(l.len())), ("all", &fmt(ips))]) } else { tn("livetab.cl.every", l.len()) };
    if ok > 0 {
        said += &format!(" {}", tn("livetab.cl.verified", ok));
    }
    let items: String = l
        .iter()
        .map(|x| {
            format!(
                "<li><button type=\"button\" class=\"lt-f mono\" data-ip=\"{0}\" title=\"{1}\">{0}</button><span class=\"mut\">{2}</span>{3}</li>",
                ev(x.g("ip")),
                te("livetab.btn.profile"),
                esc(real(x, "asn").unwrap_or("")),
                if is_true(x.g("bv")) { format!("<span class=\"bot ok\">✓ {}</span>", te("livetab.cl.bot")) } else { String::new() }
            )
        })
        .collect();
    el.html(&format!(
        "<div class=\"btnrow lt-dacts\">{acts}</div>
        <div class=\"lt-ua\"><span class=\"mut\">{}</span> <code>{}</code> <code>{}</code></div>
        {}
        <p class=\"hint\">{}</p>
        <ul class=\"lt-ips lt-scroll\">{items}</ul>",
        te("livetab.cl.fp"),
        esc(fp.unwrap_or("—")),
        real(r, "ua").map_or_else(|| te("livetab.ip.no_ua"), esc),
        if w && fp.is_some() { format!("<p class=\"hint\">{}</p>", te("livetab.cl.fp_warn")) } else { String::new() },
        esc(said)
    ));
    if let Some(b) = el.q(".lt-scroll") {
        b.set_scroll_top(top)
    }
    // the newest answer counts for the buttons, so the row of this drawing is bound anew
    let r = r.clone();
    let f = wasm_bindgen::closure::Closure::<dyn FnMut(Event)>::new(move |e: Event| {
        if let Some(b) = e.hit("[data-ip]") {
            open_ip(&b.data("ip"))
        } else if let Some(b) = e.hit("[data-act]") {
            act(&b.data("act"), &r)
        }
    });
    el.set_onclick(Some(f.into_js_value().unchecked_ref()))
}

pub fn clusters() -> View {
    let what = Col::new("what", t("livetab.col.asks"), |r| if target(r).is_empty() { none(&t("livetab.cl.mixed")) } else { format!("<span class=\"mut\">{}</span>{}", ev(r.g("host")), ev(r.g("pattern"))) });
    let ua = Col::new("ua", t("livetab.col.ua"), |r| real(r, "ua").map_or_else(|| te("livetab.ip.no_ua"), esc));
    let todo = Col::new("do", String::new(), |r| if crate::shell::can_write() && !r.g("list").arr().is_empty() { btn("all", "ban_all", " danger") } else { String::new() } + &btn("log", "log", ""));
    let cols = vec![
        Col::words("ips", "ips", |r| format!("<b>{}</b>", fmt(r.g("ips")))).num().cls("lt-l").val(|r| Key::from(r.g("ips"))),
        plain_num("asn_n", "asn_n"),
        plain_num("cc_n", "cc_n"),
        what.cls("clip lt-path mono").val(target).title(target),
        ua.cls("clip").opt().val(|r| Key::from(r.g("ua"))).title(|r| r.g("ua").text()),
        c_n(),
        c_pass(),
        todo.cls("acts"),
    ];
    let mut s = Spec::new(t("livetab.tab.cluster"), cols);
    s.name = Rc::new(|r| [target(r), r.g("ua").text(), r.g("k").text()].into_iter().find(|x| !x.is_empty()).unwrap_or_default());
    s.empty = t("livetab.cl.none");
    s.act = Some(Rc::new(act));
    s.det = Some(Rc::new(detail));
    View::plain(&["cluster"], Grid::new(s))
}
