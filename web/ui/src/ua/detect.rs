//! Findings: old versions, impossible combinations, fingerprints that do not match, rotation, crowds, tools, languages,
//! new UAs. From a row: write a rule, show its addresses, filter the live log.
use super::common::*;
use super::data::{Finding, DETECT};
use super::detail;
use super::labels::fam_label;
use super::policy::{dialog, Policy};
use crate::prelude::*;
use crate::threat::{colgroup, ip_cell};
use std::collections::HashSet;

#[derive(Default)]
struct D {
    el: Option<HtmlElement>,
    /// Index into `DETECT`.
    cur: Option<usize>,
    /// Rows whose addresses are shown: (kind, row)
    open: HashSet<(usize, usize)>,
}
thread_local! {
    static D_: RefCell<D> = RefCell::default();
}

pub fn init(el: HtmlElement) {
    el.html(&format!(
        "<div class=\"panel\"><div class=\"ph wrap\"><h3>{}</h3><span class=\"sub\" id=\"ua-d-sub\"></span></div>\
<div class=\"ua-dnav\" id=\"ua-dnav\" role=\"tablist\" aria-label=\"{}\"></div><div class=\"ua-dexp\" id=\"ua-dexp\"></div><div class=\"tablewrap tall\" id=\"ua-dtbl\">{}</div></div>",
        t("ua.tab.tespit"),
        te("ua.det.types"),
        loading()
    ));
    el.on("click", on_click);
    D_.with_borrow_mut(|d| d.el = Some(el));
}
/// The rows behind the open ones change with the window.
pub fn close_rows() {
    D_.with_borrow_mut(|d| d.open.clear())
}

fn subject(kind: &str, e: &Finding) -> String {
    let mut tags = String::new();
    if !e.cat.is_empty() {
        tags += &cat_tag(&e.cat);
    }
    for f in std::iter::once(&e.fam).filter(|f| !f.is_empty()).chain(e.fams.iter().take(4)) {
        tags += &format!("<span class=\"tag\">{}</span>", esc(fam_label(f)));
    }
    if e.fams.len() > 4 {
        tags += &format!("<span class=\"mut small\">+{}</span>", e.fams.len() - 4);
    }
    let (pattern, ua) = (e.pattern.as_deref().unwrap_or(""), e.ua.as_deref().unwrap_or(""));
    let no_ua = pattern.is_empty() && ua.is_empty();
    let either = |a: &str, b: &str| esc(if a.is_empty() { b } else { a });
    let id = e.id.as_deref().unwrap_or("");
    let main = if !e.ip.is_empty() && (kind == "rotation_ip" || (no_ua && e.fp.is_empty())) {
        ip_cell(&e.ip)
    } else if !e.fp.is_empty() && (no_ua || kind == "fp_mismatch" || kind == "rotation_fp") {
        mono(&format!("fp {}", e.fp))
    } else if !id.is_empty() {
        format!("<button type=\"button\" class=\"ua-pl\" data-pid=\"{}\" title=\"{}\">{}</button>", esc(id), either(ua, pattern), either(pattern, &to_pattern(ua)))
    } else if !no_ua {
        format!("<span class=\"mono\" title=\"{}\">{}</span>", either(ua, pattern), either(pattern, ua))
    } else {
        DASH.into()
    };
    let url = format!("{}{}", e.host, e.path);
    let url = if url.is_empty() { String::new() } else { format!("<div class=\"mut small clip mono\" title=\"{0}\">{0}</div>", esc(url)) };
    let uas = if e.uas.is_empty() {
        String::new()
    } else {
        format!("<div class=\"mut small clip\" title=\"{}\">{}: {}</div>", esc(e.uas.join("\n")), cnt("uas", e.uas.len()), esc(e.uas[..e.uas.len().min(2)].join(" · ")))
    };
    format!("<div class=\"ua-dsub\">{main}<span class=\"ua-dtags\">{tags}</span></div>{url}{uas}")
}

pub fn render() {
    let Some(el) = D_.with_borrow(|d| d.el.clone()) else { return };
    let (nav, exp, tbl) = (el.must("#ua-dnav"), el.must("#ua-dexp"), el.must("#ua-dtbl"));
    let s = st();
    let Some(det) = &s.det else {
        nav.html("");
        exp.txt("");
        return tbl.html(&if s.det_err.is_empty() { loading() } else { err_box("ua.det.err", &s.det_err) });
    };
    let cur = D_.with_borrow_mut(|d| *d.cur.get_or_insert_with(|| det.iter().position(|l| !l.is_empty()).unwrap_or(0)));
    let open = D_.with_borrow(|d| d.open.clone());
    el.must("#ua-d-sub").txt(&format!("{} · {}", cnt("finds", det.iter().map(Vec::len).sum::<usize>()), tf("ua.last_min", &[("m", &s.det_m)])));
    let label = |k: &str| te(&format!("ua.detect.{k}.l"));
    nav.html(
        &DETECT
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let on = i == cur;
                let n = det[i].len();
                format!("<button type=\"button\" class=\"lv-chip\" role=\"tab\" data-dk=\"{k}\" aria-pressed=\"{on}\" aria-selected=\"{on}\">{} <b class=\"ua-dn{}\">{}</b></button>", label(k), when(n == 0, " z"), fmt(n))
            })
            .collect::<String>(),
    );
    exp.html(&format!("<b>{}</b> · {}", label(DETECT[cur]), te(&format!("ua.detect.{}.d", DETECT[cur]))));
    if det[cur].is_empty() {
        return tbl.html(&empty(&t("ua.det.none")));
    }
    let mut rows = String::new();
    for (i, e) in det[cur].iter().enumerate() {
        let on = open.contains(&(cur, i));
        let can = !e.ip_list.is_empty() || e.id.as_ref().is_some_and(|x| !x.is_empty()) || !e.ip.is_empty();
        rows += &format!(
            "<tr data-di=\"{i}\"><td>{}</td><td class=\"ua-wrap\" title=\"{}\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"acts\"><span class=\"ua-acts\">\
<button type=\"button\" class=\"btn xs warn\" data-da=\"rule\" title=\"{}\">{}</button><button type=\"button\" class=\"btn xs\" data-da=\"ips\"{} aria-expanded=\"{on}\">{}</button>\
<button type=\"button\" class=\"btn xs ghost\" data-da=\"live\" title=\"{}\">{}</button></span></td></tr>",
            subject(DETECT[cur], e),
            esc(&e.reason),
            or_dash(&e.reason),
            fmt(e.n),
            fmt(e.ips),
            te("ua.det.rule_tip"),
            t("ua.det.rule"),
            when(!can, " disabled"),
            t("ua.det.ips"),
            te("ua.det.live_tip"),
            t("ua.det.live")
        );
        if on {
            let list: Vec<String> = e.ip_list.iter().map(|ip| ip_cell(ip)).collect();
            let rest = e.ips - e.ip_list.len() as f64;
            let rest = if rest > 0.0 { format!("<span class=\"mut small\">… +{}</span>", fmt(rest)) } else { String::new() };
            rows += &format!("<tr class=\"ua-dx\"><td colspan=\"5\"><div class=\"ua-ipchips\">{}{rest}</div></td></tr>", list.join(" "));
        }
    }
    tbl.html(&format!(
        "<table class=\"tbl ua-dt\">{}<thead><tr>{}</tr></thead><tbody>{rows}</tbody></table>",
        colgroup(&[0, 32, 70, 56, 226]),
        ths("ua.col.target|ua.col.reason|#ua.col.req|#IP|")
    ));
}

/// Finding → rule: what the server proposes; otherwise the address for a rotating address, the fingerprint for
/// fingerprint findings, and the UA pattern for the rest.
async fn write_rule(kind: &str, e: Finding) {
    let add = |scope: &str, value: String, action: &str, host: &str| Policy {
        op: "add".into(),
        scope: scope.into(),
        value,
        action: action.into(),
        host: host.into(),
        note: tf("ua.det.note", &[("k", &kind)]),
        title: t("ua.det.rule_title"),
        ..Policy::default()
    };
    let s = &e.suggest;
    let pattern = e.pattern.clone().filter(|p| !p.is_empty()).or_else(|| e.ua.as_deref().map(to_pattern));
    let policy = if kind == "html_only" && !e.ip.is_empty() {
        action_dialog(Rule { action: "challenge".into(), push_cf: Some(false), note: t("ua.det.note_html"), ..Rule::ip(&e.ip) }).await;
        return;
    } else if s.g("scope").on() && !s.g("value").is_null() {
        add(s.g("scope").s(), s.g("value").text(), if s.g("action").s() == "deny" { "deny" } else { "challenge" }, s.g("host").s())
    } else if kind == "rotation_ip" && !e.ip.is_empty() {
        action_dialog(Rule { note: t("ua.det.note_rot_ip"), ..Rule::ip(&e.ip) }).await;
        return;
    } else if (kind == "fp_mismatch" || kind == "rotation_fp") && !e.fp.is_empty() {
        action_dialog(Rule { note: t(if kind == "fp_mismatch" { "ua.det.note_fp" } else { "ua.det.note_rot_fp" }), ..Rule::of("fp", &e.fp) }).await;
        return;
    } else if let Some(p) = pattern {
        add("pattern", p, "challenge", if kind == "crowd" { &e.host } else { "" })
    } else if !e.fam.is_empty() {
        add("family", e.fam.clone(), "challenge", "")
    } else if !e.ip.is_empty() {
        action_dialog(Rule::ip(&e.ip)).await;
        return;
    } else if !e.fp.is_empty() {
        action_dialog(Rule::of("fp", &e.fp)).await;
        return;
    } else {
        return;
    };
    dialog(policy).await;
}
fn live_query(kind: &str, e: &Finding) -> String {
    let (ip, fp) = (format!("ip:{}", e.ip), format!("fp:{}", e.fp));
    if (kind == "rotation_ip" || kind == "html_only") && !e.ip.is_empty() {
        ip
    } else if (kind == "fp_mismatch" || kind == "rotation_fp") && !e.fp.is_empty() {
        fp
    } else if e.ua.is_some() || e.pattern.is_some() {
        ua_query(&e.pattern.clone().filter(|p| !p.is_empty()).unwrap_or_else(|| to_pattern(e.ua.as_deref().unwrap_or(""))))
    } else if !e.ip.is_empty() {
        ip
    } else if !e.fp.is_empty() {
        fp
    } else if e.fam.contains(char::is_whitespace) {
        format!("ua:\"{}\"", e.fam.replace('"', ""))
    } else if !e.fam.is_empty() {
        format!("ua:{}", e.fam)
    } else {
        String::new()
    }
}

fn on_click(e: Event) {
    if let Some(b) = e.hit("[data-dk]") {
        let k = b.data("dk");
        D_.with_borrow_mut(|d| d.cur = DETECT.iter().position(|x| *x == k));
        return render();
    }
    if let Some(b) = e.hit("[data-pid]") {
        return detail::open(&b.data("pid"));
    }
    let Some(b) = e.hit("[data-da]").filter(|b| !b.disabled()) else { return };
    let Some(i) = b.up("tr").and_then(|tr| tr.data("di").parse::<usize>().ok()) else { return };
    let Some(k) = D_.with_borrow(|d| d.cur) else { return };
    let Some(f) = st().det.and_then(|d| d.get(k)?.get(i).cloned()) else { return };
    match b.data("da").as_str() {
        "rule" => spawn(write_rule(DETECT[k], f)),
        "live" => {
            let q = live_query(DETECT[k], &f);
            if !q.is_empty() {
                go("canli", json!({ "q": q }))
            }
        }
        _ if !f.ip_list.is_empty() => {
            D_.with_borrow_mut(|d| {
                if !d.open.remove(&(k, i)) {
                    d.open.insert((k, i));
                }
            });
            render()
        }
        _ => match f.id.filter(|x| !x.is_empty()) {
            Some(id) => detail::open(&id),
            None if !f.ip.is_empty() => open_ip(&f.ip),
            None => {}
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn each_kind_of_finding_has_its_query() {
        let f = Finding { ip: "1.2.3.4".into(), fp: "ab".into(), ua: Some("Foo/1".into()), ..Finding::default() };
        assert_eq!(live_query("rotation_ip", &f), "ip:1.2.3.4");
        assert_eq!(live_query("rotation_fp", &f), "fp:ab");
        assert_eq!(live_query("tools", &f), "ua:\"Foo/*\"");
        assert_eq!(live_query("tools", &Finding { fam: "Mobile \"X\"".into(), ..Finding::default() }), "ua:\"Mobile X\"");
        assert_eq!(live_query("tools", &Finding::default()), "");
    }
}
