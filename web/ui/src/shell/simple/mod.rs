//! Simple mode: Status, Blocked and allowed, Sites, one site. Plain words; every screen answers one question.
//! The data are those of the advanced screens, only summed up here. Suggestions are never applied by themselves.
use super::kit::*;
use crate::prelude::*;

mod allowed;
mod blocked;
mod decide;
pub(crate) mod preview;
mod recent;
pub(crate) mod site;
mod sites;
mod status;
mod tour;

pub use blocked::Blocked;
pub use site::Site;
pub use sites::Sites;
pub use status::Status;

pub fn share(a: f64, b: f64) -> f64 {
    if b > 0.0 { a / b * 100.0 } else { 0.0 }
}
/// A figure; `k` is markup (it may hold an explained term).
pub fn card(k: &str, v: &str, s: &str, cls: &str) -> String {
    cat!("<div class=\"s-fig ", cls, "\"><div class=\"k\">", k, "</div><div class=\"v\">", v, "</div><div class=\"s\">", s, "</div></div>")
}
/// "www.example.com" and "example.com" are the same site (the site health of the server counts so too).
pub fn bare(h: &str) -> &str {
    h.strip_prefix("www.").unwrap_or(h)
}
/// Traffic of a site in the chosen window. Percentiles cannot be added: the time is that of its busiest name.
pub struct Traffic<'a> {
    pub rows: Vec<&'a Value>,
    pub n: f64,
    pub err5: f64,
    pub p95: Option<f64>,
}
pub fn site_traffic<'a>(st: &'a Value, host: &str) -> Traffic<'a> {
    let mut rows: Vec<&Value> = st.g("hosts").arr().iter().filter(|h| bare(h.g("host").s()) == host).collect();
    rows.sort_by(|a, b| b.g("n").f().total_cmp(&a.g("n").f()));
    let sum = |k: &str| rows.iter().map(|h| h.g(k).f()).sum();
    Traffic { n: sum("n"), err5: sum("err5"), p95: rows.first().and_then(|r| r.g("p95").n()), rows }
}

/// A word with its explanation from the glossary.
pub fn term(k: &str) -> String {
    term_as(k, &t(&format!("glossary.{k}_name")))
}
pub fn term_as(k: &str, label: &str) -> String {
    cat!("<abbr class=\"term\" title=\"", te(&format!("glossary.{k}")), "\">", esc(label), "</abbr>")
}
/// An account limited to some sites may only touch rules of a site.
pub fn may_rule(host: &Value) -> bool {
    super::can_write() && (!scoped() || host.on())
}
pub fn kind_name(kind: &str) -> String {
    match kind {
        "asn" => term("asn"),
        "fp" => term("fingerprint"),
        "url" => term("url_pattern"),
        "net" => term("network"),
        k => te(&format!("core.kind.{k}")),
    }
}
pub fn rule_value(r: &Value) -> String {
    let v = r.g("value").text();
    if r.g("kind").s() == "cc" { cc_name(&v) } else { v }
}

/// What the click handler of every simple screen understands: [data-go], [data-decide], [data-unban].
pub fn common_click(e: &Event) -> bool {
    if let Some(g) = e.hit("[data-go]") {
        go(&g.data("go"), Value::Null)
    } else if let Some(d) = e.hit("[data-decide]") {
        decide::open(d.data("decide"))
    } else if let Some(u) = e.hit("[data-unban]") {
        spawn(preview::remove_rule(id_of(&u.data("unban")), u.data("v")))
    } else {
        return false;
    }
    true
}
/// Who made a rule: people or the panel itself.
fn rule_by(r: &Value) -> &'static str {
    let by = r.g("created_by").s();
    let auto = ["bots", "abuse", "feeds", "honeypot", "auto", "migrate", "eşik-uyarısı"].iter().any(|p| by.starts_with(p));
    pick(auto, "auto", "person")
}
/// "by <who>" under the note of a rule.
fn by_line(r: &Value) -> String {
    tfe(&format!("simple.blocked.by_{}", rule_by(r)), &[("who", &r.g("created_by").text())])
}
/// Buttons at the end of a rule: look (addresses only) and remove.
fn rule_buttons(r: &Value) -> String {
    let v = ev(r.g("value"));
    cat!(
        when(r.g("kind").s() == "ip", || cat!("<button type=\"button\" class=\"btn xs ghost\" data-decide=\"", v, "\">", te("simple.look"), "</button>")),
        when(may_rule(r.g("host")), || cat!("<button type=\"button\" class=\"btn xs ghost\" data-unban=\"", ev(r.g("id")), "\" data-v=\"", v, "\">", te("common.remove"), "</button>"))
    )
}
pub(crate) fn load_failed() -> String {
    failed(&t("simple.site.load_failed"))
}
