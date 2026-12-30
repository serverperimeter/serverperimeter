//! What is let through (/api/whitelist): entries made by hand one by one, automatic and system ones only as numbers.
use super::blocked::{part, query};
use super::*;

const FIRST: usize = 100;
/// Order of the sources. Cloudflare (cf) has no line of its own: its networks are in the number `hidden_sys`.
const AUTO: [&str; 6] = ["autobot", "google", "bots", "rdns", "rlexempt", "modeallow"];

struct S {
    /// Null when it could not be read.
    d: Value,
    /// The server refused (403).
    denied: bool,
    shown: usize,
    seq: u64,
}
thread_local! {
    static S_: RefCell<S> = const { RefCell::new(S { d: Value::Null, denied: false, shown: FIRST, seq: 0 }) };
}
pub fn first_page() {
    S_.with_borrow_mut(|s| s.shown = FIRST)
}
pub fn more(n: usize) {
    S_.with_borrow_mut(|s| s.shown += n);
    paint()
}
/// The server searches: it sends at most 400 entries of a source. `fresh` skips its cache of 30 seconds.
/// The list covers every site, so an account limited to some may not read it: nothing is asked.
pub async fn load(fresh: bool) {
    if scoped() {
        return paint();
    }
    let seq = S_.with_borrow_mut(|s| {
        s.seq += 1;
        s.seq
    });
    let r = api(&format!("/api/whitelist{}", qs(&[("m", "60"), ("q", &query()), ("fresh", pick(fresh, "1", ""))]))).await;
    if seq != S_.with_borrow(|s| s.seq) {
        return;
    }
    S_.with_borrow_mut(|s| {
        s.denied = r.as_ref().is_err_and(|e| e.status == 403);
        s.d = r.unwrap_or_default()
    });
    paint()
}

fn row(r: &Value) -> String {
    cat!(
        "<tr><td><span class=\"mono\">",
        ev(r.g("value")),
        "</span><div class=\"mut small\">",
        te(&format!("core.kind.{}", r.g("kind").s())),
        "</div></td><td class=\"small\">",
        ev(r.g("label")),
        "<div class=\"mut\">",
        by_line(r),
        "</div></td><td class=\"mut small\">",
        esc(ago(r.g("created"))),
        "</td><td class=\"mut small\">",
        esc(leftf(r.g("expires"))),
        "</td><td class=\"num\">",
        if r.g("hits").on() { fmt(r.g("hits")) } else { "·".into() },
        "</td><td class=\"num\">",
        rule_buttons(r),
        "</td></tr>"
    )
}
fn entries(man: &Value, q: &str, shown: usize) -> String {
    let rows = man.g("entries").arr();
    if rows.is_empty() {
        return empty(&t(pick(q.is_empty(), "simple.allowed.empty", "simple.allowed.no_match")));
    }
    let more = if rows.len() > shown {
        cat!("<div class=\"more\"><button type=\"button\" class=\"btn sm\" data-more-allow>", tfe("simple.allowed.more", &[("n", &fmt(rows.len() - shown))]), "</button></div>")
    } else {
        when(man.g("match").f() > rows.len() as f64, || {
            cat!("<div class=\"more mut small\">", tfe("simple.allowed.first_n", &[("n", &fmt(rows.len())), ("total", &fmt(man.g("match")))]), "</div>")
        })
    };
    cat!(
        "<table class=\"tbl\"><thead><tr><th>",
        te("simple.blocked.col_what"),
        "</th><th>",
        te("simple.allowed.col_note"),
        "</th><th>",
        te("simple.blocked.col_when"),
        "</th><th>",
        te("simple.allowed.col_left"),
        "</th><th class=\"num\">",
        te("simple.blocked.col_hits"),
        "</th><th></th></tr></thead><tbody>",
        rows.iter().take(shown).map(row).collect::<String>(),
        "</tbody></table>",
        more
    )
}
fn source_line(key: &str, count: &Value, hits: Option<&Value>) -> String {
    cat!(
        "<li><div><b>",
        te(&format!("simple.allowed.src.{key}.label")),
        "</b><div class=\"mut small\">",
        te(&format!("simple.allowed.src.{key}.desc")),
        "</div></div><span class=\"num\"><b>",
        fmt(count),
        "</b>",
        hits.filter(|h| !h.is_null()).map(|h| cat!("<div class=\"mut small\">", tfe("simple.allowed.matches", &[("n", &fmt(h))]), "</div>")).unwrap_or_default(),
        "</span></li>"
    )
}
fn paint() {
    let (Some(bx), Some(sub), Some(jump)) = (part("#s-allow"), part("#s-asub"), part("#s-ajump")) else { return };
    let q = query();
    // (count, matches) of the entries made by hand, and the markup
    let (head, html) = S_.with_borrow(|s| {
        if s.denied || scoped() {
            return (None, empty(&t("simple.allowed.denied")));
        }
        let source = |k: &str| s.d.g("sources").arr().iter().find(|x| x.g("key").s() == k);
        let Some(man) = source("manual") else { return (None, load_failed()) };
        let auto: String = AUTO.iter().filter_map(|k| source(k)).filter(|x| x.g("count").on()).map(|x| source_line(x.g("key").s(), x.g("count"), (!q.is_empty()).then(|| x.g("match")))).collect();
        let html = cat!(
            entries(man, &q, s.shown),
            "<div class=\"ph wrap\"><h3>",
            te("simple.allowed.auto"),
            "</h3><span class=\"sub\">",
            te("simple.allowed.auto_sub"),
            "</span></div><ul class=\"s-list\">",
            source_line("sys", s.d.g("hidden_sys"), None),
            auto,
            "</ul>"
        );
        (Some((fmt(man.g("count")), fmt(man.g("match")))), html)
    });
    jump.hide(head.is_none());
    sub.txt(&head.as_ref().map(|h| tf("simple.allowed.count", &[("n", &h.0)])).unwrap_or_default());
    if let Some(h) = &head {
        jump.txt(&tf("simple.allowed.jump", &[("n", &h.1)]))
    }
    bx.html(&html);
}
