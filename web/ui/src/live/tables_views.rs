//! Plain tables of the "Detail" panel: sites, pages, who, countries and networks, rules.
use super::feed;
use super::grid::{Col, Grid, Spec};
use super::tables_logic::{change, host_flag, mean_ms, share, stopped, Key, SILENT_N, SLOW_MS, SLOW_N, SLOW_X};
use super::tn;
use crate::prelude::*;

/// The server gives at most this many rows.
pub const MOST: usize = 100;

/// One view: tables it needs, its element, how it is drawn from the answers.
pub struct View {
    pub by: &'static [&'static str],
    pub el: HtmlElement,
    /// For the views whose order can be chosen from outside.
    pub grid: Option<Grid>,
    pub paint: Box<dyn Fn()>,
}
impl View {
    pub fn plain(by: &'static [&'static str], g: Grid) -> View {
        let x = g.clone();
        View { by, el: g.el().clone(), grid: Some(g), paint: Box::new(move || x.set(feed::rows(by[0]))) }
    }
}

pub fn none(why: &str) -> String {
    format!("<span class=\"mut\" title=\"{}\">—</span>", esc(why))
}
fn count(v: f64, cls: &str) -> String {
    if v != 0.0 { format!("<span class=\"{cls}\">{}</span>", fmt(v)) } else { "<span class=\"mut\">0</span>".into() }
}
/// A column that counts something: `key` names it, `field` is where it is.
pub fn counts(id: &'static str, key: &str, cls: &'static str) -> Col {
    Col::words(id, key, move |r| count(r.g(id).f(), cls)).num().val(move |r| Key::from(r.g(id)))
}
pub fn plain_num(id: &'static str, key: &str) -> Col {
    Col::words(id, key, move |r| fmt(r.g(id))).num().val(move |r| Key::from(r.g(id)))
}
fn word(k: &str) -> String {
    t(&format!("livetab.col.{k}"))
}
/// A text column, cut to its width, with the whole text as its title.
fn text(id: &'static str, get: impl Fn(&Value) -> String + 'static) -> Col {
    let get = Rc::new(get);
    let (a, b) = (get.clone(), get.clone());
    let show = move |r: &Value| {
        let v = get(r);
        if v.is_empty() { "—".into() } else { esc(v) }
    };
    Col::new(id, word(id), show).cls("clip").val(move |r| a(r)).title(move |r| b(r))
}

// ---------- shared columns ----------
pub fn c_n() -> Col {
    plain_num("n", "n")
}
pub fn c_pass() -> Col {
    counts("pass", "pass", "")
}
fn c_held() -> Col {
    counts("held", "held", "c-chal").opt()
}
fn c_stop() -> Col {
    Col::words("stop", "stop", |r| {
        let n = stopped(r);
        if n == 0.0 {
            return count(0.0, "");
        }
        format!("<span class=\"c-deny\" title=\"{}\">{}</span>", esc(tf("livetab.stop_parts", &[("bl", &fmt(r.g("bl").f())), ("rl", &fmt(r.g("rl").f()))])), fmt(n))
    })
    .num()
    .val(|r| Some(stopped(r)))
}
pub fn c_s4() -> Col {
    counts("s4", "s4", "c-warn").opt()
}
fn c_s5() -> Col {
    counts("s5", "s5", "c-e5")
}
pub fn c_bytes() -> Col {
    Col::words("bytes", "bytes", |r| bytesf(r.g("bytes"))).num().opt().val(|r| Key::from(r.g("bytes")))
}
fn c_share() -> Col {
    Col::words("share", "share", |r| match share(stopped(r), r.g("n").f()) {
        None => none(&t("livetab.no_req")),
        Some(v) => format!("<span class=\"lt-meter\" aria-hidden=\"true\"><i style=\"width:{v:.1}%\"></i></span>{}", pct(v)),
    })
    .num()
    .val(|r| share(stopped(r), r.g("n").f()))
}

// ---------- sites ----------
fn flag_html(r: &Value) -> String {
    let f = host_flag(r);
    let tip = match f {
        "" => return String::new(),
        "slow" => tf(
            "livetab.host.slow_tip",
            &[("now", &msf(r.g("ms"))), ("prev", &msf(r.g("prev_ms"))), ("x", &fmt1(SLOW_X)), ("ms", &msf(SLOW_MS)), ("min", &fmt(SLOW_N))],
        ),
        _ => tf("livetab.host.silent_tip", &[("prev", &fmt(r.g("prev_n"))), ("min", &fmt(SILENT_N))]),
    };
    format!(" <span class=\"tag chal\" title=\"{}\">{}</span>", esc(tip), te(&format!("livetab.host.{f}")))
}
pub fn hosts() -> View {
    let name = Col { label: word("host"), ..text("k", |r| r.g("k").text()) }.pick(|r| Some(vec![("host", r.g("k").text())])).after(flag_html);
    let ms = Col::words("ms", "ms", |r| mean_ms(r).map_or_else(|| none(&t("livetab.no_pass")), msf)).num().val(mean_ms);
    let chg = Col::words("chg", "change", |r| {
        let Some(v) = change(r) else { return none(&t("livetab.host.no_prev")) };
        let v = if v.is_infinite() { te("livetab.host.new") } else { format!("{}{}", if v > 0.0 { "+" } else { "" }, pct(v)) };
        format!("<span title=\"{}\">{v}</span>", esc(tf("livetab.host.prev", &[("v", &fmt(r.g("prev_n")))])))
    })
    .num()
    .val(change);
    let mut s = Spec::new(t("livetab.tab.host"), vec![name, c_n(), c_pass(), c_held(), c_stop(), c_s4(), c_s5(), ms, chg]);
    s.cls = Rc::new(|r| if host_flag(r).is_empty() { "" } else { "lt-warn" }.into());
    View::plain(&["host"], Grid::new(s))
}

// ---------- pages ----------
fn has(r: &Value, k: &str) -> Option<String> {
    Some(r.g(k).text()).filter(|x| !x.is_empty())
}
fn host_col() -> Col {
    text("host", |r| r.g("host").text()).pick(|r| Some(vec![("host", has(r, "host")?)]))
}
fn path_col() -> Col {
    text("path", |r| r.g("path").text()).cls("clip lt-path mono").pick(|r| {
        let p = has(r, "path")?;
        Some(has(r, "host").map(|h| ("host", h)).into_iter().chain([("path", p)]).collect())
    })
}
pub fn st_cls(st: i64) -> &'static str {
    match st {
        500.. => "c-e5",
        403 => "c-deny",
        400.. => "c-warn",
        _ => "",
    }
}
/// page: slowest and busiest · nf: not found · google: what Google asked for
pub fn pages(k: &str) -> View {
    let time = |id: &'static str, key: &str, f: &'static str| Col::words(id, key, move |r| msf(r.g(f))).num().val(move |r| Key::from(r.g(f)));
    let (by, cols): (&'static [&'static str], _) = match k {
        "nf" => {
            let from = Col { tip: t("livetab.tip.ref"), ..text("ref", |r| r.g("ref").text()) }.cls("clip lt-path");
            let from = Col { html: Rc::new(|r| has(r, "ref").map_or_else(|| none(&t("livetab.page.no_ref")), esc)), ..from };
            (&["nf"], vec![path_col(), host_col(), c_n(), from])
        }
        "google" => {
            let last = Col::words("last", "last", |r| hms(r.g("last"))).num().val(|r| Key::from(r.g("last")));
            let st = Col::words("st", "st", |r| format!("<span class=\"{}\">{}</span>", st_cls(r.g("st").i()), ev(r.g("st"))))
                .num()
                .val(|r| Key::from(r.g("st")))
                .pick(|r| (r.g("st").f() >= 100.0).then(|| vec![("bot", "verified".into()), ("st", r.g("st").text())]));
            (&["google"], vec![last, path_col(), host_col(), st, c_n()])
        }
        _ => (&["page"], vec![path_col(), host_col(), c_n(), c_s5(), time("ms", "ms", "ms"), time("max", "max", "max_ms")]),
    };
    let mut s = Spec::new(t(&format!("livetab.page.{}", by[0])), cols);
    let google = by[0] == "google";
    s.key = Rc::new(move |r| format!("{}\n{}\n{}", r.g("host").text(), r.g("path").text(), if google { r.g("st").text() } else { String::new() }));
    s.name = s.key.clone();
    View::plain(by, Grid::new(s))
}

// ---------- who ----------
const WHO: [&str; 5] = ["human", "verified", "unknown", "suspicious", "fake"];
pub fn who() -> View {
    let el = create("div", "");
    el.html(&format!("<div class=\"lt-who\"></div><h5 class=\"lt-h\">{}</h5>", te("livetab.who.bots")));
    let bx = el.must(".lt-who");
    let name = |k: &str| t(&format!("livetab.who.{k}"));
    let total = Rc::new(Cell::new(0.0));
    let sum = total.clone();
    let kind = Col::new("k", word("who"), move |r| format!("<span class=\"sw lt-w-{}\"></span>{}", ev(r.g("k")), esc(name(r.g("k").s())))).pick(|r| {
        // only those that the query language can say exactly
        Some(vec![match r.g("k").s() {
            k @ ("verified" | "fake") => ("bot", k.into()),
            "suspicious" => ("sus", "1".into()),
            _ => return None,
        }])
    });
    let why = Col::new("why", word("means"), |r| te(&format!("livetab.who.{}_tip", r.g("k").s()))).cls("lt-why");
    let part = Col::words("part", "part", move |r| pct(share(r.g("n").f(), sum.get()))).num().val(|r| Key::from(r.g("n")));
    let people = Grid::new(Spec::new(t("livetab.tab.who"), vec![kind, why, c_n(), part, c_pass(), c_held(), c_stop()]));
    let bot = Col { label: word("bot"), ..text("k", |r| r.g("k").text()) }.pick(|r| Some(vec![("bot", r.g("k").text())]));
    let mut s = Spec::new(t("livetab.who.bots"), vec![bot, c_n(), counts("ok", "ok", "c-ok"), counts("fake", "fake", "c-deny"), counts("unknown", "unknown", ""), c_pass(), c_stop(), c_s4(), c_s5(), c_bytes()]);
    s.empty = t("livetab.who.no_bots");
    let bots = Grid::new(s);
    let _ = bx.after_with_node_1(people.el());
    el.add(bots.el());
    let paint = move || {
        if let Some(d) = feed::data("who") {
            let rows: Vec<Rc<Value>> = WHO.iter().filter_map(|k| d.rows.iter().find(|r| r.g("k").s() == *k).cloned()).collect();
            let all: f64 = rows.iter().map(|r| r.g("n").f()).sum();
            total.set(all);
            let said = |r: &Value| (name(r.g("k").s()), share(r.g("n").f(), all).unwrap_or(0.0));
            if all == 0.0 {
                bx.html("");
                people.set(vec![])
            } else {
                let label = rows.iter().map(|r| said(r)).map(|(k, v)| format!("{k} {}", pct(v))).collect::<Vec<_>>().join(", ");
                let bars: String = rows
                    .iter()
                    .filter(|r| r.g("n").on())
                    .map(|r| {
                        let (k, v) = said(r);
                        format!("<i class=\"lt-w-{}\" style=\"width:{v:.2}%\" title=\"{}\"></i>", ev(r.g("k")), esc(format!("{k}: {}", pct(v))))
                    })
                    .collect();
                bx.html(&format!("<div class=\"lt-bar100\" role=\"img\" aria-label=\"{}\">{bars}</div>", esc(label)));
                people.set(rows)
            }
        }
        if let Some(d) = feed::data("bot") {
            bots.set(d.rows.clone())
        }
    };
    View { by: &["who", "bot"], el, grid: None, paint: Box::new(paint) }
}

// ---------- countries and networks ----------
pub fn nets(k: &str) -> View {
    let (by, field): (&'static [&'static str], &'static str) = if k == "asn" { (&["asn"], "asn") } else { (&["cc"], "cc") };
    let name = move |r: &Value| if field == "cc" { cc_name(r.g("k").s()) } else { r.g("name").text() };
    let first = Col::new("k", word(field), move |r| format!("<span class=\"mono\">{}</span> <span class=\"mut\">{}</span>", ev(r.g("k")), esc(name(r))))
        .cls("clip")
        .val(name)
        .title(move |r| format!("{} {}", r.g("k").text(), name(r)))
        .pick(move |r| Some(vec![(field, has(r, "k").filter(|k| k != "-" && k != "--")?)]));
    View::plain(by, Grid::new(Spec::new(t(&format!("livetab.net.{field}")), vec![first, c_n(), c_pass(), c_held(), c_stop(), c_share(), c_s4(), c_s5(), c_bytes()])))
}

// ---------- rules ----------
fn doing(r: &Value) -> String {
    match r.g("action").s() {
        "allow" => t("livetab.rule.allow"),
        a => action_label(a).unwrap_or_else(|| a.into()),
    }
}
fn kind_of(r: &Value) -> String {
    let k = r.g("kind").s();
    kind_label(k).unwrap_or_else(|| k.into())
}
pub fn rules() -> View {
    let el = create("div", "");
    let value = Col { label: word("rule"), ..text("value", |r| r.g("value").text()) }.cls("clip lt-path mono").pick(|r| {
        let f = match r.g("kind").s() {
            "ip" | "net" => "ip",
            "asn" => "asn",
            "cc" => "cc",
            "fp" => "fp",
            _ => return None,
        };
        Some(vec![(f, r.g("value").text())])
    });
    let host = text("host", |r| has(r, "host").unwrap_or_else(|| t("livetab.rule.all_hosts"))).opt();
    let last = Col::words("last", "last", |r| if r.g("last").on() { dtm(r.g("last")) } else { none(&t("livetab.rule.no_last")) }).num().val(|r| r.g("last").n().filter(|x| *x != 0.0));
    let note = Col { html: Rc::new(|r| ev(r.g("note"))), ..text("note", |r| r.g("note").text()) }.opt();
    let mut s = Spec::new(t("livetab.tab.rule"), vec![value, text("kind", kind_of), text("action", doing), host, plain_num("n", "hits"), last, note]);
    s.key = Rc::new(|r| r.g("id").text());
    s.empty = t("livetab.rule.none");
    let g = Grid::new(s);
    let idle = create("details", "lt-idle");
    idle.html("<summary></summary><p class=\"hint\"></p><ul></ul>");
    el.add(g.el());
    el.add(&idle);
    let paint = move || {
        let (used, unused): (Vec<_>, Vec<_>) = feed::rows("rule").into_iter().partition(|r| r.g("n").on());
        let all = used.len() + unused.len();
        g.set(used);
        idle.hide(unused.is_empty());
        idle.must("summary").txt(&tn("livetab.rule.idle", unused.len()));
        let mut tip = t("livetab.rule.idle_tip");
        if all >= MOST {
            tip += &format!(" {}", tf("livetab.most", &[("v", &fmt(MOST))]));
        }
        idle.must("p").txt(&tip);
        let l: String = unused
            .iter()
            .map(|r| {
                let more = [doing(r), r.g("host").text(), r.g("note").text()].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" · ");
                format!("<li><span class=\"mut\">{}</span> <code>{}</code> <span class=\"mut\">{}</span></li>", esc(kind_of(r)), ev(r.g("value")), esc(more))
            })
            .collect();
        idle.must("ul").html(&l)
    };
    View { by: &["rule"], el, grid: None, paint: Box::new(paint) }
}
