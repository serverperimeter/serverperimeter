//! Suspicious addresses: score, signs, and the way of each through the sites.
use super::actions::is_protected;
use super::controls::add_filter;
use super::grid::{Col, Grid, Spec};
use super::look::act_tag;
use super::query::fmt_term;
use super::tables_logic::{journey, Journey, Key};
use super::tables_views::{c_bytes, c_n, c_pass, c_s4, st_cls, View};
use super::{feed, is_false, is_true, tn};
use crate::prelude::*;

/// Requests shown of a way at most.
const STEPS: usize = 200;

// ---------- signs ----------
fn known(k: &str) -> bool {
    matches!(k, "login" | "scan" | "uas" | "flood" | "sus" | "regular" | "bytes" | "fake" | "lang")
}
fn sign_text(s: &Value) -> String {
    let (k, v) = (s.g("k").s(), s.g("v"));
    let key = format!("livetab.sig.{k}");
    match k {
        "login" | "scan" | "uas" | "flood" | "sus" => tf(&key, &[("n", &v.f()), ("v", &fmt(v))]),
        "regular" => tf(&key, &[("v", &fmt_n(v.f() / 1000.0, 1))]),
        "bytes" => tf(&key, &[("v", &bytesf(v))]),
        "fake" | "lang" => t(&key),
        _ => k.into(),
    }
}
pub fn sign_line(r: &Value) -> String {
    r.g("signals").arr().iter().map(sign_text).collect::<Vec<_>>().join(" · ")
}
fn sign_tags(r: &Value) -> String {
    let l: Vec<String> = r
        .g("signals")
        .arr()
        .iter()
        .map(|s| {
            let k = s.g("k").s();
            let hard = matches!(k, "login" | "scan" | "flood" | "fake" | "sus");
            let tip = if known(k) { te(&format!("livetab.sig.{k}_tip")) } else { String::new() };
            format!("<span class=\"tag{}\" title=\"{tip}\">{}</span>", if hard { " chal" } else { "" }, esc(sign_text(s)))
        })
        .collect();
    if l.is_empty() { "<span class=\"mut\">—</span>".into() } else { l.join(" ") }
}
/// A button of a row or its detail; `cls` with a leading space.
pub fn btn(act: &str, key: &str, cls: &str) -> String {
    format!("<button type=\"button\" class=\"btn xs{cls}\" data-act=\"{act}\">{}</button>", te(&format!("livetab.btn.{key}")))
}
fn act(a: &str, r: &Rc<Value>) {
    let ip = r.g("k").s();
    match a {
        "ban" => {
            let warn = if is_true(r.g("bv")) { t("livetab.ip.verified_warn") } else { String::new() };
            let o = Rule { warn, ..Rule::ip(ip) };
            spawn(async { drop(action_dialog(o).await) })
        }
        "open" => open_ip(ip),
        "log" => add_filter(fmt_term("ip", ip, false)),
        _ => {}
    }
}

// ---------- way ----------
/// 4.5 s, or 3 min
fn pause(s: f64) -> String {
    if s < 60.0 { format!("{} {}", fmt1(s), unit("s")) } else { spanf(s) }
}
fn steps(j: &Journey) -> String {
    let mut o = format!("<ol class=\"lt-steps lt-scroll\" tabindex=\"0\" aria-label=\"{}\">", te("livetab.ip.journey"));
    for (e, gap) in &j.rows {
        let url = esc(super::look::url_of(e));
        o += &format!(
            "<li><span class=\"mono\">{}</span><span class=\"mut lt-gap\">{}</span><span class=\"mono lt-st {}\">{}</span><span class=\"lt-url mono\" title=\"{url}\">{} {url}</span>{}</li>",
            hms(e.g("ts")),
            gap.map(|g| format!("+{}", esc(pause(g)))).unwrap_or_default(),
            st_cls(e.g("st").i()),
            ev(e.g("st")),
            ev(e.g("method")),
            act_tag(e)
        );
    }
    o + "</ol>"
}
#[derive(Default)]
struct Way {
    ip: String,
    events: Vec<Rc<Value>>,
    loading: bool,
    /// The server gives the last hundred; there may be more.
    full: bool,
    err: Option<String>,
    /// What is drawn, so that the same is not written again.
    shown: String,
}
impl Way {
    fn html(&self) -> String {
        let mine: Vec<Rc<Value>> = crate::ws::ring().into_iter().filter(|e| e.g("ip").s() == self.ip).collect();
        let j = journey(&self.events, &mine, STEPS);
        let note = if let Some(e) = &self.err {
            tf("livetab.ip.server_failed", &[("err", e)])
        } else if self.loading {
            t("livetab.ip.completing")
        } else if self.full {
            tf("livetab.ip.capped", &[("v", &fmt(self.events.len()))])
        } else {
            t("livetab.ip.source")
        };
        if j.n == 0 {
            return format!("<p class=\"hint\">{}</p><div class=\"empty\">{}</div>", esc(note), te(if self.loading { "common.loading" } else { "livetab.ip.no_events" }));
        }
        let facts = [
            ("j_n", fmt(j.n)),
            ("j_span", format!("{} – {}", hms(j.first), hms(j.last))),
            ("j_pages", fmt(j.pages)),
            ("j_gap", j.gap.map_or("—".into(), pause)),
            ("j_err", format!("4xx {} · 403 {} · 5xx {}", fmt(j.e4), fmt(j.e403), fmt(j.e5))),
        ]
        .map(|(k, v)| format!("<div><dt>{}</dt><dd>{}</dd></div>", te(&format!("livetab.ip.{k}")), esc(v)))
        .concat();
        let uas = j.uas.iter().take(3).map(|u| format!("<code>{}</code>", if u.is_empty() || u == "-" { te("livetab.ip.no_ua") } else { esc(u) })).collect::<Vec<_>>().join(" ");
        let langs = if j.langs.is_empty() { String::new() } else { format!(" <span class=\"mut\">{}</span> <code>{}</code>", te("livetab.ip.lang"), esc(j.langs[..j.langs.len().min(3)].join(" | "))) };
        let last = if j.n > STEPS { tf("livetab.ip.last_steps", &[("v", &fmt(STEPS)), ("all", &fmt(j.n))]) + " " } else { String::new() };
        format!(
            "<dl class=\"lt-facts\">{facts}</dl>
    <div class=\"lt-ua\"><span class=\"mut\">{}</span> {uas}{}{langs}</div>
    {}
    <p class=\"hint\">{}</p>",
            esc(tn("livetab.ip.ua", j.uas.len())),
            if j.uas.len() > 3 { " …" } else { "" },
            steps(&j),
            esc(last + &note)
        )
    }
}
type Shared = (Rc<RefCell<Way>>, Rc<RefCell<Option<Grid>>>);
async fn load((way, grid): Shared, ip: String) {
    *way.borrow_mut() = Way { ip: ip.clone(), loading: true, ..Way::default() };
    let r = api(&format!("/api/ip/{}?m=60", encode(&ip))).await;
    {
        let mut w = way.borrow_mut();
        if w.ip != ip {
            return;
        }
        w.loading = false;
        match r {
            Ok(d) => {
                w.events = d.g("events").arr().iter().map(|e| Rc::new(e.clone())).collect();
                w.full = w.events.len() >= 100
            }
            Err(e) => w.err = Some(e.message),
        }
    }
    let g = grid.borrow().clone();
    if let Some(g) = g {
        g.paint()
    }
}
fn detail(s: &Shared, r: &Rc<Value>, el: &HtmlElement) {
    if el.first_element_child().is_none() {
        // the element is new for every opened row
        spawn(load(s.clone(), r.g("k").text()));
        s.0.borrow_mut().shown.clear();
        let ban = crate::shell::can_write() && !is_protected(r.g("k").s(), r.g("asn").s());
        el.html(&format!(
            "<div class=\"btnrow lt-dacts\">{}{}{}{}</div><div class=\"lt-why2\"></div><div class=\"lt-journey\"></div>",
            if ban { btn("ban", "ban", " danger") } else { String::new() },
            btn("open", "profile", ""),
            btn("log", "log", ""),
            btn("again", "again", "")
        ));
        let (s, r) = (s.clone(), r.clone());
        el.on("click", move |e| match e.hit("[data-act]").map(|b| b.data("act")) {
            Some(a) if a == "again" => spawn(load(s.clone(), r.g("k").text())),
            Some(a) => act(&a, &r),
            None => {}
        })
    }
    let mut facts: Vec<String> = ["uas", "paths", "posts"].iter().map(|k| tn(&format!("livetab.ip.{k}"), r.g(k).f() as usize)).collect();
    if !r.g("gap_ms").is_null() {
        facts.push(tf("livetab.ip.gap", &[("v", &msf(r.g("gap_ms")))]));
    }
    let lang = r.g("signals").arr().iter().any(|s| s.g("k").s() == "lang");
    let why = format!("<span>{} {}</span>{}", te("livetab.ip.in_range"), esc(facts.join(" · ")), if lang { format!("<p class=\"hint\">{}</p>", te("livetab.sig.lang_tip")) } else { String::new() });
    let w = el.must(".lt-why2");
    if w.data("v") != why {
        w.html(&why);
        w.set_data("v", &why)
    }
    let html = s.0.borrow().html();
    let new = {
        let mut way = s.0.borrow_mut();
        let new = way.shown != html;
        if new {
            way.shown = html.clone()
        }
        new
    };
    if new {
        el.must(".lt-journey").html(&html)
    }
}

pub fn suspects() -> View {
    let score = Col::words("score", "score", |r| {
        let s = r.g("score").f();
        format!("<span class=\"tag lt-score {}\">{}</span>", if s >= 70.0 { "deny" } else if s >= 40.0 { "chal" } else { "" }, fmt(s))
    });
    let ip = Col::new("k", "IP".into(), |r| ev(r.g("k"))).cls("mono").val(|r| Key::from(r.g("k"))).pick(|r| Some(vec![("ip", r.g("k").text())])).after(|r| {
        let mut o = String::new();
        if r.g("bot").on() {
            let (c, m) = match r.g("bv") {
                v if is_true(v) => ("ok", "✓"),
                v if is_false(v) => ("bad", "✗"),
                _ => ("unk", "?"),
            };
            o += &format!(" <span class=\"bot {c}\">{m} {}</span>", ev(r.g("bot")))
        }
        if ip_covered(r.g("k").s()) {
            o += &format!(" <span class=\"tag deny\">{}</span>", te("livetab.ip.covered"))
        }
        o
    });
    let place = |id: &'static str| {
        Col::new(id, t(&format!("livetab.col.{id}")), move |r| if r.g(id).on() { ev(r.g(id)) } else { "—".into() }).opt().val(move |r| Key::from(r.g(id))).pick(move |r| {
            let v = r.g(id).text();
            (!matches!(v.as_str(), "" | "-" | "--")).then(|| vec![(id, v)])
        })
    };
    let ban = Col::new("do", String::new(), |r| {
        let ip = r.g("k").s();
        if crate::shell::can_write() && !is_protected(ip, r.g("asn").s()) && !ip_covered(ip) { btn("ban", "ban", " danger") } else { String::new() }
    });
    let shared: Shared = Default::default();
    let cols = vec![
        score.num().cls("lt-l").val(|r| Key::from(r.g("score"))),
        ip,
        Col { tip: t("livetab.tip.signals"), ..Col::new("sig", t("livetab.col.signals"), sign_tags) }.cls("lt-sigs"),
        place("cc").title(|r| cc_name(r.g("cc").s())),
        place("asn"),
        c_n(),
        c_pass(),
        c_s4(),
        Col { opt: false, ..c_bytes() },
        ban.cls("acts"),
    ];
    let mut s = Spec::new(t("livetab.tab.ip"), cols);
    s.empty = t("livetab.ip.none");
    s.act = Some(Rc::new(act));
    let x = shared.clone();
    s.det = Some(Rc::new(move |r, el| detail(&x, r, el)));
    let g = Grid::new(s);
    // the views live as long as the page, so this circle does not matter
    *shared.1.borrow_mut() = Some(g.clone());
    let x = g.clone();
    View { by: &["ip"], el: g.el().clone(), grid: Some(g), paint: Box::new(move || x.set(feed::rows("ip"))) }
}
