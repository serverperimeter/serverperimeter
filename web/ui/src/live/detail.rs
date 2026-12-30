//! Detail under a row: why, the whole request, its parameters, the last ten requests of the address.
use super::look::{act_name, dash, mini_rows, q_of};
use super::query::fmt_term;
use super::rows::{chal_text, full_url, sus_tag};
use super::signs::signs;
use super::state::st;
use super::stream::{engine, events, now_t, sig};
use super::why::why_html;
use super::{controls, is_false, is_true, report};
use crate::prelude::*;
use std::collections::HashSet;

thread_local!(static ASKED: Cell<u32> = const { Cell::new(0) });

pub fn toggle(id: u32) {
    let was = st(|s| s.open == id);
    close();
    if was {
        return;
    }
    let Some((tr, e)) = st(|s| {
        let r = s.row(id)?;
        let got = (r.tr.clone()?, r.ev.clone());
        s.open = id;
        Some(got)
    }) else {
        return;
    };
    let html = html(id);
    tr.insert("afterend", &html);
    let Some(det) = tr.next_element_sibling().map(|x| x.unchecked_into::<HtmlElement>()) else { return };
    st(|s| s.det = Some(det.clone()));
    tr.cls("lv-open", true);
    if let Some(x) = tr.q("[data-k=\"exp\"]") {
        x.set("aria-expanded", "true")
    }
    let ip = e.g("ip").text();
    if let Some(b) = det.q("[data-last]") {
        spawn(fill_last(b, e))
    }
    spawn(crate::pro::facts::poll_abuse(vec![ip]))
}
/// The rule list or the score came later: first sentence of the open detail.
pub fn paint_why() {
    let Some((p, e)) = st(|s| Some((s.det.as_ref()?.q(".lv-why")?, s.row(s.open)?.ev.clone()))) else { return };
    p.set_outer_html(&why_html(&e))
}
pub fn close() {
    let (det, tr) = st(|s| {
        let tr = s.row(s.open).and_then(|r| r.tr.clone());
        s.open = 0;
        (s.det.take(), tr)
    });
    if let Some(d) = det {
        d.remove()
    }
    if let Some(tr) = tr {
        tr.cls("lv-open", false);
        if let Some(x) = tr.q("[data-k=\"exp\"]") {
            x.set("aria-expanded", "false")
        }
    }
}

/// A click on a value: the term that finds it. `None` when it cannot be said.
pub fn cell_term(f: &str, e: &Value, neg: bool) -> Option<String> {
    let n = if neg { "-" } else { "" };
    match f {
        "st" => {
            let st = e.g("st").as_i64()?;
            Some(format!("{n}st{}{st}", if (100..1000).contains(&st) { ":" } else { "=" }))
        }
        "ua" if dash(e, "ua").is_empty() => Some(format!("{n}sus:\"boş UA\"")),
        _ => fmt_term(f, &e.g(f).text(), neg),
    }
}

/// As decodeURIComponent, `+` is a space; wrong text stays as it is.
fn decode(s: &str) -> String {
    js_sys::decode_uri_component(&s.replace('+', " ")).map(String::from).unwrap_or_else(|_| s.into())
}
fn html(id: u32) -> String {
    let Some((e, n, first, flood, cols)) = st(|s| s.row(id).map(|r| (r.ev.clone(), r.n, r.first, r.flood, s.cols.len()))) else { return String::new() };
    let e = &*e;
    let mut params = String::new();
    for p in q_of(e).split('&').filter(|p| !p.is_empty()).take(80) {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        params += &format!("<tr><td class=\"mono\" title=\"{}\">{}</td><td class=\"mono lv-qv\">{}</td></tr>", esc(p), esc(decode(k)), esc(decode(v)));
    }
    let params = if params.is_empty() {
        format!("<div class=\"mut small\">{}</div>", t("live.det.no_query"))
    } else {
        format!("<table class=\"tbl compact lv-qp\"><tbody>{params}</tbody></table>")
    };
    let mut kv = String::new();
    let mut line = |k: &str, cls: &str, v: String| kv += &format!("<dt>{k}</dt><dd{cls}>{v}</dd>");
    let mono = " class=\"mono\"";
    let or_none = |s: &str| if s.is_empty() { "—".to_string() } else { esc(s) };
    let mut when = dtf(e.g("ts"));
    if n > 1 {
        when += &format!(" · {}", tf("live.det.group", &[("v", &fmt(n)), ("first", &hms(first))]));
    }
    line("URL", "", format!("<code class=\"lv-url\">{}</code> <button type=\"button\" class=\"btn xs ghost\" data-k=\"copy\">{}</button>", esc(full_url(e)), t("live.det.copy")));
    line(&t("live.det.time"), "", when);
    let asn = e.g("asn").s();
    line(
        &t("live.det.conn"),
        mono,
        format!("{} · {} <span class=\"mut\">{}</span> · {} · {} · {}", ev(e.g("ip")), ev(e.g("cc")), esc(cc_name(e.g("cc").s())), esc(if asn.is_empty() { "-" } else { asn }), ev(e.g("via")), ev(e.g("fe"))),
    );
    line(&t("live.det.resp"), "", format!("{} → <b>{}</b> · {} ms · {}", ev(e.g("method")), ev(e.g("st")), fmt(e.g("ms")), bytesf(e.g("bytes"))));
    line("User-Agent", mono, or_none(e.g("ua").s()));
    let from = dash(e, "ref");
    let note = t(if from.is_empty() { "liverow.col.ref_none" } else { "liverow.col.ref_note" });
    line("Referer", mono, if from.is_empty() { format!("<span class=\"mut\">— {note}</span>") } else { format!("{} <span class=\"mut\">{note}</span>", esc(from)) });
    line("Accept-Language", mono, or_none(dash(e, "al")));
    line("fp", mono, or_none(dash(e, "fp")));
    let mut act = match dash(e, "act") {
        "" => format!("<span class=\"mut\">{}</span>", t("live.det.none")),
        a => esc(act_name(a)),
    };
    if let Some(k) = engine(|w| w.chal(e, now_t())) {
        act += &format!(" · {}", chal_text(k).0);
    }
    line(&t("live.det.action"), "", act);
    let bot = if !e.g("bot").on() {
        format!("<span class=\"mut\">{}</span>", t("live.det.no_bot"))
    } else {
        let state = match e.g("bv") {
            v if is_true(v) => format!("<span class=\"c-ok\">{}</span>", t("live.det.verified")),
            v if is_false(v) => format!("<span class=\"c-deny\">{}</span>", t("live.det.fake")),
            _ => t("live.row.verifying"),
        };
        format!("{} · {state}", ev(e.g("bot")))
    };
    line("Bot", "", bot);
    let sus = signs(e);
    let mut signs = if sus.is_empty() { format!("<span class=\"mut\">{}</span>", t("live.det.no_sig")) } else { sus.iter().map(|s| sus_tag(s, false)).collect::<Vec<_>>().join(" ") };
    if flood {
        signs += " <span class=\"lv-flood\">⚡ flood</span>";
    }
    if is_true(e.g("new")) {
        signs += &format!(" <span class=\"lv-newip\">{}</span>", t("live.det.new_ip"));
    }
    line(&t("live.det.sus"), "", signs);
    let fb = |f: &str, label: String| {
        let l = esc(label);
        let not = tf("live.det.exclude", &[("v", &l)]);
        format!(
            "<span class=\"lv-fbp\"><button type=\"button\" class=\"btn xs\" data-k=\"ft\" data-f=\"{f}\" title=\"{}\">+ {l}</button><button type=\"button\" class=\"btn xs ghost\" data-k=\"ft\" data-f=\"{f}\" data-neg=\"1\" title=\"{not}\" aria-label=\"{not}\">−</button></span>",
            tf("live.det.filter_by", &[("v", &l)])
        )
    };
    let mut fbs: String = [("ip", "IP"), ("cc", "live.det.f_cc"), ("asn", "ASN"), ("host", "host"), ("st", "live.det.f_st"), ("ua", "UA")].map(|(f, l)| fb(f, t(l))).concat();
    if !from.is_empty() {
        fbs += &fb("ref", "Referer".into());
    }
    format!(
        r#"<tr class="lv-det" data-det="{id}"><td colspan="{}">
    {}
    <div class="lv-dg">
      <div>
        <dl class="lv-kv">{kv}</dl>
        <div class="lv-fl" role="group" aria-label="{}">{fbs}</div>
      </div>
      <div><h6>{}</h6>{params}</div>
      <div><h6>{}</h6><div data-last></div></div>
    </div></td></tr>"#,
        cols + 2,
        why_html(e),
        t("live.det.add_filter"),
        t("live.det.params"),
        t("live.det.last10")
    )
}

pub fn click(e: &Event, tr: &HtmlElement) {
    let (id, b) = (tr.data("det").parse().unwrap_or(0), e.hit("[data-k]"));
    let (Some(x), Some(b)) = (st(|s| s.row(id).map(|r| r.ev.clone())), b) else { return };
    match b.data("k").as_str() {
        "ft" => controls::add_filter(cell_term(&b.data("f"), &x, b.data("neg") == "1" || e.mouse().shift_key())),
        "copy" => {
            if let Some(u) = tr.q(".lv-url") {
                spawn(async move { report::copy_text(&u.get_txt(), &t("live.msg.url_copied")).await })
            }
        }
        _ => {}
    }
}

/// The last ten requests: from memory, completed by the server when there are fewer.
async fn fill_last(bx: HtmlElement, e: Rc<Value>) {
    let my = ASKED.replace(ASKED.get() + 1) + 1;
    let key = |e: &Value| sig(e, &["ts", "st", "path", "query"]);
    let (mut seen, mut out) = (HashSet::new(), Vec::<Rc<Value>>::new());
    for x in events().iter().rev().filter(|x| x.g("ip") == e.g("ip")) {
        if seen.insert(key(x)) {
            out.push(x.clone());
            if out.len() == 10 {
                break;
            }
        }
    }
    let paint = |l: &[Rc<Value>], note: String| {
        let rows = if l.is_empty() { String::new() } else { format!("<table class=\"tbl log compact lv-lt lv-mini\"><tbody>{}</tbody></table>", mini_rows(l, false)) };
        bx.html(&format!("<div class=\"mut small\">{}</div>{rows}", esc(note)));
    };
    if out.len() == 10 {
        return paint(&out, t("live.det.from_buffer"));
    }
    paint(&out, tf("live.det.completing", &[("n", &out.len())]));
    let r = api(&format!("/api/ip/{}?m=60", encode(e.g("ip").s()))).await;
    if my != ASKED.get() || !bx.is_connected() {
        return;
    }
    match r {
        Err(x) => paint(&out, tf("live.det.server_failed", &[("err", &x)])),
        Ok(d) => {
            out.extend(d.g("events").arr().iter().filter(|x| x.on() && !seen.contains(&key(x))).map(|x| Rc::new(x.clone())));
            out.sort_by(|a, b| b.g("ts").f().total_cmp(&a.g("ts").f()));
            out.truncate(10);
            paint(&out, t(if out.is_empty() { "live.det.no_events" } else { "live.det.buffer_server" }))
        }
    }
}
