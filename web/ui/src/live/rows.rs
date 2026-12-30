//! Markup of the head and the rows of the log, and the order of a sorted table.
use super::filter::Sort;
use super::look::{act_tag, ban_tag, dash, is_banned, q_of, url_of};
use crate::util::within;
use super::place::Row;
use super::signs::{signs, sus_label};
use super::state::{cols, St};
use super::stream::{engine, now_t};
use super::tables::{score_of, score_text};
use super::win::FLOOD_N;
use super::{actions, is_false, is_true, tn};
use crate::prelude::*;
use crate::pro::facts;
use std::cmp::Ordering;

/// Text and tip of an outcome of the check page.
pub fn chal_text(k: &str) -> (String, String) {
    (t(&format!("live.co.{k}")), t(&format!("live.co.{k}_tip")))
}
fn chal_html(e: &Value) -> String {
    match engine(|w| w.chal(e, now_t())) {
        None => String::new(),
        Some(k) => {
            let (text, tip) = chal_text(k);
            format!("<span class=\"lv-co {k}\" data-co=\"{k}\" title=\"{}\">{text}</span>", esc(tip))
        }
    }
}
/// A steady colour for an address.
fn hue(ip: &str) -> u32 {
    ip.encode_utf16().fold(2_166_136_261u32, |h, c| (h ^ c as u32).wrapping_mul(16_777_619)) % 360
}
fn f_span(f: &str, inner: &str) -> String {
    format!("<span class=\"lv-f\" data-f=\"{f}\">{inner}</span>")
}

fn bot_html(e: &Value) -> String {
    if !e.g("bot").on() {
        return String::new();
    }
    let bot = ev(e.g("bot"));
    let badge = |cls: &str, tip: String, text: String| format!("<span class=\"botbadge{cls}\" title=\"{tip}\">{text}</span>");
    match (e.g("bp").s(), e.g("bv")) {
        ("allow", _) => badge(" allow", t("live.row.allowed_tip"), format!("✓ {bot} · {}", t("live.row.allowed"))),
        ("deny", _) => badge(" fake", t("live.row.blocked_tip"), format!("⛔ {bot} · {}", t("live.row.blocked"))),
        (_, v) if is_true(v) => badge(" ok", t("live.row.verified_tip"), format!("✓ {bot}")),
        (_, v) if is_false(v) => badge(" fake", tf("live.row.fake_tip", &[("bot", &bot)]), format!("✗ {}", tf("live.row.fake", &[("bot", &bot)]))),
        _ => badge("", t("live.row.verifying"), format!("? {bot}")),
    }
}
pub fn score_html(ip: &str) -> String {
    let Some(s) = score_of(ip) else { return format!("<span class=\"mut\" title=\"{}\">—</span>", te("liverow.card.no_score")) };
    let cls = if s >= 70.0 { "c-deny" } else if s >= 40.0 { "c-chal" } else { "" };
    format!("<b class=\"{cls}\" title=\"{}\">{}</b>", esc(score_text(ip)), fmt(s))
}
pub fn sus_tag(s: &str, tip: bool) -> String {
    let tip = if tip { format!(" title=\"{}\"", t("live.row.sus_tip")) } else { String::new() };
    format!("<span class=\"lv-sus\"{tip}>{}</span>", esc(sus_label(s)))
}

fn cell(o: &mut String, c: &str, r: &Row, s: &St, done: bool) {
    let e = &*r.ev;
    match c {
        "ts" => {
            let at = hms(e.g("ts"));
            *o += &format!("<td class=\"lv-tc\"><button type=\"button\" class=\"lv-x\" data-k=\"exp\" aria-expanded=\"{}\" title=\"{}\">{at}</button>", s.open == r.id, t("live.row.detail"));
            if r.n > 1 {
                let n = fmt(r.n);
                let tip = tf("live.row.count_tip", &[("v", &n), ("first", &hms(r.first)), ("last", &at)]);
                let age = (e.g("ts").f() - r.first + 0.5).floor().max(1.0);
                *o += &format!("<span class=\"lv-cnt\" title=\"{tip}\">×{n}</span><span class=\"lv-age\">{}</span>", tf("live.row.age", &[("n", &age)]));
            }
            *o += "</td>";
        }
        "ip" => {
            let ip = ev(e.g("ip"));
            *o += &format!(
                "<td class=\"lv-ipc\"><span class=\"lv-dot\" style=\"--h:{}\" aria-hidden=\"true\"></span><span class=\"lv-f\" data-f=\"ip\" title=\"{ip}\">{ip}</span><button type=\"button\" class=\"lv-drw\" data-k=\"drw\" title=\"{}\" aria-label=\"{}\">↗</button>",
                hue(e.g("ip").s()),
                t("live.row.ip_detail"),
                tf("live.row.ip_detail_aria", &[("ip", &ip)])
            );
            if done {
                *o += &format!("<span class=\"tag deny lv-donetag\">{}</span>", t("live.row.rule_added"));
            }
            *o += "</td>";
        }
        "cc" => *o += &format!("<td><span class=\"lv-f\" data-f=\"cc\" title=\"{}\">{}</span></td>", esc(cc_name(e.g("cc").s())), ev(e.g("cc"))),
        "asn" => *o += &format!("<td class=\"mono mut\">{}</td>", f_span("asn", &ev(e.g("asn")))),
        "via" => *o += &format!("<td class=\"mut\">{}</td>", ev(e.g("via"))),
        "st" => *o += &format!("<td class=\"num st\">{}</td>", f_span("st", &ev(e.g("st")))),
        "ms" => *o += &format!("<td class=\"num\">{}</td>", fmt(e.g("ms"))),
        "bytes" => *o += &format!("<td class=\"num mut\">{}</td>", bytesf(e.g("bytes"))),
        "req" => {
            let q = q_of(e);
            *o += &format!("<td class=\"clip w-req\" title=\"{}\">", esc(super::look::req_text(e)));
            if r.files > 0 {
                let v = fmt(r.files);
                let tip = tf("liverow.fold.row_tip", &[("n", &r.files), ("v", &v), ("size", &bytesf(r.fbytes))]);
                *o += &format!("<span class=\"lv-files\" title=\"{}\">+{}</span>", esc(tip), tn("liverow.fold.row", r.files));
            }
            *o += &format!("{} {}{}", ev(e.g("method")), f_span("host", &ev(e.g("host"))), ev(e.g("path")));
            if !q.is_empty() {
                *o += &format!("<span class=\"mut\">?{}</span>", esc(q));
            }
            *o += "</td>";
        }
        "ref" => {
            let v = esc(dash(e, "ref"));
            *o += &format!("<td class=\"clip mut\" title=\"{v}\">{}</td>", if v.is_empty() { String::new() } else { f_span("ref", &v) });
        }
        "ua" => {
            let ua = ev(e.g("ua"));
            *o += &format!("<td class=\"clip w-ua mut\" title=\"{ua}\">{}{}</td>", bot_html(e), f_span("ua", if ua.is_empty() { "-" } else { &ua }));
        }
        "fp" => {
            let v = esc(dash(e, "fp"));
            *o += &format!("<td class=\"mono mut\">{}</td>", if v.is_empty() { String::new() } else { f_span("fp", &v) });
        }
        "act" => *o += &format!("<td>{}{}</td>", act_tag(e), chal_html(e)),
        "flags" => {
            *o += &format!("<td class=\"lv-flags\">{}", ban_tag(e));
            if e.g("note").on() {
                *o += &format!("<span class=\"lv-note\" title=\"{}\">{}</span>", t("live.row.note_tip"), ev(e.g("note")));
            }
            signs(e).iter().for_each(|x| *o += &sus_tag(x, true));
            if r.flood {
                *o += &format!("<span class=\"lv-flood\" title=\"{}\">⚡ flood</span>", tf("live.row.flood_tip", &[("n", &FLOOD_N)]));
            }
            if is_true(e.g("new")) {
                *o += &format!("<span class=\"lv-newip\" title=\"{}\">{}</span>", t("live.row.new_tip"), t("live.row.new"));
            }
            *o += "</td>";
        }
        "score" => *o += &format!("<td class=\"num lv-scc\">{}</td>", score_html(e.g("ip").s())),
        "al" => *o += &format!("<td class=\"clip mut lv-al\" title=\"{}\">{}</td>", ev(e.g("al")), esc(dash(e, "al"))),
        "fe" => *o += &format!("<td class=\"mut\">{}</td>", ev(e.g("fe"))),
        c => *o += &facts::cell(c, e),
    }
}

pub fn row_html(o: &mut String, r: &Row, s: &St, flash: bool, nets: &[Net]) {
    let e = &*r.ev;
    let ip = e.g("ip").s();
    let (sel, done, cur) = (s.picked(ip), within(nets, ip), s.cur == r.id);
    *o += &format!("<tr class=\"{}", ev_class(e));
    for (on, c) in [
        (is_true(e.g("bv")), " vbot"),
        (is_false(e.g("bv")), " fakebot"),
        (e.g("bp").s() == "allow", " allowbot"),
        (flash, " lv-new"),
        (s.open == r.id, " lv-open"),
        (sel, " lv-sel"),
        (done, " lv-done"),
        (is_banned(e), " lv-banned"),
        (cur, " lv-cur"),
    ] {
        if on {
            *o += c
        }
    }
    let eip = esc(ip);
    *o += &format!(
        "\" data-id=\"{}\" tabindex=\"-1\"{}><td class=\"lv-cb\"><input type=\"checkbox\" data-k=\"sel\" aria-label=\"{}\"{}></td>",
        r.id,
        if cur { " aria-current=\"true\"" } else { "" },
        tf("live.row.select", &[("ip", &eip)]),
        if sel { " checked" } else { "" }
    );
    s.cols.iter().for_each(|c| cell(o, c, r, s, done));
    *o += "<td class=\"lv-mc\">";
    // on a phone a row is a card: every card has its ban button
    if s.phone && crate::shell::can_write() && !actions::is_protected(ip, e.g("asn").s()) {
        *o += &format!("<button type=\"button\" class=\"btn danger lv-bb\" data-k=\"ban\">{}</button>", t("live.menu.ban"));
    }
    *o += &format!("<button type=\"button\" class=\"lv-mb\" data-k=\"menu\" aria-haspopup=\"menu\" aria-expanded=\"false\" aria-label=\"{}\">⋯</button></td></tr>", tf("live.row.actions", &[("ip", &eip)]));
}

pub fn head_html(s: &St) -> String {
    let mut o = format!("<tr><th class=\"lv-cb\"><input type=\"checkbox\" id=\"l-selall\" aria-label=\"{}\"></th>", t("live.col.select_all"));
    let sort_tip = t("live.col.sort_tip");
    for c in cols().iter().filter(|c| s.cols.contains(&c.id)) {
        let dir = s.sort.as_ref().filter(|x| x.c == c.id).map(|x| x.d);
        let cls = [c.cls, if dir.is_some() { "sorted" } else { "" }].join(" ");
        let mark = dir.map(|d| format!(" data-dir=\"{}\"", if d > 0 { "▲" } else { "▼" })).unwrap_or_default();
        let tip = if c.title.is_empty() { sort_tip.clone() } else { format!("{} · {sort_tip}", t(c.title)) };
        o += &format!("<th data-c=\"{0}\" data-sort=\"{0}\"{mark} class=\"{1}\" title=\"{2}\">{3}</th>", c.id, cls.trim(), esc(tip), te(c.label));
    }
    o + &format!("<th class=\"lv-mc\"><span class=\"lv-vh\">{}</span></th></tr>", t("live.col.actions"))
}

// ---------- order ----------
/// Columns that begin with the largest value.
pub fn by_number(c: &str) -> bool {
    matches!(c, "ts" | "st" | "ms" | "bytes" | "flags" | "abuse" | "score")
}
#[derive(PartialEq, PartialOrd)]
enum Key {
    N(f64),
    Ip(Option<Ip>),
    S(String),
}
fn sort_key(r: &Row, c: &str) -> Key {
    let e = &*r.ev;
    let ip = e.g("ip").s();
    match c {
        "ip" => Key::Ip(parse_ip(ip)),
        "asn" => {
            let a = e.g("asn").s();
            let a = a.strip_prefix("AS").or_else(|| a.strip_prefix("as")).unwrap_or(a);
            Key::N(a.parse().unwrap_or(1e12))
        }
        "ts" | "st" | "ms" | "bytes" => Key::N(e.g(c).f()),
        "req" => Key::S(format!("{}{}", e.g("host").s(), e.g("path").s()).to_lowercase()),
        "flags" => Key::N(if r.flood { 1e6 } else { 0.0 } + r.n as f64),
        "score" => Key::N(score_of(ip).unwrap_or(-1.0)),
        "ref" => Key::S(dash(e, "ref").to_lowercase()),
        _ => facts::sort_key(c, ip).map_or_else(|| Key::S(e.g(c).text().to_lowercase()), Key::N),
    }
}
/// Equal values: the newest first.
pub fn sort_rows(s: &mut St, by: &Sort) {
    let mut l: Vec<(Key, f64, u32)> = s.list().map(|r| (sort_key(r, by.c), r.ev.g("ts").f(), r.id)).collect();
    l.sort_by(|a, b| {
        let k = a.0.partial_cmp(&b.0).unwrap_or(Ordering::Equal);
        (if by.d < 0 { k.reverse() } else { k }).then(b.1.total_cmp(&a.1))
    });
    s.rows = l.into_iter().map(|x| x.2).collect();
}

/// The full address of a request for the detail.
pub fn full_url(e: &Value) -> String {
    let fe = e.g("fe").s().to_ascii_lowercase();
    let scheme = if fe.contains("https") { "https://" } else if fe.contains("http") { "http://" } else { "" };
    format!("{scheme}{}", url_of(e))
}
