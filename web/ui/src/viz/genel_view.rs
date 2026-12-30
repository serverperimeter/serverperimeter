//! Markup of the tab "genel".
use super::color;
use super::genel::{points, root_el, view, View, PAGE};
use super::timeseries::{Point, SERIES};
use crate::prelude::*;
use std::collections::HashSet;
use std::fmt::Write;

fn at(id: &str) -> HtmlElement {
    root_el().must(&format!("#g-{id}"))
}
pub fn markup() -> String {
    let st = state();
    let checked = |on: bool| if on { " checked" } else { "" };
    format!(
        r#"<div class="readouts" id="g-cards"></div>
<div class="panel">
  <div class="ph"><h3>{traffic}</h3><div class="legend" id="g-legend"></div><span class="sp"></span>
    <span class="chip" id="g-range" hidden></span><span class="sub" id="g-tsinfo"></span></div>
  <div class="ts-wrap" id="g-ts"></div>
</div>
<div class="cols3">
  <div class="panel"><div class="ph"><h3>{countries}</h3><span class="sp"></span>
    <label class="chk" title="{hide_tip}"><input type="checkbox" id="g-hidefull"{hide}> {hide_full}</label>
    <span class="sub" id="g-ccsub"></span></div><div class="lst scroll" id="g-cc"></div></div>
  <div class="panel"><div class="ph"><h3>{hosts}</h3><span class="sp"></span><span class="sub">{hosts_sub}</span></div><div class="lst scroll" id="g-hosts"></div></div>
  <div class="panel"><div class="ph"><h3>{asns}</h3><span class="sp"></span><span class="sub">{asns_sub}</span></div><div class="lst scroll" id="g-asns"></div></div>
</div>
<div class="panel">
  <div class="ph wrap">
    <h3>{top_ips}</h3>
    <input class="in" id="g-q" type="search" placeholder="{q_ph}" spellcheck="false" autocomplete="off">
    <span class="chips" id="g-chips"></span>
    <span class="sp"></span>
    <label class="lbl" for="g-dur">{duration}</label>
    <select class="in" id="g-dur">{durs}</select>
    <label class="chk"><input type="checkbox" id="g-cf"{cf}> {push_cf}</label>
    <span class="sub" id="g-count"></span>
  </div>
  <div class="tablewrap" id="g-ipwrap">
    <table class="tbl ips" id="g-ips">
      <thead><tr>
        <th data-sort="ip">IP</th><th>{country}</th><th>ASN</th>
        <th class="num" data-sort="n">{requests}</th><th class="num" data-sort="blocked">403</th>
        <th>{c_hosts}</th><th>{last_req}</th><th>User-Agent</th><th>Bot</th><th></th>
      </tr></thead>
      <tbody></tbody>
    </table>
  </div>
  <div class="more" id="g-more" hidden><button class="btn" type="button">{more}</button></div>
</div>"#,
        traffic = t("dash.genel.traffic"),
        countries = t("dash.h.countries"),
        hide_tip = te("dash.genel.hide_full_tip"),
        hide = checked(pref("g-hidefull") != Value::Bool(false)),
        hide_full = t("dash.genel.hide_full"),
        hosts = t("dash.h.hosts"),
        hosts_sub = t("dash.genel.hosts_sub"),
        asns = t("dash.h.asns"),
        asns_sub = t("dash.genel.asns_sub"),
        top_ips = t("dash.h.top_ips"),
        q_ph = te("dash.genel.q_ph"),
        duration = t("core.rule.duration"),
        durs = dur_options(&st.dur),
        cf = checked(st.cf),
        push_cf = t("core.rule.push_cf"),
        country = t("dash.col.country"),
        requests = t("dash.col.requests"),
        c_hosts = t("dash.col.hosts"),
        last_req = t("dash.genel.last_req"),
        more = tf("dash.genel.more", &[("v", &PAGE)]),
    )
}

fn spark(pts: &[Point], val: impl Fn(&Point) -> f64, color: &str) -> String {
    if pts.len() < 2 {
        return String::new();
    }
    let (w, h) = (84.0, 18.0);
    let max = pts.iter().map(&val).fold(1.0, f64::max);
    let mut s = String::with_capacity(pts.len() * 10);
    for (i, p) in pts.iter().enumerate() {
        let _ = write!(s, "{}{:.1},{:.1}", if i > 0 { " " } else { "" }, i as f64 / (pts.len() - 1) as f64 * w, h - 1.0 - val(p) / max * (h - 2.0));
    }
    format!("<svg class=\"spark\" viewBox=\"0 0 {w} {h}\" preserveAspectRatio=\"none\" aria-hidden=\"true\"><polyline points=\"{s}\" fill=\"none\" stroke=\"{color}\" stroke-width=\"1.2\" vector-effect=\"non-scaling-stroke\"/></svg>")
}

pub fn render_cards() {
    let bx = at("cards");
    let Some(st) = stats() else {
        if bx.first_child().is_none() {
            bx.html(&format!("<div class=\"empty\">{}</div>", t("common.loading")));
        }
        return;
    };
    let c = st.g("cards");
    let pts = points();
    let serie = |k: &str| {
        let i = SERIES.iter().position(|s| s.k == k).unwrap_or(0);
        spark(&pts, |p| p.v[i], &color(SERIES[i].c))
    };
    let total = c.g("total").f();
    let share = |k: &str| if total > 0.0 { 100.0 * c.g(k).f() / total } else { 0.0 };
    let of = |v: f64| tf("dash.msg.share_of", &[("v", &esc(pct(v)))]);
    let (blocked, err5) = (share("blocked"), share("err5"));
    let slow = |k: &str, from: f64| if c.g(k).f() >= from { "warn" } else { "" };
    let n = String::new;
    // pri: the three most important ones are written large
    let items: [(String, String, &str, String, String); 12] = [
        (t("dash.genel.c_total"), fmt(c.g("total")), "", n(), n()),
        (t("dash.genel.c_rps"), fmt1(c.g("rps")), "pri", spark(&pts, |p| p.total, &color("acc")), n()),
        (t("dash.genel.c_unique"), fmt(c.g("unique_ips")), "", n(), n()),
        (t("dash.col.countries"), fmt(c.g("countries")), "", n(), n()),
        (t("dash.genel.c_blocked"), fmt(c.g("blocked")), if blocked >= 25.0 { "pri warn" } else { "pri" }, serie("s403"), of(blocked)),
        ("Challenge".into(), fmt(c.g("challenged")), "", serie("chal"), n()),
        ("5xx".into(), fmt(c.g("err5")), if err5 >= 1.0 { "pri bad" } else { "pri" }, serie("s5"), of(err5)),
        (t("dash.genel.c_cf"), esc(pct(c.g("cf_pct"))), "", n(), n()),
        (t("dash.genel.c_avg"), msf(c.g("avg_ms")), slow("avg_ms", 1000.0), n(), n()),
        (t("dash.genel.c_p95"), msf(c.g("p95_ms")), slow("p95_ms", 2000.0), n(), n()),
        (t("dash.genel.traffic"), format!("{} MB", fmt1(c.g("mb"))), "", n(), n()),
        (t("dash.genel.c_rules"), fmt(c.g("bans")), "", n(), n()),
    ];
    let mut s = String::new();
    for (k, v, cls, line, sub) in items {
        let sub = if sub.is_empty() { sub } else { format!("<div class=\"s\">{sub}</div>") };
        let _ = write!(s, "<div class=\"ro {cls}\"><div class=\"k\">{k}</div><div class=\"v\">{v}</div>{sub}{line}</div>");
    }
    bx.html(&s)
}

/// Everything of it was blocked.
fn full(x: &Value) -> bool {
    x.g("n").f() > 0.0 && x.g("blocked").f() >= x.g("n").f()
}
fn banned_asns() -> HashSet<String> {
    bans().map(|b| b.arr().iter().filter(|b| b.g("kind").s() == "asn").map(|b| b.g("value").text()).collect()).unwrap_or_default()
}
fn none() -> String {
    format!("<div class=\"empty\">{}</div>", t("common.none"))
}
/// A count with its colour; nothing counted is a dot.
fn count(x: &Value, cls: &str) -> String {
    if x.on() { format!("<span class=\"num {cls}\">{}</span>", fmt(x)) } else { "<span class=\"num mut\">·</span>".into() }
}
fn bar(x: &Value, max: f64) -> String {
    format!("<i class=\"share\" style=\"width:{:.1}%\"></i>", 100.0 * x.g("n").f() / max)
}
fn most<'a>(l: impl IntoIterator<Item = &'a &'a Value>) -> f64 {
    l.into_iter().map(|x| x.g("n").f()).fold(1.0, f64::max)
}

pub fn render_lists() {
    let (v, st) = (view(), state());
    let Some(d) = v.source() else { return };
    let ranged = v.range.is_some() && v.range_data.is_some();
    let sel = |on: bool| if on { " sel" } else { "" };
    let mut sub = t(if ranged {
        "dash.genel.cc_range"
    } else if st.cc.is_some() {
        "dash.genel.cc_unfilter"
    } else {
        "dash.msg.click_filter"
    });
    // what was blocked entirely can be hidden: only those whose traffic still comes in are left
    let hide = at("hidefull").checked();
    let all = d.g("countries").arr();
    let l: Vec<&Value> = all.iter().filter(|c| !hide || !full(c)).collect();
    if l.len() < all.len() {
        sub += &format!(" · {}", tf("dash.genel.cc_hidden", &[("v", &fmt(all.len() - l.len()))]));
    }
    at("ccsub").txt(&sub);
    let max = most(&l);
    let mut s = String::new();
    for c in l.iter().take(120) {
        let cc = c.g("cc").text();
        let _ = write!(
            s,
            "<div class=\"li{}\" data-cc=\"{1}\" role=\"button\" tabindex=\"0\"><span class=\"code\">{1}</span><span class=\"name\">{2}</span><span class=\"num\">{3}</span>{4}{5}</div>",
            sel(st.cc.as_ref() == Some(&cc)),
            esc(&cc),
            esc(cc_name(&cc)),
            fmt(c.g("n")),
            count(c.g("blocked"), "c-deny"),
            bar(c, max)
        );
    }
    at("cc").html(&if s.is_empty() { none() } else { s });

    let l: Vec<&Value> = d.g("hosts").arr().iter().collect();
    let max = most(&l);
    let mut s = String::new();
    for h in &l {
        let host = h.g("host").text();
        let _ = write!(
            s,
            "<div class=\"li{}\" data-hostf=\"{1}\" role=\"button\" tabindex=\"0\"><span class=\"name\">{1}</span><span class=\"num\">{2}</span>{3}<span class=\"num mut\">{4}</span>{5}</div>",
            sel(v.host.as_ref() == Some(&host)),
            esc(&host),
            fmt(h.g("n")),
            count(h.g("err5"), "c-e5"),
            esc(msf(h.g("p95"))),
            bar(h, max)
        );
    }
    at("hosts").html(&if s.is_empty() { none() } else { s });

    let banned = banned_asns();
    let l: Vec<&Value> = d.g("asns").arr().iter().filter(|a| !hide || !full(a)).collect();
    let max = most(&l);
    let tip = te("dash.genel.asn_tip");
    let mut s = String::new();
    for a in l.iter().take(150) {
        let (asn, name) = (a.g("asn").text(), ev(a.g("name")));
        let act = if is_protected_asn(&asn) {
            format!("<span class=\"tag prot\">{}</span>", t("dash.w.protected"))
        } else if banned.contains(&asn) {
            format!("<span class=\"tag deny\">{}</span>", t("dash.genel.rule_exists"))
        } else {
            format!("<button class=\"btn xs danger\" data-do=\"ban\" data-kind=\"asn\" data-value=\"{}\" data-name=\"{name}\">{}</button>", esc(&asn), t("dash.w.ban"))
        };
        let _ = write!(
            s,
            "<div class=\"li{}\" data-asnf=\"{1}\" tabindex=\"0\"><span class=\"code mono\"><button type=\"button\" class=\"cclink mono\" data-asn=\"{1}\" title=\"{tip}\">{1}</button></span><span class=\"name\" title=\"{name}\">{name}</span><span class=\"num\">{2}</span>{3}<span class=\"act\">{act}</span>{4}</div>",
            sel(v.asn.as_ref() == Some(&asn)),
            esc(&asn),
            fmt(a.g("n")),
            count(a.g("blocked"), "c-deny"),
            bar(a, max)
        );
    }
    at("asns").html(&if s.is_empty() { none() } else { s });
}

fn filtered<'a>(v: &View, cc: Option<&str>, d: &'a Value) -> Vec<&'a Value> {
    let mut l = visible_ips(d.g("ips").arr());
    if let Some(cc) = cc {
        l.retain(|e| e.g("cc").s() == cc);
    }
    if let Some(a) = &v.asn {
        l.retain(|e| e.g("asn").s() == a);
    }
    if let Some(h) = &v.host {
        let h = format!("{h}(");
        l.retain(|e| e.g("hosts").s().contains(&h));
    }
    if !v.q.is_empty() {
        let mut text = String::new();
        l.retain(|e| {
            text.clear();
            for k in ["ip", "cc", "asn", "asn_name", "hosts", "last", "ua", "fp"] {
                text += e.g(k).s();
                text.push(' ');
            }
            text += e.g("bot").g("claimed").s();
            text.to_lowercase().contains(&v.q)
        });
    }
    let (k, down) = &v.sort;
    let turn = |o: std::cmp::Ordering| if *down { o.reverse() } else { o };
    if k == "ip" {
        l.sort_by_cached_key(|e| parse_ip(e.g("ip").s()));
        if *down {
            l.reverse();
        }
    } else if !(k == "n" && *down) {
        l.sort_by(|a, b| turn(a.g(k).f().total_cmp(&b.g(k).f())));
    }
    l
}

pub fn render_ips() {
    let v = view();
    let body = at("ips").must("tbody");
    let note = |key: &str| format!("<tr><td colspan=\"10\" class=\"empty\">{}</td></tr>", t(key));
    let Some(d) = v.source() else { return body.html(&note("common.loading")) };
    let cc = state().cc;
    let rows = filtered(&v, cc.as_deref(), &d);
    let shown = &rows[..rows.len().min(v.limit)];
    let mut n = tf("core.n.ips", &[("n", &rows.len()), ("v", &fmt(rows.len()))]);
    if rows.len() > shown.len() {
        n += &format!(" · {}", tf("dash.genel.count_first", &[("v", &fmt(shown.len()))]));
    }
    at("count").txt(&n);
    at("more").hide(rows.len() <= shown.len());
    for th in at("ips").qa("th[data-sort]") {
        let on = th.data("sort") == v.sort.0;
        th.cls("sorted", on);
        th.set_data("dir", match (on, v.sort.1) {
            (false, _) => "",
            (_, true) => "▼",
            _ => "▲",
        });
    }
    render_chips(&v, cc.as_deref());
    if shown.is_empty() {
        let any = !v.q.is_empty() || cc.is_some() || v.host.is_some() || v.asn.is_some();
        return body.html(&note(if any { "dash.genel.no_match" } else { "dash.genel.no_ip" }));
    }
    let (banned, w) = (banned_asns(), Words::new());
    let mut s = String::with_capacity(shown.len() * 1500);
    shown.iter().for_each(|e| ip_row(&mut s, e, &banned, cc.as_deref(), &w));
    body.html(&s)
}

fn render_chips(v: &View, cc: Option<&str>) {
    let chip = |text: String, k: &str| format!("<span class=\"chip\">{text}<button type=\"button\" data-clear=\"{k}\" aria-label=\"{}\">✕</button></span>", te(&format!("dash.genel.clear_{k}")));
    let mut s = String::new();
    if let Some(cc) = cc {
        s += &chip(tf("dash.genel.chip_cc", &[("v", &format!("{} {}", esc(cc), esc(cc_name(cc))))]), "cc");
    }
    if let Some(h) = &v.host {
        s += &chip(format!("Host: {}", esc(h)), "host");
    }
    if let Some(a) = &v.asn {
        s += &chip(format!("ASN: {}", esc(a)), "asn");
    }
    if let Some((a, b)) = v.range {
        s += &format!("<span class=\"chip\">{}</span>", tf("dash.genel.chip_range", &[("a", &hms(a)), ("b", &hms(b))]));
    }
    at("chips").html(&s)
}

/// Texts of the rows, looked up once per drawing.
struct Words {
    protected: String,
    asn_protected: String,
    asn_rule_tip: String,
    rule_exists: String,
    ban_asn: String,
    protected_tip: String,
    ban: String,
    net4: String,
    net6: String,
    direct: String,
    asn_tip: String,
}
impl Words {
    fn new() -> Words {
        let net = |n: &str| esc(tf("dash.genel.ban_net", &[("net", &n)]));
        Words {
            protected: t("dash.w.protected"),
            asn_protected: te("dash.genel.asn_protected"),
            asn_rule_tip: te("dash.genel.asn_rule_tip"),
            rule_exists: t("dash.genel.rule_exists"),
            ban_asn: t("dash.genel.ban_asn"),
            protected_tip: te("dash.genel.protected_tip"),
            ban: t("dash.w.ban"),
            net4: net("/24"),
            net6: net("/64"),
            direct: te("dash.genel.direct_tip"),
            asn_tip: te("dash.genel.asn_tip_short"),
        }
    }
}
fn ip_row(s: &mut String, e: &Value, banned: &HashSet<String>, cur: Option<&str>, w: &Words) {
    let (ip, safe) = (ev(e.g("ip")), e.g("protected").on());
    let (bits, net_tip) = if ip.contains(':') { ("/64", &w.net6) } else { ("/24", &w.net4) };
    let (cc, asn, name) = (e.g("cc").text(), e.g("asn").text(), ev(e.g("asn_name")));
    let asn_cell = if asn.is_empty() || asn == "-" {
        format!("<span class=\"mono\">—</span><span class=\"asnname\" title=\"{name}\">{name}</span>")
    } else {
        let a = esc(&asn);
        let act = if is_protected_asn(&asn) {
            format!("<span class=\"tag prot\" title=\"{}\">{}</span>", w.asn_protected, w.protected)
        } else if banned.contains(&asn) {
            format!("<span class=\"tag deny\" title=\"{}\">{}</span>", w.asn_rule_tip, w.rule_exists)
        } else if !safe {
            format!("<button class=\"btn xs ghost danger\" data-do=\"ban\" data-kind=\"asn\" data-value=\"{a}\" data-name=\"{name}\">{}</button>", w.ban_asn)
        } else {
            String::new()
        };
        format!("<button type=\"button\" class=\"cclink mono\" data-asn=\"{a}\" title=\"{}\">{a}</button><span class=\"asnname\" title=\"{name}\">{name}</span>{act}", w.asn_tip)
    };
    let acts = if safe {
        format!("<span class=\"tag prot\" title=\"{}\">{}</span>", w.protected_tip, w.protected)
    } else {
        format!(
            "<button class=\"btn xs danger\" data-do=\"ban\" data-ip=\"{ip}\" data-scope=\"ip\">{}</button><button class=\"btn xs danger\" data-do=\"ban\" data-ip=\"{ip}\" data-scope=\"net\" title=\"{net_tip}\">{bits}</button><button class=\"btn xs warn\" data-do=\"ban\" data-ip=\"{ip}\" data-scope=\"ip\" data-action=\"challenge\">challenge</button>",
            w.ban
        )
    };
    let direct = if e.g("via").s() == "direct" { format!(" <span class=\"tag\" title=\"{}\">direct</span>", w.direct) } else { String::new() };
    let blocked = if e.g("blocked").on() { ("c-deny", fmt(e.g("blocked"))) } else { ("mut", "·".into()) };
    let _ = write!(
        s,
        "<tr><td><span class=\"ipl mono\" data-ip=\"{ip}\" role=\"button\" tabindex=\"0\">{ip}</span>{direct}</td>\
         <td><button type=\"button\" class=\"cclink{on}\" data-cc=\"{code}\" title=\"{filter}\">{code}</button></td>\
         <td class=\"asncell\">{asn_cell}</td><td class=\"num\">{n}</td><td class=\"num {}\">{}</td>\
         <td class=\"clip w-hosts\" title=\"{hosts}\">{hosts}</td><td class=\"clip w-last\" title=\"{last}\">{last}</td><td class=\"clip w-ua mut\" title=\"{ua}\">{ua}</td>\
         <td>{bot}</td><td class=\"acts\">{acts}</td></tr>",
        blocked.0,
        blocked.1,
        on = if cur == Some(&cc) { " on" } else { "" },
        code = esc(&cc),
        filter = tf("dash.genel.filter_cc", &[("v", &esc(cc_name(&cc)))]),
        n = fmt(e.g("n")),
        hosts = ev(e.g("hosts")),
        last = ev(e.g("last")),
        ua = ev(e.g("ua")),
        bot = bot_badge(e.g("bot")),
    );
}
