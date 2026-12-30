//! Cost and return of the bots, health of the crawlers, conflicts between rules and verified bots.
use super::table::{draw_charts, nums, set_chart, spark, Bars};
use super::*;

pub fn cost() {
    let s = s();
    let d = s.get("maliyet");
    let sends: HashSet<&str> = d.g("ref_bots").arr().iter().map(|x| x.s()).collect();
    let muted = |title: &str| if title.is_empty() { DASH.to_string() } else { format!("<span class=\"mut\" title=\"{}\">—</span>", t(title)) };
    let rows: String = d
        .g("bots")
        .arr()
        .iter()
        .map(|x| {
            let visits = if !x.g("refs").is_null() {
                fmt(x.g("refs"))
            } else if sends.contains(x.g("bot").s()) {
                format!("<span class=\"c-chal\" title=\"{}\">0</span>", t("bots.cost.no_visit"))
            } else {
                muted("bots.cost.no_ref")
            };
            format!(
                "<tr><td>{}</td><td class=\"mut\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}%</td><td class=\"num\">{}</td><td class=\"num\">{visits}</td><td class=\"num\">{}</td></tr>",
                ev(x.g("bot")),
                ev(x.g("op")),
                fmt(x.g("n")),
                mb(x.g("bytes")),
                sec(x.g("ms")),
                ev(x.g("ms_pct")),
                fmt(x.g("sites")),
                if x.g("per_visit").is_null() { muted("") } else { fmt(x.g("per_visit")) }
            )
        })
        .collect();
    let days: String = [1, 7, 30].iter().map(|x| format!("<button type=\"button\" data-cd=\"{x}\" class=\"{}\">{}</button>", when(*x == s.cost_days, "on"), tf("core.unit.days", &[("n", x)]))).collect();
    let since = if d.g("ref_since").on() { tf("bots.cost.since", &[("d", &ev(d.g("ref_since")))]) } else { t("bots.cost.started") };
    put(
        "bt-s-maliyet",
        &format!(
            "<div class=\"panel\"><div class=\"ph wrap\"><h3>{}</h3><span class=\"sub\">{} {since}</span><span class=\"sp\"></span><div class=\"seg sm\" data-costd>{days}</div><button type=\"button\" class=\"btn xs\" data-weekly title=\"{}\">{}</button></div><div class=\"tablewrap tall\">{}</div></div>",
            t("bots.cost.title"),
            tf("bots.cost.sub", &[("n", &d.g("days").f())]),
            t("bots.cost.send_tip"),
            t("bots.cost.send"),
            if rows.is_empty() {
                no_data()
            } else {
                table("", &["", "14%", "90px", "90px", "110px", "70px", "60px", "100px", "100px"], "Bot|bots.h.op|#bots.h.req|#bots.h.band|#bots.h.srv_time|#bots.h.share|#Site|#bots.h.visits|#bots.h.per_visit", &rows)
            }
        ),
    )
}

pub fn health() {
    let s = s();
    let (ov, d) = (s.get("ov"), s.get("saglik"));
    let tot = d.g("total");
    let hours = if d.g("hours").f() > 0.0 { d.g("hours").f() as usize } else { 24 };
    let points = (0..hours)
        .map(|i| {
            let v = |k: &str| tot.g(k).at(i).f();
            let bad = [v("v403"), v("v5"), v("vtmo")];
            (d.g("t0").f() + i as f64 * 3600.0, vec![(v("vn") - bad.iter().sum::<f64>()).max(0.0), bad[0], bad[1], bad[2]])
        })
        .collect();
    set_chart("health", Bars { points, colors: vec![GREEN, RED, PINK, AMBER], labels: vec![t("bots.c.ok"), "403".into(), "5xx".into(), t("bots.hl.tmo")], h: 150.0 });
    let rows: String = d
        .g("sites")
        .arr()
        .iter()
        .map(|x| {
            let (n, bad5, tmo) = (x.g("tot"), nums(x.g("v5")), nums(x.g("vtmo")));
            let at = |l: &[f64], i: usize| l.get(i).copied().unwrap_or(0.0);
            let bad: Vec<f64> = nums(x.g("v403")).iter().enumerate().map(|(i, v)| v + at(&bad5, i) + at(&tmo, i)).collect();
            let cell = |k: &str, c: &'static str| format!("<td class=\"num {}\">{}</td>", if n.g(k).on() { c } else { "mut" }, fmt(n.g(k)));
            format!(
                "<tr><td class=\"clip\">{}</td><td class=\"num\">{}</td>{}{}{}<td class=\"num {}\">{}</td><td>{}</td></tr>",
                ev(x.g("site")),
                fmt(n.g("vn")),
                cell("v403", "c-deny"),
                cell("v5", "c-e5"),
                cell("vtmo", "c-chal"),
                when(x.g("bad_pct").f() >= 5.0, "c-deny"),
                pct(x.g("bad_pct")),
                if bad.iter().any(|v| *v != 0.0) { spark(&bad, RED) } else { format!("<span class=\"mut small\">{}</span>", t("bots.c.no_problem")) }
            )
        })
        .collect();
    let bots: String = ov
        .g("bots")
        .arr()
        .iter()
        .filter(|b| b.g("verifiable").on() && b.g("name").s() != "Googlebot")
        .map(|b| format!("<option value=\"{0}\"{1}>{0}</option>", ev(b.g("name")), when(b.g("name").s() == s.health_bot, " selected")))
        .collect();
    let google = if find("#tabs [data-tab=\"google\"]").is_some() { format!("<button type=\"button\" class=\"lv-x\" data-gotab=\"google\">{}</button>", t("bots.hl.google")) } else { t("bots.hl.google_in") };
    let span: String = [(24, "bots.c.h24"), (168, "bots.c.d7")].iter().map(|(h, l)| format!("<button type=\"button\" data-hh=\"{h}\" class=\"{}\">{}</button>", when(s.health_hours == *h, "on"), t(l))).collect();
    put(
        "bt-s-saglik",
        &format!(
            r#"<div class="panel"><div class="ph wrap"><h3>{}</h3><span class="sub">{}</span><span class="sp"></span><span class="mut small">Googlebot: {google}</span>
<label class="lbl" for="bt-hbot">Bot</label><select class="in sm" id="bt-hbot">{bots}</select><div class="seg sm" role="group" aria-label="{}">{span}</div></div>
<div class="pb"><div class="bt-chart" data-chart="health"></div>{}</div></div>
<div class="panel"><div class="ph"><h3>{}</h3><span class="sub">{}</span></div><div class="tablewrap tall">{}</div></div>"#,
            t("bots.sub.health"),
            t("bots.hl.sub"),
            t("bots.c.period"),
            legend(&[(GREEN, t("bots.c.ok")), (RED, "403".into()), (PINK, "5xx".into()), (AMBER, t("bots.hl.tmo_l"))]),
            t("bots.h.sites"),
            t("bots.hl.sites_sub"),
            if rows.is_empty() {
                empty(&te("bots.hl.empty"))
            } else {
                table(" compact", &["", "72px", "56px", "56px", "64px", "72px", "112px"], "Site|#bots.c.verified|#403|#5xx|#bots.hl.tmo_s|#bots.hl.bad|bots.hl.hourly", &rows)
            }
        ),
    );
    draw_charts()
}

fn kind_tag(k: &str) -> String {
    let (name, cls) = match k {
        "actual" => (t("bots.cf.actual"), "deny"),
        "range" => (t("bots.cf.range"), "chal"),
        "ip" | "cc" | "feed" | "ua" => (t(&format!("bots.cf.{k}")), ""),
        "asn" => ("ASN".into(), ""),
        "rdns" => ("rDNS".into(), ""),
        "abuse" => ("AbuseIPDB".into(), ""),
        "rl" => (t("bots.det.rl"), ""),
        k => (k.into(), ""),
    };
    tag(&name, cls, "")
}
pub fn conflicts() {
    let s = s();
    let d = s.get("cakisma");
    let rows: String = d
        .g("items")
        .arr()
        .iter()
        .filter(|x| s.settled || x.g("suppressed").is_null())
        .map(|x| {
            let sup = x.g("suppressed");
            let ips: Vec<String> = x.g("ips").arr().iter().take(3).map(|ip| ip_link(&ip.text())).collect();
            format!(
                "<tr class=\"{0}\"><td>{1}</td><td class=\"clip\" title=\"{2}\">{2}</td><td class=\"clip\">{3}</td><td class=\"clip\">{4}</td><td class=\"num\">{5}</td><td class=\"num {6}\">{7}</td><td class=\"clip\">{8}</td></tr>",
                when(sup.on(), "undone"),
                kind_tag(x.g("kind").s()),
                ev(x.g("rule")),
                ev(x.g("bot")),
                if ips.is_empty() { DASH.into() } else { ips.join(" ") },
                fmt(x.g("n_ips")),
                if x.g("actual").on() { "c-deny" } else { "mut" },
                fmt(x.g("actual")),
                if sup.on() { format!("<span class=\"mut\">{}</span>", tf("bots.cf.sup", &[("v", &ev(sup))])) } else { format!("<span class=\"c-deny\">{}</span>", t("bots.cf.active")) }
            )
        })
        .collect();
    put(
        "bt-s-cakisma",
        &format!(
            r#"<div class="panel"><div class="ph wrap"><h3>{}</h3><span class="sub">{}</span><span class="sp"></span><label class="chk"><input type="checkbox" id="bt-csup"{}> {}</label></div>
<div class="pb bt-help">{}</div><div class="tablewrap tall">{}</div></div>"#,
            t("bots.cf.title"),
            t("bots.cf.sub"),
            when(s.settled, " checked"),
            tf("bots.cf.show_sup", &[("v", &fmt(d.g("suppressed")))]),
            t("bots.cf.help"),
            if rows.is_empty() {
                empty(&te("bots.cf.none"))
            } else {
                table(" compact", &["96px", "", "14%", "22%", "56px", "64px", "20%"], "bots.h.type|bots.h.rule|Bot|bots.cf.ex_ip|#IP|#bots.cf.n60^bots.cf.n60_tip|bots.h.status", &rows)
            }
        ),
    )
}
