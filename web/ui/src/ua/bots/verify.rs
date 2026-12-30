//! Verification queue, sources of the address lists, Telegram alerts, and the HAProxy lines the features need.
use super::table::method;
use super::*;

const NONE: &str = "—";

/// Map files behind a HAProxy feature.
fn maps_of(f: &str) -> &'static [&'static str] {
    match f {
        "challenge" => &["bot_chal", "bot_ver"],
        "host" => &["bot_host", "bot_ua", "bot_ver"],
        "rl" => &["bot_rl", "bot_ua"],
        "path" => &["bot_path", "bot_ua"],
        "fake" => &["bot_fake", "bot_ua"],
        "sched" | "deny" => &["ua_deny"],
        "allow" => &["bot_allow"],
        _ => &[],
    }
}
/// The lines to add by hand, with a comment on where each block belongs.
fn snippet(sn: &Value) -> String {
    let block = |key: &str, lines: &str| format!("# {}\n{}", t(key), join(sn.g(lines).arr(), "\n"));
    let layers: Vec<String> = sn
        .g("layers")
        .arr()
        .iter()
        .map(|l| {
            let act = if l.g("act").on() { format!(", \"act\": \"{}\"", l.g("act").text()) } else { String::new() };
            let lines: Vec<String> = l.g("lines").arr().iter().map(|x| format!("   {x}")).collect();
            format!("{{\"id\": \"{}\", \"label\": \"{}\", \"kind\": \"{}\"{act},\n \"lines\": [\n{}],\n \"desc\": {}}},", l.g("id").text(), l.g("label").text(), l.g("kind").text(), lines.join(",\n"), l.g("desc"))
        })
        .collect();
    [
        block("bots.snip.pre", "pre"),
        format!("# {}\n{}", t("bots.snip.layers"), layers.join("\n")),
        block("bots.snip.after_rl", "after_ratelimit"),
        block("bots.snip.chal", "challenge"),
        block("bots.snip.post", "post"),
        block("bots.snip.deny", "deny_429"),
        block("bots.snip.end", "table"),
    ]
    .join("\n\n")
}
fn queue_html(q: &Value) -> String {
    let n = |k: &str| q.g(k).f();
    let (last, err) = (q.g("last_check"), q.g("last_error"));
    let l = [
        readout(&t("bots.h.pending_u"), &fmt(q.g("pending")), &tf("bots.vf.inflight", &[("v", &fmt(q.g("inflight")))]), ""),
        readout(&t("bots.vf.retry"), &fmt(q.g("retry")), &t("bots.vf.retry_s"), when(n("retry") != 0.0, "warn")),
        readout(&t("bots.vf.h1"), &fmt(q.g("checks_1h")), &tf("bots.vf.h1_s", &[("a", &fmt(q.g("ok_1h"))), ("b", &fmt(q.g("fake_1h")))]), ""),
        readout(&t("bots.vf.err1"), &fmt(n("errors_1h") + n("retry_1h")), &if err.on() { ago(q.g("last_error_ts")) } else { t("bots.c.none") }, when(n("errors_1h") != 0.0, "bad")),
        readout(&t("bots.vf.avg"), &if q.g("avg_ms").is_null() { NONE.into() } else { sec(q.g("avg_ms")) }, &t("bots.vf.avg_s"), ""),
        readout(&t("bots.vf.last"), &if last.on() { esc(ago(last)) } else { NONE.into() }, &tf("bots.vf.cache", &[("n", &n("cache")), ("v", &fmt(q.g("cache")))]), ""),
    ];
    format!(
        "<div class=\"panel\"><div class=\"ph\"><h3>{}</h3><span class=\"sub\">{}</span></div><div class=\"readouts bt-qro\">{}</div>{}</div>",
        t("bots.ro.queue"),
        t("bots.vf.q_sub"),
        l.concat(),
        if err.on() { format!("<div class=\"pb mut small\">{}</div>", tf("bots.vf.last_err", &[("v", &ev(err))])) } else { String::new() }
    )
}
fn feed_row(f: &Value) -> String {
    let link = |href: &Value, text: String| format!("<a href=\"{0}\" target=\"_blank\" rel=\"noopener noreferrer\" title=\"{0}\">{text}</a>", ev(href));
    let host = |u: &Value| web_sys::Url::new(u.s()).map(|x| x.hostname()).unwrap_or_else(|_| u.text());
    let (urls, made, at) = (f.g("urls").arr(), f.g("created"), f.g("updated"));
    let mut names: Vec<String> = f.g("rdns").arr().iter().map(Jx::text).chain([f.g("asn").text()]).collect();
    names.retain(|x| !x.is_empty());
    let names = if names.is_empty() { NONE.into() } else { esc(names.join(", ")) };
    let date = if made.on() {
        esc(made.text().chars().take(10).collect::<String>())
    } else if !f.g("static").arr().is_empty() {
        te("bots.vf.static")
    } else {
        NONE.into()
    };
    let fresh = if at.on() {
        esc(ago(at))
    } else if urls.is_empty() {
        NONE.into()
    } else {
        format!("<span class=\"mut\">{}</span>", t("bots.rob.not_yet"))
    };
    let source = if !urls.is_empty() {
        urls.iter().map(|u| link(u, esc(host(u)))).collect::<Vec<_>>().join(", ")
    } else if f.g("doc").on() {
        link(f.g("doc"), t("bots.vf.doc"))
    } else {
        DASH.into()
    };
    format!(
        "<tr><td><b>{name}</b></td><td>{}</td><td class=\"clip mono small\" title=\"{names}\">{names}</td><td class=\"num\">{}</td><td class=\"clip small\" title=\"{}\">{date}</td><td class=\"{}\">{fresh}{}</td><td class=\"clip small\">{source}</td><td class=\"r\">{}</td></tr>",
        esc(method(f.g("method").s(), false).unwrap_or_else(|| f.g("method").text())),
        if f.g("n").on() { fmt(f.g("n")) } else { NONE.into() },
        ev(made),
        when(f.g("age_h").f() > 48.0, "c-chal"),
        if f.g("err").on() { format!(" <span class=\"c-deny\" title=\"{}\">{}</span>", ev(f.g("err")), t("bots.vf.err")) } else { String::new() },
        if urls.is_empty() { String::new() } else { format!("<button type=\"button\" class=\"btn xs ghost\" data-fref=\"{}\">{}</button>", ev(f.g("name")), t("bots.vf.refresh")) },
        name = ev(f.g("name")),
    )
}
fn alerts_html(d: &Value) -> String {
    let al = d.g("settings");
    let chk = |k: &str, l: &str| format!("<label class=\"chk\"><input type=\"checkbox\" name=\"{k}\"{}> {}</label>", when(al.g(k).on(), " checked"), t(l));
    let num = |k: &str, l: &str, max: &str| format!("<label>{}</label><input class=\"in sm num\" type=\"number\" min=\"1\"{max} name=\"{k}\" value=\"{}\">", t(l), al.g(k).f());
    let rows: String = d
        .g("recent")
        .arr()
        .iter()
        .rev()
        .map(|r| {
            let text = r.g("text").text();
            let state = match r.g("ok").as_bool() {
                Some(true) => tag(&t("bots.vf.sent"), "ok", ""),
                Some(false) => tag(&t("bots.vf.unsent"), "deny", &r.g("err").text()),
                None => tag(&t("bots.vf.sending"), "", ""),
            };
            format!("<tr><td title=\"{}\">{}</td><td class=\"clip\" title=\"{}\">{}</td><td>{state}</td></tr>", esc(dtf(r.g("ts"))), esc(ago(r.g("ts"))), esc(&text), esc(text.lines().next().unwrap_or("")))
        })
        .collect();
    format!(
        r#"<div class="panel"><div class="ph"><h3>{}</h3><span class="sub">{}</span></div><form class="pb bt-alf" id="bt-alf">{}{}{}<div class="bt-frm">{}{}</div>{}<div class="bt-frm">{}{}</div>
<div class="btnrow"><button class="btn pri" type="submit">{}</button><span class="mut small">{}</span></div></form><div class="tablewrap">{}</div></div>"#,
        t("bots.vf.tg"),
        t("bots.vf.tg_sub"),
        chk("enabled", "bots.vf.tg_on"),
        chk("new_ai", "bots.vf.tg_ai"),
        chk("googlebot", "bots.vf.tg_gb"),
        num("gb_min", "bots.vf.min", ""),
        num("gb_pct", "bots.vf.rate", " max=\"100\""),
        chk("fake_wave", "bots.vf.wave"),
        num("wave_ips", "bots.vf.min_ip", ""),
        num("wave_min", "bots.vf.in_min", " max=\"1440\""),
        t("common.save"),
        t("bots.vf.tg_txt"),
        if rows.is_empty() { empty(&t("bots.vf.no_alert")) } else { table(" compact", &["84px", "", "72px"], "bots.h.time|bots.vf.alert|bots.h.status", &rows) }
    )
}
fn haproxy_html(hap: &Value) -> String {
    let maps = hap.g("maps");
    let rows: String = hap
        .g("features")
        .entries()
        .into_iter()
        .map(|(f, v)| {
            let files: Vec<&str> = maps.entries().into_iter().map(|x| x.0).filter(|m| maps_of(f).contains(m)).collect();
            let state = match v.as_bool() {
                Some(true) => tag(&t("bots.vf.on"), "ok", ""),
                Some(false) => tag(&t("bots.vf.missing"), "chal", ""),
                None => tag(&t("bots.vf.unknown"), "", ""),
            };
            format!("<tr><td>{}</td><td class=\"clip mono small\">{}</td><td>{state}</td></tr>", esc(feature(f)), esc(files.join(", ")))
        })
        .collect();
    format!(
        r##"<div class="panel"><div class="ph"><h3>{}</h3><span class="sub">{}</span></div><div class="pb">{}<p class="mut small">{}</p>
<div class="tx-copy"><pre class="tx-pre bt-snip" id="bt-snip">{}</pre><button type="button" class="btn xs" data-copy="#bt-snip">{}</button></div></div></div>"##,
        t("bots.vf.hap"),
        t(if hap.g("runtime").on() { "bots.vf.rt_ok" } else { "bots.vf.rt_no" }),
        table(" compact", &["", "30%", "96px"], "bots.vf.feature|bots.vf.map|bots.h.status", &rows),
        t("bots.vf.hap_txt"),
        esc(snippet(hap.g("snippet"))),
        t("bots.c.copy")
    )
}
pub fn render() {
    let s = s();
    let feeds: String = s.get("feeds").arr().iter().map(feed_row).collect();
    let html = format!(
        r#"{}<div class="panel"><div class="ph wrap"><h3>{}</h3><span class="sub">{}</span><span class="sp"></span><button type="button" class="btn xs" data-fref="">{}</button></div><div class="tablewrap tall">{}</div></div>
<div class="cols-1-1">{}{}</div>"#,
        queue_html(s.get("ov").g("queue")),
        t("bots.vf.m_title"),
        t("bots.vf.m_sub"),
        t("bots.vf.refresh_all"),
        table(" compact", &["14%", "16%", "20%", "64px", "15%", "13%", "", "64px"], "Bot|bots.vf.method|rDNS / ASN|#bots.vf.prefix|bots.vf.list_date|bots.vf.updated|bots.h.source|", &feeds),
        alerts_html(&s.get("alerts")),
        haproxy_html(&s.get("hap"))
    );
    put("bt-s-dogrulama", &html)
}
pub async fn save_alerts(form: HtmlElement) {
    let mut body = json!({});
    for x in form.qa("input[name]") {
        let v = if x.attr("type").as_deref() == Some("checkbox") { x.checked().into() } else { json!(x.val().parse::<i64>().unwrap_or(0)) };
        body[x.attr("name").unwrap_or_default()] = v;
    }
    match post_ok("/api/bots/alerts", &body, "bots.c.err_save").await {
        Ok(_) => toast(&t("bots.set.alerts_saved")),
        Err(e) => toast_err(&e.message),
    }
}
