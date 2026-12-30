//! robots.txt: violations, the files of the sites, and a draft with the bot policies written in.
use super::*;

pub fn render() {
    let s = s();
    let (ov, d) = (s.get("ov"), s.get("robots"));
    let enforce = d.g("settings").g("enforce").on();
    let viol: String = d
        .g("violations")
        .arr()
        .iter()
        .map(|v| {
            let paths = v.g("paths").arr();
            format!(
                "<tr><td>{}{}</td><td class=\"clip\">{}</td><td class=\"num c-chal\">{}</td><td>{}</td><td class=\"clip mono small\" title=\"{}\">{}</td><td>{}</td></tr>",
                ev(v.g("bot")),
                if v.g("verifiable").on() { String::new() } else { format!(" <span class=\"mut small\">{}</span>", t("bots.rob.unver")) },
                ev(v.g("site")),
                fmt(v.g("n")),
                ev(v.g("last_day")),
                esc(join(paths, "\n")),
                esc(join(paths, "  ")),
                if v.g("enforced").on() { tag(&t("bots.rob.enforced"), "deny", "") } else { tag(&t("bots.rob.watched"), "", "") }
            )
        })
        .collect();
    let mut sites = String::new();
    let mut picks = String::new();
    for x in d.g("sites").arr() {
        let site = x.g("site").s();
        let on = site == s.robots_site;
        picks += &format!("<option value=\"{0}\"{1}>{0}</option>", esc(site), when(on, " selected"));
        let at = x.g("fetched");
        sites += &format!(
            "<tr class=\"{}\"><td class=\"clip\"><button type=\"button\" class=\"lv-x\" data-rgen=\"{1}\" title=\"{2}\">{1}</button>{3}</td><td>{4}</td><td class=\"num\">{5}</td><td class=\"num\">{6}</td><td title=\"{7}\">{8}</td></tr>",
            when(on, "tx-on"),
            esc(site),
            t("bots.rob.gen_tip"),
            if x.g("err").on() { format!(" <span class=\"c-deny small\" title=\"{}\">⚠ {}</span>", ev(x.g("err")), ev(x.g("status"))) } else { String::new() },
            match x.g("src").s() {
                "docroot" => te("bots.rob.file"),
                "http" => "HTTP".into(),
                _ => "—".into(),
            },
            fmt(x.g("groups")),
            fmt(x.g("rules")),
            if at.on() { esc(dtf(at)) } else { String::new() },
            if at.on() { esc(ago(at)) } else { te("bots.rob.not_yet") }
        );
    }
    if sites.is_empty() {
        sites = format!("<tr><td colspan=\"5\">{}</td></tr>", empty(&te("bots.rob.none")));
    }
    let off = enforce && ov.g("integration").g("features").g("path") == &Value::Bool(false);
    put(
        "bt-s-robots",
        &format!(
            r#"<div class="panel"><div class="ph wrap"><h3>{title}</h3><span class="sub">{sub}</span><span class="sp"></span>
<label class="chk" title="{enf_tip}"><input type="checkbox" id="bt-renf"{on}> {enf}</label>{off}<span class="mut small">{pairs}</span></div><div class="tablewrap">{viol}</div></div>
<div class="cols-1-1"><div class="panel"><div class="ph wrap"><h3>{files}</h3><span class="sub">{files_sub}</span><span class="sp"></span><button type="button" class="btn xs" data-rref>{refresh}</button></div><div class="tablewrap tall">{sites}</div></div>
<div class="panel"><div class="ph wrap"><h3>{gen_}</h3><span class="sub">{gen_sub}</span><span class="sp"></span><select class="in sm" id="bt-rsite" aria-label="Site"><option value="">{pick}</option>{picks}</select></div><div class="pb" id="bt-rgen">{draft}</div></div></div>"#,
            title = t("bots.rob.title"),
            sub = tf("bots.rob.sub", &[("v", &fmt(d.g("days")))]),
            enf_tip = t("bots.rob.enf_tip"),
            on = when(enforce, " checked"),
            enf = t("bots.rob.enf"),
            off = if off { tag(&t("bots.cfg.inactive"), "chal", &t("bots.rob.enf_off_tip")) } else { String::new() },
            pairs = if enforce { tf("bots.rob.pairs", &[("v", &fmt(d.g("enforced_pairs")))]) } else { String::new() },
            viol = if viol.is_empty() { empty(&te("bots.rob.no_viol")) } else { table(" compact", &["16%", "18%", "64px", "84px", "", "96px"], "Bot|Site|#bots.rob.viol|bots.rob.last_day|bots.rob.examples|bots.h.status", &viol) },
            files = t("bots.rob.files"),
            files_sub = t("bots.rob.files_sub"),
            refresh = t("bots.rob.refresh"),
            sites = table(" compact", &["", "64px", "56px", "64px", "84px"], "Site|bots.h.source|#bots.rob.group|#bots.h.rules|bots.rob.fetched", &sites),
            gen_ = t("bots.rob.gen"),
            gen_sub = t("bots.rob.gen_sub"),
            pick = t("bots.rob.pick"),
            draft = draft_html(&s.get("draft")),
        ),
    )
}
fn draft_html(g: &Value) -> String {
    if !g.on() {
        return format!("<span class=\"mut\">{}</span>", t("bots.rob.pick2"));
    }
    let managed = g.g("managed").arr();
    let src = match g.g("current_src").s() {
        "docroot" => "docroot",
        "http" => "HTTP",
        _ => "—",
    };
    let status = g.g("current_status");
    let src = if status.on() && status.f() != 200.0 { format!("{src} · HTTP {}", ev(status)) } else { src.into() };
    format!(
        r##"<p class="mut small">{} {}</p><div class="tx-copy"><pre class="tx-pre" id="bt-rg-out">{}</pre><button type="button" class="btn xs" data-copy="#bt-rg-out">{}</button></div>
<details><summary class="mut small">{}</summary><pre class="tx-pre">{}</pre></details>"##,
        t("bots.rob.g_txt"),
        if managed.is_empty() { t("bots.rob.g_none") } else { tf("bots.rob.g_managed", &[("v", &esc(join(managed, ", ")))]) },
        ev(g.g("generated")),
        t("bots.c.copy"),
        tf("bots.rob.g_cur", &[("v", &src)]),
        if g.g("current").on() { ev(g.g("current")) } else { te("bots.rob.g_empty") }
    )
}
/// Shows the draft of a site; "" closes it.
pub async fn choose(site: String) {
    set(|s| s.robots_site = site.clone());
    if site.is_empty() {
        keep("draft", Value::Null);
    }
    render();
    load_draft(site).await
}
pub async fn load_draft(site: String) {
    if site.is_empty() {
        return;
    }
    let r = api(&format!("/api/bots/robots/gen?site={}", encode(&site))).await;
    if s().robots_site != site {
        return;
    }
    match r {
        Ok(d) => {
            put("bt-rgen", &draft_html(&d));
            keep("draft", d)
        }
        Err(e) => put("bt-rgen", &failed(&e)),
    }
}
pub async fn enforce(x: HtmlElement) {
    let on = x.checked();
    if on && !confirm_box(&t("bots.rob.q"), &format!("<p>{}</p>", t("bots.rob.q_body")), &t("bots.rob.q_ok"), true).await {
        return x.set_checked(false);
    }
    match post_ok("/api/bots/robots/settings", &json!({ "enforce": on }), "bots.c.err_save").await {
        Ok(r) => {
            toast(&if on { tf("bots.rob.on", &[("v", &fmt(r.g("pairs")))]) } else { t("bots.rob.off") });
            load("robots")
        }
        Err(e) => {
            x.set_checked(!on);
            toast_err(&e.message)
        }
    }
}
