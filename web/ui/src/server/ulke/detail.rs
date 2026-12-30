//! Report of a country: what its requests were, its networks, sites, addresses and paths.
use super::*;

pub async fn open(cc: String, silent: bool) -> Res<()> {
    let host = S_.with_borrow_mut(|s| {
        s.detail = cc.clone();
        s.host.clone()
    });
    let bx = f("u-detail");
    bx.hide(false);
    if !silent {
        bx.html(&empty(&t("common.loading")));
    }
    let d = api(&format!("/api/countries/{}?{}", encode(&cc), scope(&host))).await?;
    // closed, or another country was opened meanwhile
    let html = S_.with_borrow(|s| (s.detail == cc).then(|| markup(&cc, s.item(&cc).unwrap_or(&Value::Null), &d, &host)));
    if let Some(html) = html {
        bx.html(&html)
    }
    Ok(())
}

fn markup(cc: &str, r: &Value, d: &Value, host: &str) -> String {
    let n = r.g("n").f();
    let bar = |l: &str, k: &str, cls: &str, tip: &str| {
        let v = r.g(k).f();
        let p = 100.0 * v / n.max(1.0);
        let l = if l.contains('.') { t(l) } else { l.into() };
        h![
            "<div class=\"u-kb\" title=\"", when(!tip.is_empty(), || te(tip)), "\"><span>", l, "</span><span class=\"u-kbar\"><i class=\"", cls, "\" style=\"width:", format!("{:.1}", p.min(100.0)), "%\"></i></span><span class=\"num\">",
            fmt(v), " <span class=\"mut small\">", pct(p), "</span></span></div>"
        ]
    };
    let (real, post) = (r.g("real").f(), r.g("post").f());
    let verdict = if real + post > 0.0 {
        tx!("rules.cty.verdict_ok", real = fmt(real), post = fmt(post))
    } else {
        t(if n > 0.0 { "rules.cty.verdict_bad" } else { "rules.cty.verdict_none" })
    };
    let head = h![
        "<div class=\"ph wrap\"><h3>", flag(cc), " ", esc(cc_name(cc)), " <span class=\"mut mono\">", esc(cc), "</span></h3>",
        when(n > 0.0, || h!["<span class=\"tag ", risk(r.g("score")), "\">", tx!("rules.cty.risk", v = r.g("score")), "</span>"]), "
<span class=\"sub\">", tx!("rules.last_min", m = state().m), when(!host.is_empty(), || h![" · ", esc(host)]), " · ", tx!("rules.n_req", n = fmt(n)), " · ", fmt(r.g("ips").f()), " IP · ",
        tx!("rules.cty.rpi", v = fmt(r.g("rpi").f())), "</span><span class=\"sp\"></span>
<button type=\"button\" class=\"btn ghost xs\" data-dx=\"close\">", t("common.close"), "</button></div>"
    ];
    let report = h![
        "<div><h4>", t("rules.cty.report"), "</h4>",
        bar("rules.col.blocked", "blocked", "deny", "rules.cty.b_blocked_tip"),
        bar("Challenge", "chal", "chal", ""),
        bar("Bot", "bot", "chal", "rules.cty.b_bot_tip"),
        bar("rules.cty.b_fake", "fake", "deny", ""),
        bar("rules.cty.b_empty", "empty", "deny", ""),
        bar("rules.cty.b_threat", "threat", "deny", "rules.cty.b_threat_tip"),
        bar("rules.cty.b_4xx", "e4", "chal", "rules.cty.b_4xx_tip"),
        bar("rules.cty.b_real", "real", "ok", "rules.cty.b_real_tip"),
        bar("rules.cty.b_post", "post", "ok", "rules.cty.b_post_tip"),
        "<p class=\"small\">", verdict, "</p>",
        when(r.g("state").s() == "shadow", || {
            h!["<p class=\"small\">", tx!("rules.cty.shadow_rep", req = fmt(r.g("pass_n")), ips = fmt(r.g("pass_ips")), real = fmt(r.g("pass_real"))), "</p>"]
        }),
        "<h4>", t("rules.cty.h_status"), "</h4><div class=\"small\">",
        joined(d.g("status").entries(), " ", |(k, v)| h!["<span class=\"tag ", if matches!(k, "5xx" | "4xx") { "chal" } else { "mut" }, "\">", esc(k), " ", fmt(v), "</span>"]),
        "</div><h4>", t("rules.cty.h_cats"), "</h4><div class=\"small\">",
        joined(d.g("cats").arr(), " ", |x| h!["<span class=\"tag mut\">", esc(crate::ua::cat_label(x.at(0).s())), " ", fmt(x.at(1)), "</span>"]), "</div></div>"
    ];
    let asns = each(d.g("asns").arr(), |a| {
        let sug = a.g("suggest").on();
        h![
            "<tr", pick(sug, " class=\"u-sug\""), "><td class=\"mono\">", a.g("asn"), "</td><td class=\"ell\" title=\"", a.g("name"), "\">", a.g("name"), when(sug, || h![" <span class=\"tag deny\">", t("rules.cty.suggest"), "</span>"]), "</td>
<td class=\"num\">", fmt(a.g("n")), "</td><td class=\"num\">", fmt(a.g("blocked")), "</td><td class=\"num c-ok\">", fmt(a.g("real")), "</td>
<td><button type=\"button\" class=\"btn xs ghost\" data-asn=\"", a.g("asn"), "\">", t("rules.cty.ban_asn"), "</button></td></tr>"
        ]
    });
    let small = |rows: String| h!["<table class=\"tbl compact\"><tbody>", rows, "</tbody></table>"];
    let num = |k: &str| h!["#", t(k)];
    h![
        head, "<div class=\"u-dg\">", report, "
<div><h4>", t("rules.cty.h_asn"), " <span class=\"mut small\">", t("rules.cty.h_asn_sub"), "</span></h4>
<div class=\"tablewrap\"><table class=\"tbl compact\"><colgroup><col style=\"width:80px\"><col><col style=\"width:50px\"><col style=\"width:50px\"><col style=\"width:50px\"><col style=\"width:84px\"></colgroup>",
        thead(&["ASN", &t("rules.col.name"), &num("rules.cty.c_req"), &num("rules.cty.c_blk"), &num("rules.cty.c_real"), ""]), "<tbody>", asns, "</tbody></table></div></div>
<div><h4>", t("rules.cty.h_sites"), "</h4>", small(each(d.g("hosts").arr(), |x| h!["<tr><td class=\"ell\">", esc(host_name(x.at(0))), "</td><td class=\"num\">", fmt(x.at(1)), "</td></tr>"])), "
<h4>", t("rules.cty.h_ips"), "</h4>", small(joined(d.g("ips").arr().iter().take(12), "", |x| h!["<tr><td>", ipl(x.at(0)), "</td><td class=\"num\">", fmt(x.at(1)), "</td></tr>"])), "
<h4>", t("rules.cty.h_paths"), "</h4>",
        small(joined(d.g("paths").arr().iter().take(10), "", |x| h!["<tr><td class=\"ell mono small\" title=\"", x.at(0), "\">", x.at(0), "</td><td class=\"num\">", fmt(x.at(1)), "</td></tr>"])), "</div></div>"
    ]
}

pub fn on_click(e: Event) {
    if e.hit("[data-dx]").is_some() {
        S_.with_borrow_mut(|s| s.detail.clear());
        return f("u-detail").hide(true);
    }
    let Some(b) = e.hit("[data-asn]") else { return };
    // elsewhere data-asn opens the network's panel (click handler of the page); here it is the ban button
    e.stop_propagation();
    e.prevent_default();
    run(ban(b));
}
async fn ban(b: HtmlElement) -> Res<()> {
    let asn = b.data("asn");
    if !confirm_box(&tx!("rules.cty.asn_q", v = asn), &h!["<p>", t("rules.cty.asn_body"), "</p>"], &t("rules.cty.asn_ok"), false).await {
        return Ok(());
    }
    let cc = S_.with_borrow(|s| s.detail.clone());
    post_ok("/api/ban", &json!({ "kind": "asn", "value": asn, "note": format!("ülke karnesi: {cc}") }), "rules.err.failed").await?;
    toast(&tx!("rules.cty.did.deny", v = asn));
    b.disable(true);
    Ok(())
}
