//! Table of sites × countries; a click on a cell bans the country for that site or opens it again.
use super::*;

pub async fn load() -> Res<()> {
    let m = api(&format!("/api/countries/matrix?m={}", state().m)).await?;
    fill_hosts(m.g("hosts"));
    if S_.with_borrow(|s| s.matrix) {
        render(&m)
    }
    Ok(())
}
fn short(h: &str) -> &str {
    let h = h.strip_prefix("www.").unwrap_or(h);
    [".com.tr", ".com", ".net", ".org", ".pro", ".id"].iter().find_map(|x| h.strip_suffix(x)).unwrap_or(h)
}

fn render(m: &Value) {
    f("u-pend").hide(true);
    let (cells, rules, hosts) = (m.g("cells"), m.g("rules"), m.g("hosts").arr());
    let max = max_of(cells.entries().iter().map(|c| c.1.at(0).f()), 1.0);
    let head = each(hosts, |h| h!["<th class=\"u-mh\" title=\"", h, "\"><span>", esc(short(h.s())), "</span></th>"]);
    let rows = each(m.g("ccs").arr(), |c| {
        let cc = c.s();
        let name = esc(cc_name(cc));
        let all = rules.g(&format!("{cc}|"));
        let cls = if all.s() == "deny" { "deny" } else { "chal" };
        let tag = when(all.on(), || h![" <span class=\"tag ", cls, "\">", if cls == "deny" { "ban" } else { "chal" }, "</span>"]);
        let tds = each(hosts, |h| {
            let k = format!("{cc}|{}", h.s());
            let (c, r) = (cells.g(&k), rules.g(&k));
            let tip = if c.on() { tx!("rules.cty.mx_cell", req = fmt(c.at(0)), blk = fmt(c.at(1))) } else { t("rules.cty.mx_empty") };
            let shade = when(c.on(), || format!("background:color-mix(in srgb, var(--acc) {:.0}%, transparent)", 12.0 + 75.0 * (c.at(0).f() / max).sqrt()));
            h![
                "<td class=\"u-cell", when(r.on(), || h![" r-", r]), "\" data-mc=\"", esc(cc), "\" data-mh=\"", h, "\" title=\"", name, " → ", h, ": ", tip, when(r.on(), || h![" · ", t("rules.cty.mx_ban")]), "\" style=\"", shade, "\">",
                when(c.on(), || fmt(c.at(0))), "</td>"
            ]
        });
        h!["<tr><th class=\"u-mc ", when(all.on(), || h!["c-", cls]), "\" title=\"", name, "\">", flag(cc), " ", esc(cc), tag, "</th>", tds, "</tr>"]
    });
    let html = h![
        "<div class=\"pb small mut\">", t("rules.cty.mx_help"), "</div>
<div class=\"tablewrap u-mxw\"><table class=\"tbl compact u-mx\"><thead><tr><th>", t("rules.col.country"), "</th>", head, "</tr></thead><tbody>", rows, "</tbody></table></div>"
    ];
    // the table keeps its scroll place
    let body = f("u-body");
    let at = body.q(".u-mxw").map(|w| (w.scroll_top(), w.scroll_left()));
    swap_html(&body, &html, || {
        if let (Some((y, x)), Some(w)) = (at, body.q(".u-mxw")) {
            w.set_scroll_top(y);
            w.set_scroll_left(x);
        }
    });
}

pub async fn cell_click(td: HtmlElement) {
    let (cc, host, on) = (td.data("mc"), td.data("mh"), td.has_cls("r-deny"));
    if !on && cc == "TR" {
        return toast_err(&tx!("rules.cty.cc_locked", v = "TR"));
    }
    // seen at once; after a failure the table that is read again puts it back
    td.cls("r-deny", !on);
    let r = post("/api/countries/set", &json!({ "ccs": [cc], "state": if on { "open" } else { "deny" }, "host": host })).await;
    match r.map(|r| list(r.g("errors"), "; ")) {
        Ok(e) if e.is_empty() => toast(&tx!(if on { "rules.cty.did.open" } else { "rules.cty.did.deny" }, v = h![cc_name(&cc), " → ", host, ":"])),
        Ok(e) => toast_err(&e),
        Err(e) => toast_err(&e.message),
    }
    let _ = load().await;
}
