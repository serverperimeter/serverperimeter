//! Sites: the list in Settings → General and what site screens show while they are empty. Source: /api/sites
use super::super::{is_admin, kit::*};
use super::*;

#[derive(Default)]
struct S {
    el: Option<HtmlElement>,
}
section_state!(S);

/// Why a site screen is empty and what can be done. An account limited to some sites may not read the list: nothing is asked.
pub async fn no_sites() -> String {
    let d = if scoped() { None } else { api("/api/sites").await.ok().filter(|d| !d.is_null()) };
    let Some(d) = d else { return empty(&t("simple.sites.none")) };
    let (n, adm) = (d.g("sites").arr().len(), is_admin());
    let quiet = n > 0;
    let link = if !adm {
        String::new()
    } else if quiet {
        cat!("<a class=\"btn sm\" href=\"/setup\">", te("product.setup_link"), "</a>")
    } else {
        cat!("<a class=\"btn sm pri\" href=\"#ayarlar?s=general\">", te("simple.sites.add"), "</a>")
    };
    cat!(
        "<div class=\"empty no-sites\"><p><b>",
        if quiet { tfe("simple.sites.quiet", &[("n", &n)]) } else { te("simple.sites.unknown") },
        "</b></p><p>",
        te(pick(quiet, "simple.sites.quiet_sub", "simple.sites.unknown_sub")),
        when(!quiet && !adm, || format!(" {}", te("simple.sites.unknown_ask"))),
        "</p>",
        link,
        "</div>"
    )
}

pub fn mount(el: &HtmlElement) {
    set(|s| s.el = Some(el.clone()));
    el.on("submit", |e| {
        e.prevent_default();
        if is_admin() {
            spawn(save())
        }
    });
}
pub async fn refresh() -> Res<()> {
    let d = api("/api/sites").await?;
    if st(|s| s.el.clone()).is_some_and(|e| e.q(":focus").is_none()) {
        render(&d)
    }
    Ok(())
}

fn render(d: &Value) {
    let Some(el) = st(|s| s.el.clone()) else { return };
    let (sites, adm) = (d.g("sites").arr(), is_admin());
    let n = sites.len();
    let names = when(n > 0, || cat!("<details><summary>", te("product.sites.names"), "</summary><div class=\"small mono\">", sites.iter().map(ev).collect::<Vec<_>>().join("<br>"), "</div></details>"));
    let source = d.g("source").s();
    if source == "cpanel" {
        return el.html(&cat!("<p>", tfe("product.sites.cpanel", &[("n", &n)]), "</p>", names));
    }
    el.html(&cat!(
        "<form><label class=\"lbl-block\" for=\"p-sl\">",
        te("product.sites.label"),
        "</label><textarea class=\"in mono\" id=\"p-sl\" rows=\"6\" spellcheck=\"false\" autocapitalize=\"off\" placeholder=\"example.com&#10;shop.example.com\" aria-describedby=\"p-slh\"",
        pick(adm, "", " disabled"),
        ">",
        esc(list_text(d.g("list"), "\n")),
        "</textarea><div class=\"hint\" id=\"p-slh\">",
        tfe("product.sites.hint", &[("days", &d.g("days").text())]),
        "</div><div class=\"btnrow\">",
        if adm { cat!("<button type=\"submit\" class=\"btn pri\">", te("common.save"), "</button>") } else { cat!("<span class=\"sub\">", te("product.admin_only"), "</span>") },
        "</div></form><p>",
        tfe(&format!("product.sites.from_{source}"), &[("n", &n)]),
        "</p>",
        names,
        "<div class=\"hint\">",
        te("product.sites.limits"),
        "</div>"
    ));
}
async fn save() {
    match post("/api/sites", &json!({ "list": part("#p-sl").val() })).await {
        Ok(d) => {
            render(&d);
            toast(&t("product.sites.saved"))
        }
        Err(e) => toast_err(&e.message),
    }
}
