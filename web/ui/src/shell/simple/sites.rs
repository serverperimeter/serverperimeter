//! Simple mode · Sites: a card for every site, those with problems first.
use super::*;

thread_local! {
    static EL: RefCell<Option<HtmlElement>> = const { RefCell::new(None) };
}

pub struct Sites;
impl Tab for Sites {
    fn interval(&self) -> i32 {
        15_000
    }
    fn init(&self, el: &HtmlElement) {
        el.html(&cat!("<div class=\"s-sites\" id=\"s-sites\">", loading(), "</div>"));
        EL.with_borrow_mut(|x| *x = el.q("#s-sites"));
    }
    fn refresh(&self, force: bool) -> Option<Job> {
        Some(Box::pin(async move {
            let (health, st) = join(api("/api/health"), load_stats(force)).await;
            let st = st?;
            let html = match &health {
                Err(_) => load_failed(),
                Ok(h) => {
                    let mut rows: Vec<&Value> = h.arr().iter().collect();
                    rows.sort_by(|a, b| ok(a).cmp(&ok(b)).then(b.g("rps").f().total_cmp(&a.g("rps").f())));
                    if rows.is_empty() { super::super::no_sites().await } else { rows.iter().map(|h| site(h, &st)).collect() }
                }
            };
            if let Some(bx) = EL.with_borrow(|x| x.clone()) {
                bx.html(&html)
            }
            Ok(())
        }))
    }
}
fn ok(h: &Value) -> bool {
    h.g("status").s() == "ok"
}
fn site(h: &Value, st: &Value) -> String {
    let host = h.g("host").text();
    let (good, href) = (ok(h), format!("#site?h={}", encode(&host)));
    let why: String = h.g("reasons").arr().iter().map(|r| cat!("<li>", ev(r), "</li>")).collect();
    cat!(
        "<div class=\"s-site ",
        pick(good, "", "bad"),
        "\"><div class=\"h\"><span class=\"lamp ",
        pick(good, "ok", "bad"),
        "\"></span><b><a href=\"",
        href,
        "\">",
        esc(&host),
        "</a></b><span class=\"tag ",
        pick(good, "ok", "deny"),
        "\">",
        te(pick(good, "simple.sites.ok", "simple.sites.problem")),
        "</span></div><dl><dt>",
        te("simple.sites.visitors"),
        "</dt><dd>",
        fmt(site_traffic(st, &host).n),
        " <span class=\"mut\">",
        tfe("simple.status.per_sec", &[("v", &fmt1(h.g("rps")))]),
        "</span></dd><dt>",
        term("p95"),
        "</dt><dd>",
        esc(msf(h.g("p95"))),
        "</dd><dt>",
        te("simple.status.errors"),
        "</dt><dd class=\"",
        pick(h.g("err5_pct").f() >= 1.0, "c-deny", ""),
        "\">",
        pct(h.g("err5_pct")),
        "</dd></dl>",
        when(!why.is_empty(), || cat!("<ul class=\"small\">", why, "</ul>")),
        "<a class=\"btn sm s-open\" href=\"",
        href,
        "\" aria-label=\"",
        tfe("simple.sites.open_of", &[("host", &host)]),
        "\">",
        te("simple.sites.open"),
        "</a></div>"
    )
}
