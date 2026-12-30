//! Simple mode · Status: is everything all right, what needs a look, what was done lately.
use super::{recent, tour, *};
use crate::pro::simple::{self as paid, Extras};
use crate::screens;

thread_local! {
    static EL: RefCell<Option<HtmlElement>> = const { RefCell::new(None) };
    static TOURED: Cell<bool> = const { Cell::new(false) };
}

pub struct Status;
impl Tab for Status {
    fn interval(&self) -> i32 {
        10_000
    }
    fn init(&self, el: &HtmlElement) {
        let today = paid::today_panel();
        el.html(&cat!(
            "<div class=\"s-verdict\" id=\"s-verdict\">",
            loading(),
            "</div><div class=\"s-figs\" id=\"s-figs\"></div><div class=\"panel\"><div class=\"ph\"><h3>",
            te("simple.status.decisions"),
            "</h3><span class=\"sub\" id=\"s-decsub\"></span></div><div class=\"pb\" id=\"s-dec\"></div></div><div class=\"",
            pick(today.is_empty(), "", "cols-1-1"),
            "\"><div class=\"panel\"><div class=\"ph\"><h3>",
            te("simple.status.attention"),
            "</h3></div><div id=\"s-att\"></div></div>",
            today,
            "</div><div id=\"s-recent\"></div><div class=\"s-foot\"><button type=\"button\" class=\"btn sm ghost\" id=\"s-tour\">",
            te("simple.tour.again"),
            "</button></div>"
        ));
        recent::mount(&el.must("#s-recent"));
        el.must("#s-tour").on("click", |_| tour::start());
        el.on("click", |e| {
            common_click(&e);
        });
        EL.with_borrow_mut(|x| *x = Some(el.clone()));
    }
    fn refresh(&self, force: bool) -> Option<Job> {
        spawn(recent::refresh());
        Some(Box::pin(refresh(force)))
    }
}

/// One line of "needs a look"; `text` is markup.
struct Item {
    bad: bool,
    text: String,
    go: &'static str,
}
fn items(c: &Value, anoms: &Value, health: &Value, waiting: usize, mode: &str) -> Vec<Item> {
    let mut l = vec![];
    if mode != "normal" {
        l.push(Item { bad: true, text: t(&format!("simple.status.att_mode_{mode}")), go: "" })
    }
    for h in health.arr().iter().filter(|h| h.g("status").s() != "ok") {
        let text = tf("simple.status.att_site", &[("host", &ev(h.g("host"))), ("why", &esc(list_text(h.g("reasons"), "; ")))]);
        l.push(Item { bad: true, text, go: "siteler" })
    }
    for a in anoms.arr().iter().take(5) {
        let text = tf("simple.status.att_spike", &[("host", &ev(a.g("host"))), ("x", &fmt1(a.g("factor"))), ("now", &fmt1(a.g("now_rpm")))]);
        l.push(Item { bad: false, text, go: "saldiri" })
    }
    if waiting > 0 {
        l.push(Item { bad: false, text: tf("simple.status.att_suggest", &[("n", &waiting)]), go: "saldiri" })
    }
    let err = share(c.g("err5").f(), c.g("total").f());
    if err >= 1.0 {
        l.push(Item { bad: true, text: tf("simple.status.att_err", &[("p", &pct(err))]), go: "siteler" })
    }
    l
}

async fn refresh(force: bool) -> Res<()> {
    let mode = async {
        if scoped() {
            return "normal".to_string();
        }
        let m = api("/api/mode").await.map(|m| m.g("mode").text()).unwrap_or_default();
        if m.is_empty() { "normal".into() } else { m }
    };
    let (((st, anoms), (health, mode)), Extras { waiting, compare }) =
        join(join(join(load_stats(force), api("/api/anomalies")), join(api("/api/health"), mode)), paid::extras()).await;
    let (st, Some(bx)) = (st?, EL.with_borrow(|e| e.clone())) else { return Ok(()) };
    let c = st.g("cards");
    let l = items(c, &anoms.unwrap_or_default(), &health.unwrap_or_default(), waiting, &mode);
    let tone = if l.iter().any(|i| i.bad) { "bad" } else { pick(l.is_empty(), "ok", "warn") };
    let v = bx.must("#s-verdict");
    v.set_class_name(&format!("s-verdict {tone}"));
    v.html(&cat!(
        "<span class=\"lamp ",
        tone,
        "\"></span><div><h2>",
        if l.is_empty() { te("simple.status.verdict_ok") } else { tfe("simple.status.verdict_n", &[("n", &l.len())]) },
        "</h2><p>",
        tfe("simple.status.verdict_sub", &[("m", &state().m), ("n", &fmt(c.g("total"))), ("ips", &fmt(c.g("unique_ips")))]),
        "</p></div>"
    ));
    bx.must("#s-figs").html(&figures(c));
    bx.must("#s-dec").html(&decisions(c));
    bx.must("#s-decsub").txt(&tf("simple.status.rules_active", &[("n", &fmt(c.g("bans")))]));
    let row = |i: &Item| {
        cat!(
            "<li class=\"",
            pick(i.bad, "bad", "warn"),
            "\"><span>",
            i.text,
            "</span>",
            when(screens::there(i.go), || cat!("<button type=\"button\" class=\"btn sm\" data-go=\"", i.go, "\">", te("simple.look"), "</button>")),
            "</li>"
        )
    };
    bx.must("#s-att").html(&if l.is_empty() { empty(&t("simple.status.att_none")) } else { cat!("<ul class=\"s-list\">", l.iter().map(row).collect::<String>(), "</ul>") });
    if let Some(html) = compare {
        bx.must("#s-cmp").html(&html)
    }
    if !TOURED.replace(true) {
        tour::maybe_start()
    }
    Ok(())
}
fn figures(c: &Value) -> String {
    let part = |title: String, k: &str, cls: &str| {
        let v = c.g(k);
        card(&title, &fmt(v), &tf("simple.status.share", &[("p", &pct(share(v.f(), c.g("total").f())))]), pick(v.on(), cls, ""))
    };
    cat!(
        card(&te("simple.status.visitors"), &fmt(c.g("total")), &tf("simple.status.per_sec", &[("v", &fmt1(c.g("rps")))]), ""),
        part(te("simple.status.blocked"), "blocked", "deny"),
        part(term("challenge"), "challenged", "chal"),
        part(te("simple.status.errors"), "err5", "e5"),
        card(&term("p95"), &esc(msf(c.g("p95_ms"))), &t("simple.status.speed_sub"), "")
    )
}
fn decisions(c: &Value) -> String {
    let (chal, deny) = (c.g("challenged"), c.g("blocked"));
    let pass = (c.g("total").f() - deny.f() - chal.f()).max(0.0);
    let seg = |n: f64, cls: &str, label: &str| when(n != 0.0, || cat!("<i class=\"", cls, "\" style=\"flex:", n, "\" title=\"", te(label), ": ", fmt(n), "\"></i>"));
    let leg = |cls: &str, label: String, n: String| cat!("<span><i class=\"", cls, "\"></i>", label, " <b>", n, "</b></span>");
    cat!(
        "<div class=\"s-bar\">",
        seg(pass, "ok", "simple.status.passed"),
        seg(chal.f(), "chal", "simple.status.challenged"),
        seg(deny.f(), "deny", "simple.status.blocked"),
        "</div><div class=\"s-leg\">",
        leg("ok", te("simple.status.passed"), fmt(pass)),
        leg("chal", term("challenge"), fmt(chal)),
        leg("deny", te("simple.status.blocked"), fmt(deny)),
        "</div>"
    )
}
