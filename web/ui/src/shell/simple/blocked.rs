//! Simple mode · Blocked and allowed: ask about an address, the rules that block, and what is let through (allowed.rs).
use super::preview::tag_of;
use super::{allowed, decide, *};
use web_sys::{ScrollBehavior, ScrollIntoViewOptions, ScrollLogicalPosition};

const FIRST: usize = 100;
const STEP: usize = 200;

struct S {
    el: Option<HtmlElement>,
    q: String,
    shown: usize,
}
thread_local! {
    static S_: RefCell<S> = const { RefCell::new(S { el: None, q: String::new(), shown: FIRST }) };
}
/// Text the lists are filtered by, lower case.
pub fn query() -> String {
    S_.with_borrow(|s| s.q.clone())
}
pub fn part(sel: &str) -> Option<HtmlElement> {
    S_.with_borrow(|s| s.el.clone())?.q(sel)
}

pub struct Blocked;
impl Tab for Blocked {
    fn interval(&self) -> i32 {
        30_000
    }
    fn init(&self, el: &HtmlElement) {
        el.html(&cat!(
            "<div class=\"panel\"><div class=\"ph\"><h3>",
            te("simple.blocked.ask"),
            "</h3></div><form class=\"pb s-ask\" id=\"s-ask\"><input class=\"in mono\" id=\"s-askip\" placeholder=\"203.0.113.7\" spellcheck=\"false\" autocapitalize=\"off\" aria-label=\"IP\">\n<button type=\"submit\" class=\"btn pri\">",
            te("simple.decide.open"),
            "</button><span class=\"sub\">",
            te("simple.blocked.ask_sub"),
            "</span></form></div><div class=\"panel\"><div class=\"ph wrap\"><h3>",
            te("simple.blocked.list"),
            "</h3><span class=\"sub\" id=\"s-bsub\"></span><span class=\"sp\"></span><button type=\"button\" class=\"btn sm ghost\" id=\"s-ajump\" hidden></button><input class=\"in\" type=\"search\" id=\"s-bq\" placeholder=\"",
            te("simple.blocked.filter"),
            "\" aria-label=\"",
            te("simple.blocked.filter"),
            "\"></div><div id=\"s-bans\"></div></div><div class=\"panel\" id=\"s-apanel\"><div class=\"ph wrap\"><h3>",
            te("simple.allowed.list"),
            "</h3><span class=\"sub\" id=\"s-asub\"></span><span class=\"sp\"></span>",
            when(!scoped(), || cat!("<button type=\"button\" class=\"btn sm ghost\" data-go=\"beyaz\">", te("simple.allowed.more_screen"), "</button>")),
            "</div><div id=\"s-allow\">",
            loading(),
            "</div></div>"
        ));
        S_.with_borrow_mut(|s| s.el = Some(el.clone()));
        let inp = el.must("#s-askip");
        el.must("#s-ask").on("submit", move |e| {
            e.prevent_default();
            match parse_cidr(&inp.val()).filter(Net::single) {
                Some(c) => decide::open(c.addr),
                None => toast_err(&t("simple.blocked.bad_ip")),
            }
        });
        let q = el.must("#s-bq");
        let q2 = q.clone();
        let typed = debounce(150, move || {
            let v = q2.val().trim().to_lowercase();
            S_.with_borrow_mut(|s| (s.q, s.shown) = (v, FIRST));
            allowed::first_page();
            paint();
            spawn(allowed::load(false))
        });
        q.on("input", move |_| typed());
        el.must("#s-ajump").on("click", |_| {
            let o = ScrollIntoViewOptions::new();
            o.set_behavior(ScrollBehavior::Smooth);
            o.set_block(ScrollLogicalPosition::Start);
            if let Some(p) = part("#s-apanel") {
                p.scroll_into_view_with_scroll_into_view_options(&o)
            }
        });
        el.on("click", |e| {
            if common_click(&e) {
                return;
            }
            if e.hit("[data-more]").is_some() {
                S_.with_borrow_mut(|s| s.shown += STEP);
                paint()
            } else if e.hit("[data-more-allow]").is_some() {
                allowed::more(STEP)
            }
        });
    }
    fn refresh(&self, _: bool) -> Option<Job> {
        Some(Box::pin(async {
            let bans = async {
                load_bans().await?;
                paint();
                Ok(())
            };
            let (r, _): (Res<()>, ()) = join(bans, allowed::load(true)).await;
            r
        }))
    }
}

fn row(b: &Value) -> String {
    let action = b.g("action").s();
    cat!(
        "<tr><td><span class=\"mono\">",
        esc(rule_value(b)),
        "</span><div class=\"mut small\">",
        te(&format!("core.kind.{}", b.g("kind").s())),
        when(b.g("host").on(), || format!(" · {}", ev(b.g("host")))),
        "</div></td><td><span class=\"tag ",
        tag_of(action),
        "\">",
        te(&format!("simple.act.{action}")),
        "</span></td><td class=\"small\">",
        ev(b.g("note")),
        "<div class=\"mut\">",
        by_line(b),
        "</div></td><td class=\"mut small\">",
        esc(ago(b.g("created"))),
        "</td><td class=\"num\">",
        if b.g("hits_60m").on() { fmt(b.g("hits_60m")) } else { "·".into() },
        "</td><td class=\"num\">",
        rule_buttons(b),
        "</td></tr>"
    )
}
fn paint() {
    let (Some(sub), Some(bx)) = (part("#s-bsub"), part("#s-bans")) else { return };
    let (q, shown) = S_.with_borrow(|s| (s.q.clone(), s.shown));
    let all = bans().unwrap_or_default();
    let all = all.arr();
    let hit = |b: &&Value| q.is_empty() || ["value", "note", "host", "created_by"].map(|k| b.g(k).text()).join(" ").to_lowercase().contains(&q);
    let rows: Vec<&Value> = all.iter().filter(hit).collect();
    let auto = all.iter().filter(|b| rule_by(b) == "auto").count();
    sub.txt(&tf("simple.blocked.count", &[("n", &fmt(all.len())), ("auto", &fmt(auto))]));
    if rows.is_empty() {
        return bx.html(&empty(&t(pick(q.is_empty(), "simple.blocked.empty", "simple.blocked.no_match"))));
    }
    let head = |k: &str, cls: &str| cat!("<th", cls, ">", te(&format!("simple.blocked.col_{k}")), "</th>");
    bx.html(&cat!(
        "<table class=\"tbl\"><thead><tr>",
        head("what", ""),
        head("does", ""),
        head("why", ""),
        head("when", ""),
        head("hits", " class=\"num\""),
        "<th></th></tr></thead><tbody>",
        rows.iter().take(shown).map(|b| row(b)).collect::<String>(),
        "</tbody></table>",
        when(rows.len() > shown, || {
            cat!("<div class=\"more\"><button type=\"button\" class=\"btn sm\" data-more>", tfe("simple.blocked.more", &[("n", &fmt(rows.len() - shown))]), "</button></div>")
        })
    ));
}
