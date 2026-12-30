//! Tab "sunucu": requests that come from the server's own addresses (public, 127.0.0.1, internal networks). Other screens
//! leave them out; here they are watched to find calls of the server to itself and recursion. Source: GET /api/self
use super::kit::*;
use crate::prelude::*;

#[derive(Default)]
struct S {
    el: Option<HtmlElement>,
    d: Rc<Value>,
    q: String,
}
thread_local! {
    static S_: RefCell<S> = RefCell::default();
}

pub struct SelfRequests;
impl Tab for SelfRequests {
    fn interval(&self) -> i32 {
        10_000
    }
    fn init(&self, el: &HtmlElement) {
        let k = |k: &str| t(&format!("server.self.{k}"));
        el.html(&cat!(
            "<div class=\"panel\"><div class=\"ph wrap\"><h3>",
            k("title"),
            "</h3>\n<span class=\"sub\">",
            k("sub"),
            "</span>\n<span class=\"sp\"></span><span class=\"sub mono\" id=\"s-ips\"></span></div><div class=\"readouts\" id=\"s-cards\"></div></div><div class=\"panel\"><div class=\"ph\"><h3>",
            k("suspect_title"),
            "</h3><span class=\"sp\"></span>\n<span class=\"sub\">",
            k("suspect_sub"),
            "</span></div><div class=\"tablewrap\" id=\"s-suspect\"></div></div><div class=\"cols3\"><div class=\"panel\"><div class=\"ph\"><h3>",
            k("per_min"),
            "</h3><span class=\"sp\"></span><span class=\"sub\">",
            k("per_min_sub"),
            "</span></div><div class=\"pb\" id=\"s-spark\"></div></div><div class=\"panel\"><div class=\"ph\"><h3>",
            k("hosts"),
            "</h3></div><div class=\"lst scroll\" id=\"s-hosts\"></div></div><div class=\"panel\"><div class=\"ph\"><h3>User-Agent</h3></div><div class=\"lst scroll\" id=\"s-uas\"></div></div></div><div class=\"panel\"><div class=\"ph wrap\"><h3>",
            k("paths"),
            "</h3><span class=\"sp\"></span>\n<input class=\"in\" id=\"s-q\" type=\"search\" placeholder=\"",
            k("search"),
            "\" spellcheck=\"false\"></div><div class=\"tablewrap tall\" id=\"s-paths\"></div></div><div class=\"panel\"><div class=\"ph\"><h3>",
            k("recent"),
            "</h3><span class=\"sp\"></span><span class=\"sub\">",
            k("recent_sub"),
            "</span></div><div class=\"tablewrap tall\" id=\"s-events\"></div></div>",
        ));
        let q = el.must("#s-q");
        q.clone().on("input", move |_| {
            S_.with_borrow_mut(|s| s.q = q.val().trim().to_lowercase());
            render()
        });
        S_.with_borrow_mut(|s| s.el = Some(el.clone()));
    }
    fn refresh(&self, _: bool) -> Option<Job> {
        Some(Box::pin(async {
            let d = Rc::new(api("/api/self?m=60").await?);
            S_.with_borrow_mut(|s| s.d = d);
            render();
            Ok(())
        }))
    }
}

fn path_table<'a>(rows: impl Iterator<Item = &'a Value>, none: &str) -> String {
    let row = |p: &Value| {
        let s5 = p.g("s5").on();
        cat!(
            "<tr><td>",
            ev(p.g("host")),
            "</td><td class=\"clip mono\" title=\"",
            ev(p.g("path")),
            "\">",
            ev(p.g("path")),
            "</td><td class=\"num\">",
            fmt(p.g("n")),
            "</td><td class=\"num ",
            pick(p.g("last60").f() >= 30.0, "c-deny", ""),
            "\">",
            fmt(p.g("last60")),
            "</td><td class=\"num ",
            pick(s5, "c-e5", "mut"),
            "\">",
            if s5 { fmt(p.g("s5")) } else { "·".into() },
            "</td><td class=\"num\">",
            esc(msf(p.g("p95"))),
            "</td><td class=\"mono\">",
            esc(list_text(p.g("ips"), ", ")),
            "</td><td class=\"clip mut\" title=\"",
            esc(list_text(p.g("uas"), " | ")),
            "\">",
            ev(p.g("uas").at(0)),
            "</td><td title=\"",
            esc(hms(p.g("last"))),
            "\">",
            esc(ago(p.g("last"))),
            "</td></tr>"
        )
    };
    let rows: String = rows.map(row).collect();
    if rows.is_empty() {
        return cat!("<div class=\"empty\">", none, "</div>");
    }
    cat!(
        "<table class=\"tbl\"><thead><tr><th>Host</th><th>",
        t("server.self.path"),
        "</th><th class=\"num\">",
        t("server.self.m60"),
        "</th><th class=\"num\">",
        t("server.self.s60"),
        "</th><th class=\"num\">5xx</th><th class=\"num\">p95</th><th>",
        t("server.self.src_ip"),
        "</th><th>UA</th><th>",
        t("server.c.last"),
        "</th></tr></thead><tbody>",
        rows,
        "</tbody></table>"
    )
}
fn event_row(e: &Value) -> String {
    let q = e.g("query").text();
    let query = when(!q.is_empty(), || cat!("<span class=\"mut\">?", esc(q.strip_prefix('?').unwrap_or(&q)), "</span>"));
    cat!(
        "<tr><td class=\"mono\">",
        esc(hms(e.g("ts"))),
        "</td><td class=\"mono\">",
        ev(e.g("ip")),
        "</td><td class=\"num\">",
        ev(e.g("st")),
        "</td><td class=\"num\">",
        esc(msf(e.g("ms"))),
        "</td><td class=\"clip\">",
        ev(e.g("method")),
        " ",
        ev(e.g("host")),
        ev(e.g("path")),
        query,
        "</td><td class=\"clip mut\">",
        ev(e.g("ua")),
        "</td></tr>"
    )
}

fn render() {
    let (Some(bx), d, q) = S_.with_borrow(|s| (s.el.clone(), s.d.clone(), s.q.clone())) else { return };
    if d.is_null() {
        return;
    }
    let put = |sel: &str, html: String| bx.must(sel).html(&html);
    bx.must("#s-ips").txt(&list_text(d.g("self_ips"), " · "));
    let (paths, suspect) = (d.g("paths").arr(), d.g("suspect").arr());
    let mut cards = vec![
        (t("server.self.last60m"), fmt(d.g("n")), ""),
        (t("server.self.last60s"), fmt(d.g("rpm_last")), pick(d.g("rpm_last").f() >= 60.0, "warn", "")),
        ("5xx".into(), fmt(d.g("s5")), pick(d.g("s5").on(), "bad", "")),
        (t("server.self.uniq_paths"), fmt(paths.len()), ""),
        (t("server.self.suspect"), fmt(suspect.len()), pick(!suspect.is_empty(), "bad", "")),
    ];
    cards.extend(d.g("by_ip").arr().iter().map(|x| (x.g("ip").text(), fmt(x.g("n")), "")));
    put("#s-cards", cards.iter().map(|(k, v, c)| cat!("<div class=\"ro ", c, "\"><div class=\"k\">", esc(k), "</div><div class=\"v\">", v, "</div></div>")).collect());
    put("#s-suspect", path_table(suspect.iter(), &t("server.self.none_suspect")));

    let pm = d.g("per_min").arr();
    let max = pm.iter().map(|x| x.g("n").f()).fold(1.0, f64::max);
    let bar = |x: &Value| {
        let tip = tf("server.self.min_ago", &[("m", &x.g("ago").text()), ("n", &x.g("n").text())]);
        cat!("<i title=\"", tip, "\" style=\"flex:1;background:var(--acc);opacity:.8;height:", (90.0 * x.g("n").f() / max).max(1.0), "px\"></i>")
    };
    put("#s-spark", cat!("<div class=\"spark-bars\" style=\"display:flex;align-items:flex-end;gap:2px;height:90px\">", pm.iter().rev().map(bar).collect::<String>(), "</div>"));

    let list = |k: &str, name: &dyn Fn(&Value) -> String| -> String {
        let l = d.g(k).arr();
        if l.is_empty() {
            return empty(&t("common.none"));
        }
        let li = |x: &Value| {
            let n = esc(name(x));
            cat!("<div class=\"li\"><span class=\"name clip\" title=\"", n, "\">", n, "</span><span class=\"num\">", fmt(x.g("n")), "</span></div>")
        };
        l.iter().map(li).collect()
    };
    put("#s-hosts", list("by_host", &|h| h.g("host").text()));
    put("#s-uas", list("uas", &|u| Some(u.g("ua").text()).filter(|s| !s.is_empty()).unwrap_or_else(|| t("server.c.empty"))));

    let hit = |p: &&Value| q.is_empty() || format!("{}{} {}", p.g("host").text(), p.g("path").text(), list_text(p.g("uas"), " ")).to_lowercase().contains(&q);
    put("#s-paths", path_table(paths.iter().filter(hit), &t("server.self.no_paths")));

    let evs = d.g("events").arr();
    put(
        "#s-events",
        if evs.is_empty() {
            empty(&t("common.none"))
        } else {
            cat!(
                "<table class=\"tbl compact log\"><thead><tr><th>",
                t("server.c.time"),
                "</th><th>IP</th><th class=\"num\">",
                t("server.c.status"),
                "</th><th class=\"num\">",
                t("server.c.duration"),
                "</th><th>",
                t("server.self.request"),
                "</th><th>UA</th></tr></thead><tbody>",
                evs.iter().rev().map(event_row).collect::<String>(),
                "</tbody></table>"
            )
        },
    );
}
