//! "What should I do with this address?": what is known about it, the advice, and allow / challenge / block.
use super::super::can_write;
use super::preview::{confirm_rule, dialog, Ask, Call};
use super::*;

pub fn open(ip: String) {
    spawn(run(ip))
}
fn title(ip: &str) -> String {
    cat!("<h4>", tfe("simple.decide.title", &[("ip", &ip)]), "</h4>")
}
async fn run(ip: String) {
    let m = dialog(&(title(&ip) + &loading()));
    let r = api(&format!("/api/ip/{}/profile?m=60", encode(&ip))).await;
    if !m.dlg.is_connected() {
        return;
    }
    let p = match r {
        Ok(p) => p,
        Err(e) => {
            return m.dlg.html(&cat!(title(&ip), failed(&e.message), "<div class=\"dlg-foot\"><button type=\"button\" class=\"btn\" data-x>", te("common.close"), "</button></div>"));
        }
    };
    let html = page(&ip, &p);
    let dlg = m.dlg.clone();
    let paint: Call = Rc::new(move || {
        dlg.html(&html);
        dlg.focus_()
    });
    let (m2, back) = (m.clone(), paint.clone());
    m.dlg.on("click", move |e| {
        let Some(action) = e.hit("[data-a]").map(|b| b.data("a")) else { return };
        let allow = action == "allow";
        let st = state();
        let rule = json!({
            "kind": "ip",
            "value": ip,
            "action": action,
            "duration": if allow { "perm" } else { &st.dur },
            "note": t("simple.decide.note"),
            "push_cf": action == "deny" && st.cf,
        });
        let msg = when(allow, || tf("simple.decide.allowed", &[("ip", &ip)]));
        confirm_rule(&m2, rule, Ask { back: Some(back.clone()), pick: !allow, msg, ..Ask::default() })
    });
    paint()
}

fn status(p: &Value) -> (&'static str, String) {
    let b = p.g("behavior");
    let (cls, k) = if p.g("whitelisted").on() || p.g("rdns_allowed").on() {
        ("ok", "allowed")
    } else if p.g("protected").on() {
        ("ok", "protected")
    } else if p.g("map_state").on() || (b.g("n").on() && b.g("blocked").f() >= b.g("n").f()) {
        ("deny", "blocked")
    } else {
        ("", "free")
    };
    (cls, te(&format!("simple.decide.st_{k}")))
}
fn facts(p: &Value) -> String {
    let (b, bot) = (p.g("behavior"), p.g("bot"));
    let owner = if p.g("asn_name").on() { p.g("asn_name") } else { p.g("asn") };
    let who = cat!(
        esc(cc_name(p.g("cc").s())),
        " · ",
        ev(owner),
        when(p.g("class").g("label").on(), || format!(" · {}", ev(p.g("class").g("label")))),
        when(bot.g("claimed").on(), || {
            let real = match bot.g("verified") {
                Value::Bool(true) => "real",
                Value::Bool(false) => "fake",
                _ => "pending",
            };
            format!(" · {} ({})", ev(bot.g("claimed")), te(&format!("simple.decide.bot_{real}")))
        })
    );
    let (cls, st) = status(p);
    let did = if b.g("n").on() {
        tfe("simple.decide.did_v", &[("n", &fmt(b.g("n"))), ("blocked", &fmt(b.g("blocked"))), ("paths", &fmt(b.g("unique_paths")))])
    } else {
        te("simple.decide.did_none")
    };
    let score = match p.g("score").g("score").n() {
        None => "—".into(),
        Some(s) => {
            let tone = if s >= 70.0 { "c-deny" } else { pick(s >= 40.0, "c-chal", "c-ok") };
            cat!("<b class=\"", tone, "\">", s, "</b> / 100 <span class=\"mut small\">", te("simple.decide.score_hint"), "</span>")
        }
    };
    let row = |k: &str, v: String| cat!("<dt>", te(&format!("simple.decide.{k}")), "</dt><dd>", v, "</dd>");
    cat!("<dl class=\"s-facts\">", row("who", who), row("now", cat!("<span class=\"tag ", cls, "\">", st, "</span>")), row("did", did), row("score", score), "</dl>")
}
fn page(ip: &str, p: &Value) -> String {
    let rec = p.g("recommend");
    let advice = rec.g("action").s();
    let signs = |good: bool, max: usize| -> String {
        let li = |q: &Value| {
            let cls = if good { "good" } else { pick(q.g("lvl").s() == "bad", "bad", "warn") };
            cat!("<li class=\"", cls, "\"><b>", ev(q.g("title")), "</b> <span class=\"mut\">", ev(q.g("detail")), "</span></li>")
        };
        let l: String = p.g("signals").arr().iter().filter(|q| (q.g("lvl").s() == "good") == good).take(max).map(li).collect();
        when(!l.is_empty(), || cat!("<ul class=\"s-signs\">", l, "</ul>"))
    };
    let bad = signs(false, 4);
    let locked = p.g("protected").on() || p.g("self").on();
    let acts = !locked && may_rule(&Value::Null);
    let (label, tone) = match advice {
        "ban" => (te("simple.act.deny"), "deny"),
        "challenge" => (te("simple.act.challenge"), "chal"),
        a => (ev(rec.g("label")), if a == "watch" { "acc" } else { pick(a == "none", "ok", "") }),
    };
    let note = if locked {
        cat!("<div class=\"warnline\">", te("simple.decide.locked"), "</div>")
    } else {
        when(can_write() && !acts, || cat!("<p class=\"hint\">", te("simple.decide.scoped"), "</p>"))
    };
    let button = |a: &str, cls: &str| cat!("<button type=\"button\" class=\"btn ", cls, "\" data-a=\"", a, "\">", te(&format!("simple.act.{a}")), "</button>");
    cat!(
        title(ip),
        facts(p),
        when(!bad.is_empty(), || cat!("<h5>", te("simple.decide.signs"), "</h5>", bad)),
        signs(true, 2),
        "<div class=\"s-rec\"><span class=\"mut small\">",
        te("simple.decide.suggest"),
        "</span> <span class=\"tag ",
        tone,
        "\">",
        label,
        "</span><div class=\"small\">",
        ev(rec.g("why")),
        "</div></div>",
        note,
        "<div class=\"dlg-foot\">",
        when(!scoped(), || cat!("<a class=\"btn ghost\" href=\"/ip/", encode(ip), "\" target=\"_blank\">", te("simple.decide.full"), "</a>")),
        "<span class=\"sp\"></span>",
        when(acts, || {
            cat!(
                when(!p.g("whitelisted").on(), || button("allow", "ok")),
                button("challenge", pick(advice == "challenge", "warn rec", "warn")),
                button("deny", pick(advice == "ban", "danger rec", "danger"))
            )
        }),
        "<button type=\"button\" class=\"btn ghost\" data-x>",
        te("common.close"),
        "</button></div>"
    )
}
