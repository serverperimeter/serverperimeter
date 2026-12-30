//! Lasting traces from the database: rules, audit log, rDNS, bots; the paid modules add those of theirs.
use super::html::*;
use super::Page;
use crate::prelude::*;
use crate::pro::ip::past;

fn audit_text(r: &Value) -> String {
    let p = r.g("payload");
    let action = p.g("action");
    let l = [p.g("kind").text(), p.g("value").text(), if action.on() { rule_name(action) } else { String::new() }, p.g("duration").text(), p.g("note").text()];
    let s = join(l.into_iter().filter(|x| !x.is_empty()), " · ", |x| x);
    if s.is_empty() { cut(&if p.on() { p.to_string() } else { "{}".into() }, 160).to_string() } else { s }
}
fn audit(h: &Value) -> String {
    table(
        h.g("audit").arr(),
        &[
            col(t("ip.w.time"), |r| dtf(r.g("ts"))),
            key(t("ip.w.op"), "action"),
            key(t("ip.w.who"), "actor"),
            col(t("ip.w.detail"), |r| esc(audit_text(r))).clip(|r| r.g("payload").to_string()),
            col("", |r| if r.g("undone").on() { mut_(t("ip.h.undone")) } else { String::new() }),
        ],
        &t("ip.h.no_audit"),
    )
}
fn rules(h: &Value) -> String {
    table(
        h.g("rules").arr(),
        &[
            col(t("ip.w.added"), |r| dtf(r.g("created"))),
            col(t("ip.w.action"), |r| esc(rule_name(r.g("action")))),
            key(t("ip.w.duration"), "duration"),
            key(t("ip.w.added_by"), "created_by"),
            key_clip(t("ip.w.note"), "note"),
            col(t("ip.w.last_hit"), |r| if r.g("last_hit").on() { ago(r.g("last_hit")) } else { "—".into() }),
            col(t("ip.w.status"), |r| {
                if r.g("active").on() {
                    let cls = if r.g("action").s() == "allow" { "ok" } else { "deny" };
                    return format!(
                        "{} <button class=\"btn xs ghost\" data-unban=\"{}\" data-label=\"{}\">{}</button>",
                        tag(cls, t("ip.w.active")),
                        ev(r.g("id")),
                        ev(r.g("value")),
                        t("ip.w.remove_l")
                    );
                }
                let at = if r.g("removed").on() { dtf(r.g("removed")) } else { String::new() };
                mut_(format!("{} {at} {}", t("ip.h.removed"), ev(r.g("removed_by"))))
            }),
        ],
        &t("ip.h.no_rules"),
    )
}
pub(crate) fn or_empty(html: String, none: &str) -> String {
    if html.is_empty() { empty(t(none)) } else { html }
}
fn dns(h: &Value) -> String {
    let cache = join(h.g("rdns_cache").arr(), "", |r| {
        let host = if r.g("host").on() { ev(r.g("host")) } else { te("ip.w.missing") };
        format!("<div>rDNS: <span class=\"mono\">{host}</span> · {} {} · {}</div>", t("ip.h.fwd"), if r.g("fc").on() { "✓" } else { "✗" }, dtf(r.g("checked")))
    });
    let bots = join(h.g("bot_rdns").arr(), "", |r| {
        format!("<div>{}: {} · {} · {} · {}</div>", t("ip.h.bot_check"), ev(r.g("claimed")), mono(r.g("host")), t(if r.g("fcrdns").on() { "ip.w.verified_ok" } else { "ip.w.verified_no" }), dtf(r.g("checked")))
    });
    or_empty(cache + &bots, "ip.h.no_rdns")
}
fn bots(h: &Value) -> String {
    table(
        h.g("bot_days").arr(),
        &[
            key(t("ip.w.day"), "day"),
            key("Bot", "bot"),
            col(t("ip.w.verify"), |r| match r.g("v") {
                v if v.on() => "✓",
                Value::Number(_) => "✗",
                _ => "?",
            }
            .into()),
            count(t("ip.w.requests"), "n"),
            col(t("ip.w.first_last"), |r| format!("{}–{}", hms(r.g("first")), hms(r.g("last")))),
        ],
        &t("ip.h.no_bot"),
    ) + &past("google", h)
}
pub fn hist_html(s: &Page) -> String {
    let h = val(&s.h);
    if !h.on() {
        return sect("ip.sec.hist", &empty(t("ip.load.db")), "kalici-gecmis");
    }
    cols(sect("ip.sec.rulehist", &rules(h), "kural-gecmisi") + &sec(&t("ip.sec.audit"), &audit(h), &t("ip.sub.last50"), "denetim-kaydi"))
        + &cols(past("abuse", h) + &sect("ip.sec.dns", &dns(h), "rdns-bot-dogrulama"))
        + &cols(sect("ip.sec.botlog", &bots(h), "bot-gunlugu") + &past("incidents", h))
        + &past("mysql", h)
}
