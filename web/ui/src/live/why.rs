//! "Why was this request stopped, held or let through?": first sentence of the row's detail. The rule is looked up by kind
//! and value; when it is not found, that is what the text says, nothing is guessed.
use super::look::{is_banned, url_of};
use super::regex;
use crate::prelude::*;

fn kinds(act: &str) -> &'static [&'static str] {
    match act {
        "ban" => &["ip", "net"],
        "asn" => &["asn"],
        "cc" => &["cc"],
        "fp" => &["fp"],
        "url" => &["url"],
        "chal" | "chal-ok" => &["ip", "net", "asn", "cc", "url"],
        _ => &[],
    }
}
fn hits(b: &Value, e: &Value, ip: Option<Ip>) -> bool {
    let host = b.g("host").s();
    if !host.is_empty() && host != e.g("host").s() {
        return false;
    }
    let v = b.g("value");
    match b.g("kind").s() {
        "ip" | "net" => ip.zip(parse_cidr(v.s())).is_some_and(|(ip, n)| contains(&n, ip)),
        k @ ("asn" | "cc" | "fp") => v == e.g(k),
        "url" => {
            let (src, flags) = v.s().strip_prefix("(?i)").map_or((v.s(), ""), |r| (r, "i"));
            regex(src, flags).is_ok_and(|r| r.test(&url_of(e)))
        }
        _ => false,
    }
}
/// The rule that stopped or held the event; a rule younger than the request cannot be the reason.
fn rule_for<'a>(e: &Value, bans: &'a [Value]) -> Option<&'a Value> {
    let act = e.g("act").s();
    let want = if act.starts_with("chal") { "challenge" } else { "deny" };
    let (ip, ts) = (parse_ip(e.g("ip").s()), e.g("ts").f());
    kinds(act).iter().find_map(|k| bans.iter().find(|b| b.g("kind").s() == *k && b.g("action").s() == want && b.g("created").f() <= ts + 2.0 && hits(b, e, ip)))
}
pub fn rule_name(b: &Value) -> String {
    let (k, v, host) = (b.g("kind").s(), b.g("value").text(), b.g("host").s());
    let v = if k == "cc" { cc_name(&v) } else { v };
    let at = if host.is_empty() || k == "url" { String::new() } else { format!(" @ {host}") };
    format!("{} {v}{at}", kind_label(k).unwrap_or_else(|| k.into()))
}
fn rule_text(b: &Value) -> String {
    let mut p = vec![tf("liverow.why.rule", &[("v", &rule_name(b))])];
    let line = |k: &str, v: String| tf(&format!("liverow.why.{k}"), &[("v", &v)]);
    if b.g("created_by").on() {
        p.push(line("by", b.g("created_by").text()));
    }
    if b.g("created").on() {
        p.push(dtm(b.g("created")));
    }
    p.push(line("ends", leftf(b.g("expires"))));
    if b.g("note").on() {
        p.push(line("note", b.g("note").text()));
    }
    p.join(" · ")
}

/// (deny | chal | ok | err, sentences)
fn why(e: &Value) -> (&'static str, Vec<String>) {
    let act = super::look::dash(e, "act");
    let st = e.g("st").n().unwrap_or(0.0);
    let score = crate::pro::facts::abuse_score(e.g("ip").s());
    let bot = e.g("bot").text();
    let yes = |k: &str| e.g(k) == &Value::Bool(true);
    let (bv, fake, wl, allowed) = (yes("bv"), e.g("bv") == &Value::Bool(false), yes("wl"), e.g("bp").s() == "allow");
    let say = |k: &str| t(&format!("liverow.why.{k}"));
    let with_bot = |k: &str| tf(&format!("liverow.why.{k}"), &[("bot", &bot)]);
    let bans = bans();
    let rule = |none: &str| match &bans {
        None => say("rules_loading"),
        Some(b) => rule_for(e, b.arr()).map(rule_text).unwrap_or_else(|| say(none)),
    };
    let mut kind = "ok";
    let mut l = vec![];
    if act == "chal" || act == "chal-ok" {
        if act == "chal" {
            kind = "chal"
        }
        l.push(say(if act == "chal" { "chal" } else { "chal_ok" }));
        l.push(rule("chal_other"));
    } else if !act.is_empty() {
        kind = "deny";
        if !kinds(act).is_empty() {
            l.push(say(&format!("act.{act}")));
            l.push(rule("rule_gone"));
        } else if let ("abuse", Some(s)) = (act, score) {
            l.push(tf("liverow.why.abuse_score", &[("v", &s)]));
        } else if ["abuse", "feed", "trap", "lock", "rdns", "ua", "uatp", "bot", "gfake", "rl"].contains(&act) {
            l.push(say(&format!("act.{act}")));
        } else {
            l.push(tf("liverow.why.act_other", &[("v", &act)]));
        }
    } else if st < 100.0 {
        kind = "err";
        l.push(say("no_request"));
    } else if st >= 500.0 {
        kind = "err";
        l.push(tf("liverow.why.pass_5xx", &[("st", &st)]));
    } else {
        l.push(if st == 403.0 {
            say("pass_403")
        } else if allowed {
            with_bot("pass_bot_allowed")
        } else if wl {
            say("pass_wl")
        } else if bv {
            with_bot("pass_verified")
        } else {
            say("pass")
        });
    }
    if !act.is_empty() && act != "chal-ok" && (wl || allowed) {
        l.push(say("now_allowed"));
    }
    if bv && !l.iter().any(|x| x.contains(&bot)) {
        l.push(with_bot("is_verified"));
    }
    if fake && act != "gfake" {
        l.push(with_bot("is_fake"));
    }
    if let Some(s) = score.filter(|_| act != "abuse") {
        l.push(tf("liverow.why.score", &[("v", &s)]));
    }
    if kind != "deny" && is_banned(e) {
        l.push(say("banned_later"));
    }
    (kind, l)
}
pub fn why_html(e: &Value) -> String {
    let (kind, l) = why(e);
    let rest: String = l[1..].iter().map(|x| format!(" <span>{}</span>", esc(x))).collect();
    format!("<p class=\"lv-why {kind}\"><b>{}</b>{rest}</p>", esc(&l[0]))
}
