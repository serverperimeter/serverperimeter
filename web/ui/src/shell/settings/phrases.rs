//! Sentences of the audit log. The server sends structured fields (/api/audit); the words are put together here.
use super::super::kit::*;
use crate::i18n::has;
use crate::prelude::*;

/// Spans come in two forms: inside a sentence (audit.dur: "for 7 days") and alone (audit.len: "7 days").
fn duration(ns: &str, d: &Value) -> String {
    let d = d.text();
    if let Some(n) = d.strip_prefix("idle").and_then(|r| r.strip_suffix('d')).filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) {
        return tf(&format!("{ns}.idle"), &[("n", &n)]);
    }
    let key = format!("{ns}.{d}");
    if has(&key) { t(&key) } else { d }
}
pub fn value(p: &Value) -> String {
    let v = p.g("value").text();
    if p.g("kind").s() == "cc" { cc_name(&v) } else { v }
}
fn on_host(p: &Value, what: String) -> String {
    if p.g("host").on() { tf("audit.on_host", &[("host", &p.g("host").text()), ("what", &what)]) } else { what }
}
fn rule_target(p: &Value) -> String {
    let kind = p.g("kind").s();
    on_host(p, tf(&format!("audit.target.{}", if kind.is_empty() { "ip" } else { kind }), &[("v", &value(p))]))
}
pub fn account(p: &Value) -> String {
    if p.g("name").on() { p.g("name").text() } else { format!("#{}", p.g("id").text()) }
}
pub fn setting_name(k: &str) -> String {
    let key = format!("audit.setting.{k}");
    if has(&key) { t(&key) } else { k.into() }
}
/// URL protection rule: site (empty = every site) and path. When the site changed, it is only in the old/new fields.
pub fn url_rule(p: &Value) -> String {
    let h = if p.g("host").is_null() { p.g("new").g("host") } else { p.g("host") };
    format!("{}{}", if h.on() { h.text() } else { "*".into() }, p.g("path").text())
}
fn update(p: &Value) -> String {
    let (a, b) = (p.g("old"), p.g("new"));
    let v = on_host(p, value(p));
    let len = duration("audit.len", b.g("duration"));
    if a.g("duration") != b.g("duration") {
        tf("audit.do.update_duration", &[("v", &v), ("old", &duration("audit.len", a.g("duration"))), ("new", &len)])
    } else if b.g("push_cf").on() && !a.g("push_cf").on() {
        tf("audit.do.update_cf", &[("v", &v)])
    } else {
        tf("audit.do.update_renew", &[("v", &v), ("len", &len)])
    }
}
fn setting(p: &Value) -> String {
    let how = match p.g("new") {
        _ if p.g("state").on() => format!("_{}", p.g("state").text()),
        Value::Bool(on) => pick(*on, "_on", "_off").into(),
        _ => String::new(),
    };
    tf(&format!("audit.do.setting{how}"), &[("name", &setting_name(&p.g("key").text()))])
}
/// The state of a case is stored by its Turkish name.
fn case_state(s: &str) -> Option<&'static str> {
    Some(match s {
        "açık" => "open",
        "izleniyor" => "watching",
        "kapalı" => "closed",
        _ => return None,
    })
}

/// What was done, without who did it: "blocked 203.0.113.7 for 7 days".
pub fn phrase(action: &str, p: &Value) -> String {
    let x = |k: &str| p.g(k).text();
    let on = |k: &str| p.g(k).on();
    // audit.do.<key> with the named fields
    let say = |key: &str, names: &[&str]| {
        let vals: Vec<String> = names.iter().map(|n| x(n)).collect();
        let args: Vec<(&str, &dyn std::fmt::Display)> = names.iter().zip(&vals).map(|(n, v)| (*n, v as &dyn std::fmt::Display)).collect();
        tf(&format!("audit.do.{key}"), &args)
    };
    let v1 = |key: &str, name: &str, v: String| tf(&format!("audit.do.{key}"), &[(name, &v)]);
    // {n} chooses the plural, {c} is the written number
    let counted = |key: &str, k: &str| tf(&format!("audit.do.{key}"), &[("n", &p.g(k).f()), ("c", &fmt(p.g(k)))]);
    let agent = |key: &str| tf(&format!("audit.do.{key}"), &[("v", &value(p)), ("reason", &x("reason"))]);
    let op = x("op");
    match action {
        "add" => tf(&format!("audit.do.add_{}", x("action")), &[("what", &rule_target(p)), ("dur", &duration("audit.dur", p.g("duration")))]),
        "remove" | "expire" => v1(&format!("{action}_{}", x("action")), "what", rule_target(p)),
        "update" => update(p),
        "cc-shadow" => v1("cc_shadow", "what", rule_target(&json!({ "kind": "cc", "value": p.g("cc"), "host": p.g("host") }))),
        "migrate" => counted("migrate", "count"),
        "csf_deny" => say(pick(on("rc"), "csf_deny_fail", "csf_deny"), &["ip"]),
        "mode" => t(&format!("audit.do.mode_{}", if x("mode") == x("prev") { "allow".into() } else { x("mode") })),
        "undo" => v1("undo", "what", phrase(p.g("of").s(), p.g("payload"))),
        "setting" => setting(p),
        "urlguard.add" => v1("url_add", "v", url_rule(p)),
        "urlguard.update" => {
            let new = p.g("new").entries();
            let key = if new.len() == 1 && new[0].0 == "enabled" { pick(new[0].1.on(), "url_on", "url_off") } else { "url_update" };
            v1(key, "v", url_rule(p))
        }
        "urlguard.delete" => v1("url_delete", "v", url_rule(p)),
        "karar-sırası" => t("audit.do.order"),
        "autodefense" => t(pick(on("enabled"), "audit.do.autodefense_on", "audit.do.autodefense_off")),
        "rules" => tf("audit.do.kill_rules", &[("n", &p.g("n").f()), ("c", &fmt(p.g("n"))), ("live", &fmt(p.g("live")))]),
        "logcfg" if p.g("long_query_time").is_null() => t("audit.do.logcfg"),
        "logcfg" => v1("logcfg_time", "v", fmt1(p.g("long_query_time"))),
        "logcfg_restore" => v1("logcfg_restore", "v", fmt1(p.g("restore"))),
        "log_error_verbosity" => v1("log_error_verbosity", "v", x("level")),
        "kill" => say("kill", &["prog", "pid", "user"]),
        "kill_query" | "kill_conn" => tf(&format!("audit.do.{action}"), &[("id", &x("conn")), ("user", &x("user"))]),
        "service_restart" | "oom_protect" | "oom_unprotect" => say(action, &["unit"]),
        "mem_limit" if x("limit") == "infinity" => say("mem_limit_off", &["unit"]),
        "mem_limit" => {
            let l = x("limit");
            let l = l.strip_suffix('M').map(|n| format!("{n} MB")).unwrap_or(l);
            tf("audit.do.mem_limit", &[("unit", &x("unit")), ("v", &l)])
        }
        "lsphp_refresh" if x("user") == "*" => t("audit.do.lsphp_all"),
        "lsphp_refresh" => say("lsphp", &["user"]),
        "swap_zram" | "swap_file" => v1(action, "v", x("size_gb")),
        "swap_off" | "scans_clear" | "slow_rotate" => t(&format!("audit.do.{action}")),
        "abuse_clear" => counted("abuse_clear", "cleared"),
        "abuse-report" => say("abuse_report", &["ip"]),
        "auth_clear" => counted("auth_clear", "n"),
        "capture" => v1("capture", "v", x("seconds")),
        "indexnow_setup" => say("indexnow_setup", &["host"]),
        "indexnow_submit" => tf("audit.do.indexnow_submit", &[("n", &p.g("n").f()), ("c", &fmt(p.g("n"))), ("host", &x("host"))]),
        "ip.note" => {
            let key = if op == "remove" { "note_delete" } else { pick(on("tags"), "note_tags", "note_set") };
            tf(&format!("audit.do.{key}"), &[("ip", &x("ip")), ("tags", &x("tags").replace(',', ", "))])
        }
        "ip.fp" if op == "remove" => say("fp_remove", &["ip"]),
        "ip.fp" => say("fp_add", &["ip", "score"]),
        "ip.watch" => say(
            match op.as_str() {
                "remove" => "watch_remove",
                "update" => "watch_update",
                _ => "watch_add",
            },
            &["ip"],
        ),
        "case.update" => match case_state(p.g("status").s()) {
            Some(s) => tf("audit.do.case_status", &[("id", &x("id")), ("title", &x("title")), ("status", &t(&format!("audit.case_st.{s}")))]),
            None => say("case_update", &["id", "title"]),
        },
        "case.create" | "case.close" | "case.delete" | "case.evidence" => say(&action.replace('.', "_"), &["id", "title"]),
        "case.add_ip" | "case.remove_ip" => say(&action.replace('.', "_"), &["id", "title", "ip"]),
        "google.refresh" => t(pick(on("ok"), "audit.do.google_refresh", "audit.do.google_refresh_fail")),
        "bots.feeds" if on("name") => say("bots_feeds_one", &["name"]),
        "bots.robots" if on("host") => say("bots_robots_one", &["host"]),
        "gb.maint" => match op.as_str() {
            "vacuum" => t("audit.do.gb_vacuum"),
            "rollup" => counted("gb_rollup", "n"),
            _ if on("ok") => counted("gb_cleanup", "n"),
            _ => t("audit.do.gb_cleanup_fail"),
        },
        "bots.feeds" | "bots.robots" | "gb.backfill" | "mem.snapshot" | "backup.export" => t(&format!("audit.do.{}", action.replace('.', "_"))),
        "auth.login" => say("login", &["ip"]),
        "auth.logout" => say("logout", &["ip"]),
        "auth.fail" => say(pick(x("why") == "code", "login_fail_code", "login_fail"), &["ip"]),
        "auth.password" => t("audit.do.own_password"),
        "auth.totp_start" => t("audit.do.own_totp_start"),
        "auth.totp_on" => t("audit.do.own_totp_on"),
        "auth.totp_off" => t("audit.do.own_totp_off"),
        "auth.sessions" => counted("sessions", "n"),
        "backup.download" => say("backup_download", &["file"]),
        "backup.restore" => v1("backup_restore", "from", if on("from") { x("from") } else { "?".into() }),
        "paths.set" => say("paths_set", &["file"]),
        "licence.set" | "licence.remove" => say(&action.replace('.', "_"), &["id"]),
        "licence.online" => t(&match p.g("state").s() {
            _ if !on("on") => "audit.do.licence_online_off".to_string(),
            "" => "audit.do.licence_online_on".to_string(),
            state => format!("audit.do.licence_online_{state}"),
        }),
        // AI agents (MCP): the act itself is another row, these carry the reason. The first three are only written when
        // the rule was there already.
        "mcp.block" => agent("agent_block"),
        "mcp.allow" => agent("agent_allow"),
        "mcp.apply_suggestion" => agent("agent_suggestion"),
        "mcp.unblock" => agent("agent_unblock"),
        "mcp.undo" => tf("audit.do.agent_undo", &[("id", &x("audit_id")), ("reason", &x("reason"))]),
        "mcp.mode" => tf("audit.do.agent_mode", &[("mode", &t(&format!("audit.mode.{}", x("mode")))), ("reason", &x("reason"))]),
        "mcp.settings" => t("audit.do.agent_settings"),
        "user.create" | "user.update" | "user.password" | "user.delete" | "user.totp_off" | "key.create" | "key.revoke" => v1(&action.replace('.', "_"), "name", account(p)),
        _ => tf("audit.do.unknown", &[("action", &action)]),
    }
}

pub fn who(actor: &str) -> String {
    if let Some(n) = actor.strip_prefix("api:") {
        return tf("audit.actor_api", &[("name", &n)]);
    }
    let key = format!("audit.actor.{actor}");
    if has(&key) { t(&key) } else { actor.into() }
}
pub fn sentence(it: &Value) -> String {
    tf("audit.with_actor", &[("who", &who(it.g("actor").s())), ("what", &phrase(it.g("action").s(), it.g("payload")))])
}
/// On screen an API key is marked with a tag; plain text (questions, screen readers) uses `sentence`.
pub fn who_html(actor: &str) -> String {
    match actor.strip_prefix("api:") {
        Some(n) => cat!("<span class=\"tag au-api\">", te("audit.api_key"), "</span> ", esc(n)),
        None => esc(who(actor)),
    }
}
pub fn sentence_html(it: &Value) -> String {
    tf("audit.with_actor", &[("who", &who_html(it.g("actor").s())), ("what", &esc(phrase(it.g("action").s(), it.g("payload"))))])
}
