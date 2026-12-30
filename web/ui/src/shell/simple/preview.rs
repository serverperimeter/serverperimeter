//! Applying a rule in simple mode: what it would do (where a paid module measures it), the question, and "Undo" in the
//! notice afterwards. Nothing is sent without a click.
use super::*;
use crate::pro::simple::{effect, MEASURED};

const DURS: [&str; 9] = ["idle7d", "idle1d", "idle30d", "10m", "15m", "1h", "24h", "7d", "perm"];
pub type Call = Rc<dyn Fn()>;

pub fn tag_of(action: &str) -> &'static str {
    match action {
        "allow" => "ok",
        "challenge" => "chal",
        _ => "deny",
    }
}
fn button_of(action: &str) -> &'static str {
    match action {
        "allow" => "ok",
        "challenge" => "warn",
        _ => "danger",
    }
}
/// A dialog whose content is replaced: [data-x] closes it, whenever it was written.
pub fn dialog(html: &str) -> Modal {
    let m = open_modal(html, "decide-dlg");
    let c = m.clone();
    m.dlg.on("click", move |e| {
        if e.hit("[data-x]").is_some() {
            c.close()
        }
    });
    m
}

// ---------------------------------------------------------------- undo
/// Row of the audit log that belongs to a rule: undoing goes by its number, not by that of the rule.
async fn audit_of(rule: &Value, ops: &[&str]) -> Option<String> {
    let d = api("/api/audit?by=people&limit=100").await.ok()?;
    let rows = if d.is_array() { d.arr() } else { d.g("items").arr() };
    let hit = |r: &&Value| ops.contains(&r.g("action").s()) && r.g("payload").g("id") == rule && r.g("can_undo").on() && !r.g("undone").on();
    rows.iter().find(hit).map(|r| r.g("id").text())
}
/// Notice with a button; it waits while the pointer or the focus is on it.
fn undo_toast(msg: &str, audit: String, on_undo: Option<Call>) {
    let b = create("div", "toast ok s-undo");
    b.set("role", "status");
    b.html(&cat!("<span>", esc(msg), "</span><button type=\"button\" class=\"btn sm\">", te("simple.undo.button"), "</button>"));
    el("#toasts").add(&b);
    let timer = Timer::default();
    let arm = {
        let (b, timer) = (b.clone(), timer.clone());
        move || {
            let b = b.clone();
            timer.set(10_000, move || b.remove())
        }
    };
    for ev in ["mouseenter", "focusin"] {
        let t = timer.clone();
        b.on(ev, move |_| t.clear());
    }
    for ev in ["mouseleave", "focusout"] {
        let a = arm.clone();
        b.on(ev, move |_| a());
    }
    arm();
    let btn = b.must("button");
    btn.clone().on("click", move |_| {
        btn.disable(true);
        let (b, timer, audit, on_undo) = (b.clone(), timer.clone(), audit.clone(), on_undo.clone());
        spawn(async move {
            match post_ok(&format!("/api/audit/{audit}/undo"), &json!({}), "simple.undo.failed").await {
                Ok(_) => {
                    if let Some(f) = on_undo {
                        f()
                    }
                    emit("unbanned", &Value::Null);
                    toast(&t("simple.undo.done"))
                }
                Err(e) => toast_err(&e.message),
            }
            timer.clear();
            b.remove()
        })
    });
}
/// Says that it worked; with an "Undo" button when the row of the audit log is found.
async fn notify_done(msg: String, rule: Value, ops: &[&str], on_undo: Option<Call>) {
    match audit_of(&rule, ops).await {
        Some(a) => undo_toast(&msg, a, on_undo),
        None => toast(&msg),
    }
}
pub async fn remove_rule(id: Value, value: String) {
    let body = cat!("<p>", te("simple.preview.undo"), "</p>");
    if !confirm_box(&tf("simple.blocked.remove_ask", &[("v", &value)]), &body, &t("common.remove"), false).await {
        return;
    }
    if let Err(e) = post_ok("/api/unban", &json!({ "id": id }), "core.unban.failed").await {
        return toast_err(&e.message);
    }
    spawn(async move { notify_done(t("simple.blocked.removed"), id, &["remove"], None).await });
    emit("unbanned", &Value::Null);
}

// ---------------------------------------------------------------- effect
/// How the question is put.
#[derive(Default)]
pub struct Ask {
    pub reason: String,
    /// Estimate shown when the effect cannot be measured now.
    pub est: Value,
    pub back: Option<Call>,
    /// The duration can be chosen.
    pub pick: bool,
    /// Notice afterwards; "" = "applied".
    pub msg: String,
    pub on_done: Option<Call>,
    pub on_undo: Option<Call>,
}
/// Last step. `rule`: {kind, value, host, action, duration, note, push_cf} as /api/ban takes it.
pub fn confirm_rule(m: &Modal, rule: Value, ask: Ask) {
    let dlg = m.dlg.clone();
    let action = rule.g("action").text();
    let place = if rule.g("host").on() { rule.g("host").text() } else { when(!scoped(), || t("simple.all_sites")) };
    let dur = rule.g("duration").text();
    let dur_text = |k: &str| t(&format!("simple.preview.dur.{k}"));
    let lasts = if ask.pick {
        cat!("<select class=\"in\" id=\"s-dur\" aria-label=\"", te("simple.preview.lasts"), "\">", DURS.iter().map(|k| option(k, &dur_text(k), *k == dur)).collect::<String>(), "</select>")
    } else {
        esc(dur_text(&dur))
    };
    let act = te(&format!("simple.act.{action}"));
    let row = |k: &str, v: String| cat!("<dt>", te(k), "</dt><dd>", v, "</dd>");
    dlg.html(&cat!(
        "<h4>",
        te("simple.preview.title"),
        "</h4>",
        when(!ask.reason.is_empty(), || cat!("<p class=\"s-why\">", esc(&ask.reason), "</p>")),
        "<dl class=\"s-facts\">",
        row(
            "simple.preview.what",
            cat!("<span class=\"tag ", tag_of(&action), "\">", act, "</span>", when(rule.g("push_cf").on(), || cat!(" <span class=\"mut small\">", te("simple.preview.cf"), "</span>")))
        ),
        row("simple.preview.who", cat!(kind_name(rule.g("kind").s()), " <code>", esc(rule_value(&rule)), "</code>")),
        when(!place.is_empty(), || row("simple.preview.where", esc(&place))),
        row("simple.preview.lasts", lasts),
        "</dl>",
        when(MEASURED, || cat!("<div class=\"s-impact\" role=\"status\"><p class=\"mut\">", te("simple.preview.measuring"), "</p></div>")),
        "<p class=\"hint\">",
        te("simple.preview.undo"),
        "</p><div class=\"dlg-err\" role=\"alert\" hidden></div><div class=\"dlg-foot\">",
        when(ask.back.is_some(), || cat!("<button type=\"button\" class=\"btn ghost\" data-back>", te("simple.preview.back"), "</button><span class=\"sp\"></span>")),
        "<button type=\"button\" class=\"btn ghost\" data-x>",
        te("common.cancel"),
        "</button><button type=\"button\" class=\"btn ",
        button_of(&action),
        "\" data-send",
        pick(MEASURED, " disabled", ""),
        ">",
        act,
        "</button></div>"
    ));
    dlg.focus_();
    let send = dlg.must("[data-send]");
    if let Some(f) = ask.back.clone() {
        dlg.must("[data-back]").on("click", move |_| f());
    }
    if let Some(impact) = dlg.q(".s-impact") {
        let (rule, est, s) = (rule.clone(), ask.est.clone(), send.clone());
        spawn(async move {
            let html = effect(&rule, &est).await;
            if impact.is_connected() {
                impact.html(&html);
                s.disable(false)
            }
        });
    }
    let (m, rule, ask) = (m.clone(), Rc::new(rule), Rc::new(ask));
    send.clone().on("click", move |_| spawn(send_rule(m.clone(), send.clone(), rule.clone(), ask.clone())));
}
async fn send_rule(m: Modal, send: HtmlElement, rule: Rc<Value>, ask: Rc<Ask>) {
    let err = m.dlg.must(".dlg-err");
    let mut b = (*rule).clone();
    if !b.g("host").on() {
        b["host"] = Value::Null
    }
    if let Some(d) = m.dlg.q("#s-dur") {
        b["duration"] = d.val().into()
    }
    send.disable(true);
    err.hide(true);
    let r = match post_ok("/api/ban", &b, "core.rule.add_failed").await {
        Ok(r) => r,
        Err(e) => {
            if !m.dlg.is_connected() {
                toast_err(&e.message)
            }
            show_err(&err, &e.message);
            return send.disable(false);
        }
    };
    if send.is_connected() {
        m.close()
    }
    if r.g("warn").on() {
        toast_err(&r.g("warn").text())
    }
    let (kind, action, value) = (rule.g("kind").s(), rule.g("action").s(), rule.g("value").text());
    let net = if action != "allow" && matches!(kind, "ip" | "net") { parse_cidr(&value) } else { None };
    if let Some(f) = &ask.on_done {
        f()
    }
    mark_banned(net.as_ref(), kind, action, &value);
    if r.g("already").on() && !r.g("updated").on() {
        return toast(&t("simple.preview.already"));
    }
    let msg = if ask.msg.is_empty() { t("simple.attacks.applied") } else { ask.msg.clone() };
    let undo: Call = Rc::new(move || {
        if let Some(n) = &net {
            unmark_banned(n)
        }
        if let Some(f) = &ask.on_undo {
            f()
        }
    });
    notify_done(msg, r.g("id").clone(), &["add", "update"], Some(undo)).await
}
