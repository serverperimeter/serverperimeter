//! Setting policies: POST /api/ua/rules, the dialog that simulates first, and the policy buttons.
use super::common::*;
use super::data::{pol_of, rules};
use super::labels::fam_label;
use crate::prelude::*;
use crate::threat::pairs;
use futures_channel::oneshot;

pub struct PostErr {
    pub err: String,
    /// The rule hits verified bots; `force: true` sets it anyway.
    pub need_force: bool,
}
pub async fn post_rules(body: &Value) -> Result<Value, PostErr> {
    post_ok("/api/ua/rules", body, "ua.dlg.save_err").await.map_err(|e| PostErr { need_force: e.data.g("need_force").on(), err: e.message })
}
/// Takes over the rules of an answer and tells the screens.
pub fn after_rules(data: &Value) {
    if data.is_array() || data.g("rules").is_array() {
        let l = Rc::new(rules(data));
        up(|s| s.rules = Some(l));
    }
    if data.is_object() {
        let warn = data.g("warn").text();
        if !warn.is_empty() {
            toast_err(&tf("ua.dlg.map", &[("err", &warn)]));
        }
        up(|s| s.rules_warn = warn);
    }
    emit("uarules", &Value::Null);
}
/// Extra fields of a rule in a few words.
pub fn extra_text(r: &Value) -> String {
    let mut out = vec![];
    for (k, key) in [("rate", "ua.ext.rate"), ("quota", "ua.ext.quota")] {
        if r.g(k).on() {
            out.push(tf(key, &[("v", &r.g(k).text())]));
        }
    }
    if r.g("rl_scope").s() == "site" {
        out.push(t("ua.ext.per_site"));
    }
    for (k, key) in [("path", "ua.ext.path"), ("hours", "ua.ext.hours")] {
        if r.g(k).on() {
            out.push(tf(key, &[("v", &r.g(k).text())]));
        }
    }
    if r.g("cf").on() {
        out.push("Cloudflare".into());
    }
    if r.g("expires").on() {
        out.push(tf("ua.ext.until", &[("v", &dtm(r.g("expires")))]));
    } else if r.g("expires_days").on() {
        out.push(tf("ua.ext.expires", &[("n", &r.g("expires_days").f())]));
    }
    out.join(" · ")
}

fn sim_body(d: &Value) -> String {
    let (vb, ab) = (d.g("verified_bots").f(), d.g("allowed_bots").f());
    let (hosts, ccs) = (pairs(d.g("by_host"), "host"), pairs(d.g("by_cc"), "cc"));
    let card = |cls: &str, name: &str, v: String| format!("<div class=\"{cls}\"><span class=\"k\">{name}</span><b>{v}</b></div>");
    let mut h = String::from("<div class=\"tx-imp-k\">");
    h += &card("", &t("ua.lc.req"), fmt(d.g("requests")));
    h += &card("", "IP", fmt(d.g("ips")));
    h += &card(when(vb != 0.0, "bad"), &t("ua.dlg.vbot"), fmt(vb));
    h += &card(when(ab != 0.0, "warn"), &t("ua.dlg.abot"), fmt(ab));
    h += &card("", &t("ua.dlg.already"), fmt(d.g("already_blocked")));
    h += "</div>";
    if vb != 0.0 {
        h += &format!("<div class=\"warnline\">{}</div>", tf("ua.dlg.vb_warn", &[("n", &vb), ("v", &fmt(vb))]));
    }
    let bots = d.g("bots").arr();
    if !bots.is_empty() {
        let l: Vec<String> = bots
            .iter()
            .map(|b| {
                let ok = pol_of(b.g("policy")) == "allow";
                let name = if b.g("fam").on() {
                    fam_label(&b.g("fam").text())
                } else if b.g("name").on() {
                    b.g("name").text()
                } else {
                    "?".into()
                };
                let allowed = if ok { format!(" · {}", t("ua.dlg.allowed")) } else { String::new() };
                format!("<span class=\"tag {}\">{} · {} · {}{allowed}</span>", when(ok, "ok"), esc(name), cnt("reqs", b.g("n")), cnt("ips", b.g("ips")))
            })
            .collect();
        h += &format!("<div class=\"lbl\">{}</div><div class=\"ua-simbots\">{}</div>", t("ua.dlg.bots"), l.join(" "));
    }
    if !hosts.is_empty() || !ccs.is_empty() {
        h += &format!(
            "<div class=\"tx-imp-c\"><div><div class=\"lbl\">{}</div>{}</div><div><div class=\"lbl\">{}</div>{}</div></div>",
            t("ua.lc.site"),
            bars(&hosts, 6),
            t("ua.lc.country"),
            bars_as(&ccs, 6, &|k| format!("{} <span class=\"mut\">{}</span>", esc(k), esc(cc_name(k))))
        );
    }
    if d.g("regex").on() {
        h += &format!("<div><div class=\"lbl\">{}</div><code class=\"tx-wrap ua-rx\">{}</code></div>", t("ua.dlg.regex"), ev(d.g("regex")));
    }
    let sample = d.g("sample").arr();
    if !sample.is_empty() {
        let l: String = sample.iter().take(5).map(|u| format!("<li class=\"mono\" title=\"{0}\">{0}</li>", ev(u))).collect();
        h += &format!("<div><div class=\"lbl\">{}</div><ul class=\"ua-samples\">{l}</ul></div>", t("ua.dlg.samples"));
    }
    h
}

/// What the dialog is about. Empty texts and a null `extra` count as not given.
#[derive(Clone, Default)]
pub struct Policy {
    /// "set", "add" or "toggle"
    pub op: String,
    pub scope: String,
    pub value: String,
    /// Shown instead of the value.
    pub label: String,
    /// Small text behind the scope.
    pub sub: String,
    /// challenge, deny, limit, quota or tarpit
    pub action: String,
    pub host: String,
    pub note: String,
    pub title: String,
    /// Rule to switch on ("toggle").
    pub id: String,
    /// rate, quota, rl_scope, path, hours, expires_days
    pub extra: Value,
    pub lock_host: bool,
    /// The value can be changed in the dialog.
    pub edit_value: bool,
}
/// These come from the form and stay; challenge and deny can be swapped in the dialog.
fn fixed(a: &str) -> bool {
    ["limit", "quota", "tarpit"].contains(&a)
}

struct Dialog {
    o: Policy,
    m: Modal,
    ok: HtmlElement,
    err: HtmlElement,
    value: RefCell<String>,
    action: RefCell<String>,
    host: RefCell<String>,
    seq: Cell<u32>,
    force: Cell<bool>,
    /// Hours of the archive to look through; 0 = the last hour from memory.
    win: Cell<i32>,
    done: RefCell<Option<oneshot::Sender<bool>>>,
}
impl Dialog {
    fn paint(&self) {
        let a = self.action.borrow().clone();
        self.m.dlg.qa("[data-act] button").iter().for_each(|b| b.cls("on", b.data("v") == a));
        if !self.force.get() {
            self.ok.txt(&t(&format!("ua.dlg.ok.{a}")));
            self.ok.set_class_name(if ["challenge", "limit", "quota"].contains(&a.as_str()) { "btn warn" } else { "btn danger" });
        }
    }
    fn changed(self: &Rc<Self>) {
        self.force.set(false);
        self.err.hide(true);
        self.paint();
        spawn(self.clone().simulate())
    }
    async fn simulate(self: Rc<Self>) {
        let my = self.seq.get() + 1;
        self.seq.set(my);
        self.ok.disable(true);
        let (host, win) = (self.host.borrow().clone(), self.win.get());
        let mut body = merge(json!({ "scope": self.o.scope, "value": *self.value.borrow(), "action": *self.action.borrow() }), &self.o.extra);
        if !host.is_empty() {
            body["host"] = host.as_str().into();
        }
        if win != 0 {
            body["hours_back"] = win.into();
        }
        let dlg = &self.m.dlg;
        let (state, res) = (dlg.must("[data-st]"), dlg.must("[data-res]"));
        state.txt(&t(if win != 0 { "ua.dlg.scanning" } else { "ua.dlg.simulating" }));
        let r = post("/api/ua/simulate", &body).await;
        if my != self.seq.get() || !dlg.is_connected() {
            return;
        }
        match r {
            Ok(d) => {
                res.html(&sim_body(&d));
                let hours = if d.g("covered_hours").is_null() { "?".into() } else { d.g("covered_hours").text() };
                let mut l = vec![if win != 0 { tf("ua.dlg.scanned", &[("h", &hours), ("v", &fmt(d.g("total").f()))]) } else { t("ua.dlg.based60") }];
                if win != 0 && d.g("partial").on() {
                    l.push(t("ua.dlg.partial"));
                }
                if !host.is_empty() {
                    l.push(tf("ua.dlg.only_host", &[("host", &host)]));
                }
                state.txt(&l.join(" · "));
            }
            Err(e) => {
                state.txt("");
                res.html(&format!("<div class=\"dlg-err\">{}</div>", tf("ua.dlg.err", &[("err", &esc(&e.message))])));
            }
        }
        self.ok.disable(false);
    }
    async fn save(&self) -> Result<Value, PostErr> {
        let o = &self.o;
        let action = self.action.borrow().clone();
        let extra = if self.force.get() { json!({ "force": true }) } else { Value::Null };
        if o.op == "toggle" {
            if action != o.action {
                let host = if o.host.is_empty() { Value::Null } else { o.host.as_str().into() };
                post_rules(&merge(json!({ "op": "set", "scope": o.scope, "value": o.value, "action": action, "host": host }), &extra)).await?;
            }
            return post_rules(&merge(json!({ "op": "toggle", "id": o.id, "enabled": true }), &extra)).await;
        }
        let mut body = merge(json!({ "op": if o.op == "add" { "add" } else { "set" }, "scope": o.scope, "value": *self.value.borrow(), "action": action }), &o.extra);
        body = merge(body, &extra);
        if action == "deny" && self.m.dlg.q("#ua-dcf").is_some_and(|c| c.checked()) {
            body["cf"] = true.into();
        }
        if !self.host.borrow().is_empty() {
            body["host"] = self.host.borrow().as_str().into();
        }
        let note = self.m.dlg.q("#ua-dn").map(|n| n.val().trim().to_string()).unwrap_or_default();
        if !note.is_empty() {
            body["note"] = note.into();
        }
        post_rules(&body).await
    }
    async fn submit(self: Rc<Self>) {
        self.ok.disable(true);
        self.err.hide(true);
        let r = self.save().await;
        if !self.m.dlg.is_connected() {
            return;
        }
        let data = match r {
            Ok(d) => d,
            Err(e) => {
                self.err.txt(&e.err);
                self.err.hide(false);
                if e.need_force && !self.force.replace(true) {
                    self.ok.txt(&t("ua.dlg.force_bots"));
                    self.ok.set_class_name("btn danger");
                }
                self.ok.disable(false);
                return;
            }
        };
        let done = self.done.borrow_mut().take();
        self.m.close();
        let what = if self.o.op == "toggle" { t("ua.dlg.rule_on") } else { pol_label(&self.action.borrow()) };
        let name = if self.o.label.is_empty() { val_label(&self.o.scope, &self.value.borrow()) } else { self.o.label.clone() };
        toast(&format!("{what}: {name}{}", at_host(&self.host.borrow())));
        after_rules(&data);
        if let Some(d) = done {
            let _ = d.send(true);
        }
    }
}
pub fn at_host(host: &str) -> String {
    if host.is_empty() { String::new() } else { format!(" @ {host}") }
}

/// Simulation, confirmation, rule. When verified bots would be hit the server asks back; "apply anyway" sends `force`.
pub async fn dialog(o: Policy) -> bool {
    let toggle = o.op == "toggle";
    let lock = toggle || o.lock_host;
    let action = if fixed(&o.action) || o.action == "deny" { o.action.clone() } else { "challenge".into() };
    let target = if o.edit_value {
        format!("<input class=\"in mono\" id=\"ua-dv\" value=\"{}\" spellcheck=\"false\" autocapitalize=\"off\" style=\"min-width:320px\" title=\"{}\">", esc(&o.value), te("ua.dlg.edit_tip"))
    } else {
        format!("<code class=\"tx-wrap\">{}</code>", esc(if o.label.is_empty() { val_label(&o.scope, &o.value) } else { o.label.clone() }))
    };
    let ext = extra_text(&o.extra);
    let act = if fixed(&action) {
        format!("<div><b>{}</b> <span class=\"mut small\">{}</span></div><div data-act hidden></div>", esc(pol_label(&action)), esc(&ext))
    } else {
        format!(
            "<div class=\"seg sm\" data-act><button type=\"button\" data-v=\"challenge\">{}</button><button type=\"button\" data-v=\"deny\">{}</button></div>{}",
            t("ua.pol.challenge"),
            t("ua.pol.deny403"),
            if ext.is_empty() { String::new() } else { format!("<label>{}</label><div class=\"mut small\">{}</div>", t("ua.dlg.extra"), esc(&ext)) }
        )
    };
    let note = if lock {
        String::new()
    } else {
        format!("<label for=\"ua-dn\">{}</label><input class=\"in\" id=\"ua-dn\" maxlength=\"120\" value=\"{}\" placeholder=\"{}\">", t("ua.col.note"), esc(&o.note), te("ua.lc.optional"))
    };
    let cf = if o.scope == "contains" && !toggle {
        format!("<label></label><label class=\"chk\" title=\"{}\"><input type=\"checkbox\" id=\"ua-dcf\"> {}</label>", te("ua.dlg.cf_tip"), t("ua.dlg.cf"))
    } else {
        String::new()
    };
    let html = format!(
        r#"<h4>{title}</h4>
<div class="dlg-target">{target}<span class="mut">{scope}{sub}</span></div>
<div class="frm"><label>{l_act}</label>{act}
<label for="ua-dh">Host</label><select class="in" id="ua-dh"{locked}>{hosts}</select>{note}{cf}</div>
<div class="tx-imp-h"><span class="mut small" data-st></span><span class="sp"></span><div class="seg sm" data-win title="{win_tip}"><button type="button" data-w="0" class="on">{w60}</button><button type="button" data-w="24">{w24}</button></div></div>
<div class="tx-imp" data-res><div class="mut">{calc}</div></div>
<div class="dlg-err" hidden></div>
<div class="dlg-foot"><button type="button" class="btn ghost" data-x>{cancel}</button><button type="button" class="btn warn" data-ok disabled></button></div>"#,
        title = esc(if o.title.is_empty() { t("ua.dlg.title") } else { o.title.clone() }),
        scope = esc(scope_label(&o.scope)),
        sub = if o.sub.is_empty() { String::new() } else { format!(" · {}", esc(&o.sub)) },
        l_act = t("ua.col.action"),
        locked = if lock { format!(" disabled title=\"{}\"", te("ua.dlg.host_lock")) } else { String::new() },
        hosts = host_options(&o.host, &t("ua.all_hosts")),
        win_tip = te("ua.dlg.win_tip"),
        w60 = t("ua.dlg.win60"),
        w24 = t("ua.dlg.win24"),
        calc = t("ua.dlg.calc"),
        cancel = t("common.cancel"),
    );
    let (tx, rx) = oneshot::channel();
    let slot: Rc<RefCell<Option<Rc<Dialog>>>> = Rc::default();
    let closed = slot.clone();
    let m = open_modal_with(&html, "tx-dlg ua-dlg", move || {
        // dropping the sender answers "false"
        if let Some(d) = closed.borrow_mut().take() {
            d.done.borrow_mut().take();
        }
    });
    let d = Rc::new(Dialog {
        ok: m.dlg.must("[data-ok]"),
        err: m.dlg.must(".dlg-err"),
        value: RefCell::new(o.value.clone()),
        action: RefCell::new(action),
        host: RefCell::new(o.host.clone()),
        seq: Cell::default(),
        force: Cell::default(),
        win: Cell::default(),
        done: RefCell::new(Some(tx)),
        m,
        o,
    });
    *slot.borrow_mut() = Some(d.clone());
    let dlg = &d.m.dlg;
    let x = d.clone();
    dlg.must("[data-act]").on("click", move |e| {
        let Some(v) = e.hit("button").map(|b| b.data("v")) else { return };
        if v != *x.action.borrow() {
            x.action.replace(v);
            x.changed()
        }
    });
    let x = d.clone();
    dlg.must("#ua-dh").on("change", move |e| {
        x.host.replace(ev_val(&e));
        x.changed()
    });
    let x = d.clone();
    dlg.must("[data-win]").on("click", move |e| {
        let Some(b) = e.hit("[data-w]") else { return };
        let w = b.data("w").parse().unwrap_or(0);
        if w != x.win.replace(w) {
            x.m.dlg.qa("[data-win] button").iter().for_each(|y| y.cls("on", *y == b));
            spawn(x.clone().simulate())
        }
    });
    if let Some(v) = dlg.q("#ua-dv") {
        let (x, y) = (d.clone(), d.clone());
        let run = debounce(350, move || {
            if x.value.borrow().chars().count() >= 3 && x.m.dlg.is_connected() {
                x.changed()
            }
        });
        v.on("input", move |e| {
            // the button must not save a value nobody has simulated
            y.value.replace(ev_val(&e).trim().to_string());
            y.ok.disable(true);
            run()
        });
    }
    let x = d.clone();
    d.ok.on("click", move |_| spawn(x.clone().submit()));
    d.paint();
    spawn(d.simulate());
    rx.await.unwrap_or(false)
}

/// Row whose policy button was pressed.
#[derive(Clone)]
pub struct Target {
    pub scope: String,
    pub value: String,
    pub cat: String,
    pub label: String,
    pub sub: String,
    pub host: String,
}
impl Target {
    /// From the attributes `row_attrs` wrote.
    pub fn of(row: &HtmlElement, sub: String, host: String) -> Target {
        Target { scope: row.data("scope"), value: row.data("val"), cat: row.data("cat"), label: row.data("label"), sub, host }
    }
}
/// Default (removes the rule) and allow apply at once, challenge and deny are simulated first.
pub async fn apply(o: Target, pol: String) -> bool {
    if pol == "challenge" || pol == "deny" {
        let title = tf("ua.dlg.pol_title", &[("pol", &pol_label(&pol))]);
        return dialog(Policy { op: "set".into(), scope: o.scope, value: o.value, label: o.label, sub: o.sub, action: pol, host: o.host, title, ..Policy::default() }).await;
    }
    if pol == "allow" {
        if no_allow(&o.cat) {
            toast_err(&t("ua.pol.no_allow_tip"));
            return false;
        }
        let scope = if SCOPES.contains(&o.scope.as_str()) { t(&format!("ua.scope_lc.{}", o.scope)) } else { String::new() };
        let only = if o.host.is_empty() { String::new() } else { tf("ua.dlg.allow_only", &[("host", &esc(&o.host))]) };
        let body = format!("<p>{}</p>", tf("ua.dlg.allow_body", &[("scope", &scope), ("only", &only)]));
        if !confirm_box(&tf("ua.dlg.allow_ask", &[("name", &o.label)]), &body, &pol_label("allow"), false).await {
            return false;
        }
    }
    let mut body = json!({ "op": "set", "scope": o.scope, "value": o.value, "action": pol });
    if !o.host.is_empty() {
        body["host"] = o.host.as_str().into();
    }
    let mut r = post_rules(&body).await;
    if let Some(why) = r.as_ref().err().filter(|e| e.need_force).map(|e| esc(&e.err)) {
        if !confirm_box(&t("ua.dlg.bots_hit"), &format!("<p>{why}</p>"), &t("ua.dlg.force"), true).await {
            return false;
        }
        body["force"] = true.into();
        r = post_rules(&body).await;
    }
    match r {
        Ok(d) => {
            toast(&format!("{}{}: {}", o.label, at_host(&o.host), pol_label(&pol)));
            after_rules(&d);
            true
        }
        Err(e) => {
            toast_err(&e.err);
            false
        }
    }
}
