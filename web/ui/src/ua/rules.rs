//! Rules: the built-in ones (on / off, action), the automatic crowd rule, the form for own rules and their list.
//! Challenge and deny are simulated before they are saved.
use super::common::*;
use super::data::Rule;
use super::labels::*;
use super::policy::*;
use crate::prelude::*;
use crate::threat::colgroup;
use std::collections::HashSet;
use wasm_bindgen_futures::JsFuture;

struct R {
    el: Option<HtmlElement>,
    action: String,
    q: String,
    /// The data the suggestion lists were made from.
    lists_for: usize,
}
thread_local! {
    static R_: RefCell<R> = const { RefCell::new(R { el: None, action: String::new(), q: String::new(), lists_for: 0 }) };
}
fn root() -> Option<HtmlElement> {
    R_.with_borrow(|r| r.el.clone())
}
fn action() -> String {
    R_.with_borrow(|r| r.action.clone())
}

pub fn init(el: HtmlElement) {
    el.html(&(presets_html() + &auto_html() + "<div class=\"rules-top\">" + &form_html() + &list_html() + "</div>"));
    R_.with_borrow_mut(|r| {
        r.el = Some(el.clone());
        r.action = "challenge".into();
    });
    el.must("#ua-rf-scope").on("change", |_| paint_form());
    el.must("#ua-rf-act").on("click", |e| {
        if let Some(b) = e.hit("button") {
            R_.with_borrow_mut(|r| r.action = b.data("v"));
            paint_form()
        }
    });
    el.must("#ua-rf").on("submit", |e| {
        e.prevent_default();
        spawn(submit())
    });
    el.must("#ua-r-q").on("input", |e| {
        R_.with_borrow_mut(|r| r.q = ev_val(&e).trim().to_lowercase());
        render()
    });
    el.must("#ua-r-imp").on("change", |e| {
        let Some(x) = e.target_el() else { return };
        let file = x.unchecked_ref::<HtmlInputElement>().files().and_then(|l| l.get(0));
        x.set_val("");
        if let Some(f) = file {
            spawn(import(f))
        }
    });
    el.must("#ua-auto").on("submit", |e| {
        e.prevent_default();
        spawn(save_auto())
    });
    spawn(async {
        if let Ok(d) = api("/api/ua/auto").await {
            paint_auto(&d)
        }
    });
    el.on("click", on_click);
    el.on("change", on_change);
    paint_form();
}

// ---------- markup of the forms ----------
fn presets_html() -> String {
    format!(
        "<div class=\"panel\"><div class=\"ph wrap\"><h3>{}</h3><span class=\"sub\">{}</span></div><div class=\"ua-rwarn\" id=\"ua-rwarn\" hidden></div><div class=\"ua-pres\" id=\"ua-pres\">{}</div></div>",
        t("ua.rule.presets"),
        t("ua.rule.presets_sub"),
        loading()
    )
}
fn auto_html() -> String {
    let acts: String = ["challenge", "tarpit", "deny"].iter().map(|a| format!("<option value=\"{a}\">{}</option>", pol_label(a))).collect();
    format!(
        r#"<div class="panel"><div class="ph wrap"><h3>{title}</h3><span class="sub">{sub}</span></div>
<form class="pb wlform" id="ua-auto" autocomplete="off">
<label class="chk"><input type="checkbox" name="crowd"> {crowd}</label>
<label>{min} <input class="in num" type="number" name="crowd_min" min="5" max="100000" style="width:80px"> {min_u}</label>
<label>{act} <select class="in" name="crowd_action">{acts}</select></label>
<label>{days} <input class="in num" type="number" name="crowd_days" min="1" max="30" style="width:60px"> {days_u}</label>
<button class="btn pri" type="submit">{save}</button><span class="mut small" id="ua-auto-st"></span></form></div>"#,
        title = t("ua.rule.auto"),
        sub = t("ua.rule.auto_sub"),
        crowd = t("ua.rule.auto_crowd"),
        min = t("ua.rule.auto_min"),
        min_u = t("ua.rule.auto_min_unit"),
        act = t("ua.rule.auto_action"),
        days = t("ua.rule.auto_days"),
        days_u = t("ua.rule.auto_days_unit"),
        save = t("common.save"),
    )
}
fn form_html() -> String {
    let scopes: String = SCOPES.iter().map(|k| format!("<option value=\"{k}\"{}>{}{}</option>", when(*k == "pattern", " selected"), scope_label(k), when(*k == "regex", " (PCRE)"))).collect();
    let acts: String = [("allow", ""), ("challenge", ""), ("deny", ""), ("limit", "ua.rule.limit_tip"), ("quota", "ua.rule.quota_tip"), ("tarpit", "ua.rule.tarpit_tip")]
        .iter()
        .map(|(a, tip)| {
            let tip = if tip.is_empty() { String::new() } else { format!(" title=\"{}\"", te(tip)) };
            let name = if *a == "deny" { t("ua.pol.deny403") } else { pol_label(a) };
            format!("<button type=\"button\" data-v=\"{a}\"{}{tip}>{name}</button>", when(*a == "challenge", " class=\"on\""))
        })
        .collect();
    let days: String = [1, 7, 30, 90].iter().map(|n| format!("<option value=\"{n}\">{}</option>", tf("core.unit.days", &[("n", n)]))).collect();
    format!(
        r#"<div class="panel"><div class="ph wrap"><h3>{title}</h3><span class="sub">{sub}</span></div>
<form class="pb frm tight" id="ua-rf" autocomplete="off" novalidate>
<label for="ua-rf-scope">{l_scope}</label><select class="in" id="ua-rf-scope">{scopes}</select>
<label for="ua-rf-val">{l_val}</label>
<div class="stack"><input class="in mono" id="ua-rf-val" list="ua-rf-list" spellcheck="false" autocapitalize="off"><datalist id="ua-rf-list"></datalist><div class="hint" id="ua-rf-hint"></div></div>
<label>{l_act}</label><div class="seg sm" id="ua-rf-act">{acts}</div>
<label for="ua-rf-rate" data-x="limit">{l_rate}</label><input class="in num" id="ua-rf-rate" data-x="limit" type="number" min="1" max="100000" value="30" style="width:110px">
<label for="ua-rf-quota" data-x="quota">{l_quota}</label><input class="in num" id="ua-rf-quota" data-x="quota" type="number" min="1" max="10000000" value="2000" style="width:130px">
<label for="ua-rf-rls" data-x="limit quota">{l_counter}</label>
<select class="in" id="ua-rf-rls" data-x="limit quota"><option value="all">{c_all}</option><option value="site">{c_site}</option></select>
<label for="ua-rf-path" data-x="challenge deny tarpit">{l_path}</label>
<div class="stack" data-x="challenge deny tarpit"><input class="in mono" id="ua-rf-path" placeholder="{path_ph}" spellcheck="false" autocapitalize="off"><div class="hint">{path_hint}</div></div>
<label for="ua-rf-hours" data-x="challenge deny limit quota tarpit">{l_hours}</label>
<div class="stack" data-x="challenge deny limit quota tarpit"><input class="in" id="ua-rf-hours" placeholder="{hours_ph}" style="width:150px"><div class="hint">{hours_hint}</div></div>
<label for="ua-rf-exp">{l_exp}</label><select class="in" id="ua-rf-exp"><option value="">{exp_none}</option>{days}</select>
<label for="ua-rf-host">Host</label>
<div class="stack"><input class="in" id="ua-rf-host" list="ua-rf-hosts" placeholder="{host_ph}" spellcheck="false" autocapitalize="off"><datalist id="ua-rf-hosts"></datalist></div>
<label for="ua-rf-note">{l_note}</label><input class="in" id="ua-rf-note" maxlength="120" placeholder="{optional}">
<span></span><div class="btnrow"><button type="submit" class="btn warn" id="ua-rf-ok">{ok}</button><span class="dlg-err inline" id="ua-rf-err" hidden></span></div>
</form></div>"#,
        title = t("ua.rule.add"),
        sub = t("ua.rule.add_sub"),
        l_scope = t("ua.col.scope"),
        l_val = t("ua.col.value"),
        l_act = t("ua.col.action"),
        l_rate = t("ua.rule.rate"),
        l_quota = t("ua.rule.per24h"),
        l_counter = t("ua.rule.counter"),
        c_all = t("ua.rule.counter_all"),
        c_site = t("ua.rule.counter_site"),
        l_path = t("ua.rule.path"),
        path_ph = te("ua.rule.path_ph"),
        path_hint = t("ua.rule.path_hint"),
        l_hours = t("ua.rule.hours"),
        hours_ph = te("ua.rule.hours_ph"),
        hours_hint = t("ua.rule.hours_hint"),
        l_exp = t("ua.rule.expiry"),
        exp_none = t("ua.rule.expiry_none"),
        host_ph = te("ua.rule.host_ph"),
        l_note = t("ua.col.note"),
        optional = te("ua.lc.optional"),
        ok = t("ua.rule.submit"),
    )
}
fn list_html() -> String {
    format!(
        r#"<div class="panel"><div class="ph wrap"><h3>{title}</h3><span class="sub" id="ua-r-sub"></span><span class="sp"></span>
<input class="in" id="ua-r-q" type="search" placeholder="{search}" spellcheck="false">
<a class="btn xs" href="/api/ua/rules/export" download title="{exp_tip}">{exp}</a>
<label class="btn xs" title="{imp_tip}">{imp}<input type="file" id="ua-r-imp" accept="application/json,.json" hidden></label></div>
<div class="tablewrap" id="ua-rules">{loading}</div></div>"#,
        title = t("ua.rule.custom"),
        search = te("ua.rule.search"),
        exp_tip = te("ua.rule.export_tip"),
        exp = t("ua.rule.export"),
        imp_tip = te("ua.rule.import_tip"),
        imp = t("ua.rule.import"),
        loading = loading(),
    )
}

// ---------- import, automatic rule ----------
async fn import(f: web_sys::File) {
    let text = JsFuture::from(f.unchecked_ref::<web_sys::Blob>().text()).await.ok().and_then(|v| v.as_string()).unwrap_or_default();
    let Ok(j) = serde_json::from_str::<Value>(&text) else { return toast_err(&t("ua.rule.bad_json")) };
    let rules = if j.is_array() { &j } else { j.g("rules") };
    if !rules.is_array() {
        return toast_err(&t("ua.rule.no_list"));
    }
    if !confirm_box(&tf("ua.rule.import_ask", &[("n", &rules.arr().len())]), "", "", false).await {
        return;
    }
    let r = match post("/api/ua/rules/import", &json!({ "rules": rules })).await {
        Ok(r) => r,
        Err(e) => return toast_err(&e.message),
    };
    let errs = r.g("errors").arr();
    let done = tf("ua.rule.import_done", &[("a", &r.g("added").f()), ("s", &r.g("skipped").f())]);
    if errs.is_empty() {
        toast(&done)
    } else {
        toast_err(&format!("{done} · {}", cnt("errs", errs.len())));
        web_sys::console::warn_1(&format!("UA import: {}", r.g("errors")).into());
    }
    match api("/api/ua/rules").await {
        Ok(d) => after_rules(&d),
        Err(e) => toast_err(&e.message),
    }
}
fn auto_field(k: &str) -> Option<HtmlElement> {
    root()?.q(&format!("#ua-auto [name=\"{k}\"]"))
}
fn paint_auto(d: &Value) {
    let Some(el) = root().filter(|_| d.on()) else { return };
    if let Some(c) = auto_field("crowd") {
        c.set_checked(d.g("crowd").on())
    }
    for k in ["crowd_min", "crowd_action", "crowd_days"] {
        if let Some(x) = auto_field(k) {
            x.set_val(&d.g(k).text())
        }
    }
    let added = d.g("added").arr();
    let text = if d.g("crowd").on() {
        let last = added.last().map(|x| format!(" · {}", tf("ua.rule.auto_latest", &[("p", &x.g("pattern").s().chars().take(60).collect::<String>())])));
        tf("ua.rule.auto_last", &[("v", &added.len())]) + &last.unwrap_or_default()
    } else {
        t("ua.rule.auto_off")
    };
    el.must("#ua-auto-st").txt(&text);
}
async fn save_auto() {
    let val = |k: &str| auto_field(k).map(|x| x.val()).unwrap_or_default();
    let num = |k: &str| json!(val(k).parse::<i64>().unwrap_or(0));
    let body = json!({ "crowd": auto_field("crowd").is_some_and(|x| x.checked()), "crowd_min": num("crowd_min"), "crowd_action": val("crowd_action"), "crowd_days": num("crowd_days") });
    match post("/api/ua/auto", &body).await {
        Ok(d) => {
            paint_auto(&d);
            toast(&t("ua.rule.auto_saved"))
        }
        Err(e) => toast_err(&e.message),
    }
}

// ---------- form ----------
fn known_fams(s: &St) -> Vec<String> {
    let seen = s.d.iter().flat_map(|d| &d.families).map(|f| f.fam.clone());
    seen.chain(s.kat.iter().flat_map(|k| &k.bots).map(|b| b.fam.clone())).collect()
}
fn paint_form() {
    let Some(el) = root() else { return };
    let (s, a) = (st(), action());
    R_.with_borrow_mut(|r| r.lists_for = data_id(&s));
    let scope = el.must("#ua-rf-scope").val();
    paint_seg(&el.must("#ua-rf-act"), &a);
    el.qa("#ua-rf [data-x]").iter().for_each(|x| x.hide(!x.data("x").split(' ').any(|k| k == a)));
    let lock = a == "limit" || a == "quota";
    let host = el.must("#ua-rf-host");
    host.disable(lock);
    host.set("placeholder", &t(if lock { "ua.rule.host_lock" } else { "ua.rule.host_ph" }));
    let ok = el.must("#ua-rf-ok");
    ok.txt(&t(if a == "allow" { "ua.rule.submit_allow" } else { "ua.rule.submit" }));
    ok.set_class_name(match a.as_str() {
        "allow" => "btn ok",
        "deny" | "tarpit" => "btn danger",
        _ => "btn warn",
    });
    el.must("#ua-rf-hint").txt(&t(&format!("ua.rule.hint.{scope}")));
    el.must("#ua-rf-val").set(
        "placeholder",
        &match scope.as_str() {
            "category" => cat_label(TOOL_CAT),
            "subtype" => sub_label(AI_SUBS[0]),
            "operator" => "Exa".into(),
            "contains" => "crawler.exa.ai".into(),
            "family" => "python-requests".into(),
            "pattern" => "Mozilla/#.# (compatible; Foo/#.#)".into(),
            _ => "^python-requests/".to_string(),
        },
    );
    let opts: Vec<String> = match scope.as_str() {
        "category" => s.d.iter().flat_map(|d| &d.categories).map(|c| c.cat.clone()).chain(CATS.map(String::from)).collect(),
        "subtype" => AI_SUBS.map(String::from).into_iter().chain(s.kat.iter().flat_map(|k| &k.subtypes).map(|x| x.name.clone())).collect(),
        "operator" => s.kat.iter().flat_map(|k| &k.operators).map(|o| o.0.clone()).collect(),
        "family" => known_fams(&s),
        "pattern" => s.d.iter().flat_map(|d| d.patterns.iter().take(300)).map(|p| p.pattern.clone()).collect(),
        _ => vec![],
    };
    let mut seen = HashSet::new();
    el.must("#ua-rf-list").html(&opts.iter().filter(|x| seen.insert(x.as_str())).map(|v| format!("<option value=\"{}\"></option>", esc(val_label(&scope, v)))).collect::<String>());
    el.must("#ua-rf-hosts").html(&host_list().iter().map(|h| format!("<option value=\"{}\"></option>", esc(h))).collect::<String>());
}
fn data_id(s: &St) -> usize {
    s.d.as_ref().map_or(0, |d| Rc::as_ptr(d) as usize)
}

/// Shown name → value of the server; the raw value may be typed too.
fn raw_value(s: &St, scope: &str, v: String) -> String {
    let all: Vec<String> = match scope {
        "category" => CATS.map(String::from).into(),
        "subtype" => AI_SUBS.map(String::from).into(),
        "family" => known_fams(s),
        _ => return v,
    };
    if all.contains(&v) { v } else { all.into_iter().find(|x| val_label(scope, x) == v).unwrap_or(v) }
}
/// Category of a value, "" when it is not known; decides whether "allow" is possible.
fn cat_of(s: &St, scope: &str, value: &str) -> String {
    let bot = |fam: &str| s.kat.as_ref().and_then(|k| k.bots.iter().find(|b| b.fam == fam)).map(|b| b.cat.clone());
    match scope {
        "category" => value.into(),
        "subtype" => AI_CAT.into(),
        "operator" => {
            let op = s.kat.as_ref().and_then(|k| k.operators.iter().find(|o| o.0.to_lowercase() == value.to_lowercase()));
            let cats: HashSet<String> = op.map(|o| o.1.iter().map(|f| bot(f).unwrap_or_default()).collect()).unwrap_or_default();
            if cats.len() == 1 { cats.into_iter().next().unwrap_or_default() } else { String::new() }
        }
        "family" => bot(value).or_else(|| s.d.as_ref()?.fam_cat(value.split('<').next()?.trim()).map(String::from)).unwrap_or_default(),
        "pattern" => s.d.as_ref().and_then(|d| d.patterns.iter().find(|p| p.pattern == value)).map(|p| p.cat.clone()).unwrap_or_default(),
        _ => String::new(),
    }
}

async fn submit() {
    let Some(el) = root() else { return };
    let (s, a) = (st(), action());
    let err = el.must("#ua-rf-err");
    let val = |id: &str| el.must(id).val().trim().to_string();
    let bad = |m: &str| {
        err.txt(m);
        err.hide(false)
    };
    let scope = val("#ua-rf-scope");
    let value = raw_value(&s, &scope, val("#ua-rf-val"));
    let (host, note) = (val("#ua-rf-host").to_lowercase(), val("#ua-rf-note"));
    err.hide(true);
    if value.is_empty() {
        bad(&t("ua.rule.need_value"));
        return el.must("#ua-rf-val").focus_();
    }
    if !host.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-') {
        return bad(&t("ua.rule.bad_host"));
    }
    if a == "allow" && no_allow(&cat_of(&s, &scope, &value)) {
        return bad(&t("ua.pol.no_allow_tip"));
    }
    let clear = || {
        el.must("#ua-rf-val").set_val("");
        el.must("#ua-rf-note").set_val("");
    };
    if a != "allow" {
        let num = |id: &str| json!(val(id).parse::<i64>().unwrap_or(0));
        let counted = a == "limit" || a == "quota";
        let mut ex = json!({});
        if a == "limit" {
            ex["rate"] = num("#ua-rf-rate");
        }
        if a == "quota" {
            ex["quota"] = num("#ua-rf-quota");
        }
        if counted {
            ex["rl_scope"] = val("#ua-rf-rls").into();
        } else if !val("#ua-rf-path").is_empty() {
            ex["path"] = val("#ua-rf-path").into();
        }
        if !val("#ua-rf-hours").is_empty() {
            ex["hours"] = val("#ua-rf-hours").into();
        }
        if !val("#ua-rf-exp").is_empty() {
            ex["expires_days"] = num("#ua-rf-exp");
        }
        let title = tf("ua.rule.new_title", &[("pol", &pol_label(&a))]);
        let host = if counted { String::new() } else { host };
        if dialog(Policy { op: "add".into(), scope, value, action: a, host, note, extra: ex, title, ..Policy::default() }).await {
            clear()
        }
        return;
    }
    let mut body = json!({ "op": "add", "scope": scope, "value": value, "action": "allow" });
    if !host.is_empty() {
        body["host"] = host.as_str().into();
    }
    if !note.is_empty() {
        body["note"] = note.into();
    }
    let ok = el.must("#ua-rf-ok");
    ok.disable(true);
    let r = post_rules(&body).await;
    ok.disable(false);
    match r {
        Ok(d) => {
            toast(&tf("ua.rule.allow_added", &[("v", &(val_label(&scope, &value) + &at_host(&host)))]));
            clear();
            after_rules(&d)
        }
        Err(e) => {
            bad(&e.err);
            toast_err(&e.err)
        }
    }
}

// ---------- lists ----------
fn describe(r: &Rule) -> String {
    format!("{}: {}", scope_label(&r.scope), val_label(&r.scope, &r.value))
}
fn switch(r: &Rule, name: &str) -> String {
    format!(
        "<label class=\"ua-sw\" title=\"{}\"><input type=\"checkbox\" data-rtg{} aria-label=\"{}\"><span></span></label>",
        te(if r.enabled { "ua.sw.off" } else { "ua.sw.on" }),
        when(r.enabled, " checked"),
        esc(name)
    )
}
fn preset(r: &Rule) -> String {
    let name = esc(rule_name(r));
    let (err, hits) = (r.raw.g("err"), r.raw.g("hits"));
    let regex = if r.raw.g("regex").on() { format!("\n{}", r.raw.g("regex").text()) } else { String::new() };
    let mut foot = vec![];
    if !hits.is_null() {
        foot.push(tf("ua.rule.hits", &[("v", &fmt(hits))]));
    }
    if !r.note.is_empty() {
        foot.push(esc(&r.note));
    }
    let acts: String = ["challenge", "deny"].iter().map(|a| format!("<button type=\"button\" data-ract=\"{a}\" class=\"{}\">{}</button>", if r.action == *a { format!("on pol-{a}") } else { String::new() }, pol_label(a))).collect();
    format!(
        "<div class=\"ua-pre{}\" data-rid=\"{}\">{}<div class=\"ua-pre-b\"><div class=\"ua-pre-h\"><b class=\"clip\" title=\"{name}\">{name}</b>{}</div>\
<div class=\"mono small clip mut\" title=\"{}\">{}</div>{}</div><div class=\"seg sm\" role=\"group\" aria-label=\"{}\">{acts}</div></div>",
        when(r.enabled, " on"),
        esc(&r.id),
        switch(r, &rule_name(r)),
        if err.on() { format!("<span class=\"tag deny\" title=\"{}\">{}</span>", ev(err), t("ua.lc.err")) } else { String::new() },
        esc(describe(r) + &regex),
        esc(describe(r)),
        if foot.is_empty() { String::new() } else { format!("<div class=\"small clip mut\" title=\"{}\">{}</div>", esc(&r.note), foot.join(" · ")) },
        te("ua.col.action")
    )
}
fn hits_cell(r: &Rule, active: bool) -> String {
    let (hits, created) = (r.raw.g("hits"), r.raw.g("created").f());
    if hits.is_null() {
        DASH.into()
    } else if hits.f() == 0.0 && r.enabled && active && r.action != "allow" && (created == 0.0 || now() - created > 3600.0) {
        format!("<span class=\"tag chal\" title=\"{}\">{}</span>", te("ua.rule.zero_tip"), t("ua.rule.zero"))
    } else {
        fmt(hits)
    }
}
fn own_row(r: &Rule) -> String {
    let value = val_label(&r.scope, &r.value);
    let (err, regex) = (r.raw.g("err"), r.raw.g("regex"));
    let active = r.raw.g("active") != &Value::Bool(false);
    let mut title = value.clone();
    if regex.on() {
        title += &format!("\nPCRE: {}", regex.text());
    }
    if err.on() {
        title += &format!("\n{}", tf("ua.rule.err_line", &[("err", &err.text())]));
    }
    let ext = extra_text(&r.raw);
    let all = t("ua.lc.all_hosts");
    format!(
        "<tr class=\"{}\" data-rid=\"{}\"><td>{}</td><td class=\"mono\" title=\"{}\">{}{}</td><td>{}{}{}</td><td title=\"{}\">{}</td><td title=\"{}\">{}</td><td class=\"num\">{}</td><td>{}</td>\
<td class=\"acts\"><button type=\"button\" class=\"btn xs ghost danger\" data-rdel>{}</button></td></tr>",
        when(!r.enabled, "ua-off"),
        esc(&r.id),
        esc(scope_label(&r.scope)),
        esc(title),
        if err.on() { format!("<span class=\"tag deny\">{}</span> ", t("ua.lc.err")) } else { String::new() },
        esc(value),
        act_tag(&r.action),
        if ext.is_empty() { String::new() } else { format!("<div class=\"mut small clip\" title=\"{0}\">{0}</div>", esc(ext)) },
        if !active && r.enabled { format!("<div class=\"small c-chal\" title=\"{}\">{}</div>", te("ua.rule.inactive_tip"), t("ua.rule.inactive")) } else { String::new() },
        esc(if r.host.is_empty() { &all } else { &r.host }),
        if r.host.is_empty() { format!("<span class=\"mut\">{all}</span>") } else { esc(&r.host) },
        esc(&r.note),
        or_dash(&r.note),
        hits_cell(r, active),
        switch(r, &t("ua.col.active")),
        t("ua.rule.del")
    )
}

pub fn render() {
    let Some(el) = root() else { return };
    let s = st();
    // the suggestion lists follow the data; what was typed stays
    if R_.with_borrow(|r| r.lists_for) != data_id(&s) {
        paint_form();
    }
    let (pres, tbl, warn) = (el.must("#ua-pres"), el.must("#ua-rules"), el.must("#ua-rwarn"));
    warn.hide(s.rules_warn.is_empty());
    warn.html(&if s.rules_warn.is_empty() { String::new() } else { format!("<div class=\"warnline\">{}</div>", tf("ua.rule.map_warn", &[("err", &esc(&s.rules_warn))])) });
    let Some(rules) = &s.rules else {
        let msg = if s.rules_err.is_empty() { loading() } else { err_box("ua.rule.err", &s.rules_err) };
        pres.html(&msg);
        return tbl.html(&msg);
    };
    let built: String = rules.iter().filter(|r| r.builtin).map(preset).collect();
    pres.html(&if built.is_empty() { empty(&t("ua.rule.no_presets")) } else { built });

    let own: Vec<&Rule> = rules.iter().filter(|r| !r.builtin).collect();
    let q = R_.with_borrow(|r| r.q.clone());
    let list: String = own
        .iter()
        .filter(|r| q.is_empty() || format!("{} {} {} {} {}", r.scope, r.value, val_label(&r.scope, &r.value), r.host, r.note).to_lowercase().contains(&q))
        .map(|r| own_row(r))
        .collect();
    el.must("#ua-r-sub").txt(&tf("ua.rule.sub", &[("r", &cnt("rules", own.len())), ("a", &fmt(own.iter().filter(|r| r.enabled).count()))]));
    if list.is_empty() {
        return tbl.html(&empty(&t(if own.is_empty() { "ua.rule.none" } else { "ua.rule.no_match" })));
    }
    tbl.html(&format!(
        "<table class=\"tbl ua-rt\">{}<thead><tr>{}</tr></thead><tbody>{list}</tbody></table>",
        colgroup(&[94, 0, 96, 18, 15, 64, 58, 54]),
        ths("ua.col.scope|ua.col.value|ua.col.action|Host|ua.col.note|#ua.rule.h60^ua.rule.h60_tip|ua.col.active|")
    ));
}

// ---------- events ----------
fn rule_at(x: &HtmlElement) -> Option<Rule> {
    let id = x.up("[data-rid]")?.data("rid");
    st().rules?.iter().find(|r| r.id == id).cloned()
}
async fn send(body: Value, done: String) {
    match post_rules(&body).await {
        Ok(d) => {
            toast(&done);
            after_rules(&d)
        }
        Err(e) => toast_err(&e.err),
    }
}
fn on_change(e: Event) {
    let Some(x) = e.hit("[data-rtg]") else { return };
    let Some(r) = rule_at(&x) else { return };
    let on = x.checked();
    // it keeps its old state until the answer is there
    x.set_checked(!on);
    let name = rule_name(&r);
    if on && r.action != "allow" {
        let extra = ["rate", "quota", "rl_scope", "path", "hours"].iter().filter(|k| !r.raw.g(k).is_null()).map(|k| (k.to_string(), r.raw.g(k).clone())).collect::<serde_json::Map<_, _>>();
        let (sub, title) = if r.builtin { (t("ua.lc.builtin_rule"), t("ua.rule.open_builtin")) } else { (String::new(), t("ua.rule.open_rule")) };
        let o = Policy { op: "toggle".into(), id: r.id, scope: r.scope, value: r.value, label: name, sub, action: r.action, host: r.host, extra: extra.into(), title, ..Policy::default() };
        return spawn(async move {
            dialog(o).await;
        });
    }
    x.disable(true);
    spawn(async move {
        send(json!({ "op": "toggle", "id": r.id, "enabled": on }), tf(if on { "ua.rule.turned_on" } else { "ua.rule.turned_off" }, &[("name", &name)])).await;
        x.disable(false);
    })
}
fn on_click(e: Event) {
    if let Some(r) = e.hit("[data-rdel]").and_then(|b| rule_at(&b)) {
        return spawn(async move {
            let body = format!("<p><code>{}</code> → {}{}</p>", esc(describe(&r)), esc(pol_label(&r.action)), esc(at_host(&r.host)));
            if confirm_box(&t("ua.rule.del_ask"), &body, &t("common.delete"), true).await {
                send(json!({ "op": "delete", "id": r.id }), t("ua.rule.deleted")).await
            }
        });
    }
    let Some(b) = e.hit("[data-ract]").filter(|b| !b.has_cls("on")) else { return };
    let Some(r) = rule_at(&b) else { return };
    let (action, name) = (b.data("ract"), rule_name(&r));
    let pol = pol_label(&action);
    spawn(async move {
        if r.enabled {
            // the rule is live: show first what the other action would do
            let title = tf("ua.rule.set_title", &[("pol", &pol)]);
            dialog(Policy { op: "set".into(), scope: r.scope, value: r.value, label: name, sub: t("ua.lc.builtin_rule"), action, host: r.host, lock_host: true, title, ..Policy::default() }).await;
            return;
        }
        let mut body = json!({ "op": "set", "scope": r.scope, "value": r.value, "action": action });
        if !r.host.is_empty() {
            body["host"] = r.host.as_str().into();
        }
        send(body, tf("ua.rule.set_off", &[("name", &name), ("pol", &pol)])).await
    })
}
