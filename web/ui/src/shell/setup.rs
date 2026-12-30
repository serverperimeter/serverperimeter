//! Setup wizard (/setup, administrators only): environment → alerts (Telegram) → language and time → plugins.
//! Paths are changed in their row (change → check → save) and written to the configuration file; the panel does not restart
//! itself, it shows the command. A value that comes from an environment variable is read only.
use super::kit::*;
use crate::i18n::{langs, set_lang};
use crate::prelude::*;

const STEPS: [&str; 4] = ["env", "alerts", "locale", "plugins"];

#[derive(Clone)]
struct Edit {
    id: u64,
    key: String,
    value: String,
    /// Answer of the check; null before it.
    res: Value,
}
#[derive(Clone, Default)]
struct S {
    d: Value,
    /// Alert settings; null when they could not be read.
    al: Value,
    step: usize,
    token: String,
    chat: String,
    /// What was chosen here, {} until the page was seen.
    ui: Value,
    plugins: serde_json::Map<String, Value>,
    edit: Option<Edit>,
}
thread_local! {
    static S_: RefCell<S> = RefCell::default();
    static NEXT: Cell<u64> = const { Cell::new(1) };
}
fn st<T>(f: impl FnOnce(&S) -> T) -> T {
    S_.with_borrow(f)
}
fn set<T>(f: impl FnOnce(&mut S) -> T) -> T {
    S_.with_borrow_mut(f)
}
fn page() -> HtmlElement {
    el("#setup")
}

// Detail of a check: a known code, or text of the server (HAProxy version, socket error).
const CODES: [&str; 14] = ["ok", "auto", "nocpanel", "empty", "missing", "denied", "notfile", "notdir", "nothaproxy", "format", "clock", "badcert", "off", "busy"];
fn state_text(d: &str) -> String {
    if CODES.contains(&d) { t(&format!("setup.state.{d}")) } else { d.into() }
}
fn fix_text(d: &str) -> String {
    when(matches!(d, "format" | "clock" | "nothaproxy"), || t(&format!("setup.fix.{d}")))
}

fn edit_html(c: &Value, ed: &Edit) -> String {
    let r = &ed.res;
    let (ok, soft) = (r.g("ok").on(), r.g("soft").on());
    let tone = if r.is_null() {
        ""
    } else if ok {
        "c-ok"
    } else {
        pick(soft, "c-chal", "c-deny")
    };
    let detail = r.g("detail").text();
    let text = when(!r.is_null(), || if r.g("err").on() { r.g("err").text() } else { tf("setup.path.checked", &[("state", &state_text(&detail))]) });
    let fix = fix_text(&detail);
    let reset = when(c.g("source").s() == "file" && !c.g("default").is_null(), || {
        cat!("<button type=\"button\" class=\"btn sm ghost\" data-pathreset>", tfe("setup.path.reset", &[("value", &c.g("default").text())]), "</button>")
    });
    cat!(
        "<form class=\"path-edit\" data-pathform=\"",
        esc(&ed.key),
        "\">\n<input class=\"in mono\" id=\"s-path\" aria-label=\"",
        te(&format!("setup.check.{}", ed.key)),
        "\" aria-describedby=\"s-pathres\" autocomplete=\"off\" spellcheck=\"false\" value=\"",
        esc(&ed.value),
        "\">\n<button type=\"submit\" class=\"btn sm\">",
        te("setup.path.check"),
        "</button>\n<button type=\"button\" class=\"btn sm pri\" data-pathsave",
        pick(ok || soft, "", " disabled"),
        ">",
        te("common.save"),
        "</button>\n<button type=\"button\" class=\"btn sm ghost\" data-pathcancel>",
        te("common.cancel"),
        "</button>\n",
        reset,
        "<div id=\"s-pathres\" class=\"small ",
        tone,
        "\" role=\"status\">",
        esc(text),
        when(!fix.is_empty(), || cat!("<div class=\"mut\">", esc(&fix), "</div>")),
        "</div></form>"
    )
}
fn row_html(c: &Value, edit: Option<&Edit>) -> String {
    let key = c.g("key").text();
    let name = t(&format!("setup.check.{key}"));
    let edit = edit.filter(|e| e.key == key);
    let source = c.g("source").text();
    let src = if key == "db" && source != "env" { t("setup.path.db_note") } else { tf(&format!("setup.path.src_{source}"), &[("env", &c.g("env").text())]) };
    let (ok, required) = (c.g("ok").on(), c.g("required").on());
    let detail = c.g("detail").text();
    let fix = fix_text(&detail);
    let button = when(c.g("editable").on() && edit.is_none(), || {
        cat!("<button type=\"button\" class=\"btn xs ghost\" data-pathedit=\"", esc(&key), "\" aria-label=\"", tfe("setup.path.edit_label", &[("name", &name)]), "\">", te("setup.path.edit"), "</button>")
    });
    cat!(
        "<tr><td><span class=\"lamp ",
        if ok { "ok" } else { pick(required, "bad", "warn") },
        "\"></span></td><td><b>",
        esc(&name),
        "</b><div class=\"mut small\">",
        te(&format!("setup.check.{key}_why")),
        "</div><div class=\"path-val\"><code>",
        ev(c.g("path")),
        "</code>",
        button,
        "</div>",
        when(!c.g("saved").is_null(), || cat!("<div class=\"small c-chal\">", tfe("setup.path.waiting", &[("value", &c.g("saved").text())]), "</div>")),
        match edit {
            Some(e) => edit_html(c, e),
            None => cat!("<div class=\"mut small\">", esc(src), "</div>"),
        },
        "</td><td class=\"",
        if ok { "" } else { pick(required, "c-deny", "c-chal") },
        "\">",
        esc(state_text(&detail)),
        when(!fix.is_empty(), || cat!("<div class=\"mut small\">", esc(&fix), "</div>")),
        "</td></tr>"
    )
}
fn stack_html(d: &Value) -> String {
    let row = |r: &Value| {
        let v = r.g("value");
        cat!("<tr><td>", te(&format!("setup.stack.{}", r.g("key").s())), "</td><td", pick(v.on(), "", " class=\"mut\""), ">", if v.on() { ev(v) } else { te("setup.stack.none") }, "</td></tr>")
    };
    cat!("<h3>", te("setup.stack.title"), "</h3><table class=\"tbl setup-stack\"><tbody>", d.g("stack").arr().iter().map(row).collect::<String>(), "</tbody></table>")
}
fn env_html(s: &S) -> String {
    let d = &s.d;
    let paths = d.g("paths").arr();
    let bad = paths.iter().filter(|c| !c.g("ok").on() && c.g("required").on()).count();
    cat!(
        "<p>",
        tfe("setup.env.intro", &[("host", &d.g("host").text())]),
        " ",
        tfe("setup.path.file", &[("file", &d.g("file").text())]),
        "</p><table class=\"tbl paths\"><tbody>",
        paths.iter().map(|c| row_html(c, s.edit.as_ref())).collect::<String>(),
        "</tbody></table>",
        when(d.g("restart_required").on(), || cat!("<div class=\"warnline\">", te("setup.path.restart"), " <code>", ev(d.g("restart")), "</code></div>")),
        if bad > 0 { cat!("<div class=\"warnline\">", tfe("setup.env.blocked", &[("n", &bad)]), "</div>") } else { cat!("<div class=\"okline\">", te("setup.env.ready"), "</div>") },
        "<div class=\"btnrow\"><button type=\"button\" class=\"btn\" data-recheck>",
        te("setup.env.recheck"),
        "</button></div>",
        stack_html(d),
    )
}
fn alerts_html(s: &S) -> String {
    let saved = s.al.g("telegram_token_set").on();
    let chat = if s.chat.is_empty() { s.al.g("chat_id").text() } else { s.chat.clone() };
    let how: String = (1..=3).map(|i| cat!("<li>", te(&format!("setup.alerts.how{i}")), "</li>")).collect();
    cat!(
        "<p>",
        te("setup.alerts.intro"),
        "</p><ol class=\"small mut\">",
        how,
        "</ol><div class=\"frm\"><label for=\"s-tt\">",
        te("settings.alerts.token"),
        "</label><input class=\"in mono\" id=\"s-tt\" type=\"password\" autocomplete=\"new-password\" placeholder=\"",
        if saved { te("settings.alerts.tokenSavedPlaceholder") } else { "123456:ABC…".into() },
        "\" value=\"",
        esc(&s.token),
        "\"><label for=\"s-tc\">",
        te("settings.alerts.chatId"),
        "</label><input class=\"in mono\" id=\"s-tc\" inputmode=\"numeric\" value=\"",
        esc(chat),
        "\"><span></span><div class=\"btnrow\"><button type=\"button\" class=\"btn\" data-tgtest>",
        te("setup.alerts.test"),
        "</button><span class=\"sub\" id=\"s-tgres\">",
        when(saved, || te("settings.alerts.tokenSaved")),
        "</span></div></div><div class=\"hint\">",
        te("setup.alerts.skip"),
        "</div>"
    )
}
/// Saves and turns alerts on when a token or chat id was typed; leaves everything alone when both are empty.
async fn save_alerts() -> Res<()> {
    let (token, chat) = st(|s| (s.token.clone(), s.chat.clone()));
    if token.is_empty() && chat.is_empty() {
        return Ok(());
    }
    let mut b = json!({ "enabled": true, "chat_id": chat });
    if !token.is_empty() {
        b["telegram_token"] = token.into();
    }
    let al = post("/api/alerts/settings", &b).await?;
    set(|s| {
        s.al = al;
        s.token.clear()
    });
    Ok(())
}
fn locale_html(s: &S) -> String {
    let u = s.d.g("ui");
    let val = |k: &str| if s.ui.g(k).on() { s.ui.g(k).text() } else { u.g(k).text() };
    let brand = if s.ui.has("brand") { s.ui.g("brand") } else { u.g("brand") };
    let server_langs: Vec<String> = u.g("langs").arr().iter().map(|x| x.text()).collect();
    let server_tz = u.g("server_tz").text();
    cat!(
        "<div class=\"frm\"><label for=\"s-l\">",
        te("product.look.my_lang"),
        "</label><select class=\"in\" id=\"s-l\">",
        lang_options(&langs(), &lang()),
        "</select><label for=\"s-sl\">",
        te("product.look.server_lang"),
        "</label><select class=\"in\" id=\"s-sl\">",
        lang_options(&server_langs, &val("lang")),
        "</select><span></span><div class=\"hint\">",
        te("product.look.server_lang_hint"),
        "</div><label for=\"s-tz\">",
        te("product.look.tz"),
        "</label><select class=\"in\" id=\"s-tz\">",
        zone_options(&val("tz"), &server_tz, &["UTC"]),
        "</select><span></span><div class=\"hint\">",
        tfe("product.look.tz_hint", &[("tz", &server_tz)]),
        "</div><label for=\"s-b\">",
        te("product.look.brand"),
        "</label><input class=\"in\" id=\"s-b\" maxlength=\"40\" value=\"",
        ev(brand),
        "\"></div>"
    )
}
fn plugins_html(s: &S) -> String {
    let row = |p: &Value| {
        let key = p.g("key").text();
        let on = s.plugins.get(&key).map_or(p.g("on").on() && p.g("found").on(), |v| v.on());
        super::settings::plugin_row(p, on, false)
    };
    cat!("<p>", te("setup.plugins.intro"), "</p>", s.d.g("plugins").arr().iter().map(row).collect::<String>())
}

/// Keeps what is typed on the current page.
fn capture() {
    let v = |id: &str| find(id).map(|e| e.val().trim().to_string());
    let (tt, tc, tz, sl, brand) = (v("#s-tt"), v("#s-tc"), v("#s-tz"), v("#s-sl"), v("#s-b"));
    let plugs: Vec<(String, bool)> = page().qa("[data-plug]").iter().map(|c| (c.data("plug"), c.checked())).collect();
    set(|s| {
        if let Some(token) = tt {
            s.token = token;
            s.chat = tc.unwrap_or_default();
        }
        if let Some(tz) = tz {
            s.ui = json!({ "tz": tz, "lang": sl, "brand": brand });
        }
        s.plugins.extend(plugs.into_iter().map(|(k, v)| (k, v.into())));
    })
}
fn render() {
    let html = st(|s| {
        let last = s.step == STEPS.len() - 1;
        let body = match STEPS[s.step] {
            "env" => env_html(s),
            "alerts" => alerts_html(s),
            "locale" => locale_html(s),
            _ => plugins_html(s),
        };
        let step = |(i, k): (usize, &&str)| {
            let on = i == s.step;
            cat!("<li class=\"", if on { "on" } else { pick(i < s.step, "done", "") }, "\"", pick(on, " aria-current=\"step\"", ""), ">", te(&format!("setup.step.{k}")), "</li>")
        };
        cat!(
            "<div class=\"setup-card\"><h1>",
            tfe("setup.title", &[("brand", &crate::dom::body().data("brand"))]),
            "</h1><ol class=\"setup-steps\">",
            STEPS.iter().enumerate().map(step).collect::<String>(),
            "</ol><section>",
            body,
            "</section><div class=\"dlg-err\" hidden></div><div class=\"dlg-foot\">",
            when(s.d.g("done").on(), || cat!("<a class=\"btn ghost\" href=\"/\">", te("setup.to_panel"), "</a>")),
            "<span class=\"sp\"></span>",
            when(s.step > 0, || cat!("<button type=\"button\" class=\"btn ghost\" data-back>", te("setup.back"), "</button>")),
            "<button type=\"button\" class=\"btn pri\" data-next>",
            te(pick(last, "setup.finish", "setup.next")),
            "</button></div></div>"
        )
    });
    page().html(&html);
}
async fn load() -> Res<()> {
    let (d, al) = join(api("/api/setup"), api("/api/alerts/settings")).await;
    let d = d?;
    set(|s| {
        s.d = d;
        s.al = al.unwrap_or(Value::Null)
    });
    Ok(())
}

// ---------- paths ----------
fn focus_path(sel: &str) {
    if let Some(e) = page().q(sel) {
        e.focus_()
    }
}
/// The edit is still the one that asked.
fn editing(id: u64) -> bool {
    st(|s| s.edit.as_ref().is_some_and(|e| e.id == id))
}
async fn check_path() {
    let value = find("#s-path").map(|e| e.val().trim().to_string()).unwrap_or_default();
    let Some(ed) = set(|s| {
        let e = s.edit.as_mut()?;
        e.value = value;
        Some(e.clone())
    }) else {
        return;
    };
    let r = post("/api/paths/check", &json!({ "key": ed.key, "value": ed.value })).await.unwrap_or_else(|x| json!({ "ok": false, "err": x.message }));
    if !editing(ed.id) {
        return;
    }
    let good = r.g("ok").on() || r.g("soft").on();
    set_result(r);
    focus_path(pick(good, "[data-pathsave]", "#s-path"));
}
fn set_result(r: Value) {
    set(|s| {
        if let Some(e) = &mut s.edit {
            e.res = r
        }
    });
    render()
}
/// `None`: back to the default.
async fn save_path(value: Option<String>) {
    let Some(ed) = st(|s| s.edit.clone()) else { return };
    let mut paths = serde_json::Map::new();
    paths.insert(ed.key.clone(), value.map_or(Value::Null, Value::from));
    match post("/api/paths", &json!({ "set": paths })).await {
        Err(x) => {
            if !editing(ed.id) {
                return;
            }
            let detail = x.data.g("detail");
            let err = if detail.on() { format!("{} {}", x.message, state_text(&detail.text())) } else { x.message };
            set_result(json!({ "ok": false, "err": err }));
            focus_path("#s-path")
        }
        Ok(r) => {
            set(|s| {
                merge(&mut s.d, &r);
                s.edit = None
            });
            render();
            focus_path(&format!("[data-pathedit=\"{}\"]", ed.key));
            toast(&t("setup.path.saved"))
        }
    }
}

fn show_error(m: &str) {
    if let Some(b) = page().q(".dlg-err") {
        show_err(&b, m)
    }
}
async fn test_alert() {
    capture();
    let r = match save_alerts().await {
        Ok(()) => post_ok("/api/alerts/test", &json!({}), "settings.alerts.sendFailed").await,
        Err(e) => Err(e),
    };
    let Some(out) = find("#s-tgres") else { return };
    out.txt(&r.as_ref().map_or_else(|x| x.message.clone(), |_| t("settings.alerts.testSent")));
    out.set_class_name(pick(r.is_ok(), "sub c-ok", "sub c-deny"));
}
async fn next() {
    capture();
    let step = set(|s| {
        s.edit = None;
        s.step
    });
    if STEPS[step] == "alerts" {
        if let Err(x) = save_alerts().await {
            return show_error(&x.message);
        }
    }
    if step < STEPS.len() - 1 {
        set(|s| s.step = step + 1);
        return render();
    }
    let b = st(|s| json!({ "ui": if s.ui.is_null() { json!({}) } else { s.ui.clone() }, "plugins": s.plugins }));
    match post("/api/setup/finish", &b).await {
        Ok(_) => {
            toast(&t("setup.done"));
            after(700, || {
                let _ = window().location().set_href("/");
            })
        }
        Err(x) => show_error(&x.message),
    }
}
fn click(e: Event) {
    let hit = |s: &str| e.hit(s).is_some();
    if hit("[data-recheck]") {
        spawn(async {
            match load().await {
                Ok(()) => render(),
                Err(x) => show_error(&x.message),
            }
        });
    } else if let Some(b) = e.hit("[data-pathedit]") {
        let key = b.data("pathedit");
        set(|s| {
            let value = s.d.g("paths").arr().iter().find(|x| x.g("key").s() == key).map(|c| if c.g("saved").is_null() { c.g("path").text() } else { c.g("saved").text() }).unwrap_or_default();
            s.edit = Some(Edit { id: NEXT.replace(NEXT.get() + 1), key, value, res: Value::Null })
        });
        render();
        if let Some(i) = find("#s-path") {
            select_input(&i)
        }
    } else if hit("[data-pathsave]") {
        spawn(save_path(st(|s| s.edit.as_ref().map(|e| e.value.clone()))))
    } else if hit("[data-pathreset]") {
        spawn(save_path(None))
    } else if hit("[data-pathcancel]") {
        let ed = set(|s| s.edit.take());
        render();
        if let Some(ed) = ed {
            focus_path(&format!("[data-pathedit=\"{}\"]", ed.key))
        }
    } else if hit("[data-back]") {
        capture();
        set(|s| s.step = s.step.saturating_sub(1));
        render()
    } else if hit("[data-tgtest]") {
        spawn(test_alert())
    } else if hit("[data-next]") {
        spawn(next())
    }
}

pub fn start() {
    let p = page();
    p.on("submit", |e| {
        e.prevent_default();
        if e.hit("[data-pathform]").is_some() {
            spawn(check_path())
        }
    });
    // a changed value has to be checked again before it can be saved
    p.on("input", |e| {
        if e.target_el().is_none_or(|x| x.id() != "s-path") {
            return;
        }
        set(|s| {
            if let Some(ed) = &mut s.edit {
                ed.res = Value::Null
            }
        });
        if let Some(b) = page().q("[data-pathsave]") {
            b.disable(true)
        }
        if let Some(b) = find("#s-pathres") {
            b.txt("")
        }
    });
    p.on("keydown", |e| {
        if e.key() == "Escape" && e.target_el().is_some_and(|x| x.id() == "s-path") {
            if let Some(b) = page().q("[data-pathcancel]") {
                b.click()
            }
        }
    });
    p.on("change", |e| {
        if let Some(x) = e.target_el().filter(|x| x.id() == "s-l") {
            capture();
            set_lang(&x.val())
        }
    });
    p.on("click", click);
    spawn(async {
        match load().await {
            Ok(()) => render(),
            Err(e) => page().html(&cat!("<div class=\"setup-card\">", failed(&e.message), "</div>")),
        }
    });
}
