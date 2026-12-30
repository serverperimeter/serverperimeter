//! Frame of the panel: grouped menu, top bar (title, window, quick ban and global mode), pulse strip and the tab containers.
//! Built before anything else; the ids (#tabs, #win, #qb…, #gmode, #pulse) are fixed.
use super::kit::*;
use super::tab_title;
use crate::i18n::{langs, set_lang};
use crate::prelude::*;
use crate::screens::{self, Menu};
use wasm_bindgen::closure::Closure;

type ModeFn = Rc<dyn Fn()>;
thread_local! {
    static KNOWN: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    static ON_MODE: RefCell<Option<ModeFn>> = const { RefCell::new(None) };
}
fn or(s: String, d: &str) -> String {
    if s.is_empty() { d.into() } else { s }
}
pub fn brand() -> String {
    or(body().data("brand"), "ServerPerimeter")
}
fn mode_key() -> String {
    format!("hpm.mode.{}", or(user(), "panel"))
}
/// The first visit starts in simple mode; a browser that used the panel before (it has saved preferences) stays advanced.
/// The choice is saved at once, so that preferences made later do not move a new user to advanced mode.
pub fn mode() -> String {
    if scoped() {
        return "simple".into();
    }
    ls_get(&mode_key()).filter(|m| !m.is_empty()).unwrap_or_else(|| {
        let m = if ls_get("hpm.m").is_some() { "advanced" } else { "simple" };
        ls_set(&mode_key(), m);
        m.into()
    })
}
pub fn nav() -> Vec<Menu> {
    screens::menu(mode() == "simple")
}
pub fn tab_allowed(id: &str) -> bool {
    !body().data("hidden-tabs").split(',').any(|x| x == id)
}
pub fn set_mode_handler(f: impl Fn() + 'static) {
    ON_MODE.with_borrow_mut(|m| *m = Some(Rc::new(f)))
}

fn nav_html() -> String {
    let known = KNOWN.with_borrow(|k| k.clone());
    let group = |(g, ids): &Menu| {
        let items: String = ids
            .iter()
            .filter(|id| known.contains(id))
            .map(|id| {
                let hint = format!("shell.hint.{id}");
                let hint = if crate::i18n::has(&hint) { te(&hint) } else { String::new() };
                cat!("<a href=\"#", id, "\" data-tab=\"", id, "\" title=\"", hint, "\">", esc(tab_title(id)), "</a>")
            })
            .collect();
        when(!items.is_empty(), || cat!("<div class=\"ng\" data-group=\"", g, "\"><h2>", te(&format!("shell.group.{g}")), "</h2>", items, "</div>"))
    };
    nav().iter().map(group).collect()
}
fn paint_mode() {
    let m = mode();
    body().set_data("mode", &m);
    el("#tabs").html(&nav_html());
    let b = |v: &str| {
        let on = v == m;
        cat!("<button type=\"button\" data-mode=\"", v, "\" class=\"", pick(on, "on", ""), "\" aria-pressed=\"", on, "\">", te(&format!("shell.mode.{v}")), "</button>")
    };
    el("#side-mode").html(&cat!("<div class=\"seg sm\" role=\"group\" aria-label=\"", te("shell.mode.title"), "\">", b("simple"), b("advanced"), "</div>"));
}

pub fn theme() -> String {
    root().data("theme")
}
pub fn set_theme(v: &str) {
    ls_set("hpm.theme", v);
    // charts on a canvas read their colours when the page loads
    let _ = window().location().reload();
}
pub fn other_theme() -> &'static str {
    if theme() == "light" { "dark" } else { "light" }
}

// ---------- labels ----------
// In form grids the label is the sibling before the field (<label>name</label><input>). Fields without "for" get their
// name when they receive focus, and a click on the label focuses the field.
const FIELD: &str = "input, select, textarea";
fn has_control(label: &HtmlElement) -> bool {
    prop(label, "control").is_truthy()
}
fn prev_label(field: &HtmlElement) -> Option<HtmlElement> {
    let end = body();
    let mut n = field.clone();
    while n != end {
        if let Some(p) = n.previous_element_sibling().map(|p| p.unchecked_into::<HtmlElement>()) {
            if p.is("label") && !has_control(&p) {
                return Some(p);
            }
        }
        let up = n.parent_element()?.unchecked_into::<HtmlElement>();
        if n != *field && up.qa(FIELD).len() > 1 {
            break;
        }
        n = up;
    }
    None
}
fn name_field(e: &Event) -> Option<()> {
    let f = e.target_el().filter(|f| f.is(FIELD) && f.attr("aria-label").is_none() && f.attr("aria-labelledby").is_none())?;
    let labels = js_sys::Reflect::get(&prop(&f, "labels"), &"length".into()).ok().and_then(|n| n.as_f64()).unwrap_or(0.0);
    if labels > 0.0 {
        return None;
    }
    let name = match prev_label(&f) {
        Some(l) => l.get_txt().trim().to_string(),
        None => f.attr("placeholder").filter(|p| !p.is_empty())?,
    };
    f.set("aria-label", &name);
    Some(())
}
fn focus_labelled(e: &Event) -> Option<()> {
    let l = e.hit("label").filter(|l| !has_control(l) && l.attr("for").is_none_or(|f| f.is_empty()))?;
    let next: HtmlElement = l.next_element_sibling()?.unchecked_into();
    let f = if next.is(FIELD) { next } else { next.q(FIELD)? };
    if prev_label(&f).as_ref() == Some(&l) {
        f.focus_()
    }
    Some(())
}

// ---------- observers ----------
/// Calls `f` when nodes below `e` come or go.
pub fn observe(e: &HtmlElement, f: impl FnMut() + 'static) {
    let c = Closure::<dyn FnMut()>::new(f).into_js_value();
    if let Ok(o) = web_sys::MutationObserver::new(c.unchecked_ref()) {
        let init = web_sys::MutationObserverInit::new();
        init.set_child_list(true);
        init.set_subtree(true);
        let _ = o.observe_with_options(e, &init);
    }
}
/// Scrolled tables have to be reachable by keyboard: an overflowing .tablewrap may take the focus.
fn mark_scrollers() {
    for w in find_all(".tablewrap:not([tabindex])") {
        if w.offset_parent().is_some() && (w.scroll_height() > w.client_height() + 1 || w.scroll_width() > w.client_width() + 1) {
            w.set_tab_index(0)
        }
    }
}

/// Listeners that hold for the whole page.
pub fn watch_page() {
    listen(&document(), "focusin", |e| {
        name_field(&e);
    });
    listen(&document(), "click", |e| {
        focus_labelled(&e);
    });
    // live screens change all the time: looked at once a second at most
    let wait = Timer::default();
    observe(&body(), move || {
        if !wait.pending() {
            wait.set(1000, mark_scrollers)
        }
    });
}

fn side_open() -> bool {
    body().has_cls("side-open")
}
fn set_side(on: bool) {
    body().cls("side-open", on);
    el("#side-toggle").set("aria-expanded", pick(on, "true", "false"));
}
/// Closes the drop-downs that `keep` does not hold open.
fn close_pops(keep: impl Fn(&HtmlElement) -> bool, focus: bool) {
    for d in find_all("details.pop[open]") {
        if keep(&d) {
            continue;
        }
        d.unset("open");
        if focus {
            if let Some(s) = d.q("summary") {
                s.focus_()
            }
        }
    }
}

pub fn build(ids: Vec<&'static str>) {
    let sections: String = ids.iter().map(|id| cat!("<section class=\"tab\" id=\"tab-", id, "\" role=\"tabpanel\" hidden></section>")).collect();
    KNOWN.with_borrow_mut(|k| *k = ids);
    let wins: String = [1, 5, 15, 30, 60].iter().map(|m| cat!("<button type=\"button\" data-m=\"", m, "\">", m, " ", te("core.unit.min"), "</button>")).collect();
    let html = cat!(
        "<a class=\"skip\" href=\"#main\">",
        te("shell.skip"),
        "</a><aside class=\"app-side\" id=\"side\" aria-label=\"",
        te("shell.menu"),
        "\"><a class=\"brand\" href=\"/\">",
        esc(brand()),
        "</a><button type=\"button\" class=\"side-cmd\" data-cmd><span>",
        te("shell.cmd.open"),
        "</span><kbd>Ctrl K</kbd></button><nav class=\"side-nav\" id=\"tabs\" aria-label=\"",
        te("shell.menu"),
        "\"></nav><div class=\"side-foot\"><div class=\"side-row\" id=\"side-mode\"></div><div class=\"side-row\"><select class=\"in sm\" id=\"ui-lang\" aria-label=\"",
        te("shell.language"),
        "\">",
        lang_options(&langs(), &lang()),
        "</select> <button type=\"button\" class=\"btn sm ghost\" id=\"ui-theme\">",
        te(&format!("shell.theme.{}", other_theme())),
        "</button></div><div class=\"side-row\"><span class=\"mut small\" id=\"ui-user\" title=\"",
        te(&format!("product.role.{}", or(role(), "admin"))),
        "\">",
        esc(or(user(), "panel")),
        "</span><a class=\"out\" href=\"/logout\">",
        te("shell.logout"),
        "</a></div></div></aside>",
        r##"<div class="work"><header class="top"><div class="bar">
<button type="button" class="btn ghost side-toggle" id="side-toggle" aria-controls="side" aria-expanded="false" aria-label=""##,
        te("shell.menu"),
        "\">☰</button>\n<h1 class=\"pg\" id=\"pg-title\"></h1>\n<div class=\"seg win\" id=\"win\" role=\"group\" aria-label=\"",
        te("shell.window"),
        "\">",
        wins,
        "</div>\n<span class=\"sp\"></span>\n<span class=\"upd\" id=\"upd\"></span>\n<span class=\"lamp\" id=\"wsLamp\" role=\"img\" aria-label=\"",
        te("shell.live"),
        "\" title=\"",
        te("shell.live"),
        "\"></span>\n",
        quick_ban_html(),
        gmode_html(),
        "</div><canvas class=\"pulse\" id=\"pulse\" aria-label=\"",
        te("shell.pulse"),
        "\"></canvas></header><main id=\"main\">",
        sections,
        "</main></div>",
    );
    body().insert("afterbegin", &html);
    paint_mode();
    el("#side-mode").on("click", |e| {
        let Some(m) = e.hit("[data-mode]").map(|b| b.data("mode")).filter(|m| *m != mode()) else { return };
        ls_set(&mode_key(), &m);
        paint_mode();
        if let Some(f) = ON_MODE.with_borrow(|f| f.clone()) {
            f()
        }
    });
    let l = el("#ui-lang");
    l.clone().on("change", move |_| set_lang(&l.val()));
    el("#ui-theme").on("click", |_| set_theme(other_theme()));
    el("#side-toggle").on("click", |_| set_side(!side_open()));
    el("#side").on("click", |e| {
        if e.hit("a[data-tab]").is_some() {
            set_side(false)
        }
    });
    // drop-downs close on a click outside and on Esc; only one is open at a time
    listen(&document(), "click", |e| {
        let at = e.target_el();
        close_pops(|d| at.as_ref().is_some_and(|a| d.contains(Some(a))), false);
        if side_open() && e.hit("#side, #side-toggle").is_none() {
            set_side(false)
        }
    });
    listen(&document(), "keydown", |e| {
        if e.key() == "Escape" {
            close_pops(|_| false, true);
            set_side(false)
        }
    });
}
fn quick_ban_html() -> String {
    cat!(
        "<details class=\"pop\" id=\"qb-pop\"><summary class=\"btn\">",
        te("shell.qb.title"),
        "</summary>\n<form class=\"qb pop-body\" id=\"qb\" autocomplete=\"off\" novalidate aria-label=\"",
        te("shell.qb.title"),
        "\">\n<label class=\"lbl\" for=\"qb-in\">",
        te("shell.qb.target"),
        r##"</label>
<span class="qb-field"><input class="in mono" id="qb-in" placeholder="1.2.3.4 · 189.113.64.0/20 · 2a03:2880::/32" spellcheck="false" autocapitalize="off">
<span class="qb-msg" id="qb-msg" role="status" hidden></span></span>
<select class="in" id="qb-dur" aria-label=""##,
        te("shell.qb.duration"),
        "\"></select>\n<select class=\"in\" id=\"qb-act\" aria-label=\"",
        te("shell.qb.action"),
        "\"><option value=\"deny\">",
        te("shell.qb.deny"),
        "</option><option value=\"challenge\">Challenge</option></select>\n<label class=\"chk\"><input type=\"checkbox\" id=\"qb-cf\"> ",
        te("shell.qb.cf"),
        "</label>\n<button type=\"submit\" class=\"btn danger\">",
        te("shell.qb.submit"),
        "</button>\n</form></details>\n",
    )
}
fn gmode_html() -> String {
    let b = |m: &str| cat!("<button type=\"button\" data-gm=\"", m, "\">", te(&format!("shell.gmode.{m}")), "</button>");
    cat!(
        "<details class=\"pop\" id=\"gm-pop\"><summary class=\"btn\" id=\"gm-sum\"><span class=\"lamp ok\" id=\"gm-lamp\"></span><span id=\"gm-label\">",
        te("shell.gmode.normal"),
        "</span></summary>\n<div class=\"pop-body gm-body\"><p class=\"small mut\">",
        te("shell.gmode.help"),
        "</p><div class=\"seg gmode\" id=\"gmode\" role=\"group\" aria-label=\"",
        te("shell.gmode.title"),
        "\">",
        b("normal"),
        b("permit"),
        b("deny"),
        "</div></div></details>\n",
    )
}

/// The active tab: mark in the menu, heading, title of the document.
pub fn mark_tab(id: &str) {
    for a in find_all("#tabs a[data-tab]") {
        let on = a.data("tab") == id;
        a.cls("on", on);
        if on { a.set("aria-current", "page") } else { a.unset("aria-current") }
    }
    let title = tab_title(id);
    el("#pg-title").txt(&title);
    document().set_title(&format!("{title} · {}", brand()));
}
