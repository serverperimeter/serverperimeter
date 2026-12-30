//! Panels and menus that open at a button: help, columns, sites, more, row menu.
use super::look::dash;
use super::state::{def_cols, dom, keep, ok_cols, st, cols as all_cols};
use super::stream::events;
use super::{actions, active, controls, detail, export, keys, quick, report, saved, screen, side, table, tn};
use crate::prelude::*;
use crate::pro;
use std::collections::HashMap;

struct Open {
    el: HtmlElement,
    anchor: HtmlElement,
    row: u32,
    down: Listener,
}
thread_local!(static P: RefCell<Option<Open>> = const { RefCell::new(None) });

#[derive(Default)]
pub struct Pop {
    /// role=menu instead of dialog
    pub menu: bool,
    pub label: String,
    pub cls: &'static str,
    /// Row the menu belongs to.
    pub row: u32,
}
pub fn is_open() -> bool {
    P.with_borrow(|p| p.is_some())
}
/// Row whose menu is open, or 0.
pub fn row() -> u32 {
    P.with_borrow(|p| p.as_ref().map_or(0, |p| p.row))
}
fn anchor() -> Option<HtmlElement> {
    P.with_borrow(|p| p.as_ref().map(|p| p.anchor.clone()))
}
/// A second click on the button closes its panel.
pub fn toggled(btn: &HtmlElement) -> bool {
    let same = anchor().is_some_and(|a| a == *btn);
    if same {
        close(true)
    }
    same
}
pub fn open(at: &HtmlElement, html: &str, o: Pop) -> Option<HtmlElement> {
    close(false);
    let d = dom()?;
    let el = create("div", format!("lv-pop {}", o.cls).trim());
    el.set("role", if o.menu { "menu" } else { "dialog" });
    if !o.label.is_empty() {
        el.set("aria-label", &o.label)
    }
    el.set("tabindex", "-1");
    el.html(html);
    d.panel.add(&el);
    let r = at.get_bounding_client_rect();
    let (w, h) = (el.offset_width() as f64, el.offset_height() as f64);
    let (iw, ih) = screen::view_size();
    let x = if r.left() + w > iw - 8.0 { (r.right() - w).max(8.0) } else { r.left() };
    let y = if r.bottom() + 4.0 + h > ih - 8.0 { (r.top() - h - 4.0).max(8.0) } else { r.bottom() + 4.0 };
    el.css("left", &format!("{x}px"));
    el.css("top", &format!("{y}px"));
    at.set("aria-expanded", "true");
    let (e2, a2) = (el.clone(), at.clone());
    let down = Listener::new(&document(), "mousedown", true, move |e| {
        let t = e.target_el();
        let t = t.as_ref().map(|t| t.unchecked_ref::<web_sys::Node>());
        if !e2.contains(t) && !a2.contains(t) {
            close(false)
        }
    });
    el.on("keydown", move |e| match e.key().as_str() {
        "Escape" => {
            e.prevent_default();
            e.stop_propagation();
            close(true)
        }
        "Tab" if o.menu => close(false),
        _ => {}
    });
    P.with_borrow_mut(|p| *p = Some(Open { el: el.clone(), anchor: at.clone(), row: o.row, down }));
    Some(el)
}
pub fn close(refocus: bool) {
    let Some(p) = P.with_borrow_mut(|p| p.take()) else { return };
    p.down.off();
    p.el.remove();
    if p.anchor.is_connected() {
        p.anchor.set("aria-expanded", "false");
        if refocus {
            p.anchor.focus_()
        }
    } else if refocus && p.row != 0 {
        let tr = st(|s| s.row(p.row).and_then(|r| r.tr.clone()));
        if let Some(b) = tr.and_then(|t| t.q("[data-k=\"menu\"]")) {
            b.focus_()
        }
    }
}
/// Arrow keys, Home and End in a menu; the first entry gets the focus.
fn menu_keys(el: &HtmlElement) {
    let items = |e: &HtmlElement| e.qa("[role^=\"menuitem\"]");
    let root = el.clone();
    el.on("keydown", move |e| {
        let l = items(&root);
        let (n, i) = (l.len(), active().and_then(|a| l.iter().position(|x| **x == a)));
        let j = match e.key().as_str() {
            _ if n == 0 => return,
            "ArrowDown" => i.map_or(0, |i| (i + 1) % n),
            "ArrowUp" => i.map_or(n - 1, |i| (i + n - 1) % n),
            "Home" => 0,
            "End" => n - 1,
            _ => return,
        };
        e.prevent_default();
        l[j].focus_()
    });
    if let Some(x) = items(el).first() {
        x.focus_()
    }
}

// ---------- row ----------
pub fn row_menu(btn: &HtmlElement, id: u32) {
    if toggled(btn) {
        return;
    }
    let Some(e) = st(|s| s.row(id).map(|r| r.ev.clone())) else { return };
    let ip = e.g("ip").s();
    let html = actions::menu_html(&e, crate::shell::can_write(), side::pinned(ip));
    let Some(el) = open(btn, &html, Pop { menu: true, label: tf("live.row.actions", &[("ip", &ip)]), cls: "lv-menu", row: id }) else { return };
    let x = e.clone();
    el.on("click", move |ev| {
        let Some(k) = ev.hit("[data-mi]").map(|m| m.data("mi")) else { return };
        close(false);
        let (e, ip) = (x.clone(), x.g("ip").s());
        match k.as_str() {
            "sim" => pro::sim::preview(&e, actions::asn_bannable(e.g("asn").s())),
            "pin" => side::toggle_pin(ip),
            "side" => side::open_beside("ip", ip),
            "sideh" => side::open_beside("host", e.g("host").s()),
            "mail" => {
                let l = events().into_iter().filter(|x| x.g("ip") == e.g("ip")).collect();
                spawn(report::complaint(e, l))
            }
            _ => match k.strip_prefix("q-").map(String::from) {
                Some(dur) => spawn(async move { quick::ban(&e, &dur).await }),
                None => {
                    let extra = st(|s| s.row(id).map(actions::Extra::of)).unwrap_or_default();
                    spawn(async move { actions::run(&k, &e, extra).await })
                }
            },
        }
    });
    menu_keys(&el)
}

// ---------- help ----------
const HELP: [(&str, &str); 11] = [
    ("st:5xx", "live.help.st"),
    ("ms>2000", "live.help.ms"),
    ("ip:189.113.64.0/20", "live.help.ip"),
    ("host:example*", "live.help.host"),
    ("-bot:verified", "live.help.neg"),
    ("act:blocked", "live.help.act"),
    ("ua:\"python requests\"", "live.help.ua"),
    ("sus:1", "live.help.sus"),
    ("new:1", "live.help.new"),
    ("ref:google", "liverow.col.ref_help"),
    ("wp-login", "live.help.bare"),
];
pub fn help(btn: &HtmlElement) {
    if toggled(btn) {
        return;
    }
    let rows = HELP.map(|(q, k)| format!("<tr><td><button type=\"button\" class=\"lv-tb mono\" data-ex=\"{0}\">{0}</button></td><td class=\"mut\">{1}</td></tr>", esc(q), te(k))).concat();
    let html = format!(
        "<div class=\"lv-popt\">{} <span class=\"mut\">{}</span></div>
    <table class=\"tbl compact lv-help\"><tbody>{rows}</tbody></table>
    <div class=\"mut small lv-popf\">{}</div>",
        t("live.head.query_lang"),
        t("live.help.sub"),
        tf("live.help.fields", &[("v", &"ip cc asn host path q ua st ms bytes act via bot fp method al ref new sus")])
    );
    let Some(el) = open(btn, &html, Pop { label: t("live.head.query_lang"), cls: "lv-pop-help", ..Pop::default() }) else { return };
    el.on("click", |e| {
        if let Some(b) = e.hit("[data-ex]") {
            close(false);
            controls::add_filter(Some(b.data("ex")))
        }
    });
    el.must("button").focus_()
}

// ---------- columns ----------
fn columns(btn: &HtmlElement) {
    if toggled(btn) {
        return;
    }
    let cols = st(|s| s.cols.clone());
    let list: String = all_cols()
        .iter()
        .map(|c| {
            let tip = if c.title.is_empty() { String::new() } else { format!(" <span class=\"mut small\">{}</span>", te(c.title)) };
            format!(
                "<label class=\"chk lv-pc\"><input type=\"checkbox\" value=\"{}\"{}{}> {}{tip}</label>",
                c.id,
                if cols.contains(&c.id) { " checked" } else { "" },
                if c.id == "ts" { " disabled" } else { "" },
                te(c.label)
            )
        })
        .collect();
    let html = format!("<div class=\"lv-popt\">{}</div>{list}<div class=\"lv-popf\"><button type=\"button\" class=\"btn xs ghost\" data-k=\"def\">{}</button></div>", t("live.tool.columns"), t("live.cols.reset"));
    let Some(el) = open(btn, &html, Pop { label: t("live.tool.columns"), cls: "lv-pop-cols", ..Pop::default() }) else { return };
    let apply = |el: &HtmlElement, cols: Vec<&'static str>| {
        for i in el.qa("input") {
            i.set_checked(cols.contains(&i.val().as_str()))
        }
        st(|s| s.cols = cols.clone());
        keep("l-cols", cols);
        table::paint_head();
        screen::sync_scores();
        table::rebuild()
    };
    let e = el.clone();
    el.on("change", move |_| {
        let ids: Vec<String> = e.qa("input:checked").iter().map(|i| i.val()).collect();
        apply(&e, ok_cols(&ids.iter().map(String::as_str).collect::<Vec<_>>()))
    });
    let e = el.clone();
    super::click(&el, "[data-k=\"def\"]", move || apply(&e, def_cols()));
    el.must("input:not(:disabled)").focus_()
}

// ---------- sites ----------
/// Sites in memory and in the last statistics, the busiest first.
fn host_counts() -> Vec<(String, usize)> {
    let mut m: HashMap<String, usize> = HashMap::new();
    for e in events() {
        let h = dash(&e, "host");
        match m.get_mut(h) {
            Some(n) => *n += 1,
            None if !h.is_empty() => drop(m.insert(h.into(), 1)),
            None => {}
        }
    }
    if let Some(s) = stats() {
        for h in s.g("hosts").arr().iter().map(|h| h.g("host").s()).filter(|h| !h.is_empty()) {
            m.entry(h.into()).or_insert(0);
        }
    }
    let mut l: Vec<_> = m.into_iter().collect();
    l.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    l
}
pub fn host_names() -> Vec<String> {
    host_counts().into_iter().map(|x| x.0).collect()
}
pub fn hosts(btn: &HtmlElement) {
    if toggled(btn) {
        return;
    }
    let mut l = host_counts();
    let on = st(|s| s.f.hosts.clone());
    for h in &on {
        if !l.iter().any(|x| x.0 == *h) {
            l.push((h.clone(), 0))
        }
    }
    let list: String = if l.is_empty() {
        format!("<div class=\"empty\">{}</div>", t("live.hosts.empty"))
    } else {
        l.iter()
            .map(|(h, n)| {
                let e = esc(h);
                format!(
                    "<label class=\"chk lv-pc\" data-h=\"{}\"><input type=\"checkbox\" value=\"{e}\"{}> <span class=\"clip\">{e}</span><span class=\"mut lv-hn\">{}</span></label>",
                    esc(h.to_lowercase()),
                    if on.contains(h) { " checked" } else { "" },
                    if *n > 0 { fmt(*n) } else { String::new() }
                )
            })
            .collect()
    };
    let html = format!(
        "<input class=\"in sm lv-hsq\" type=\"search\" placeholder=\"{}\" aria-label=\"{}\" spellcheck=\"false\">
    <div class=\"lv-hl\" role=\"group\" aria-label=\"{}\">{list}</div>
    <div class=\"lv-popf\"><span class=\"mut small\" data-n></span><span class=\"sp\"></span><button type=\"button\" class=\"btn xs ghost\" data-k=\"none\">{}</button></div>",
        t("live.hosts.ph"),
        t("live.hosts.search"),
        t("live.hosts.list"),
        t("live.hosts.clear")
    );
    let Some(el) = open(btn, &html, Pop { label: t("live.hosts.label"), cls: "lv-pop-hosts", ..Pop::default() }) else { return };
    let n = el.must("[data-n]");
    let paint_n = move || {
        let c = st(|s| s.f.hosts.len());
        n.txt(&if c > 0 { tf("live.hosts.count", &[("n", &c)]) } else { t("live.hosts.all") })
    };
    paint_n();
    let apply = debounce(150, || {
        table::rebuild();
        controls::sync_hash()
    });
    let e = el.clone();
    let read: Rc<dyn Fn()> = Rc::new(move || {
        let on = e.qa(".lv-hl input:checked").iter().map(|i| i.val()).collect();
        st(|s| s.f.hosts = on);
        paint_n();
        controls::paint();
        apply()
    });
    let r = read.clone();
    el.on("change", move |e| {
        if e.target_el().is_some_and(|t| t.is(".lv-hl input")) {
            r()
        }
    });
    let e = el.clone();
    super::click(&el, "[data-k=\"none\"]", move || {
        e.qa(".lv-hl input").iter().for_each(|i| i.set_checked(false));
        read()
    });
    let (qi, e) = (el.must(".lv-hsq"), el.clone());
    let q2 = qi.clone();
    qi.on("input", move |_| {
        let v = q2.val().trim().to_lowercase();
        e.qa(".lv-hl [data-h]").iter().for_each(|l| l.hide(!l.data("h").contains(&v)))
    });
    qi.focus_()
}

// ---------- more ----------
/// Rarely used things in one menu.
pub fn more(btn: &HtmlElement) {
    if toggled(btn) {
        return;
    }
    let (n, stats_on, comfy, full, sound, note) = st(|s| (s.rows.len(), s.stats_on, s.comfy, s.full, s.sound, s.notify));
    let it = |k: &str, label: String, tip: &str, on: Option<bool>| {
        let (role, tick) = match on {
            None => ("menuitem\"".to_string(), String::new()),
            Some(on) => (format!("menuitemcheckbox\" aria-checked=\"{on}\""), format!("<span class=\"lv-tick\" aria-hidden=\"true\">{}</span>", if on { "✓" } else { "" })),
        };
        let tip = if tip.is_empty() { String::new() } else { format!(" title=\"{}\"", te(tip)) };
        format!("<button type=\"button\" role=\"{role} tabindex=\"-1\" class=\"lv-mi\" data-do2=\"{k}\"{tip}>{tick}{label}</button>")
    };
    let sep = || "<div class=\"lv-msep\" role=\"separator\"></div>".to_string();
    let w = crate::shell::can_write();
    let html = [
        it("cols", t("live.tool.columns") + "…", "", None),
        it("side", t("liverow.side.open"), "", None),
        it("keys", t("liverow.keys.title") + " <kbd>?</kbd>", "", None),
        sep(),
        it("stats", t("liverow.more.top"), "liverow.more.top_tip", Some(stats_on)),
        it("dense", t("liverow.more.comfy"), "", Some(comfy)),
        it("full", t("live.tool.full"), "", Some(full)),
        it("sound", t("live.tool.sound"), "live.tool.sound_tip", Some(sound)),
        it("notify", t("live.tool.notify"), "live.tool.notify_tip", Some(note)),
        sep(),
        it("incident", t("liverow.inc.menu"), "", None),
        it("csv", format!("{} <span class=\"mut\">{}</span>", t("live.export.csv"), tn("live.info.rows", n)), "", None),
        it("json", t("live.export.json"), "", None),
        it("hist", t("live.tool.history"), "live.tool.history_tip", None),
        it("share", t("live.tool.share"), "live.tool.share_tip", None),
        if w { it("uaban", t("live.tool.ua_rule"), "live.tool.ua_rule_tip", None) } else { String::new() },
        sep(),
        it("clear", t("live.tool.clear"), "live.tool.clear_tip", None),
    ]
    .concat();
    let Some(el) = open(btn, &html, Pop { menu: true, label: t("liverow.more.label"), cls: "lv-menu", row: 0 }) else { return };
    let btn = btn.clone();
    el.on("click", move |e| {
        let Some(k) = e.hit("[data-do2]").map(|b| b.data("do2")) else { return };
        close(true);
        match k.as_str() {
            "cols" => columns(&btn),
            "side" => side::open_beside("", ""),
            "keys" => keys::dialog(),
            "stats" => screen::toggle_top(),
            "dense" => screen::toggle_dense(),
            "full" => screen::set_full(!st(|s| s.full)),
            "sound" => screen::toggle_sound(),
            "notify" => spawn(screen::toggle_notify()),
            "incident" => controls::incident(),
            "csv" | "json" => export::rows(&k),
            "hist" => saved::to_history(),
            "share" => controls::share(),
            "uaban" => spawn(controls::ua_ban()),
            "clear" => controls::clear(),
            _ => {}
        }
    });
    menu_keys(&el)
}
/// The menu of a row leaves with it when the table is scrolled.
pub fn scrolled() {
    if row() != 0 {
        close(false)
    }
}
/// Closes what would hang in the air when the screen goes.
pub fn leave() {
    close(false);
    detail::close()
}
