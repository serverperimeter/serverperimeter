//! Start of the panel: tabs and their addresses, the global window, quick ban, the regular refresh, clicks that work everywhere.
use super::frame;
use super::kit::*;
use super::{drawer, gmode, palette, pulse};
use crate::prelude::*;
use crate::{pro, screens, ws};
use std::collections::HashMap;

type T = &'static dyn Tab;
#[derive(Default)]
struct App {
    tabs: Vec<(&'static str, T)>,
    inited: Vec<&'static str>,
    cur: Option<&'static str>,
    /// Parameters of a `go` that is on its way through the address.
    pending: Option<Value>,
    /// Width of the page when a tab was last drawn.
    width: HashMap<&'static str, f64>,
}
thread_local! {
    static A: RefCell<App> = RefCell::default();
    static TIMER: Interval = Interval::default();
    static BUSY: Cell<bool> = const { Cell::new(false) };
}
fn tab_of(id: &str) -> Option<(&'static str, T)> {
    A.with_borrow(|a| a.tabs.iter().find(|x| x.0 == id).copied())
}
fn cur() -> Option<(&'static str, T)> {
    tab_of(A.with_borrow(|a| a.cur)?)
}
fn inited(id: &str) -> bool {
    A.with_borrow(|a| a.inited.contains(&id))
}
fn home() -> Option<&'static str> {
    frame::nav()[0].1.iter().copied().find(|id| tab_of(id).is_some())
}

// ---------- tabs ----------
fn tab_from_hash() -> Option<&'static str> {
    let h = hash();
    let id = h.trim_start_matches('#').split('?').next().unwrap_or("");
    tab_of(id).map(|x| x.0).or_else(home)
}
/// "#tab?a=1&b=2" → {a: "1", b: "2"}: a state that can be shared (#canli?q=st:5xx).
fn hash_params() -> Option<Value> {
    let h = hash();
    let (_, q) = h.split_once('?')?;
    let p = web_sys::UrlSearchParams::new_with_str(q).ok()?;
    let mut o = serde_json::Map::new();
    for pair in js_sys::try_iter(&p).ok()??.flatten() {
        let pair: js_sys::Array = pair.unchecked_into();
        if let (Some(k), Some(v)) = (pair.get(0).as_string(), pair.get(1).as_string()) {
            o.insert(k, v.into());
        }
    }
    Some(Value::Object(o))
}

fn show(id: &'static str, params: Option<Value>) {
    let Some((_, tab)) = tab_of(id) else { return };
    let old = cur();
    let switching = old.is_none_or(|x| x.0 != id);
    if let Some((o, t)) = old.filter(|_| switching) {
        if inited(o) {
            t.hide()
        }
        el(&format!("#tab-{o}")).hide(true);
        tip::hide();
    }
    let bx = el(&format!("#tab-{id}"));
    bx.hide(false);
    let lock = pro::licence::locked(id);
    if lock.is_none() && !inited(id) {
        A.with_borrow_mut(|a| a.inited.push(id));
        tab.init(&bx);
    }
    A.with_borrow_mut(|a| a.cur = Some(id));
    set_state(|s| s.tab = id.into());
    frame::mark_tab(id);
    if lock.is_some() {
        TIMER.with(Interval::clear);
        pro::licence::note(&bx, lock.as_deref());
        if switching {
            window().scroll_to_with_x_and_y(0.0, 0.0);
        }
        return;
    }
    if switching {
        tab.show();
        // the page was resized while the tab was hidden: charts take the new width
        let w = inner_size().0;
        if A.with_borrow_mut(|a| a.width.insert(id, w)).is_some_and(|o| o != w) {
            tab.resize()
        }
        window().scroll_to_with_x_and_y(0.0, 0.0);
    }
    if let Some(p) = params {
        tab.params(&p)
    }
    if switching {
        run_refresh(true);
        schedule()
    }
}
fn go_to(id: &str, params: Value) {
    let Some((id, _)) = tab_of(id) else { return };
    let params = Some(params).filter(|p| p.is_object());
    if cur().is_some_and(|c| c.0 == id) {
        return show(id, params);
    }
    A.with_borrow_mut(|a| a.pending = params);
    let _ = window().location().set_hash(id);
}

fn run_refresh(force: bool) {
    let Some((id, tab)) = cur() else { return };
    if pro::licence::locked(id).is_some() || (BUSY.get() && !force) {
        return;
    }
    let Some(job) = tab.refresh(force) else { return };
    BUSY.set(true);
    spawn(async move {
        let r = job.await;
        BUSY.set(false);
        let here = cur().is_some_and(|c| c.0 == id);
        match r {
            Ok(()) => {
                pro::licence::note(&el(&format!("#tab-{id}")), None);
                if here {
                    set_updated(None)
                }
            }
            Err(e) => {
                if e.status == 402 {
                    pro::licence::note(&el(&format!("#tab-{id}")), Some(&e.message))
                }
                if here && e.status != 401 {
                    set_updated(Some(&e.message))
                }
            }
        }
    });
}
fn schedule() {
    let iv = cur().map_or(0, |c| c.1.interval());
    TIMER.with(|t| {
        t.clear();
        if iv > 0 {
            t.set(iv, || {
                if !document().hidden() {
                    run_refresh(false)
                }
            })
        }
    })
}
/// `None`: just read; `Some`: why it failed.
fn set_updated(err: Option<&str>) {
    let u = el("#upd");
    u.cls("bad", err.is_some());
    u.txt(&if err.is_none() { tf("shell.updated", &[("v", &hms(now()))]) } else { t("shell.update_failed") });
    u.set("title", err.unwrap_or(""));
}

// ---------- window ----------
fn paint_win() {
    let m = state().m.to_string();
    for b in find_all("#win button") {
        let on = b.data("m") == m;
        b.cls("on", on);
        b.set("aria-pressed", pick(on, "true", "false"));
    }
}
fn pick_window(e: Event) {
    let Some(m) = e.hit("button[data-m]").and_then(|b| b.data("m").parse::<i64>().ok()) else { return };
    let same = m == state().m;
    if !same {
        set_state(|s| s.m = m);
        set_pref("m", m);
        paint_win();
    }
    // the same window again: the live screen leaves the range that was marked
    emit("window", &m.into());
    if !same {
        if let Some((id, tab)) = cur().filter(|c| inited(c.0)) {
            tab.on_window();
            if cur().is_some_and(|c| c.0 == id) {
                run_refresh(true)
            }
        }
    }
}

// ---------- quick ban ----------
fn qb_check() -> Option<Net> {
    let (inp, msg) = (el("#qb-in"), el("#qb-msg"));
    let v = inp.val();
    let v = v.trim();
    let c = parse_cidr(v);
    let bad = !v.is_empty() && c.is_none();
    inp.cls("bad", bad);
    inp.set("aria-invalid", pick(bad, "true", "false"));
    let text = match &c {
        None if bad => t("shell.qb.invalid"),
        Some(c) if !c.single() => {
            let cut = when(!c.exact, || format!(" {}", t("shell.qb.reduced")));
            format!("{} · {}{cut}", c.str, net_size(c))
        }
        _ => String::new(),
    };
    msg.set_class_name(pick(bad, "qb-msg bad", "qb-msg"));
    show_err(&msg, &text);
    c
}
async fn quick_ban() {
    let inp = el("#qb-in");
    let Some(c) = qb_check() else {
        inp.focus_();
        let v = inp.val();
        if !v.trim().is_empty() {
            toast_err(&format!("{}: {}", t("shell.qb.invalid"), v.trim()));
        }
        return;
    };
    let mut r = if c.single() { Rule::of("ip", &c.addr) } else { Rule::of("net", &c.str) };
    r.action = el("#qb-act").val();
    r.duration = el("#qb-dur").val();
    r.push_cf = Some(el("#qb-cf").checked());
    r.title = t("shell.qb.title");
    if action_dialog(r).await.is_some() {
        inp.set_val("");
        qb_check();
        el("#qb-pop").unset("open");
    }
}
fn init_quick_ban() {
    let (inp, dur, cf) = (el("#qb-in"), el("#qb-dur"), el("#qb-cf"));
    let st = state();
    dur.html(&dur_options(&st.dur));
    cf.set_checked(st.cf);
    inp.on("input", |_| {
        qb_check();
    });
    inp.on("blur", |_| {
        after(150, || {
            if el("#qb-in").val().trim().is_empty() {
                el("#qb-msg").hide(true)
            }
        })
    });
    let d = dur.clone();
    dur.on("change", move |_| set_defaults(Some(&d.val()), None));
    let c = cf.clone();
    cf.on("change", move |_| set_defaults(None, Some(c.checked())));
    on("defaults", move |_| {
        let st = state();
        dur.set_val(&st.dur);
        cf.set_checked(st.cf);
    });
    el("#qb").on("submit", |e| {
        e.prevent_default();
        spawn(quick_ban())
    });
}

// ---------- clicks that work everywhere ----------
fn global_click(e: Event) {
    if let Some(d) = e.hit("[data-do]") {
        e.prevent_default();
        if d.data("do") == "ban" {
            let ip = d.data("ip");
            let mut r = if ip.is_empty() {
                Rule { name: d.data("name"), host: d.data("host"), ..Rule::of(&d.data("kind"), &d.data("value")) }
            } else if d.data("scope") == "net" {
                Rule::net_of_ip(&ip)
            } else {
                Rule::ip(&ip)
            };
            r.action = d.data("action");
            spawn(async move {
                action_dialog(r).await;
            });
        }
        return;
    }
    if let Some(a) = e.hit("[data-asn]") {
        if e.hit("input, select, textarea").is_none() {
            e.prevent_default();
            return drawer::open_asn(&a.data("asn"));
        }
    }
    if let Some(i) = e.hit("[data-ip]") {
        if e.hit("button, a[href], input, select, textarea").is_none() {
            open_ip(&i.data("ip"))
        }
    }
}
fn press_button(e: Event) {
    if !matches!(e.key().as_str(), "Enter" | " ") {
        return;
    }
    if let Some(b) = e.target_el().filter(|b| b.is("[role=\"button\"]:not(button)")) {
        e.prevent_default();
        if let Some(h) = b.dyn_ref::<HtmlElement>() {
            h.click()
        }
    }
}

/// Resources of the server, every 5 seconds on every tab; ten minutes are kept.
async fn poll_server() {
    match api("/api/server").await {
        Err(e) if e.status == 401 => {}
        r => push_server(r.map(|d| if d.is_null() { json!({}) } else { d }).map_err(|e| e.message)),
    }
}

pub fn start() {
    // tabs of plugins that are off are not built; an account limited to some sites has the simple screens and the
    // settings only (the server draws the same line)
    let tabs: Vec<(&'static str, T)> = screens::all().into_iter().filter(|s| frame::tab_allowed(s.id) && (!scoped() || s.simple())).map(|s| (s.id, s.tab)).collect();
    let ids = tabs.iter().map(|x| x.0).collect();
    A.with_borrow_mut(|a| a.tabs = tabs);
    frame::watch_page();
    frame::build(ids);

    listen(&window(), "hashchange", |_| {
        let p = A.with_borrow_mut(|a| a.pending.take()).or_else(hash_params);
        if let Some(id) = tab_from_hash() {
            show(id, p)
        }
    });
    el("#win").on("click", pick_window);
    init_quick_ban();
    listen(&document(), "click", global_click);
    listen(&document(), "keydown", press_button);

    // a rule came or went: lists are read again (covered addresses are gone from them already)
    let again = debounce(400, || {
        spawn(async {
            let _ = load_bans().await;
        });
        run_refresh(true)
    });
    let a = again.clone();
    on("banned", move |_| a());
    on("unbanned", move |_| again());

    set_router(go_to);
    frame::set_mode_handler(|| {
        if let Some(h) = home() {
            go(h, Value::Null)
        }
        if let Some((id, _)) = cur() {
            frame::mark_tab(id)
        }
    });
    paint_win();
    if !scoped() {
        // the live stream, the global mode and the state of the server cover every site
        drawer::init();
        gmode::init();
        palette::init();
        crate::live::start();
        ws::start(el("#wsLamp"));
        pulse::start(el("#pulse").unchecked_into());
        spawn(poll_server());
        Interval::default().set(5000, || spawn(poll_server()));
    }
    listen(&document(), "visibilitychange", |_| {
        if !document().hidden() {
            run_refresh(false)
        }
    });
    let resized = debounce(150, || {
        if let Some((id, tab)) = cur() {
            A.with_borrow_mut(|a| a.width.insert(id, inner_size().0));
            if inited(id) {
                tab.resize()
            }
        }
    });
    listen(&window(), "resize", move |_| resized());
    spawn(async {
        pro::licence::load_licence().await;
        if let Some(id) = tab_from_hash() {
            show(id, hash_params())
        }
    });
}
