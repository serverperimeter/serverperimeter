//! The tab: builds the screen, joins its parts, the clock of a second, full screen and wall view.
use super::bulk::{bulk_ban, Pick};
use super::state::{dom, set_dom, st, cols, Dom};
use super::{actions, alerts, card, controls, detail, emergency, flow, flow_tv, keys, look, marks, play, pops, quick, replay, saved, side, stream, table, tables, template};
use crate::prelude::*;
use wasm_bindgen::closure::Closure;

struct Tv {
    el: HtmlElement,
    back: Option<Element>,
}
thread_local! {
    static CLOCK: Interval = Interval::default();
    static TV: RefCell<Option<Tv>> = const { RefCell::new(None) };
    /// Flow and tables run (or not).
    static TOP_ON: Cell<bool> = const { Cell::new(false) };
    static SIZES: RefCell<Option<web_sys::ResizeObserver>> = const { RefCell::new(None) };
}

pub struct Live;
impl Tab for Live {
    fn init(&self, el: &HtmlElement) {
        let mq = window().match_media("(max-width: 699px)").ok().flatten();
        st(|s| s.phone = mq.as_ref().is_some_and(|m| m.matches()));
        let html = st(|s| template::html(s));
        el.html(&html);
        let d = set_dom(Dom { el: el.clone(), panel: el.must("#l-panel"), tb: el.must("#l-tbl tbody"), thead: el.must("#l-tbl thead"), wrap: el.must("#l-wrap"), split: el.must("#l-split") });
        side::mount(&d);
        card::wire(&d.tb);
        quick::mount(&d);
        flow::mount(&d.id("l-flow"));
        tables::mount(&d.id("l-tables"));
        if let Some(m) = mq {
            let m2 = m.clone();
            listen(&m, "change", move |_| {
                st(|s| s.phone = m2.matches());
                table::rebuild();
                fit_height()
            });
        }
        table::paint_head();
        controls::paint();
        saved::paint();
        wire(&d);
        controls::set_query("", false);
        watch_sizes(&d);
        look::on_look(table::looked);
        tables::on_scores(table::paint_scores);
        let late = debounce(120, || {
            pops::close(false);
            fit_height()
        });
        listen(&window(), "resize", move |_| late());
        on("bans", |_| {
            if st(|s| s.visible) {
                emergency::paint();
                detail::paint_why()
            }
        });
        on("banned", |_| table::banned());
        on("unbanned", |_| look::forget_bans());
    }
    fn show(&self) {
        st(|s| (s.visible, s.tick_n) = (true, 0));
        side::fill();
        sync_top();
        table::rebuild();
        spawn(async {
            if marks::load().await.is_ok() {
                play::paint_rec()
            }
        });
        CLOCK.with(|c| c.set(1000, tick));
        tick();
        controls::sync_hash();
        fit_height()
    }
    fn hide(&self) {
        pops::leave();
        st(|s| s.visible = false);
        table::halt();
        CLOCK.with(Interval::clear);
        card::leave();
        set_tv(false);
        if st(|s| s.full) {
            set_full(false)
        }
        sync_top();
        replay::pause()
    }
    fn params(&self, p: &Value) {
        controls::params(p)
    }
}

fn wire(d: &Rc<Dom>) {
    controls::wire(d);
    play::wire(&d.el);
    let pop = |id: &str, f: fn(&HtmlElement)| {
        let b = d.id(id);
        b.clone().on("click", move |_| f(&b))
    };
    pop("l-qhelp", pops::help);
    pop("l-hosts", pops::hosts);
    pop("l-more", pops::more);
    pop("l-replay", play::menu);
    // sound may only begin with a click of the reader (the first one when the preference is saved)
    d.panel.on("pointerdown", |_| {
        if st(|s| s.sound) {
            alerts::audio_on();
        }
    });
    let on = |id: &str, f: fn()| super::click(&d.el, &format!("#{id}"), f);
    on("l-rec", || {
        spawn(async {
            if let Some(m) = marks::running().filter(|_| crate::shell::can_write()) {
                if marks::stop(&m).await {
                    play::paint_rec()
                }
            }
        })
    });
    on("l-emgbtn", || {
        let one = st(|s| if let [h] = s.f.hosts.as_slice() { h.clone() } else { String::new() });
        emergency::dialog(pops::host_names(), &one)
    });
    on("l-save", saved::dialog);
    on("l-bansel", || bulk_ban(st(|s| s.sel.clone()), &t("live.sel.ban_title")));
    on("l-selclr", || {
        st(|s| s.sel.clear());
        table::paint_rows_sel()
    });
    on("l-banall", || {
        let l = st(|s| s.list().map(|r| Pick::of(&r.ev)).collect());
        bulk_ban(l, &t("live.sel.ban_visible_title"))
    });
    d.id("l-emg").on("click", |e| {
        if let Some(b) = e.hit("[data-stop]") {
            b.disable(true);
            spawn(emergency::stop(b.data("stop").parse().unwrap_or(0)))
        }
    });
    d.id("l-saved").on("click", |e| saved::click(&e));
    d.thead.on("click", |e| {
        let Some(th) = e.hit("th[data-c]").filter(|_| e.hit("input").is_none()) else { return };
        if let Some(c) = cols().iter().find(|c| c.id == th.data("c")) {
            table::sort_by(c.id)
        }
    });
    d.thead.on("change", |e| {
        if let Some(b) = e.hit("#l-selall") {
            table::select_all(b.checked())
        }
    });
    let d2 = d.clone();
    d.tb.on("click", move |e| table::click(&d2, &e));
    d.tb.on("mousedown", |e| {
        if e.mouse().shift_key() && e.hit(".lv-f").is_some() {
            e.prevent_default()
        }
    });
    d.wrap.on("scroll", |_| pops::scrolled());
    keys::wire(d);
    listen(&document(), "keydown", |e| {
        if e.key() == "Escape" && !e.default_prevented() && free() {
            if tv_on() {
                set_tv(false)
            } else if st(|s| s.full) {
                set_full(false)
            }
        }
    });
    listen(&document(), "fullscreenchange", |_| {
        if document().fullscreen_element().is_some() {
            return;
        }
        set_tv(false);
        if st(|s| s.full) {
            set_full(false)
        }
    });
}
/// Nothing lies over the screen.
fn free() -> bool {
    st(|s| s.visible) && !pops::is_open() && ["#modal", "#drawer"].iter().all(|x| find(x).is_none_or(|e| e.has_attribute("hidden")))
}
/// Do the shortcuts of the log count right now?
pub fn keys_ready() -> bool {
    free() && !tv_on()
}
/// What is above the table changes its height: the log gets the rest.
fn watch_sizes(d: &Dom) {
    let f = Closure::<dyn FnMut()>::new(fit_height).into_js_value();
    let Ok(ro) = web_sys::ResizeObserver::new(f.unchecked_ref()) else { return };
    let kids = d.panel.children();
    for x in (0..kids.length()).filter_map(|i| kids.item(i)).filter(|x| *x != *d.split) {
        ro.observe(&x)
    }
    ro.observe(&d.id("l-flow"));
    SIZES.with_borrow_mut(|s| *s = Some(ro))
}

fn tick() {
    if document().hidden() {
        return;
    }
    let Some((n, abuse, rows)) = st(|s| {
        if !s.visible {
            return None;
        }
        s.tick_n += 1;
        let n = s.tick_n - 1;
        let rows: Vec<String> = if n % 3 == 0 { s.list().map(|r| r.ev.g("ip").text()).collect() } else { vec![] };
        Some((n, s.cols.contains(&"abuse"), rows))
    }) else {
        return;
    };
    if n % 30 == 0 {
        spawn(async { drop(load_bans().await) })
    }
    if n % 3 == 0 {
        // the rows on screen and the last of the stream: with "only banned" on, hidden ones have to be known too
        let ips = stream::seen_ips(rows, 3000);
        if abuse {
            spawn(crate::pro::facts::poll_abuse(ips.clone()))
        }
        spawn(look::poll_bans(ips))
    }
    if tv_on() {
        return;
    }
    controls::info();
    table::paint_chal();
    controls::paint_sample();
    play::paint_rec();
    emergency::paint();
    quick::paint();
    side::paint();
    card::check();
    if n % 3 == 0 {
        controls::paint_rise()
    }
}

// ---------- parts on top, full screen, wall view ----------
/// They work only while they can be seen: hidden, behind the full-screen log or switched off they ask nothing.
fn sync_top() {
    let Some(d) = dom() else { return };
    let (vis, stats, full) = st(|s| (s.visible, s.stats_on, s.full));
    d.id("l-flow").hide(!stats || full);
    d.id("l-tables").hide(!stats || full);
    let on = vis && stats && !full && !tv_on();
    if TOP_ON.replace(on) != on {
        if on {
            flow::show();
            tables::show()
        } else {
            flow::hide();
            tables::hide()
        }
    }
    sync_scores()
}
/// The scores are asked for only while their column is there.
pub fn sync_scores() {
    tables::watch_scores(st(|s| s.visible && s.cols.contains(&"score")))
}
pub fn toggle_top() {
    let on = st(|s| {
        s.stats_on = !s.stats_on;
        s.stats_on
    });
    set_pref("l-stats", on);
    sync_top();
    fit_height()
}
pub fn toggle_dense() {
    let on = st(|s| {
        s.comfy = !s.comfy;
        s.comfy
    });
    set_pref("l-dense", if on { "comfy" } else { "compact" });
    if let Some(d) = dom() {
        d.id("l-tbl").cls("lv-comfy", on)
    }
}
pub fn toggle_sound() {
    let on = !st(|s| s.sound);
    if on && !alerts::audio_on() {
        return toast_err(&t("live.msg.no_sound"));
    }
    st(|s| s.sound = on);
    set_pref("l-sound", on);
    if on {
        alerts::beep(false)
    }
}
pub async fn toggle_notify() {
    let mut on = !st(|s| s.notify);
    if on {
        on = match alerts::ask().await.as_str() {
            "granted" => true,
            x => {
                toast_err(&t(if x == "unsupported" { "live.msg.notify_unsupported" } else { "live.msg.notify_denied" }));
                false
            }
        }
    }
    st(|s| s.notify = on);
    set_pref("l-notify", on);
    if on {
        toast(&t("live.msg.notify_on"))
    }
}

/// Calls a method that answers with a promise; whether it worked does not matter.
fn quietly(on: &JsValue, name: &str) {
    let f = js_sys::Reflect::get(on, &name.into()).ok().and_then(|f| f.dyn_into::<js_sys::Function>().ok());
    if let Some(p) = f.and_then(|f| f.call0(on).ok()).and_then(|p| p.dyn_into::<js_sys::Promise>().ok()) {
        spawn(async { drop(wasm_bindgen_futures::JsFuture::from(p).await) })
    }
}
fn screen_full(on: bool) {
    if document().fullscreen_element().is_some() == on {
        return;
    }
    if on { quietly(&root(), "requestFullscreen") } else { quietly(&document(), "exitFullscreen") }
}
pub fn set_full(on: bool) {
    let Some(d) = dom() else { return };
    st(|s| s.full = on);
    d.panel.cls("lv-full", on);
    body().cls("lv-noscroll", on);
    controls::paint();
    sync_top();
    screen_full(on);
    fit_height()
}
fn tv_on() -> bool {
    TV.with_borrow(|t| t.is_some())
}
pub fn set_tv(on: bool) {
    if tv_on() == on {
        return;
    }
    if !on {
        let Some(tv) = TV.with_borrow_mut(|t| t.take()) else { return };
        let full = st(|s| s.full);
        flow_tv::hide();
        tv.el.remove();
        body().cls("lv-noscroll", full);
        if !full {
            screen_full(false)
        }
        sync_top();
        if let Some(b) = tv.back.filter(|b| b.is_connected()) {
            b.focus_()
        }
        return;
    }
    let el = create("div", "lv-tv");
    el.set("role", "dialog");
    el.set("aria-modal", "true");
    el.set("aria-label", &t("liverow.tv.title"));
    el.html(&format!("<div class=\"lv-tv-b\"></div><button type=\"button\" class=\"btn lv-tv-x\" aria-label=\"{0}\" title=\"{0}\">✕</button>", te("liverow.tv.close")));
    let back = super::active();
    body().add(&el);
    let (bx, x) = (el.must(".lv-tv-b"), el.must(".lv-tv-x"));
    flow_tv::mount(&bx);
    x.on("click", |_| set_tv(false));
    let x2 = x.clone();
    el.on("keydown", move |e| {
        if e.key() == "Tab" && bx.q("button, a[href], input, select, [tabindex]").is_none() {
            e.prevent_default();
            x2.focus_()
        }
    });
    body().cls("lv-noscroll", true);
    TV.with_borrow_mut(|t| *t = Some(Tv { el, back }));
    sync_top();
    flow_tv::show();
    x.focus_();
    screen_full(true)
}

/// Inner width and height of the window.
pub fn view_size() -> (f64, f64) {
    let n = |v: Result<JsValue, JsValue>| v.ok().and_then(|v| v.as_f64()).unwrap_or(0.0);
    (n(window().inner_width()), n(window().inner_height()))
}
pub fn fit_height() {
    let Some(d) = dom() else { return };
    let (vis, full) = st(|s| (s.visible, s.full));
    if !vis {
        return;
    }
    if full {
        return d.split.css("height", "");
    }
    // when the parts above leave no room below, the log is as high as the window, for the reader who scrolls to it
    let ih = view_size().1;
    let top = d.split.get_bounding_client_rect().top() + window().scroll_y().unwrap_or(0.0);
    let rest = ih - top - 14.0;
    let h = if rest >= 360.0 { rest } else { (ih - 130.0).max(360.0) };
    d.split.css("height", &format!("{}px", h.floor()))
}

// ---------- keyboard ----------
/// True when the key was used.
pub fn run_key(name: &str, by: i64) -> bool {
    let Some(d) = dom() else { return false };
    let (cur, open) = st(|s| (s.cur, s.open));
    match name {
        "search" => {
            let q = d.id("l-q");
            q.focus_();
            q.unchecked_ref::<HtmlInputElement>().select()
        }
        "help" => keys::dialog(),
        "pause" if replay::on() => replay::toggle(),
        "pause" => controls::set_paused(!st(|s| s.paused)),
        "move" => {
            let Some(id) = st(|s| {
                let last = s.rows.len().checked_sub(1)?;
                let i = match s.rows.iter().position(|x| *x == s.cur) {
                    Some(i) => (i as i64 + by).clamp(0, last as i64) as usize,
                    None if s.sort.is_some() => 0,
                    None => last,
                };
                s.rows.get(i).copied()
            }) else {
                return false;
            };
            table::set_cur(id, true)
        }
        "clear" if open != 0 => detail::close(),
        "clear" => {
            if cur == 0 {
                return false;
            }
            table::set_cur(0, false);
            super::focus_still(&d.wrap);
            if st(|s| s.sort.is_none()) {
                table::to_bottom(&d.wrap)
            }
        }
        "open" => {
            if cur == 0 {
                return false;
            }
            detail::toggle(cur)
        }
        "ban" | "allow" => {
            let Some((e, x)) = st(|s| s.row(cur).map(|r| (r.ev.clone(), actions::Extra::of(r)))) else {
                toast_err(&t("liverow.keys.no_row"));
                return true;
            };
            if !crate::shell::can_write() {
                return false;
            }
            if name == "ban" && actions::is_protected(e.g("ip").s(), e.g("asn").s()) {
                toast_err(&t("liverow.quick.protected"))
            } else {
                let name = name.to_string();
                spawn(async move { actions::run(&name, &e, x).await })
            }
        }
        _ => return false,
    }
    true
}
