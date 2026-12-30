//! The table of the log: at most 300 rows, drawn at most once a second, only new and changed rows are written.
use super::filter::Sort;
use super::look::{ban_tag, forget_bans, is_banned};
use super::place::tail;
use super::rows::{by_number, chal_text, head_html, row_html, score_html, sort_rows};
use super::state::{dom, keep, st, Dom, MAX};
use super::stream::{engine, events, now_t};
use super::tables::score_of;
use super::{active, actions, controls, detail, focus_still, pops, quick, replay};
use crate::prelude::*;
use std::collections::HashSet;

/// ms between two drawings.
const FLUSH: f64 = 1000.0;
thread_local! {
    static WAIT: Timer = Timer::default();
    static FRAME: RafOnce = RafOnce::new(flush);
    /// A drawing is on its way.
    static QUEUED: Cell<bool> = const { Cell::new(false) };
    static SORT_T: Timer = Timer::default();
    static NET_T: Timer = Timer::default();
}

/// Stops what is on its way and forgets the events that wait.
pub fn halt() {
    WAIT.with(Timer::clear);
    FRAME.with(RafOnce::cancel);
    QUEUED.set(false);
    st(|s| s.pending.clear());
}
fn schedule(wait: f64) {
    QUEUED.set(true);
    if wait > 0.0 {
        WAIT.with(|w| w.set(wait.ceil() as i32, || FRAME.with(RafOnce::call)))
    } else {
        FRAME.with(RafOnce::call)
    }
}

/// One event for the table.
pub fn feed(e: &Rc<Value>) {
    let replay = replay::on();
    let due = st(|s| {
        if !s.visible || !s.f.fits(e, false) {
            return None;
        }
        if s.paused && !replay {
            s.missed += 1;
            return None;
        }
        s.pending.push(e.clone());
        if s.pending.len() > 3000 {
            s.pending = vec![];
            s.stale = true;
        }
        Some(FLUSH - (now_ms() - s.last_flush))
    });
    if let Some(wait) = due.filter(|_| !QUEUED.get()) {
        schedule(wait)
    }
}

pub fn at_bottom(w: &HtmlElement) -> bool {
    w.scroll_top() + w.client_height() >= w.scroll_height() - 24
}
pub fn to_bottom(w: &HtmlElement) {
    w.set_scroll_top(w.scroll_height())
}

/// Builds the table again from memory: the last 300 rows that fit.
pub fn rebuild() {
    let Some(d) = dom() else { return };
    if !st(|s| s.visible) {
        return;
    }
    halt();
    let (open_ev, cur_ev) = st(|s| (s.row(s.open).map(|r| r.ev.clone()), s.row(s.cur).map(|r| r.ev.clone())));
    let had_focus = cur_ev.is_some() && active().is_some_and(|a| d.tb.contains(Some(&a)));
    detail::close();
    let (src, nets) = (events(), pending_nets());
    let (html, sorted) = st(|s| {
        (s.stale, s.missed, s.cur) = (false, 0, 0);
        s.by_id.clear();
        s.rows.clear();
        s.placer.reset(s.group, s.fold);
        for e in tail(&src, |e| s.f.fits(e, false), MAX, s.group, s.fold) {
            let flood = engine(|w| w.is_flood(&e));
            let (id, new) = s.placer.place(&e, flood, &mut s.by_id);
            if new {
                s.rows.push(id)
            }
        }
        let over = s.rows.len().saturating_sub(MAX);
        for id in s.rows.drain(..over).collect::<Vec<_>>() {
            s.by_id.remove(&id);
        }
        if let Some(by) = s.sort.clone() {
            sort_rows(s, &by)
        }
        s.sort_at = now_ms();
        let mut o = String::with_capacity(s.rows.len() * 1500);
        s.list().for_each(|r| row_html(&mut o, r, s, false, &nets));
        (o, s.sort.is_some())
    });
    d.tb.html(&html);
    let mut tr = d.tb.first_element_child();
    let (open, cur) = st(|s| {
        for id in s.rows.clone() {
            let next = tr.as_ref().and_then(|x| x.next_element_sibling());
            if let Some(r) = s.by_id.get_mut(&id) {
                r.tr = tr.take().map(|x| x.unchecked_into());
            }
            tr = next;
        }
        let find = |e: &Option<Rc<Value>>| e.as_ref().and_then(|e| s.list().find(|r| Rc::ptr_eq(&r.ev, e)).map(|r| r.id));
        (find(&open_ev), find(&cur_ev))
    });
    if let Some(id) = open {
        detail::toggle(id)
    }
    if !sorted {
        to_bottom(&d.wrap)
    }
    if let Some(id) = cur {
        set_cur(id, had_focus)
    }
    paint_sel();
    controls::info();
}

fn flush() {
    QUEUED.set(false);
    let Some(d) = dom() else { return };
    if !st(|s| s.visible) {
        return;
    }
    // the pointer is on the buttons of a row: the click must not land on another one
    if quick::holding() {
        return schedule(300.0);
    }
    let (stale, sorted) = st(|s| {
        s.last_flush = now_ms();
        (s.stale, s.sort.is_some())
    });
    if stale {
        return rebuild();
    }
    if sorted {
        return flush_sorted();
    }
    let batch = st(|s| std::mem::take(&mut s.pending));
    if batch.is_empty() {
        return;
    }
    let stick = st(|s| s.open == 0 && s.cur == 0) && at_bottom(&d.wrap);
    let nets = pending_nets();
    let (grown, added, html) = st(|s| {
        let (mut grown, mut added): (Vec<u32>, Vec<u32>) = (vec![], vec![]);
        for e in &batch {
            let flood = engine(|w| w.is_flood(e));
            let (id, new) = s.placer.place(e, flood, &mut s.by_id);
            if new {
                added.push(id)
            } else if s.by_id.get(&id).is_some_and(|r| r.tr.is_some()) && !grown.contains(&id) {
                grown.push(id)
            }
        }
        let over = added.len().saturating_sub(MAX);
        for id in added.drain(..over) {
            s.by_id.remove(&id);
        }
        let mut o = String::with_capacity(added.len() * 1500);
        added.iter().filter_map(|id| s.row(*id)).for_each(|r| row_html(&mut o, r, s, true, &nets));
        (grown, added, o)
    });
    for id in grown {
        replace_row(id, &nets)
    }
    if !added.is_empty() {
        d.tb.insert("beforeend", &html);
        let mut tr = d.tb.last_element_child();
        st(|s| {
            for id in added.iter().rev() {
                let prev = tr.as_ref().and_then(|x| x.previous_element_sibling());
                if let Some(r) = s.by_id.get_mut(id) {
                    r.tr = tr.take().map(|x| x.unchecked_into());
                }
                tr = prev;
            }
            s.rows.extend(added);
        });
        cut_top(&d, stick);
    }
    if stick {
        to_bottom(&d.wrap)
    }
    paint_sel_all();
}
/// Rows over the limit leave at the top; what the reader looks at stays where it is.
fn cut_top(d: &Dom, stick: bool) {
    let drop = st(|s| {
        let over = s.rows.len().saturating_sub(MAX);
        s.rows.drain(..over).collect::<Vec<_>>()
    });
    if drop.is_empty() {
        return;
    }
    let h0 = d.wrap.scroll_height();
    if st(|s| drop.contains(&s.open)) {
        detail::close()
    }
    let trs: Vec<HtmlElement> = st(|s| {
        if drop.contains(&s.cur) {
            s.cur = 0
        }
        drop.iter().filter_map(|id| s.by_id.remove(id)?.tr).collect()
    });
    trs.iter().for_each(|t| t.remove());
    if !stick {
        d.wrap.set_scroll_top((d.wrap.scroll_top() - (h0 - d.wrap.scroll_height())).max(0));
    }
}
/// In a sorted table a new row does not go to the end: it is sorted again, at most once a second.
fn flush_sorted() {
    // not while a detail, a menu or a row chosen with the keyboard would move away
    let wait = st(|s| (!s.pending.is_empty() && s.open == 0 && s.cur == 0).then(|| (1000.0 - (now_ms() - s.sort_at)).max(0.0)));
    if let Some(ms) = wait.filter(|_| !pops::is_open()) {
        SORT_T.with(|x| {
            if !x.pending() {
                x.set(ms as i32, rebuild)
            }
        })
    }
}

/// A row grew: written again; the focus goes back to the same control in it.
fn replace_row(id: u32, nets: &[Net]) {
    let got = st(|s| {
        let r = s.row(id)?;
        let mut o = String::new();
        row_html(&mut o, r, s, true, nets);
        Some((r.tr.clone()?, r.n, o))
    });
    let Some((old, n, html)) = got else { return };
    // its menu is open
    if pops::row() == id {
        if let Some(c) = old.q(".lv-cnt") {
            c.txt(&format!("×{}", fmt(n)))
        }
        return;
    }
    let ae = active().filter(|a| old.contains(Some(a)));
    let key = ae.as_ref().map(|a| a.data("k")).filter(|k| !k.is_empty());
    let on_row = ae.is_some_and(|a| a == *old);
    let buttons = quick::inside(&old);
    old.insert("beforebegin", &html);
    let Some(tr) = old.previous_element_sibling().map(|x| x.unchecked_into::<HtmlElement>()) else { return };
    st(|s| {
        if let Some(r) = s.by_id.get_mut(&id) {
            r.tr = Some(tr.clone())
        }
    });
    if buttons {
        quick::place(&tr)
    }
    old.remove();
    if on_row {
        focus_still(&tr)
    } else if let Some(x) = key.and_then(|k| tr.q(&format!("[data-k=\"{k}\"]"))) {
        focus_still(&x)
    }
}

pub fn paint_head() {
    if let Some(d) = dom() {
        let h = st(|s| head_html(s));
        d.thead.html(&h)
    }
}
/// First click: natural direction (numbers and time from the largest, text from A); second: the other way; third: off.
pub fn sort_by(c: &'static str) {
    let v = st(|s| {
        s.sort = match s.sort.take() {
            Some(x) if x.c == c => (x.n == 1).then_some(Sort { c, d: -x.d, n: 2 }),
            _ => Some(Sort { c, d: if by_number(c) { -1 } else { 1 }, n: 1 }),
        };
        Sort::json(&s.sort)
    });
    keep("l-sort", v);
    paint_head();
    rebuild()
}

// ---------- what came in later ----------
/// Kind of network, score or ban of some addresses is new: only their cells.
pub fn looked(kind: &str, ips: &HashSet<String>) {
    let (vis, open, all) = st(|s| {
        let open = s.row(s.open).is_some_and(|r| ips.contains(r.ev.g("ip").s()));
        (s.visible, open, kind == "ban" && (!s.f.ban_st.is_empty() || s.f.hide[super::filter::ABUSE]))
    });
    if !vis {
        return;
    }
    if kind != "net" && open {
        detail::paint_why()
    }
    if all {
        return rebuild();
    }
    let rows: Vec<(HtmlElement, Rc<Value>)> = st(|s| s.list().filter(|r| ips.contains(r.ev.g("ip").s())).filter_map(|r| Some((r.tr.clone()?, r.ev.clone()))).collect());
    for (tr, e) in rows {
        match kind {
            "ban" => {
                tr.cls("lv-banned", is_banned(&e));
                if let Some(td) = tr.q(".lv-flags") {
                    if let Some(x) = td.q(".lv-bantag") {
                        x.remove()
                    }
                    td.insert("afterbegin", &ban_tag(&e));
                }
            }
            _ => crate::pro::facts::repaint(kind, &tr, &e),
        }
    }
    // the order or the filter depends on the kind of network: built again, at most once a second
    if kind == "net" && st(|s| s.sort.as_ref().is_some_and(|x| x.c == "net") || !s.f.nets.is_empty()) {
        NET_T.with(|x| {
            if !x.pending() {
                x.set(1000, rebuild)
            }
        })
    }
}
pub fn paint_scores() {
    if !st(|s| s.visible && s.cols.contains(&"score")) {
        return;
    }
    let rows: Vec<(HtmlElement, Rc<Value>)> = st(|s| s.list().filter_map(|r| Some((r.tr.clone()?, r.ev.clone()))).collect());
    for (tr, e) in rows {
        let ip = e.g("ip").s();
        if let Some(td) = tr.q(".lv-scc").filter(|td| td.get_txt() != fmt(score_of(ip))) {
            td.html(&score_html(ip))
        }
    }
}
/// Check pages whose outcome was open.
pub fn paint_chal() {
    let Some(d) = dom() else { return };
    for x in d.tb.qa(".lv-co[data-co=\"wait\"]") {
        let id = x.up("tr").and_then(|t| t.data("id").parse().ok()).unwrap_or(0);
        let Some(e) = st(|s| s.row(id).map(|r| r.ev.clone())) else { continue };
        match engine(|w| w.chal(&e, now_t())) {
            None => x.remove(),
            Some("wait") => {}
            Some(k) => {
                let (text, tip) = chal_text(k);
                x.set_data("co", k);
                x.set_class_name(&format!("lv-co {k}"));
                x.txt(&text);
                x.set("title", &tip);
            }
        }
    }
}
/// A rule was added: its rows are marked at once.
pub fn banned() {
    forget_bans();
    let nets = pending_nets();
    if nets.is_empty() || !st(|s| s.visible) {
        return;
    }
    let l: Vec<HtmlElement> = st(|s| s.list().filter(|r| within(&nets, r.ev.g("ip").s())).filter_map(|r| r.tr.clone()).collect());
    l.iter().for_each(|t| t.cls("lv-done", true));
}

// ---------- selection ----------
pub fn select(e: &Value, on: bool) {
    st(|s| s.pick(e, on));
    paint_rows_sel()
}
pub fn select_all(on: bool) {
    st(|s| {
        for e in s.list().map(|r| r.ev.clone()).collect::<Vec<_>>() {
            s.pick(&e, on)
        }
    });
    paint_rows_sel()
}
pub fn paint_rows_sel() {
    let l: Vec<(HtmlElement, bool)> = st(|s| s.list().filter_map(|r| Some((r.tr.clone()?, s.picked(r.ev.g("ip").s())))).collect());
    for (tr, on) in l {
        tr.cls("lv-sel", on);
        if let Some(cb) = tr.q("[data-k=\"sel\"]").filter(|c| c.checked() != on) {
            cb.set_checked(on)
        }
    }
    paint_sel()
}
pub fn paint_sel() {
    let Some(d) = dom() else { return };
    let n = st(|s| s.sel.len());
    d.id("l-seln").txt(&if n > 0 { super::tn("live.sel.count", n) } else { t("live.sel.none") });
    if let Some(b) = d.opt("l-bansel") {
        b.disable(n == 0)
    }
    d.id("l-selclr").disable(n == 0);
    paint_sel_all()
}
fn paint_sel_all() {
    let Some(all) = dom().and_then(|d| d.opt("l-selall")) else { return };
    let (n, on) = st(|s| {
        if s.sel.is_empty() {
            return (s.rows.len(), 0);
        }
        let ips: HashSet<&str> = s.list().map(|r| r.ev.g("ip").s()).collect();
        (ips.len(), ips.iter().filter(|ip| s.picked(ip)).count())
    });
    all.set_checked(n > 0 && on == n);
    all.unchecked_ref::<HtmlInputElement>().set_indeterminate(on > 0 && on < n);
}

// ---------- row under the keyboard ----------
/// 0: none.
pub fn set_cur(id: u32, focus: bool) {
    let (old, new) = st(|s| {
        let old = s.row(s.cur).and_then(|r| r.tr.clone());
        let new = s.row(id).and_then(|r| r.tr.clone());
        s.cur = id;
        (old, new)
    });
    if let Some(x) = old {
        x.cls("lv-cur", false);
        x.unset("aria-current");
    }
    if let Some(x) = new {
        x.cls("lv-cur", true);
        x.set("aria-current", "true");
        if focus {
            focus_still(&x);
            let o = web_sys::ScrollIntoViewOptions::new();
            o.set_block(web_sys::ScrollLogicalPosition::Nearest);
            x.scroll_into_view_with_scroll_into_view_options(&o);
        }
    }
    controls::info()
}

// ---------- clicks ----------
pub fn click(d: &Dom, e: &Event) {
    let Some(tr) = e.hit("tr").filter(|t| t.parent_element().is_some_and(|p| p == *d.tb)) else { return };
    if tr.has_cls("lv-det") {
        return detail::click(e, &tr);
    }
    let id = tr.data("id").parse().unwrap_or(0);
    let Some(x) = st(|s| s.row(id).map(|r| r.ev.clone())) else { return };
    let shift = e.mouse().shift_key();
    if let Some(k) = e.hit("[data-k]") {
        match k.data("k").as_str() {
            "sel" => select(&x, k.checked()),
            "drw" => open_ip(x.g("ip").s()),
            "ban" => spawn(async move { actions::run("ban", &x, actions::Extra::default()).await }),
            "menu" => pops::row_menu(&k, id),
            "exp" => detail::toggle(id),
            _ => {}
        }
        return;
    }
    if let Some(f) = e.hit("[data-f]") {
        return controls::add_filter(detail::cell_term(&f.data("f"), &x, shift));
    }
    if e.hit("a, button, input, select, textarea, label").is_some() {
        return;
    }
    // text of the row is being marked
    let sel = window().get_selection().ok().flatten();
    if sel.is_some_and(|s| !s.is_collapsed() && s.anchor_node().is_some_and(|n| tr.contains(Some(&n)))) {
        return;
    }
    detail::toggle(id)
}
