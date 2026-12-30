//! Card of an address: after 400 ms on its cell, or when the keyboard stands on it. The requests come from memory; the server
//! is asked at most for cheap facts about this one address (pro::facts).
//! (Not /api/ip/<ip>: that scans an hour and asks reverse DNS and AbuseIPDB.)
use super::look::{ban_tag, mini_rows, on_look};
use super::state::st;
use super::tables::{score_of, score_text};
use super::{stream, tn};
use crate::prelude::*;
use crate::pro::facts;

const ROWS: usize = 5;

#[derive(Clone)]
struct Cur {
    cell: HtmlElement,
    ev: Rc<Value>,
    shown: bool,
}
thread_local! {
    static CUR: RefCell<Option<Cur>> = const { RefCell::new(None) };
    static WAIT: Timer = Timer::default();
}
fn cur() -> Option<Cur> {
    CUR.with_borrow(|c| c.clone())
}

fn html(e: &Value) -> String {
    let ip = e.g("ip").s();
    let evs = stream::events();
    let mine: Vec<&Rc<Value>> = evs.iter().rev().filter(|x| x.g("ip").s() == ip).collect();
    let (network, more) = facts::card(ip);
    let score = match score_of(ip) {
        None => format!("<span class=\"mut\">— {}</span>", t("liverow.card.no_score")),
        Some(s) => format!("<b>{}</b> <span class=\"mut\">{}</span>", fmt(s), esc(score_text(ip))),
    };
    let mut rows = vec![
        (t("liverow.card.country"), format!("{} <span class=\"mut\">{}</span>", esc(cc_name(e.g("cc").s())), ev(e.g("cc")))),
        (t("liverow.card.network"), format!("{network} <span class=\"mut\">{}</span>", esc(super::look::dash(e, "asn")))),
    ];
    rows.extend(more);
    rows.push((t("liverow.card.score"), score));
    if e.g("note").on() {
        rows.push((t("liverow.card.note"), ev(e.g("note"))));
    }
    let dl: String = rows.iter().map(|(k, v)| format!("<dt>{}</dt><dd>{v}</dd>", esc(k))).collect();
    format!(
        "<div class=\"lv-card\"><div class=\"lv-card-h\"><b class=\"mono\">{}</b> {}</div>
      <dl>{dl}</dl>
      <div class=\"mut small\">{}</div>
      <table class=\"tbl log compact\"><tbody>{}</tbody></table></div>",
        esc(ip),
        ban_tag(e),
        tn("liverow.card.recent", mine.len()),
        mini_rows(mine.into_iter().take(ROWS), false)
    )
}
/// The tooltip follows a mouse; here it gets a place instead.
pub fn tip_at(html: &str, x: f64, y: f64) {
    let i = web_sys::MouseEventInit::new();
    i.set_client_x(x as i32);
    i.set_client_y(y as i32);
    if let Ok(e) = MouseEvent::new_with_mouse_event_init_dict("mousemove", &i) {
        tip::show(html, &e)
    }
}
fn paint(c: &Cur) {
    let r = c.cell.get_bounding_client_rect();
    tip_at(&html(&c.ev), r.left() + 40.0, r.bottom() - 8.0)
}
fn enter(cell: HtmlElement) {
    if cur().is_some_and(|c| c.cell == cell) {
        return;
    }
    leave();
    let id = cell.up("tr").and_then(|t| t.data("id").parse().ok()).unwrap_or(0);
    let Some(ev) = st(|s| s.row(id).map(|r| r.ev.clone())) else { return };
    CUR.with_borrow_mut(|c| *c = Some(Cur { cell, ev, shown: false }));
    WAIT.with(|w| {
        w.set(400, || {
            let Some(mut c) = cur() else { return };
            c.shown = c.cell.is_connected();
            let on = c.shown.then(|| c.clone());
            CUR.with_borrow_mut(|x| *x = on);
            if c.shown {
                paint(&c);
                spawn(facts::ask(c.ev.g("ip").text(), c.ev.g("asn").text()))
            }
        })
    })
}
pub fn leave() {
    WAIT.with(Timer::clear);
    if CUR.with_borrow_mut(|c| c.take()).is_some_and(|c| c.shown) {
        tip::hide()
    }
}
/// The row may have left the table; asked once a second.
pub fn check() {
    if cur().is_some_and(|c| !c.cell.is_connected()) {
        leave()
    }
}
pub fn wire(tb: &HtmlElement) {
    tb.on("mouseover", |e| match e.hit(".lv-ipc") {
        Some(c) => enter(c),
        None => leave(),
    });
    tb.on("focusin", |e| match e.hit(".lv-ipc").filter(|_| e.target_el().is_some_and(|t| t.is(":focus-visible"))) {
        Some(c) => enter(c),
        None => leave(),
    });
    for ev in ["mouseleave", "focusout", "mousedown"] {
        tb.on(ev, |_| leave())
    }
    tb.on("keydown", |e| {
        if e.key() == "Escape" && cur().is_some_and(|c| c.shown) {
            e.prevent_default();
            leave()
        }
    });
    on_look(|_, ips| {
        if let Some(c) = cur().filter(|c| c.shown && ips.contains(c.ev.g("ip").s())) {
            paint(&c)
        }
    })
}
