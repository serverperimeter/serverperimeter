//! Ban for a while with one click (10 minutes, 1 hour, 1 day). The buttons are one element that moves into the row under the
//! pointer: it scrolls with the row, so it always belongs to that row's address. After it: "Undo" for 10 seconds and a count.
use super::look::{exempt, forget_bans};
use super::state::{st, Dom};
use super::{actions, active, is_true, stream, tn};
use crate::prelude::*;

const QUICK: [&str; 3] = ["10m", "1h", "24h"];
const UNDO: f64 = 10_000.0;
/// The bar goes by itself after this.
const KEEP: f64 = 120_000.0;
const MAX_BARS: usize = 3;

#[derive(Clone)]
struct Bar {
    id: Value,
    ip: String,
    n: usize,
    at: f64,
    el: HtmlElement,
}
#[derive(Default)]
struct Q {
    el: Option<HtmlElement>,
    bars: Option<HtmlElement>,
    list: Vec<Bar>,
}
thread_local! {
    static Q_: RefCell<Q> = RefCell::default();
    static OVER: Cell<bool> = const { Cell::new(false) };
    static BUSY: Cell<bool> = const { Cell::new(false) };
}
fn buttons() -> Option<HtmlElement> {
    Q_.with_borrow(|q| q.el.clone())
}
fn event_of(tr: &HtmlElement) -> Option<Rc<Value>> {
    let id = tr.data("id").parse().ok()?;
    st(|s| s.row(id).map(|r| r.ev.clone()))
}

pub fn mount(d: &Dom) {
    let el = create("span", "lv-quick");
    el.set("role", "group");
    el.html(&QUICK.map(|k| format!("<button type=\"button\" class=\"btn xs danger\" data-qd=\"{k}\">{}</button>", te(&format!("liverow.quick.d{k}")))).concat());
    el.on("mouseenter", |_| OVER.set(true));
    el.on("mouseleave", |_| OVER.set(false));
    let me = el.clone();
    el.on("click", move |e| {
        let Some(dur) = e.hit("[data-qd]").map(|b| b.data("qd")) else { return };
        e.stop_propagation();
        if let Some(x) = me.up("tr").and_then(|tr| event_of(&tr)) {
            spawn(async move { ban(&x, &dur).await })
        }
    });
    let bars = d.id("l-qbars");
    bars.on("click", |e| {
        let Some(b) = e.hit("[data-qb]") else { return };
        let id = b.up("[data-qid]").map(|x| x.data("qid"));
        let Some(x) = Q_.with_borrow(|q| q.list.iter().find(|x| Some(x.id.text()) == id).cloned()) else { return };
        if b.data("qb") == "undo" { spawn(undo(x)) } else { drop_bar(&x) }
    });
    Q_.with_borrow_mut(|q| (q.el, q.bars) = (Some(el), Some(bars)));
    if crate::shell::can_write() {
        for ev in ["mouseover", "focusin"] {
            d.tb.on(ev, |e| {
                if let Some(tr) = e.hit("tr[data-id]") {
                    place(&tr)
                }
            })
        }
    }
}
/// While the pointer is on the buttons the table does not move, so that the click hits the right row.
pub fn holding() -> bool {
    OVER.get() && buttons().is_some_and(|b| b.is_connected())
}
pub fn inside(tr: &HtmlElement) -> bool {
    buttons().is_some_and(|b| tr.contains(Some(&b)))
}
pub fn place(tr: &HtmlElement) {
    let Some(el) = buttons() else { return };
    if el.up("tr").as_ref() == Some(tr) {
        return;
    }
    OVER.set(false);
    let to = event_of(tr).zip(tr.q(".lv-mc")).filter(|(e, _)| {
        let ip = e.g("ip").s();
        !actions::is_protected(ip, e.g("asn").s()) && !exempt(e) && !ip_covered(ip)
    });
    let Some((e, cell)) = to else { return el.remove() };
    let label = tf("liverow.quick.group", &[("ip", &e.g("ip").s())]);
    el.set("aria-label", &label);
    el.set("title", &label);
    cell.add(&el)
}

pub async fn ban(e: &Value, dur: &str) {
    if BUSY.get() {
        return;
    }
    let ip = e.g("ip").s();
    if actions::is_protected(ip, e.g("asn").s()) {
        return toast_err(&t("liverow.quick.protected"));
    }
    if exempt(e) {
        return toast_err(&t("liverow.quick.exempt"));
    }
    if is_true(e.g("bv")) {
        let warn = format!("<div class=\"warnline\">{}</div>", esc(tf("liverow.quick.bot_warn", &[("bot", &e.g("bot").text())])));
        if !confirm_box(&tf("liverow.quick.bot_ask", &[("ip", &ip)]), &warn, &t("liverow.quick.bot_ok"), true).await {
            return;
        }
    }
    BUSY.set(true);
    let r = post_ban(&json!({ "kind": "ip", "value": ip, "action": "deny", "duration": dur, "note": t("liverow.quick.note") }), ip).await;
    BUSY.set(false);
    let Some(r) = r else { return };
    if let Some(b) = buttons() {
        b.remove()
    }
    OVER.set(false);
    forget_bans();
    // the rule was there before: taking it back would remove somebody else's
    if r.g("already").on() || r.g("updated").on() || r.g("id").is_null() {
        return toast(&tf("liverow.quick.already", &[("ip", &ip)]));
    }
    let Some(bars) = Q_.with_borrow(|q| q.bars.clone()) else { return };
    let el = create("div", "lv-qbar");
    el.set_data("qid", &r.g("id").text());
    let dur = if QUICK.contains(&dur) { t(&format!("liverow.quick.d{dur}")) } else { dur.into() };
    el.html(&format!(
        "<span><b class=\"mono\">{}</b> {}</span><span class=\"mut\" data-n></span><span class=\"sp\"></span>
      <button type=\"button\" class=\"btn xs\" data-qb=\"undo\">{} <span data-left></span></button>
      <button type=\"button\" class=\"btn xs ghost\" data-qb=\"x\" aria-label=\"{}\">✕</button>",
        esc(ip),
        esc(tf("liverow.quick.done", &[("v", &dur)])),
        t("liverow.quick.undo"),
        te("common.close")
    ));
    bars.add(&el);
    let old = Q_.with_borrow_mut(|q| {
        q.list.push(Bar { id: r.g("id").clone(), ip: ip.into(), n: 0, at: now_ms(), el });
        (q.list.len() > MAX_BARS).then(|| q.list[0].clone())
    });
    if let Some(x) = old {
        drop_bar(&x)
    }
    paint()
}
/// For every live event: requests that these rules stopped.
pub fn count(e: &Value) {
    if e.g("act").s() == "ban" {
        Q_.with_borrow_mut(|q| q.list.iter_mut().filter(|x| x.ip == e.g("ip").s()).for_each(|x| x.n += 1))
    }
}
/// Once a second.
pub fn paint() {
    let now = now_ms();
    for x in Q_.with_borrow(|q| q.list.clone()) {
        let age = now - x.at;
        let busy = x.el.is(":hover") || active().is_some_and(|a| x.el.contains(Some(&a)));
        if age > KEEP && !busy {
            drop_bar(&x);
            continue;
        }
        if let Some(n) = x.el.q("[data-n]") {
            n.txt(&tn(if stream::sampled_since(x.at) { "liverow.quick.count_min" } else { "liverow.quick.count" }, x.n))
        }
        let Some(u) = x.el.q("[data-qb=\"undo\"]") else { continue };
        if age >= UNDO && !busy {
            u.remove()
        } else if let Some(l) = u.q("[data-left]") {
            l.txt(&if age < UNDO { format!("({})", ((UNDO - age) / 1000.0).ceil()) } else { String::new() })
        }
    }
}
fn drop_bar(x: &Bar) {
    Q_.with_borrow_mut(|q| q.list.retain(|y| y.el != x.el));
    x.el.remove()
}
async fn undo(x: Bar) {
    let b = x.el.q("[data-qb=\"undo\"]");
    let lock = |on| {
        if let Some(b) = &b {
            b.disable(on)
        }
    };
    lock(true);
    if let Err(e) = post_ok("/api/unban", &json!({ "id": x.id }), "core.unban.failed").await {
        lock(false);
        return toast_err(&e.message);
    }
    drop_bar(&x);
    drop_pending_ip(&x.ip);
    forget_bans();
    toast(&tf("core.unban.done", &[("v", &x.ip)]));
    let _ = load_bans().await;
    emit("unbanned", &json!({}))
}
