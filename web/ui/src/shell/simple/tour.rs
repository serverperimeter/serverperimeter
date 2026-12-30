//! First tour: shows five real elements of simple mode one after the other. It opens by itself once for every user
//! (localStorage hpm.tour.<user>); the button below Status opens it again. Esc closes it.
use super::super::mode;
use super::*;
use web_sys::{ScrollBehavior, ScrollIntoViewOptions, ScrollLogicalPosition};

struct Step {
    k: &'static str,
    sel: &'static str,
    /// Screen that has to be open; "": the element is in the menu (opened on narrow screens).
    tab: &'static str,
}
const STEPS: [Step; 5] = [
    Step { k: "verdict", sel: "#s-verdict", tab: "ozet" },
    Step { k: "pulse", sel: "#pulse", tab: "ozet" },
    Step { k: "attacks", sel: "#tabs a[data-tab=\"saldiri\"]", tab: "" },
    Step { k: "ask", sel: "#s-ask button[type=\"submit\"]", tab: "engel" },
    Step { k: "mode", sel: "#side-mode", tab: "" },
];
const GAP: f64 = 12.0;

struct Tour {
    steps: Vec<&'static Step>,
    root: HtmlElement,
    spot: HtmlElement,
    card: HtmlElement,
    /// What had the focus before.
    prev: Option<HtmlElement>,
    at: Cell<usize>,
    target: RefCell<Option<HtmlElement>>,
    late: Timer,
    subs: RefCell<Vec<Listener>>,
}
thread_local! {
    static RUNNING: Cell<bool> = const { Cell::new(false) };
}
fn key() -> String {
    let u = user();
    format!("tour.{}", if u.is_empty() { "panel" } else { &u })
}

pub fn maybe_start() {
    if !pref(&key()).on() && mode() == "simple" && state().tab == "ozet" && !document().hidden() && el("#modal").hidden() {
        start()
    }
}
/// The tab changes through the address, so not at once: waits up to a second for the element to be laid out.
async fn anchor(sel: &str) -> Option<HtmlElement> {
    for _ in 0..40 {
        if let Some(e) = find(sel).filter(laid_out) {
            return Some(e);
        }
        sleep(25).await;
    }
    None
}
fn set_side(on: bool) {
    let b = el("#side-toggle");
    if laid_out(&b) && body().has_cls("side-open") != on {
        b.click()
    }
}

pub fn start() {
    // an account limited to some sites has no live stream and so no pulse strip
    let there = |s: &&Step| (s.k != "pulse" || !scoped()) && if s.tab.is_empty() { find(s.sel).is_some() } else { find(&format!("#tab-{}", s.tab)).is_some() };
    let steps: Vec<&'static Step> = STEPS.iter().filter(there).collect();
    if steps.is_empty() || RUNNING.replace(true) {
        return;
    }
    let root = create("div", "s-tour");
    root.html(&cat!(
        "<div class=\"s-tour-spot\" hidden></div><div class=\"s-tour-card\" role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"s-tour-h\" aria-describedby=\"s-tour-p\" tabindex=\"-1\"><div class=\"mut small\" id=\"s-tour-n\"></div><h2 id=\"s-tour-h\"></h2><p id=\"s-tour-p\"></p><div class=\"s-tour-foot\"><button type=\"button\" class=\"btn ghost\" data-t=\"skip\">",
        te("simple.tour.skip"),
        "</button><span class=\"sp\"></span><button type=\"button\" class=\"btn\" data-t=\"back\">",
        te("simple.tour.back"),
        "</button><button type=\"button\" class=\"btn pri\" data-t=\"next\"></button></div></div>"
    ));
    let (spot, card) = (root.must(".s-tour-spot"), root.must(".s-tour-card"));
    let tour = Rc::new(Tour { steps, spot, card, prev: active(), at: Cell::new(0), target: RefCell::default(), late: Timer::default(), subs: RefCell::default(), root });
    body().add(&tour.root);
    let x = tour.clone();
    tour.root.on("click", move |e| {
        // the click must not reach the document: it would count as "outside" and close the menu
        e.stop_propagation();
        let Some(b) = e.hit("[data-t]") else { return };
        let (i, last) = (x.at.get(), x.steps.len() - 1);
        match b.data("t").as_str() {
            "back" => x.step(i.saturating_sub(1)),
            "next" if i < last => x.step(i + 1),
            _ => x.finish(),
        }
    });
    let (a, b, c) = (tour.clone(), tour.clone(), tour.clone());
    *tour.subs.borrow_mut() = vec![
        Listener::new(&document(), "keydown", true, move |e| a.key(&e)),
        Listener::new(&window(), "resize", false, move |_| b.place()),
        Listener::new(&window(), "scroll", true, move |_| c.place()),
    ];
    tour.step(0);
}
impl Tour {
    fn place(&self) {
        let (w, h) = inner_size();
        let (bw, bh) = (self.card.offset_width() as f64, self.card.offset_height() as f64);
        let target = self.target.borrow().clone().filter(laid_out);
        self.spot.hide(target.is_none());
        self.root.cls("dim", target.is_none());
        let put = |x: f64, y: f64| self.card.css("transform", &format!("translate({x}px, {y}px)"));
        let Some(r) = target.map(|t| t.get_bounding_client_rect()) else { return put(((w - bw) / 2.0).max(GAP), ((h - bh) / 2.0).max(GAP)) };
        for (k, v) in [("left", r.left() - 4.0), ("top", r.top() - 4.0), ("width", r.width() + 8.0), ("height", r.height() + 8.0)] {
            self.spot.css(k, &format!("{v}px"));
        }
        let (mut x, mut y) = (r.left(), r.bottom() + GAP);
        if y + bh > h - GAP {
            y = r.top() - bh - GAP;
        }
        // no room below or above: beside it
        if y < GAP {
            y = (h - bh - GAP).max(GAP);
            x = r.right() + GAP;
        }
        put(x.min(w - bw - GAP).max(GAP).round(), y.round())
    }
    fn step(self: &Rc<Self>, n: usize) {
        self.at.set(n);
        let s = self.steps[n];
        if !s.tab.is_empty() && state().tab != s.tab {
            go(s.tab, Value::Null)
        }
        set_side(s.tab.is_empty());
        let me = self.clone();
        spawn(async move {
            let e = anchor(s.sel).await;
            if !me.root.is_connected() || me.at.get() != n {
                return;
            }
            let last = n + 1 == me.steps.len();
            let put = |sel: &str, v: String| me.card.must(sel).txt(&v);
            put("#s-tour-n", tf("simple.tour.count", &[("i", &(n + 1)), ("total", &me.steps.len())]));
            put("#s-tour-h", t(&format!("simple.tour.{}.title", s.k)));
            put("#s-tour-p", t(&format!("simple.tour.{}.text", s.k)));
            put("[data-t=\"next\"]", t(pick(last, "simple.tour.done", "simple.tour.next")));
            me.card.must("[data-t=\"back\"]").hide(n == 0);
            if let Some(e) = &e {
                let o = ScrollIntoViewOptions::new();
                o.set_block(ScrollLogicalPosition::Nearest);
                o.set_behavior(ScrollBehavior::Instant);
                e.scroll_into_view_with_scroll_into_view_options(&o)
            }
            *me.target.borrow_mut() = e;
            me.place();
            // on narrow screens the menu slides in
            let m = me.clone();
            me.late.set(220, move || m.place());
            me.card.focus_()
        })
    }
    fn finish(self: &Rc<Self>) {
        if !RUNNING.replace(false) {
            return;
        }
        set_pref(&key(), 1);
        self.late.clear();
        let subs = self.subs.take();
        subs.iter().for_each(Listener::off);
        self.root.remove();
        set_side(false);
        if state().tab != "ozet" {
            go("ozet", Value::Null)
        }
        let me = self.clone();
        spawn(async move {
            anchor("#s-verdict").await;
            if let Some(p) = me.prev.as_ref().filter(|p| **p != body() && p.is_connected()) {
                p.focus_()
            }
        })
    }
    fn key(self: &Rc<Self>, e: &Event) {
        let k = e.key();
        let stop = || {
            e.prevent_default();
            e.stop_propagation()
        };
        if k == "Escape" {
            stop();
            return self.finish();
        }
        if k.eq_ignore_ascii_case("k") && (e.kbd().ctrl_key() || e.kbd().meta_key()) {
            return stop();
        }
        if k != "Tab" {
            return;
        }
        // the focus stays in the card
        let f = self.card.qa("button:not([hidden])");
        let (Some(first), Some(last)) = (f.first(), f.last()) else { return };
        let a = active();
        let outside = !a.as_ref().is_some_and(|a| self.card.contains(Some(a)));
        let on = |x: &HtmlElement| a.as_ref() == Some(x);
        if e.kbd().shift_key() {
            if on(first) || outside || on(&self.card) {
                e.prevent_default();
                last.focus_()
            }
        } else if on(last) || outside {
            e.prevent_default();
            first.focus_()
        }
    }
}
