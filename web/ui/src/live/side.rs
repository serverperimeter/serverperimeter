//! Side view (a second log beside the first that follows one address or site) and pinned addresses (they stay above the
//! table). Neither knows the filters. An event only changes the list; drawing is once a second.
use super::look::mini_rows;
use super::state::Dom;
use super::{pops, screen, stream};
use crate::prelude::*;

const SIDE_MAX: usize = 100;
const PIN_ROWS: usize = 3;
const PIN_MAX: usize = 3;

struct Follower {
    /// "ip" or "host"
    kind: &'static str,
    value: String,
    max: usize,
    n: usize,
    list: Vec<Rc<Value>>,
    dirty: bool,
}
impl Follower {
    fn new(kind: &'static str, value: &str, max: usize) -> Follower {
        Follower { kind, value: value.into(), max, n: 0, list: vec![], dirty: true }
    }
    fn push(&mut self, e: &Rc<Value>) {
        if e.g(self.kind).s() != self.value {
            return;
        }
        self.n += 1;
        self.dirty = true;
        self.list.push(e.clone());
        if self.list.len() > 2 * self.max {
            self.list.drain(..self.list.len() - self.max);
        }
    }
    fn fill(&mut self, evs: &[Rc<Value>]) {
        self.n = 0;
        self.list.clear();
        self.dirty = true;
        evs.iter().for_each(|e| self.push(e))
    }
    /// (rows from the newest on, how many, time of the newest); `None` while nothing is new.
    fn news(&mut self, with_ip: bool) -> Option<(String, usize, String)> {
        if !std::mem::take(&mut self.dirty) {
            return None;
        }
        let l = || self.list.iter().rev().take(self.max);
        Some((mini_rows(l(), with_ip), l().count(), l().next().map(|e| hms(e.g("ts"))).unwrap_or_default()))
    }
}
#[derive(Default)]
struct S {
    side: Option<HtmlElement>,
    split: Option<HtmlElement>,
    pins_el: Option<HtmlElement>,
    f: Option<Follower>,
    pins: Vec<Follower>,
    /// Pins as they are drawn.
    drawn: Vec<String>,
}
thread_local!(static S_: RefCell<S> = RefCell::default());

pub fn mount(d: &Dom) {
    let (side, pins) = (d.id("l-side"), d.id("l-pins"));
    side.on("click", |e| {
        if e.hit("[data-close]").is_some() {
            close()
        }
    });
    let el = side.clone();
    side.on("submit", move |e| {
        e.prevent_default();
        let v = el.q("input").map(|i| i.val()).unwrap_or_default();
        let v = v.trim();
        if !v.is_empty() {
            let ip = parse_ip(v).is_some();
            open(if ip { "ip" } else { "host" }, &if ip { v.to_string() } else { v.to_lowercase() });
            if S_.with_borrow(|s| s.f.as_ref().is_some_and(|f| f.n == 0)) {
                toast(&tf("liverow.side.none_yet", &[("v", &v)]))
            }
        }
    });
    pins.on("click", |e| {
        let Some(b) = e.hit("[data-pin]") else { return };
        let ip = b.up("[data-pip]").map(|x| x.data("pip")).unwrap_or_default();
        if b.data("pin") == "x" { toggle_pin(&ip) } else { open_beside("ip", &ip) }
    });
    S_.with_borrow_mut(|s| {
        s.pins = pref("l-pins").arr().iter().map(|x| x.s()).filter(|x| parse_ip(x).is_some()).take(PIN_MAX).map(|ip| Follower::new("ip", ip, PIN_ROWS)).collect();
        (s.side, s.pins_el, s.split) = (Some(side), Some(pins), Some(d.split.clone()));
    })
}

// ---------- side view ----------
/// An empty value asks which one to follow.
pub fn open_beside(kind: &'static str, value: &str) {
    if let Some(x) = S_.with_borrow(|s| s.split.clone()) {
        x.cls("on", true)
    }
    open(kind, value);
    screen::fit_height()
}
fn open(kind: &'static str, value: &str) {
    let mut f = (!value.is_empty()).then(|| Follower::new(kind, value, SIDE_MAX));
    if let Some(f) = &mut f {
        f.fill(&stream::events())
    }
    let Some(el) = S_.with_borrow_mut(|s| {
        s.f = f;
        s.side.clone()
    }) else {
        return;
    };
    let opts: String = pops::host_names().iter().take(200).map(|h| format!("<option value=\"{}\">", esc(h))).collect();
    el.hide(false);
    el.html(&format!(
        r#"<form class="lv-side-h">
        <label class="lv-vh" for="lv-side-q">{label}</label>
        <input class="in sm mono" id="lv-side-q" list="lv-side-l" value="{value}" placeholder="{ph}" spellcheck="false" autocomplete="off" autocapitalize="off">
        <datalist id="lv-side-l">{opts}</datalist>
        <button type="submit" class="btn xs">{follow}</button>
        <button type="button" class="btn xs ghost" data-close aria-label="{shut}" title="{shut}">✕</button></form>
      <div class="mut small lv-side-i" data-i></div>
      <div class="lv-side-b" tabindex="0" role="region" aria-label="{title}"><table class="tbl log compact lv-mini"><tbody></tbody></table></div>"#,
        label = t("liverow.side.label"),
        value = esc(value),
        ph = te("liverow.side.ph"),
        follow = t("liverow.side.follow"),
        shut = te("liverow.side.close"),
        title = te("liverow.side.title"),
    ));
    paint_side();
    if value.is_empty() {
        el.must("input").focus_()
    }
}
fn close() {
    let (el, split) = S_.with_borrow_mut(|s| {
        s.f = None;
        (s.side.clone(), s.split.clone())
    });
    if let Some(el) = el {
        el.hide(true);
        el.html("")
    }
    if let Some(x) = split {
        x.cls("on", false)
    }
}
fn paint_side() {
    let Some(el) = S_.with_borrow(|s| s.side.clone()).filter(|e| !e.has_attribute("hidden")) else { return };
    let Some(i) = el.q("[data-i]") else { return };
    let news = S_.with_borrow_mut(|s| match &mut s.f {
        None => Err(()),
        Some(f) => Ok(f.news(f.kind == "host").map(|x| (x, f.n))),
    });
    match news {
        Err(()) => i.txt(&t("liverow.side.pick")),
        Ok(None) => {}
        Ok(Some(((rows, len, last), n))) => {
            i.txt(&if len > 0 { tf("liverow.side.info", &[("n", &n), ("v", &fmt(n)), ("shown", &fmt(len)), ("last", &last)]) } else { t("liverow.side.empty") });
            if let Some(tb) = el.q("tbody") {
                tb.html(&rows)
            }
        }
    }
}

// ---------- pins ----------
pub fn pinned(ip: &str) -> bool {
    S_.with_borrow(|s| s.pins.iter().any(|f| f.value == ip))
}
pub fn toggle_pin(ip: &str) {
    let had = pinned(ip);
    if !had && S_.with_borrow(|s| s.pins.len()) >= PIN_MAX {
        return toast_err(&tf("liverow.pin.max", &[("n", &PIN_MAX)]));
    }
    let evs = if had { vec![] } else { stream::events() };
    let now: Vec<String> = S_.with_borrow_mut(|s| {
        if had {
            s.pins.retain(|f| f.value != ip)
        } else {
            let mut f = Follower::new("ip", ip, PIN_ROWS);
            f.fill(&evs);
            s.pins.push(f)
        }
        s.pins.iter().map(|f| f.value.clone()).collect()
    });
    set_pref("l-pins", now);
    paint_pins();
    screen::fit_height()
}
fn paint_pins() {
    let (el, fresh) = S_.with_borrow_mut(|s| {
        let now: Vec<String> = s.pins.iter().map(|f| f.value.clone()).collect();
        let fresh = (now != s.drawn).then(|| now.clone());
        if fresh.is_some() {
            s.drawn = now;
            s.pins.iter_mut().for_each(|f| f.dirty = true)
        }
        (s.pins_el.clone(), fresh)
    });
    let Some(el) = el else { return };
    if let Some(l) = fresh {
        el.hide(l.is_empty());
        let html: String = l
            .iter()
            .map(|ip| {
                format!(
                    "<section class=\"lv-pin\" data-pip=\"{0}\"><header><b class=\"mono\">{0}</b> <span class=\"mut small\" data-i></span><span class=\"sp\"></span>
        <button type=\"button\" class=\"btn xs ghost\" data-pin=\"side\">{1}</button><button type=\"button\" class=\"btn xs ghost\" data-pin=\"x\">{2}</button></header>
        <table class=\"tbl log compact lv-mini\"><tbody></tbody></table></section>",
                    esc(ip),
                    t("liverow.side.beside"),
                    t("liverow.pin.off")
                )
            })
            .collect();
        el.html(&html)
    }
    let news: Vec<_> = S_.with_borrow_mut(|s| s.pins.iter_mut().map(|f| f.news(false).map(|x| (x, f.n))).collect());
    for (x, sec) in news.into_iter().zip(el.qa(".lv-pin")) {
        let Some(((rows, len, last), n)) = x else { continue };
        sec.must("[data-i]").txt(&if len > 0 { tf("liverow.pin.info", &[("n", &n), ("v", &fmt(n)), ("last", &last)]) } else { t("liverow.side.empty") });
        sec.must("tbody").html(&rows)
    }
}

// ---------- both ----------
pub fn push(e: &Rc<Value>) {
    S_.with_borrow_mut(|s| s.f.iter_mut().chain(&mut s.pins).for_each(|f| f.push(e)))
}
pub fn fill() {
    if S_.with_borrow(|s| s.f.is_none() && s.pins.is_empty()) {
        return;
    }
    let evs = stream::events();
    S_.with_borrow_mut(|s| s.f.iter_mut().chain(&mut s.pins).for_each(|f| f.fill(&evs)))
}
pub fn paint() {
    paint_side();
    paint_pins()
}
