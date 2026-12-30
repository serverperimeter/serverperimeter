//! The "Detail" panel: it opens and closes and has tabs. Only the table of the open tab is asked for (`feed`); closed, out of
//! view or in a hidden document it asks nothing. The score column of the log lives here too.
use super::range::on_range;
use super::tables_cluster::clusters;
use super::tables_ip::{sign_line, suspects};
use super::tables_logic::Sort;
use super::tables_views::{hosts, nets, pages, rules, who, View, MOST};
use super::{controls, feed};
use crate::prelude::*;
use std::collections::HashMap;
use wasm_bindgen::closure::Closure;

// ---------- scores (from the last answer about suspicious addresses) ----------
thread_local! {
    static SCORES: RefCell<HashMap<String, Rc<Value>>> = RefCell::default();
    static P: RefCell<Option<Rc<Panel>>> = const { RefCell::new(None) };
}
pub fn watch_scores(on: bool) {
    feed::want_scores(on)
}
pub fn score_of(ip: &str) -> Option<f64> {
    SCORES.with_borrow(|s| s.get(ip).and_then(|r| r.g("score").n()))
}
/// "" without a score.
pub fn score_text(ip: &str) -> String {
    let Some(r) = SCORES.with_borrow(|s| s.get(ip).cloned()) else { return String::new() };
    let why = sign_line(&r);
    tf("livetab.score_text", &[("v", &fmt(r.g("score"))), ("why", &if why.is_empty() { "—" } else { &why })])
}
pub fn on_scores(f: impl Fn() + 'static) {
    feed::on_answer(move |by| {
        if by == "ip" && feed::answer(by).is_some_and(|a| a.err.is_none()) {
            let m = feed::rows(by).into_iter().map(|r| (r.g("k").text(), r)).collect();
            SCORES.with_borrow_mut(|s| *s = m);
            f()
        }
    })
}

// ---------- tabs ----------
const GROUPS: [(&str, &[&str]); 3] = [("traffic", &["host", "page", "net"]), ("visitors", &["who"]), ("defence", &["rule", "ip", "cluster"])];
fn ids() -> Vec<&'static str> {
    GROUPS.iter().flat_map(|g| g.1.iter().copied()).collect()
}
/// Small choice within a tab.
fn subs(id: &str) -> &'static [&'static str] {
    match id {
        "page" => &["page", "nf", "google"],
        "net" => &["cc", "asn"],
        "ip" => &["score", "bytes"],
        _ => &[],
    }
}
fn make(id: &str, sub: &str) -> View {
    match id {
        "page" => pages(sub),
        "net" => nets(sub),
        "who" => who(),
        "rule" => rules(),
        "ip" => suspects(),
        "cluster" => clusters(),
        _ => hosts(),
    }
}
struct Panel {
    el: HtmlElement,
    on: Cell<bool>,
    in_view: Cell<bool>,
    open: Cell<bool>,
    tab: Cell<&'static str>,
    sub: RefCell<HashMap<&'static str, &'static str>>,
    views: RefCell<HashMap<(&'static str, &'static str), Rc<View>>>,
    view: RefCell<Option<Rc<View>>>,
    note: RefCell<String>,
}
impl Panel {
    fn part(&self, s: &str) -> HtmlElement {
        self.el.must(s)
    }
    fn active(&self) -> bool {
        self.on.get() && self.open.get() && self.in_view.get()
    }
    fn view(&self) -> Option<Rc<View>> {
        self.view.borrow().clone()
    }
    fn sub(&self) -> &'static str {
        self.sub.borrow().get(self.tab.get()).copied().unwrap_or("")
    }
    /// A choice that is a table of its own is a view of its own; one that only sorts keeps the view.
    fn choose(&self) {
        let (id, sub) = (self.tab.get(), self.sub());
        let own = matches!(id, "page" | "net");
        let key = (id, if own { sub } else { "" });
        let had = self.views.borrow().get(&key).cloned();
        let v = had.unwrap_or_else(|| {
            let v = Rc::new(make(id, sub));
            self.views.borrow_mut().insert(key, v.clone());
            v
        });
        *self.view.borrow_mut() = Some(v.clone());
        let bx = self.part(".lt-view");
        if bx.first_element_child().as_ref() != Some(&*v.el) {
            bx.replace_children_with_node_1(&v.el)
        }
        let seg = self.part(".lt-bar .seg");
        seg.hide(subs(id).is_empty());
        seg.html(&subs(id).iter().map(|k| format!("<button type=\"button\" data-sub=\"{k}\">{}</button>", te(&format!("livetab.{id}.{k}")))).collect::<String>());
        self.paint_seg();
        self.part(".lt-hint").txt(&t(&format!("livetab.hint.{}", if own { sub } else { id })));
        for b in self.el.qa(".lt-tabs [role=\"tab\"]") {
            let on = b.data("tab") == id;
            b.set("aria-selected", if on { "true" } else { "false" });
            b.set("tabindex", if on { "0" } else { "-1" });
            b.cls("on", on)
        }
        self.part(".lt-body").set("aria-labelledby", &format!("lt-t-{id}"))
    }
    fn paint_seg(&self) {
        for b in self.el.qa(".lt-bar .seg button") {
            controls::press(&b, b.data("sub") == self.sub())
        }
    }
    fn layout(&self) {
        let open = self.open.get();
        let tog = self.part(".lt-tog");
        tog.set("aria-expanded", if open { "true" } else { "false" });
        tog.must("span").txt(if open { "▾" } else { "▸" });
        self.part(".lt-about").hide(open);
        for s in [".lt-tabs", ".lt-info", ".lt-body"] {
            self.part(s).hide(!open)
        }
        if open {
            self.choose()
        }
        self.follow()
    }
    fn follow(&self) {
        let v = self.view().filter(|_| self.active());
        feed::want(v.map_or(&[], |v| v.by));
        self.paint()
    }
    fn paint(&self) {
        let Some(v) = self.view().filter(|_| self.active()) else { return };
        let data: Vec<_> = v.by.iter().filter_map(|by| feed::data(by)).collect();
        let bad = v.by.iter().find_map(|by| Some((by, feed::answer(by)?.err?)));
        let old = v.by.iter().any(|by| feed::data(by).is_some() && !feed::is_current(by));
        let bx = self.part(".lt-view");
        bx.hide(data.is_empty());
        bx.cls("lt-old", old);
        bx.set("aria-busy", if old || data.is_empty() { "true" } else { "false" });
        if !data.is_empty() {
            (v.paint)()
        }
        let mut o = String::new();
        if let Some((by, err)) = bad {
            o += &format!("<div class=\"warnline\">{} <button type=\"button\" class=\"btn xs\" data-retry=\"{by}\">{}</button></div>", esc(tf("livetab.failed", &[("err", &err)])), te("livetab.retry"))
        } else if data.is_empty() {
            o += &format!("<div class=\"empty\">{}</div>", te("common.loading"))
        }
        let mut info = String::new();
        if let Some(d) = data.first() {
            let cov = data.iter().map(|x| x.covered).max().unwrap_or(0);
            if cov > d.to {
                o += &format!("<div class=\"warnline\">{}</div>", esc(tf("livetab.uncovered", &[("v", &hms(cov))])))
            } else if cov > d.from + 1 {
                o += &format!("<div class=\"warnline\">{}</div>", esc(tf("livetab.partly", &[("v", &hms(cov)), ("from", &hms(d.from))])))
            }
            if data.iter().any(|x| x.rows.len() >= MOST) {
                o += &format!("<p class=\"hint\">{}</p>", esc(tf("livetab.most", &[("v", &fmt(MOST))])))
            }
            info = tf("livetab.info", &[("from", &hms(d.from.max(d.to.min(d.covered)))), ("to", &hms(d.to)), ("every", &spanf(d.every))])
        }
        if *self.note.borrow() != o {
            self.part(".lt-msg").html(&o);
            *self.note.borrow_mut() = o
        }
        self.part(".lt-info").txt(&info)
    }
    fn select(&self, id: &str, focus: bool) {
        let Some(id) = ids().into_iter().find(|x| *x == id) else { return };
        self.tab.set(id);
        set_pref("l-tab", id);
        self.choose();
        self.follow();
        if focus {
            self.part(&format!("#lt-t-{id}")).focus_()
        }
    }
    fn select_sub(&self, k: &str) {
        let id = self.tab.get();
        let Some(k) = subs(id).iter().copied().find(|x| *x == k) else { return };
        self.sub.borrow_mut().insert(id, k);
        self.choose();
        if id == "ip" {
            if let Some(g) = self.view().and_then(|v| v.grid.clone()) {
                g.set_sort((k == "bytes").then_some(Sort { c: "bytes", down: true }))
            }
        }
        self.follow();
        if let Some(b) = self.el.q(&format!(".lt-bar [data-sub=\"{k}\"]")) {
            b.focus_()
        }
    }
    /// Sorted from a head: the buttons above follow (the table has sorted itself already).
    fn sorted(&self) {
        let Some(g) = self.view().and_then(|v| v.grid.clone()).filter(|_| self.tab.get() == "ip") else { return };
        let k = match g.sort() {
            None => "score",
            Some(Sort { c: "bytes", down: true }) => "bytes",
            _ => "",
        };
        self.sub.borrow_mut().insert("ip", k);
        self.paint_seg()
    }
}

pub fn mount(el: &HtmlElement) {
    feed::start();
    let tabs: String = GROUPS
        .iter()
        .map(|(g, l)| {
            let b: String = l.iter().map(|id| format!("<button type=\"button\" role=\"tab\" id=\"lt-t-{id}\" data-tab=\"{id}\" aria-controls=\"lt-body\">{}</button>", te(&format!("livetab.tab.{id}")))).collect();
            format!("<span class=\"lt-group\" role=\"presentation\" title=\"{}\">{b}</span>", te(&format!("livetab.group.{g}")))
        })
        .collect();
    el.html(&format!(
        r#"<section class="panel lt" aria-label="{title}">
    <div class="ph wrap lt-head">
      <button type="button" class="lt-tog" aria-expanded="false" aria-controls="lt-body"><span aria-hidden="true"></span> {title}</button>
      <span class="sub lt-about">{about}</span>
      <div class="lt-tabs" role="tablist" aria-label="{title}">{tabs}</div>
      <span class="sp"></span><span class="sub lt-info"></span>
    </div>
    <div id="lt-body" class="lt-body" role="tabpanel">
      <div class="lt-bar"><div class="seg sm" role="group" aria-label="{view}"></div><span class="hint lt-hint"></span></div>
      <div class="lt-msg" role="status"></div>
      <div class="lt-view"></div>
    </div>
  </section>"#,
        title = te("livetab.title"),
        about = te("livetab.about"),
        view = te("livetab.view"),
    ));
    let saved = pref("l-tab");
    let p = Rc::new(Panel {
        el: el.clone(),
        on: Cell::new(false),
        in_view: Cell::new(true),
        open: Cell::new(pref("l-tabopen") == Value::Bool(true)),
        tab: Cell::new(ids().into_iter().find(|x| *x == saved.s()).unwrap_or("host")),
        sub: RefCell::new(ids().into_iter().filter_map(|id| Some((id, *subs(id).first()?))).collect()),
        views: RefCell::default(),
        view: RefCell::default(),
        note: RefCell::default(),
    });
    P.with_borrow_mut(|x| *x = Some(p.clone()));

    let x = p.clone();
    super::click(el, ".lt-tog", move || {
        x.open.set(!x.open.get());
        set_pref("l-tabopen", x.open.get());
        x.layout()
    });
    let x = p.clone();
    p.part(".lt-tabs").on("click", move |e| {
        if let Some(b) = e.hit("[data-tab]") {
            x.select(&b.data("tab"), false)
        }
    });
    let x = p.clone();
    p.part(".lt-tabs").on("keydown", move |e| {
        let l = ids();
        let (n, i) = (l.len(), l.iter().position(|id| *id == x.tab.get()).unwrap_or(0));
        let to = match e.key().as_str() {
            "ArrowRight" => (i + 1) % n,
            "ArrowLeft" => (i + n - 1) % n,
            "Home" => 0,
            "End" => n - 1,
            _ => return,
        };
        e.prevent_default();
        x.select(l[to], true)
    });
    let x = p.clone();
    p.part(".lt-bar .seg").on("click", move |e| {
        if let Some(b) = e.hit("[data-sub]") {
            x.select_sub(&b.data("sub"))
        }
    });
    let x = p.clone();
    p.part(".lt-view").on("click", move |e| {
        if e.hit("[data-sort]").is_some() {
            x.sorted()
        }
    });
    let x = p.clone();
    p.part(".lt-msg").on("click", move |e| {
        if let Some(b) = e.hit("[data-retry]") {
            b.disable(true);
            x.note.borrow_mut().clear();
            feed::retry(&b.data("retry"))
        }
    });

    let x = p.clone();
    feed::on_answer(move |by| {
        if x.view().is_some_and(|v| v.by.contains(&by)) {
            x.paint()
        }
    });
    let x = p.clone();
    on_range(move || x.paint());
    for ev in ["banned", "bans"] {
        let x = p.clone();
        on(ev, move |_| x.paint());
    }
    watch_view(&p);
    p.layout()
}
/// Scrolled out of the window, the panel asks nothing either.
fn watch_view(p: &Rc<Panel>) {
    let x = p.clone();
    let f = Closure::<dyn FnMut(js_sys::Array)>::new(move |l: js_sys::Array| {
        let Some(last) = l.iter().last() else { return };
        let v = last.unchecked_ref::<web_sys::IntersectionObserverEntry>().is_intersecting();
        if x.in_view.replace(v) != v && x.on.get() && x.open.get() {
            x.follow()
        }
    })
    .into_js_value();
    let o = web_sys::IntersectionObserverInit::new();
    o.set_root_margin("100px");
    if let Ok(io) = web_sys::IntersectionObserver::new_with_options(f.unchecked_ref(), &o) {
        io.observe(&p.el)
    }
}
fn panel() -> Option<Rc<Panel>> {
    P.with_borrow(|p| p.clone())
}
pub fn show() {
    if let Some(p) = panel() {
        p.on.set(true);
        if p.open.get() {
            p.follow()
        }
    }
}
pub fn hide() {
    if let Some(p) = panel() {
        p.on.set(false);
        feed::want(&[])
    }
}
