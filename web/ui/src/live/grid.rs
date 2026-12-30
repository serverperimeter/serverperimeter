//! Table of the "Detail" panel: a click on a head sorts, on a value filters the log, on a row opens it. Sorting is done on the
//! data, so an opened row does not move; `data-sort` in the head tells the shared click-to-sort to stay away.
use super::query::fmt_term;
use super::tables_logic::{next_sort, order, Key, Sort};
use super::{active, controls, focus_still};
use crate::prelude::*;

type F<T> = Rc<dyn Fn(&Value) -> T>;
type Terms = Vec<(&'static str, String)>;
/// `html` and `after` give markup, `title` and `tip` text.
#[derive(Clone)]
pub struct Col {
    pub id: &'static str,
    pub label: String,
    pub tip: String,
    pub cls: &'static str,
    pub num: bool,
    /// Hidden on a narrow screen.
    pub opt: bool,
    /// Value to sort by; without it the head is no button.
    pub val: Option<F<Key>>,
    pub html: F<String>,
    /// Mark beside the value, outside its button.
    pub after: Option<F<String>>,
    pub title: Option<F<String>>,
    /// What a click filters by.
    pub f: Option<F<Option<Terms>>>,
}
impl Col {
    pub fn new(id: &'static str, label: String, html: impl Fn(&Value) -> String + 'static) -> Col {
        Col { id, label, tip: String::new(), cls: "", num: false, opt: false, val: None, html: Rc::new(html), after: None, title: None, f: None }
    }
    /// Name and tip from livetab.col.* and livetab.tip.*
    pub fn words(id: &'static str, key: &str, html: impl Fn(&Value) -> String + 'static) -> Col {
        Col { tip: t(&format!("livetab.tip.{key}")), ..Col::new(id, t(&format!("livetab.col.{key}")), html) }
    }
    pub fn num(self) -> Col {
        Col { num: true, ..self }
    }
    pub fn opt(self) -> Col {
        Col { opt: true, ..self }
    }
    pub fn cls(self, cls: &'static str) -> Col {
        Col { cls, ..self }
    }
    pub fn val<K: Into<Key>>(self, f: impl Fn(&Value) -> K + 'static) -> Col {
        Col { val: Some(Rc::new(move |r| f(r).into())), ..self }
    }
    pub fn after(self, f: impl Fn(&Value) -> String + 'static) -> Col {
        Col { after: Some(Rc::new(f)), ..self }
    }
    pub fn title(self, f: impl Fn(&Value) -> String + 'static) -> Col {
        Col { title: Some(Rc::new(f)), ..self }
    }
    pub fn pick(self, f: impl Fn(&Value) -> Option<Terms> + 'static) -> Col {
        Col { f: Some(Rc::new(f)), ..self }
    }
}
type Act = Rc<dyn Fn(&str, &Rc<Value>)>;
type Det = Rc<dyn Fn(&Rc<Value>, &HtmlElement)>;
pub struct Spec {
    pub label: String,
    pub empty: String,
    pub cols: Vec<Col>,
    pub key: F<String>,
    /// Name of a row for the reader of its button.
    pub name: F<String>,
    pub cls: F<String>,
    /// Fills the opened row; called again with every new answer.
    pub det: Option<Det>,
    pub act: Option<Act>,
}
impl Spec {
    pub fn new(label: String, cols: Vec<Col>) -> Spec {
        let key: F<String> = Rc::new(|r| r.g("k").text());
        Spec { label, empty: t("livetab.empty"), cols, name: key.clone(), key, cls: Rc::new(|_| String::new()), det: None, act: None }
    }
}

#[derive(Default)]
struct State {
    sort: Option<Sort>,
    src: Vec<Rc<Value>>,
    view: Vec<Rc<Value>>,
    /// Opened row: its key and last known values.
    open: Option<(String, Rc<Value>)>,
    /// It is no longer in the list, but does not close while it is read.
    gone: bool,
    det: Option<HtmlElement>,
}
struct G {
    spec: Spec,
    el: HtmlElement,
    table: HtmlElement,
    none: HtmlElement,
    s: RefCell<State>,
}
#[derive(Clone)]
pub struct Grid(Rc<G>);
/// Where the focus was, to give it back after drawing.
enum Focus {
    Sort(String),
    Row(String, usize),
    El(Element),
}

impl Grid {
    pub fn new(spec: Spec) -> Grid {
        let el = create("div", "tablewrap lt-wrap");
        el.html(&format!("<table class=\"tbl compact lt-tbl\"><caption class=\"lv-vh\">{}</caption><thead></thead><tbody></tbody></table><div class=\"empty\" hidden>{}</div>", esc(&spec.label), esc(&spec.empty)));
        let g = Grid(Rc::new(G { spec, table: el.must("table"), none: el.must(".empty"), el, s: RefCell::default() }));
        let me = Rc::downgrade(&g.0);
        g.0.el.on("click", move |e| {
            if let Some(g) = me.upgrade() {
                Grid(g).click(&e)
            }
        });
        g
    }
    pub fn el(&self) -> &HtmlElement {
        &self.0.el
    }
    pub fn sort(&self) -> Option<Sort> {
        self.0.s.borrow().sort
    }
    pub fn set_sort(&self, s: Option<Sort>) {
        self.0.s.borrow_mut().sort = s;
        self.paint()
    }
    pub fn set(&self, rows: Vec<Rc<Value>>) {
        self.0.s.borrow_mut().src = rows;
        self.paint()
    }

    pub fn paint(&self) {
        let G { spec, el, table, none, s } = &*self.0;
        let back = active().filter(|a| el.contains(Some(a))).and_then(|a| self.focus_at(&a));
        let det = s.borrow().det.clone();
        let top = det.and_then(|d| d.q(".lt-scroll")).map_or(0, |b| b.scroll_top());
        let (head, body, has, open) = {
            let mut s = s.borrow_mut();
            let col = s.sort.and_then(|x| Some((spec.cols.iter().find(|c| c.id == x.c)?.val.clone()?, x.down)));
            let mut rows = match col {
                None => s.src.clone(),
                Some((val, down)) => {
                    let keys: Vec<Key> = s.src.iter().map(|r| val(r)).collect();
                    order(&keys, down, collate).into_iter().map(|i| s.src[i].clone()).collect()
                }
            };
            s.gone = false;
            if let Some((k, last)) = s.open.take() {
                let now = s.src.iter().find(|r| (spec.key)(r) == k).cloned();
                if now.is_none() {
                    s.gone = true;
                    rows.push(last.clone())
                }
                s.open = Some((k, now.unwrap_or(last)));
            }
            s.view = rows;
            let body: String = s.view.iter().enumerate().map(|(i, r)| self.row(&s, i, r)).collect();
            (self.head(s.sort), body, !s.view.is_empty(), s.open.as_ref().map(|o| o.1.clone()))
        };
        none.hide(has);
        table.hide(!has);
        table.must("thead").html(&head);
        let tb = table.must("tbody");
        tb.html(&body);
        if let (Some(r), Some(at)) = (open, tb.q("tr.lt-open")) {
            let d = self.detail(&r);
            let _ = at.after_with_node_1(&d);
            if let Some(b) = d.q(".lt-scroll") {
                b.set_scroll_top(top)
            }
        }
        if let Some(b) = back {
            self.focus_back(b)
        }
    }
    fn head(&self, sort: Option<Sort>) -> String {
        let mut o = String::from("<tr>");
        for c in &self.0.spec.cols {
            let on = sort.filter(|s| s.c == c.id);
            let cls = [if c.num { "num" } else { "" }, if c.opt { "lt-o" } else { "" }].join(" ");
            let cls = cls.trim();
            o += "<th scope=\"col\"";
            if !cls.is_empty() {
                o += &format!(" class=\"{cls}\"");
            }
            if c.val.is_none() {
                o += &format!("><span title=\"{}\">{}</span></th>", esc(&c.tip), esc(&c.label));
                continue;
            }
            let (aria, mark) = match on {
                None => ("none", ""),
                Some(s) if s.down => ("descending", "<span aria-hidden=\"true\"> ▼</span>"),
                _ => ("ascending", "<span aria-hidden=\"true\"> ▲</span>"),
            };
            let tip = if c.tip.is_empty() { t("livetab.sort_tip") } else { format!("{} · {}", c.tip, t("livetab.sort_tip")) };
            o += &format!(" aria-sort=\"{aria}\"><button type=\"button\" class=\"lt-th{}\" data-sort=\"{}\" title=\"{}\">{}{mark}</button></th>", if on.is_some() { " on" } else { "" }, c.id, esc(tip), esc(&c.label));
        }
        o + "</tr>"
    }
    fn row(&self, s: &State, i: usize, r: &Rc<Value>) -> String {
        let spec = &self.0.spec;
        let open = s.open.as_ref().is_some_and(|o| o.0 == (spec.key)(r));
        let gone = open && s.gone;
        let own = (spec.cls)(r);
        let cls = [own.as_str(), if open { "lt-open" } else { "" }, if gone { "lt-gone" } else { "" }, if spec.det.is_some() { "lt-can" } else { "" }].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" ");
        let mut o = format!("<tr data-i=\"{i}\"");
        if !cls.is_empty() {
            o += &format!(" class=\"{cls}\"");
        }
        o += ">";
        for (j, c) in spec.cols.iter().enumerate() {
            let k = [c.cls, if c.num { "num" } else { "" }, if c.opt { "lt-o" } else { "" }].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" ");
            let full = c.title.as_ref().map(|f| f(r)).unwrap_or_default();
            let picks = c.f.as_ref().is_some_and(|f| f(r).is_some());
            let mut h = (c.html)(r);
            if picks {
                let tip = if full.is_empty() { t("livetab.filter_tip") } else { format!("{full} · {}", t("livetab.filter_tip")) };
                h = format!("<button type=\"button\" class=\"lt-f\" data-f=\"{j}\" title=\"{}\">{h}</button>", esc(tip));
            }
            if let Some(f) = &c.after {
                h += &f(r)
            }
            if j == 0 && spec.det.is_some() {
                h = format!(
                    "<button type=\"button\" class=\"lt-exp\" data-act=\"open\" aria-expanded=\"{open}\" aria-label=\"{}\">{}</button>{h}",
                    esc(tf("livetab.open_row", &[("v", &(spec.name)(r))])),
                    if open { "▾" } else { "▸" }
                );
                if gone {
                    h += &format!(" <span class=\"tag\" title=\"{}\">{}</span>", te("livetab.gone_tip"), te("livetab.gone"));
                }
            }
            o += "<td";
            if !k.is_empty() {
                o += &format!(" class=\"{k}\"");
            }
            if !full.is_empty() && !picks {
                o += &format!(" title=\"{}\"", esc(&full));
            }
            o += &format!(">{h}</td>");
        }
        o + "</tr>"
    }
    /// The same element for as long as a row is open; its content is up to `det`.
    fn detail(&self, r: &Rc<Value>) -> HtmlElement {
        let had = self.0.s.borrow().det.clone();
        let d = had.unwrap_or_else(|| {
            let d = create("tr", "lt-det");
            d.html(&format!("<td colspan=\"{}\"><div class=\"lt-detin\"></div></td>", self.0.spec.cols.len()));
            self.0.s.borrow_mut().det = Some(d.clone());
            d
        });
        if let Some(f) = &self.0.spec.det {
            f(r, &d.must(".lt-detin"))
        }
        d
    }
    fn toggle(&self, r: &Rc<Value>) {
        let k = (self.0.spec.key)(r);
        {
            let mut s = self.0.s.borrow_mut();
            let shut = s.open.as_ref().is_some_and(|o| o.0 == k);
            s.open = (!shut).then(|| (k, r.clone()));
            s.det = None;
        }
        self.paint()
    }

    fn click(&self, e: &Event) {
        let spec = &self.0.spec;
        if let Some(b) = e.hit("[data-sort]") {
            if let Some(c) = spec.cols.iter().find(|c| c.id == b.data("sort")) {
                self.set_sort(next_sort(self.sort(), c.id, c.num))
            }
            return;
        }
        let Some(tr) = e.hit("tr[data-i]") else { return };
        let Some(r) = tr.data("i").parse::<usize>().ok().and_then(|i| self.0.s.borrow().view.get(i).cloned()) else { return };
        if let Some(b) = e.hit("[data-f]") {
            let f = b.data("f").parse::<usize>().ok().and_then(|j| spec.cols.get(j)).and_then(|c| c.f.clone());
            let l = f.and_then(|f| f(&r)).unwrap_or_default();
            // Shift leaves it out; of several fields only the last one is turned around (this page of that site)
            for (i, (k, v)) in l.iter().enumerate() {
                controls::add_filter(fmt_term(k, v, e.mouse().shift_key() && i == l.len() - 1))
            }
        } else if let Some(b) = e.hit("[data-act]") {
            match (b.data("act").as_str(), &spec.act) {
                ("open", _) => self.toggle(&r),
                (a, Some(f)) => f(a, &r),
                _ => {}
            }
        } else if spec.det.is_some() && e.hit("button,a").is_none() && window().get_selection().ok().flatten().is_none_or(|s| s.is_collapsed()) {
            self.toggle(&r)
        }
    }

    // ---------- the focus of the keyboard stays where it was ----------
    fn focus_at(&self, a: &Element) -> Option<Focus> {
        let s = a.data("sort");
        if !s.is_empty() {
            return Some(Focus::Sort(s));
        }
        let Some(tr) = a.up("tr[data-i]") else { return Some(Focus::El(a.clone())) };
        let r = tr.data("i").parse::<usize>().ok().and_then(|i| self.0.s.borrow().view.get(i).cloned())?;
        Some(Focus::Row((self.0.spec.key)(&r), tr.qa("button").iter().position(|b| **b == *a)?))
    }
    fn focus_back(&self, f: Focus) {
        let to = match f {
            Focus::Sort(id) => self.0.table.q(&format!("thead [data-sort=\"{id}\"]")),
            Focus::El(e) => e.is_connected().then(|| e.unchecked_into()),
            Focus::Row(k, n) => {
                let i = self.0.s.borrow().view.iter().position(|r| (self.0.spec.key)(r) == k);
                i.and_then(|i| self.0.table.qa(&format!("tbody tr[data-i=\"{i}\"] button")).into_iter().nth(n))
            }
        };
        if let Some(x) = to.filter(|x| active().is_none_or(|a| a != **x)) {
            focus_still(&x)
        }
    }
}
