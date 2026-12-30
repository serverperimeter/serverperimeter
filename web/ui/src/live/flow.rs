//! Top of the live screen: how many requests came, how many reached the sites, how many stayed outside. The numbers come from
//! the counters per second in the browser; drawn once a second at most, and only while on screen.
use super::flow_chart::Chart;
use super::flow_data::{answers, brief, cov, marks, snap, start_watch, Snap};
use super::flow_heat::Heat;
use super::flow_math::{change, verdict, Change};
use super::look::act_name;
use super::range::{clear_fixed, is_fixed, on_range, range, range_qs, Range};
use super::seconds::{last_second, on_seconds, ready, Watch, REASONS};
use super::{active, controls, flow_tv, screen};
use crate::prelude::*;
use std::collections::HashMap;

/// The main numbers and the query of each. It takes the place of the old one: `act` terms exclude each other.
pub const FIGS: [(&str, &str); 4] = [("n", "act:*"), ("pass", "-act:blocked -act:chal"), ("held", "act:chal"), ("out", "act:blocked")];
const STATUS: [(&str, &str, &str, &str); 5] =
    [("s2", "2xx", "st:2xx", ""), ("s3", "3xx", "st:3xx", "s3"), ("s4", "4xx", "st:4xx -st:403", "s4"), ("s403", "403", "st:403", "deny"), ("s5", "5xx", "st:5xx", "e5")];
const SIDE: [i64; 4] = [1, 5, 15, 60];
const SIDE_COLS: [&str; 5] = ["n", "pass", "held", "out", "s5"];
const DASH: &str = "—";

/// Elements with `data-r`, by that name; a text is written only when it changed.
pub struct Refs {
    m: HashMap<String, HtmlElement>,
    was: RefCell<HashMap<String, (String, String)>>,
}
impl Refs {
    pub fn new(el: &HtmlElement) -> Refs {
        Refs { m: el.qa("[data-r]").into_iter().map(|e| (e.data("r"), e)).collect(), was: RefCell::default() }
    }
    pub fn el(&self, k: &str) -> &HtmlElement {
        self.m.get(k).unwrap_or_else(|| panic!("missing part {k}"))
    }
    pub fn put(&self, k: &str, v: &str) {
        let mut w = self.was.borrow_mut();
        let x = w.entry(k.into()).or_default();
        if x.0 != v {
            self.el(k).txt(v);
            x.0 = v.into()
        }
    }
    pub fn tip(&self, k: &str, v: &str) {
        let mut w = self.was.borrow_mut();
        let x = w.entry(k.into()).or_default();
        if x.1 != v {
            self.el(k).set("title", v);
            x.1 = v.into()
        }
    }
}
fn share(a: f64, b: f64) -> String {
    if b > 0.0 { pct(100.0 * a / b) } else { DASH.into() }
}
pub fn per_s(v: &str) -> String {
    tf("liveflow.per_s", &[("v", &v)])
}
pub fn len_text(r: &Range) -> String {
    if r.m > 0 { tf("liveflow.last_min", &[("n", &r.m)]) } else { format!("{} – {}", hms(r.from), hms(r.to)) }
}
/// "12% · 3.4/s" under a main number
pub fn fig_sub(k: &str, s: Option<&Snap>) -> String {
    let Some(s) = s else { return DASH.into() };
    let v = s.o.get(k);
    let rate = per_s(&fmt1(v / s.secs));
    if k == "n" { rate } else { format!("{} · {rate}", share(v, s.o.get("n"))) }
}
fn change_text(c: Option<Change>) -> String {
    match c {
        None => DASH.into(),
        Some(Change::Same) => t("liveflow.chg.same"),
        Some(Change::New) => t("liveflow.chg.new"),
        Some(Change::Up { x, .. }) if x >= 10.0 => tf("liveflow.chg.times", &[("v", &fmt(x))]),
        Some(Change::Up { p, .. }) => format!("▲ {}", pct(p)),
        Some(Change::Down { p, .. }) => format!("▼ {}", pct(p)),
    }
}

fn template() -> String {
    let cell = |k: &str, body: String| format!("<div class=\"lf-c\"><h4 title=\"{}\">{}</h4>{body}</div>", te(&format!("liveflow.{k}.tip")), te(&format!("liveflow.{k}.h")));
    let r = |tag: &str, cls: &str, k: &str| format!("<{tag}{} data-r=\"{k}\">—</{tag}>", if cls.is_empty() { String::new() } else { format!(" class=\"{cls}\"") });
    let figs = FIGS
        .map(|(k, _)| {
            let sw = if k == "n" { String::new() } else { format!("<i class=\"sw lf-{k}\"></i>") };
            format!(
                "<button type=\"button\" class=\"lf-fig {k}\" data-fig=\"{k}\" title=\"{}\">
      <span class=\"k\">{sw}{}</span><b data-r=\"v_{k}\">—</b><span class=\"s\" data-r=\"s_{k}\">—</span><span class=\"s\" data-r=\"c_{k}\">—</span></button>",
                te(&format!("liveflow.fig_tip.{k}")),
                te(&format!("liveflow.fig.{k}"))
            )
        })
        .concat();
    let why = REASONS.map(|k| format!("<button type=\"button\" class=\"lv-chip\" data-why=\"{k}\" hidden>{} <b></b></button>", esc(act_name(k)))).concat();
    let sts = STATUS
        .map(|(k, l, _, c)| format!("<button type=\"button\" class=\"lv-tb\" data-st=\"{k}\" title=\"{}\"><span class=\"stc {c}\">{l}</span> <span data-r=\"{k}\">—</span></button>", esc(tf("liveflow.st.pick", &[("v", &l)]))))
        .concat();
    let th = SIDE_COLS.map(|c| format!("<th scope=\"col\" class=\"num\">{}</th>", if c == "s5" { te("liveflow.s5") } else { te(&format!("liveflow.fig.{c}")) })).concat();
    let rows = SIDE.map(|m| format!("<tr data-m=\"{m}\"><th scope=\"row\">{}</th>{}</tr>", esc(tf("liveflow.last_min", &[("n", &m)])), "<td class=\"num\">—</td>".repeat(SIDE_COLS.len()))).concat();
    let lg = |c: &str, k: &str| format!("<span class=\"lg\"><i class=\"sw {c}\"></i>{}</span>", te(k));
    format!(
        r#"<section class="panel lf" aria-label="{title}">
    <div class="ph wrap">
      <h3>{title}</h3>
      <span class="chip" data-r="chip" hidden><span data-r="chipt"></span><button type="button" data-r="back">{back}</button></span>
      <span class="sub" data-r="note" role="status"></span>
      <span class="sp"></span>
      <span class="sub lf-srv" data-r="srv"></span>
      <button type="button" class="btn" data-r="tv" title="{tv_tip}">{tv}</button>
    </div>
    <p class="lf-base" data-r="base">{loading}</p>
    <div class="lf-top">
    <div class="lf-figs">{figs}</div>
    <div class="lf-g">
    <div class="lf-chart" data-r="chart"></div>
    <div class="legend static lf-lg">{legend}
      <span class="lg">▲ {rise}</span><span class="lg">+ {rule}</span><span class="mut small">{hint}</span></div>
    </div></div>
    <div class="lf-bar" data-r="bar" role="img"><i class="lf-pass"></i><i class="lf-held"></i><i class="lf-out"></i></div>
    <div class="lf-why" role="group" aria-label="{l_why}"><span class="lbl">{l_why}</span>{why}<span class="mut small" data-r="nowhy">—</span></div>
    <div class="lf-row">{cells}</div>
    <details class="lf-d" data-r="side"><summary>{side}</summary><div class="scroll"><table class="tbl compact"><thead><tr><th scope="col">{period}</th>{th}</tr></thead>
      <tbody>{rows}</tbody></table></div><p class="hint">{side_note}</p></details>
    <details class="lf-d" data-r="heat"><summary>{heat}</summary><div data-r="heatb"></div></details>
  </section>"#,
        title = te("liveflow.title"),
        back = te("liveflow.back"),
        tv_tip = te("liveflow.tv.open_tip"),
        tv = te("liveflow.tv.open"),
        loading = te("common.loading"),
        legend = lg("lf-pass", "liveflow.fig.pass") + &lg("lf-held", "liveflow.fig.held") + &lg("lf-out", "liveflow.fig.out") + &lg("ln lf-e5", "liveflow.s5"),
        rise = te("liveflow.mark.rise"),
        rule = te("liveflow.mark.rule"),
        hint = te("liveflow.chart.hint"),
        l_why = te("liveflow.why"),
        cells = [
            cell("ver", r("div", "", "ver1") + &r("div", "", "ver2") + &r("div", "mut", "ver3")),
            cell("st", format!("<div class=\"lf-sts\">{sts}</div>")),
            cell("ips", r("b", "", "ips") + &r("div", "", "ips2") + &r("div", "mut", "ips3")),
            cell("data", r("b", "", "bytes") + &r("div", "mut", "rate")),
            cell("lat", r("div", "", "p50") + &r("div", "", "p95") + &r("div", "mut", "mean")),
            cell("peak", r("b", "", "peak") + &r("div", "mut", "peakt")),
        ]
        .concat(),
        side = te("liveflow.side.h"),
        period = te("liveflow.period"),
        side_note = te("liveflow.side.note"),
        heat = te("liveflow.heat.h"),
    )
}

/// A question asked again and again: `due` runs once a second, a request leaves every `min` ms at most.
struct Asker {
    min: f64,
    at: Cell<f64>,
    key: RefCell<String>,
    busy: Cell<bool>,
    /// Longer pause after a failure.
    wait: Cell<f64>,
}
impl Asker {
    fn new(min: f64) -> Asker {
        Asker { min, at: Cell::new(f64::NEG_INFINITY), key: RefCell::default(), busy: Cell::new(false), wait: Cell::new(0.0) }
    }
    /// `again`: ms until the same question is due once more. True: the caller sends it now.
    fn due(&self, url: &str, again: f64) -> bool {
        let age = now_ms() - self.at.get();
        if self.busy.get() || age < self.min.max(self.wait.get()) || (*self.key.borrow() == url && self.wait.get() == 0.0 && age < again) {
            return false;
        }
        self.busy.set(true);
        self.at.set(now_ms());
        true
    }
    async fn ask(&self, url: String) -> Option<Value> {
        let r = api(&url).await.ok();
        self.wait.set(if r.is_some() { 0.0 } else { 3.0 * self.min });
        *self.key.borrow_mut() = url;
        self.busy.set(false);
        r
    }
}

struct Flow {
    el: HtmlElement,
    r: Refs,
    chart: Rc<Chart>,
    heat: Rc<Heat>,
    bar: Vec<HtmlElement>,
    why: Vec<HtmlElement>,
    side: Vec<Vec<HtmlElement>>,
    side_was: RefCell<HashMap<(usize, usize), (String, bool, bool)>>,
    shown: Cell<bool>,
    clock: Interval,
    watch: RefCell<Option<Watch>>,
    ask: [Asker; 3],
    /// Answer about the period and the question it belongs to.
    win: RefCell<(String, Option<Rc<Value>>)>,
}
thread_local!(static F: RefCell<Option<Rc<Flow>>> = const { RefCell::new(None) });
fn flow() -> Option<Rc<Flow>> {
    F.with_borrow(|f| f.clone())
}
fn win_url() -> String {
    format!("/api/live/window?{}", range_qs())
}

pub fn mount(el: &HtmlElement) {
    start_watch();
    el.html(&template());
    let r = Refs::new(el);
    let f = Rc::new(Flow {
        el: el.clone(),
        chart: Chart::new(r.el("chart"), false, 12.0),
        heat: Heat::new(r.el("heatb")),
        bar: r.el("bar").qa("i"),
        why: el.qa("[data-why]"),
        side: r.el("side").qa("tbody tr").iter().map(|tr| tr.qa("td")).collect(),
        side_was: RefCell::default(),
        r,
        shown: Cell::new(false),
        clock: Interval::default(),
        watch: RefCell::new(None),
        ask: [Asker::new(5000.0), Asker::new(60_000.0), Asker::new(10_000.0)],
        win: RefCell::default(),
    });
    F.with_borrow_mut(|x| *x = Some(f.clone()));
    for (k, p) in [("side", "lf-side"), ("heat", "lf-heat")] {
        let d = f.r.el(k).clone();
        if pref(p) == Value::Bool(true) {
            d.set("open", "")
        }
        let (me, d2) = (f.clone(), d.clone());
        d.on("toggle", move |_| {
            set_pref(p, d2.has_attribute("open"));
            me.heat_run();
            if d2.has_attribute("open") {
                me.paint()
            }
        })
    }
    let me = f.clone();
    el.on("click", move |e| {
        let Some(b) = e.hit("button") else { return };
        let is = |k: &str| b.data("r") == k;
        if let Some(x) = FIGS.iter().find(|x| x.0 == b.data("fig")) {
            controls::run_query(x.1)
        } else if b.has_data("why") {
            controls::run_query(&format!("act:{}", b.data("why")))
        } else if let Some(x) = STATUS.iter().find(|x| x.0 == b.data("st")) {
            controls::run_query(x.2)
        } else if is("back") {
            clear_fixed();
            me.r.el("tv").focus_()
        } else if is("tv") {
            screen::set_tv(true)
        }
    });
    let me = f;
    on_range(move || {
        if me.shown.get() {
            me.chart.hide();
            me.tick()
        }
    })
}
pub fn show() {
    let Some(f) = flow().filter(|f| !f.shown.replace(true)) else { return };
    let (me, first) = (f.clone(), Cell::new(true));
    // the first drawing comes with the counters, the later ones with the clock
    let w = on_seconds(move || {
        if first.get() && ready() {
            first.set(false);
            me.paint()
        }
    });
    *f.watch.borrow_mut() = Some(w);
    f.heat_run();
    let me = f.clone();
    f.clock.set(1000, move || me.tick());
    f.tick()
}
pub fn hide() {
    let Some(f) = flow().filter(|f| f.shown.replace(false)) else { return };
    f.clock.clear();
    if let Some(w) = f.watch.take() {
        w.off()
    }
    f.heat_run();
    f.chart.hide()
}

impl Flow {
    fn is_open(&self, k: &str) -> bool {
        self.r.el(k).has_attribute("open")
    }
    fn heat_run(&self) {
        if self.shown.get() && self.is_open("heat") { self.heat.start() } else { self.heat.stop() }
    }
    /// Nothing is drawn or asked behind the wall view, in a hidden document or in a hidden tab.
    fn seen(&self) -> bool {
        self.shown.get() && !flow_tv::is_on() && !document().hidden() && self.el.offset_parent().is_some()
    }
    fn tick(self: &Rc<Self>) {
        if !self.seen() {
            return;
        }
        let url = win_url();
        if self.ask[0].due(&url, if is_fixed() { f64::INFINITY } else { 5000.0 }) {
            let me = self.clone();
            spawn(async move {
                let d = me.ask[0].ask(url.clone()).await;
                *me.win.borrow_mut() = (url, d.map(Rc::new))
            })
        }
        if self.ask[1].due("/api/live/base", 60_000.0) {
            let me = self.clone();
            spawn(async move {
                let d = me.ask[1].ask("/api/live/base".into()).await;
                me.paint_base(&d.unwrap_or_default())
            })
        }
        if self.ask[2].due("/api/server", 10_000.0) {
            let me = self.clone();
            spawn(async move {
                let d = me.ask[2].ask("/api/server".into()).await;
                me.paint_server(&d.unwrap_or_default())
            })
        }
        self.paint()
    }
    fn paint(&self) {
        if !self.seen() {
            return;
        }
        let r = range();
        let s = snap(&r);
        self.r.el("chip").hide(r.m > 0);
        if r.m == 0 {
            self.r.put("chipt", &len_text(&r))
        }
        self.paint_figures(s.as_ref());
        self.paint_details(&r, s.as_ref());
        if ready() {
            self.chart.draw(r.from, r.to, &marks(r.from, r.to))
        }
        if self.is_open("side") {
            self.paint_side()
        }
        if self.is_open("heat") {
            self.heat.paint()
        }
    }

    fn paint_base(&self, b: &Value) {
        let bx = self.r.el("base");
        let now = b.g("now");
        if !now.on() {
            return bx.txt(&t("liveflow.base.unknown"));
        }
        let v = verdict(b);
        let against = |k: &str| {
            let x = b.g(k);
            if !x.on() {
                return t(&format!("liveflow.base.no_{k}"));
            }
            let how = match change(now.g("n").f(), x.g("n").f()) {
                Change::Same => t("liveflow.base.same"),
                Change::New => t("liveflow.base.zero"),
                Change::Up { x, .. } if x >= 10.0 => tf("liveflow.base.times", &[("v", &fmt(x))]),
                Change::Up { p, .. } => tf("liveflow.base.more", &[("p", &pct(p))]),
                Change::Down { p, .. } => tf("liveflow.base.less", &[("p", &pct(p))]),
            };
            tf(&format!("liveflow.base.{k}"), &[("how", &how)])
        };
        let of = |k: &str| if b.g(k).on() { fmt(b.g(k).g("s5")) } else { DASH.into() };
        let e5 = if now.g("s5").on() { format!(" {}", tf("liveflow.base.s5", &[("v", &fmt(now.g("s5"))), ("d", &of("day")), ("w", &of("week"))])) } else { String::new() };
        bx.set_data("v", v);
        bx.html(&format!(
            "<b>{}</b> {} {}, {}.{}",
            te(&format!("liveflow.base.v_{v}")),
            esc(tf("liveflow.base.now", &[("v", &fmt(now.g("n")))])),
            esc(against("day")),
            esc(against("week")),
            esc(e5)
        ));
        bx.set("title", &t("liveflow.base.tip"))
    }
    fn paint_server(&self, d: &Value) {
        let (m, hp) = (d.g("mem"), d.g("haproxy"));
        let (cpu, mem) = (d.g("cpu_pct").n(), m.g("total").n().filter(|x| *x > 0.0).map(|x| 100.0 * m.g("used").f() / x));
        let bad = |v: Option<f64>| v.is_some_and(|v| v >= 90.0);
        let part = |k: &str, v: Option<f64>| format!("{} {}{}", t(k), pct(v), if bad(v) { format!(" {}", t("liveflow.srv.high")) } else { String::new() });
        let mut conn = if hp.on() { fmt(hp.g("cur_conns")) } else { DASH.into() };
        if hp.g("maxconn").on() {
            conn += &format!(" / {}", fmt(hp.g("maxconn")))
        }
        self.r.put("srv", &[part("liveflow.srv.cpu", cpu), part("liveflow.srv.mem", mem), format!("{} {conn}", t("liveflow.srv.conn"))].join(" · "));
        self.r.tip("srv", &t(if d.on() { "liveflow.srv.tip" } else { "liveflow.srv.unknown" }));
        self.r.el("srv").cls("c-deny", bad(cpu) || bad(mem))
    }
    fn paint_figures(&self, s: Option<&Snap>) {
        let r = &self.r;
        r.put(
            "note",
            &match s {
                _ if !ready() => t("common.loading"),
                None => t("liveflow.gone"),
                Some(s) if s.partial => tf("liveflow.partial", &[("v", &hms(cov()))]),
                _ => String::new(),
            },
        );
        let get = |k: &str| s.map(|s| s.o.get(k));
        for (k, _) in FIGS {
            r.put(&format!("v_{k}"), &fmt(get(k)));
            r.put(&format!("s_{k}"), &fig_sub(k, s));
            let prev = s.and_then(|s| s.prev).map(|p| p.get(k));
            r.put(&format!("c_{k}"), &change_text(get(k).zip(prev).map(|(n, p)| change(n, p))));
            r.tip(&format!("c_{k}"), &prev.map_or_else(|| t("liveflow.chg.none"), |p| tf("liveflow.chg.tip", &[("v", &fmt(p))])))
        }
        let n = get("n").unwrap_or(0.0);
        let mut label = vec![];
        for (k, x) in ["pass", "held", "out"].iter().zip(&self.bar) {
            let v = get(k).unwrap_or(0.0);
            x.css("width", &if n > 0.0 { format!("{}%", 100.0 * v / n) } else { "0".into() });
            label.push(format!("{} {}", t(&format!("liveflow.fig.{k}")), if s.is_some() { share(v, n) } else { DASH.into() }))
        }
        let label = label.join(", ");
        r.tip("bar", &label);
        r.el("bar").set("aria-label", &label);
        let at = active();
        for b in &self.why {
            let n = get(&b.data("why")).unwrap_or(0.0);
            b.hide(n == 0.0 && at.as_ref().is_none_or(|a| *a != **b));
            let (x, v) = (b.must("b"), fmt(n));
            if x.get_txt() != v {
                x.txt(&v)
            }
        }
        r.put("nowhy", &if s.is_some() { t("liveflow.no_block") } else { DASH.into() });
        r.el("nowhy").hide(get("out").is_some_and(|x| x > 0.0))
    }
    fn paint_details(&self, p: &Range, s: Option<&Snap>) {
        let r = &self.r;
        let get = |k: &str| s.map(|s| s.o.get(k));
        let line = |k: &str, v: Option<f64>| v.map_or_else(|| DASH.into(), |v| tf(k, &[("v", &fmt(v))]));
        r.put("ver1", &line("liveflow.ver.shown", get("held")));
        r.put("ver2", &line("liveflow.ver.passed", get("ok")));
        let (text, tip) = match answers(p) {
            Err(k) => (t("liveflow.ver.unknown"), t(&format!("liveflow.ver.why_{k}"))),
            Ok(a) => (
                if a.n > 0 { tf("liveflow.ver.people", &[("v", &fmt(a.n)), ("ok", &fmt(a.ok)), ("none", &fmt(a.none))]) } else { t("liveflow.ver.nobody") },
                if a.wait > 0 { tf("liveflow.ver.wait", &[("v", &fmt(a.wait))]) } else { t("liveflow.ver.people_tip") },
            ),
        };
        r.put("ver3", &text);
        r.tip("ver3", &tip);
        for (k, ..) in STATUS {
            r.put(k, &s.map_or_else(|| DASH.into(), |s| {
                let v = s.o.get(k);
                if v > 0.0 { format!("{} ({})", fmt(v), share(v, s.o.get("n"))) } else { fmt(v) }
            }))
        }
        // estimates of the server for this period
        let w = {
            let w = self.win.borrow();
            w.1.clone().filter(|_| w.0 == win_url())
        };
        let about = |k: &str, f: fn(f64) -> String| w.as_ref().and_then(|w| w.g(k).n()).map_or_else(|| DASH.into(), |v| tf("liveflow.about", &[("v", &f(v))]));
        let no = if w.is_some() { String::new() } else { t("liveflow.no_answer") };
        r.put("ips", &about("ips", fmt));
        r.put("ips2", &tf("liveflow.ips.blocked", &[("v", &about("ips_blocked", fmt))]));
        r.put("ips3", &tf("liveflow.ips.fresh", &[("v", &fmt(get("fresh")))]));
        r.tip("ips3", &t("liveflow.ips.fresh_tip"));
        r.put("p50", &tf("liveflow.lat.p50", &[("v", &about("p50", msf))]));
        r.put("p95", &tf("liveflow.lat.p95", &[("v", &about("p95", msf))]));
        for k in ["ips", "ips2", "p50", "p95"] {
            r.tip(k, &no)
        }
        r.put("bytes", &bytesf(get("bytes")));
        r.put("rate", &s.map_or_else(|| DASH.into(), |s| per_s(&bytesf(s.o.get("bytes") / s.secs))));
        // times are measured only for requests that reached the site
        let mean = s.filter(|s| s.o.get("pass") > 0.0).map(|s| s.o.get("ms") / s.o.get("pass"));
        r.put("mean", &tf("liveflow.lat.mean", &[("v", &msf(mean))]));
        let peak = s.map(|s| s.o.peak).filter(|p| p.0 > 0.0);
        r.put("peak", &peak.map_or_else(|| DASH.into(), |p| tf("liveflow.peak.v", &[("v", &fmt(p.0))])));
        r.put("peakt", &peak.map_or_else(|| DASH.into(), |p| hms(p.1)))
    }
    /// The last minutes side by side, all per second. A cell with at least twice the rate of the longest full period gets ▲.
    fn paint_side(&self) {
        let (to, c) = (last_second(), if ready() { cov() } else { i64::MAX });
        let rates = SIDE.map(|m| {
            let from = to - m * 60 + 1;
            (c <= from).then(|| {
                let o = brief(from, to);
                SIDE_COLS.map(|k| o.get(k) / (m * 60) as f64)
            })
        });
        let base = rates.iter().rposition(|x| x.is_some());
        let mut was = self.side_was.borrow_mut();
        for (i, (v, cells)) in rates.iter().zip(&self.side).enumerate() {
            for (j, td) in cells.iter().enumerate() {
                let up = match (v, base.and_then(|b| rates[b])) {
                    (Some(v), Some(b)) => base != Some(i) && v[j] >= 2.0 * b[j] && v[j] * (SIDE[i] * 60) as f64 >= 20.0,
                    _ => false,
                };
                let now = (v.map_or_else(|| DASH.into(), |v| format!("{}{}", if up { "▲ " } else { "" }, fmt1(v[j]))), up, v.is_none());
                if was.get(&(i, j)) != Some(&now) {
                    td.txt(&now.0);
                    td.set("title", &if up { t("liveflow.side.up") } else if v.is_none() { t("liveflow.side.short") } else { String::new() });
                    td.cls("lf-up", up);
                    was.insert((i, j), now);
                }
            }
        }
    }
}
