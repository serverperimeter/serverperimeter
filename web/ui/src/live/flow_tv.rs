//! Wall view: the main numbers, the chart and the busiest sites, large. The caller makes the full-screen element and closes it.
use super::flow::{fig_sub, len_text, Refs, FIGS};
use super::flow_chart::Chart;
use super::flow_data::{alarm, cov, marks, sampled_at, snap};
use super::flow_heat::{HostWin, SEC};
use super::range::range;
use super::seconds::{last_second, on_seconds, ready, Watch};
use crate::prelude::*;

struct Tv {
    r: Refs,
    chart: Rc<Chart>,
    hosts: HostWin,
    top: Vec<HtmlElement>,
    top_at: Cell<f64>,
    clock: Interval,
    watch: RefCell<Option<Watch>>,
}
thread_local! {
    static T: RefCell<Option<Rc<Tv>>> = const { RefCell::new(None) };
    /// While it is open, the screen below is not drawn.
    static ON: Cell<bool> = const { Cell::new(false) };
}
pub fn is_on() -> bool {
    ON.get()
}
pub fn mount(el: &HtmlElement) {
    let figs = FIGS.map(|(k, _)| format!("<div class=\"{k}\"><span class=\"k\">{}</span><b data-r=\"v_{k}\">—</b><span class=\"s\" data-r=\"s_{k}\">—</span></div>", te(&format!("liveflow.fig.{k}")))).concat();
    el.html(&format!(
        "<div class=\"lf-tv\"><div class=\"lf-tvh\"><b class=\"lf-al\" data-r=\"al\" role=\"status\" aria-live=\"polite\">—</b><span data-r=\"per\"></span><span data-r=\"clock\"></span></div>
    <div class=\"lf-tvf\">{figs}</div>
    <div class=\"lf-tvc\" data-r=\"chart\"></div>
    <div class=\"lf-tvs\"><h4 data-r=\"toph\">{}</h4><ol data-r=\"top\">{}</ol></div></div>",
        te("liveflow.tv.sites"),
        "<li hidden><span></span><b></b></li>".repeat(5)
    ));
    let r = Refs::new(el);
    let tv = Tv { chart: Chart::new(r.el("chart"), true, 18.0), hosts: HostWin::default(), top: r.el("top").qa("li"), top_at: Cell::new(0.0), clock: Interval::default(), watch: RefCell::new(None), r };
    T.with_borrow_mut(|t| *t = Some(Rc::new(tv)))
}
pub fn show() {
    let Some(tv) = T.with_borrow(|t| t.clone()) else { return };
    ON.set(true);
    *tv.watch.borrow_mut() = Some(on_seconds(|| {}));
    tv.hosts.start();
    let me = tv.clone();
    tv.clock.set(1000, move || me.paint());
    tv.paint()
}
pub fn hide() {
    let Some(tv) = T.with_borrow_mut(|t| t.take()) else { return };
    ON.set(false);
    tv.clock.clear();
    if let Some(w) = tv.watch.take() {
        w.off()
    }
    tv.hosts.stop();
    tv.chart.hide()
}
impl Tv {
    fn paint(&self) {
        if document().hidden() {
            return;
        }
        let (r, p) = (&self.r, range());
        let s = snap(&p);
        for (k, _) in FIGS {
            let v = s.as_ref().map(|s| s.o.get(k));
            r.put(&format!("v_{k}"), &if v.is_some_and(|v| v >= 1e6) { compact(v) } else { fmt(v) });
            r.put(&format!("s_{k}"), &fig_sub(k, s.as_ref()))
        }
        let mut per = len_text(&p);
        if s.as_ref().is_some_and(|s| s.partial) {
            per += &format!(" · {}", tf("liveflow.partial", &[("v", &hms(cov()))]))
        }
        r.put("per", &per);
        r.put("clock", &hm(now()));
        let (cls, text) = if !crate::ws::connected() {
            ("", t("liveflow.tv.offline"))
        } else {
            match alarm() {
                None => ("", t("liveflow.tv.wait")),
                Some(None) => ("ok", t("liveflow.tv.calm")),
                Some(Some(m)) => ("bad", format!("{} · {}", t(&format!("liveflow.mark.{}", m.kind)), hms(m.t0))),
            }
        };
        r.el("al").set_class_name(&format!("lf-al {cls}"));
        r.put("al", &text);
        r.tip("al", &t("liveflow.tv.rule"));
        if ready() {
            self.chart.draw(p.from, p.to, &marks(p.from, p.to))
        }
        if now_ms() - self.top_at.get() > 5000.0 {
            self.top_at.set(now_ms());
            self.paint_top()
        }
    }
    fn paint_top(&self) {
        let to = last_second();
        self.hosts.advance(to);
        let mut head = t("liveflow.tv.sites");
        let first = self.hosts.first();
        if sampled_at() > (to - SEC) as f64 {
            head += &format!(" · {}", t("liveflow.tv.sampled"))
        } else if first > to - SEC + 1 {
            head += &format!(" · {}", tf("liveflow.heat.since", &[("v", &hms(first))]))
        }
        self.r.put("toph", &head);
        let l = self.hosts.top(5);
        for (i, li) in self.top.iter().enumerate() {
            li.hide(i >= l.len());
            if let Some((host, n)) = l.get(i) {
                li.must("span").txt(host);
                li.must("b").txt(&fmt(*n))
            }
        }
    }
}
