//! Tab "genel": summary cards, live time series (its brush filters the tables), countries / hosts / networks, top addresses.
use super::color;
use super::common::start;
use super::genel_range::{aggregate, protected_nets};
use super::genel_view::*;
use super::timeseries::{Point, Timeseries, SERIES};
use crate::prelude::*;
use crate::ws;
use std::collections::BTreeMap;

pub(super) const PAGE: usize = 300;
#[derive(Default)]
struct State {
    el: Option<HtmlElement>,
    ts: Option<Timeseries>,
    unsub: Option<ws::Off>,
    pts: Rc<Vec<Point>>,
    step: f64,
    /// Steps that began after the last answer, counted from live events.
    live: BTreeMap<i64, Point>,
    view: View,
    range_seq: u64,
}
/// What the lists show.
#[derive(Clone)]
pub(super) struct View {
    pub limit: usize,
    /// ip, n or blocked; descending?
    pub sort: (String, bool),
    pub q: String,
    pub host: Option<String>,
    pub asn: Option<String>,
    pub range: Option<(f64, f64)>,
    pub range_data: Option<Rc<Value>>,
}
impl Default for View {
    fn default() -> Self {
        View { limit: PAGE, sort: ("n".into(), true), q: String::new(), host: None, asn: None, range: None, range_data: None }
    }
}
impl View {
    /// Statistics of the range, else of the window.
    pub fn source(&self) -> Option<Rc<Value>> {
        self.range.and(self.range_data.clone()).or_else(stats)
    }
}
thread_local! {
    static S: RefCell<State> = RefCell::default();
    static DRAW: Throttle = Throttle::new(1000, draw_ts);
}
fn get<T>(f: impl FnOnce(&mut State) -> T) -> T {
    S.with_borrow_mut(f)
}
pub(super) fn view() -> View {
    get(|s| s.view.clone())
}
pub(super) fn root_el() -> HtmlElement {
    get(|s| s.el.clone()).expect("tab")
}
fn at(id: &str) -> HtmlElement {
    root_el().must(&format!("#g-{id}"))
}
fn ts() -> Timeseries {
    get(|s| s.ts.clone()).expect("chart")
}
fn first_page() {
    get(|s| s.view.limit = PAGE);
}
fn render_all() {
    if !root_el().hidden() {
        render_cards();
        render_lists();
        render_ips();
    }
}
/// Chooses a value, or gives it up when it was chosen already.
fn flip(cur: &mut Option<String>, v: String) {
    *cur = if cur.as_ref() == Some(&v) { None } else { Some(v) };
}
fn set_cc(cc: Option<String>) {
    let v = cc.clone().map_or(Value::Null, Value::from);
    set_state(|s| s.cc = cc);
    emit("cc", &v);
}

pub struct Genel;
impl Tab for Genel {
    fn interval(&self) -> i32 {
        10_000
    }
    fn init(&self, el: &HtmlElement) {
        get(|s| s.el = Some(el.clone()));
        el.html(&markup());
        let chart = Timeseries::new(&at("ts"), 190.0, set_range);
        get(|s| s.ts = Some(chart));
        render_legend();
        at("legend").on("click", |e| {
            if let Some(b) = e.hit("[data-k]") {
                ts().toggle(&b.data("k"));
                render_legend()
            }
        });
        at("range").on("click", |e| {
            if e.hit("[data-clear]").is_some() {
                ts().clear_brush();
                set_range(None)
            }
        });
        let search = debounce(120, || {
            let q = at("q").val().trim().to_lowercase();
            get(|s| (s.view.q, s.view.limit) = (q, PAGE));
            render_ips()
        });
        at("q").on("input", move |_| search());
        at("dur").on("change", |_| set_defaults(Some(&at("dur").val()), None));
        at("cf").on("change", |_| set_defaults(None, Some(at("cf").checked())));
        at("more").must("button").on("click", |_| {
            get(|s| s.view.limit += PAGE);
            render_ips()
        });
        at("ips").must("thead").on("click", |e| {
            if let Some(th) = e.hit("[data-sort]") {
                let k = th.data("sort");
                get(|s| {
                    let sort = &mut s.view.sort;
                    *sort = if sort.0 == k { (k, !sort.1) } else { let down = k != "ip"; (k, down) };
                });
                render_ips()
            }
        });
        at("chips").on("click", |e| {
            let Some(c) = e.hit("[data-clear]") else { return };
            match c.data("clear").as_str() {
                "cc" => set_cc(None),
                "host" => get(|s| s.view.host = None),
                "asn" => get(|s| s.view.asn = None),
                _ => {}
            }
            first_page();
            render_all()
        });
        at("hidefull").on("change", |_| {
            set_pref("g-hidefull", at("hidefull").checked());
            render_lists()
        });
        el.on("click", |e| {
            if let Some(b) = e.hit("[data-cc]").filter(|_| e.hit("[data-do]").is_none()) {
                let mut cc = state().cc;
                flip(&mut cc, b.data("cc"));
                set_cc(cc);
            } else if let Some(b) = e.hit("[data-hostf]") {
                get(|s| flip(&mut s.view.host, b.data("hostf")));
            } else if let Some(b) = e.hit("[data-asnf]").filter(|_| e.hit("[data-do], [data-asn]").is_none()) {
                get(|s| flip(&mut s.view.asn, b.data("asnf")));
            } else {
                return;
            }
            first_page();
            render_all()
        });
        on("defaults", |_| {
            let s = state();
            at("dur").set_val(&s.dur);
            at("cf").set_checked(s.cf)
        });
        for ev in ["stats", "bans", "banned", "cc"] {
            on(ev, |_| render_all());
        }
    }
    fn show(&self) {
        let off = ws::on_event(live_event);
        if let Some(old) = get(|s| s.unsub.replace(off)) {
            old.off()
        }
    }
    fn hide(&self) {
        if let Some(off) = get(|s| s.unsub.take()) {
            off.off()
        }
        DRAW.with(Throttle::cancel);
    }
    fn on_window(&self) {
        ts().clear_brush();
        get(|s| {
            (s.view.range, s.view.range_data, s.view.limit) = (None, None, PAGE);
            s.range_seq += 1;
        });
        at("range").hide(true)
    }
    fn refresh(&self, force: bool) -> Option<Job> {
        Some(Box::pin(async move {
            let (series, rules) = (start(load_ts()), start(load_bans()));
            let st = load_stats(force).await;
            if let Ok(Err(e)) = series.await {
                at("tsinfo").txt(&tf("dash.genel.ts_failed", &[("e", &e.message)]));
            }
            let _ = rules.await;
            if let (Err(e), None) = (&st, stats()) {
                at("ips").must("tbody").html(&format!("<tr><td colspan=\"10\" class=\"empty err\">{}</td></tr>", tf("dash.msg.load_failed", &[("e", &esc(&e.message))])));
            }
            // without any statistics the error stays; the tables have nothing to show
            if stats().is_some() || view().source().is_some() {
                render_all();
            }
            st.map(|_| ())
        }))
    }
    fn params(&self, p: &Value) {
        if p.g("q").is_null() {
            return;
        }
        let q = p.g("q").text();
        at("q").set_val(&q);
        get(|s| (s.view.q, s.view.limit) = (q.trim().to_lowercase(), PAGE));
        render_ips()
    }
    fn resize(&self) {
        ts().resize()
    }
}

// ---------- time series ----------
async fn load_ts() -> Res<()> {
    let m = state().m;
    let step = if m <= 5 { 5.0 } else { 10.0 };
    let d = api(&format!("/api/timeseries?m={m}&step={step}")).await?;
    if m != state().m {
        return Ok(());
    }
    let step = Some(d.g("step").f()).filter(|s| *s > 0.0).unwrap_or(step);
    let mut pts: Vec<Point> = d.g("points").arr().iter().filter_map(Point::read).collect();
    pts.sort_by(|a, b| a.t.total_cmp(&b.t));
    get(|s| {
        (s.step, s.pts) = (step, Rc::new(pts));
        s.live.clear()
    });
    at("tsinfo").txt(&tf("dash.genel.step", &[("v", &step)]));
    draw_ts();
    Ok(())
}
/// Read and live steps together, cut to the window.
pub(super) fn points() -> Rc<Vec<Point>> {
    let m = state().m as f64;
    get(|s| {
        let Some(last) = s.live.values().next_back() else { return s.pts.clone() };
        let cut = last.t - m * 60.0 + s.step;
        Rc::new(s.pts.iter().chain(s.live.values()).filter(|p| p.t >= cut).copied().collect())
    })
}
fn draw_ts() {
    ts().update(points().to_vec(), get(|s| s.step));
    render_cards()
}
fn live_event(ev: &Rc<Value>, live: bool) {
    if !live {
        return;
    }
    let counted = get(|s| {
        let Some(end) = s.pts.last().map(|p| p.t) else { return false };
        let t = (ev.g("ts").f() / s.step).floor() * s.step;
        if t <= end {
            return false; // inside the range that was read: it would count twice
        }
        let p = s.live.entry(t as i64).or_insert(Point { t, ..Point::default() });
        p.total += 1.0;
        for i in slots(ev).into_iter().flatten() {
            p.v[i] += 1.0;
        }
        true
    });
    if counted {
        DRAW.with(Throttle::call)
    }
}
/// Series an event counts in: its status and what was done.
fn slots(ev: &Value) -> [Option<usize>; 2] {
    let st = match ev.g("st").i() {
        403 => Some(3),
        500.. => Some(4),
        400.. => Some(2),
        300.. => Some(1),
        200.. => Some(0),
        _ => None,
    };
    let act = match ev.g("act").s() {
        "chal" => Some(5),
        "rl" => Some(6),
        "ban" | "fp" | "asn" | "cc" | "url" => Some(7),
        _ => None,
    };
    [st, act]
}
fn render_legend() {
    let ts = ts();
    let s: String = SERIES
        .iter()
        .map(|s| {
            format!(
                "<button type=\"button\" class=\"lg{}\" data-k=\"{}\" title=\"{}\"><i class=\"sw{}\" style=\"background:{}\"></i>{}</button>",
                if ts.is_hidden(s.k) { " off" } else { "" },
                s.k,
                te("dash.genel.toggle_tip"),
                if s.is_line() { " ln" } else { "" },
                color(s.c),
                s.label()
            )
        })
        .collect();
    at("legend").html(&s)
}

// ---------- brush: read the events of the range ----------
fn set_range(r: Option<(f64, f64)>) {
    let my = get(|s| {
        (s.view.range, s.view.range_data, s.view.limit) = (r, None, PAGE);
        s.range_seq += 1;
        s.range_seq
    });
    let chip = at("range");
    chip.hide(r.is_none());
    let Some((a, b)) = r else { return render_all() };
    let show = move |note: &str| {
        chip.html(&format!("{} – {} {note}<button type=\"button\" data-clear aria-label=\"{}\">✕</button>", hms(a), hms(b), te("dash.genel.range_clear")));
    };
    show(&format!("<span class=\"mut\">{}</span>", t("dash.genel.range_loading")));
    spawn(async move {
        let r = api(&format!("/api/history{}", qs(&[("from", &a.to_string()), ("to", &b.to_string()), ("limit", "5000")]))).await;
        if get(|s| s.range_seq) != my {
            return;
        }
        match r {
            Ok(d) => {
                let known = stats().unwrap_or_default();
                let data = aggregate(d.g("events").arr(), &known, &protected_nets(&server_ip()));
                let n = data.g("total").i();
                let more = if d.g("truncated").on() { format!(" {}", tf("dash.genel.range_newest", &[("v", &fmt(5000))])) } else { String::new() };
                get(|s| s.view.range_data = Some(Rc::new(data)));
                show(&format!("<span class=\"mut\">{}{more}</span>", tf("dash.genel.range_events", &[("n", &n), ("v", &fmt(n))])))
            }
            Err(e) => show(&format!("<span class=\"c-deny\">{}</span>", tf("dash.genel.range_failed", &[("e", &esc(e.message))]))),
        }
        render_all()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn events_count_once_per_kind() {
        let f = |st: i64, act: &str| slots(&json!({ "st": st, "act": act }));
        assert_eq!(f(200, "-"), [Some(0), None]);
        assert_eq!(f(403, "ban"), [Some(3), Some(7)]);
        assert_eq!(f(429, "rl"), [Some(2), Some(6)]);
        assert_eq!(f(503, "chal"), [Some(4), Some(5)]);
        assert_eq!(f(0, "trap"), [None, None]);
    }
}
