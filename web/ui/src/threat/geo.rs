//! Geography: map with live arcs, details of a country (filter, rule per site), globe, flow of the last 60 s.
use super::geo_view as view;
use super::*;
use crate::gl::Globe;
use crate::viz::{flow_kind, WorldMap};
use std::collections::{HashMap, VecDeque};

scope!();

#[derive(Default)]
struct S {
    map: Option<WorldMap>,
    globe: Option<Rc<Globe>>,
    geo: Rc<Value>,
    sub: Option<crate::ws::Off>,
    /// (time, country, kind) of the last minute
    flow: VecDeque<(f64, String, &'static str)>,
    /// Site the rule buttons apply to; "" = all.
    host: String,
    hide_map: bool,
    hide_globe: bool,
}
thread_local! {
    static ST: RefCell<S> = RefCell::default();
    static TICK: Interval = Interval::default();
}
// rules that turned a request away: it was blocked already
const BLOCKED: [&str; 14] = ["ban", "abuse", "feed", "trap", "lock", "rdns", "ua", "bot", "fp", "asn", "cc", "url", "rl", "gfake"];

fn world() -> Option<WorldMap> {
    ST.with_borrow(|s| s.map.clone())
}
fn globe() -> Option<Rc<Globe>> {
    ST.with_borrow(|s| s.globe.clone())
}
fn select(cc: Option<&str>) {
    set_state(|s| s.cc = cc.map(String::from));
    emit("cc", &json!(cc))
}
fn toggle(cc: &str) {
    select(if state().cc.as_deref() == Some(cc) { None } else { Some(cc) })
}

/// Country → action of the rules for all sites; a ban outweighs a challenge.
fn cc_rules() -> Value {
    let mut o = json!({});
    for b in bans().iter().flat_map(|b| b.arr()) {
        if b.g("kind").s() == "cc" && !b.g("host").on() && (b.g("action").s() == "deny" || !o.has(b.g("value").s())) {
            o[b.g("value").s()] = b.g("action").clone();
        }
    }
    o
}
fn apply_rules() {
    let r = cc_rules();
    if let Some(m) = world() {
        m.set_rules(&r)
    }
    if let Some(g) = globe() {
        g.set_rules(&r)
    }
}
fn rules_changed(_: &Value) {
    spawn(async {
        let _ = load_bans().await;
        apply_rules();
        if shown() {
            render_side()
        }
    })
}

fn unban(id: Value, label: String) {
    spawn(async move {
        if !confirm_box(&t("dash.geo.ask_unban"), &format!("<code>{}</code>", esc(&label)), &t("dash.geo.unban"), true).await {
            return;
        }
        match post_ok("/api/unban", &json!({ "id": id }), "core.unban.failed").await {
            Ok(_) => {
                toast(&tf("core.unban.done", &[("v", &label)]));
                emit("unbanned", &json!({}))
            }
            Err(e) => toast_err(&e.message),
        }
    })
}

fn render_side() {
    let (geo, host) = ST.with_borrow(|s| (s.geo.clone(), s.host.clone()));
    let cc = state().cc;
    if let Some(b) = q("#c-clear") {
        b.hide(cc.is_none())
    }
    match cc {
        None => {
            let (head, list) = view::countries(&geo, &cc_rules(), pref("c-hidefull") != false);
            put("#c-sideh", &head);
            put("#c-side", &list)
        }
        Some(cc) => {
            text("#c-sideh", &cc_name(&cc));
            put("#c-side", &view::country(&geo, &cc, &host))
        }
    }
}

// ---------- live flow ----------
fn on_ev(ev: &Rc<Value>, live: bool) {
    if !live {
        return;
    }
    let blocked = BLOCKED.contains(&ev.g("act").s());
    let (no_map, no_globe) = ST.with_borrow(|s| (s.hide_map && blocked, s.hide_globe && blocked));
    if let Some(m) = world().filter(|_| !no_map) {
        m.flow(ev)
    }
    if let Some(g) = globe().filter(|_| !no_globe) {
        g.arc(ev)
    }
    let kind = flow_kind(ev);
    ST.with_borrow_mut(|s| s.flow.push_back((now_ms(), ev.g("cc").text(), kind)))
}
fn render_flow() {
    let old = now_ms() - 60_000.0;
    let (total, mut all) = ST.with_borrow_mut(|s| {
        while s.flow.front().is_some_and(|x| x.0 < old) {
            s.flow.pop_front();
        }
        let mut by: HashMap<&str, view::Flow> = HashMap::new();
        for (_, cc, k) in &s.flow {
            let v = by.entry(cc).or_default();
            v.n += 1;
            v.deny += (*k == "deny") as usize;
            v.chal += (*k == "chal") as usize;
        }
        (s.flow.len(), by.into_iter().map(|(cc, v)| (cc.to_string(), v)).collect::<Vec<_>>())
    });
    all.sort_by(|a, b| b.1.n.cmp(&a.1.n).then_with(|| a.0.cmp(&b.0)));
    let before = all.len();
    if pref("c-flowhide") != false {
        all.retain(|(_, v)| v.deny + v.chal < v.n)
    }
    let hidden = before - all.len();
    let mut sum = format!("{} · {}", count("core.n.requests", total), tf("dash.geo.flow_rate", &[("v", &fmt_n(total as f64 / 60.0, 1))]));
    if hidden > 0 {
        sum += &format!(" · {}", count("dash.geo.flow_hidden", hidden));
    }
    text("#c-flowsum", &sum);
    put("#c-flow", &view::flow(&all, state().cc.as_deref()))
}

fn side_click(e: Event) {
    if let Some(row) = e.hit("[data-sel]") {
        return select(Some(&row.data("sel")));
    }
    if let Some(a) = e.hit("[data-cact]") {
        let Some(cc) = state().cc else { return };
        let share = view::share(&ST.with_borrow(|s| s.geo.clone()), &cc);
        return ask(Rule {
            action: a.data("cact"),
            host: q("#c-host").map(|h| h.val()).unwrap_or_default(),
            hosts: Some(view::hosts()),
            warn: if share >= 10.0 { tf("dash.geo.share_warn", &[("v", &pct(share))]) } else { String::new() },
            ..Rule::of("cc", &cc)
        });
    }
    if let Some(u) = e.hit("[data-cunban]") {
        return unban(json!(u.data("cunban").parse::<i64>().unwrap_or(0)), u.data("label"));
    }
    if e.hit("#c-togenel").is_some() {
        go("genel", Value::Null)
    }
}

pub struct Geo;
impl Tab for Geo {
    fn interval(&self) -> i32 {
        15_000
    }
    fn init(&self, el: &HtmlElement) {
        set_el(el);
        let (hm_, hg) = (pref("c-hidemap") == true, pref("c-hideglobe") == true);
        el.html(&view::shell(hm_, hg, pref("c-flowhide") != false));
        let map = WorldMap::new(&el.must("#c-map"), toggle);
        ST.with_borrow_mut(|s| (s.map, s.hide_map, s.hide_globe) = (Some(map), hm_, hg));
        el.must("#c-clear").on("click", |_| select(None));
        el.must("#c-side").on("click", side_click);
        el.must("#c-flow").on("click", |e| {
            if let Some(r) = e.hit("[data-sel]") {
                toggle(&r.data("sel"))
            }
        });
        el.on("change", |e| {
            let Some(x) = e.target_el() else { return };
            match x.id().as_str() {
                "c-hidemap" => {
                    ST.with_borrow_mut(|s| s.hide_map = x.checked());
                    set_pref("c-hidemap", x.checked())
                }
                "c-hideglobe" => {
                    ST.with_borrow_mut(|s| s.hide_globe = x.checked());
                    set_pref("c-hideglobe", x.checked())
                }
                "c-hidefull" => {
                    set_pref("c-hidefull", x.checked());
                    render_side()
                }
                "c-flowhide" => {
                    set_pref("c-flowhide", x.checked());
                    render_flow()
                }
                // the buttons depend on the site
                "c-host" => {
                    let v = x.val();
                    ST.with_borrow_mut(|s| s.host = v);
                    render_side()
                }
                _ => {}
            }
        });
        on("cc", |_| {
            if shown() {
                if let Some(m) = world() {
                    m.select(state().cc.as_deref())
                }
                render_side()
            }
        });
        on("stats", |_| {
            if shown() {
                render_side()
            }
        });
        on("banned", rules_changed);
        on("unbanned", rules_changed);
    }
    fn show(&self) {
        if let Some(m) = world() {
            m.select(state().cc.as_deref());
            m.start()
        }
        let sub = crate::ws::on_event(on_ev);
        ST.with_borrow_mut(|s| s.sub = Some(sub));
        TICK.with(|x| x.set(1000, render_flow));
        // the globe is built anew every time and set free when the tab is left
        if let Some(Ok(g)) = q("#c-globe").map(|b| Globe::new(&b)) {
            let geo = ST.with_borrow(|s| s.geo.clone());
            if geo.on() {
                g.set(&geo)
            }
            g.set_rules(&cc_rules());
            ST.with_borrow_mut(|s| s.globe = Some(Rc::new(g)))
        }
    }
    fn hide(&self) {
        TICK.with(Interval::clear);
        if let Some(m) = world() {
            m.stop()
        }
        let (sub, globe) = ST.with_borrow_mut(|s| (s.sub.take(), s.globe.take()));
        if let Some(s) = sub {
            s.off()
        }
        if let Some(g) = globe {
            g.stop()
        }
    }
    fn refresh(&self, force: bool) -> Option<Job> {
        let m = state().m;
        Some(job(async move {
            let stats = job(async move {
                let _ = load_stats(force).await;
                Ok(())
            });
            let geo = job(async move {
                let g = Rc::new(tq("/api/geo").await?);
                if m == state().m {
                    ST.with_borrow_mut(|s| s.geo = g);
                }
                Ok(())
            });
            for r in settle(vec![geo, stats]).await {
                r?
            }
            if m != state().m {
                return Ok(());
            }
            let g = ST.with_borrow(|s| s.geo.clone());
            if let Some(x) = world() {
                x.set(&g)
            }
            if let Some(x) = globe() {
                x.set(&g)
            }
            if bans().is_none() {
                let _ = load_bans().await;
            }
            apply_rules();
            let n = g.g("countries").arr().len();
            let sub = tf("dash.geo.sub", &[("n", &n), ("v", &fmt(n)), ("m", &m)]);
            text("#c-sub", &sub);
            text("#c-sub2", &sub);
            render_side();
            Ok(())
        }))
    }
    fn resize(&self) {
        if let Some(m) = world() {
            m.resize()
        }
    }
}
