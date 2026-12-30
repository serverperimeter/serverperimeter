//! World map coloured by traffic, with live arcs from the countries to the server drawn on a canvas.
use super::geo::{parse_atlas, Atlas};
use super::hilbert::TURN;
use super::zoom::context;
use super::{color, fit_canvas, traffic_color, Land, Projection};
use crate::prelude::*;
use std::collections::HashMap;
use std::fmt::Write;
use wasm_bindgen_futures::JsFuture;

/// Country codes and their numeric ids in the map file (ISO 3166), from countries.js. Small countries are not in the file.
const IDS: &str = "\
    AE784 AF004 AL008 AM051 AO024 AQ010 AR032 AT040 AU036 AZ031 BA070 BD050 BE056 BF854 BG100 BI108 BJ204 BN096 BO068 BR076 BS044 BT064 BW072 BY112 BZ084 CA124 CD180 CF140 CG178 CH756 CI384 CL152 \
    CM120 CN156 CO170 CR188 CU192 CY196 CZ203 DE276 DJ262 DK208 DO214 DZ012 EC218 EE233 EG818 EH732 ER232 ES724 ET231 FI246 FJ242 FK238 FR250 GA266 GB826 GE268 GH288 GL304 GM270 GN324 GQ226 GR300 \
    GT320 GW624 GY328 HN340 HR191 HT332 HU348 ID360 IE372 IL376 IN356 IQ368 IR364 IS352 IT380 JM388 JO400 JP392 KE404 KG417 KH116 KP408 KR410 KW414 KZ398 LA418 LB422 LK144 LR430 LS426 LT440 LU442 \
    LV428 LY434 MA504 MD498 ME499 MG450 MK807 ML466 MM104 MN496 MR478 MW454 MX484 MY458 MZ508 NA516 NC540 NE562 NG566 NI558 NL528 NO578 NP524 NZ554 OM512 PA591 PE604 PG598 PH608 PK586 PL616 PR630 \
    PS275 PT620 PY600 QA634 RO642 RS688 RU643 RW646 SA682 SB090 SD729 SE752 SI705 SK703 SL694 SN686 SO706 SR740 SS728 SV222 SY760 SZ748 TD148 TF260 TG768 TH764 TJ762 TL626 TM795 TN788 TR792 TT780 \
    TW158 TZ834 UA804 UG800 US840 UY858 UZ860 VE862 VN704 VU548 YE887 ZA710 ZM894 ZW716";
/// Country code of a shape on the map; "" for the few without one.
pub fn land_cc(l: &Land) -> &'static str {
    if l.id.is_empty() {
        return if l.name == "Kosovo" { "XK" } else { "" };
    }
    IDS.split(' ').find(|x| x[2..] == l.id).map_or("", |x| &x[..2])
}

thread_local! {
    static ATLAS: RefCell<Option<Rc<Atlas>>> = const { RefCell::new(None) };
    static LOADING: Cell<bool> = const { Cell::new(false) };
}
/// Read once; after a failure the next call tries again.
async fn atlas() -> Result<Rc<Atlas>, String> {
    while LOADING.get() {
        sleep(30).await;
    }
    if let Some(a) = ATLAS.with_borrow(|a| a.clone()) {
        return Ok(a);
    }
    LOADING.set(true);
    let r = read_atlas().await.map(Rc::new);
    LOADING.set(false);
    let a = r.map_err(|s| tf("dash.chart.map_failed", &[("s", &s)]))?;
    ATLAS.with_borrow_mut(|x| *x = Some(a.clone()));
    Ok(a)
}
/// The error is the HTTP status, 0 when nothing usable came.
async fn read_atlas() -> Result<Atlas, u16> {
    let r = JsFuture::from(window().fetch_with_str("/static/vendor/countries-110m.json")).await.map_err(|_| 0u16)?;
    let r: web_sys::Response = r.unchecked_into();
    if !r.ok() {
        return Err(r.status());
    }
    let s = JsFuture::from(r.text().map_err(|_| 0u16)?).await.ok().and_then(|s| s.as_string()).ok_or(0u16)?;
    serde_json::from_str(&s).ok().and_then(|v| parse_atlas(&v)).ok_or(0)
}
/// Countries of /static/vendor/countries-110m.json. Read once.
pub async fn land() -> Option<Rc<Vec<Land>>> {
    atlas().await.ok().map(|a| a.lands.clone())
}

/// Kind of an arc: "deny" (403 or a rule), "chal", "ok"
pub fn flow_kind(ev: &Value) -> &'static str {
    match ev.g("act").s() {
        "chal" => "chal",
        "ban" | "abuse" | "feed" | "trap" | "lock" | "rdns" | "ua" | "bot" | "fp" | "asn" | "cc" | "url" | "rl" | "gfake" => "deny",
        _ if ev.g("st").f() == 403.0 => "deny",
        _ => "ok",
    }
}

#[derive(Clone, Copy, Default)]
struct Count {
    n: f64,
    blocked: f64,
    chal: f64,
}
/// A flight from p0 over the control point c to p1.
struct Flight {
    p0: (f64, f64),
    p1: (f64, f64),
    c: (f64, f64),
    born: f64,
    dur: f64,
    kind: &'static str,
}
impl Flight {
    fn at(&self, t: f64) -> (f64, f64) {
        let q = |a: f64, b: f64, c: f64| (1.0 - t) * (1.0 - t) * a + 2.0 * (1.0 - t) * t * b + t * t * c;
        (q(self.p0.0, self.c.0, self.p1.0), q(self.p0.1, self.c.1, self.p1.1))
    }
}
struct Inner {
    el: HtmlElement,
    svg: HtmlElement,
    canvas: HtmlCanvasElement,
    atlas: RefCell<Option<Rc<Atlas>>>,
    paths: RefCell<Vec<HtmlElement>>,
    proj: Cell<Option<Projection>>,
    size: Cell<(f64, f64)>,
    data: RefCell<HashMap<String, Count>>,
    rules: RefCell<HashMap<String, String>>,
    sel: RefCell<Option<String>>,
    /// (lon, lat) of the server
    target: Cell<(f64, f64)>,
    max: Cell<f64>,
    flights: RefCell<Vec<Flight>>,
    last: RefCell<HashMap<String, f64>>,
    raf: Cell<i32>,
    running: Cell<bool>,
}
/// charts/worldmap.js createWorldMap; reads the map file by itself (the JS `init`).
#[derive(Clone)]
pub struct WorldMap(Rc<Inner>);
impl WorldMap {
    pub fn new(el: &HtmlElement, on_select: impl Fn(&str) + 'static) -> WorldMap {
        el.cls("map-wrap", true);
        el.insert(
            "beforeend",
            "<svg class=\"map-svg\"><path class=\"sea\"></path><path class=\"grat\"></path><g class=\"countries\"></g><path class=\"borders\"></path><g class=\"dots\"></g><g class=\"target\"></g></svg><canvas class=\"map-arcs\"></canvas>",
        );
        let svg = el.must(".map-svg");
        let m = WorldMap(Rc::new(Inner {
            el: el.clone(),
            svg: svg.clone(),
            canvas: el.must(".map-arcs").unchecked_into(),
            atlas: RefCell::new(None),
            paths: RefCell::default(),
            proj: Cell::new(None),
            size: Cell::default(),
            data: RefCell::default(),
            rules: RefCell::default(),
            sel: RefCell::new(None),
            target: Cell::new((2.35, 48.86)),
            max: Cell::new(1.0),
            flights: RefCell::default(),
            last: RefCell::default(),
            raf: Cell::new(0),
            running: Cell::new(false),
        }));
        let me = m.clone();
        super::common::tips(&svg, move |i| me.describe(i));
        let me = m.clone();
        svg.on("click", move |e| {
            let cc = e.hit("[data-i]").and_then(|x| Some(land_cc(me.0.atlas.borrow().as_ref()?.lands.get(x.data("i").parse::<usize>().ok()?)?)));
            if let Some(cc) = cc.filter(|c| !c.is_empty()) {
                on_select(cc)
            }
        });
        let me = m.clone();
        spawn(async move {
            match atlas().await {
                Ok(a) => {
                    *me.0.atlas.borrow_mut() = Some(a);
                    me.resize()
                }
                Err(e) => super::empty_err(&me.0.el, &esc(e)),
            }
        });
        m
    }
    /// {countries: [{cc, n, blocked, challenged}], target: {lat, lon}}
    pub fn set(&self, geo: &Value) {
        let l: HashMap<String, Count> =
            geo.g("countries").arr().iter().map(|c| (c.g("cc").text(), Count { n: c.g("n").f(), blocked: c.g("blocked").f(), chal: c.g("challenged").f() })).collect();
        self.0.max.set(l.values().map(|d| d.n).fold(1.0, f64::max));
        *self.0.data.borrow_mut() = l;
        let to = geo.g("target");
        if let Some(lat) = to.g("lat").n() {
            self.0.target.set((to.g("lon").f(), lat));
        }
        self.paint()
    }
    pub fn select(&self, cc: Option<&str>) {
        *self.0.sel.borrow_mut() = cc.map(String::from);
        self.paint()
    }
    /// {"TR": "deny", "US": "challenge"}: countries painted in the colour of their rule
    pub fn set_rules(&self, rules: &Value) {
        *self.0.rules.borrow_mut() = rules.entries().into_iter().map(|(k, v)| (k.into(), v.text())).collect();
        self.paint()
    }
    /// Largest number of requests of one country.
    pub fn max_n(&self) -> f64 {
        self.0.max.get()
    }
    pub fn resize(&self) {
        let me = &self.0;
        let Some(a) = me.atlas.borrow().clone() else { return };
        let w = me.el.client_width() as f64;
        if w == 0.0 {
            return;
        }
        let h = (w * 0.5).round().max(240.0);
        me.size.set((w, h));
        let mut p = Projection::fit(w - 12.0, h - 12.0);
        (p.x, p.y) = (p.x + 6.0, p.y + 6.0);
        me.proj.set(Some(p));
        me.svg.set("width", &w.to_string());
        me.svg.set("height", &h.to_string());
        me.svg.must(".sea").set("d", &p.sphere());
        me.svg.must(".grat").set("d", &p.graticule());
        me.svg.must(".borders").set("d", &p.lines(&a.borders));
        let mut s = String::with_capacity(200_000);
        for (i, l) in a.lands.iter().enumerate() {
            let _ = write!(s, "<path data-i=\"{i}\" d=\"{}\"></path>", p.land(&l.polys));
        }
        let g = me.svg.must(".countries");
        g.html(&s);
        *me.paths.borrow_mut() = g.qa("path");
        fit_canvas(&me.canvas, w, h);
        self.paint()
    }
    fn paint(&self) {
        let me = &self.0;
        let (Some(a), Some(p)) = (me.atlas.borrow().clone(), me.proj.get()) else { return };
        let (data, rules, sel) = (me.data.borrow(), me.rules.borrow(), me.sel.borrow());
        let mut top = vec![];
        for (path, l) in me.paths.borrow().iter().zip(a.lands.iter()) {
            let cc = land_cc(l);
            let d = data.get(cc).filter(|_| !cc.is_empty());
            let fill = match (rules.get(cc).map(String::as_str), d) {
                (Some("deny"), _) => color("deny"),
                (Some("challenge"), _) => color("chal"),
                (_, Some(d)) if d.n > 0.0 => traffic_color(me.max.get(), d.n),
                _ => color("land"),
            };
            path.set("fill", &fill);
            let on = !cc.is_empty() && sel.as_deref() == Some(cc);
            path.cls("sel", on);
            path.cls("has", d.is_some());
            if on {
                top.push(path.clone());
            }
        }
        let g = me.svg.must(".countries");
        top.iter().for_each(|x| g.add(x));
        let dots: Vec<_> = data.iter().filter(|x| x.1.blocked > 0.0).filter_map(|(cc, d)| Some((crate::shell::country_center(cc)?, d.blocked))).collect();
        let most = dots.iter().map(|d| d.1).fold(0.0, f64::max);
        let mut s = String::new();
        for ((lat, lon), n) in dots {
            let (x, y) = p.at(lon, lat);
            let _ = write!(s, "<circle cx=\"{x}\" cy=\"{y}\" r=\"{}\"></circle>", (13.0 * (n / most).sqrt()).max(2.0));
        }
        me.svg.must(".dots").html(&s);
        let (x, y) = p.at(me.target.get().0, me.target.get().1);
        me.svg.must(".target").html(&format!("<circle cx=\"{x}\" cy=\"{y}\" r=\"10\"></circle><circle cx=\"{x}\" cy=\"{y}\" r=\"3.5\"></circle>"));
    }
    fn describe(&self, i: usize) -> Option<String> {
        let a = self.0.atlas.borrow().clone()?;
        let l = a.lands.get(i)?;
        let cc = land_cc(l);
        let name = if cc.is_empty() { esc(&l.name) } else { format!("{} <span class=\"mut\">{cc}</span>", esc(cc_name(cc))) };
        let rule = match self.0.rules.borrow().get(cc).map(String::as_str) {
            Some("deny") => format!(" <span class=\"tag deny\">{}</span>", t("dash.w.banned")),
            Some(_) => " <span class=\"tag chal\">challenge</span>".into(),
            None => String::new(),
        };
        let body = match self.0.data.borrow().get(cc).filter(|_| !cc.is_empty()) {
            None => format!("<div class=\"mut\">{}</div>", t("dash.chart.no_requests")),
            Some(d) => format!(
                "<div class=\"tt-row\">{}<b>{}</b></div><div class=\"tt-row\">403<b class=\"c-deny\">{}</b></div><div class=\"tt-row\">challenge<b class=\"c-chal\">{}</b></div><div class=\"tt-row\">{}<b>{}</b></div>",
                t("dash.w.requests"),
                fmt(d.n),
                fmt(d.blocked),
                fmt(d.chal),
                t("dash.chart.share403"),
                pct(if d.n > 0.0 { 100.0 * d.blocked / d.n } else { 0.0 })
            ),
        };
        Some(format!("<div class=\"tt-h\">{name}{rule}</div>{body}"))
    }

    // ---------- arcs ----------
    /// A live event starts an arc (the JS `push`).
    pub fn flow(&self, ev: &Value) {
        let me = &self.0;
        let (Some(p), cc) = (me.proj.get(), ev.g("cc").s()) else { return };
        let Some((lat, lon)) = crate::shell::country_center(cc) else { return };
        let kind = flow_kind(ev);
        let now = now_ms();
        {
            let mut last = me.last.borrow_mut();
            let l = last.entry(format!("{cc}{kind}")).or_default();
            if now - *l < if kind == "ok" { 140.0 } else { 60.0 } {
                return;
            }
            *l = now;
        }
        let (p0, p1) = (p.at(lon, lat), p.at(me.target.get().0, me.target.get().1));
        let (dx, dy) = (p1.0 - p0.0, p1.1 - p0.1);
        let dist = dx.hypot(dy);
        if dist < 4.0 || !dist.is_finite() {
            return;
        }
        let lift = (dist * 0.32).min(160.0);
        let c = ((p0.0 + p1.0) / 2.0 + dy / dist * lift * if dx > 0.0 { -0.35 } else { 0.35 }, (p0.1 + p1.1) / 2.0 - lift);
        {
            let mut l = me.flights.borrow_mut();
            l.push(Flight { p0, p1, c, born: now, dur: 900.0 + (dist * 1.6).min(900.0), kind });
            if l.len() > 140 {
                l.remove(0);
            }
        }
        self.run()
    }
    fn run(&self) {
        if self.0.running.get() && self.0.raf.get() == 0 && !self.0.flights.borrow().is_empty() {
            let me = self.clone();
            self.0.raf.set(raf(move |_| {
                me.0.raf.set(0);
                if me.0.running.get() {
                    me.frame();
                    me.run()
                }
            }));
        }
    }
    fn frame(&self) {
        let me = &self.0;
        let (w, h) = me.size.get();
        let ctx = context(&me.canvas);
        let ratio = me.canvas.width() as f64 / w.max(1.0);
        let _ = ctx.set_transform(ratio, 0.0, 0.0, ratio, 0.0, 0.0);
        ctx.clear_rect(0.0, 0.0, w, h);
        let (now, still) = (now_ms(), reduced_motion());
        let mut l = me.flights.borrow_mut();
        l.retain(|a| (now - a.born) / a.dur < 1.35);
        for a in l.iter().rev() {
            let p = (now - a.born) / a.dur;
            let (head, tail) = (p.min(1.0), (p - 0.38).max(0.0));
            let ok = a.kind == "ok";
            let base = if ok { 0.5 } else { 0.9 } * if p > 1.0 { 1.0 - (p - 1.0) / 0.35 } else { 1.0 };
            let c = color(if ok { "acc" } else { a.kind });
            ctx.set_stroke_style_str(&c);
            ctx.set_line_width(if ok { 1.0 } else { 1.5 });
            if still {
                ctx.set_global_alpha(base * 0.7);
                ctx.begin_path();
                ctx.move_to(a.p0.0, a.p0.1);
                ctx.quadratic_curve_to(a.c.0, a.c.1, a.p1.0, a.p1.1);
                ctx.stroke();
                continue;
            }
            const STEPS: i32 = 14;
            let mut from = a.at(tail);
            for s in 1..=STEPS {
                let share = s as f64 / STEPS as f64;
                let to = a.at(tail + (head - tail) * share);
                ctx.set_global_alpha(base * share);
                ctx.begin_path();
                ctx.move_to(from.0, from.1);
                ctx.line_to(to.0, to.1);
                ctx.stroke();
                from = to;
            }
            if p < 1.0 {
                ctx.set_global_alpha(base);
                ctx.set_fill_style_str(&c);
                ctx.begin_path();
                let _ = ctx.arc(from.0, from.1, if ok { 1.6 } else { 2.2 }, 0.0, TURN);
                ctx.fill();
            }
        }
        ctx.set_global_alpha(1.0);
    }
    pub fn start(&self) {
        self.0.running.set(true);
        self.run()
    }
    pub fn stop(&self) {
        let me = &self.0;
        me.running.set(false);
        let id = me.raf.replace(0);
        if id != 0 {
            let _ = window().cancel_animation_frame(id);
        }
        me.flights.borrow_mut().clear();
        let ctx = context(&me.canvas);
        let _ = ctx.set_transform(1.0, 0.0, 0.0, 1.0, 0.0, 0.0);
        ctx.clear_rect(0.0, 0.0, me.canvas.width() as f64, me.canvas.height() as f64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn codes_of_the_map() {
        let l = |id: &str, name: &str| Land { id: id.into(), name: name.into(), polys: vec![] };
        assert_eq!(land_cc(&l("792", "Turkey")), "TR");
        assert_eq!(land_cc(&l("004", "Afghanistan")), "AF");
        assert_eq!(land_cc(&l("716", "Zimbabwe")), "ZW");
        assert_eq!(land_cc(&l("", "Kosovo")), "XK");
        assert_eq!(land_cc(&l("", "Somaliland")), "");
        assert_eq!(flow_kind(&json!({ "act": "-", "st": 403 })), "deny");
        assert_eq!(flow_kind(&json!({ "act": "chal", "st": 403 })), "chal");
    }
}
