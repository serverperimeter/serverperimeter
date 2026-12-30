//! User-Agent: UAs grouped as category → family → pattern, policies, rules, bot catalogue, findings and charts.
//! Sub-tabs: overview, groups, catalogue, rules, findings. An address can name them: #ua?sub=grup&cat=AI%20botu&p=<id>
use super::common::*;
use super::data::{self, *};
use super::groups::{self, G_};
use super::labels::*;
use super::{catalog, charts, detail, detect, flows, rules};
use crate::prelude::*;
use crate::threat::colgroup;
use std::pin::Pin;

const SUBS: [&str; 5] = ["genel", "grup", "katalog", "kural", "tespit"];

#[derive(Clone)]
struct Charts6 {
    donut: charts::Lazy,
    ts: charts::Lazy,
    tree: charts::Lazy,
    vd: charts::Lazy,
    hm: charts::Lazy,
    sk: charts::Lazy,
}
impl Charts6 {
    fn all(&self) {
        [&self.donut, &self.ts, &self.tree, &self.vd, &self.hm, &self.sk].into_iter().for_each(|c| c.invalidate())
    }
}
#[derive(Default)]
struct T {
    el: Option<HtmlElement>,
    charts: Option<Charts6>,
    /// Family chosen for the version chart.
    vfam: String,
    /// The heat table shows categories by country instead of patterns by host.
    countries: bool,
}
thread_local! {
    static T_: RefCell<T> = RefCell::default();
    static SEQ: [Cell<u32>; 3] = const { [const { Cell::new(0) }; 3] };
}
fn root() -> Option<HtmlElement> {
    T_.with_borrow(|t| t.el.clone())
}
fn bx(id: &str) -> Option<HtmlElement> {
    root()?.q(&format!("#{id}"))
}
fn put(id: &str, html: &str) {
    if let Some(e) = bx(id) {
        e.html(html)
    }
}
fn charts6() -> Option<Charts6> {
    T_.with_borrow(|t| t.charts.clone())
}
fn next(i: usize) -> u32 {
    SEQ.with(|s| {
        s[i].set(s[i].get() + 1);
        s[i].get()
    })
}
fn latest(i: usize, n: u32) -> bool {
    SEQ.with(|s| s[i].get() == n)
}

pub struct Screen;
impl Tab for Screen {
    fn interval(&self) -> i32 {
        20_000
    }
    fn init(&self, el: &HtmlElement) {
        let sub = pref("ua.sub").text();
        up(|s| s.sub = if SUBS.contains(&sub.as_str()) { sub } else { "genel".into() });
        T_.with_borrow_mut(|x| {
            x.el = Some(el.clone());
            x.vfam = pref("ua.vfam").text();
            x.countries = pref("ua.hm").s() == "cc";
        });
        el.html(&frame_html());
        rules::init(el.must("#ua-s-kural"));
        catalog::init(el.must("#ua-s-katalog"));
        detect::init(el.must("#ua-s-tespit"));
        detail::init(el.must("#ua-det"));
        let c = init_charts(el);
        T_.with_borrow_mut(|x| x.charts = Some(c));
        listeners(el);
        paint_nav();
        paint_mode();
        if stats().is_none() {
            spawn(async {
                let _ = load_stats(false).await;
            })
        }
    }
    fn show(&self) {
        up(|s| s.visible = true);
        paint_nav()
    }
    fn hide(&self) {
        up(|s| s.visible = false);
        detail::close()
    }
    fn params(&self, p: &Value) {
        switch_sub(p.g("sub").s(), true);
        if p.has("cat") {
            set_cat(p.g("cat").text())
        }
        detail::open(&p.g("p").text())
    }
    fn refresh(&self, _force: bool) -> Option<Job> {
        Some(Box::pin(async {
            let s = st();
            match s.sub.as_str() {
                "genel" => spawn(load_charts()),
                "tespit" => spawn(load_detect()),
                "katalog" => spawn(load_catalog()),
                "kural" if stale(s.kat_at) => spawn(load_catalog()),
                _ => {}
            }
            if !s.det_id.is_empty() {
                spawn(detail::load())
            }
            refresh_core().await
        }))
    }
    fn resize(&self) {
        if let Some(c) = charts6() {
            c.all()
        }
    }
}

fn frame_html() -> String {
    let panel = |head: String, body: &str| format!("<div class=\"panel\"><div class=\"ph\">{head}</div>{body}</div>");
    let h3 = |k: &str| format!("<h3>{}</h3>", t(k));
    let sub = |k: &str| format!("<span class=\"sub\">{}</span>", t(k));
    let card = |cls: &str, id: &str| format!("<div class=\"ua-cv {cls}\" id=\"{id}\"></div>");
    const SP: &str = "<span class=\"sp\"></span>";
    let tabs: String = SUBS.iter().map(|k| format!("<button type=\"button\" role=\"tab\" data-sub=\"{k}\">{}</button>", t(&format!("ua.tab.{k}")))).collect();
    let mut h = format!(
        "<div class=\"readouts\" id=\"ua-ro\"></div><nav class=\"tx-nav ua-nav\" role=\"tablist\" aria-label=\"{}\">{tabs}{SP}<label class=\"lbl\" for=\"ua-catsel\">{}</label><select class=\"in sm ua-catsel\" id=\"ua-catsel\" aria-label=\"{}\"></select></nav>",
        te("ua.tab.nav"),
        t("ua.col.category"),
        te("ua.tab.cat_aria")
    );
    // overview
    h += "<div class=\"ua-sub\" id=\"ua-s-genel\" role=\"tabpanel\"><div class=\"ua-g12\">";
    h += &panel(h3("ua.ov.cats") + SP + &sub("ua.ov.click_filter"), &card("ua-c-donut", "ua-donut"));
    h += &panel(h3("ua.ov.ts") + "<span class=\"sub\" id=\"ua-ts-sub\"></span>", &card("ua-c-ts", "ua-ts"));
    h += "</div><div class=\"cols-1-1\">";
    h += &panel(format!("{}{SP}<span class=\"sub\">{}{}</span>", h3("ua.ov.tree"), swatch("var(--deny)"), t("ua.ov.tree_sub")), &card("ua-c-tree", "ua-tree"));
    h += &panel(format!("{}{SP}<select class=\"in sm ua-vsel\" id=\"ua-vfam\" aria-label=\"{}\"></select>", h3("ua.ov.vd"), te("ua.ov.vfam_aria")), &card("ua-c-vd", "ua-vd"));
    h += &format!(
        "</div><div class=\"panel\"><div class=\"ph wrap\">{}<div class=\"seg sm\" id=\"ua-hm-mode\"><button type=\"button\" data-v=\"ph\">{}</button><button type=\"button\" data-v=\"cc\">{}</button></div>{SP}{}</div>{}</div>",
        h3("ua.ov.hm"),
        t("ua.ov.hm_ph"),
        t("ua.ov.hm_cc"),
        sub("ua.ov.hm_sub"),
        card("ua-c-hm", "ua-hm")
    );
    h += &panel(h3("ua.ov.sk") + SP + &sub("ua.ov.sk_sub"), &card("ua-c-sk", "ua-sk"));
    h += "<div class=\"cols-1-1\">";
    h += &panel(h3("ua.ov.new") + &sub("ua.ov.new_sub"), "<div class=\"tablewrap ua-short\" id=\"ua-new\"></div>");
    h += &panel(h3("ua.ov.rise") + &sub("ua.ov.rise_sub"), "<div class=\"tablewrap ua-short\" id=\"ua-rise\"></div>");
    h += "</div></div>";
    // groups
    h += &format!(
        r#"<div class="ua-sub" id="ua-s-grup" role="tabpanel" hidden><div class="panel">
<div class="ph wrap"><h3>{title}</h3><span class="sub" id="ua-g-sub"></span><span class="sp"></span>
<input class="in" id="ua-g-q" type="search" placeholder="{search}" spellcheck="false">
<div class="seg sm" id="ua-g-only"><button type="button" data-v="all" class="on">{all}</button><button type="button" data-v="rules">{o_rules}</button><button type="button" data-v="sig">{o_sig}</button><button type="button" data-v="blocked">{o_blocked}</button></div>
<select class="in sm" id="ua-g-sort" aria-label="{sort}"><option value="n">{req}</option><option value="score">{score}</option><option value="blocked">{s_blocked}</option><option value="ips">IP</option></select>
<label class="lbl" for="ua-g-host">{scope}</label><select class="in sm ua-hsel" id="ua-g-host"></select>
<button type="button" class="btn xs ghost" data-gall aria-pressed="false">{expand}</button></div>
<div class="tablewrap tall" id="ua-g-tbl">{loading}</div>
<div class="legend foot static"><span class="lg">{lg_default}</span><span class="lg c-ok">{lg_allow}</span><span class="lg c-chal">{lg_chal}</span><span class="lg c-deny">{lg_deny}</span><span class="lg">{lg_scope}</span></div></div></div>"#,
        title = t("ua.grp.title"),
        search = te("ua.grp.search"),
        all = t("common.all"),
        o_rules = t("ua.grp.only_rules"),
        o_sig = t("ua.grp.only_sig"),
        o_blocked = t("ua.grp.only_blocked"),
        sort = te("ua.grp.sort"),
        req = t("ua.lc.req"),
        score = t("ua.lc.score"),
        s_blocked = t("ua.grp.sort_blocked"),
        scope = t("ua.col.scope"),
        expand = t("ua.expand_all"),
        loading = loading(),
        lg_default = t("ua.grp.lg_default"),
        lg_allow = t("ua.grp.lg_allow"),
        lg_chal = t("ua.grp.lg_chal"),
        lg_deny = t("ua.grp.lg_deny"),
        lg_scope = t("ua.grp.lg_scope"),
    );
    for k in ["katalog", "kural", "tespit"] {
        h += &format!("<div class=\"ua-sub\" id=\"ua-s-{k}\" role=\"tabpanel\" hidden></div>");
    }
    h + &format!("<aside class=\"ua-det\" id=\"ua-det\" tabindex=\"-1\" aria-label=\"{}\" hidden></aside>", te("ua.tab.det_aria"))
}

fn init_charts(el: &HtmlElement) -> Charts6 {
    use charts::Lazy;
    // draws once the chart data is there
    let with = |id: &str, f: fn(&HtmlElement, &St, &Charts)| {
        Lazy::new(el.must(id), move |e| {
            let s = st();
            match &s.charts {
                Some(c) => f(e, &s, c),
                None => wait(e, &s),
            }
        })
    };
    Charts6 {
        donut: Lazy::new(el.must("#ua-donut"), |e| {
            let s = st();
            let (cats, total): (&[Cat], f64) = s.d.as_ref().map_or((&[], 0.0), |d| (&d.categories, d.total));
            charts::donut(e, cats, &s.cat, total)
        }),
        ts: with("#ua-ts", |e, s, c| charts::stack(e, &c.ts, &s.cat)),
        tree: Lazy::new(el.must("#ua-tree"), |e| {
            let s = st();
            if s.charts.is_none() && s.d.is_none() {
                return wait(e, &s);
            }
            // the chart answer brings the versions; without them those of the families are shown
            let own;
            let tree = match s.charts.as_ref().and_then(|c| c.versions.as_ref()) {
                Some(v) => v,
                None => {
                    own = s.d.as_ref().map(|d| data::versions_of(d)).unwrap_or_default();
                    &own
                }
            };
            flows::version_tree(e, tree, &s.cat, cur_fam(&s).map_or("", |f| &f.fam))
        }),
        vd: Lazy::new(el.must("#ua-vd"), |e| {
            let s = st();
            charts::versions(e, cur_fam(&s))
        }),
        hm: with("#ua-hm", |e, s, c| {
            if T_.with_borrow(|t| t.countries) {
                flows::heat(e, &c.by_country, true, |id, label| s.cat.is_empty() || id == s.cat || label == s.cat, |_, label| cat_label(label))
            } else {
                let pat = |id: &str| s.d.as_ref().and_then(|d| d.pat(id));
                flows::heat(e, &c.by_pattern, false, |id, _| s.cat.is_empty() || pat(id).is_none_or(|p| p.cat == s.cat), |id, label| pat(id).map_or(label.into(), |p| format!("{}\n{} · {}", p.pattern, cat_label(&p.cat), fam_label(&p.fam))))
            }
        }),
        sk: with("#ua-sk", |e, s, c| flows::flow(e, &c.flow, &s.cat)),
    }
}
fn wait(e: &HtmlElement, s: &St) {
    e.html(&if s.charts_err.is_empty() { loading() } else { err_box("ua.chart.err", &s.charts_err) })
}

fn listeners(el: &HtmlElement) {
    el.must(".ua-nav").on("click", |e| {
        if let Some(b) = e.hit("[data-sub]") {
            switch_sub(&b.data("sub"), false)
        }
    });
    el.must("#ua-catsel").on("change", |e| set_cat(ev_val(&e)));
    el.on("click", on_click);
    el.must("#ua-vfam").on("change", |e| set_vfam(ev_val(&e)));
    el.must("#ua-hm-mode").on("click", |e| {
        let Some(v) = e.hit("button").map(|b| b.data("v")) else { return };
        let cc = v == "cc";
        if T_.with_borrow_mut(|t| std::mem::replace(&mut t.countries, cc)) != cc {
            set_pref("ua.hm", v);
            paint_mode();
            if let Some(c) = charts6() {
                c.hm.invalidate()
            }
        }
    });
    let q = el.must("#ua-g-q");
    let input = q.clone();
    let run = debounce(200, move || {
        G_.with_borrow_mut(|g| g.q = input.val().trim().to_lowercase());
        paint_groups()
    });
    q.on("input", move |_| run());
    el.must("#ua-g-only").on("click", |e| {
        let Some(b) = e.hit("button") else { return };
        G_.with_borrow_mut(|g| g.only = b.data("v"));
        if let Some(seg) = b.up(".seg") {
            paint_seg(&seg, &b.data("v"))
        }
        paint_groups()
    });
    el.must("#ua-g-sort").on("change", |e| {
        G_.with_borrow_mut(|g| g.sort = ev_val(&e));
        paint_groups()
    });
    el.must("#ua-g-host").on("change", |e| {
        up(|s| s.host = ev_val(&e));
        paint_groups()
    });
    el.must("#ua-g-tbl").on("click", |e| {
        if groups::click(&e) {
            paint_groups()
        }
    });
    on("window", |_| {
        // what depends on the window is old now; a refresh follows. Choosing the same window again changes nothing
        let m = state().m;
        up(|s| {
            if s.charts_m != m {
                (s.charts, s.charts_m) = (None, 0)
            }
            if s.det_m != m {
                (s.det, s.det_m) = (None, 0)
            }
        });
        if st().det.is_none() {
            detect::close_rows()
        }
    });
    on("uarules", |_| {
        paint_rules();
        if st().visible {
            spawn(async {
                let _ = refresh_core().await;
            })
        }
    });
}

// ---------- data ----------
async fn refresh_core() -> Res<()> {
    let m = state().m;
    let l = all(["/api/ua?m=", "/api/ua/rules"].map(|p| Box::pin(async move { api(&if p.ends_with('=') { format!("{p}{m}") } else { p.into() }).await }) as Pin<Box<dyn Future<Output = Res>>>).into()).await;
    let mut l = l.into_iter();
    let (Some(d), Some(r)) = (l.next(), l.next()) else { return Ok(()) };
    if m != state().m {
        return Ok(());
    }
    match r {
        Ok(r) => {
            let list = Rc::new(data::rules(&r));
            up(|s| {
                s.rules = Some(list);
                s.rules_err.clear();
                s.rules_warn = r.g("warn").text();
            })
        }
        Err(e) => up(|s| s.rules_err = e.message),
    }
    match d {
        Err(e) => {
            if st().d.is_none() {
                put("ua-g-tbl", &err_box("ua.tab.err", &e.message));
                put("ua-ro", "<div class=\"ro\"><div class=\"k\">User-Agent</div><div class=\"v\">—</div></div>");
            }
            paint_rules();
            Err(e)
        }
        Ok(d) => {
            let d = Rc::new(data::ua(&d));
            up(|s| s.d = Some(d));
            paint_all();
            Ok(())
        }
    }
}
async fn load_charts() {
    let (m, my) = (state().m, next(0));
    let step = match m {
        1 | 5 => 10,
        15 => 30,
        _ => 60,
    };
    let r = api(&format!("/api/ua/charts?m={m}&step={step}")).await;
    if !latest(0, my) || m != state().m {
        return;
    }
    match r {
        Ok(c) => {
            let c = Rc::new(data::charts(&c, st().d.as_deref()));
            up(|s| {
                (s.charts, s.charts_m, s.charts_at) = (Some(c), m, now_ms());
                s.charts_err.clear();
            });
            paint_overview()
        }
        Err(e) => {
            up(|s| s.charts_err = e.message);
            if let Some(c) = charts6().filter(|_| st().charts.is_none()) {
                [&c.ts, &c.hm, &c.sk].into_iter().for_each(|c| c.invalidate())
            }
        }
    }
}
async fn load_detect() {
    let (m, my) = (state().m, next(1));
    let r = api(&format!("/api/ua/detect?m={m}")).await;
    if !latest(1, my) || m != state().m {
        return;
    }
    match r {
        Ok(d) => {
            if st().det_m != m {
                detect::close_rows()
            }
            let d = Rc::new(data::detect(&d));
            up(|s| {
                (s.det, s.det_m, s.det_at) = (Some(d), m, now_ms());
                s.det_err.clear();
            })
        }
        Err(e) => up(|s| s.det_err = e.message),
    }
    detect::render()
}
async fn load_catalog() {
    let my = next(2);
    let r = api("/api/ua/catalog").await;
    if !latest(2, my) {
        return;
    }
    match r {
        Ok(d) => {
            let d = Rc::new(data::catalog(&d));
            up(|s| {
                (s.kat, s.kat_at) = (Some(d), now_ms());
                s.kat_err.clear();
            })
        }
        Err(e) => up(|s| s.kat_err = e.message),
    }
    catalog::render();
    paint_cat_sel()
}
fn stale(at: f64) -> bool {
    now_ms() - at > 15_000.0
}

// ---------- sub-tabs and filter ----------
/// `quiet`: a refresh follows anyway.
fn switch_sub(id: &str, quiet: bool) {
    if !SUBS.contains(&id) {
        return;
    }
    if st().sub != id {
        up(|s| s.sub = id.into());
        set_pref("ua.sub", id);
        set_hash("ua", id);
    }
    paint_nav();
    let s = st();
    if quiet || !s.visible {
        return;
    }
    let m = state().m;
    match id {
        "genel" if s.charts_m != m || stale(s.charts_at) => spawn(load_charts()),
        "tespit" if s.det_m != m || stale(s.det_at) => spawn(load_detect()),
        "katalog" | "kural" if stale(s.kat_at) => spawn(load_catalog()),
        _ => {}
    }
}
fn paint_nav() {
    if let Some(el) = root() {
        paint_subs(&el, ".ua-nav", "ua-s-", &st().sub)
    }
}
/// Category filter of every sub-tab; "" shows all.
fn set_cat(cat: String) {
    up(|s| s.cat = cat);
    paint_cat_sel();
    if let Some(c) = charts6() {
        c.all()
    }
    paint_vfam();
    paint_groups();
    paint_lists();
    catalog::render()
}
fn paint_cat_sel() {
    let Some(sel) = bx("ua-catsel") else { return };
    let s = st();
    // an open list is not closed by the regular refresh
    if focused(&sel) && sel.val() == s.cat {
        return;
    }
    let mut list: Vec<&str> = CATS.into();
    let seen = s.d.iter().flat_map(|d| &d.categories).map(|c| c.cat.as_str());
    for c in seen.chain(s.kat.iter().flat_map(|k| &k.cats).map(|c| c.name.as_str())).chain([s.cat.as_str()]) {
        if !c.is_empty() && !list.contains(&c) {
            list.push(c)
        }
    }
    let opts: String = list
        .iter()
        .map(|c| {
            let n = s.d.as_ref().and_then(|d| d.categories.iter().find(|x| x.cat == *c)).map(|x| format!(" · {}", fmt(x.n))).unwrap_or_default();
            format!("<option value=\"{}\"{}>{}{n}</option>", esc(c), when(*c == s.cat, " selected"), esc(cat_label(c)))
        })
        .collect();
    sel.html(&format!("<option value=\"\">{}</option>{opts}", t("common.all")));
    sel.cls("on", !s.cat.is_empty());
    sel.cls("fake", s.cat == FAKE_CAT);
    sel.set("title", &if s.cat.is_empty() { t("ua.tab.cat_tip") } else { tf("ua.tab.cat_tip_on", &[("cat", &cat_label(&s.cat))]) });
}
fn paint_mode() {
    if let Some(e) = bx("ua-hm-mode") {
        paint_seg(&e, if T_.with_borrow(|t| t.countries) { "cc" } else { "ph" })
    }
}

// ---------- drawing ----------
fn paint_all() {
    paint_cat_sel();
    paint_vfam();
    paint_hosts();
    paint_rules();
    paint_lists();
    if let Some(c) = charts6() {
        c.donut.invalidate();
        c.vd.invalidate();
        if st().charts.is_none_or(|c| c.versions.is_none()) {
            c.tree.invalidate()
        }
    }
}
fn paint_overview() {
    let s = st();
    let step = s.charts.as_ref().map_or(0.0, |c| c.ts.step);
    if let Some(e) = bx("ua-ts-sub") {
        e.txt(&if step != 0.0 { tf("ua.ov.ts_sub", &[("m", &s.charts_m), ("s", &fmt(step))]) } else { String::new() })
    }
    if let Some(c) = charts6() {
        [&c.ts, &c.tree, &c.hm, &c.sk].into_iter().for_each(|c| c.invalidate())
    }
    paint_hosts()
}
/// Everything that depends on the rules.
fn paint_rules() {
    rules::render();
    paint_groups();
    catalog::render();
    detail::repaint();
    paint_readouts()
}
fn paint_readouts() {
    let s = st();
    let Some(d) = &s.d else { return };
    let (cov, tot) = (&d.coverage, d.total);
    let n_of = |c: &str| d.categories.iter().find(|x| x.cat == c).map_or(0.0, |x| x.n);
    let of = |n: f64| pct(share(n, tot));
    let bots: f64 = d.categories.iter().filter(|c| BOT_CATS.contains(&c.cat.as_str())).map(|c| c.n).sum();
    let blocked: f64 = d.categories.iter().map(|c| c.blocked).sum();
    let empty = cov.g("empty").n().unwrap_or_else(|| n_of(EMPTY_CAT));
    let unknown = cov.g("unknown").n().unwrap_or_else(|| n_of(UNKNOWN));
    let (tools, fake, browser) = (n_of(TOOL_CAT), n_of(FAKE_CAT), n_of(BROWSER_CAT));
    let count = |k: &str, own: usize| fmt(cov.g(k).n().unwrap_or(own as f64));
    let minutes = if d.minutes.on() { d.minutes.i() } else { state().m };
    let on = |builtin: bool| s.rules.as_ref().map(|r| r.iter().filter(|r| r.enabled && (!builtin || r.builtin)).count());
    let mut h = String::new();
    // name, value, small line, class, has a tooltip of its own
    let mut ro = |k: &str, v: String, sub: String, cls: &str, tip: bool| {
        let name = te(&format!("ua.ro.{k}"));
        let tip = if tip { te(&format!("ua.ro.{k}_tip")) } else { name.clone() };
        let sub = if sub.is_empty() { sub } else { format!("<div class=\"s\">{}</div>", esc(sub)) };
        h += &format!("<div class=\"ro {cls}\" title=\"{tip}\"><div class=\"k\">{name}</div><div class=\"v\">{}</div>{sub}</div>", esc(v));
    };
    ro("req", fmt(tot), tf("ua.last_min", &[("m", &minutes)]), "", false);
    ro("uas", fmt(cov.g("uas")), String::new(), "", true);
    let cut = if d.patterns.len() >= 500 { t("ua.ro.pats_sub") } else { String::new() };
    ro("pats", format!("{} / {}", count("patterns", d.patterns.len()), count("families", d.families.len())), cut, "", true);
    ro("browser", of(browser), fmt(browser), "", false);
    ro("bot", of(bots), fmt(bots), "", true);
    ro("tool", of(tools), fmt(tools), when(share(tools, tot) > 10.0, "warn"), true);
    ro("empty", of(empty), fmt(empty), when(share(empty, tot) > 5.0, "warn"), false);
    ro("fake", of(fake), fmt(fake), when(fake != 0.0, "bad"), true);
    ro("unknown", of(unknown), fmt(unknown), "", false);
    ro("blocked", of(blocked), fmt(blocked), when(blocked != 0.0, "bad"), true);
    let chal = if cov.g("ua_chal").is_null() { String::new() } else { format!("challenge ≈ {}", fmt(cov.g("ua_chal"))) };
    ro("r403", fmt(cov.g("ua_blocked")), chal, "", true);
    let built = on(true).map(|n| tf("ua.ro.active_sub", &[("v", &fmt(n))])).unwrap_or_default();
    ro("active", fmt(on(false).map(|n| n as f64)), built, "", false);
    put("ua-ro", &h);
}

/// Families with known versions inside the filter, largest first.
fn fams_with_versions(s: &St) -> Vec<&Fam> {
    let mut l: Vec<&Fam> = s.d.iter().flat_map(|d| &d.families).filter(|f| !f.versions.is_empty() && (s.cat.is_empty() || f.cat == s.cat)).collect();
    l.sort_by(|a, b| b.n.total_cmp(&a.n));
    l
}
/// The chosen family, or the largest.
fn cur_fam(s: &St) -> Option<&Fam> {
    let l = fams_with_versions(s);
    let pick = T_.with_borrow(|t| t.vfam.clone());
    l.iter().find(|f| f.fam == pick).or(l.first()).copied()
}
fn set_vfam(fam: String) {
    set_pref("ua.vfam", fam.as_str());
    T_.with_borrow_mut(|t| t.vfam = fam);
    if let Some(c) = charts6() {
        c.vd.invalidate();
        c.tree.invalidate()
    }
}
fn paint_vfam() {
    let s = st();
    let cur = cur_fam(&s).map_or("", |f| &f.fam);
    let l = fams_with_versions(&s);
    let opts: String = l.iter().take(60).map(|f| format!("<option value=\"{}\"{}>{} · {}</option>", esc(&f.fam), when(f.fam == cur, " selected"), esc(fam_label(&f.fam)), fmt(f.n))).collect();
    put("ua-vfam", &if l.is_empty() { format!("<option value=\"\">{}</option>", t("ua.ov.no_fam")) } else { opts });
}
fn paint_hosts() {
    if let Some(sel) = bx("ua-g-host").filter(|x| !focused(x)) {
        sel.html(&host_options(&st().host, &t("ua.lc.all_hosts")))
    }
}
fn paint_groups() {
    let Some(d) = st().d else { return };
    if let Some(e) = bx("ua-g-tbl") {
        groups::render(&e)
    }
    let mut sub = format!("{} · {} · {}", cnt("cats", d.categories.len()), cnt("fams", d.families.len()), cnt("pats", d.patterns.len()));
    if !d.parser.is_empty() {
        let v = if d.parser_code == "builtin" { t("ua.grp.parser_builtin") } else { d.parser.clone() };
        sub += &format!(" · {}", tf("ua.grp.parser", &[("v", &v)]));
    }
    if let Some(e) = bx("ua-g-sub") {
        e.txt(&sub)
    }
}
fn list_table(rows: Vec<&Listed>, rising: bool) -> String {
    if rows.is_empty() {
        return empty(&t(if rising { "ua.ov.no_rise" } else { "ua.ov.no_new" }));
    }
    let mut h = String::new();
    for p in rows.into_iter().take(30) {
        let name = match &p.id {
            Some(id) => format!("<button type=\"button\" class=\"ua-pl\" data-pid=\"{}\" title=\"{}\">{}</button>", esc(id), esc(&p.pattern), esc(if p.pattern.is_empty() { t("ua.lc.empty_ua") } else { p.pattern.clone() })),
            None => format!("<span class=\"mono clip\" title=\"{0}\">{0}</span>", esc(&p.pattern)),
        };
        let cat = if p.cat.is_empty() { DASH.into() } else { format!("<span class=\"ua-ct clip\" title=\"{0}\">{1}{0}</span>", esc(cat_label(&p.cat)), swatch(cat_color(&p.cat))) };
        h += &format!("<tr><td><div class=\"ua-nm\">{name}</div></td><td>{cat}</td><td class=\"num\">{}</td><td class=\"num\">{}</td>", fmt(&p.n), fmt(&p.ips));
        if rising {
            let prev = p.prev.map(|v| esc(tf("ua.ov.prev", &[("v", &fmt(v))]))).unwrap_or_default();
            h += &format!("<td class=\"num c-chal\" title=\"{prev}\">{}</td>", p.factor.map_or("—".into(), |f| format!("×{}", fmt1(f))));
        }
        h += "</tr>";
    }
    let (cols, heads): (&[u32], _) = if rising { (&[0, 128, 66, 52, 70], "ua.col.pattern|ua.col.category|#ua.col.req|#IP|#ua.col.rise") } else { (&[0, 128, 66, 52], "ua.col.pattern|ua.col.category|#ua.col.req|#IP") };
    format!("<table class=\"tbl compact\">{}<thead><tr>{}</tr></thead><tbody>{h}</tbody></table>", colgroup(cols), ths(heads))
}
fn paint_lists() {
    let s = st();
    let Some(d) = &s.d else { return };
    let keep = |l: &'_ [Listed]| -> Vec<usize> { (0..l.len()).filter(|i| s.cat.is_empty() || l[*i].cat == s.cat).collect() };
    for (id, l, rising) in [("ua-new", &d.new, false), ("ua-rise", &d.rising, true)] {
        put(id, &list_table(keep(l).into_iter().map(|i| &l[i]).collect(), rising));
    }
}

// ---------- clicks ----------
fn on_click(e: Event) {
    if let Some(b) = e.hit("[data-gall]") {
        let all = G_.with_borrow_mut(|g| {
            g.all = !g.all;
            g.all
        });
        groups::expand_all(all);
        b.txt(&t(if all { "ua.collapse_all" } else { "ua.expand_all" }));
        b.set("aria-pressed", if all { "true" } else { "false" });
        return paint_groups();
    }
    if e.hit("#ua-g-tbl, #ua-s-katalog, #ua-s-kural, #ua-s-tespit, #ua-det").is_some() {
        return;
    }
    // the same category a second time takes the filter off
    let filter = |c: String| set_cat(if c == st().cat { String::new() } else { c });
    if let Some(b) = e.hit("[data-cat]").filter(|_| e.hit("#ua-s-genel").is_some()) {
        filter(b.data("cat"))
    } else if let Some(b) = e.hit("[data-vfam]") {
        set_vfam(b.data("vfam"));
        paint_vfam()
    } else if let Some(b) = e.hit("[data-hrow]") {
        if T_.with_borrow(|t| t.countries) { filter(b.data("hrow")) } else { detail::open(&b.data("hrow")) }
    } else if let Some(b) = e.hit("[data-pid]") {
        detail::open(&b.data("pid"))
    }
}
