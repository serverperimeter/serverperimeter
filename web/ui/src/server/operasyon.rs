//! Operations: server resources (ring gauges and ten minutes of lines, every 5 s) and the health cards of the sites.
use super::kit::*;
use crate::prelude::*;
use crate::viz::{level_of, ring, sparkline};

pub struct Operasyon;

#[derive(Clone, Default)]
struct S {
    health: Rc<Value>,
    none: String,
    only: bool,
    q: String,
}
thread_local! {
    static S_: RefCell<S> = RefCell::default();
}
fn me() -> HtmlElement {
    el("#tab-operasyon")
}

impl Tab for Operasyon {
    fn interval(&self) -> i32 {
        15000
    }
    fn init(&self, el: &HtmlElement) {
        S_.with_borrow_mut(|s| s.only = pref("opsOnly").on());
        el.html(&h![
            r#"<div class="panel">
  <div class="ph"><h3>"#, t("server.op.server"), r#"</h3><span class="sub" id="o-ssub">"#, t("server.op.every"), r#"</span></div>
  <div class="gauges" id="o-gauges">"#, empty(&t("common.loading")), r#"</div>
</div>
<div class="panel">
  <div class="ph wrap"><h3>"#, t("server.op.health"), r#"</h3><span class="sub" id="o-hsub"></span><span class="sp"></span>
    <div class="seg sm" id="o-only"><button type="button" data-v="0">"#, t("common.all"), r#"</button><button type="button" data-v="1">"#, t("server.op.only_bad"), r#"</button></div>
    <input class="in" id="o-q" type="search" placeholder=""#, t("server.op.search"), r#"" spellcheck="false"></div>
  <div class="hcards" id="o-health">"#, empty(&t("common.loading")), "</div>\n</div>"
        ]);
        el.must("#o-only").on("click", |e| {
            let Some(b) = e.hit("button") else { return };
            let only = b.data("v") == "1";
            S_.with_borrow_mut(|s| s.only = only);
            set_pref("opsOnly", only);
            render_health();
        });
        let q = el.must("#o-q");
        let q2 = q.clone();
        let find = debounce(120, move || {
            S_.with_borrow_mut(|s| s.q = q2.val().trim().to_lowercase());
            render_health();
        });
        q.on("input", move |_| find());
        let el = el.clone();
        on("server", move |_| {
            if !el.hidden() {
                render_server()
            }
        });
    }
    fn show(&self) {
        render_server()
    }
    fn refresh(&self, _: bool) -> Option<Job> {
        Some(Box::pin(async {
            match api("/api/health").await {
                Ok(h) => {
                    let none = if h.arr().is_empty() { crate::shell::no_sites().await } else { String::new() };
                    S_.with_borrow_mut(|s| (s.health, s.none) = (Rc::new(h), none));
                    render_health();
                    Ok(())
                }
                Err(e) => {
                    if S_.with_borrow(|s| s.health.arr().is_empty()) {
                        me().must("#o-health").html(&h!["<div class=\"empty err\">", tx!("server.op.health_err", e = esc(&e.message)), "</div>"]);
                    }
                    Err(e)
                }
            }
        }))
    }
}

// /api/server: memory and swap in MB; a source that failed is null, its message is in errors{}.
fn mbf(v: &Value) -> String {
    bytesf(v.n().map(|v| v * 1_048_576.0))
}
fn ratio(a: &Value, b: &Value) -> Option<f64> {
    let (a, b) = (a.n()?, b.f());
    (b != 0.0).then(|| 100.0 * a / b)
}
fn uptimef(v: &Value) -> String {
    let Some(s) = v.n() else { return "—".into() };
    let s = s as i64;
    let (d, h) = (s / 86400, s % 86400 / 3600);
    if d > 0 { tx!("server.op.up_d", d = d, h = h) } else { tx!("server.op.up_h", h = h, m = s % 3600 / 60) }
}
fn tile(title: &str, gauge: &str, value: &str, sub: &str, spark: &str, cls: &str) -> String {
    let sub = when(!sub.is_empty(), || h!["<div class=\"gt-s\">", sub, "</div>"]);
    h!["<div class=\"gt ", cls, "\"><div class=\"gt-h\">", title, "</div><div class=\"gt-b\">", gauge, "<div class=\"gt-v\">", value, sub, "</div></div>", spark, "</div>"]
}
fn gauge(p: Option<f64>, warn: f64, bad: f64) -> String {
    ring(p, 64.0, "", warn, bad)
}
fn level(p: Option<f64>, warn: f64, bad: f64) -> &'static str {
    p.map_or("", |p| level_of(p, warn, bad))
}

fn render_server() {
    let bx = me().must("#o-gauges");
    let hist = server_history();
    let err = server_err();
    let Some((at, d)) = hist.last() else {
        bx.html(&match err {
            Some(e) => h!["<div class=\"empty err\">", tx!("server.op.server_err", e = esc(&e)), "</div>"],
            None => empty(&t("common.loading")),
        });
        return;
    };
    // values of the last minutes; NaN: there was none
    let line = |max: Option<f64>, f: &dyn Fn(&Value) -> Option<f64>| {
        let v: Vec<f64> = hist.iter().map(|s| f(&s.1).unwrap_or(f64::NAN)).collect();
        sparkline(&v, 150.0, 28.0, max, "")
    };
    let full = Some(100.0);
    let err_of = |k: &str| {
        let e = d.g("errors").g(k);
        when(e.on(), || h!["<span class=\"c-deny\" title=\"", e, "\">", tx!("server.op.err", e = esc(cut(&e.text(), 60))), "</span>"])
    };
    let last = err.map(|e| h![" · ", t("server.op.last_failed"), " ", e]).unwrap_or_default();
    me().must("#o-ssub").txt(&h![hms(at / 1000.0), " · ", t("server.op.every"), last]);
    // a service that is not installed never shows; one that is and does not answer stays as an error
    let has = |k: &str| !has_text(d.g("absent"), k);
    let bold = |s: String| h!["<b>", s, "</b>"];
    let mut o = String::new();

    let cpu = d.g("cpu_pct").n();
    o += &tile("CPU", &gauge(cpu, 75.0, 90.0), &bold(pct(cpu)), &err_of("cpu"), &line(full, &|x| x.g("cpu_pct").n()), level(cpu, 75.0, 90.0));

    let mem = d.g("mem");
    let p = ratio(mem.g("used"), mem.g("total"));
    o += &tile(
        &if crate::screens::there("bellek") { h!["<a href=\"#bellek\" title=\"", t("server.op.mem_tip"), "\">", t("server.op.mem"), "</a>"] } else { t("server.op.mem").trim_end_matches([' ', '›']).to_string() },
        &gauge(p, 75.0, 90.0),
        &bold(mbf(mem.g("used"))),
        &if mem.on() { tx!("server.op.mem_sub", t = mbf(mem.g("total")), f = mbf(mem.g("avail"))) } else { err_of("mem") },
        &line(full, &|x| ratio(x.g("mem").g("used"), x.g("mem").g("total"))),
        level(p, 75.0, 90.0),
    );

    let sw = d.g("swap");
    if sw.on() && sw.g("total").f() == 0.0 {
        o += &tile("Swap", "", &bold(t("server.c.none")), &t("server.op.no_swap"), "", "");
    } else {
        let p = ratio(sw.g("used"), sw.g("total"));
        let sub = if sw.on() { h!["/ ", mbf(sw.g("total"))] } else { err_of("swap") };
        o += &tile("Swap", &gauge(p, 50.0, 80.0), &bold(mbf(sw.g("used"))), &sub, &line(full, &|x| ratio(x.g("swap").g("used"), x.g("swap").g("total"))), level(p, 50.0, 80.0));
    }

    let ld = d.g("load").arr();
    let v = or(joined(ld, " · ", fmt1), || "—".into());
    o += &tile(&t("server.op.load"), "", &bold(v), &if ld.is_empty() { err_of("load") } else { t("server.op.load_sub") }, &line(None, &|x| x.g("load").at(0).n()), "");

    for k in d.g("disk").arr() {
        let (mount, p) = (k.g("mount"), k.g("used_pct").n());
        let sub = if k.g("size_gb").is_null() { t("server.op.disk_used") } else { tx!("server.op.disk_free", f = fmt1(k.g("free_gb")), t = fmt1(k.g("size_gb"))) };
        let l = line(full, &|x| x.g("disk").arr().iter().find(|z| z.g("mount") == mount)?.g("used_pct").n());
        o += &tile(&h!["Disk ", mount], &gauge(p, 80.0, 92.0), &bold(pct(p)), &sub, &l, level(p, 80.0, 92.0));
    }

    if has("mysql") {
        let my = d.g("mysql");
        let p = ratio(my.g("threads"), my.g("max"));
        let run = when(!my.g("running").is_null(), || h![" · ", tx!("server.op.my_run", n = fmt(my.g("running")))]);
        let sub = if my.on() { h![tx!("server.op.my_conn", n = fmt(my.g("max"))), run] } else { err_of("mysql") };
        o += &tile("MySQL", &gauge(p, 75.0, 90.0), &bold(fmt(my.g("threads"))), &sub, &line(None, &|x| x.g("mysql").g("threads").n()), level(p, 75.0, 90.0));
    }
    if has("opensearch") {
        let os = d.g("opensearch");
        let heap = os.g("heap_pct").n();
        let st = os.g("status").text().to_lowercase();
        let (tag, cls) = match st.as_str() {
            "green" => ("ok", ""),
            "red" => ("deny", "bad"),
            "yellow" => ("chal", "warn"),
            _ => ("", ""),
        };
        let sub = if os.on() {
            let name = or(ev(os.g("status")), || "—".into());
            let nodes = when(!os.g("nodes").is_null(), || h![" · ", tx!("server.op.nodes", n = fmt(os.g("nodes")))]);
            h!["heap · <span class=\"tag ", tag, "\">", name, "</span>", nodes]
        } else {
            err_of("opensearch")
        };
        let cls = if cls.is_empty() { level(heap, 75.0, 90.0) } else { cls };
        o += &tile("OpenSearch", &gauge(heap, 75.0, 90.0), &bold(pct(heap)), &sub, &line(full, &|x| x.g("opensearch").g("heap_pct").n()), cls);
    }
    if has("redis") {
        let rd = d.g("redis");
        let p = ratio(rd.g("used_mb"), rd.g("max_mb"));
        let v = if rd.on() { h![fmt1(rd.g("used_mb")), " MB"] } else { "—".into() };
        let sub = if !rd.on() {
            err_of("redis")
        } else if rd.g("max_mb").on() {
            h!["/ ", fmt(rd.g("max_mb")), " MB"]
        } else {
            t("server.op.no_limit")
        };
        o += &tile("Redis", &gauge(p, 75.0, 90.0), &bold(v), &sub, &line(None, &|x| x.g("redis").g("used_mb").n()), level(p, 75.0, 90.0));
    }
    if has("lsphp") {
        let n = d.g("lsphp_total");
        let sub = if n.is_null() { err_of("lsphp") } else { t("server.op.procs") };
        o += &tile("lsphp", "", &bold(fmt(n)), &sub, &line(None, &|x| x.g("lsphp_total").n()), "");
    }
    let hp = d.g("haproxy");
    let p = ratio(hp.g("cur_conns"), hp.g("maxconn"));
    let max = hp.g("maxconn");
    let sub = if hp.on() {
        let rate = if hp.g("sess_rate").is_null() { hp.g("rate") } else { hp.g("sess_rate") };
        h![t("server.op.conns"), when(max.on(), || h![" / ", fmt(max)]), " · ", fmt(rate), tx!("server.op.rate_up", u = uptimef(hp.g("uptime_s")))]
    } else {
        err_of("haproxy")
    };
    let g = when(max.on(), || gauge(p, 75.0, 90.0));
    o += &tile("HAProxy", &g, &bold(fmt(hp.g("cur_conns"))), &sub, &line(None, &|x| x.g("haproxy").g("cur_conns").n()), level(p, 75.0, 90.0));
    bx.html(&o);
}

fn rank(h: &Value) -> u8 {
    match h.g("status").s() {
        "bad" => 0,
        "warn" => 1,
        "ok" => 2,
        _ => 3,
    }
}

fn render_health() {
    let s = S_.with_borrow(Clone::clone);
    let (me, all) = (me(), s.health.arr());
    let count = |k: &str| all.iter().filter(|h| h.g("status").s() == k).count();
    let (nb, nw) = (count("bad"), count("warn"));
    me.must("#o-hsub").html(&h![
        tx!("server.op.sites", n = fmt(all.len())),
        when(nb > 0, || h![" · <span class=\"c-deny\">", tx!("server.op.n_bad", n = fmt(nb)), "</span>"]),
        when(nw > 0, || h![" · <span class=\"c-chal\">", tx!("server.op.n_warn", n = fmt(nw)), "</span>"])
    ]);
    me.qa("#o-only button").iter().for_each(|b| b.cls("on", (b.data("v") == "1") == s.only));
    let mut rows: Vec<&Value> = all
        .iter()
        .filter(|h| !s.only || h.g("status").s() != "ok")
        .filter(|h| s.q.is_empty() || format!("{} {}", h.g("host").text(), h.g("user").text()).to_lowercase().contains(&s.q))
        .collect();
    rows.sort_by(|a, b| rank(a).cmp(&rank(b)).then(b.g("rps").f().total_cmp(&a.g("rps").f())));
    let bx = me.must("#o-health");
    if rows.is_empty() {
        bx.html(&if all.is_empty() { s.none } else { empty(&t(if s.only { "server.op.none_bad" } else { "server.op.no_match" })) });
        return;
    }
    bx.html(&joined(rows, "", card));
}
fn card(h: &Value) -> String {
    let (st, label) = match h.g("status").s() {
        "bad" => ("bad", "server.op.bad"),
        "warn" => ("warn", "server.op.warn"),
        _ => ("ok", "server.op.ok"),
    };
    let (host, stuck, why) = (h.g("host"), h.g("lsphp_stuck"), h.g("reasons").arr());
    h![
        "<div class=\"hc ", st, "\">
<div class=\"hc-h\"><span class=\"lamp ", st, "\" title=\"", t(label), "\"></span><b class=\"clip\" title=\"", host, "\">", host, "</b><span class=\"mut clip\">", h.g("user"), "</span></div>
<div class=\"hc-m\"><span><b>", fmt1(h.g("rps")), "</b> rps</span><span class=\"", pick(h.g("p95").f() >= 2000.0, "c-chal"), "\"><b>", esc(msf(h.g("p95"))), "</b> p95</span><span class=\"",
        pick(h.g("err5_pct").f() >= 1.0, "c-e5"), "\"><b>", pct(h.g("err5_pct")), "</b> 5xx</span></div>
<div class=\"hc-m2\"><span>", t("server.op.s5_5m"), " <b class=\"", pick(h.g("s5_last5m").f() != 0.0, "c-e5"), "\">", fmt(h.g("s5_last5m")), "</b></span><span>lsphp <b>", fmt(h.g("lsphp")), "</b>",
        when(stuck.f() != 0.0, || h![" <span class=\"c-deny\">", tx!("server.op.stuck", n = fmt(stuck)), "</span>"]), "</span></div>",
        when(!why.is_empty(), || h!["<ul class=\"hc-r\">", each(why, |r| h!["<li>", r, "</li>"]), "</ul>"]), "</div>"
    ]
}
