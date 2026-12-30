//! Blocked: only requests a rule caught (address, AbuseIPDB, bot, fingerprint, network, country, URL, rate limit) or
//! that got a challenge, grouped by reason. Source: GET /api/blocked
use super::blocked_charts as charts;
use super::cells::asn_link;
use super::*;

scope!();

thread_local! {
    static DATA: RefCell<Option<Rc<Value>>> = const { RefCell::new(None) };
    /// Reason the screen is filtered by; "" = all.
    static ACT: RefCell<String> = const { RefCell::new(String::new()) };
}

pub fn label(a: &str) -> String {
    act_label(a).filter(|s| !s.is_empty()).unwrap_or_else(|| a.into())
}
pub fn color(a: &str) -> &'static str {
    match a {
        "ban" => "#e0675a",
        "abuse" => "#c2410c",
        "feed" => "#ef4444",
        "trap" => "#14b8a6",
        "rdns" => "#0ea5e9",
        "ua" => "#f472b6",
        "lock" => "#dc2626",
        "bot" => "#a855f7",
        "fp" => "#d946ef",
        "asn" => "#f59e0b",
        "cc" => "#eab308",
        "url" => "#38bdf8",
        "rl" => "#a68bd6",
        "chal" => "#e0a64b",
        _ => "#888",
    }
}

fn largest(rows: &[Value]) -> f64 {
    rows.iter().fold(1.0, |a: f64, r| a.max(r.g("n").f()))
}
/// A bar of its reasons, largest first.
fn stacked(n: f64, max: f64, acts: &Value) -> String {
    let mut l: Vec<(&str, f64)> = acts.entries().into_iter().map(|(k, v)| (k, v.f())).collect();
    l.sort_by(|a, b| b.1.total_cmp(&a.1));
    let segs: String = l.iter().map(|(a, n)| format!("<i style=\"flex:{n};background:{}\" title=\"{}: {}\"></i>", color(a), esc(label(a)), fmt(*n))).collect();
    format!("<span class=\"e-bar\" style=\"width:{:.1}%\">{segs}</span>", 100.0 * n / max)
}
/// `name` gives (tooltip, markup).
fn list(rows: &[Value], name: &dyn Fn(&Value) -> (String, String)) -> String {
    if rows.is_empty() {
        return empty(&t("common.none"));
    }
    let max = largest(rows);
    rows.iter()
        .map(|r| {
            let (tip, html) = name(r);
            format!(
                "<div class=\"e-li\">
      <span class=\"e-name\" title=\"{}\">{html}</span>
      <span class=\"num\">{}</span>
      <span class=\"e-track\">{}</span></div>",
                esc(tip),
                fmt(r.g("n")),
                stacked(r.g("n").f(), max, r.g("acts"))
            )
        })
        .collect()
}
fn asn_of(r: &Value) -> Option<String> {
    Some(r.g("asn").text()).filter(|a| !a.is_empty() && a != "-")
}

fn render() {
    let Some(d) = DATA.with_borrow(|d| d.clone()) else { return };
    let act = ACT.with_borrow(|a| a.clone());
    let (by_act, total) = (d.g("by_act").arr(), d.g("total").f());
    let all = d.g("total_all").f();
    let card = |k: String, v: String, c: &str| format!("<div class=\"ro {c}\"><div class=\"k\">{}</div><div class=\"v\">{}</div></div>", esc(k), esc(v));
    let mut o = card(t("dash.blk.c_total"), fmt(total), "bad");
    o += &card(t("dash.blk.c_share"), pct(if all > 0.0 { 100.0 * total / all } else { 0.0 }), "");
    o += &card(t("dash.blk.c_ips"), fmt(d.g("unique_ips")), "");
    o += &card(t("dash.col.countries"), fmt(d.g("countries")), "");
    o += &card("ASN".into(), fmt(d.g("asns")), "");
    let top = by_act.first().map_or_else(|| "—".into(), |a| format!("{} · {}", label(a.g("act").s()), pct(100.0 * a.g("n").f() / total.max(1.0))));
    o += &card(t("dash.blk.c_top"), top, "");
    for a in by_act {
        o += &card(label(a.g("act").s()), format!("{} · {}", fmt(a.g("n")), count("core.n.ips", a.g("ips"))), "");
    }
    put("#e-cards", &o);
    text("#e-tsub", &tf("dash.blk.sub", &[("m", &d.g("minutes").text()), ("s", &d.g("step").text())]));
    let legend: String = by_act.iter().map(|a| a.g("act").s()).map(|a| format!("<span class=\"lg\" data-eact=\"{}\" role=\"button\"><i class=\"sw\" style=\"background:{}\"></i>{}</span>", esc(a), color(a), esc(label(a)))).collect();
    put("#e-legend", &legend);

    put(
        "#e-cc",
        &list(d.g("by_cc").arr(), &|r| {
            let (cc, name) = (r.g("cc").text(), cc_name(r.g("cc").s()));
            (format!("{cc} {name}"), format!("<button type=\"button\" class=\"cclink\" data-cc=\"{0}\">{0}</button> {1}", esc(&cc), esc(&name)))
        }),
    );
    put(
        "#e-asn",
        &list(d.g("by_asn").arr(), &|r| {
            let (asn, name) = (asn_of(r), r.g("name").text());
            (format!("{} {name}", asn.as_deref().unwrap_or("—")), format!("{} <span class=\"mut\">{}</span>", asn.map_or_else(|| "—".into(), |a| asn_link(&a)), esc(&name)))
        }),
    );
    put("#e-host", &list(d.g("by_host").arr(), &|r| (r.g("host").text(), ev(r.g("host")))));
    let paths = d.g("by_path").arr();
    let max = largest(paths);
    let html: String = paths
        .iter()
        .map(|p| {
            format!(
                "<div class=\"e-li\"><span class=\"e-name mono\" title=\"{0}\">{0}</span><span class=\"num\">{1}</span>
      <span class=\"e-track\"><span class=\"e-bar\" style=\"width:{2:.1}%\"><i style=\"flex:1;background:var(--deny)\"></i></span></span></div>",
                ev(p.g("path")),
                fmt(p.g("n")),
                100.0 * p.g("n").f() / max
            )
        })
        .collect();
    put("#e-path", &if html.is_empty() { empty(&t("common.none")) } else { html });
    put("#e-rules", &rules(d.g("rules").arr()));

    let mut o = format!("<button type=\"button\" data-eact=\"\" class=\"{}\">{}</button>", if act.is_empty() { "on" } else { "" }, t("common.all"));
    for a in by_act.iter().map(|a| a.g("act").s()) {
        o += &format!("<button type=\"button\" data-eact=\"{}\" class=\"{}\"><i class=\"sw\" style=\"background:{}\"></i> {}</button>", esc(a), if a == act { "on" } else { "" }, color(a), esc(label(a)));
    }
    put("#e-acts", &o);
    let ips: Vec<&Value> = d.g("ips").arr().iter().filter(|r| act.is_empty() || r.g("acts").g(&act).on()).collect();
    text("#e-isub", &format!("{}{}", count("core.n.ips", ips.len()), if act.is_empty() { String::new() } else { format!(" · {}", label(&act)) }));
    put("#e-ips", &addresses(&ips));
    draw()
}
fn rules(l: &[Value]) -> String {
    if l.is_empty() {
        return empty(&t("dash.blk.no_rules"));
    }
    let rows: String = l
        .iter()
        .map(|r| format!("<tr>\n      <td>{}</td><td class=\"mono clip\" title=\"{1}\">{1}</td><td>{2}</td><td class=\"num\">{3}</td></tr>", ev(r.g("kind")), ev(r.g("value")), ev(r.g("action")), fmt(r.g("hits"))))
        .collect();
    format!(
        "<table class=\"tbl compact\"><thead><tr><th>{}</th><th>{}</th><th>{}</th><th class=\"num\">{}</th></tr></thead><tbody>{rows}</tbody></table>",
        t("dash.blk.col_kind"),
        t("dash.blk.col_value"),
        t("dash.blk.col_action"),
        t("dash.blk.col_hits")
    )
}
fn addresses(l: &[&Value]) -> String {
    if l.is_empty() {
        return empty(&t("dash.blk.no_ips"));
    }
    let h = |k: &str| t(&format!("dash.col.{k}"));
    let mut o = format!(
        "<table class=\"tbl compact\"><thead><tr><th>IP</th><th>{}</th><th>ASN</th><th class=\"num\">{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
        h("country"),
        h("requests"),
        h("reason"),
        h("hosts"),
        h("first"),
        h("last")
    );
    for r in l {
        let acts: Vec<String> = r.g("acts").entries().into_iter().map(|(a, n)| format!("<span class=\"acttag\" style=\"background:{0}26;color:{0}\">{1} {2}</span>", color(a), esc(label(a)), fmt(n))).collect();
        o += &format!(
            "<tr>
      <td><span class=\"ipl mono\" data-ip=\"{0}\" role=\"button\" tabindex=\"0\">{0}</span></td>
      <td>{1}</td>
      <td>{2}</td>
      <td class=\"num\">{3}</td>
      <td>{4}</td>
      <td class=\"clip\" title=\"{5}\">{5}</td><td>{6}</td><td>{7}</td></tr>",
            ev(r.g("ip")),
            ev(r.g("cc")),
            asn_of(r).map(|a| format!("{} <span class=\"mut\">{}</span>", asn_link(&a), ev(r.g("asn_name")))).unwrap_or_default(),
            fmt(r.g("n")),
            acts.join(" "),
            ev(r.g("hosts")),
            esc(ago(r.g("first"))),
            esc(ago(r.g("last")))
        );
    }
    o + "</tbody></table>"
}
fn draw() {
    let Some(d) = DATA.with_borrow(|d| d.clone()) else { return };
    let act = ACT.with_borrow(|a| a.clone());
    for (id, f) in [("#e-ts", charts::stack as fn(&HtmlElement, &Rc<Value>, &str)), ("#e-donut", charts::donut), ("#e-tree", charts::tree)] {
        if let Some(e) = q(id) {
            f(&e, &d, &act)
        }
    }
}

pub struct Blocked;
impl Tab for Blocked {
    fn interval(&self) -> i32 {
        15_000
    }
    fn init(&self, el: &HtmlElement) {
        set_el(el);
        let p = |title: &str, sub: &str, body: &str| {
            let sub = if sub.is_empty() { String::new() } else { format!("<span class=\"sp\"></span><span class=\"sub\">{}</span>", t(sub)) };
            format!("<div class=\"panel\"><div class=\"ph\"><h3>{}</h3>{sub}</div>{body}</div>", t(title))
        };
        el.html(&format!(
            r#"
      <div class="readouts" id="e-cards"></div>
      <div class="panel">
        <div class="ph wrap"><h3>{}</h3><span class="sub" id="e-tsub"></span><span class="sp"></span>
          <div class="legend" id="e-legend"></div></div>
        <div id="e-ts" class="chart" style="height:240px"></div>
      </div>
      <div class="cols3">{}{}{}</div>
      <div class="cols2">{}{}</div>
      <div class="cols2">{}{}</div>
      <div class="panel">
        <div class="ph wrap"><h3>{}</h3><span class="sub" id="e-isub"></span><span class="sp"></span>
          <div class="seg sm" id="e-acts"></div></div>
        <div class="tablewrap tall" id="e-ips"></div>
      </div>"#,
            t("dash.blk.by_reason"),
            p("dash.blk.reasons", "dash.msg.click_filter", "<div id=\"e-donut\" style=\"height:260px\"></div>"),
            p("dash.h.countries", "dash.blk.stacked", "<div id=\"e-cc\" class=\"scroll\" style=\"max-height:300px\"></div>"),
            p("dash.h.asns", "dash.blk.stacked", "<div id=\"e-asn\" class=\"scroll\" style=\"max-height:300px\"></div>"),
            p("dash.blk.reason_cc", "dash.blk.area", "<div id=\"e-tree\" style=\"height:300px\"></div>"),
            p("dash.blk.targets", "", "<div id=\"e-host\" class=\"scroll\" style=\"max-height:300px\"></div>"),
            p("dash.blk.top_rules", "dash.blk.last60", "<div class=\"tablewrap\" id=\"e-rules\"></div>"),
            p("dash.blk.paths", "", "<div id=\"e-path\" class=\"scroll\" style=\"max-height:320px\"></div>"),
            t("dash.blk.ips")
        ));
        el.on("click", |e| {
            let Some(a) = e.hit("[data-eact]") else { return };
            let v = a.data("eact");
            ACT.with_borrow_mut(|x| if *x == v { x.clear() } else { *x = v });
            render()
        });
        on_resize_forever(el, || {
            if shown() {
                draw()
            }
        })
    }
    fn hide(&self) {
        tip::hide()
    }
    fn refresh(&self, _force: bool) -> Option<Job> {
        let m = state().m;
        Some(job(async move {
            let d = tq("/api/blocked").await?;
            if m == state().m {
                DATA.with_borrow_mut(|x| *x = Some(Rc::new(d)));
                render()
            }
            Ok(())
        }))
    }
}
