//! Main table of the bots, the details below a row, the bar charts, and the policy buttons.
use super::*;

/// Data of a stacked bar chart: a column per point, a value per colour.
pub struct Bars {
    pub points: Vec<(f64, Vec<f64>)>,
    pub colors: Vec<&'static str>,
    pub labels: Vec<String>,
    pub h: f64,
}
thread_local! {
    /// Charts by the `data-chart` of their place; a new width draws them again.
    static CHARTS: RefCell<HashMap<String, Rc<Bars>>> = RefCell::default();
}
pub fn set_chart(id: &str, b: Bars) {
    CHARTS.with_borrow_mut(|c| {
        c.insert(id.into(), Rc::new(b));
    })
}
pub fn draw_charts() {
    let Some(el) = s().el else { return };
    let places: Vec<(String, HtmlElement)> = el.qa("[data-chart]").into_iter().map(|x| (x.data("chart"), x)).collect();
    CHARTS.with_borrow_mut(|c| c.retain(|k, _| places.iter().any(|p| p.0 == *k)));
    for (id, x) in places {
        if let Some(b) = CHARTS.with_borrow(|c| c.get(&id).cloned()) {
            bar_chart(&x, &b)
        }
    }
}
fn bar_chart(el: &HtmlElement, b: &Bars) {
    let w = match el.client_width() {
        0 => 600.0,
        w => (w as f64).max(260.0),
    };
    if b.points.is_empty() {
        return el.html(&no_data());
    }
    const L: f64 = 40.0;
    const T: f64 = 8.0;
    let h = b.h;
    let ih = h - T - 18.0;
    let max = b.points.iter().map(|p| p.1.iter().sum::<f64>()).fold(1.0, f64::max);
    let bw = (w - L - 4.0) / b.points.len() as f64;
    let mut out = format!("<svg class=\"bt-svg\" width=\"{w}\" height=\"{h}\" viewBox=\"0 0 {w} {h}\" role=\"img\" aria-label=\"{}\">", esc(b.labels.join(", ")));
    for f in [0.0, 0.5, 1.0] {
        let y = T + ih * (1.0 - f);
        out += &format!(
            "<line x1=\"{L}\" x2=\"{}\" y1=\"{y:.1}\" y2=\"{y:.1}\" stroke=\"var(--line2)\" stroke-width=\"1\" shape-rendering=\"crispEdges\"/><text x=\"{}\" y=\"{:.1}\" text-anchor=\"end\" fill=\"{MUT}\" font-size=\"10.5\">{}</text>",
            w - 4.0,
            L - 6.0,
            y + 3.5,
            esc(compact(max * f))
        );
    }
    let every = (b.points.len() as f64 / (w / 64.0).floor().max(2.0)).ceil() as usize;
    for (i, (at, v)) in b.points.iter().enumerate() {
        let x = L + i as f64 * bw;
        let tip: Vec<String> = b.labels.iter().zip(v).map(|(l, v)| format!("{l} {}", fmt(*v))).collect();
        let tip = esc(format!("{} · {}", hm(*at), tip.join(" · ")));
        let mut y = T + ih;
        for (v, c) in v.iter().zip(&b.colors).filter(|x| *x.0 != 0.0) {
            let hh = ih * v / max;
            y -= hh;
            out += &format!("<rect x=\"{:.1}\" y=\"{y:.1}\" width=\"{:.1}\" height=\"{hh:.1}\" fill=\"{c}\"><title>{tip}</title></rect>", x + 0.5, (bw - 1.5).max(1.0));
        }
        if i % every.max(1) == 0 {
            out += &format!("<text x=\"{:.1}\" y=\"{}\" text-anchor=\"middle\" fill=\"{MUT}\" font-size=\"10.5\">{}</text>", x + bw / 2.0, h - 5.0, esc(hm(*at)));
        }
    }
    el.html(&(out + "</svg>"))
}
/// Small filled line of a day.
pub fn spark(vals: &[f64], color: &str) -> String {
    const W: f64 = 96.0;
    const H: f64 = 22.0;
    if vals.is_empty() {
        return String::new();
    }
    let max = vals.iter().copied().fold(1.0, f64::max);
    let step = W / (vals.len() as f64 - 1.0).max(1.0);
    let pts: Vec<String> = vals.iter().enumerate().map(|(i, x)| format!("{:.1},{:.1}", i as f64 * step, H - 2.0 - x / max * (H - 4.0))).collect();
    let pts = pts.join(" ");
    format!(
        "<svg class=\"bt-spark\" width=\"{W}\" height=\"{H}\" viewBox=\"0 0 {W} {H}\" aria-hidden=\"true\"><polyline points=\"0,{b} {pts} {W},{b}\" fill=\"{color}\" fill-opacity=\".14\" stroke=\"none\"/><polyline points=\"{pts}\" fill=\"none\" stroke=\"{color}\" stroke-width=\"1.4\"/></svg>",
        b = H - 1.0
    )
}
pub fn nums(v: &Value) -> Vec<f64> {
    v.arr().iter().map(Jx::f).collect()
}
/// Horizontal bars of rows: name, value, markup behind the value.
pub fn hbars(rows: Vec<(String, f64, String)>) -> String {
    let max = rows.iter().map(|r| r.1).fold(1.0, f64::max);
    let l: String = rows
        .iter()
        .map(|(name, v, more)| {
            format!(
                "<div class=\"bt-hbr\"><span class=\"bt-hbl clip\" title=\"{0}\">{0}</span><span class=\"bt-hbt\"><i style=\"width:{1:.1}%\"></i></span><span class=\"bt-hbv\">{2}{3}{more}</span></div>",
                esc(name),
                (100.0 * v / max).max(1.0),
                fmt(*v),
                when(!more.is_empty(), " ")
            )
        })
        .collect();
    format!("<div class=\"bt-hb\">{l}</div>")
}
/// `[{<name>: …, n: …}]` as bars.
pub fn hbars_of(rows: &[Value], name: &str) -> String {
    hbars(rows.iter().map(|r| (r.g(name).text(), r.g("n").f(), String::new())).collect())
}

// ---------- cells ----------
pub fn paths_list(paths: &Value) -> Vec<String> {
    paths
        .arr()
        .iter()
        .map(|r| {
            let at = if r.g("host").on() { format!(" @{}", r.g("host").text()) } else { String::new() };
            format!("{}: {}{at}", if r.g("t").s() == "allow" { "Allow" } else { "Disallow" }, r.g("p").text())
        })
        .collect()
}
pub fn windows(sched: &Value) -> String {
    sched.g("win").arr().iter().map(|w| format!("{}-{}", w.g("from").text(), w.g("to").text())).collect::<Vec<_>>().join(", ")
}
fn policy_seg(b: &Value) -> String {
    let (name, pol) = (b.g("name").s(), b.g("policy").s());
    let l: String = POL
        .iter()
        .map(|v| {
            let on = *v == pol;
            format!("<button type=\"button\" class=\"{}\" data-pol=\"{v}\" data-bot=\"{}\" aria-pressed=\"{on}\">{}</button>", if on { format!("on pol-{v}") } else { String::new() }, esc(name), pol_name(v))
        })
        .collect();
    format!("<div class=\"seg sm bt-pol\" role=\"group\" aria-label=\"{}\">{l}</div>", tf("bots.pol.aria", &[("b", &esc(name))]))
}
fn badges(b: &Value) -> String {
    let c = b.g("cfg");
    let mut out = vec![];
    let hosts = c.g("hosts").entries();
    if !hosts.is_empty() {
        let l: Vec<String> = hosts.iter().map(|(h, p)| format!("{h}: {}", host_pol(p.s()))).collect();
        out.push(tag(&tf("bots.badge.sites", &[("n", &hosts.len())]), "", &l.join("\n")));
    }
    if c.g("rl").f() != 0.0 {
        out.push(tag(&format!("{}/{}{}", fmt(c.g("rl")), unit("min"), when(c.g("rl_scope").s() == "site", " (site)")), "chal", &t("bots.feat.rl")));
    }
    let paths = paths_list(c.g("paths"));
    if !paths.is_empty() {
        out.push(tag(&tf("bots.badge.paths", &[("n", &paths.len())]), "", &paths.join("\n")));
    }
    if c.g("sched").g("on").on() {
        let off = b.g("sched_blocked").on();
        out.push(tag(&t(if off { "bots.badge.off_hours" } else { "bots.feat.sched" }), if off { "deny" } else { "ok" }, &windows(c.g("sched"))));
    }
    let fake = c.g("fake").s();
    if b.g("verifiable").on() && !fake.is_empty() && fake != "inherit" {
        let cls = match b.g("fake_policy").s() {
            "deny" | "ban" => "deny",
            "challenge" => "chal",
            _ => "",
        };
        out.push(tag(&tf("bots.badge.fake", &[("v", &fake_name(fake))]), cls, ""));
    }
    if !b.g("rl_exempt").on() {
        out.push(tag(&t("bots.badge.rl"), "", &t("bots.badge.rl_tip")));
    }
    out.join(" ")
}
/// Category of the bot on the User-Agent tab; a click opens it there.
fn ua_cat(b: &Value) -> String {
    let u = b.g("ua_cat");
    if !u.on() {
        return if b.g("cat").on() { tag(&cat_label(b.g("cat").s()), "", "") } else { String::new() };
    }
    let or = |v: String| if v.is_empty() { "?".into() } else { v };
    let (cat, sub) = (or(cat_label(u.g("cat").s())), sub_label(u.g("sub").s()));
    let with = |sep: &str| if sub.is_empty() { cat.clone() } else { format!("{cat}{sep}{sub}") };
    let op = if u.g("op").on() { format!(" · {}", u.g("op").text()) } else { String::new() };
    let tip = tf("bots.uacat.tip", &[("c", &with(" / ")), ("f", &or(fam_label(u.g("fam").s())))]) + &op;
    format!("<button type=\"button\" class=\"tag bt-uacat\" data-uatab=\"{}\" title=\"{} {}\">{}</button>", ev(u.g("cat")), esc(tip), t("bots.uacat.open"), esc(with(" · ")))
}
/// Name of a way to verify; `short` for narrow columns.
pub fn method(id: &str, short: bool) -> Option<String> {
    Some(match (id, short) {
        ("rdns", true) => "rDNS".into(),
        ("ip" | "both" | "none", true) => t(&format!("bots.method.s_{id}")),
        ("ip" | "rdns" | "both" | "none", false) => t(&format!("bots.method.{id}")),
        _ => return None,
    })
}
fn method_cell(b: &Value) -> String {
    let (f, id, pre) = (b.g("feed"), b.g("method_id").s(), b.g("feed_prefixes"));
    let mut tip = vec![method(id, false).unwrap_or_default()];
    if pre.on() {
        tip.push(tf("bots.method.prefixes", &[("v", &pre.text())]));
    }
    if !b.g("rdns_suffixes").arr().is_empty() {
        tip.push(format!("rDNS: {}", join(b.g("rdns_suffixes").arr(), ", ")));
    }
    if b.g("asn").on() {
        tip.push(format!("ASN: {}", b.g("asn").text()));
    }
    if f.g("created").on() {
        tip.push(tf("bots.method.list_date", &[("v", &f.g("created").text())]));
    }
    if f.g("updated").on() {
        tip.push(tf("bots.method.updated", &[("v", &dtf(f.g("updated")))]));
    }
    tip.retain(|x| !x.is_empty());
    format!(
        "<span class=\"bt-meth m-{}\" title=\"{}\">{}</span><span class=\"mut small\">{}{}</span>{}",
        esc(id),
        esc(tip.join("\n")),
        esc(method(id, true).unwrap_or_else(|| b.g("method").text())),
        if pre.on() { format!(" · {}", tf("bots.method.prefixes_s", &[("v", &fmt(pre))])) } else { String::new() },
        if f.g("updated").on() { format!(" · {}", ago(f.g("updated"))) } else { String::new() },
        if f.g("err").on() { format!(" <span class=\"c-deny\" title=\"{}\">⚠</span>", ev(f.g("err"))) } else { String::new() }
    )
}
fn name_cell(b: &Value) -> String {
    format!("<b>{}</b> <span class=\"mut small\">{}</span><div class=\"bt-sub2\">{}</div></td>", ev(b.g("name")), ev(b.g("op")), ua_cat(b))
}
fn cfg_button(key: &Value) -> String {
    format!("<button type=\"button\" class=\"btn xs\" data-cfg=\"{}\">{}</button>", ev(key), t("bots.main.configure"))
}

// ---------- tables ----------
pub fn render() {
    let s = s();
    let ov = s.get("ov");
    let bots = ov.g("bots").arr();
    if let Some(e) = bx("bt-g-sub") {
        e.txt(&last_min(&ov, bots.iter().filter(|b| b.g("verifiable").on()).count()))
    }
    let load_tip = tf("bots.main.load_tip", &[("n", &minutes(&ov))]);
    let (mut rows, mut other) = (String::new(), String::new());
    for b in bots {
        let load = format!("{}<div class=\"mut small\">{}</div>", mb(b.g("bytes")), sec(b.g("ms")));
        let vals = nums(b.g("spark"));
        if !b.g("verifiable").on() {
            let doc = if b.g("why_doc").on() { format!(" <a href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">{}</a>", ev(b.g("why_doc")), t("bots.main.source")) } else { String::new() };
            let cat = if b.g("ua_cat").g("cat").on() { b.g("ua_cat").g("cat") } else { b.g("cat") };
            other += &format!(
                "<tr class=\"b-row\"><td>{}<td class=\"bt-why\">{}{doc}</td><td class=\"num\">{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{load}</td><td class=\"bt-cfgc\">{} {} <button type=\"button\" class=\"btn xs ghost\" data-uatab=\"{}\" title=\"{}\">{}</button></td></tr>",
                name_cell(b),
                ev(b.g("why")),
                fmt(b.g("n")),
                spark(&vals, MUT),
                fmt(b.g("ips").arr().len()),
                badges(b),
                cfg_button(b.g("key")),
                ev(cat),
                t("bots.main.ua_rule_tip"),
                t("bots.main.ua_rule")
            );
            continue;
        }
        let (key, pol) = (b.g("key").s(), b.g("policy").s());
        let open = s.open.contains(key);
        let bad = |v: &Value, c: &'static str| if v.on() { c } else { "mut" };
        rows += &format!(
            "<tr class=\"b-row pol-{}{}\" data-tog=\"{k}\"><td><button type=\"button\" class=\"btn xs ghost bt-tg\" data-tog=\"{k}\" aria-expanded=\"{open}\" aria-label=\"{}\">{}</button> {}<td>{}<div class=\"mut small bt-polt\">{}</div></td><td class=\"clip\">{}</td><td class=\"num\">{}</td><td>{}</td>\
<td class=\"num c-ok\">{}</td><td class=\"num {}\">{}</td><td class=\"num mut\">{}</td><td class=\"num {}\">{}</td><td class=\"num\" title=\"{load_tip}\">{load}</td><td class=\"bt-cfgc\">{} {}</td></tr>",
            esc(pol),
            when(open, " on"),
            tf("bots.main.detail_aria", &[("b", &ev(b.g("name")))]),
            if open { "▾" } else { "▸" },
            name_cell(b),
            policy_seg(b),
            if POL.contains(&pol) { te(&format!("bots.pol.txt_{pol}")) } else { String::new() },
            method_cell(b),
            fmt(b.g("n")),
            spark(&vals, BLUE),
            fmt(b.g("ips_verified")),
            bad(b.g("ips_fake"), "c-rl"),
            fmt(b.g("ips_fake")),
            fmt(b.g("ips_pending")),
            bad(b.g("blocked"), "c-deny"),
            fmt(b.g("blocked")),
            badges(b),
            cfg_button(b.g("key")),
            k = esc(key),
        );
        if open {
            rows += &format!("<tr class=\"bt-det-row\"><td colspan=\"11\"><div class=\"bt-det\" id=\"bt-det-{}\">{}</div></td></tr>", esc(key), s.det.get(key).map_or_else(loading, |d| detail_html(&ov, d)));
        }
    }
    for u in ov.g("unverifiable").arr().iter().filter(|u| !u.g("tracked").on()) {
        other += &format!("<tr><td><b>{}</b> <span class=\"mut small\">{}</span></td><td class=\"bt-why\" colspan=\"6\">{}</td></tr>", ev(u.g("name")), ev(u.g("op")), ev(u.g("why")));
    }
    put(
        "bt-tbl",
        &table(
            " bt-main",
            &["21%", "252px", "15%", "64px", "104px", "52px", "52px", "56px", "64px", "80px", "20%"],
            "Bot|bots.h.policy|bots.h.verify|#bots.h.req|bots.h.h24|#bots.h.real^bots.main.real_tip|#bots.c.fake^bots.main.fake_tip|#bots.h.pending^bots.main.pending_tip|#bots.c.engel^bots.main.block_tip|#bots.h.load_l|bots.h.settings",
            &rows,
        ),
    );
    draw_charts();
    put("bt-utbl", &table("", &["17%", "", "64px", "104px", "52px", "80px", "27%"], "Bot|bots.h.why|#bots.h.req|bots.h.h24|#IP|#bots.h.load_l|bots.h.settings", &other))
}
pub fn toggle(key: String) {
    let mut opened = false;
    set(|s| {
        if !s.open.remove(&key) {
            s.open.insert(key.clone());
            opened = true
        }
    });
    render();
    if opened {
        spawn(async move {
            if let Err(e) = load_detail(key.clone()).await {
                put(&format!("bt-det-{key}"), &failed(&e))
            }
        })
    }
}
pub async fn load_detail(key: String) -> Res<()> {
    let d = Rc::new(api(&format!("/api/bots/b/{}", encode(&key))).await?);
    if let Some(e) = bx(&format!("bt-det-{key}")) {
        e.html(&detail_html(&s().get("ov"), &d));
        draw_charts()
    }
    set(|s| {
        s.det.insert(key, d);
    });
    Ok(())
}

// ---------- details of a bot ----------
fn head(title: &str, sub: &str) -> String {
    let sub = if sub.is_empty() { String::new() } else { format!(" <span class=\"mut\">{sub}</span>") };
    format!("<h5>{}{sub}</h5>", t(title))
}
fn kv(l: &[(String, String)]) -> String {
    let l: String = l.iter().map(|(k, v)| format!("<span>{k}</span><b>{v}</b>")).collect();
    format!("<div class=\"bt-kv\">{l}</div>")
}
fn detail_html(ov: &Value, d: &Value) -> String {
    format!("<div class=\"bt-dg\"><div class=\"bt-dcol\">{}</div><div class=\"bt-dcol\">{}</div></div>", traffic_col(d), info_col(ov, d))
}
fn traffic_col(d: &Value) -> String {
    let id = format!("c-{}", d.g("key").text());
    let labels = ["bots.c.verified", "bots.c.misc", "bots.c.fake", "bots.c.blocked"].map(t);
    let points = d
        .g("series")
        .arr()
        .iter()
        .map(|p| {
            let (n, ver, fake, blk) = (p.g("n").f(), p.g("ver").f(), p.g("fake").f(), p.g("blk").f());
            (p.g("t").f(), vec![ver, (n - ver - fake - blk).max(0.0), (fake - blk).max(0.0), blk])
        })
        .collect();
    set_chart(&id, Bars { points, colors: vec![GREEN, MUT, VIOLET, RED], labels: labels.to_vec(), h: 132.0 });
    let mut h = head("bots.det.h24", &t("bots.det.h24_sub"));
    h += &format!("<div class=\"bt-chart\" data-chart=\"{}\"></div>", esc(&id));
    h += &legend(&[(GREEN, labels[0].clone()), (MUT, t("bots.det.pending")), (VIOLET, labels[2].clone()), (RED, labels[3].clone())]);
    h += &head("bots.det.sites", &t("bots.det.sites_sub"));
    let sites = d.g("sites24").arr();
    h += &if sites.is_empty() {
        empty(&te("bots.det.no_req24"))
    } else {
        let more = |r: &Value| {
            let err = |k: &str, n: &str| if r.g(k).f() != 0.0 { format!("· {n} {} ", fmt(r.g(k))) } else { String::new() };
            format!("<span class=\"mut small\">{}{}· {}</span>", err("s4", "4xx"), err("s5", "5xx"), mb(r.g("bytes")))
        };
        hbars(sites.iter().take(12).map(|r| (r.g("site").text(), r.g("n").f(), more(r))).collect())
    };
    let seen = tf("bots.det.seen", &[("a", &dtf(d.g("first_seen"))), ("b", &ago(d.g("last_seen")))]);
    h += &head("bots.det.history", &seen);
    let days: String = d
        .g("days")
        .arr()
        .iter()
        .take(14)
        .map(|x| {
            format!(
                "<tr><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num c-ok\">{}</td><td class=\"num {}\">{}</td></tr>",
                ev(x.g("day")),
                fmt(x.g("n")),
                fmt(x.g("ips")),
                fmt(x.g("ver_ips")),
                if x.g("fake_ips").on() { "c-rl" } else { "mut" },
                fmt(x.g("fake_ips"))
            )
        })
        .collect();
    h + &if days.is_empty() { empty(&te("bots.det.no_history")) } else { table(" compact", &["", "80px", "64px", "64px", "64px"], "bots.h.day|#bots.h.req|#IP|#bots.h.real|#bots.c.fake", &days) }
}
fn info_col(ov: &Value, d: &Value) -> String {
    let load = |v: &Value| format!("{} · {} · {}", reqs(v.g("n")), mb(v.g("bytes")), sec(v.g("ms")));
    let avg = if d.g("n").on() { msf(d.g("ms").f() / d.g("n").f()) } else { "—".into() };
    let mut h = head("bots.h.load", "");
    h += &kv(&[(tf("bots.c.last_min", &[("n", &minutes(ov))]), load(d)), (t("bots.det.h24_l"), load(d.g("d24"))), (t("bots.det.avg"), avg)]);

    let u = d.g("ua_cat");
    let or_none = |s: String| if s.is_empty() { "—".into() } else { esc(s) };
    let sub = if u.g("sub").on() { format!(" / {}", esc(sub_label(u.g("sub").s()))) } else { String::new() };
    let op = if u.g("op").on() { u.g("op") } else { d.g("op") };
    h += &head("bots.det.ua_map", "");
    h += &kv(&[(t("bots.det.cat"), or_none(cat_label(u.g("cat").s())) + &sub), (t("bots.det.fam"), or_none(fam_label(u.g("fam").s()))), (t("bots.det.op"), or_none(op.text()))]);
    let doc = if d.g("doc").on() { format!("<a class=\"btn xs ghost\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">{}</a>", ev(d.g("doc")), t("bots.det.doc")) } else { String::new() };
    h += &format!("<div class=\"bt-acts\"><button type=\"button\" class=\"btn xs\" data-uatab=\"{}\">{}</button> {doc}</div>", ev(u.g("cat")), t("bots.det.ua_open"));
    let uas: String = d.g("uas").arr().iter().take(5).map(|x| format!("<li title=\"{0}\">{1} × {0}</li>", ev(x.g("ua")), fmt(x.g("n")))).collect();
    if !uas.is_empty() {
        h += &format!("<ul class=\"ua-samples\">{uas}</ul>");
    }

    let c = d.g("cfg");
    let none = || t("bots.c.none");
    let hosts: Vec<String> = c.g("hosts").entries().iter().map(|(x, p)| format!("{}: {}", esc(x), esc(host_pol(p.s())))).collect();
    let rate = if c.g("rl").f() != 0.0 { format!("{} {}", tf("bots.c.rpm", &[("v", &fmt(c.g("rl")))]), t(if c.g("rl_scope").s() == "site" { "bots.det.per_site" } else { "bots.det.total" })) } else { none() };
    let paths: Vec<String> = paths_list(c.g("paths")).iter().map(esc).collect();
    let sched = c.g("sched");
    let times = if sched.g("on").on() {
        let now = if d.g("sched_blocked").on() { format!(" · <span class=\"c-deny\">{}</span>", t("bots.det.now403")) } else { format!(" {}", t("bots.det.now_ok")) };
        format!("{} ({}){now}", esc(windows(sched)), ev(sched.g("tz")))
    } else {
        none()
    };
    let mut l = vec![
        (t("bots.feat.host"), if hosts.is_empty() { "—".into() } else { hosts.join(", ") }),
        (t("bots.det.rl"), format!("{rate} · {}", t(if d.g("rl_exempt").on() { "bots.det.exempt" } else { "bots.det.not_exempt" }))),
        (t("bots.det.paths"), if paths.is_empty() { none() } else { paths.join("<br>") }),
        (t("bots.feat.sched"), times),
    ];
    if d.g("verifiable").on() {
        let fake = c.g("fake").s();
        let then = if fake == "inherit" { format!(" → {}", esc(fake_name(d.g("fake_policy").s()))) } else { String::new() };
        l.push((t("bots.det.fake"), esc(fake_name(fake)) + &then));
    }
    h += &format!("<h5>{} {}</h5>{}", t("bots.det.settings"), cfg_button(d.g("key")), kv(&l));
    let viol = d.g("robots_viol").arr();
    if !viol.is_empty() {
        h += &(head("bots.det.viol", &t("bots.c.d7")) + &hbars_of(viol, "site"));
    }

    let ips = d.g("ips").arr();
    h += &head("bots.det.ips", &format!("{} · {}", tf("bots.c.last_min", &[("n", &60)]), fmt(ips.len())));
    if ips.is_empty() {
        return h + &empty(&te("bots.det.no_req60"));
    }
    let rows: String = ips
        .iter()
        .take(40)
        .map(|x| {
            let (state, ban) = match x.g("verified").as_bool() {
                Some(true) => ("<span class=\"botbadge ok\">", String::new()),
                Some(false) => ("<span class=\"botbadge fake\">", format!("<button type=\"button\" class=\"btn xs danger\" data-do=\"ban\" data-ip=\"{}\">{}</button>", ev(x.g("ip")), t("bots.c.ban"))),
                None => ("<span class=\"botbadge\">", String::new()),
            };
            let word = t(match x.g("verified").as_bool() {
                Some(true) => "bots.c.real",
                Some(false) => "bots.c.fake_b",
                None => "bots.c.pending_b",
            });
            let asn = x.g("asn").s();
            format!(
                "<tr><td class=\"clip\">{} <span class=\"mut small\">{}</span></td><td>{state}{word}</span></td><td title=\"{}\">{}</td><td class=\"num\">{}</td><td class=\"r\">{ban}</td></tr>",
                ip_link(x.g("ip").s()),
                esc(if asn == "-" { "" } else { asn }),
                esc(cc_name(x.g("cc").s())),
                ev(x.g("cc")),
                fmt(x.g("n"))
            )
        })
        .collect();
    h + &table(" compact", &["", "84px", "52px", "64px", "72px"], "IP|bots.h.verify|bots.h.cc|#bots.h.req|", &rows)
}

// ---------- policy ----------
pub async fn set_policy(name: String, pol: String) {
    let ov = s().get("ov");
    if ov.g("bots").arr().iter().find(|b| b.g("name").s() == name).is_none_or(|b| b.g("policy").s() == pol) {
        return;
    }
    let sure = match pol.as_str() {
        "deny" => confirm_box(&tf("bots.c.deny_q", &[("b", &name)]), &format!("<p>{}</p>", tf("bots.set.deny_body", &[("b", &esc(&name))])), &t("bots.pol.deny"), true).await,
        "challenge" => confirm_box(&tf("bots.set.chal_q", &[("b", &name)]), &format!("<p>{}</p>", t("bots.set.chal_body")), "Challenge", false).await,
        _ => true,
    };
    if !sure {
        return;
    }
    let r = match post("/api/bots/policy", &json!({ "name": name, "policy": pol })).await {
        Ok(r) => r,
        Err(e) => return toast_err(&e.message),
    };
    // "ok: false" with a policy: it was saved, but HAProxy did not take it over
    let half = r.g("ok") == &Value::Bool(false);
    if !r.on() || (half && !r.g("policy").on()) {
        return toast_err(&if r.g("err").on() { r.g("err").text() } else { t("bots.c.err_save") });
    }
    set(|s| {
        if let Some(l) = s.data.get_mut("ov").and_then(|ov| Rc::make_mut(ov).get_mut("bots")).and_then(Value::as_array_mut) {
            for b in l.iter_mut().filter(|b| b.g("name").s() == name) {
                b["policy"] = pol.as_str().into()
            }
        }
    });
    render();
    paint_banner();
    let done = format!("{name}: {}", pol_name(&pol));
    if half { toast_err(&format!("{done} ({})", r.g("err").text())) } else { toast(&done) }
    emit("botpolicy", &json!({ "name": name, "policy": pol }))
}
