//! Fake bots (addresses that only claim to be one) and the crawl budget of a bot.
use super::table::hbars_of;
use super::*;

// ---------- fake bots ----------
fn free(r: &&Value) -> bool {
    !r.g("protected").on() && !r.g("banned").on()
}
/// Addresses that can still be banned, at most `max`.
pub fn bannable(max: usize) -> Vec<String> {
    s().get("sahte").g("ips").arr().iter().filter(free).take(max).map(|r| r.g("ip").text()).collect()
}
fn asn_cell(asn: &str, name: &str) -> String {
    if asn.is_empty() || asn == "-" {
        return DASH.into();
    }
    let name = if name.is_empty() { String::new() } else { format!(" <span class=\"mut small\" title=\"{0}\">{0}</span>", esc(name)) };
    format!("<button type=\"button\" class=\"cclink mono\" data-asn=\"{0}\">{0}</button>{name}", esc(asn))
}
fn protected() -> String {
    tag(&t("bots.fk.protected"), "prot", "")
}
fn fake_row(s: &S, r: &Value) -> String {
    let ip = r.g("ip").s();
    let handled = r.g("handled").s();
    let status = if r.g("protected").on() {
        protected()
    } else if r.g("banned").on() {
        if r.g("rule").s() == "challenge" { tag("challenge", "chal", "") } else { tag(&t("bots.fk.banned"), "deny", "") }
    } else if !handled.is_empty() && handled != "tag" {
        tag(&fake_name(handled), "chal", "")
    } else {
        format!("<button type=\"button\" class=\"btn xs danger\" data-do=\"ban\" data-ip=\"{}\">{}</button>", esc(ip), t("bots.c.ban"))
    };
    format!(
        "<tr class=\"fakebot\"><td><input type=\"checkbox\" data-fip=\"{0}\"{1}{2} aria-label=\"{3}\"></td><td class=\"clip\">{4}</td><td class=\"clip\">{5}</td><td class=\"clip\">{6}</td><td title=\"{7}\">{8}</td><td class=\"num\">{9}</td><td title=\"{10}\">{11}</td><td>{status}</td></tr>",
        esc(ip),
        when(s.marked.contains(ip), " checked"),
        when(!free(&r), " disabled"),
        tf("bots.fk.sel", &[("b", &esc(ip))]),
        ip_link(ip),
        ev(r.g("bot")),
        asn_cell(r.g("asn").s(), r.g("asn_name").s()),
        esc(cc_name(r.g("cc").s())),
        ev(r.g("cc")),
        fmt(r.g("n")),
        esc(dtf(r.g("last"))),
        esc(ago(r.g("last")))
    )
}
fn fake_asn_row(a: &Value) -> String {
    let (asn, bots) = (a.g("asn").s(), esc(join(a.g("bots").arr(), ", ")));
    let act = if a.g("protected").on() || asn == "-" {
        protected()
    } else {
        format!("<button type=\"button\" class=\"btn xs warn\" data-do=\"ban\" data-kind=\"asn\" data-value=\"{}\" data-name=\"{}\" data-action=\"challenge\" title=\"{}\">Challenge</button>", esc(asn), ev(a.g("name")), t("bots.fk.asn_tip"))
    };
    format!(
        "<tr><td class=\"clip\" title=\"{bots}\">{}<div class=\"mut small clip\">{bots} · {}</div></td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"r\">{act}</td></tr>",
        asn_cell(asn, a.g("name").s()),
        ev(a.g("cc")),
        fmt(a.g("ips")),
        fmt(a.g("n"))
    )
}
pub fn fakes() {
    let s = s();
    let d = s.get("sahte");
    let (ips, marked, open) = (d.g("ips").arr(), s.marked.len(), bannable(usize::MAX).len());
    // a redraw keeps what was chosen for the ban and the place in the list
    let old = |id: &str, miss: &str| bx(id).map(|x| x.val()).unwrap_or_else(|| miss.into());
    let (dur, act) = (old("bt-fdur", "24h"), old("bt-fact", "deny"));
    let scroll = bx("bt-flist").map_or(0, |x| x.scroll_top());
    let hours: String = [24, 72, 168].iter().map(|h| format!("<button type=\"button\" data-fh=\"{h}\" class=\"{}\">{}</button>", when(s.fake_hours == *h, "on"), if *h == 168 { t("bots.c.d7") } else { format!("{h} {}", unit("h")) })).collect();
    let chips: Vec<String> = d.g("by_bot").arr().iter().map(|x| format!("<span class=\"chip\">{} · {} IP</span>", ev(x.g("bot")), fmt(x.g("ips")))).collect();
    let rows: String = ips.iter().take(800).map(|r| fake_row(&s, r)).collect();
    let list = if rows.is_empty() {
        empty(&te("bots.fk.none"))
    } else {
        format!(
            "<table class=\"tbl compact\">{}<thead><tr><th><input type=\"checkbox\" data-fall{} aria-label=\"{}\"></th>{}</tr></thead><tbody>{rows}</tbody></table>",
            cols(&["28px", "18%", "15%", "22%", "48px", "64px", "78px", "96px"]),
            when(open > 0 && bannable(800).iter().all(|ip| s.marked.contains(ip)), " checked"),
            t("bots.fk.sel_all"),
            ths("IP|bots.h.mimic|ASN|bots.h.cc|#bots.h.req|bots.h.last|bots.h.status")
        )
    };
    let asns: String = d.g("asns").arr().iter().map(fake_asn_row).collect();
    let asns = if asns.is_empty() {
        no_data()
    } else {
        format!("<table class=\"tbl compact\" style=\"table-layout:fixed;width:100%\">{}<thead><tr>{}</tr></thead><tbody>{asns}</tbody></table>", cols(&["", "44px", "60px", "84px"]), ths("ASN|#IP|#bots.h.req|"))
    };
    put(
        "bt-s-sahte",
        &format!(
            r#"<div class="panel"><div class="ph wrap"><h3>{title}</h3><span class="sub">{sub}</span><span class="sp"></span><div class="seg sm" role="group" aria-label="{period}">{hours}</div></div>
<div class="pb bt-chips">{chips}<span class="sp"></span><span class="mut small">{total} IP · {reqs}</span></div></div>
<div class="cols-2-1"><div class="panel"><div class="ph wrap"><h3>{l_ips}</h3><span class="sub">{click}</span><span class="sp"></span>
<select class="in sm" id="bt-fdur" aria-label="{l_dur}">{durs}</select>
<select class="in sm" id="bt-fact" aria-label="{l_act}"><option value="deny">{deny}</option><option value="challenge"{is_chal}>Challenge</option></select>
<button type="button" class="btn xs danger" data-fban="sel"{no_sel}>{ban_sel}</button> <button type="button" class="btn xs danger" data-fban="all"{no_all}>{ban_all}</button></div>
<div class="tablewrap tall" id="bt-flist">{list}</div></div>
<div class="panel"><div class="ph"><h3>{l_asns}</h3><span class="sub">{asns_sub}</span></div><div class="tablewrap tall" style="overflow-x:hidden">{asns}</div></div></div>"#,
            title = t("bots.sub.fakes"),
            sub = t("bots.fk.sub"),
            period = t("bots.c.period"),
            chips = if chips.is_empty() { format!("<span class=\"mut\">{}</span>", t("bots.fk.none_seen")) } else { chips.join(" ") },
            total = fmt(d.g("total_ips")),
            reqs = reqs(d.g("total_n")),
            l_ips = t("bots.det.ips"),
            click = t("bots.fk.click"),
            l_dur = t("bots.fk.ban_dur"),
            durs = dur_options(&dur),
            l_act = t("bots.fk.action"),
            deny = t("bots.pol.deny403"),
            is_chal = when(act == "challenge", " selected"),
            no_sel = when(marked == 0, " disabled"),
            ban_sel = tf("bots.fk.ban_sel", &[("n", &marked), ("v", &fmt(marked))]),
            no_all = when(open == 0, " disabled"),
            ban_all = tf("bots.fk.ban_all", &[("v", &fmt(open))]),
            l_asns = t("bots.fk.asns"),
            asns_sub = t("bots.fk.asns_sub"),
        ),
    );
    if let Some(x) = bx("bt-flist") {
        x.set_scroll_top(scroll)
    }
}
/// Bans the marked addresses, or every one that is still free.
pub async fn ban(everyone: bool) {
    let s = s();
    let mut ips = bannable(usize::MAX);
    if !everyone {
        ips.retain(|ip| s.marked.contains(ip));
    }
    let (Some(act), Some(dur)) = (bx("bt-fact").map(|x| x.val()), bx("bt-fdur").map(|x| x.val())) else { return };
    if ips.is_empty() {
        return;
    }
    let n = ips.len();
    let q = tf(if act == "challenge" { "bots.fk.q_chal" } else { "bots.fk.q_ban" }, &[("n", &n), ("v", &fmt(n))]);
    let body = format!("<p>{}</p><p class=\"mut small\">{}{}</p>", t("bots.fk.q_body"), esc(ips[..n.min(30)].join("  ")), when(n > 30, " …"));
    if !confirm_box(&q, &body, &t("bots.fk.apply"), act == "deny").await {
        return;
    }
    let r = match post("/api/bots/fakes/ban", &json!({ "ips": ips, "action": act, "duration": dur })).await {
        Ok(r) => r,
        Err(e) => return toast_err(&e.message),
    };
    if !r.on() || r.g("ok") == &Value::Bool(false) {
        let why = [r.g("err"), r.g("errors").at(0)].into_iter().find(|x| x.on()).map(|x| x.text());
        return toast_err(&why.unwrap_or_else(|| t("bots.fk.err")));
    }
    let skipped = r.g("skipped").arr().len();
    let rest = if skipped > 0 { format!(" · {}", tf("bots.fk.skipped", &[("v", &fmt(skipped))])) } else { String::new() };
    toast(&(tf("bots.fk.added", &[("n", &r.g("added").f()), ("v", &fmt(r.g("added")))]) + &rest));
    set(|s| s.marked.clear());
    emit("banned", &json!({}));
    load("sahte")
}

// ---------- crawl budget ----------
fn seen(ov: &Value) -> Vec<&Value> {
    ov.g("bots").arr().iter().filter(|b| b.g("n").f() > 0.0).collect()
}
/// The chosen bot, or the first one seen when it sent nothing; "" without any.
pub fn crawl_bot() -> String {
    let s = s();
    let ov = s.get("ov");
    let l = seen(&ov);
    let bot = l.iter().find(|b| b.g("name").s() == s.crawl_bot).or(l.first()).map(|b| b.g("name").text()).unwrap_or_default();
    set(|s| s.crawl_bot = bot.clone());
    bot
}
fn picks(l: impl Iterator<Item = (String, String)>, cur: &str) -> String {
    l.map(|(v, n)| format!("<option value=\"{0}\"{1}>{0} ({n})</option>", esc(&v), when(v == cur, " selected"))).collect()
}
pub fn crawl() {
    let s = s();
    let (ov, d) = (s.get("ov"), s.get("butce"));
    if s.crawl_bot.is_empty() {
        return put("bt-s-butce", &empty(&te("bots.crawl.no_bot")));
    }
    let bots = seen(&ov);
    let bot = bots.iter().find(|b| b.g("name").s() == s.crawl_bot).copied().unwrap_or(&Value::Null);
    let n = d.g("n").f();
    let names = picks(bots.iter().map(|b| (b.g("name").text(), fmt(b.g("n")))), &s.crawl_bot);
    let sites = picks(bot.g("hosts").arr().iter().map(|h| (h.g("site").text(), fmt(h.g("n")))), &s.crawl_site);
    put(
        "bt-s-butce",
        &format!(
            r#"<div class="panel"><div class="ph wrap"><h3>{}</h3><span class="sub">{}</span><span class="sp"></span>
<label class="lbl" for="bt-cbot">Bot</label><select class="in sm" id="bt-cbot">{names}</select>
<label class="lbl" for="bt-csite">Site</label><select class="in sm" id="bt-csite"><option value="">{}</option>{sites}</select></div>{}</div>{}"#,
            t("bots.sub.budget"),
            tf("bots.crawl.sub", &[("n", &state().m)]),
            t("bots.crawl.all_sites"),
            if n != 0.0 { format!("<div class=\"readouts bt-cro\">{}</div>", crawl_cards(&d, n)) } else { empty(&te("bots.crawl.empty")) },
            if n != 0.0 { crawl_lists(&d, s.crawl_site.is_empty()) } else { String::new() }
        ),
    )
}
fn crawl_cards(d: &Value, n: f64) -> String {
    let (st, pc) = (d.g("status"), d.g("pct"));
    let part = |k: &str| st.g(k).f() / n;
    let p = |k: &str| pct(100.0 * part(k));
    let warn = |on: bool| when(on, "warn");
    let card = |k: &str, v: String, sub: String, cls: &str| readout(&if k.starts_with("bots.") { t(k) } else { k.into() }, &v, &sub, cls);
    let num = |k: &str, key: &str| tf(key, &[("n", &d.g(k).f()), ("v", &fmt(d.g(k)))]);
    let gone = st.g("404").f() + st.g("410").f();
    [
        card("bots.h.req", fmt(n), num("unique", "bots.crawl.unique"), ""),
        card("bots.crawl.dup", pct(d.g("dup_pct")), num("dup", "bots.crawl.dup_s"), warn(d.g("dup_pct").f() > 30.0)),
        card("bots.crawl.filter", pct(pc.g("filter")), t("bots.crawl.filter_s"), warn(pc.g("filter").f() > 25.0)),
        card("bots.crawl.search", pct(pc.g("search")), "/ara, ?q= …".into(), warn(pc.g("search").f() > 10.0)),
        card("bots.crawl.paging", pct(pc.g("page")), "?page=, /sayfa/N".into(), ""),
        card("404 / 410", format!("{} · {}", p("404"), p("410")), reqs(&json!(gone)), warn(part("404") > 0.1)),
        card("301 / 302", format!("{} · {}", p("301"), p("302")), t("bots.crawl.redirect"), warn(part("301") + part("302") > 0.2)),
        card("5xx", p("5xx"), reqs(st.g("5xx")), when(st.g("5xx").f() != 0.0, "bad")),
        card("bots.ro.blocked", pct(pc.g("blocked")), reqs(d.g("counts").g("blocked")), ""),
        card("bots.crawl.static", pct(pc.g("static")), t("bots.crawl.static_s"), ""),
        card("bots.h.load", mb(d.g("bytes")), format!("{} · {}", sec(d.g("ms")), tf("bots.crawl.avg", &[("v", &sec(d.g("avg_ms")))])), ""),
        card("2xx", p("2xx"), t("bots.c.ok"), ""),
    ]
    .concat()
}
fn crawl_lists(d: &Value, every_site: bool) -> String {
    let c = |v: &Value, bad: &'static str| if v.on() { bad } else { "mut" };
    let rows: String = d
        .g("top_paths")
        .arr()
        .iter()
        .map(|r| {
            format!(
                "<tr><td class=\"clip mono\" title=\"{0}\">{0}</td><td class=\"num\">{1}</td><td class=\"num {2}\">{3}</td><td class=\"num {4}\">{5}</td><td class=\"num mut\">{6}</td><td class=\"num {7}\">{8}</td></tr>",
                ev(r.g("path")),
                fmt(r.g("n")),
                when(r.g("variants").f() > 20.0, "c-chal"),
                fmt(r.g("variants")),
                c(r.g("s404"), "c-deny"),
                fmt(r.g("s404")),
                fmt(r.g("s3")),
                c(r.g("s5"), "c-e5"),
                fmt(r.g("s5"))
            )
        })
        .collect();
    let side = |title: &str, l: &[Value], name: &str, none: &str| {
        let body = if l.is_empty() { format!("<span class=\"mut\">{}</span>", t(none)) } else { hbars_of(l, name) };
        format!("<div class=\"panel\"><div class=\"ph\"><h3>{}</h3></div><div class=\"pb\">{body}</div></div>", t(title))
    };
    let (dup, sites) = (d.g("top_dup").arr(), d.g("sites").arr());
    format!(
        "<div class=\"cols-2-1\"><div class=\"panel\"><div class=\"ph\"><h3>{}</h3><span class=\"sub\">{}</span></div><div class=\"tablewrap\">{}</div></div><div class=\"tx-col\">{}{}{}</div></div>",
        t("bots.crawl.top"),
        t("bots.crawl.top_sub"),
        table(" compact", &["", "64px", "64px", "52px", "52px", "52px"], "bots.h.path|#bots.h.req|#bots.crawl.variant|#404|#3xx|#5xx", &rows),
        side("bots.crawl.rep", &dup[..dup.len().min(10)], "url", "bots.crawl.no_rep"),
        side("bots.crawl.params", d.g("params").arr(), "k", "bots.crawl.no_params"),
        if every_site && sites.len() > 1 { side("bots.crawl.by_site", sites, "site", "bots.c.no_data") } else { String::new() }
    )
}
