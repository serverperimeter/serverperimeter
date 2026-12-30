//! The page itself: header, range bar, main sections, comparison, events, and their repaints.
use super::behave::{client_html, deep_html, fam, forensic_html};
use super::charts::{days_html, full_html, seconds, timeline};
use super::decide::{decisions_html, effect_html, ref_html, score_html, sim_html};
use super::history::hist_html;
use super::html::*;
use super::net::{asn_hist_html, ident_html, prefix_html, shared_html, v6_html};
use super::{live, nav, root_el, st, vis, Page};
use crate::i18n::has;
use crate::prelude::*;
use crate::pro;
use crate::ua::{cat_label, sus_label, BROWSER_CAT, FAKE_CAT};

// ---------- repaints of single parts ----------
fn paint(sel: &str, html: String) {
    if let Some(b) = find(sel) {
        b.html(&html)
    }
}
pub fn paint_ident() {
    let s = st();
    if s.p.is_some() {
        paint("#ipp-ident", ident_html(&s))
    }
}
pub fn paint_days() {
    paint("#ipp-days", days_html(&st()))
}
pub fn paint_hist() {
    paint("#ipp-hist", hist_html(&st()))
}
pub fn paint_vs() {
    paint("#ipp-vs", vs_html(&st()))
}
pub fn paint_events() {
    paint("#ipp-ev", events_html(&st()))
}
/// Note, watch and score: they come from the same requests.
pub fn paint_note() {
    let s = st();
    if s.p.is_some() {
        if let Some(b) = root_el().q(".ipp-score") {
            b.e().set_outer_html(&score_html(&s))
        }
    }
    paint("#ipp-notebar", note_html(&s))
}
/// The chosen minute beside the filter.
pub fn paint_minute() {
    let s = st();
    let Some(at) = s.ev_min else { return paint("#ipp-minf", String::new()) };
    let m = val(&s.min_evs);
    let label = if s.range.archive() {
        format!("{} · {}", dtf(at), spanf(m.g("w")))
    } else {
        let n = if m.on() {
            let cut = if m.g("truncated").on() { format!(" {}", t("ip.ev.last2000")) } else { String::new() };
            tx!("ip.u.ev", n = m.g("total").f(), v = fmt(m.g("total"))) + &cut
        } else {
            t("ip.load.lower")
        };
        format!("{} · {n}", tx!("ip.ev.minute", v = hm(at)))
    };
    paint("#ipp-minf", format!("{} <button class=\"btn xs ghost\" data-act=\"minclear\">{}</button>", tag("prot", label), t("ip.ev.clear")))
}

// ---------- header ----------
fn tab_links(p: &Value) -> String {
    let mut l: Vec<(String, String)> = vec![
        (t("ip.tab.rules"), "/#kurallar".into()),
        (t("ip.tab.order"), "/#sira".into()),
        (t("ip.tab.urlguard"), "/#urlguard".into()),
        (t("ip.tab.history"), "/#gecmis".into()),
    ];
    for u in p.g("forensics").g("ua_parse").arr().iter().take(2).filter(|u| u.g("pid").on()) {
        l.push((tx!("ip.tab.ua", v = or(&fam(u.g("fam")), "?"), m = u.g("major").text()), format!("/#ua?sub=grup&p={}", encode(&u.g("pid").text()))));
    }
    if p.g("bot").g("claimed").on() {
        l.push((tx!("ip.tab.bots", v = p.g("bot").g("claimed").text()), "/#botlar".into()));
    }
    pro::ip::add_links(&mut l, p);
    join(&l, "", |(l, u)| format!("<a class=\"btn xs ghost\" href=\"{u}\" target=\"hpm_main\">{} ↗</a>", esc(l)))
}
fn note_html(s: &Page) -> String {
    let (n, w) = (val(&s.note), val(&s.watch).g("watch"));
    if !n.on() {
        return String::new();
    }
    let tags = join(n.g("tags").arr(), "", |x| tag("prot", ev(x)));
    let text = if n.g("note").on() {
        format!("<span class=\"small\">{}</span>", ev(n.g("note")))
    } else if tags.is_empty() {
        format!("<span class=\"mut small\">{}</span>", t("ip.nt.none"))
    } else {
        String::new()
    };
    let watched = if w.on() {
        let rpm = if w.g("rpm").on() { format!(" · ≥{}/{}", fmt(w.g("rpm")), unit("min")) } else { String::new() };
        let ret = if w.g("on_return").on() { format!(" · {}", t("ip.nt.on_return")) } else { String::new() };
        format!("<span class=\"tag chal\" title=\"{}\">{}{rpm}{ret}</span>", t("ip.nt.tg"), t("ip.nt.watched"))
    } else {
        String::new()
    };
    format!(
        "<div class=\"ipp-note-bar\">{tags}{text}
    <button class=\"btn xs ghost\" data-act=\"note\">{}</button>
    {watched}
    <button class=\"btn xs ghost\" data-act=\"watch\">{}</button></div>",
        t(if n.g("note").on() || !tags.is_empty() { "ip.w.edit" } else { "ip.nt.add" }),
        t(if w.on() { "ip.nt.watch_edit" } else { "ip.nt.watch_add" })
    )
}
fn header(s: &Page) -> String {
    let p = val(&s.p);
    let ad = p.g("context").g("addr");
    let rules = p.g("rules").arr();
    let mut tags = String::new();
    if ad.g("loopback").on() {
        tags += &tag("prot", "loopback")
    } else if ad.g("private").on() {
        tags += &tag("prot", t("ip.hd.private"))
    } else if ad.g("reserved").on() {
        tags += &tag("prot", t("ip.hd.reserved"))
    }
    if p.g("self").on() {
        tags += &tag("prot", t("ip.hd.self"))
    }
    let locked = p.g("protected").on();
    if locked {
        tags += &format!("<span class=\"tag prot\" title=\"{}\">{}</span>", t("ip.hd.prot_tip"), t("ip.w.protected"))
    }
    if p.g("whitelisted").on() {
        tags += &tag("ok", "whitelist")
    }
    if p.g("rdns_allowed").on() {
        tags += &tag("ok", t("ip.hd.rdns_ok"))
    }
    if p.g("abuse_listed").on() {
        tags += &tag("deny", t("ip.hd.abuse"))
    }
    let m = p.g("map_state");
    if m.on() {
        tags += &format!("<span class=\"tag deny\" title=\"{}\">{}: {}</span>", t("ip.dec.map"), ev(m.g("map")), ev(m.g("value")))
    }
    if !rules.is_empty() {
        tags += &tag("deny", tx!("ip.hd.n_rules", n = rules.len()))
    }
    let c = p.g("class");
    let class = if c.g("label").on() {
        let k = format!("live.net.kind.{}", c.g("k").text());
        format!("<span class=\"tag\" title=\"{}\">{}</span>", ev(c.g("why")), if has(&k) { te(&k) } else { ev(c.g("label")) })
    } else {
        String::new()
    };
    let asn = Some(p.g("asn").s()).filter(|a| !matches!(*a, "" | "-"));
    let mut acts = String::new();
    if !locked {
        acts += &format!(
            "<button class=\"btn danger\" data-act=\"ban\" data-scope=\"ip\" title=\"{}: b\">{}</button>
      <button class=\"btn danger\" data-act=\"ban\" data-scope=\"net\">{}</button>
      <button class=\"btn warn\" data-act=\"chal\">Challenge</button>",
            t("ip.key.short"),
            t("ip.key.ban"),
            tx!("ip.hd.ban_net", v = if p.g("version").i() == 6 { "/64" } else { "/24" })
        );
        if let Some(a) = asn.filter(|a| !is_protected_asn(a)) {
            acts += &format!("<button class=\"btn danger\" data-act=\"asn\">{}</button>", tx!("ip.hd.ban_asn", v = esc(a)))
        }
        if !p.g("whitelisted").on() {
            acts += &format!("<button class=\"btn ok\" data-act=\"wl\">{}</button>", t("ip.key.wl"))
        }
    }
    for r in rules {
        let v = ev(r.g("value"));
        acts += &format!("<button class=\"btn ok\" data-unban=\"{}\" data-label=\"{v}\">{} {v} · {}</button>", ev(r.g("id")), esc(rule_name(r.g("action"))), t("ip.w.remove_l"));
    }
    let net = asn
        .map(|a| {
            let n = p.g("asn_ips_60m");
            format!("<span><b>{}</b> {} {}</span>", esc(a), ev(p.g("asn_name")), mut_(format!("· {}", tx!("ip.hd.asn_ips", n = n.f(), v = fmt(n)))))
        })
        .unwrap_or_default();
    let ab = p.g("abuse");
    let abuse = if ab.on() {
        let sc = ab.g("score").f();
        format!(
            "<span class=\"abuse {}\">AbuseIPDB {}/100 · {}</span>",
            if sc >= 50.0 { "hi" } else if sc >= 10.0 { "mid" } else { "" },
            fmt(ab.g("score")),
            tx!("ip.hd.reports", n = ab.g("reports").f(), v = fmt(ab.g("reports")))
        )
    } else {
        String::new()
    };
    let vs = val(&s.vs);
    format!(
        "<header class=\"ipp-head\">
    <div class=\"ipp-title\"><h1 class=\"mono\">{ip}</h1>{class}{tags}</div>
    <div class=\"ipp-meta\">
      <span><b>{cc}</b> {country}</span>
      {net}
      <span class=\"mut\">rDNS:</span> <span class=\"mono\">{rdns}</span>
      {abuse}
      {bot}
    </div>
    <div class=\"ipp-acts\">{acts}
      <a class=\"btn\" href=\"/#canli?q={u}\" target=\"hpm_main\">{l_live} ↗</a>
      <a class=\"btn\" href=\"/#gecmis?ip={u}\" target=\"hpm_main\">{l_hist} ↗</a>
      <a class=\"btn ghost\" href=\"https://ipinfo.io/{u}\" target=\"hpm_ipinfo\" rel=\"noreferrer noopener\" referrerpolicy=\"no-referrer\">ipinfo.io ↗</a>
      <span class=\"ipp-sp\"></span>
      <label class=\"chk\"><input type=\"checkbox\" id=\"ipp-auto\"{auto}> {l_auto}</label>
      <button class=\"btn\" data-act=\"reload\" title=\"{l_short}: r\">{l_refresh}</button>
      <span class=\"mut small\">{at}</span>
    </div>
    <div class=\"ipp-acts ipp-tools\">
      <div id=\"ipp-notebar\">{note}</div><span class=\"ipp-sp\"></span>
      <form class=\"ipp-vsf\" data-vsform><input class=\"in sm\" name=\"vs\" placeholder=\"{l_vs_ph}\" value=\"{vs}\"><button class=\"btn xs\">{l_vs}</button></form>
      <span class=\"mut small\">{l_export}:</span><button class=\"btn xs ghost\" data-act=\"exp\" data-v=\"csv\">CSV</button><button class=\"btn xs ghost\" data-act=\"exp\" data-v=\"json\">JSON</button><button class=\"btn xs ghost\" data-act=\"exp\" data-v=\"md\">{l_md}</button>
      <button class=\"btn xs ghost\" data-act=\"copylink\">{l_copy}</button><button class=\"btn xs ghost\" data-act=\"keys\" title=\"?\">{l_keys}</button>
      <label class=\"chk small\"><input type=\"checkbox\" data-sumtog{sum}> {l_sum}</label>
      <button class=\"btn xs ghost\" data-act=\"print\" title=\"{l_print_tip}\">{l_print}</button>
    </div>
    <div class=\"ipp-tools ipp-tablinks\"><span class=\"mut small\">{l_open}:</span>{links}</div>
  </header>",
        ip = ev(p.g("ip")),
        cc = ev(p.g("cc")),
        country = esc(cc_name(p.g("cc").s())),
        rdns = ev_dash(p.g("rdns")),
        bot = bot_badge(p.g("bot")),
        u = encode(p.g("ip").s()),
        l_live = t("ip.hd.live"),
        l_hist = t("ip.hd.hist"),
        auto = if live::auto_on() { " checked" } else { "" },
        l_auto = t("ip.hd.auto"),
        l_short = t("ip.key.short"),
        l_refresh = t("ip.w.refresh"),
        at = dtfull(p.g("generated")),
        note = note_html(s),
        l_vs_ph = t("ip.hd.vs_ph"),
        vs = if vs.g("err").on() { String::new() } else { ev(vs.g("ip")) },
        l_vs = t("ip.hd.vs"),
        l_export = t("ip.hd.export"),
        l_md = t("ip.hd.md"),
        l_copy = t("ip.hd.copy"),
        l_keys = t("ip.key.keys"),
        sum = if nav::summary() { " checked" } else { "" },
        l_sum = t("ip.nav.summary"),
        l_print_tip = t("ip.hd.print_tip"),
        l_print = t("ip.hd.print"),
        l_open = t("ip.hd.open_in"),
        links = tab_links(p),
    )
}

pub fn range_title(s: &Page) -> String {
    if !s.range.archive() {
        return tx!("ip.range.last", m = s.range.m);
    }
    if s.range.label.is_empty() { t("ip.range.arch") } else { s.range.label.clone() }
}
fn range_bar(s: &Page) -> String {
    let r = &s.range;
    let cur = if !r.archive() { r.m.to_string() } else { or(&r.key, "date").to_string() };
    let min = |m: &str| (m.to_string(), format!("{m} {}", unit("min")));
    let list = [min("5"), min("15"), min("60"), ("24h".into(), t("ip.range.h24")), ("7d".into(), tx!("core.unit.days", n = 7))];
    let btns = join(&list, "", |(k, l)| format!("<button type=\"button\" data-range=\"{k}\" class=\"{}\">{l}</button>", if *k == cur { "on" } else { "" }));
    let a = val(&s.p).g("archive");
    let info = if r.archive() && a.on() {
        let (n, part) = (a.g("n"), a.g("truncated").on());
        let part_txt = if part { format!(" {}", tx!("ip.range.partial", v = fmt(n))) } else { String::new() };
        tag(if part { "chal" } else { "prot" }, tx!("ip.range.archive", n = n.f(), a = dtf(a.g("from")), b = dtf(a.g("to")), v = fmt(n)) + &part_txt)
    } else {
        String::new()
    };
    format!(
        "<div class=\"ipp-range\"><div class=\"seg sm\">{btns}</div>
    <label class=\"small mut\">{}: <input type=\"date\" class=\"in sm\" id=\"ipp-date\" value=\"{}\"></label>
    {info}</div>",
        t("ip.w.day_l"),
        esc(&r.date)
    )
}

// ---------- comparison of two addresses (?vs=) ----------
fn vs_html(s: &Page) -> String {
    const KEY: &str = "karsilastirma";
    let (a, b) = (val(&s.p), val(&s.vs));
    if !b.on() || !a.on() {
        return String::new();
    }
    if b.g("err").on() {
        return sect("ip.sec.vs", &empty_err(b.g("err")), KEY);
    }
    let row = |l: &str, f: &dyn Fn(&Value) -> String| format!("<tr><td>{}</td><td class=\"num\"><b>{}</b></td><td class=\"num\"><b>{}</b></td></tr>", t(l), f(a), f(b));
    let two = |k: &str, x: &str, y: &str| row(k, &|p| format!("{} / {}", fmt(p.g("behavior").g(x)), fmt(p.g("behavior").g(y))));
    let one = |k: &str, x: &str| row(k, &|p| fmt(p.g("behavior").g(x)));
    // values of a list both have, in the order of the second address
    let shared = |list: &str, f: &dyn Fn(&Value) -> String| -> Vec<String> {
        let mine: Vec<String> = a.g(list).arr().iter().map(f).collect();
        b.g(list).arr().iter().map(f).filter(|x| mine.contains(x)).collect()
    };
    let none = || t("ip.w.none");
    let tags = |l: &[String], cls: &str| if l.is_empty() { none() } else { join(l, " ", |x| tag(cls, esc(x))) };
    let theirs: Vec<String> = b.g("signals").arr().iter().map(sig_label).collect();
    let common: Vec<String> = a.g("signals").arr().iter().map(sig_label).filter(|x| theirs.contains(x)).collect();
    let agents = shared("uas", &|u| u.g("ua").text());
    let rows = [
        row("ip.w.cc_asn", &|p| format!("{} · {}", ev(p.g("cc")), ev(p.g("asn")))),
        one("ip.w.requests", "n"),
        one("ip.w.blocked", "blocked"),
        row("ip.k.avg_peak", &|p| format!("{} / {}", fmt1(p.g("behavior").g("rpm_avg")), fmt(p.g("behavior").g("rpm_peak")))),
        row("ip.k.gap_cv", &|p| format!("{} / {}", or_dash(p.g("behavior").g("gap_median")), or_dash(p.g("behavior").g("gap_cv")))),
        one("ip.k.uniq_paths", "unique_paths"),
        two("ip.k.pages_static", "pages", "static"),
        row("ip.k.bot_score", &|p| or_dash(p.g("score").g("score"))),
    ]
    .concat();
    let body = format!(
        "<table class=\"tbl compact\"><thead><tr><th>{}</th><th class=\"num\">{}</th><th class=\"num\">{}</th></tr></thead><tbody>{rows}</tbody></table>
  <div class=\"small ipp-note\">{}: {} · {}: {} · {}: {}</div>",
        t("ip.w.measure"),
        ev(a.g("ip")),
        ev(b.g("ip")),
        t("ip.vs.common"),
        tags(&common, ""),
        t("ip.vs.fp"),
        tags(&shared("fps", &|f| f.g("k").text()), "chal"),
        t("ip.vs.ua"),
        if agents.is_empty() { none() } else { tag("chal", agents.len()) }
    );
    sec(&format!("{}: {} ↔ {}", t("ip.sec.vs"), ev(a.g("ip")), ip_link(b.g("ip"))), &body, "", KEY)
}

// ---------- events ----------
pub const EV_PAGE: usize = 100;
/// Events of the chosen minute come from the server (the last events of a busy address cover only seconds);
/// in the archive view they are in the answer already.
pub fn events_html(s: &Page) -> String {
    let f = s.ev_filter.to_lowercase();
    let min = val(&s.min_evs);
    let hit = |e: &Value| {
        f.is_empty() || {
            let [st, m, h, p, q, ua, act, rf] = ["st", "method", "host", "path", "query", "ua", "act", "ref"].map(|k| e.g(k).text());
            format!("{st} {m} {h}{p}?{q} {ua} {act} {rf}").to_lowercase().contains(&f)
        }
    };
    let own = s.events.iter().rev().map(|e| &**e);
    let all: Vec<&Value> = match s.ev_min {
        None => own.filter(|e| hit(e)).collect(),
        Some(at) if s.range.archive() => {
            let end = at + if min.on() { min.g("w").f() } else { 60.0 };
            own.filter(|e| (at..end).contains(&e.g("ts").f()) && hit(e)).collect()
        }
        Some(_) => min.g("events").arr().iter().rev().filter(|e| hit(e)).collect(),
    };
    let shown = all.len().min(s.ev_page.saturating_mul(EV_PAGE));
    let more = if all.len() > shown {
        format!(
            "<div class=\"ipp-more-ev\"><span class=\"mut small\">{}</span> <button class=\"btn xs\" data-act=\"more\">{}</button> <button class=\"btn xs ghost\" data-act=\"moreall\">{}</button></div>",
            tx!("ip.ev.shown", a = fmt(shown), b = fmt(all.len())),
            tx!("ip.ev.more", n = EV_PAGE),
            t("common.all")
        )
    } else {
        String::new()
    };
    let list = table(
        all[..shown].iter().copied(),
        &[
            col(t("ip.w.time"), |e| format!("<span class=\"mono\">{}</span>", hms(e.g("ts")))),
            col(t("ip.w.status"), |e| format!("<span class=\"stc {}\">{}</span>", ev_class(e), ev(e.g("st")))).num(),
            col(t("ip.w.duration"), |e| msf(e.g("ms"))).num(),
            col(t("ip.w.size"), |e| bytesf(e.g("bytes"))).num(),
            col(t("ip.w.requests"), |e| {
                let q = if e.g("query").on() { mut_(format!("?{}", ev(e.g("query")))) } else { String::new() };
                format!("{} {}{}{q}", ev(e.g("method")), ev(e.g("host")), ev(e.g("path")))
            })
            .clip(|e| request_text(e, "query")),
            col(t("ip.w.action"), |e| act_tag(e) + &join(e.g("sus").arr(), "", |x| format!(" {}", tag("chal", esc(sus_label(&x.text())))))),
            key("via", "via"),
            key_clip("UA", "ua"),
        ],
        &t(if f.is_empty() { "ip.vis.no_ev" } else { "ip.ev.no_match" }),
    );
    format!("{more}{list}{more}")
}

// ---------- the whole page ----------
fn kpis(s: &Page, p: &Value) -> String {
    let b = p.g("behavior");
    let n = b.g("n").on();
    let if_n = |v: String| if n { v } else { "—".into() };
    let mark = |k: &str, cls: &'static str| if b.g(k).on() { cls } else { "" };
    [
        kv(&if s.range.archive() { t("ip.k.req_arch") } else { tx!("ip.k.req_m", m = s.range.m) }, fmt(b.g("n")), ""),
        kvt("ip.k.first_last", if_n(format!("{} → {}", hm(b.g("first")), hm(b.g("last")))), ""),
        kvt("ip.k.active", if_n(spanf(b.g("span_s"))), ""),
        kvt("ip.k.sessions", fmt(b.g("sessions").arr().len()), "mut"),
        kvt("ip.k.avg_peak", format!("{} / {}", fmt1(b.g("rpm_avg")), fmt(b.g("rpm_peak"))), ""),
        kvt("ip.k.peak_s", fmt(b.g("rps_peak")), if b.g("rps_peak").f() >= p.g("thresholds").g("burst_rps").f() { "c-chal" } else { "" }),
        kvt("ip.w.blocked", fmt(b.g("blocked")), mark("blocked", "c-deny")),
        kv("Challenge", fmt(b.g("chal")), mark("chal", "c-chal")),
        kv("4xx / 5xx", format!("{} / {}", fmt(b.g("e4")), fmt(b.g("e5"))), mark("e5", "c-e5")),
        kvt("ip.k.uniq_paths", fmt(b.g("unique_paths")), ""),
        kvt("ip.k.pages_static", format!("{} / {}", fmt(b.g("pages")), fmt(b.g("static"))), ""),
        kvt("ip.w.bytes", bytesf(b.g("bytes")), ""),
        kvt("ip.k.ms", format!("{} / {}", msf(b.g("ms_avg")), msf(b.g("ms_p95"))), ""),
        kvt("ip.k.query", if_n(format!("{}%", round(100.0 * b.g("query_share").f()))), ""),
    ]
    .concat()
}
fn signals(p: &Value) -> String {
    let l = p.g("signals").arr();
    let list = if l.is_empty() {
        empty(t("ip.main.no_sig"))
    } else {
        let li = join(l, "", |s| {
            let c = match s.g("lvl").s() {
                "bad" => "deny",
                "warn" => "chal",
                "good" => "ok",
                _ => "acc",
            };
            format!("<li class=\"{c}\"><b>{}</b><span>{}</span></li>", esc(sig_label(s)), ev(s.g("why")))
        });
        format!("<ul class=\"ipp-sig\">{li}</ul>")
    };
    let h = p.g("thresholds");
    let note = tx!(
        "ip.main.thr",
        a = h.g("regular_cv").text(),
        b = h.g("regular_min").text(),
        c = h.g("burst_rps").text(),
        d = h.g("high_rpm").text(),
        e = round(h.g("err4_ratio").f() * 100.0),
        f = h.g("wide_paths").text()
    );
    sect("ip.sec.signals", &format!("{list}<div class=\"mut small ipp-note\">{note}</div>"), "davranis-degerlendirmesi")
}
/// The last sessions, newest first; the player finds them by their position here.
pub fn last_sessions(p: &Value) -> Vec<&Value> {
    p.g("behavior").g("sessions").arr().iter().rev().take(20).collect()
}
fn rhythm(p: &Value) -> String {
    let b = p.g("behavior");
    if b.g("n").f() <= 1.0 {
        return empty(t("ip.main.rhythm_min"));
    }
    let cv = b.g("gap_cv");
    let secs = |v: &Value, s: String| if v.is_null() { "—".into() } else { format!("{s} {}", unit("s")) };
    let rows: Vec<(usize, &Value)> = last_sessions(p).into_iter().enumerate().collect();
    type Row<'a> = (usize, &'a Value);
    let cols = [
        Col::any(t("ip.main.sess_start"), |r: &Row| hms(r.1.g("start"))),
        Col::any(t("ip.main.sess_end"), |r: &Row| hms(r.1.g("end"))),
        Col::any(t("ip.w.duration"), |r: &Row| spanf(r.1.g("end").f() - r.1.g("start").f())),
        Col::any(t("ip.w.requests"), |r: &Row| fmt(r.1.g("n"))).num(),
        Col::any("", |r: &Row| format!("<button class=\"btn xs ghost\" data-play=\"{}\" title=\"{}\">{}</button>", r.0, t("ip.play.tip"), t("ip.play.btn"))),
    ];
    format!(
        "<div class=\"ipp-kpis sm\">{}{}{}</div>{}",
        kvt("ip.k.gap_median", secs(b.g("gap_median"), fmt1(b.g("gap_median"))), ""),
        kvt("ip.k.gap_min", secs(b.g("gap_min"), ev(b.g("gap_min"))), ""),
        kvt("ip.k.cv", or_dash(cv), if cv.n().is_some_and(|v| v < p.g("thresholds").g("regular_cv").f()) { "c-chal" } else { "" }),
        table(&rows, &cols, "")
    )
}
fn agents(p: &Value) -> String {
    let l = p.g("uas").arr();
    let tbl = table(
        l,
        &[
            col("User-Agent", |r| if r.g("ua").on() { ev(r.g("ua")) } else { te("ip.w.empty") }).clip(|r| r.g("ua").text()),
            col(t("ip.w.family"), |r| esc(fam(r.g("fam"))) + &if r.g("ver").on() { format!(" {}", ev(r.g("ver"))) } else { String::new() }),
            col(t("ip.w.type"), |r| {
                let c = r.g("cat").text();
                format!("<span class=\"{}\">{}</span>", if c == FAKE_CAT { "c-deny" } else if c == BROWSER_CAT { "" } else { "c-chal" }, esc(cat_label(&c)))
            }),
            col("Bot", |r| Some(bot_badge(r.g("bot"))).filter(|b| !b.is_empty()).unwrap_or_else(|| mut_("—"))),
            count(t("ip.w.requests"), "n"),
        ],
        "",
    );
    sec("User-Agent", &tbl, &tx!("ip.sub.uas", v = fmt(l.len())), "user-agent")
}
fn paths(p: &Value) -> String {
    let b = p.g("behavior");
    let host = ev(b.g("hosts").at(0).g("k"));
    let tbl = table(
        b.g("paths").arr(),
        &[
            key_clip(t("ip.w.path"), "k"),
            col("", |r| {
                if p.g("protected").on() {
                    return String::new();
                }
                format!("<button class=\"btn xs ghost\" data-act=\"urlrule\" data-host=\"{host}\" data-v=\"{}\" title=\"{}\">{}</button>", ev(r.g("k")), t("ip.main.limit_tip"), t("ip.main.limit"))
            }),
            col(t("ip.w.status"), |r| status_counts(r.g("st"))),
            count(t("ip.w.requests"), "n"),
        ],
        "",
    );
    sec(&t("ip.w.paths"), &tbl, &tx!("ip.sub.paths", v = fmt(b.g("unique_paths"))), "yollar")
}
fn rules(p: &Value) -> String {
    let l = p.g("rules").arr();
    let html = if l.is_empty() {
        empty(t("ip.main.no_rules"))
    } else {
        table(
            l,
            &[
                col(t("ip.w.type"), |r| esc(kind_label(r.g("kind").s()).unwrap_or_else(|| r.g("kind").text()))),
                col(t("ip.w.value"), |r| mono(r.g("value"))),
                col(t("ip.w.action"), |r| {
                    let a = r.g("action").s();
                    tag(if a == "challenge" { "chal" } else { "deny" }, esc(action_label(a).unwrap_or_else(|| a.into())))
                }),
                key_clip(t("ip.w.note"), "note"),
                col(t("ip.w.left"), |r| leftf(if r.g("expires_at").is_null() { r.g("expires") } else { r.g("expires_at") })),
            ],
            "",
        )
    };
    sect("ip.sec.rules", &html, "etkileyen-kurallar")
}
fn neighbors(p: &Value) -> String {
    let nb = p.g("neighbors");
    let tbl = table(
        nb.g("top").arr(),
        &[
            col("IP", |r| format!("<a class=\"mono\" href=\"{}\" target=\"_blank\" rel=\"opener\">{}</a>", ip_url(r.g("ip").s()), ev(r.g("ip")))),
            count(t("ip.w.requests"), "n"),
            col(t("ip.w.blocked"), |r| bad_n(r.g("blocked"), &mut_("·"))).num(),
            key_clip(t("ip.sec.hosts"), "hosts"),
        ],
        &t("ip.main.no_neigh"),
    );
    sec(&format!("{} · {}", t("ip.sec.neigh"), ev(nb.g("net"))), &tbl, &tx!("ip.sub.neigh", a = fmt(nb.g("ips")), b = fmt(nb.g("n"))), "komsular")
}
/// Attack and suspicious signatures in one list.
fn signatures(b: &Value) -> Vec<(String, f64)> {
    let attack = b.g("attacks").arr().iter().map(|a| {
        let name = match a.g("k").s() {
            "xss" => "XSS".into(),
            k @ ("sqli" | "lfi" | "rce" | "scan") => t(&format!("ip.att.{k}")),
            _ => a.g("k").text(),
        };
        (name, a.g("n").f())
    });
    attack.chain(b.g("suspicious").arr().iter().map(|x| (sus_label(&x.g("k").text()), x.g("n").f()))).collect()
}

pub fn render() {
    let s = st();
    let p = val(&s.p);
    let b = p.g("behavior");
    let some = b.g("n").on();
    let series = b.g("series").arr();
    let chart = if some { timeline(series, val(&s.h).g("audit").arr()) } else { empty(t("ip.sim.empty")) };
    let last5 = if s.range.archive() {
        String::new()
    } else {
        let c = if b.g("per_second").arr().iter().any(|x| x.at(0).on()) { seconds(b) } else { empty(t("ip.main.no5")) };
        sec(&t("ip.sec.last5"), &c, &t("ip.sub.last5"), "son-5-dakika")
    };
    let statuses: Vec<(String, f64)> = b.g("statuses").arr().iter().map(|x| (x.g("st").text(), x.g("n").f())).collect();
    let acts: Vec<(String, f64)> = b
        .g("acts")
        .arr()
        .iter()
        .map(|a| (if a.g("act").s() == "-" { t("ip.w.passed") } else { act_name(&a.g("act").text()) }, a.g("n").f()))
        .collect();
    let list = |title: &str, v: &Value, k: &str| sect(title, &bars_of(v), k);
    let events = format!(
        "<div class=\"ipp-evbar\"><input class=\"in ipp-filter\" id=\"ipp-f\" placeholder=\"{}\" value=\"{}\">
      <label class=\"chk\"><input type=\"checkbox\" id=\"ipp-live\"{}> {}</label><span class=\"mut small\" id=\"ipp-livest\"></span>
      <span id=\"ipp-minf\"></span></div><div id=\"ipp-ev\">{}</div>",
        t("ip.ev.filter_ph"),
        esc(&s.ev_filter),
        if s.live_on { " checked" } else { "" },
        t("ip.ev.live"),
        events_html(&s)
    );
    let html = [
        header(&s),
        range_bar(&s),
        format!("<div id=\"ipp-vs\">{}</div>", vs_html(&s)),
        score_html(&s),
        format!("<div class=\"ipp-kpis\">{}</div>", kpis(&s, p)),
        signals(p),
        sec(&range_title(&s), &chart, &tx!("ip.sub.col", v = spanf(series.first().map_or(0.0, |x| x.g("w").f()))), "zaman"),
        last5,
        format!("<div id=\"ipp-days\">{}</div>", days_html(&s)),
        full_html(&s, p),
        decisions_html(p),
        effect_html(&s),
        pro::ip::follow_up(),
        client_html(p),
        v6_html(&s),
        asn_hist_html(&s),
        prefix_html(&s),
        forensic_html(p),
        sim_html(&s),
        ref_html(&s),
        deep_html(p),
        shared_html(&s),
        vis::vis_html(&s),
        format!("<div id=\"ipp-ident\">{}</div>", ident_html(&s)),
        cols(
            sec(&t("ip.sec.rhythm"), &rhythm(p), &tx!("ip.sub.rhythm", v = 5), "i-stek-ritmi")
                + &sect("ip.sec.statuses", &bars(&statuses), "durum-kodlari")
                + &sect("ip.sec.acts", &bars(&acts), "karar-aksiyon"),
        ),
        agents(p),
        cols(sect("ip.sec.susp", &bars(&signatures(b)), "saldiri-supheli-imzalar") + &list("ip.sec.login", b.g("login_paths"), "giris-yonetim-yollari") + &list("ip.sec.fps", p.g("fps"), "parmak-izleri")),
        paths(p),
        cols(
            list("ip.sec.hosts", b.g("hosts"), "hostlar")
                + &list("ip.sec.methods", b.g("methods"), "yontem")
                + &list("ip.sec.via", b.g("via"), "gelis-yolu-via")
                + &sec("Referrer", &bars_of(b.g("refs")), "", "referrer"),
        ),
        rules(p),
        neighbors(p),
        format!("<div id=\"ipp-hist\">{}</div>", hist_html(&s)),
        sec(&t("ip.sec.events"), &events, &tx!("ip.sub.events", v = fmt(s.events.len())), "olaylar"),
    ]
    .concat();
    root_el().html(&html);
    paint_minute();
    live::status();
    nav::build();
    raf(move |_| vis::draw(&s));
}
