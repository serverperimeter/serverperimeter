//! Why a request passes or not, the score, and what a rule did or would do.
use super::charts::{day_start, hour_map};
use super::html::*;
use super::Page;
use crate::i18n::has;
use crate::prelude::*;

fn res_class(code: &str) -> &'static str {
    match code {
        "deny" | "deny_lock" => "c-deny",
        "allow" => "c-ok",
        "allow_late" | "match_allowed" | "match_denied" => "c-chal",
        _ => "mut",
    }
}
fn layer_label(s: &Value) -> String {
    let k = format!("rules.order.layer.{}.label", s.g("id").text());
    if has(&k) { t(&k) } else { s.g("label").text() }
}

pub fn decisions_html(p: &Value) -> String {
    let d = p.g("decisions");
    let (s, trace) = (d.g("sample"), d.g("trace"));
    let head = if s.g("ts").on() {
        let ua = s.g("ua").text();
        let ua = if ua.is_empty() { t("ip.w.empty") } else { ua };
        let fp = if s.g("fp").on() { format!(" · {} {}", t("ip.w.fp_l"), mono(s.g("fp"))) } else { String::new() };
        small_mut(format!(
            "{}: <span class=\"mono\">{}{}</span> · UA <span class=\"mono\">{}</span>{fp}",
            tx!("ip.dec.sample", v = hms(s.g("ts"))),
            ev(s.g("host")),
            ev(s.g("url")),
            esc(cut(&ua, 90))
        ))
    } else {
        small_mut(t("ip.dec.no_req"))
    };
    let li = |(i, x): (usize, &Value)| {
        let res = x.g("result_code").s();
        let shown = match (x.g("value").on(), x.g("value_code").on()) {
            (false, _) => "<span></span>".to_string(),
            (_, true) => format!("<span class=\"mono mut\">{}</span>", esc(res_label(x.g("value_code").s()))),
            _ => format!("<span class=\"mono mut\">{}</span>", ev(x.g("value"))),
        };
        format!("<li class=\"{}\" value=\"{}\"><span class=\"lbl\">{}</span><span class=\"{}\">{}</span>{shown}</li>", ev(x.g("kind")), i + 1, esc(layer_label(x)), res_class(res), esc(res_label(res)))
    };
    let all = trace.g("steps").arr();
    let hit = join(all.iter().enumerate().filter(|x| !matches!(x.1.g("result_code").s(), "no" | "off")), "", li);
    let first = if hit.is_empty() { format!("<div class=\"mut small ipp-note\">{}</div>", t("ip.dec.no_match")) } else { format!("<ol class=\"ipp-chain\">{hit}</ol>") };
    let steps = format!(
        "{head}{first}<details class=\"ipp-more\"><summary>{}</summary><ol class=\"ipp-chain\">{}</ol></details>
    <div class=\"ipp-final\">{}: <b class=\"{}\">{}</b> {}</div>",
        tx!("ip.dec.all_layers", n = all.len()),
        join(all.iter().enumerate(), "", li),
        t("ip.w.result"),
        if trace.g("final_code").s() == "deny" { "c-deny" } else { "c-ok" },
        esc(final_label(trace)),
        mut_(format!("· {}", tx!("ip.dec.mode", m = ev(trace.g("mode")))))
    );

    let maps = d.g("extra").arr();
    let hits: Vec<&Value> = maps.iter().filter(|x| !x.g("value").is_null()).collect();
    let extra = if hits.is_empty() {
        empty(t("ip.dec.no_maps"))
    } else {
        table(hits, &[key(t("ip.w.check"), "label"), col(t("ip.w.value"), |x| mono(x.g("value"))), key_clip(t("ip.w.key"), "key")], "")
    } + &format!(
        "<details class=\"ipp-more\"><summary>{}</summary>{}</details>",
        tx!("ip.dec.all_maps", n = maps.len()),
        table(
            maps,
            &[
                key(t("ip.w.check"), "label"),
                key(t("ip.w.map"), "map"),
                col(t("ip.w.result"), |x| if x.g("value").is_null() { mut_(t("ip.w.none")) } else { mono(x.g("value")) }),
                key_clip(t("ip.w.key"), "key"),
            ],
            ""
        )
    );

    let guard = table(
        d.g("urlguard").arr(),
        &[
            col(t("ip.w.rule"), |r| {
                let host = r.g("host").text();
                format!("<span class=\"mono\">#{} {}{}</span> {}", ev(r.g("id")), esc(or(&host, "*")), ev(r.g("path")), mut_(ev(r.g("match"))))
            }),
            col(t("ip.w.limit"), |r| {
                let act = if r.g("action").s() == "chal" { "challenge".into() } else { t("ip.dec.rl") };
                format!("{} / {} {} · {} · {act}", fmt(r.g("limit")), fmt(r.g("window")), unit("s"), ev(r.g("scope")))
            }),
            count(t("ip.dec.ip60"), "n"),
            col(t("ip.dec.peak"), |r| {
                let (v, l) = (r.g("peak").f(), r.g("limit").f());
                format!("<span class=\"{}\">{}</span>", if v > l { "c-deny" } else if v >= l * 0.8 { "c-chal" } else { "" }, fmt(r.g("peak")))
            })
            .num(),
        ],
        &t("ip.dec.no_ug"),
    );

    let c = p.g("behavior").g("challenge");
    let ratio = c.g("pass_ratio").n();
    let note = if c.g("chal").on() {
        let wait = c.g("wait_median").n().map(|v| tx!("ip.dec.wait", v = fmt1(v)) + " ").unwrap_or_default();
        wait + &t("ip.dec.chal_note")
    } else {
        t("ip.dec.no_chal")
    };
    let chal = format!(
        "<div class=\"ipp-kpis sm\">{}{}{}</div>{}",
        kvt("ip.k.challenged", fmt(c.g("chal")), if c.g("chal").on() { "c-chal" } else { "" }),
        kvt("ip.k.chal_ok", fmt(c.g("ok")), if c.g("ok").on() { "c-ok" } else { "" }),
        kvt("ip.k.chal_after", pctf(c.g("pass_ratio")), if ratio.is_some_and(|r| r < 0.2) { "c-deny" } else { "" }),
        small_mut(note)
    );
    sect("ip.sec.chain", &steps, "karar-zinciri")
        + &cols(sect("ip.sec.maps", &extra, "challenge-yavaslatma-hiz-haritalari") + &crate::pro::ip::feeds(p) + &sect("ip.sec.chal", &chal, "challenge-karnesi"))
        + &sec(&t("ip.sec.urlguard"), &guard, &t("ip.sub.m60"), "url-koruma-kurallari")
}

// ---------- score ----------
/// Parts that fire most on addresses marked as legitimate: their weight may be too high.
fn calibration(s: &Page) -> String {
    let c = val(&s.fps);
    if !c.g("n").on() {
        return small_mut(t("ip.score.fp_none"));
    }
    let parts = join(c.g("parts").arr().iter().take(8), " ", |x| tag("", format!("{} ×{}", esc(part_label(x)), fmt(x.g("n")))));
    format!("<div class=\"small ipp-note\">{}: {parts}
    <div class=\"mut\">{}</div></div>", tx!("ip.score.fp_n", n = c.g("n").f(), v = fmt(c.g("n"))), t("ip.score.fp_note"))
}
pub fn score_html(s: &Page) -> String {
    let p = val(&s.p);
    let (sc, r) = (p.g("score"), p.g("recommend"));
    let cls = match sc.g("score").n() {
        None => "mut",
        Some(v) if v >= 70.0 => "c-deny",
        Some(v) if v >= 40.0 => "c-chal",
        _ => "c-ok",
    };
    let parts = join(sc.g("all").arr(), "", |x| {
        let up = x.g("w").f() > 0.0;
        format!("<li class=\"{}\"><span class=\"{}\">{}{}</span>{}</li>", if x.g("hit").on() { "" } else { "off" }, if up { "c-deny" } else { "c-ok" }, if up { "+" } else { "" }, ev(x.g("w")), esc(part_label(x)))
    });
    let (rec, act) = match r.g("action").s() {
        "ban" => ("deny", format!("<button class=\"btn danger\" data-act=\"ban\" data-scope=\"ip\">{}</button>", t("ip.score.apply_ban"))),
        "challenge" => ("chal", format!("<button class=\"btn warn\" data-act=\"chal\">{}</button>", t("ip.score.apply_chal"))),
        "watch" => ("acc", String::new()),
        _ => ("ok", String::new()),
    };
    let mark = val(&s.fpm).g("mark");
    let bar = if mark.on() {
        let why = if mark.g("why").on() { format!(" · {}", ev(mark.g("why"))) } else { String::new() };
        format!(
            "{} {} <button class=\"btn xs ghost\" data-act=\"fpdel\">{}</button>",
            tag("ok", t("ip.score.legit")),
            mut_(format!("{} · {}{why}", dtf(mark.g("ts")), tx!("ip.score.then", v = ev(mark.g("score"))))),
            t("ip.score.unmark")
        )
    } else {
        format!("<button class=\"btn xs ghost\" data-act=\"fpmark\" title=\"{}\">{}</button>", t("ip.score.mark_tip"), t("ip.score.mark"))
    };
    format!(
        "<section class=\"ipp-sec ipp-score\">
    <div class=\"ipp-score-n\"><span class=\"mut small\">{name}</span><b class=\"{cls}\">{score}</b><span class=\"mut small\">/ 100</span></div>
    <div class=\"ipp-score-r\"><span class=\"mut small\">{l_rec}</span><span class=\"tag {rec}\">{rec_name}</span><span class=\"small\">{why}</span>{act}
      <span class=\"mut small\">{manual}</span></div>
    <details class=\"ipp-more\"><summary>{how}</summary><ul class=\"ipp-parts\">{parts}</ul>
      <div class=\"mut small\">{formula}</div>{calib}</details>
    <div class=\"ipp-fpbar small\">{bar}</div>
  </section>",
        name = t("ip.score.name"),
        score = or_dash(sc.g("score")),
        l_rec = t("ip.score.rec"),
        rec_name = esc(rec_label(r)),
        why = ev(r.g("why")),
        manual = t("ip.score.manual"),
        how = tx!("ip.score.how", n = sc.g("parts").arr().len()),
        formula = t("ip.score.formula"),
        calib = calibration(s),
    )
}

// ---------- effect of the rules ----------
struct Effect<'a> {
    r: &'a Value,
    pre: Option<f64>,
    post: Option<f64>,
    /// 24 hours have passed since the rule was added.
    full: bool,
    /// Requests after the rule ended.
    back: Option<f64>,
    /// The end lies before the summary begins.
    partly: bool,
}
/// 24 hours before and after a rule from the hourly summary, and whether the traffic moved to other addresses.
pub fn effect_html(s: &Page) -> String {
    let h = val(&s.h).g("rules").arr();
    let shift = val(&s.x).g("shift");
    let hours = hour_map(s);
    let sum = |a: f64, b: f64| hours.iter().filter(|(k, _)| **k as f64 >= a && (**k as f64) < b).map(|x| x.1).sum::<f64>();
    let start = val(&s.days).g("days").arr().first().map_or(f64::INFINITY, |d| day_start(d.g("day").i()));
    let now = now();
    let rows: Vec<Effect> = h
        .iter()
        .filter(|r| !r.g("err").on() && r.g("created").on())
        .take(10)
        .map(|r| {
            let at = r.g("created").f();
            let some = |v: &Value| Some(v.f()).filter(|v| *v != 0.0);
            let end = if r.g("removed").on() { some(r.g("last_hit")).or(Some(at)) } else { some(r.g("expires")) };
            Effect {
                r,
                pre: (at - 86400.0 >= start).then(|| sum(at - 86400.0, at)),
                post: (at >= start).then(|| sum(at, at + 86400.0)),
                full: now - at >= 86400.0,
                back: end.filter(|e| *e < now).map(|e| sum(e.max(start), now)),
                partly: end.is_some_and(|e| e < start),
            }
        })
        .collect();
    if rows.is_empty() && !shift.on() {
        return String::new();
    }
    let verdict = |x: &Effect| {
        let post = x.post.unwrap_or(0.0);
        match x.pre {
            None => mut_(t("ip.eff.no_data")),
            Some(0.0) => mut_(t("ip.eff.no_before")),
            Some(pre) if post <= pre * 0.1 => format!("<span class=\"c-ok\">{}</span>", t("ip.eff.stopped")),
            Some(pre) if post < pre => format!("<span class=\"c-chal\">{}</span>", tx!("ip.eff.down", p = round((1.0 - post / pre) * 100.0))),
            _ => format!("<span class=\"c-deny\">{}</span>", t("ip.eff.same")),
        }
    };
    let after = |x: &Effect| match x.back {
        None if x.r.g("active").on() => mut_(t("ip.w.active")),
        None => "—".into(),
        Some(n) => {
            let a = if n > 0.0 { format!("<span class=\"c-chal\">{}</span>", tx!("ip.eff.back", n = n, v = fmt(n))) } else { format!("<span class=\"c-ok\">{}</span>", t("ip.eff.not_back")) };
            if x.partly { format!("{a} {}", mut_(t("ip.eff.covered"))) } else { a }
        }
    };
    let tbl = if rows.is_empty() {
        String::new()
    } else {
        let cols = [
            Col::any(t("ip.w.rule"), |x: &Effect| format!("{} · {} {}", ev(x.r.g("kind")), esc(rule_name(x.r.g("action"))), mut_(format!("#{}", ev(x.r.g("id")))))),
            Col::any(t("ip.w.added"), |x: &Effect| dtf(x.r.g("created"))),
            Col::any(t("ip.eff.before24"), |x: &Effect| fmt(x.pre)).num(),
            Col::any(t("ip.eff.after24"), |x: &Effect| if x.post.is_none() || x.full { fmt(x.post) } else { format!("{} {}", fmt(x.post), mut_(t("ip.eff.ongoing"))) }).num(),
            Col::any(t("ip.w.result"), verdict),
            Col::any(t("ip.eff.after_end"), after),
        ];
        table(&rows, &cols, "") + &format!("<div class=\"mut small ipp-note\">{}</div>", t("ip.eff.note"))
    };
    let moved = if shift.on() {
        let (rule, others) = (shift.g("rule"), shift.g("others").arr());
        let list = if others.is_empty() {
            small_mut(t("ip.eff.not_moved"))
        } else {
            format!("<div class=\"warnline\">{}</div>", tx!("ip.eff.moved", n = others.len()))
                + &table(
                    others,
                    &[
                        col("IP", |r| ip_link(r.g("ip"))),
                        col(t("ip.w.fp"), |r| join(r.g("fp").arr(), ", ", mono)),
                        col(t("ip.w.same_ua"), |r| if r.g("ua").on() { t("common.yes") } else { String::new() }),
                        count(t("ip.w.requests"), "n"),
                    ],
                    "",
                )
        };
        format!(
            "<div class=\"small\"><b>{}</b> ({} · {}, {}): {}</div>
    {list}",
            t("ip.eff.last_rule"),
            ev(rule.g("kind")),
            esc(rule_name(rule.g("action"))),
            hms(rule.g("created")),
            tx!("ip.eff.shift", a = fmt(shift.g("before_n")), b = fmt(shift.g("after_n")), c = fmt(shift.g("after_ok")))
        )
    } else {
        String::new()
    };
    sect("ip.sec.effect", &(tbl + &moved), "kural-etkisi")
}

/// What each possible rule would have hit.
pub fn sim_html(s: &Page) -> String {
    const KEY: &str = "kural-eklenseydi";
    let (p, x) = (val(&s.p), val(&s.x));
    if !x.on() {
        return sect("ip.sec.sim", &empty(t("ip.load.calc")), KEY);
    }
    let rows = x.g("simulate").arr();
    if rows.is_empty() {
        return sect("ip.sec.sim", &empty(t("ip.sim.empty")), KEY);
    }
    let btn = |r: &Value| {
        if p.g("protected").on() {
            return String::new();
        }
        let v = ev(r.g("value"));
        match r.g("scope_code").s() {
            "ip" => "<button class=\"btn xs danger\" data-act=\"ban\" data-scope=\"ip\">ban</button> <button class=\"btn xs warn\" data-act=\"chal\">challenge</button>".into(),
            "net" => "<button class=\"btn xs danger\" data-act=\"ban\" data-scope=\"net\">ban</button>".into(),
            "asn" if p.g("context").g("asn").g("protected").on() => tag("prot", t("ip.w.protected")),
            "asn" => "<button class=\"btn xs danger\" data-act=\"asn\">ban</button>".into(),
            "fp" => format!("<button class=\"btn xs danger\" data-act=\"fp\" data-v=\"{v}\">ban</button>"),
            _ => format!("<button class=\"btn xs warn\" data-act=\"uachal\" data-v=\"{v}\">challenge</button>"),
        }
    };
    let or_dot = |v: &Value, cls: &str| if v.on() { format!("<span class=\"{cls}\">{}</span>", fmt(v)) } else { mut_("·") };
    let body = table(
        rows,
        &[
            col(t("ip.w.scope"), |r| if r.g("scope_code").s() == "fp" { te("ip.w.fp") } else { ev(r.g("scope")) }),
            col(t("ip.w.value"), |r| mono(r.g("value"))).clip(|r| r.g("value").text()),
            count(t("ip.w.requests"), "events"),
            col(t("ip.sim.other_ips"), |r| format!("<span class=\"{}\">{}</span>", if r.g("other_ips").on() { "c-chal" } else { "mut" }, fmt(r.g("other_ips")))).num(),
            count("Site", "hosts"),
            count(t("ip.sim.already"), "already_blocked"),
            col(t("ip.sim.wl"), |r| or_dot(r.g("wl_events"), "c-ok")).num(),
            col(t("ip.sim.vbot"), |r| or_dot(r.g("verified_bot_events"), "c-deny")).num(),
            col("", btn),
        ],
        "",
    );
    sec(&t("ip.sec.sim"), &body, &t("ip.sub.sim"), KEY)
}

/// This address beside the averages of browsers and verified bots.
pub fn ref_html(s: &Page) -> String {
    let r = val(&s.x).g("reference");
    if !r.g("me").on() {
        return String::new();
    }
    let rows = [("static_ratio", "static_ratio"), ("rpm", "rpm"), ("gap_median", "gap_median"), ("err4_ratio", "e4_ratio"), ("unique_ratio", "uniq_ratio"), ("ratio_304", "r304")];
    let show = |k: &str, v: &Value| match k {
        "rpm" => fmt1(v),
        "gap_median" if !v.is_null() => format!("{} {}", fmt1(v), unit("s")),
        _ => pctf(v),
    };
    let body = join(rows, "", |(k, l)| {
        let cell = |who: &str| show(k, r.g(who).g(k));
        format!("<tr><td>{}</td><td class=\"num\"><b>{}</b></td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>", t(&format!("ip.k.{l}")), cell("me"), cell("browser"), cell("verified_bot"))
    });
    let html = format!(
        "<table class=\"tbl compact\"><thead><tr><th>{}</th><th class=\"num\">{}</th><th class=\"num\">{}</th><th class=\"num\">{}</th></tr></thead><tbody>{body}</tbody></table><div class=\"mut small ipp-note\">{}</div>",
        t("ip.w.measure"),
        t("ip.w.this_ip_c"),
        t("ip.ref.browser"),
        t("ip.ref.bot"),
        tx!("ip.ref.note", a = fmt(r.g("browser").g("ips")), b = fmt(r.g("verified_bot").g("ips")))
    );
    sect("ip.sec.ref", &html, "bilinen-profillerle-karsilastirma")
}
