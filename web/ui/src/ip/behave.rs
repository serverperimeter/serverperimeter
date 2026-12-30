//! What the address does: client and bot identity, attacks, tools, sites, user agents, patterns, load.
use super::html::*;
use crate::prelude::*;
use crate::ua::{cat_label, fam_label, sub_label, sus_label, AI_CAT};

/// Name of the way a bot is verified.
pub fn bot_method(m: &Value) -> String {
    match m.s() {
        k @ ("ip" | "rdns" | "both" | "none") => t(&format!("ip.bot.m_{k}")),
        _ => m.text(),
    }
}
/// Shown name of a user agent family.
pub fn fam(v: &Value) -> String {
    if v.on() { fam_label(&v.text()) } else { String::new() }
}

fn bot_card(b: &Value) -> String {
    let cat = b.g("cat").text();
    let feeds = b.g("feeds").arr();
    let lists = if feeds.is_empty() {
        String::new()
    } else {
        let l = join(feeds.iter().take(3), "<br>", |u| {
            let u = u.text();
            let name = u.strip_prefix("https://").or_else(|| u.strip_prefix("http://")).unwrap_or(&u);
            format!("<a class=\"small mono\" href=\"{}\" target=\"_blank\" rel=\"noreferrer\">{}</a>", esc(&u), esc(cut(name, 70)))
        });
        format!("<dt>{}</dt><dd>{l}</dd>", t("ip.bot.list"))
    };
    let ai = if cat == AI_CAT || b.g("sub").on() {
        let sub = match b.g("sub").s() {
            "" => String::new(),
            k @ ("training" | "search" | "user" | "agent") => t(&format!("ip.bot.sub_{k}")),
            k => sub_label(k),
        };
        format!("<dt>{}</dt><dd>{}{}</dd>", t("ip.bot.ai"), esc(cat_label(&cat)), if sub.is_empty() { String::new() } else { format!(" · <b>{}</b>", esc(sub)) })
    } else {
        String::new()
    };
    let (seen, bad) = (b.g("robots_checked"), b.g("robots_disallowed"));
    let robots = if !seen.on() {
        mut_(t("ip.bot.robots_none"))
    } else if bad.on() {
        format!("<span class=\"c-deny\">{}</span> {}", tx!("ip.bot.robots_bad", a = fmt(bad), b = fmt(seen)), count_tags(b.g("robots_examples"), ""))
    } else {
        format!("<span class=\"c-ok\">{}</span>", tx!("ip.bot.robots_ok", n = seen.f(), v = fmt(seen)))
    };
    let verified = match b.g("verified") {
        Value::Bool(true) => format!("<span class=\"c-ok\">{}</span>", t("ip.w.verified")),
        Value::Bool(false) => format!("<span class=\"c-deny\">{}</span>", t("ip.bot.fake")),
        _ => mut_(t("ip.bot.pending")),
    };
    let policy = match b.g("policy").s() {
        k @ ("allow" | "deny" | "default") => t(&format!("ip.bot.pol_{k}")),
        _ => b.g("policy").text(),
    };
    format!(
        "<dl class=\"ipp-dl\">
      <dt>{}</dt><dd><b>{}</b> · {} · {}: {verified}</dd>
      <dt>{}</dt><dd>{}</dd>
      <dt>{}</dt><dd>{} <a class=\"mut small\" href=\"/#botlar\" target=\"hpm_main\">{} ↗</a></dd>
      {lists}{ai}
      <dt>{}</dt><dd>{robots}</dd>
    </dl>",
        t("ip.w.claimed_bot"),
        ev(b.g("name")),
        tx!("ip.u.req_v", n = b.g("n").f(), v = fmt(b.g("n"))),
        t("ip.w.verify_l"),
        t("ip.w.verify_how"),
        esc(bot_method(b.g("method"))),
        t("ip.bot.policy"),
        esc(policy),
        t("ip.bot.tab"),
        t("ip.bot.robots"),
    )
}

/// Bot card, signs of automation, conversion paths.
pub fn client_html(p: &Value) -> String {
    let f = p.g("forensics");
    if !f.on() {
        return String::new();
    }
    let card = if f.g("botcard").on() { bot_card(f.g("botcard")) } else { small_mut(t("ip.bot.no_claim")) };
    let signs = f.g("headless").arr();
    let signs = if signs.is_empty() {
        small_mut(t("ip.bot.no_headless"))
    } else {
        let l = join(signs, "", |s| {
            format!("<li class=\"{}\"><b>{}</b><span>{}</span></li>", if s.g("lvl").s() == "bad" { "bad" } else { "warn" }, esc(by_code("hl", s.g("code"), s.g("k"))), ev(s.g("v")))
        });
        format!("<ul class=\"ipp-sig\">{l}</ul>")
    };
    let conv = if f.g("conv").arr().is_empty() {
        small_mut(t("ip.conv.none"))
    } else {
        format!("<div class=\"small c-ok\">{}: {}</div>{}", t("ip.conv.reached"), count_tags(f.g("conv"), "ok"), small_mut(t("ip.conv.note")))
    };
    let conv = format!(
        "{conv}
    <div class=\"mut small\">{}: {}{}</div>",
        t("ip.w.paths"),
        join(f.g("conv_paths").arr(), ", ", mono),
        crate::pro::ip::conv_button()
    );
    cols(sect("ip.sec.botcard", &card, "bot-karti") + &sect("ip.sec.headless", &signs, "headless-otomasyon-isaretleri") + &sect("ip.sec.conv", &conv, "donusum-yollari"))
}

fn attacks(f: &Value) -> String {
    let (n, ok, odd) = (f.g("attack_n"), f.g("attack_ok"), f.g("attack_odd"));
    if !n.on() {
        return empty(t("ip.for.no_attack"));
    }
    let odd = if odd.on() { format!(" · <b class=\"c-deny\">{}</b>", tx!("ip.for.odd_n", n = odd.f(), v = fmt(odd))) } else { String::new() };
    let head = small_mut(format!(
        "{} · <b class=\"{}\">{}</b>{odd}",
        tx!("ip.for.susp_n", n = n.f(), v = fmt(n)),
        if ok.on() { "c-deny" } else { "" },
        tx!("ip.for.ok_n", v = fmt(ok))
    ));
    head + &table(
        f.g("attacks").arr().iter().rev().take(60),
        &[
            col(t("ip.w.time"), |r| format!("<span class=\"mono\">{}</span>", hms(r.g("ts")))),
            col(t("ip.w.signature"), |r| join(r.g("sus").arr(), " ", |s| format!("<span class=\"lv-sus\">{}</span>", esc(sus_label(&s.text()))))),
            col(t("ip.w.requests"), |r| {
                let q = r.g("q").text();
                let q = if q.is_empty() { q } else { mut_(format!("?{}", esc(cut(&q, 120)))) };
                format!("{} <span class=\"mono\">{}{}</span>{q}", ev(r.g("method")), ev(r.g("host")), ev(r.g("path")))
            })
            .clip(|r| request_text(r, "q")),
            col(t("ip.w.response"), |r| format!("{} {}", stc(&r.g("st").text()), act_tag(r))),
            col(t("ip.w.size"), |r| format!("<span class=\"{}\">{}</span>", if r.g("odd").on() { "c-deny" } else { "" }, bytesf(r.g("bytes")))).num(),
            col(t("ip.w.result"), |r| {
                if r.g("odd").on() {
                    format!("<b class=\"c-deny\">{}</b>", t("ip.for.content"))
                } else if r.g("ok").on() {
                    "<span class=\"c-warn\">2xx</span>".into()
                } else {
                    mut_(t("ip.for.refused"))
                }
            }),
        ],
        "",
    )
}

/// Attack timeline, tool signature, leak paths, content types, sites, user agents, fingerprints.
pub fn forensic_html(p: &Value) -> String {
    let f = p.g("forensics");
    if !f.on() {
        return String::new();
    }
    let tools = f.g("tools").arr();
    let tools = if tools.is_empty() {
        empty(t("ip.for.no_tool"))
    } else {
        table(
            tools,
            &[
                col(t("ip.for.tool"), |r| if r.g("code").s() == "script" { te("ip.for.tool_script") } else { ev(r.g("k")) }),
                col(t("ip.w.match"), |r| esc(join(r.g("how_codes").arr(), "/", |w| if w.s() == "path" { t("ip.for.how_path") } else { "UA".into() }))),
                count(t("ip.w.requests"), "n"),
            ],
            "",
        ) + &format!("<div class=\"mut small ipp-note\">{}</div>", t("ip.for.tool_note"))
    };
    let leaks = f.g("leaks").arr();
    let leaks = if leaks.is_empty() {
        empty(t("ip.for.no_leak"))
    } else {
        table(
            leaks,
            &[
                col(t("ip.w.type"), |r| esc(by_code("leak", r.g("code"), r.g("k")))),
                count(t("ip.w.attempts"), "n"),
                col("2xx", |r| if r.g("ok").on() { format!("<b class=\"c-deny\">{}</b>", fmt(r.g("ok"))) } else { mut_(0) }).num(),
                col(t("ip.w.paths"), |r| join(r.g("paths").arr(), ", ", |x| mono(x.g("k")))).clip(|r| join(r.g("paths").arr(), " ", |x| x.g("k").text())),
            ],
            "",
        ) + &if leaks.iter().any(|l| l.g("ok").on()) { format!("<div class=\"warnline\">{}</div>", t("ip.for.leak_open")) } else { String::new() }
    };
    let ctypes: Vec<(String, f64)> = f.g("ctypes").arr().iter().map(|x| (by_code("ctype", x.g("code"), x.g("k")), x.g("n").f())).collect();
    let n_sites = f.g("sites").arr().len();
    let sites = table(
        f.g("sites").arr(),
        &[
            col("Site", |r| mono(r.g("host"))),
            count(t("ip.w.requests"), "n"),
            count(t("ip.w.path"), "paths"),
            count("POST", "post"),
            col(t("ip.w.blocked_n"), |r| bad_n(r.g("blk"), "·")).num(),
            col("4xx/5xx", |r| format!("{}/{}", fmt(r.g("e4")), fmt(r.g("e5")))).num(),
            col(t("ip.w.bytes"), |r| bytesf(r.g("bytes"))).num(),
        ],
        &t("ip.for.no_req"),
    );
    let agents = table(
        f.g("ua_parse").arr(),
        &[
            col("UA", |r| {
                let ua = r.g("ua").text();
                format!("<span class=\"mono\">{}</span>", if ua.is_empty() { te("ip.w.empty") } else { esc(cut(&ua, 80)) })
            })
            .clip(|r| r.g("ua").text()),
            col(t("ip.w.family_ver"), |r| {
                let old = if r.g("old").on() { format!(" <span class=\"c-warn\">{}</span>", t("ip.for.old")) } else { String::new() };
                format!("{} {}{old}", esc(or(&fam(r.g("fam")), "?")), ev(r.g("major")))
            }),
            col(t("ip.w.category"), |r| {
                let sub = if r.g("sub").on() { format!(" · {}", sub_label(&r.g("sub").text())) } else { String::new() };
                esc(cat_label(&r.g("cat").text()) + &sub)
            }),
            col(t("ip.w.os_dev"), |r| join([r.g("os"), r.g("dev")].into_iter().filter(|v| v.on()), " · ", ev)),
            key(t("ip.w.engine"), "eng"),
            count(t("ip.w.requests"), "n"),
            col(t("ip.w.mismatch"), |r| {
                let mut l: Vec<String> = r.g("imp").arr().iter().map(|x| format!("<div class=\"c-deny small\">{}</div>", ev(x))).collect();
                l.extend(r.g("sig").arr().iter().map(|x| tag("", ev(x))));
                if l.is_empty() { mut_(t("ip.w.none")) } else { l.join(" ") }
            }),
        ],
        &t("ip.for.no_ua"),
    );
    let prints = f.g("fp_ua").arr();
    let prints = if prints.is_empty() {
        empty(t("ip.for.no_fp"))
    } else {
        join(prints, "", |x| {
            let fams = x.g("fams").arr();
            let many = if fams.len() > 1 {
                format!(" · <span class=\"c-warn\">{}</span>", tx!("ip.for.fams", n = fams.len(), l = esc(join(fams, ", ", fam))))
            } else {
                String::new()
            };
            let uas = table(
                x.g("uas").arr(),
                &[
                    col("UA", |r| {
                        let mine = if r.g("mine").on() { format!(" {}", tag("", t("ip.w.this_ip"))) } else { String::new() };
                        format!("<span class=\"mono\">{}</span>{mine}", esc(cut(&r.g("ua").text(), 90)))
                    })
                    .clip(|r| r.g("ua").text()),
                    count(t("ip.w.requests"), "n"),
                    count("IP", "ips"),
                ],
                "",
            );
            format!("<div class=\"ipp-fpua\"><b class=\"mono\">{}</b> · {}{many}
    {uas}</div>", ev(x.g("fp")), tx!("ip.for.n_ua", n = x.g("n_ua").f(), v = fmt(x.g("n_ua"))))
        })
    };
    sec(&t("ip.sec.attacks"), &attacks(f), &t("ip.sub.attacks"), "saldiri-zaman-cizelgesi")
        + &cols(sect("ip.sec.tools", &tools, "tarayici-araci-imzasi") + &sect("ip.sec.leaks", &leaks, "sizinti-yolu-denemeleri") + &sect("ip.sec.ctypes", &bars(&ctypes), "i-cerik-turu"))
        + &sec(&t("ip.sec.sites"), &sites, &tx!("ip.sub.sites", n = n_sites, v = fmt(n_sites)), "site-basina-davranis")
        + &sect("ip.sec.uaparse", &agents, "ua-ayristirma")
        + &sec(&t("ip.sec.fpua"), &prints, &t("ip.sub.fpua"), "parmak-izi-ua")
}

/// Path patterns, scraping, behaviour after errors, gaps, POST targets, load, ASN.
pub fn deep_html(p: &Value) -> String {
    let (d, c, th) = (p.g("behavior").g("deep"), p.g("context"), p.g("thresholds"));
    let locked = p.g("protected").on();
    let patterns = table(
        d.g("patterns").arr(),
        &[
            col(t("ip.w.pattern"), |r| mut_(ev(r.g("host"))) + &ev(r.g("pattern"))).clip(|r| r.g("host").text() + &r.g("pattern").text()),
            count(t("ip.w.requests"), "n"),
            col(t("ip.deep.ids"), |r| if r.g("ids").on() { fmt(r.g("ids")) } else { mut_("·") }).num(),
            col(t("ip.deep.asc"), |r| {
                let hit = r.g("asc_ratio").f() >= th.g("seq_asc").f() && r.g("ids").f() >= th.g("seq_ids").f();
                format!("<span class=\"{}\">{}</span>", if hit { "c-chal" } else { "" }, pctf(r.g("asc_ratio")))
            })
            .num(),
            col(t("ip.deep.step1"), |r| pctf(r.g("step1_ratio"))).num(),
            col("", |r| {
                if locked {
                    return String::new();
                }
                let pat = r.g("pattern").text();
                format!(
                    "<button class=\"btn xs ghost\" data-act=\"urlrule\" data-host=\"{}\" data-v=\"{}\" data-scope=\"fp\" title=\"{}\">{}</button>",
                    ev(r.g("host")),
                    esc(pat.split('{').next().unwrap_or("")),
                    t("ip.deep.rule_tip"),
                    t("ip.deep.rule")
                )
            }),
        ],
        "",
    );
    let crawl = if d.g("crawl_files").arr().is_empty() {
        small_mut(t("ip.deep.no_crawl"))
    } else {
        format!("<div class=\"small\">{}: {}</div>", t("ip.deep.crawl"), count_tags(d.g("crawl_files"), ""))
    };
    let viol = c.g("robots_viol").arr();
    let viol = if viol.is_empty() {
        String::new()
    } else {
        let l = join(viol.iter().take(6), " ", |v| tag("chal", format!("{} · {} · {}", ev(v.g("site")), ev(v.g("day")), fmt(v.g("n")))));
        format!("<div class=\"small ipp-note\">{}: {l}</div>", tx!("ip.deep.viol", b = ev(p.g("bot").g("claimed"))))
    };
    let scrape = format!(
        "<div class=\"ipp-kpis sm\">{}{}{}{}</div>{crawl}
    {viol}",
        kvt("ip.k.repeat", pctf(d.g("repeat_ratio")), if d.g("repeat_ratio").f() >= th.g("repeat_ratio").f() { "c-chal" } else { "" }),
        kvt("ip.k.uniq_pages", fmt(d.g("page_unique")), ""),
        kvt("ip.k.per_page", fmt1(d.g("static_per_page")), ""),
        kvt("ip.k.cache304", pctf(d.g("ratio_304")), if d.g("ratio_304").on() { "c-ok" } else { "" }),
    );
    let posts = table(
        d.g("posts").arr(),
        &[
            key_clip(t("ip.deep.post_to"), "k"),
            col(t("ip.w.status"), |r| status_counts(r.g("st"))),
            count(t("ip.w.total"), "n"),
            col(t("ip.k.peak_min"), |r| format!("<span class=\"{}\">{}</span>", if r.g("peak_min").f() >= th.g("post_rpm").f() { "c-deny" } else { "" }, fmt(r.g("peak_min")))).num(),
        ],
        &t("ip.deep.no_post"),
    );
    let ae = d.g("after_error");
    let (sn, dk) = (unit("s"), unit("min"));
    let after = if ae.on() {
        format!(
            "<div class=\"ipp-kpis sm\">{}{}{}</div>{}",
            kvt("ip.k.first_err", hms(ae.g("t")), ""),
            kvt("ip.k.prev5", format!("{}/{dk}", fmt1(ae.g("before_rpm"))), ""),
            kvt("ip.k.next5", format!("{}/{dk}", fmt1(ae.g("after_rpm"))), if ae.g("after_rpm").f() > ae.g("before_rpm").f() { "c-chal" } else { "" }),
            small_mut(tx!("ip.deep.after_n", n = ae.g("after_total").f(), v = fmt(ae.g("after_total"))))
        )
    } else {
        empty(t("ip.deep.no_err"))
    };
    let (d1, d5) = (fmt1(0.1), fmt1(0.5));
    let lab = [
        format!("≤{d1} {sn}"),
        format!("{d1}–{d5}"),
        format!("{d5}–1"),
        "1–2".into(),
        "2–5".into(),
        "5–10".into(),
        "10–30".into(),
        "30–60".into(),
        format!("1–5 {dk}"),
        format!("> 5 {dk}"),
    ];
    let gaps: Vec<(String, f64)> = lab.into_iter().zip(d.g("gap_hist").arr()).map(|(l, n)| (l, n.f())).filter(|x| x.1 > 0.0).collect();
    let (l, a) = (c.g("load"), c.g("asn"));
    let share = |k: &str| format!("{:.2}%", l.g(k).f() * 100.0);
    let load = format!(
        "<div class=\"ipp-kpis sm\">{}{}{}</div>{}",
        kvt("ip.k.srv_share", share("share"), if l.g("share").f() >= 0.05 { "c-chal" } else { "" }),
        kvt("ip.k.req_share", share("requests_share"), ""),
        kvt("ip.k.backend_ms", spanf(l.g("ms").f() / 1000.0), ""),
        table(
            l.g("slow").arr(),
            &[
                col(t("ip.w.time"), |r| hms(r.g("ts"))),
                col(t("ip.w.duration"), |r| msf(r.g("ms"))).num(),
                col(t("ip.w.status"), |r| stc(&r.g("st").text())),
                col(t("ip.w.address"), |r| ev(r.g("host")) + &ev(r.g("path"))).clip(|r| r.g("host").text() + &r.g("path").text()),
            ],
            &t("ip.for.no_req")
        )
    );
    let asn = if matches!(a.g("asn").s(), "" | "-") {
        empty(t("ip.deep.asn_unk"))
    } else {
        format!(
            "<div class=\"ipp-kpis sm\">{}{}{}</div><div class=\"mut small\">{} {}{}</div>
    {}",
            kvt("ip.k.asn_req", fmt(a.g("n")), ""),
            kvt("ip.k.asn_ips", fmt(a.g("ips")), ""),
            kvt("ip.k.block_ratio", pctf(a.g("blocked_ratio")), if a.g("blocked_ratio").f() >= 0.5 { "c-deny" } else { "" }),
            ev(a.g("asn")),
            ev(a.g("name")),
            if a.g("protected").on() { format!(" · {}", tag("prot", t("ip.deep.asn_prot"))) } else { String::new() },
            table(
                a.g("top").arr(),
                &[col("IP", |r| if r.g("ip") == p.g("ip") { format!("<b class=\"mono\">{}</b>", ev(r.g("ip"))) } else { ip_link(r.g("ip")) }), count(t("ip.w.requests"), "n")],
                ""
            )
        )
    };
    sec(&t("ip.sec.patterns"), &patterns, &t("ip.sub.patterns"), "yol-kaliplari")
        + &cols(sect("ip.sec.scrape", &scrape, "kazima-gostergeleri") + &sect("ip.sec.after", &after, "hata-sonrasi-davranis") + &sect("ip.sec.gaps", &bars(&gaps), "i-stek-araligi-dagilimi"))
        + &sec(&t("ip.sec.posts"), &posts, &format!("{} POST", fmt(d.g("post_total"))), "post-hedefleri")
        + &cols(sec(&t("ip.sec.load"), &load, &t("ip.sub.load"), "sunucu-yukundeki-payi") + &sect("ip.sec.asn", &asn, "asn-profili"))
}
