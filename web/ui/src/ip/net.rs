//! Network around the address: ASN history, prefixes, IPv6 clusters, shared fingerprints; identity and outside sources.
use super::behave::bot_method;
use super::html::*;
use super::Page;
use crate::prelude::*;
use crate::pro;

fn no_asn(p: &Value) -> bool {
    matches!(p.g("asn").s(), "" | "-")
}
pub fn asn_hist_html(s: &Page) -> String {
    const KEY: &str = "asn-gecmisi";
    let (p, a) = (val(&s.p), val(&s.asnh));
    if no_asn(p) {
        return String::new();
    }
    let title = format!("{} · {}", t("ip.sec.asnhist"), ev(p.g("asn")));
    if !a.on() {
        return sec(&title, &empty(t("common.loading")), "", KEY);
    }
    if a.g("err").on() {
        return sec(&title, &empty_err(a.g("err")), "", KEY);
    }
    let days = a.g("days").arr();
    let max = days.iter().map(|x| x.g("n").f()).fold(1.0, f64::max);
    let rows = table(
        days.iter().rev(),
        &[
            col(t("ip.w.day"), |r| day_str(r.g("day").i())),
            col(t("ip.w.requests"), |r| format!("<span class=\"ipp-hbar\"><i style=\"width:{:.1}%\"></i></span> {}", r.g("n").f() / max * 100.0, fmt(r.g("n")))),
            col(t("ip.w.blocked_n"), |r| {
                if !r.g("blk").on() {
                    return "·".into();
                }
                format!("<span class=\"c-deny\">{}</span> {}", fmt(r.g("blk")), mut_(tx!("ip.u.pct", v = round(r.g("blk").f() / r.g("n").f() * 100.0))))
            })
            .num(),
            count("IP", "ips"),
            col(t("ip.net.bad_share"), |r| format!("{}%", round(r.g("bad_ips").f() / r.g("ips").f().max(1.0) * 100.0))).num(),
        ],
        &t("ip.net.not_in_sum"),
    );
    let rules = a.g("rules").arr();
    let rules = if rules.is_empty() {
        format!("<div class=\"mut small ipp-note\">{}</div>", t("ip.net.no_asn_rule"))
    } else {
        let l = join(rules, " ", |r| {
            let on = r.g("active").on();
            let gone = if on { String::new() } else { format!(" {}", t("ip.net.removed")) };
            format!("<span class=\"tag {}\">{} · {}{gone}</span>", if on { "deny" } else { "" }, esc(rule_name(r.g("action"))), dtf(r.g("created")))
        });
        format!("<div class=\"small ipp-note\">{}: {l}</div>", t("ip.net.asn_rules"))
    };
    let moving = if a.g("partial").on() { small_mut(tx!("ip.net.migrating", v = fmt(a.g("migrated_rows")))) } else { String::new() };
    sec(&title, &(rows + &rules + &moving), &format!("{} · {}", tx!("core.unit.days", n = days.len()), ev(a.g("name"))), KEY)
}

fn ban_net_button(net: &Value, label: &str) -> String {
    format!("<button class=\"btn xs danger\" data-act=\"netban\" data-v=\"{}\">{label}</button>", ev(net))
}

pub fn prefix_html(s: &Page) -> String {
    const KEY: &str = "onek-haritasi-ve-bgp";
    let (p, x) = (val(&s.p), val(&s.pfx));
    if no_asn(p) {
        return String::new();
    }
    let btn = format!("<button class=\"btn xs ghost\" data-act=\"pfx\">{}</button>", t(if x.on() { "ip.w.refresh" } else { "ip.net.pfx_get" }));
    if !x.on() {
        return sect("ip.sec.pfx", &small_mut(format!("{} {btn}", t("ip.net.pfx_note"))), KEY);
    }
    if x.g("err").on() {
        return sect("ip.sec.pfx", &(empty_err(x.g("err")) + &btn), KEY);
    }
    let b = x.g("bgp");
    let bgp = if b.g("err").on() {
        format!("<div class=\"err small\">{}</div>", ev(b.g("err")))
    } else if b.g("prefix").on() || b.g("visibility").on() {
        let first = b.g("first_seen").text();
        let origins = join(b.g("origins").arr(), ", ", |v| v.text());
        format!(
            "<div class=\"ipp-kpis sm\">{}{}{}{}</div>",
            kvt("ip.k.own_prefix", format!("<span class=\"mono\">{}</span>", ev_dash(b.g("prefix"))), ""),
            kv("RPKI", ev_dash(b.g("rpki")), match b.g("rpki").s() {
                "valid" => "c-ok",
                "invalid" => "c-deny",
                _ => "",
            }),
            kvt("ip.k.first_seen", esc(cut(or(&first, "—"), 10)), ""),
            kvt("ip.k.origin_as", esc(or(&origins, "—")), ""),
        )
    } else {
        String::new()
    };
    let narrow = x.g("narrow").arr();
    let narrow = if narrow.is_empty() {
        small_mut(t("ip.net.no_blk"))
    } else {
        format!("<div class=\"small\">{}</div>", t("ip.net.narrow"))
            + &table(
                narrow.iter().take(10),
                &[
                    col(t("ip.w.network"), |r| mono(r.g("net"))),
                    col(t("ip.net.ann_prefix"), |r| format!("<span class=\"mono mut\">{}</span>", ev(r.g("in_prefix")))),
                    count(t("ip.net.bad_ips"), "bad_ips"),
                    col(t("ip.net.clean_ips"), |r| if r.g("clean_ips").on() { format!("<span class=\"c-chal\">{} {}</span>", fmt(r.g("clean_ips")), t("ip.net.side")) } else { "0".into() }).num(),
                    col("", |r| if p.g("protected").on() { String::new() } else { ban_net_button(r.g("net"), &t("ip.net.ban_btn")) }),
                ],
                "",
            )
    };
    let n = x.g("announced");
    let total = format!(
        "<div class=\"small\">{} {btn}</div>",
        tx!("ip.net.announces", n = n.f(), asn = ev(x.g("asn")), v = fmt(n), a = fmt(x.g("v4")), b = fmt(x.g("v6")))
    );
    let rows = table(
        x.g("rows").arr(),
        &[
            col(t("ip.w.prefix"), |r| mono(r.g("prefix"))),
            count(t("ip.w.requests"), "n"),
            count("IP", "ips"),
            col(t("ip.net.blk_req"), |r| bad_n(r.g("blk"), "·")).num(),
            count(t("ip.net.bad_ips"), "bad_ips"),
        ],
        &t("ip.net.no_asn_req"),
    );
    sec(&t("ip.sec.pfx"), &(bgp + &total + &rows + &narrow), &t("ip.sub.pfx"), KEY)
}

/// The /64 and /48 around an IPv6 address.
pub fn v6_html(s: &Page) -> String {
    const KEY: &str = "ipv6-kumeleri";
    let (p, v6) = (val(&s.p), val(&s.v6));
    if p.g("version").i() != 6 {
        return String::new();
    }
    if !v6.on() {
        return sect("ip.sec.v6", &empty(t("common.loading")), KEY);
    }
    if v6.g("err").on() {
        return sect("ip.sec.v6", &empty_err(v6.g("err")), KEY);
    }
    let one = |k: &str| {
        let c = v6.g(k);
        let days = c.g("days").arr();
        let days = if days.is_empty() {
            String::new()
        } else {
            let l = join(&days[days.len().saturating_sub(7)..], " ", |d| tag("", format!("{} · {}", day_str(d.g("day").i()), tx!("ip.v6.day", a = fmt(d.g("ips")), b = fmt(d.g("n"))))));
            format!("<div class=\"small\">{}: {l}</div>", t("ip.v6.sum"))
        };
        let many = if c.g("ips").f() > 3.0 { format!(" <span class=\"c-chal\">{}</span>", t("ip.v6.many")) } else { String::new() };
        let top = table(
            c.g("top").arr(),
            &[
                col(t("ip.w.address"), |r| if r.g("ip").s() == &*s.ip { format!("{} {}", ip_link(r.g("ip")), tag("", t("ip.w.this_ip"))) } else { ip_link(r.g("ip")) }),
                count(t("ip.w.requests"), "n"),
                col(t("ip.w.blocked_n"), |r| bad_n(r.g("blk"), "·")).num(),
            ],
            "",
        );
        let ban = if p.g("protected").on() { String::new() } else { ban_net_button(c.g("net"), &tx!("ip.v6.ban", k = k)) };
        let sum = format!("<div class=\"small\">{}{many}</div>", tx!("ip.v6.last60", a = fmt(c.g("ips")), b = fmt(c.g("n")), c = fmt(c.g("blk"))));
        sec(&format!("/{k} · {}", ev(c.g("net"))), &(sum + &days + &top + &ban), "", k)
    };
    cols(one("64") + &one("48")) + &format!("<div class=\"mut small ipp-note\">{}</div>", t("ip.v6.note"))
}

/// Addresses sharing a fingerprint or user agent, and those acting together.
pub fn shared_html(s: &Page) -> String {
    let x = val(&s.x);
    if !x.on() {
        let wait = empty(t("ip.load.calc"));
        return cols(sect("ip.sec.fpnet", &wait, "parmak-izi-ua-agi") + &sect("ip.sec.coord", &wait, "koordineli-davranis"));
    }
    let (f, c) = (x.g("fpnet"), x.g("coordinated").arr());
    let pick = |r: &Value| format!("<input type=\"checkbox\" data-bip=\"{}\" data-basn=\"{}\">", ev(r.g("ip")), ev(r.g("asn")));
    let bulk = |rows: &[Value]| {
        if rows.is_empty() {
            return String::new();
        }
        format!(
            "<div class=\"ipp-bulk\"><label class=\"chk small\"><input type=\"checkbox\" data-bipall> {}</label><button class=\"btn xs danger\" data-act=\"bulk\">{}</button><span class=\"mut small\">{}</span></div>",
            t("ip.fpn.select_all"),
            t("ip.fpn.bulk"),
            t("ip.fpn.bulk_note")
        )
    };
    let top = f.g("top").arr();
    let prints = bulk(top)
        + &table(
            top,
            &[
                col("", pick),
                col("IP", |r| ip_link(r.g("ip"))),
                col(t("ip.w.cc_asn"), |r| format!("{} · {} {}", ev(r.g("cc")), ev(r.g("asn")), mut_(ev(r.g("asn_name"))))).clip(|r| format!("{} {}", r.g("asn").text(), r.g("asn_name").text())),
                col(t("ip.w.shared"), |r| {
                    let l = r.g("fp").arr();
                    let a = if l.is_empty() { String::new() } else { format!("<span class=\"tag\" title=\"{}\">{}</span>", join(l, ", ", ev), tx!("ip.fpn.n_fp", n = l.len())) };
                    let b = if r.g("ua").on() { tag("", t("ip.w.same_ua_l")) } else { String::new() };
                    format!("{a} {b}")
                }),
                count(t("ip.w.requests"), "n"),
                col(t("ip.w.blocked"), |r| bad_n(r.g("blocked"), &mut_("·"))).num(),
            ],
            &t("ip.fpn.none"),
        );
    let patterns = |r: &Value| join(r.g("patterns").arr(), ", ", |x| x.text());
    let together = bulk(c)
        + &table(
            c,
            &[
                col("", pick),
                col("IP", |r| ip_link(r.g("ip"))),
                count(t("ip.fpn.shared_min"), "shared"),
                col(t("ip.w.similarity"), |r| pctf(r.g("jaccard"))).num(),
                col(t("ip.w.patterns"), |r| esc(patterns(r))).clip(patterns),
            ],
            &t("ip.fpn.co_none"),
        );
    let sub = tx!("ip.sub.fpnet", a = fmt(f.g("ips")), b = fmt(f.g("ccs")), c = fmt(f.g("asns")));
    cols(sec(&t("ip.sec.fpnet"), &prints, &sub, "parmak-izi-ua-agi") + &sec(&t("ip.sec.coord"), &together, &t("ip.sub.coord"), "koordineli-davranis"))
}

// ---------- identity and outside sources ----------
fn rdns_steps(r: &Value) -> String {
    if !r.on() {
        return small_mut(t("ip.load.rdns"));
    }
    let steps = join(r.g("steps").arr(), "", |s| {
        let v = if s.g("value_code").on() { tx!(&format!("ip.id.val.{}", s.g("value_code").text()), e = s.g("error").text()) } else { s.g("value").text() };
        format!("<li class=\"{}\"><b>{}</b> <span class=\"mono\">{}</span></li>", if s.g("ok").on() { "c-ok" } else { "c-deny" }, esc(by_code("id.step", s.g("step_code"), s.g("step"))), esc(v))
    });
    let bot = if r.g("bot").on() {
        format!("<div class=\"small\">{}: {}</div>", tx!("ip.id.bot_how", b = ev(r.g("bot"))), tag("", esc(bot_method(r.g("bot_method")))))
    } else {
        String::new()
    };
    format!("<ol class=\"ipp-steps\">{steps}</ol>
      {bot}")
}
fn cloud(c: &Value) -> String {
    if !c.on() {
        return small_mut(t("ip.load.lower"));
    }
    if c.g("loading").on() {
        return small_mut(t("ip.id.cloud_dl"));
    }
    let relay = if c.g("relay").arr().is_empty() { String::new() } else { format!("<div class=\"warnline\">{}</div>", t("ip.id.relay")) };
    let hits = join(c.g("matches").arr(), "", |m| {
        let service = if m.g("service").on() { format!(" · {}", ev(m.g("service"))) } else { String::new() };
        format!("<div><b>{}</b> · {}{service} <span class=\"mono mut\">{}</span> {}</div>", ev(m.g("provider")), ev(m.g("region")), ev(m.g("cidr")), tag("", t("ip.id.official")))
    });
    let hits = if hits.is_empty() { small_mut(tx!("ip.id.not_in", l = join(c.g("sources").arr(), ", ", ev))) } else { hits };
    let owner = if c.g("asn_provider").on() {
        format!("<div class=\"small\">{}: <b>{}</b> {} {}</div>", t("ip.id.asn_owner"), ev(c.g("asn_provider")), tag("", t("ip.id.asn_match")), mut_(t("ip.id.asn_note")))
    } else {
        String::new()
    };
    relay + &hits + &owner
}
fn place(s: &Page, p: &Value) -> String {
    let mut ccs: Vec<&str> = vec![];
    for e in s.events.iter() {
        let c = e.g("cc").s();
        if !ccs.contains(&c) {
            ccs.push(c)
        }
    }
    let (cc, name) = (p.g("cc").s(), p.g("rdns").text());
    let tld = name.rsplit('.').next().unwrap_or("").to_uppercase();
    let two = tld.chars().count() == 2;
    let moves = if ccs.len() > 1 { format!(" {}", tag("chal", t("ip.id.cc_moves"))) } else { String::new() };
    let differs = if two && cc != "--" && tld != cc && tld != "EU" { format!(" {}", tag("chal", t("ip.id.cc_diff"))) } else { String::new() };
    format!(
        "<div class=\"small\">{}: <b>{}</b> · {}: {} · {}: <b>{}</b>
    {moves}{differs}</div>
    {}",
        t("ip.id.geoip"),
        esc(cc),
        t("ip.id.ev_cc"),
        if ccs.is_empty() { "—".into() } else { join(&ccs, ", ", |c| format!("<b>{}</b>", esc(c))) },
        t("ip.id.rdns_tld"),
        if two { esc(&tld) } else { "—".into() },
        small_mut(t("ip.id.cc_note"))
    )
}
fn rdap(r: &Value) -> String {
    if !r.on() {
        return format!("<button class=\"btn sm\" data-act=\"rdap\">{}</button> <span class=\"mut small\">{}</span>", t("ip.id.rdap_get"), t("ip.id.rdap_note"));
    }
    if r.g("err").on() {
        return empty_err(r.g("err"));
    }
    let mail = ev(r.g("abuse_email"));
    format!(
        "<dl class=\"ipp-dl\">
      <dt>{}</dt><dd>{} <span class=\"mono mut\">{}</span></dd>
      <dt>{}</dt><dd class=\"mono\">{} {}</dd>
      <dt>{}</dt><dd>{} {}</dd>
      <dt>{}</dt><dd>{}</dd>
      <dt>{}</dt><dd class=\"mut small\">{}</dd></dl>",
        t("ip.w.network"),
        ev_dash(r.g("name")),
        ev(r.g("handle")),
        t("ip.id.range"),
        ev_dash(r.g("range")),
        join(r.g("cidr").arr(), ", ", ev),
        t("ip.id.org"),
        ev_dash(r.g("org")),
        if r.g("country").on() { format!("· {}", ev(r.g("country"))) } else { String::new() },
        t("ip.id.abuse"),
        if mail.is_empty() { "—".into() } else { format!("<a href=\"mailto:{mail}\">{mail}</a>") },
        t("ip.id.source"),
        ev(r.g("source"))
    )
}
pub fn ident_html(s: &Page) -> String {
    let p = val(&s.p);
    let ip = encode(&p.g("ip").text());
    let mut ext = vec![
        ("AbuseIPDB", format!("https://www.abuseipdb.com/check/{ip}")),
        ("Shodan", format!("https://www.shodan.io/host/{ip}")),
        ("Censys", format!("https://search.censys.io/hosts/{ip}")),
        ("GreyNoise", format!("https://viz.greynoise.io/ip/{ip}")),
        ("VirusTotal", format!("https://www.virustotal.com/gui/ip-address/{ip}")),
        ("ipinfo.io", format!("https://ipinfo.io/{ip}")),
    ];
    if !no_asn(p) {
        ext.push(("bgp.he.net", format!("https://bgp.he.net/{}", encode(p.g("asn").s()))));
    }
    let links = join(&ext, "", |(l, u)| format!("<a class=\"btn xs ghost\" href=\"{u}\" target=\"_blank\" rel=\"noreferrer noopener\" referrerpolicy=\"no-referrer\">{l} ↗</a>"));
    let sources = format!("<div class=\"ipp-chips\">{links}</div>{}", pro::ip::feed_line(p));
    let mail = if p.g("protected").on() {
        String::new()
    } else {
        format!("<button class=\"btn xs ghost\" data-act=\"mail\">{}</button>", t("ip.id.mail"))
    };
    // the e-mail to the owner stands beside the report to AbuseIPDB, without it beside the owner
    let abuse = pro::ip::abuse(p, &mail);
    let mail = if abuse.is_empty() { mail } else { String::new() };
    cols(sect("ip.sec.rdns", &rdns_steps(val(&s.rdns)), "rdns-dogrulama-adimlari") + &sect("ip.sec.cloud", &cloud(val(&s.cloud)), "bulut-saglayici") + &sect("ip.sec.geo", &place(s, p), "konum-tutarliligi"))
        + &cols(sec("WHOIS / RDAP", &rdap(val(&s.rdap)), &mail, "whois-rdap") + &abuse)
        + &sect("ip.sec.ext", &sources, "dis-kaynaklar")
}
