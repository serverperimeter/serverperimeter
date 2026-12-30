//! Simple mode · one site: its state, the figures of the chosen window, the last 24 hours, why requests were blocked, its
//! rules, suggestions for it where a paid module makes them. Address: #site?h=<domain>; it is not in the menu, the cards of Sites open it.
//! Requests with and without "www." belong to the same site: their numbers are added.
use super::super::{can_write, frame::tab_allowed};
use super::*;
use crate::pro;

const TREND_EVERY: f64 = 300_000.0;

struct Hour {
    t: f64,
    n: f64,
    blocked: f64,
}
struct Trend {
    host: String,
    at: f64,
    hours: Vec<Hour>,
}
#[derive(Default)]
struct S {
    el: Option<HtmlElement>,
    host: String,
    trend: Option<Trend>,
    /// The tab is being opened: the shell refreshes it.
    entering: bool,
}
thread_local! {
    static S_: RefCell<S> = RefCell::default();
}
fn host() -> String {
    S_.with_borrow(|s| s.host.clone())
}
fn part(sel: &str) -> HtmlElement {
    S_.with_borrow(|s| s.el.clone()).expect("site tab").must(sel)
}

/// Glossary entry of a reason; the others explain themselves.
fn why_term(act: &str) -> Option<&'static str> {
    Some(match act {
        "ban" => "network",
        "abuse" => "abuse_list",
        "feed" => "threat_list",
        "trap" => "honeypot",
        "rdns" => "rdns",
        "ua" | "uatp" => "user_agent",
        "fp" => "fingerprint",
        "asn" => "asn",
        "url" => "url_pattern",
        "rl" => "rate_limit",
        _ => return None,
    })
}
/// Site a URL pattern starts with: `^www\.example\.com/…`
fn pattern_host(v: &str) -> Option<String> {
    let (h, _) = v.strip_prefix('^')?.split_once('/')?;
    let h = h.replace("\\.", ".");
    (!h.is_empty() && h.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))).then(|| bare(&h).to_string())
}
/// Site a rule belongs to; `None`: every site.
pub(crate) fn rule_host(r: &Value) -> Option<String> {
    if r.g("host").on() {
        return Some(bare(r.g("host").s()).into());
    }
    if r.g("kind").s() == "url" { pattern_host(r.g("value").s()) } else { None }
}

pub struct Site;
impl Tab for Site {
    fn interval(&self) -> i32 {
        15_000
    }
    fn init(&self, el: &HtmlElement) {
        let panel = |title: &str, sub: &str, id: &str, cls: &str| cat!("<div class=\"panel\"><div class=\"ph wrap\"><h3>", te(title), "</h3>", sub, "</div><div", cls, " id=\"", id, "\"></div></div>");
        el.html(&cat!(
            "<div class=\"s-crumb\"><a href=\"#siteler\">‹ ",
            te("simple.site.back"),
            "</a><span class=\"sp\"></span><a class=\"btn sm ghost\" id=\"st-adv\" hidden>",
            te("simple.site.advanced"),
            "</a></div><div class=\"s-verdict\" id=\"st-verdict\">",
            loading(),
            "</div><div id=\"st-body\" hidden><div class=\"s-figs\" id=\"st-figs\"></div><div class=\"cols-1-1\">",
            panel("simple.site.trend", "", "st-trend", " class=\"pb\""),
            panel("simple.site.reasons", "<span class=\"sub\" id=\"st-win\"></span>", "st-why", ""),
            "</div>",
            pro::simple::site_panel(),
            panel("simple.site.rules", "", "st-rules", ""),
            "</div>"
        ));
        el.on("click", |e| {
            if !common_click(&e) {
                pro::simple::site_click(&e)
            }
        });
        S_.with_borrow_mut(|s| s.el = Some(el.clone()));
    }
    fn show(&self) {
        S_.with_borrow_mut(|s| s.entering = true)
    }
    fn params(&self, p: &Value) {
        let h = p.g("h").text().trim().to_lowercase();
        let h = bare(&h);
        if h.is_empty() {
            return;
        }
        let want = format!("#site?h={}", encode(h));
        if hash() != want {
            set_url(&want)
        }
        if h == host() {
            return;
        }
        let entering = S_.with_borrow_mut(|s| {
            s.host = h.into();
            s.trend = None;
            s.entering
        });
        let v = part("#st-verdict");
        v.set_class_name("s-verdict");
        v.html(&loading());
        part("#st-body").hide(true);
        if !entering {
            spawn(async {
                if refresh(true).await.is_err() {
                    part("#st-verdict").html(&load_failed())
                }
            })
        }
    }
    fn refresh(&self, force: bool) -> Option<Job> {
        S_.with_borrow_mut(|s| s.entering = false);
        Some(Box::pin(refresh(force)))
    }
}

async fn refresh(force: bool) -> Res<()> {
    let (site, m) = (host(), state().m);
    if site.is_empty() {
        part("#st-verdict").html(&empty(&t("simple.site.pick")));
        return Ok(());
    }
    let blocked = format!("/api/blocked?m={m}");
    let (((st, health), (blk, bans)), (sug, _)) =
        join(join(join(load_stats(force), api("/api/health")), join(api(&blocked), load_bans())), join(pro::simple::load_site(), load_trend(site.clone()))).await;
    let st = st?;
    if site != host() {
        return Ok(());
    }
    let health = health.unwrap_or_default();
    paint_verdict(&site, health.arr().iter().find(|h| h.g("host").s() == site));
    let adv = part("#st-adv");
    adv.hide(!can_write() || scoped() || !tab_allowed("canli"));
    adv.set("href", &format!("#canli?q={}", encode(&format!("host:{site}"))));
    paint_figures(&site, &st, blk.ok().as_ref());
    part("#st-trend").html(&S_.with_borrow(|s| s.trend.as_ref().map_or_else(load_failed, |t| trend_html(&t.hours))));
    part("#st-rules").html(&bans.map_or_else(|_| load_failed(), |b| rules_html(&site, b.arr())));
    pro::simple::paint_site(&part("#st-body"), &site, sug);
    part("#st-win").txt(&tf("simple.site.window", &[("m", &m)]));
    part("#st-body").hide(false);
    Ok(())
}

fn paint_verdict(site: &str, h: Option<&Value>) {
    let cls = h.map_or("", |h| match h.g("status").s() {
        "ok" => "ok",
        "warn" => "warn",
        _ => "bad",
    });
    let title = match cls {
        "" => "simple.site.v_none",
        "ok" => "simple.site.v_ok",
        _ => "simple.site.v_bad",
    };
    let text = match h {
        None => t("simple.site.v_none_sub"),
        Some(h) if !h.g("reasons").arr().is_empty() => list_text(h.g("reasons"), "; "),
        Some(h) => tf("simple.site.v_ok_sub", &[("v", &fmt1(h.g("rps")))]),
    };
    let v = part("#st-verdict");
    v.set_class_name(&format!("s-verdict {}", if cls.is_empty() { "none" } else { cls }));
    v.html(&cat!("<span class=\"lamp ", cls, "\"></span><div><h2>", tfe(title, &[("host", &site)]), "</h2><p>", esc(text), "</p></div>"));
}

// ---------------------------------------------------------------- figures and reasons
fn paint_figures(site: &str, st: &Value, blk: Option<&Value>) {
    let tr = site_traffic(st, site);
    // /api/stats has the 100 busiest sites
    let known = !tr.rows.is_empty() || st.g("hosts").arr().len() < 100;
    let list = blk.map_or(&[][..], |b| b.g("by_host").arr());
    let mine: Vec<&Value> = list.iter().filter(|r| bare(r.g("host").s()) == site).collect();
    // The list of blocked requests has the 30 most blocked names. The number of a site that is not in it cannot be larger
    // than the smallest one in it.
    let cut = list.len() >= 30;
    let missing = if cut && (tr.n > 0.0 || !known) {
        tr.rows.iter().filter(|r| !mine.iter().any(|x| x.g("host") == r.g("host"))).count().max(mine.is_empty() as usize)
    } else {
        0
    };
    let slack = missing as f64 * list.last().map_or(0.0, |r| r.g("n").f());
    let mut acts: Vec<(&str, f64)> = vec![];
    let (mut chal, mut deny) = (0.0, 0.0);
    for (a, n) in mine.iter().flat_map(|r| r.g("acts").entries()) {
        let n = n.f();
        if a == "chal" {
            chal += n;
            continue;
        }
        deny += n;
        match acts.iter_mut().find(|x| x.0 == a) {
            Some(x) => x.1 += n,
            None => acts.push((a, n)),
        }
    }
    let none = te("simple.site.unmeasured");
    let of_all = |n: f64| tfe("simple.status.share", &[("p", &pct(share(n, tr.n)))]);
    let count = |n: f64, k: String, cls: &str| {
        if blk.is_none() {
            return card(&k, "—", &none, "");
        }
        let v = if known { (n + slack).min(tr.n) } else { n + slack };
        card(&k, &cat!(pick(slack > 0.0, "≤ ", ""), fmt(v)), &if slack > 0.0 { te("simple.site.at_most") } else { of_all(n) }, pick(n > 0.0, cls, ""))
    };
    let measured = |v: f64| if known { fmt(v) } else { "—".into() };
    let note = |s: String| if known { s } else { none.clone() };
    let speed = if tr.rows.len() > 1 { tfe("simple.site.speed_of", &[("host", &tr.rows[0].g("host").text())]) } else { te("simple.status.speed_sub") };
    part("#st-figs").html(&cat!(
        card(&te("simple.status.visitors"), &measured(tr.n), &note(tfe("simple.site.window", &[("m", &st.g("minutes").text())])), ""),
        count(deny, te("simple.status.blocked"), "deny"),
        count(chal, term("challenge"), "chal"),
        card(&te("simple.status.errors"), &measured(tr.err5), &note(of_all(tr.err5)), pick(tr.err5 > 0.0, "e5", "")),
        card(&term("p95"), &if tr.n > 0.0 { esc(msf(tr.p95)) } else { "—".into() }, &speed, "")
    ));

    acts.sort_by(|a, b| b.1.total_cmp(&a.1));
    let max = acts.first().map_or(0.0, |x| x.1);
    let li = |(a, n): &(&str, f64)| {
        let label = t(&format!("simple.site.why.{a}"));
        let label = why_term(a).map_or_else(|| esc(&label), |k| term_as(k, &label));
        cat!("<li><span>", label, "</span><b>", fmt(*n), "</b><i style=\"width:", format!("{:.1}", share(*n, max)), "%\"></i></li>")
    };
    part("#st-why").html(&if blk.is_none() {
        load_failed()
    } else if acts.is_empty() {
        empty(&t(pick(slack > 0.0, "simple.site.reasons_cut", "simple.site.reasons_none")))
    } else {
        cat!("<ol class=\"s-why-list\">", acts.iter().take(5).map(li).collect::<String>(), "</ol>")
    });
}

// ---------------------------------------------------------------- last 24 hours
async fn load_trend(site: String) {
    if S_.with_borrow(|s| s.trend.as_ref().is_some_and(|t| t.host == site && now_ms() - t.at < TREND_EVERY)) {
        return;
    }
    let url = |h: &str| format!("/api/heatmap?days=1&host={}", encode(h));
    let (u1, u2) = (url(&site), url(&format!("www.{site}")));
    let (own, www) = join(api(&u1), api(&u2)).await;
    if site != host() {
        return;
    }
    let trend = own.ok().map(|own| {
        // cells are day × hour in the zone of the server; within 24 hours every hour has one
        let mut cells = vec![(0.0, 0.0); 7 * 24];
        for c in own.g("cells").arr().iter().chain(www.unwrap_or_default().g("cells").arr()) {
            if let Some(x) = cells.get_mut((c.g("dow").i() * 24 + c.g("hour").i()) as usize) {
                x.0 += c.g("n").f();
                x.1 += c.g("blocked").f().max(0.0);
            }
        }
        let (now, zone) = (now().floor(), server_tz());
        let hour = |i: i32| {
            let at = now - i as f64 * 3600.0;
            let z = tz_parts(at, Some(&zone));
            let (n, blocked) = cells[(z.dow * 24 + z.h) as usize];
            Hour { t: at - (z.mi * 60 + z.s) as f64, n, blocked }
        };
        Trend { host: site, at: now_ms(), hours: (0..24).rev().map(hour).collect() }
    });
    S_.with_borrow_mut(|s| s.trend = trend);
}
fn trend_html(hs: &[Hour]) -> String {
    let max = hs.iter().map(|h| h.n).fold(0.0, f64::max);
    let Some(peak) = hs.iter().find(|h| h.n == max && max > 0.0) else { return empty(&t("simple.site.trend_none")) };
    let bar = |h: &Hour| {
        cat!(
            "<span title=\"",
            tfe("simple.site.trend_bar", &[("h", &hm(h.t)), ("n", &fmt(h.n)), ("blocked", &fmt(h.blocked))]),
            "\"><i style=\"height:",
            format!("{:.1}", share(h.n, max)),
            "%\"><b style=\"height:",
            format!("{:.1}", share(h.blocked.min(h.n), h.n)),
            "%\"></b></i></span>"
        )
    };
    let at = |i: usize| cat!("<span>", hs.get(i).map(|h| hm(h.t)).unwrap_or_default(), "</span>");
    let sum = |f: fn(&Hour) -> f64| fmt(hs.iter().map(f).sum::<f64>());
    cat!(
        "<div class=\"s-trend\" aria-hidden=\"true\">",
        hs.iter().map(bar).collect::<String>(),
        "</div><div class=\"s-trend-x mut small\" aria-hidden=\"true\">",
        at(0),
        at(12),
        at(23),
        "</div><div class=\"s-leg small\"><span><i class=\"acc\"></i>",
        te("simple.site.trend_total"),
        " <b>",
        sum(|h| h.n),
        "</b></span><span><i class=\"deny\"></i>",
        te("simple.status.blocked"),
        " <b>",
        sum(|h| h.blocked),
        "</b></span></div><p class=\"mut small\">",
        tfe("simple.site.trend_peak", &[("h", &hm(peak.t)), ("n", &fmt(peak.n))]),
        "</p>"
    )
}

// ---------------------------------------------------------------- rules
/// How many cover every site, and where they are listed.
pub(crate) fn elsewhere(n: usize, key: &str, tab: &str) -> String {
    when(n > 0 && !scoped(), || {
        cat!(
            "<div class=\"s-more\"><span class=\"mut\">",
            tfe(key, &[("n", &fmt(n))]),
            "</span><button type=\"button\" class=\"btn sm ghost\" data-go=\"",
            tab,
            "\">",
            te("simple.look"),
            "</button></div>"
        )
    })
}
fn rules_html(site: &str, bans: &[Value]) -> String {
    let row = |b: &Value| {
        let action = b.g("action").s();
        let v = esc(rule_value(b));
        cat!(
            "<li><div><span class=\"tag ",
            super::preview::tag_of(action),
            "\">",
            te(&format!("simple.act.{action}")),
            "</span> ",
            kind_name(b.g("kind").s()),
            " <code class=\"s-wrap\">",
            v,
            "</code><div class=\"mut small\">",
            when(b.g("note").on(), || format!("{} · ", ev(b.g("note")))),
            esc(ago(b.g("created"))),
            " · ",
            tfe("simple.site.rule_hits", &[("n", &fmt(b.g("hits_60m").f()))]),
            "</div></div>",
            when(may_rule(b.g("host")), || cat!("<button type=\"button\" class=\"btn sm ghost\" data-unban=\"", ev(b.g("id")), "\" data-v=\"", v, "\">", te("common.remove"), "</button>")),
            "</li>"
        )
    };
    let (mut own, mut global) = (String::new(), 0);
    for b in bans {
        match rule_host(b) {
            Some(h) if h == site => own.push_str(&row(b)),
            None => global += 1,
            _ => {}
        }
    }
    let list = if own.is_empty() { empty(&t("simple.site.rules_none")) } else { cat!("<ul class=\"s-list\">", own, "</ul>") };
    list + &elsewhere(global, "simple.site.rules_global", "engel")
}
#[cfg(test)]
mod tests {
    use super::pattern_host;
    #[test]
    fn site_of_a_pattern() {
        let h = |s| pattern_host(s);
        assert_eq!(h(r"^www\.example\.com/wp-login").as_deref(), Some("example.com"));
        assert_eq!(h("^shop.example.com/").as_deref(), Some("shop.example.com"));
        for v in [r"\.example\.com/x", "^/wp-login", "^[a-z]+/x", r"^example\.com", r"^exa\d\.com/"] {
            assert_eq!(h(v), None, "{v}");
        }
    }
}
