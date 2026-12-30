//! The board: columns with country cards, the bar of pending changes with its simulation, the undo bar.
use super::*;
use std::borrow::Cow;
use std::cmp::Ordering;

const COLS: [&str; 4] = ["open", "deny", "shadow", "chal"];

pub fn col_name(k: &str) -> String {
    match k {
        "deny" => "Ban".into(),
        "chal" => "Challenge".into(),
        k => t(&format!("rules.cty.col.{k}")),
    }
}

fn rows(s: &S) -> Vec<Cow<'_, Value>> {
    let mut l: Vec<Cow<Value>> = s.items().iter().map(Cow::Borrowed).collect();
    if s.all {
        let mut seen: std::collections::HashSet<&str> = s.items().iter().map(|r| r.g("cc").s()).collect();
        for cc in s.d.g("groups").entries().into_iter().flat_map(|g| g.1.arr()) {
            if seen.insert(cc.s()) {
                l.push(Cow::Owned(json!({ "cc": cc, "state": "open", "n": 0, "score": 0, "locked": has_text(s.d.g("locked"), cc.s()) })));
            }
        }
    }
    l.retain(|r| {
        let cc = r.g("cc").s();
        (s.all || r.g("n").f() > 0.0 || r.g("state").s() != "open" || s.pending(cc).is_some())
            && (s.q.is_empty() || cc.to_lowercase().contains(&s.q) || cc_name(cc).to_lowercase().contains(&s.q))
    });
    let down = |k: &str, a: &Value, b: &Value| b.g(k).f().total_cmp(&a.g(k).f());
    l.sort_by(|a, b| match s.sort.as_str() {
        "score" => down("score", a, b).then_with(|| down("n", a, b)),
        "name" => collate(&cc_name(a.g("cc").s()), &cc_name(b.g("cc").s())),
        "n" => down("n", a, b),
        _ => Ordering::Equal,
    });
    l
}

fn spark(l: &Value) -> String {
    let v: Vec<f64> = l.arr().iter().map(Jx::f).collect();
    if v.is_empty() {
        return String::new();
    }
    let mx = max_of(v.iter().copied(), 1.0);
    let p = points(&v, 60.0, |y| 15.0 - y / mx * 14.0);
    h!["<svg class=\"u-sp\" viewBox=\"0 0 60 16\" aria-hidden=\"true\"><polyline points=\"", p, "\" fill=\"none\" stroke=\"var(--fg2)\" stroke-width=\"1.2\"/></svg>"]
}
fn left(ts: &Value) -> String {
    let s = ts.f() - now();
    if s <= 0.0 {
        t("rules.cty.over")
    } else if s < 3600.0 {
        h![(s / 60.0).ceil(), " ", unit("min")]
    } else if s < 86400.0 {
        h![round(s / 3600.0), " ", unit("h")]
    } else {
        tx!("core.unit.days", n = round(s / 86400.0))
    }
}

fn card(s: &S, r: &Value) -> String {
    let (cc, n, state) = (r.g("cc").s(), r.g("n"), r.g("state").s());
    let (moved, locked, name) = (s.pending(cc), r.g("locked").on(), esc(cc_name(cc)));
    let tag = |cls: &str, tip: &str, l: String| h!["<span class=\"tag ", cls, "\" title=\"", tip, "\">", l, "</span>"];
    let clock = |ts: &Value| h!["⏱ ", left(ts)];
    let hosts = r.g("host_rules").arr();
    let marks = h![
        moved.map(|to| h!["<span class=\"tag pri\">→ ", col_name(to), "</span>"]).unwrap_or_default(),
        when(r.g("rule").g("expires").on(), || tag("mut", &t("rules.cty.rule_end"), clock(r.g("rule").g("expires")))),
        when(r.g("shadow").on(), || tag("mut", &t("rules.cty.shadow_end"), clock(r.g("shadow").g("until")))),
        when(state.starts_with("inherit-"), || {
            let (cls, l) = if state.ends_with("deny") { ("deny", "rules.cty.global_ban") } else { ("chal", "rules.cty.global_chal") };
            tag(cls, &t("rules.cty.global_tip"), t(l))
        }),
        when(!hosts.is_empty(), || tag("deny", &esc(list(r.g("host_rules"), ", ")), tx!("rules.cty.host_bans", n = hosts.len())))
    ];
    let top = r.g("top_hosts").arr();
    let top = when(!top.is_empty(), || h![" · ", esc(joined(top, ", ", |x| h![host_name(x.at(0)), " ", x.at(1).text()]))]);
    let figures = when(n.on(), || {
        let blk = 100.0 * r.g("blocked").f() / n.f();
        h![
            "<div class=\"u-r2\"><span>", fmt(n), " <span class=\"mut\">", t("rules.cty.req_sm"), "</span></span><span>", fmt(r.g("ips")), " <span class=\"mut\">IP</span></span><span class=\"", pick(blk > 50.0, "c-deny"), "\">",
            pct(blk), " <span class=\"mut\">", t("rules.cty.blk_sm"), "</span></span><span class=\"c-ok\" title=\"", t("rules.cty.real_tip"), "\">", fmt(r.g("real")), " <span class=\"mut\">", t("rules.cty.real_sm"), "</span></span>",
            spark(r.g("trend")), "</div>"
        ]
    });
    h![
        "<div class=\"u-card", pick(s.sel.iter().any(|x| x == cc), " sel"), pick(moved.is_some(), " moved"), pick(locked, " locked"), "\" data-cc=\"", esc(cc), "\" draggable=\"true\" title=\"", name, top, "\">
<div class=\"u-r1\"><span class=\"u-fl\">", flag(cc), "</span><b class=\"u-nm\">", name, "</b><span class=\"mut mono small\">", esc(cc), "</span>", when(locked, || tag("mut", &t("rules.cty.lock_tip"), t("rules.cty.lock"))), "
<span class=\"sp\"></span>", when(n.on(), || tag(risk(r.g("score")), &t("rules.cty.risk_tip"), ev(r.g("score")))),
        "<button type=\"button\" class=\"btn xs ghost u-info\" data-info title=\"", t("rules.cty.report_tip"), "\">", t("rules.cty.report_btn"), "</button></div>",
        figures, when(!marks.is_empty(), || h!["<div class=\"u-r3\">", marks, "</div>"]), "</div>"
    ]
}

fn markup(s: &S) -> String {
    let mut groups: [(f64, usize, String); 4] = Default::default();
    for r in rows(s) {
        let st = s.state_of(r.g("cc").s(), r.g("state").s());
        let g = &mut groups[COLS.iter().position(|c| *c == st).unwrap_or(0)];
        g.0 += r.g("n").f();
        g.1 += 1;
        g.2 += &card(s, &r);
    }
    // no challenge for a single site
    let shown = if s.host.is_empty() { 4 } else { 3 };
    let filtered = !s.q.is_empty();
    let cols = joined(COLS.iter().zip(groups).take(shown), "", |(k, (sum, n, cards))| {
        let btn = if *k == "open" {
            h!["<button type=\"button\" class=\"btn xs ghost\" data-inv title=\"", t("rules.cty.inv_tip"), "\">", t("rules.cty.inv_btn"), "</button>"]
        } else {
            when(n > 0, || {
                let (tip, l) = if filtered { ("rules.cty.open_vis_tip", "rules.cty.open_vis") } else { ("rules.cty.open_all_tip", "rules.cty.open_all") };
                h!["<button type=\"button\" class=\"btn xs ghost\" data-openall=\"", k, "\" title=\"", t(tip), "\">", t(l), "</button>"]
            })
        };
        h![
            "<div class=\"u-col k-", k, "\" data-col=\"", k, "\">
<div class=\"u-ch\"><b>", col_name(k), "</b><span class=\"mut small\">", tx!("rules.cty.n_cc", n = n), " · ", fmt(sum), " ", t("rules.cty.req_sm"), "</span><span class=\"sp\"></span>", btn, "</div>
<div class=\"mut small u-chd\">", t(&format!("rules.cty.hint.{k}")), "</div>
<div class=\"u-cards\">", or(cards, || empty(&t("rules.cty.drop_here"))), "</div></div>"
        ]
    });
    h!["<div class=\"u-board\" style=\"grid-template-columns:repeat(", shown, ",minmax(0,1fr))\">", cols, "</div>"]
}

/// Scroll place of a column: its first visible card and where it is.
struct Place {
    col: String,
    top: i32,
    card: Option<(String, f64)>,
}
pub fn render() {
    let Some(html) = S_.with_borrow(|s| (!s.matrix && !s.d.is_null()).then(|| markup(s))) else { return };
    let body = f("u-body");
    let keep: Vec<Place> = body
        .qa(".u-col")
        .into_iter()
        .filter_map(|c| {
            let l = c.q(".u-cards")?;
            let at = top_of(&l);
            let card = l.qa(".u-card").into_iter().find(|x| x.get_bounding_client_rect().bottom() > at + 2.0);
            Some(Place { col: c.data("col"), top: l.scroll_top(), card: card.map(|a| (a.data("cc"), top_of(&a) - at)) })
        })
        .collect();
    swap_html(&body, &html, || {
        for k in keep {
            let Some(l) = body.q(&format!(".u-col[data-col=\"{}\"] .u-cards", k.col)) else { continue };
            match k.card.and_then(|(cc, off)| l.q(&format!("[data-cc=\"{cc}\"]")).map(|a| top_of(&a) - top_of(&l) - off)) {
                Some(d) => l.set_scroll_top(l.scroll_top() + d as i32),
                None => l.set_scroll_top(k.top),
            }
        }
    });
    spawn(render_pend());
    render_undo();
}
pub fn mark_sel() {
    let sel = S_.with_borrow(|s| s.sel.clone());
    for c in f("u-body").qa("[data-cc]") {
        c.cls("sel", sel.contains(&c.data("cc")))
    }
}

pub fn render_undo() {
    let html = S_.with_borrow(|s| {
        let btn = |u: &Option<Undo>, k: &str, cls: &str, l: &str| {
            let Some(u) = u.as_ref().filter(|u| u.host == s.host) else { return String::new() };
            let n = u.back.len();
            let names = h![joined(u.back.iter().take(6), ", ", |x| cc_name(&x.0)), when(n > 6, || format!(" +{}", n - 6))];
            h!["<button type=\"button\" class=\"btn xs", cls, "\" data-undo=\"", k, "\" title=\"", esc(tx!("rules.cty.undo_tip", v = names)), "\">↶ ", t(l), ": ", esc(&names), "</button> "]
        };
        btn(&s.undo_deny, "deny", " ok", "rules.cty.undo_ban") + &btn(&s.undo_open, "open", "", "rules.cty.undo_open")
    });
    let bx = f("u-undo");
    bx.hide(html.is_empty());
    bx.html(&h!["<div class=\"u-pl\">", html, "</div>"]);
}

async fn render_pend() {
    let bx = f("u-pend");
    let Some((html, hit, host, seq)) = S_.with_borrow_mut(|s| {
        s.sim += 1;
        let n = s.pend.len();
        if n == 0 {
            return None;
        }
        let of = |to: &str| s.pend.iter().filter(|p| p.1 == to).map(|p| p.0.as_str()).collect::<Vec<_>>();
        let tags = joined([("open", "ok"), ("shadow", "mut"), ("chal", "chal"), ("deny", "deny")].map(|(k, cls)| (k, cls, of(k))).into_iter().filter(|x| !x.2.is_empty()), " ", |(k, cls, v)| {
            let l = match k {
                "chal" => "challenge".into(),
                "deny" => "ban".into(),
                k => t(&format!("rules.cty.to_{k}")),
            };
            h!["<span class=\"tag ", cls, "\">", l, ": ", esc(v[..v.len().min(12)].join(" ")), when(v.len() > 12, || format!(" +{}", v.len() - 12)), "</span>"]
        });
        let durs = ["perm", "1h", "24h", "7d", "idle7d", "idle30d"].map(|k| (k, t(&format!("rules.cty.dur.{k}"))));
        let html = h![
            "<div class=\"u-pl\"><b>", tx!("rules.cty.n_pend", n = n), when(!s.host.is_empty(), || h![" · ", esc(&s.host)]), "</b> ", tags, "</div>
<div class=\"u-pl\" id=\"u-sim\"><span class=\"mut small\">", t("rules.cty.sim_wait"), "</span></div>
<div class=\"u-pl\"><label class=\"small\">", t("rules.col.duration"), " <select class=\"in\" id=\"u-dur\">", options(&durs, &s.dur), "</select></label>
<input class=\"in\" id=\"u-note\" placeholder=\"", t("rules.cty.note_ph"), "\" value=\"", esc(&s.note), "\">
<span class=\"sp\"></span><button type=\"button\" class=\"btn ghost\" data-pc=\"clear\">", t("common.cancel"), "</button><button type=\"button\" class=\"btn pri\" data-pc=\"apply\">", t("rules.apply"), "</button></div>"
        ];
        let hit: Vec<String> = of("deny").into_iter().chain(of("chal")).map(String::from).collect();
        Some((html, hit, s.host.clone(), s.sim))
    }) else {
        return bx.hide(true);
    };
    // a refresh on the timer leaves the field somebody is typing in
    if !typing_in(&bx) {
        bx.html(&html);
    }
    bx.hide(false);
    let text = if hit.is_empty() {
        h!["<span class=\"mut small\">", t("rules.cty.sim_none"), "</span>"]
    } else {
        match post("/api/countries/simulate", &json!({ "ccs": hit, "host": host })).await {
            Ok(r) => simulation(&r),
            Err(e) => esc(&e.message),
        }
    };
    if S_.with_borrow(|s| s.sim == seq) {
        if let Some(x) = bx.q("#u-sim") {
            x.html(&text)
        }
    }
}
fn simulation(r: &Value) -> String {
    let b = |k: &str, cls: &'static str| h!["<b class=\"", pick(r.g(k).on(), cls), "\">", fmt(r.g(k)), "</b>"];
    let hosts = r.g("hosts").arr();
    h![
        "<span class=\"small\">", tx!("rules.cty.sim", req = b("n", ""), ips = b("ips", ""), real = b("real", "c-chal"), post = b("post", "c-deny")), "</span>",
        when(!hosts.is_empty(), || h!["<span class=\"mut small\"> · ", esc(joined(hosts.iter().take(6), ", ", |x| h![host_name(x.at(0)), " ", x.at(1).text()])), "</span>"]),
        "<span class=\"mut small\"> · ", t("rules.cty.sim_note"), "</span>"
    ]
}
