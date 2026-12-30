//! URL guard: a rate limit on a URL shape (host + path), per IP or in total → challenge / 429. A rule is tried on the past
//! log before it is saved; patterns are suggested from the last requests.
//! Source: /api/urlguard, /api/urlguard/rules, /api/urlguard/simulate, /api/urlguard/detect
use super::kit::*;
use crate::i18n::has;
use crate::prelude::*;

pub struct UrlGuard;

struct S {
    rules: Rc<Value>,
    det: Rc<Value>,
    /// "n5000": the last requests, "h6": the last hours
    win: String,
    sim_h: i64,
    /// Id of the rule being edited; null for a new one.
    id: Value,
    open: Vec<String>,
    seq: u32,
    sim_seq: u32,
}
thread_local! {
    static S_: RefCell<S> = RefCell::new(S { rules: Rc::default(), det: Rc::default(), win: "n5000".into(), sim_h: 0, id: Value::Null, open: vec![], seq: 0, sim_seq: 0 });
}
fn me() -> HtmlElement {
    el("#tab-urlguard")
}
fn f(id: &str) -> HtmlElement {
    me().must(&format!("#{id}"))
}

impl Tab for UrlGuard {
    fn interval(&self) -> i32 {
        30000
    }
    fn init(&self, el: &HtmlElement) {
        let win = S_.with_borrow(|s| s.win.clone());
        let last = [1000, 5000, 10000, 50000].map(|n| (format!("n{n}"), tx!("rules.ug.last_n", v = fmt(n))));
        let hours = [1, 6, 24].map(|n| (format!("h{n}"), tx!("rules.n_hours", n = n)));
        let wait = empty(&t("common.loading"));
        el.html(&h![
            r#"<div class="panel">
  <div class="ph wrap"><h3>"#, t("rules.ug.title"), r#"</h3><span class="sub">"#, t("rules.ug.sub"), r#"</span><span class="sp"></span>
    <button class="btn pri" type="button" data-a="new">"#, t("rules.ug.new"), r#"</button></div>
  <div class="tablewrap" id="ug-rules">"#, wait, r#"</div>
</div>
<div class="panel" id="ug-form" hidden></div>
<div class="panel">
  <div class="ph wrap"><h3>"#, t("rules.ug.det_title"), r#"</h3><span class="sub" id="ug-dsub"></span><span class="sp"></span>
    <span class="seg sm" id="ug-last">"#, seg("w", &[&last[..], &hours[..]].concat(), win), r#"</span></div>
  <div class="tablewrap tall" id="ug-det">"#, wait, "</div>\n</div>"
        ]);
        el.on("click", on_click);
        el.on("submit", |e| {
            e.prevent_default();
            run(save());
        });
        spawn(load_detect());
    }
    fn refresh(&self, _: bool) -> Option<Job> {
        Some(Box::pin(async {
            load().await;
            Ok(())
        }))
    }
}

// ---------- texts ----------
fn r100(v: &Value) -> f64 {
    round(v.f() * 100.0)
}
fn pc(v: &Value) -> String {
    tx!("rules.ug.pct", v = r100(v))
}
fn act(a: &str) -> String {
    if a == "rl" { t("rules.ug.act_rl") } else { "challenge".into() }
}
fn sig(code: &Value) -> String {
    let k = format!("rules.ug.sig.{}", code.s());
    if has(&k) { t(&k) } else { code.text() }
}
/// The server gives reasons as sentences of its own language; they are written again from the same measurements.
fn sig_text(p: &Value, s: &Value) -> String {
    let k = format!("rules.ug.sigt.{}", s.g("code").s());
    if !has(&k) {
        return s.g("text").text();
    }
    let r = |k: &str| r100(p.g(k));
    let n = |k: &str| fmt(p.g(k));
    tx!(
        &k,
        ips = n("ips"),
        per = fmt_n(p.g("per_ip"), 1),
        single = r("single"),
        fps = r("fp_share"),
        fp = p.g("fp"),
        focus = r("fp_focus"),
        lang = r("lang"),
        al = cut(&p.g("al").text(), 20),
        noref = r("noref"),
        q = n("queries"),
        max = n("max_ip"),
        trend = r("trend"),
        asns = r("asn_share"),
        asn = p.g("asn"),
        share = r("share")
    )
}
fn why(p: &Value) -> String {
    let s = p.g("suggest");
    if s.g("window").n() == Some(0.0) {
        tx!("rules.ug.why.spread", ips = fmt(p.g("ips")), per = fmt_n(p.g("per_ip"), 1))
    } else if s.g("scope").s() == "all" {
        tx!("rules.ug.why.rate", rpm = fmt(p.g("rpm")), lim = fmt(s.g("limit")))
    } else if p.g("per_ip").f() >= 10.0 {
        tx!("rules.ug.why.heavy", max = fmt(p.g("max_ip")))
    } else {
        t("rules.ug.why.mild")
    }
}
fn fp_why(p: &Value) -> String {
    tx!("rules.ug.fp_why", v = r100(p.g("fp_focus")))
}
fn rule_text(r: &Value) -> String {
    let who = t(match r.g("scope").s() {
        "ip" => "rules.ug.who_ip",
        "fp" => "rules.ug.who_fp",
        _ => "rules.ug.who_all",
    });
    let lim = if r.g("window").f() == 0.0 { t("rules.ug.lim_any") } else { tx!("rules.ug.lim", n = r.g("limit"), s = r.g("window")) };
    tx!("rules.ug.rule", who = who, lim = lim, act = act(r.g("action").s()))
}
fn host_of(r: &Value) -> String {
    or(r.g("host").text(), || "*".into())
}
fn target(r: &Value) -> String {
    let m = match r.g("match").s() {
        "prefix" => t("rules.ug.m_prefix"),
        "exact" => t("rules.ug.m_exact"),
        _ => "regex".into(),
    };
    h![esc(host_of(r)), "<b>", r.g("path"), "</b> <span class=\"mut small\">", m, "</span>"]
}
/// Series [[time, all, caught]] as bars, the caught part red.
fn bars(l: &Value, h: f64) -> String {
    let l = l.arr();
    if l.is_empty() {
        return h!["<span class=\"mut small\">", t("rules.ug.no_data"), "</span>"];
    }
    let mx = max_of(l.iter().map(|x| x.at(1).f()), 1.0);
    let b = each(l, |x| {
        let (n, c) = (x.at(1).f(), x.at(2).f());
        h![
            "<div title=\"", hm(x.at(0)), " · ", tx!("rules.ug.bar_tip", req = fmt(n), hit = fmt(c)), "\" style=\"width:6px;display:flex;flex-direction:column;justify-content:flex-end\"><div style=\"height:",
            round((n - c) / mx * h), "px;background:var(--mut);opacity:.55\"></div><div style=\"height:", round(c / mx * h), "px;background:var(--deny)\"></div></div>"
        ]
    });
    h!["<div style=\"display:flex;align-items:flex-end;gap:1px;height:", h, "px\">", b, "</div>"]
}

// ---------- rules ----------
async fn load() {
    match api("/api/urlguard").await {
        Ok(d) => {
            let rules = Rc::new(d.g("rules").clone());
            S_.with_borrow_mut(|s| s.rules = rules.clone());
            f("ug-rules").html(&rules_html(rules.arr()));
        }
        Err(e) => f("ug-rules").html(&failed(&e.message)),
    }
}
fn rules_html(l: &[Value]) -> String {
    if l.is_empty() {
        return empty(&t("rules.ug.no_rules"));
    }
    let th = |tip: &str, l: String| h!["<th class=\"num\" title=\"", t(tip), "\">", l, "</th>"];
    let rows = each(l, |r| {
        let (s, id, on) = (r.g("stats"), r.g("id"), r.g("enabled").on());
        let n = |k: &str, cls: &str| h!["<td class=\"num ", if s.g(k).on() { cls } else { "mut" }, "\">", fmt(s.g(k).f()), "</td>"];
        let tog = |v: &str, cls: &'static str, l: &str| h!["<button type=\"button\" data-a=\"tog\" data-id=\"", id, "\" data-v=\"", v, "\" class=\"", cls, "\">", t(l), "</button>"];
        h![
            "<tr class=\"", pick(!on, "mut"), "\"><td style=\"white-space:nowrap\"><span class=\"seg sm\">", tog("1", pick(on, "on"), "rules.ug.on"), tog("0", pick(!on, "on"), "rules.ug.off"), "</span>
<button class=\"btn sm\" type=\"button\" data-a=\"edit\" data-id=\"", id, "\">", t("rules.ug.edit"), "</button> <button class=\"btn sm danger\" type=\"button\" data-a=\"del\" data-id=\"", id, "\">", t("common.delete"), "</button></td><td>",
            target(r), when(r.g("note").on(), || h!["<div class=\"mut small\">", r.g("note"), "</div>"]), "</td><td class=\"small\">", esc(rule_text(r)), "</td>
<td class=\"num\">", fmt(s.g("n").f()), "</td>", n("chal", "c-chal"), "<td class=\"num mut\">", fmt(s.g("ok").f()), "</td>
", n("rl", "c-deny"), "<td class=\"num mut\">", fmt(s.g("blocked").f()), "</td><td class=\"num\">", fmt(s.g("pass").f()), "</td><td class=\"num\">", fmt(s.g("ips").f()), "</td>
<td>", bars(s.g("series"), 24.0), "</td></tr>"
        ]
    });
    h![
        "<div style=\"overflow-x:auto\"><table class=\"tbl\"><thead><tr><th style=\"width:250px\"></th><th style=\"width:220px\">URL</th><th>", t("rules.col.rule"), "</th><th class=\"num\">", t("rules.col.req"), "</th>",
        th("rules.ug.chal_tip", "Challenge".into()), th("rules.ug.ok_tip", t("rules.ug.col_ok")), th("rules.ug.rl_tip", "429".into()), th("rules.ug.other_tip", t("rules.col.other_rule")),
        th("rules.ug.pass_tip", t("rules.col.passed")), "<th class=\"num\">IP</th><th>", t("rules.ug.col_60"), "</th></tr></thead><tbody>", rows, "</tbody></table></div>"
    ]
}

// ---------- form and trial ----------
fn hours_name(h: i64) -> String {
    if h > 0 { tx!("rules.ug.last_h", h = h) } else { t("rules.last60") }
}
fn open_form(e: Value) {
    let sim_h = S_.with_borrow_mut(|s| {
        s.id = e.g("id").clone();
        s.sim_h
    });
    let old = e.g("id").on();
    let sel = |name: &str, l: &[(&str, String)]| h!["<select class=\"in\" name=\"", name, "\">", options(l, e.g(name).text()), "</select>"];
    let bx = f("ug-form");
    bx.hide(false);
    bx.html(&h![
        "<div class=\"ph wrap\"><h3>", t(if old { "rules.ug.edit_title" } else { "rules.ug.new_title" }), "</h3><span class=\"sp\"></span><button class=\"btn sm\" type=\"button\" data-a=\"close\">", t("common.close"), "</button></div>
<form class=\"pb\" id=\"ug-f\" autocomplete=\"off\">
<div class=\"wlform\">
<label>", t("rules.col.site"), " <input class=\"in\" name=\"host\" value=\"", e.g("host"), "\" placeholder=\"", t("rules.ug.host_ph"), "\" style=\"width:220px\" spellcheck=\"false\"></label>
<label>", t("rules.ug.f_path"), " <input class=\"in\" name=\"path\" value=\"", e.g("path"), "\" placeholder=\"", t("rules.ug.path_ph"), "\" style=\"width:220px\" spellcheck=\"false\"></label>
<label>", t("rules.ug.f_match"), " ", sel("match", &[("prefix", t("rules.ug.m_prefix")), ("exact", t("rules.ug.m_exact_long")), ("regex", t("rules.ug.m_regex_long"))]), "</label>
</div>
<div class=\"wlform\">
<label>", t("rules.ug.f_scope"), " ", sel("scope", &[("ip", t("rules.ug.who_ip")), ("fp", t("rules.ug.s_fp_long")), ("all", t("rules.ug.s_all_long"))]), "</label>
<label>", t("rules.ug.f_window"), " <input class=\"in\" name=\"window\" type=\"number\" min=\"0\" max=\"86400\" value=\"", e.g("window"), "\" style=\"width:90px\" title=\"", t("rules.ug.window_tip"), "\"></label>
<label>", t("rules.ug.f_limit"), " <input class=\"in\" name=\"limit\" type=\"number\" min=\"1\" max=\"100000\" value=\"", e.g("limit"), "\" style=\"width:90px\"></label>
<label>", t("rules.ug.f_action"), " ", sel("action", &[("chal", "challenge".into()), ("rl", t("rules.ug.act_rl_opt"))]), "</label>
<label>", t("rules.col.note"), " <input class=\"in\" name=\"note\" value=\"", e.g("note"), "\" style=\"width:200px\"></label>
</div>
<div class=\"mut small\" id=\"ug-ftext\"></div>
<div class=\"wlform\">
<span class=\"seg sm\" id=\"ug-simh\">",
        joined([0, 6, 24], "", |h| h!["<button type=\"button\" data-a=\"simh\" data-h=\"", h, "\" class=\"", pick(h == sim_h, "on"), "\">", hours_name(h), "</button>"]), "</span>
<button class=\"btn\" type=\"button\" data-a=\"sim\">", t("rules.ug.sim_btn"), "</button>
<button class=\"btn pri\" type=\"submit\">", t(if old { "common.save" } else { "rules.ug.create" }), "</button>
</div>
<div id=\"ug-sim\"></div>
</form>"
    ]);
    f("ug-f").on("input", |_| paint_text());
    paint_text();
    smooth_to(&bx, true);
    spawn(simulate());
}
fn form_rule() -> Value {
    let form = f("ug-f");
    let mut r = json!({});
    for x in form.qa("[name]") {
        let k = x.attr("name").unwrap_or_default();
        r[&k] = if matches!(k.as_str(), "window" | "limit") { num(num_of(&x)) } else { x.val().into() };
    }
    let id = S_.with_borrow(|s| s.id.clone());
    if id.on() {
        r["id"] = id;
    }
    r
}
fn paint_text() {
    let r = form_rule();
    f("ug-ftext").txt(&h![host_of(&r), r.g("path").text(), ": ", rule_text(&r), when(r.g("action").s() == "chal", || h![" · ", t("rules.ug.cookie_note")])]);
}

async fn simulate() {
    let (h, seq) = S_.with_borrow_mut(|s| {
        s.sim_seq += 1;
        (s.sim_h, s.sim_seq)
    });
    let (bx, rule) = (f("ug-sim"), form_rule());
    bx.html(&h!["<div class=\"mut\">", tx!("rules.ug.scanning", v = hours_name(h)), "</div>"]);
    let r = post_err("/api/urlguard/simulate", &json!({ "rule": rule, "hours": h })).await;
    if S_.with_borrow(|s| s.sim_seq != seq) {
        return;
    }
    bx.html(&match r {
        Ok(d) => sim_html(&d, &rule),
        Err(e) => failed(&e.message),
    });
}
fn sim_html(d: &Value, rule: &Value) -> String {
    let (matched, hit) = (d.g("matched").f(), d.g("hit").f());
    let p = if matched > 0.0 { round(hit / matched * 100.0) } else { 0.0 };
    let warn = when(rule.g("scope").s() == "ip" && matched > 50.0 && hit < matched * 0.05, || {
        h!["<div class=\"note warn\">", tx!("rules.ug.sim_warn", pct = p, ips = fmt(d.g("ips"))), "</div>"]
    });
    let cell = |l: String, v: String| h!["<div><div class=\"mut small\">", l, "</div>", v, "</div>\n"];
    let (top, sample) = (d.g("top").arr(), d.g("sample").arr());
    h![
        warn, "<div class=\"kv\" style=\"display:flex;gap:18px;flex-wrap:wrap;margin:8px 0\">",
        cell(t("rules.ug.sim_matched"), h!["<b>", fmt(matched), "</b> <span class=\"mut small\">", fmt(d.g("ips")), " IP</span>"]),
        cell(
            tx!("rules.ug.sim_hit", act = act(rule.g("action").s())),
            h!["<b class=\"c-deny\">", fmt(hit), "</b> <span class=\"mut small\">", tx!("rules.ug.pct", v = p), " · ", fmt(d.g("hit_ips")), " IP</span>"]
        ),
        cell(t("rules.ug.sim_pass"), h!["<b>", fmt(d.g("pass")), "</b>"]),
        cell(t("rules.ug.sim_blocked"), h!["<b class=\"mut\">", fmt(d.g("blocked")), "</b>"]),
        cell(
            t("rules.ug.sim_scanned"),
            h![
                tx!("rules.n_hours", n = d.g("covered_hours")), " · ", tx!("rules.n_req", n = fmt(d.g("total"))),
                when(d.g("partial").on(), || h![" <span class=\"tag chal\">", t("rules.ug.partial"), "</span>"])
            ]
        ),
        "</div>", bars(d.g("series"), 34.0), "<div class=\"mut small\">", tx!("rules.ug.sim_legend", m = d.g("span").f() / 60.0), "</div>",
        when(!top.is_empty(), || h!["<div style=\"margin-top:8px\"><b class=\"small\">", t("rules.ug.sim_top"), "</b> ", ips(top, " small"), "</div>"]),
        when(!sample.is_empty(), || h!["<div class=\"mut small\" style=\"margin-top:6px\">", t("rules.ug.sample"), " ", joined(sample, " · ", ev), "</div>"])
    ]
}
fn ips(l: &[Value], cls: &str) -> String {
    joined(l, " · ", |x| h!["<a href=\"#\" data-ip=\"", x.g("ip"), "\">", x.g("ip"), "</a> <span class=\"mut", cls, "\">", fmt(x.g("n")), "</span>"])
}
fn close_form() {
    f("ug-form").hide(true);
    S_.with_borrow_mut(|s| s.id = Value::Null);
}
async fn save() -> Res<()> {
    let d = post_err("/api/urlguard/rules", &form_rule()).await?;
    toast(&t(if d.g("reloaded").on() { "rules.ug.saved_reload" } else { "rules.ug.saved" }));
    close_form();
    spawn(load());
    load_detect().await;
    Ok(())
}

// ---------- detected patterns ----------
async fn load_detect() {
    let (win, seq) = S_.with_borrow_mut(|s| {
        s.seq += 1;
        (s.win.clone(), s.seq)
    });
    let (hours, n) = (win.starts_with('h'), &win[1..]);
    f("ug-det").html(&empty(&if hours { tx!("rules.ug.det_scanning", h = n) } else { t("common.loading") }));
    let r = api(&format!("/api/urlguard/detect?{}={n}", if hours { "hours" } else { "last" })).await;
    // the slow answer to an earlier choice must not cover this one
    if S_.with_borrow(|s| s.seq != seq) {
        return;
    }
    match r {
        Ok(d) => {
            S_.with_borrow_mut(|s| s.det = Rc::new(d));
            render_detect();
        }
        Err(e) => f("ug-det").html(&failed(&e.message)),
    }
}
fn pattern_key(p: &Value) -> String {
    p.g("host").text() + &p.g("label").text()
}
fn render_detect() {
    let (d, open) = S_.with_borrow(|s| (s.det.clone(), s.open.clone()));
    let covered = when(!d.g("covered_hours").is_null(), || h![", ", tx!("rules.ug.det_covered", h = d.g("covered_hours"))]);
    f("ug-dsub").txt(&h![
        tx!("rules.n_req", n = fmt(d.g("total"))), " (", d.g("minutes").text(), " ", t("core.unit.min"), covered, when(d.g("partial").on(), || h![", ", t("rules.ug.partial")]), ") · ",
        tx!("rules.ug.det_used", v = fmt(d.g("used"))), " · ", t("rules.ug.det_note"), when(d.g("capped").on(), || h![" · ", t("rules.ug.det_capped")])
    ]);
    let l = d.g("patterns").arr();
    if l.is_empty() {
        return f("ug-det").html(&empty(&t("rules.ug.no_pat")));
    }
    let th = |cls: &str, tip: &str, l: &str| h!["<th", cls, when(!tip.is_empty(), || h![" title=\"", t(tip), "\""]), ">", if l == "IP" { l.into() } else { t(l) }, "</th>"];
    let num = " class=\"num\"";
    f("ug-det").html(&h![
        "<table class=\"tbl\"><thead><tr>", th("", "rules.ug.score_tip", "rules.ug.col_score"), th("", "", "rules.ug.col_pat"), th(num, "", "rules.col.req"), th(num, "", "IP"), th(num, "", "rules.ug.who_ip"),
        th(num, "rules.ug.single_tip", "rules.ug.col_single"), th("", "rules.ug.fp_tip", "rules.ug.col_fp"), th(num, "rules.ug.lang_tip", "rules.ug.col_lang"), th(num, "rules.ug.trend_tip", "rules.ug.col_trend"),
        th("", "", "rules.ug.col_sig"), th("", "", "rules.ug.col_sug"), "<th></th></tr></thead><tbody>",
        joined(l.iter().enumerate(), "", |(i, p)| pattern(i, p, open.contains(&pattern_key(p)))), "</tbody></table>"
    ]);
}
fn pattern(i: usize, p: &Value, open: bool) -> String {
    let g = |k: &str| p.g(k);
    let score = g("score").f();
    let sc = if score >= 70.0 {
        "c-deny"
    } else if score >= 40.0 {
        "c-chal"
    } else {
        "mut"
    };
    let kind = match g("kind").s() {
        k @ ("yol" | "dizin" | "sorgu") => t(&format!("rules.ug.kind.{k}")),
        _ => ev(g("kind")),
    };
    let trend = g("trend").n().map_or_else(|| "—".into(), |v| h![pick(v >= 0.0, "+"), round(v * 100.0), "%"]);
    let signals = g("signals").arr();
    let fp_alt = g("fp_suggest").on();
    let sub = tx!("rules.ug.pat_sub", rpm = fmt(g("rpm")), share = fmt_n(g("share").f() * 100.0, 1), q = fmt(g("queries")), max = fmt(g("max_ip")));
    let row = h![
        "<tr><td class=\"num ", sc, "\"><b>", g("score"), "</b></td>
<td><button type=\"button\" class=\"lv-x\" data-a=\"det\" data-i=\"", i, "\">", if open { "▾" } else { "▸" }, "</button> ", g("host"), "<b>", g("label"), "</b> <span class=\"tag\">", kind, "</span>",
        when(g("ruled").on(), || h![" <span class=\"tag ok\" title=\"", esc(tx!("rules.ug.ruled_tip", id = g("ruled"))), "\">", t("rules.ug.ruled"), "</span>"]), "
<div class=\"mut small\">", sub, when(g("blk").on(), || h![" · ", tx!("rules.ug.pat_blk", v = fmt(g("blk")))]), "</div></td>
<td class=\"num\">", fmt(g("n")), "</td><td class=\"num\">", fmt(g("ips")), "</td><td class=\"num\">", g("per_ip"), "</td><td class=\"num\">", pc(g("single")), "</td>
<td class=\"small\"><code>", g("fp"), "</code> ", pc(g("fp_share")), " <span class=\"mut\" title=\"", t("rules.ug.focus_tip"), "\">· ", pc(g("fp_focus")), "</span></td>
<td class=\"num\">", pc(g("lang")), "</td><td class=\"num\">", trend, "</td>
<td>",
        joined(signals, " ", |s| {
            h!["<span class=\"tag ", if s.g("w").f() >= 20.0 { "deny" } else { "chal" }, "\" title=\"", esc(sig_text(p, s)), " (+", s.g("w"), ")\">", esc(sig(s.g("code"))), "</span>"]
        }), "</td>
<td class=\"small\">", esc(rule_text(g("suggest"))), "<div class=\"mut\">", esc(why(p)), "</div>",
        when(fp_alt, || h!["<div class=\"mut\">", tx!("rules.ug.fp_alt", fp = h!["<code>", g("fp"), "</code>"]), " ", esc(fp_why(p)), "</div>"]), "</td>
<td style=\"white-space:nowrap\"><button class=\"btn sm pri\" type=\"button\" data-a=\"mk\" data-i=\"", i, "\">", t("rules.ug.make"), "</button>",
        when(fp_alt, || h![" <button class=\"btn sm\" type=\"button\" data-a=\"fp\" data-i=\"", i, "\">", t("rules.ug.make_fp"), "</button>"]), "</td></tr>"
    ];
    row + &when(open, || {
        h![
            "<tr class=\"sub\"><td></td><td colspan=\"11\" class=\"small\">", each(signals, |s| h!["<div>• ", esc(sig_text(p, s)), "</div>"]), "
<div style=\"margin-top:6px\"><b>", t("rules.ug.x_urls"), "</b> ", joined(g("samples").arr(), " · ", ev), "</div>
<div><b>", t("rules.ug.x_ips"), "</b> ", ips(g("top_ips").arr(), ""), "</div>
<div><b>", t("rules.ug.x_ua"), "</b> ", pc(g("ua_share")), ": <span class=\"mut\">", g("ua"), "</span></div>
<div><b>", t("rules.ug.x_lang"), "</b>: ", g("al"), " · <b>ASN</b>: ", g("asn"), " ", pc(g("asn_share")), " (", tx!("rules.n_asn", n = fmt(g("asns"))), ") · <b>", t("rules.ug.sig.referer"), "</b>: ", pc(g("noref")), "</div>
<div class=\"mut\">", t("rules.ug.x_path"), " (", g("match"), "): <code>", g("path"), "</code></div></td></tr>"
        ]
    })
}

// ---------- clicks ----------
fn on_click(e: Event) {
    if let Some(a) = e.hit("[data-ip]") {
        e.prevent_default();
        return open_ip(&a.data("ip"));
    }
    if let Some(n) = e.hit("#ug-last [data-w]") {
        S_.with_borrow_mut(|s| s.win = n.data("w"));
        f("ug-last").qa("[data-w]").iter().for_each(|b| b.cls("on", *b == n));
        return spawn(load_detect());
    }
    let Some(b) = e.hit("[data-a]") else { return };
    let (rules, det) = S_.with_borrow(|s| (s.rules.clone(), s.det.clone()));
    let id = b.data("id");
    let rule = rules.arr().iter().find(|r| r.g("id").text() == id).cloned();
    let pat = det.g("patterns").at(b.data("i").parse().unwrap_or(usize::MAX)).clone();
    match (b.data("a").as_str(), rule) {
        ("new", _) => open_form(json!({ "host": "", "path": "/", "match": "prefix", "window": 10, "limit": 1, "scope": "ip", "action": "chal", "note": "" })),
        ("close", _) => close_form(),
        ("edit", Some(r)) => open_form(r),
        ("sim", _) => spawn(simulate()),
        ("simh", _) => {
            S_.with_borrow_mut(|s| s.sim_h = b.data("h").parse().unwrap_or(0));
            f("ug-simh").qa("[data-h]").iter().for_each(|x| x.cls("on", *x == b));
            spawn(simulate());
        }
        ("mk", _) => {
            let note = joined(pat.g("signals").arr(), ", ", |s| sig(s.g("code")));
            let mut r = json!({ "host": pat.g("host"), "path": pat.g("path"), "match": pat.g("match"), "note": note });
            for (k, v) in pat.g("suggest").entries() {
                r[k] = v.clone();
            }
            open_form(r);
        }
        ("det", _) => {
            S_.with_borrow_mut(|s| flip(&mut s.open, &pattern_key(&pat)));
            render_detect();
        }
        ("fp", _) => run(ban_fp(pat)),
        ("tog", Some(r)) => {
            let on = b.data("v") == "1";
            run(async move {
                post_err("/api/urlguard/rules", &json!({ "id": r.g("id"), "enabled": on })).await?;
                load().await;
                Ok(())
            })
        }
        ("del", Some(r)) => run(delete(r)),
        _ => {}
    }
}
async fn ban_fp(p: Value) -> Res<()> {
    if !confirm_box(&tx!("rules.ug.fp_q", fp = p.g("fp")), &h!["<p>", esc(fp_why(&p)), ".</p>"], "", false).await {
        return Ok(());
    }
    let note = format!("URL koruma önerisi: {}", pattern_key(&p));
    post_ok("/api/ban", &json!({ "kind": "fp", "value": p.g("fp"), "action": "challenge", "note": note }), "rules.err.add").await?;
    toast(&t("rules.ug.fp_added"));
    Ok(())
}
async fn delete(r: Value) -> Res<()> {
    if !confirm_box(&tx!("rules.ug.del_q", v = host_of(&r) + r.g("path").s()), "", &t("common.delete"), true).await {
        return Ok(());
    }
    post(&format!("/api/urlguard/rules/{}/delete", r.g("id").text()), &json!({})).await?;
    toast(&t("rules.ug.deleted"));
    load().await;
    Ok(())
}
