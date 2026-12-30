//! Bots: those that can be verified (official address list or rDNS) and those that can only be watched.
//! Policy per bot: default · allow (verified addresses come before every rule) · challenge (unverified requests) ·
//! deny (every request with its UA). Also per bot: site policies, rate limit, path rules, time window, fakes.
//! Sub-tabs: bots · cost · fake bots · crawl budget · robots.txt · crawler health · conflicts · verification.
pub(crate) mod config;
mod reports;
mod robots;
mod table;
mod traffic;
mod verify;


use super::common::*;
use super::labels::*;
use crate::prelude::*;
use std::collections::{HashMap, HashSet};

const SUBS: [(&str, &str); 8] = [
    ("genel", "bots.sub.bots"),
    ("maliyet", "bots.sub.cost"),
    ("sahte", "bots.sub.fakes"),
    ("butce", "bots.sub.budget"),
    ("robots", "robots.txt"),
    ("saglik", "bots.sub.health"),
    ("cakisma", "bots.sub.conflicts"),
    ("dogrulama", "bots.sub.verify"),
];

#[derive(Clone, Default)]
struct S {
    el: Option<HtmlElement>,
    sub: String,
    /// Last answers by name: "ov" is the overview, the others carry the id of their sub-tab.
    data: HashMap<&'static str, Rc<Value>>,
    /// Bots whose details are open, and what was read for them.
    open: HashSet<String>,
    det: HashMap<String, Rc<Value>>,
    cost_days: i64,
    fake_hours: i64,
    /// Marked fake addresses.
    marked: HashSet<String>,
    crawl_bot: String,
    crawl_site: String,
    robots_site: String,
    health_bot: String,
    health_hours: i64,
    /// Conflicts that another rule already settles are shown too.
    settled: bool,
}
thread_local! {
    static S_: RefCell<S> = RefCell::default();
    static SEQ: Cell<u32> = const { Cell::new(0) };
}
fn s() -> S {
    S_.with_borrow(S::clone)
}
fn set(f: impl FnOnce(&mut S)) {
    S_.with_borrow_mut(f)
}
impl S {
    fn get(&self, k: &str) -> Rc<Value> {
        self.data.get(k).cloned().unwrap_or_default()
    }
}
fn keep(k: &'static str, v: Value) {
    set(|s| {
        s.data.insert(k, Rc::new(v));
    })
}
fn bx(id: &str) -> Option<HtmlElement> {
    s().el?.q(&format!("[id=\"{id}\"]"))
}
fn put(id: &str, html: &str) {
    if let Some(e) = bx(id) {
        e.html(html)
    }
}

pub struct Screen;
impl Tab for Screen {
    fn interval(&self) -> i32 {
        20_000
    }
    fn init(&self, el: &HtmlElement) {
        let sub = pref("bots.sub").text();
        let bot = pref("bots.hbot").text();
        set(|s| {
            *s = S {
                el: Some(el.clone()),
                sub: if SUBS.iter().any(|x| x.0 == sub) { sub } else { "genel".into() },
                cost_days: 7,
                fake_hours: 24,
                crawl_bot: pref("bots.cbot").text(),
                health_bot: if bot.is_empty() { "Bingbot".into() } else { bot },
                health_hours: 24,
                ..S::default()
            }
        });
        el.html(&frame_html());
        el.on("click", on_click);
        el.on("change", on_change);
        el.on("submit", |e| {
            if let Some(f) = e.hit("#bt-alf") {
                e.prevent_default();
                spawn(verify::save_alerts(f))
            }
        });
        paint_nav()
    }
    fn show(&self) {
        paint_nav()
    }
    fn resize(&self) {
        table::draw_charts()
    }
    fn on_window(&self) {
        set(|s| {
            s.data.remove("butce");
        })
    }
    fn params(&self, p: &Value) {
        switch_sub(p.g("sub").s(), true)
    }
    fn refresh(&self, force: bool) -> Option<Job> {
        Some(Box::pin(refresh(force)))
    }
}
/// A regular refresh (not `force`) leaves a sub-tab alone while a field of it is being edited.
async fn refresh(force: bool) -> Res<()> {
    let ov = api(&format!("/api/bots/overview?m={}", state().m)).await?;
    keep("ov", ov);
    paint_banner();
    paint_readouts();
    let s = s();
    if s.sub != "genel" {
        if force || !bx(&format!("bt-s-{}", s.sub)).is_some_and(|p| editing(&p)) {
            load_sub(&s.sub).await;
        }
        return Ok(());
    }
    show_main();
    all(s.open.iter().map(|k| Box::pin(table::load_detail(k.clone())) as std::pin::Pin<Box<dyn Future<Output = Res<()>>>>).collect()).await;
    Ok(())
}
/// After a change that the overview shows; errors wait for the next regular refresh.
fn reload() {
    spawn(async {
        let _ = refresh(true).await;
    })
}

fn frame_html() -> String {
    let tabs: String = SUBS.iter().map(|(k, l)| format!("<button type=\"button\" role=\"tab\" data-sub=\"{k}\">{}</button>", if l.starts_with("bots.") { t(l) } else { l.to_string() })).collect();
    let rest: String = SUBS[1..].iter().map(|(k, _)| format!("<div class=\"bt-sub\" id=\"bt-s-{k}\" role=\"tabpanel\" hidden></div>")).collect();
    format!(
        r#"<div id="bt-ban"></div><div class="readouts bt-ro" id="bt-ro"></div>
<nav class="tx-nav bt-nav" role="tablist" aria-label="{nav}">{tabs}</nav>
<div class="bt-sub" id="bt-s-genel" role="tabpanel"><div class="panel">
<div class="ph wrap"><h3>{title}</h3><span class="sub" id="bt-g-sub"></span><span class="sp"></span>
<form id="b-set" class="inline-form" title="{form_tip}"><label class="chk"><input type="checkbox" name="auto_ban_fake"> {auto_ban}</label>
<label class="chk"><input type="checkbox" name="auto_whitelist_verified"> {auto_wl}</label></form></div>
<div class="pb bt-help">{help}</div><div class="tablewrap tall" id="bt-tbl">{loading}</div>
<div class="legend foot static"><span class="lg">{lg_default}</span><span class="lg c-ok">{lg_allow}</span><span class="lg c-chal">{lg_chal}</span><span class="lg c-deny">{lg_deny}</span></div></div>
<div class="panel"><div class="ph wrap"><h3>{u_title}</h3><span class="sub">{u_sub}</span></div><div class="tablewrap" id="bt-utbl">{loading}</div></div></div>{rest}"#,
        nav = t("bots.sub.nav"),
        title = t("bots.main.title"),
        form_tip = t("bots.main.form_tip"),
        auto_ban = t("bots.main.auto_ban"),
        auto_wl = t("bots.main.auto_wl"),
        help = t("bots.main.help"),
        loading = loading(),
        lg_default = t("bots.main.lg_default"),
        lg_allow = t("bots.main.lg_allow"),
        lg_chal = t("bots.main.lg_chal"),
        lg_deny = t("bots.main.lg_deny"),
        u_title = t("bots.main.u_title"),
        u_sub = t("bots.main.u_sub"),
    )
}

// ---------- names, colours, cells ----------
const BLUE: &str = "#5aa6d1";
const GREEN: &str = "#62b389";
const VIOLET: &str = "#a68bd6";
const RED: &str = "#e0675a";
const AMBER: &str = "#e0a64b";
const PINK: &str = "#e05f8e";
const MUT: &str = "var(--mut)";

const POL: [&str; 4] = ["default", "allow", "challenge", "deny"];
const FAKE: [&str; 5] = ["inherit", "tag", "challenge", "deny", "ban"];
fn pol_name(p: &str) -> String {
    if p == "challenge" { "Challenge".into() } else { t(&format!("bots.pol.{p}")) }
}
/// What happens to requests that only claim to be the bot.
fn fake_name(k: &str) -> String {
    match k {
        "inherit" => t("bots.pol.default"),
        "tag" => t("bots.pol.tag"),
        "challenge" => "Challenge".into(),
        "deny" => t("bots.pol.deny403"),
        "ban" => t("bots.pol.ban24"),
        k => k.into(),
    }
}
fn host_pol(p: &str) -> String {
    match p {
        "allow" => t("bots.pol.hp_allow"),
        "deny" => t("bots.pol.hp_deny"),
        p => p.into(),
    }
}
fn feature(f: &str) -> String {
    if ["challenge", "host", "rl", "path", "fake", "sched", "allow", "deny"].contains(&f) { t(&format!("bots.feat.{f}")) } else { f.into() }
}
fn mb(v: &Value) -> String {
    bytesf(v.f())
}
fn sec(v: &Value) -> String {
    msf(v.f())
}
/// `<colgroup>`; "" leaves the column free.
fn cols(w: &[&str]) -> String {
    let l: String = w.iter().map(|w| if w.is_empty() { "<col>".into() } else { format!("<col style=\"width:{w}\">") }).collect();
    format!("<colgroup>{l}</colgroup>")
}
fn table(cls: &str, widths: &[&str], heads: &str, rows: &str) -> String {
    format!("<table class=\"tbl{cls}\">{}<thead><tr>{}</tr></thead><tbody>{rows}</tbody></table>", cols(widths), ths(heads))
}
fn ip_link(ip: &str) -> String {
    format!("<span class=\"ipl mono\" data-ip=\"{0}\" role=\"button\" tabindex=\"0\" title=\"{1}\">{0}</span>", esc(ip), t("bots.c.ip_detail"))
}
fn tag(text: &str, cls: &str, title: &str) -> String {
    let title = if title.is_empty() { String::new() } else { format!(" title=\"{}\"", esc(title)) };
    format!("<span class=\"tag {cls}\"{title}>{}</span>", esc(text))
}
fn no_data() -> String {
    empty(&te("bots.c.no_data"))
}
fn failed(e: &ApiError) -> String {
    format!("<div class=\"empty err\">{}</div>", tf("bots.c.err_load", &[("e", &esc(&e.message))]))
}
/// One figure of a strip; `v` is markup.
fn readout(k: &str, v: &str, sub: &str, cls: &str) -> String {
    format!("<div class=\"ro {cls}\"><div class=\"k\">{}</div><div class=\"v\">{v}</div><div class=\"s\">{}</div></div>", esc(k), esc(sub))
}
fn legend(l: &[(&str, String)]) -> String {
    let l: String = l.iter().map(|(c, n)| format!("<span class=\"lg\">{}{n}</span>", swatch(c))).collect();
    format!("<div class=\"legend\">{l}</div>")
}
fn join(l: &[Value], sep: &str) -> String {
    l.iter().map(Jx::text).collect::<Vec<_>>().join(sep)
}
fn reqs(n: &Value) -> String {
    tf("bots.c.reqs", &[("n", &n.f()), ("v", &fmt(n))])
}

// ---------- sub-tabs ----------
fn paint_nav() {
    let s = s();
    if let Some(el) = &s.el {
        paint_subs(el, ".bt-nav", "bt-s-", &s.sub)
    }
}
/// `quiet`: a refresh follows anyway.
fn switch_sub(id: &str, quiet: bool) {
    if !SUBS.iter().any(|x| x.0 == id) {
        return;
    }
    set(|s| s.sub = id.into());
    set_pref("bots.sub", id);
    paint_nav();
    set_hash("botlar", id);
    if quiet || !s().data.contains_key("ov") {
        return;
    }
    if id == "genel" { show_main() } else { load(id) }
}
fn show_main() {
    let (ov, el) = (s().get("ov"), s().el);
    for x in el.iter().flat_map(|e| e.qa("#b-set input")) {
        if let Some(v) = x.attr("name").and_then(|n| ov.g("settings").get(&n)) {
            x.set_checked(v.on())
        }
    }
    table::render()
}
fn load(id: &str) {
    let id = id.to_string();
    spawn(async move { load_sub(&id).await })
}
async fn load_sub(id: &str) {
    let my = SEQ.get() + 1;
    SEQ.set(my);
    // an answer that a later choice has overtaken is dropped
    let r = read_sub(id).await;
    if my != SEQ.get() {
        return;
    }
    match r {
        Ok(l) => {
            l.into_iter().for_each(|(k, v)| keep(k, v));
            match id {
                "maliyet" => reports::cost(),
                "sahte" => traffic::fakes(),
                "butce" => traffic::crawl(),
                "robots" => {
                    robots::render();
                    let site = s().robots_site;
                    if !site.is_empty() {
                        spawn(robots::load_draft(site))
                    }
                }
                "saglik" => reports::health(),
                "cakisma" => reports::conflicts(),
                _ => verify::render(),
            }
        }
        Err(e) if e.status == 401 => {}
        Err(e) => put(&format!("bt-s-{id}"), &failed(&e)),
    }
}
async fn read_sub(id: &str) -> Res<Vec<(&'static str, Value)>> {
    let s = s();
    let (key, path) = match id {
        "maliyet" => ("maliyet", format!("/api/bots/cost?days={}", s.cost_days)),
        "sahte" => ("sahte", format!("/api/bots/fakes?hours={}", s.fake_hours)),
        "butce" => {
            let bot = traffic::crawl_bot();
            if bot.is_empty() {
                return Ok(vec![("butce", Value::Null)]);
            }
            ("butce", format!("/api/bots/crawl?bot={}&site={}&m={}", encode(&bot), encode(&s.crawl_site), state().m))
        }
        "robots" => ("robots", "/api/bots/robots".into()),
        "saglik" => ("saglik", format!("/api/bots/health?bot={}&hours={}", encode(&s.health_bot), s.health_hours)),
        "cakisma" => ("cakisma", "/api/bots/conflicts".into()),
        _ => {
            let [feeds, alerts, hap] = get_all(["/api/bots/feeds".into(), "/api/bots/alerts".into(), "/api/bots/haproxy".into()]).await?;
            return Ok(vec![("feeds", feeds), ("alerts", alerts), ("hap", hap)]);
        }
    };
    Ok(vec![(key, api(&path).await?)])
}

// ---------- warnings and figures ----------
/// HAProxy features that some setting of the bots needs.
fn used_features(ov: &Value) -> HashSet<&'static str> {
    let mut l = HashSet::new();
    let mut need = |f, on: bool| {
        if on {
            l.insert(f);
        }
    };
    for b in ov.g("bots").arr() {
        let c = b.g("cfg");
        need("challenge", b.g("policy").s() == "challenge");
        need("host", !c.g("hosts").entries().is_empty());
        need("rl", c.g("rl").f() > 0.0);
        need("path", !c.g("paths").arr().is_empty());
        need("fake", matches!(b.g("fake_policy").s(), "deny" | "challenge"));
    }
    need("path", ov.g("robots").g("enforce").on());
    l
}
fn paint_banner() {
    let ov = s().get("ov");
    let (cf, int) = (ov.g("conflicts"), ov.g("integration"));
    let used = used_features(&ov);
    let off: Vec<String> = int.g("features").entries().into_iter().filter(|(f, v)| *v == &Value::Bool(false) && used.contains(f)).map(|x| feature(x.0)).collect();
    let mut h = String::new();
    let risk = cf.g("risk");
    if risk.f() != 0.0 {
        let top = cf.g("top").at(0);
        let eg = if top.is_null() { String::new() } else { format!("<span class=\"mut\">{}</span>", tf("bots.ban.eg", &[("b", &ev(top.g("bot"))), ("r", &ev(top.g("rule")))])) };
        h += &format!(
            "<div class=\"bt-banner bad\" role=\"alert\"><b>⚠ {}</b> {eg}<span class=\"sp\"></span><button type=\"button\" class=\"btn xs warn\" data-sub=\"cakisma\">{}</button></div>",
            tf("bots.ban.risk", &[("n", &risk.f()), ("v", &fmt(risk))]),
            t("bots.ban.see")
        );
    }
    if !off.is_empty() {
        h += &format!(
            "<div class=\"bt-banner warn\" role=\"status\"><b>{}</b> {}. <span class=\"mut\">{}</span><span class=\"sp\"></span><button type=\"button\" class=\"btn xs\" data-sub=\"dogrulama\">{}</button></div>",
            t("bots.ban.off"),
            esc(off.join(", ")),
            t("bots.ban.off_txt"),
            t("bots.ban.lines")
        );
    }
    if int.g("runtime") == &Value::Bool(false) {
        h += &format!("<div class=\"bt-banner warn\">{}</div>", t("bots.ban.runtime"));
    }
    put("bt-ban", &h)
}
fn last_min(ov: &Value, bots: usize) -> String {
    tf("bots.c.last_min_bots", &[("n", &minutes(ov)), ("v", &fmt(bots))])
}
/// Window of the overview in minutes.
fn minutes(ov: &Value) -> i64 {
    if ov.g("m").on() { ov.g("m").i() } else { state().m }
}
fn paint_readouts() {
    let ov = s().get("ov");
    let bots = ov.g("bots").arr();
    let sum = |k: &str| bots.iter().map(|b| b.g(k).f()).sum::<f64>();
    let day = |k: &str| bots.iter().map(|b| b.g("d24").g(k).f()).sum::<f64>();
    let (q, cf) = (ov.g("queue"), ov.g("conflicts"));
    let (n, ver, fake) = (sum("n"), sum("req_verified"), sum("req_fake"));
    let h24 = |v: String| format!("{}: {v}", t("bots.c.h24"));
    let checked = if q.g("last_check").on() { tf("bots.c.last_at", &[("v", &ago(q.g("last_check")))]) } else { t("bots.ro.never") };
    put(
        "bt-ro",
        &[
            readout(&t("bots.ro.req"), &fmt(n), &last_min(&ov, bots.iter().filter(|b| b.g("n").f() > 0.0).count()), ""),
            readout(&t("bots.h.verified"), &fmt(ver), &if n != 0.0 { pct(share(ver, n)) } else { String::new() }, ""),
            readout(&t("bots.ro.fake"), &fmt(fake), &format!("{} IP", fmt(sum("ips_fake"))), when(fake != 0.0, "warn")),
            readout(&t("bots.ro.blocked"), &fmt(sum("blocked")), &format!("{} challenge", fmt(sum("chal"))), ""),
            readout(&t("bots.ro.band"), &bytesf(sum("bytes")), &h24(bytesf(day("bytes"))), ""),
            readout(&t("bots.h.srv_time"), &msf(sum("ms")), &h24(msf(day("ms"))), ""),
            readout(&t("bots.ro.queue"), &fmt(q.g("pending").f() + q.g("inflight").f()), &checked, when(q.g("retry").f() != 0.0, "warn")),
            readout(&t("bots.ro.conflict"), &fmt(cf.g("risk")), &tf("bots.ro.suppressed", &[("v", &fmt(cf.g("suppressed")))]), when(cf.g("risk").f() != 0.0, "bad")),
        ]
        .concat(),
    )
}

// ---------- events ----------
fn on_click(e: Event) {
    let hit = |a: &str| e.hit(&format!("[data-{a}]")).map(|b| b.data(a));
    if let Some(d) = hit("cd") {
        set(|s| s.cost_days = d.parse().unwrap_or(7));
        return load("maliyet");
    }
    if hit("weekly").is_some() {
        return spawn(run("/api/bots/weekly", json!({}), "bots.main.weekly_sent"));
    }
    if let Some(id) = hit("sub") {
        return switch_sub(&id, false);
    }
    if let Some(cat) = hit("uatab") {
        e.stop_propagation();
        return go("ua", if cat.is_empty() { json!({ "sub": "grup" }) } else { json!({ "sub": "grup", "cat": cat }) });
    }
    if let Some(tab) = hit("gotab") {
        return go(&tab, Value::Null);
    }
    if let Some(sel) = hit("copy") {
        if let Some(src) = s().el.and_then(|x| x.q(&sel)) {
            spawn(copy_text(src))
        }
        return;
    }
    if let Some(key) = hit("cfg") {
        e.stop_propagation();
        return config::open(&key);
    }
    if let Some(b) = e.hit("[data-pol]") {
        e.stop_propagation();
        return spawn(table::set_policy(b.data("bot"), b.data("pol")));
    }
    if e.hit("[data-do], [data-ip], [data-asn], a, input, select, textarea, label").is_some() {
        return;
    }
    if let Some(k) = hit("tog") {
        return table::toggle(k);
    }
    if let Some(h) = hit("fh") {
        set(|s| {
            s.fake_hours = h.parse().unwrap_or(24);
            s.marked.clear()
        });
        return load("sahte");
    }
    if let Some(mode) = hit("fban") {
        return spawn(traffic::ban(mode == "all"));
    }
    if let Some(h) = hit("hh") {
        set(|s| s.health_hours = h.parse().unwrap_or(24));
        return load("saglik");
    }
    if let Some(site) = hit("rgen") {
        return spawn(robots::choose(site));
    }
    if hit("rref").is_some() {
        return spawn(run("/api/bots/robots/refresh", json!({}), "bots.rob.refreshing"));
    }
    if let Some(name) = hit("fref") {
        spawn(async move {
            run("/api/bots/feeds", if name.is_empty() { json!({}) } else { json!({ "name": name }) }, "bots.vf.fetching").await;
            sleep(8000).await;
            if s().sub == "dogrulama" {
                load_sub("dogrulama").await
            }
        })
    }
}
/// Starts something on the server and says so.
async fn run(path: &str, body: Value, done: &str) {
    match post(path, &body).await {
        Ok(_) => toast(&t(done)),
        Err(e) => toast_err(&e.message),
    }
}
/// Without a clipboard the text is marked so that it can be copied by hand.
async fn copy_text(src: HtmlElement) {
    if copy(&src.get_txt()).await {
        return toast(&t("bots.c.copied"));
    }
    if let (Ok(r), Ok(Some(sel))) = (document().create_range(), window().get_selection()) {
        let _ = r.select_node_contents(&src);
        let _ = sel.remove_all_ranges();
        let _ = sel.add_range(&r);
    }
    toast(&t("bots.c.copy_manual"))
}

fn on_change(e: Event) {
    let Some(x) = e.target_el() else { return };
    if x.up("#b-set").is_some() {
        return spawn(save_settings());
    }
    match x.id().as_str() {
        "bt-cbot" => {
            set_pref("bots.cbot", x.val());
            set(|s| {
                s.crawl_bot = x.val();
                s.crawl_site.clear()
            });
            load("butce")
        }
        "bt-csite" => {
            set(|s| s.crawl_site = x.val());
            load("butce")
        }
        "bt-hbot" => {
            set_pref("bots.hbot", x.val());
            set(|s| s.health_bot = x.val());
            load("saglik")
        }
        "bt-rsite" => spawn(robots::choose(x.val())),
        "bt-csup" => {
            set(|s| s.settled = x.checked());
            reports::conflicts()
        }
        "bt-renf" => spawn(robots::enforce(x)),
        _ if x.has_data("fip") => {
            let ip = x.data("fip");
            set(|s| {
                if x.checked() {
                    s.marked.insert(ip);
                } else {
                    s.marked.remove(&ip);
                }
            });
            traffic::fakes()
        }
        _ if x.has_data("fall") => {
            let l = if x.checked() { traffic::bannable(800) } else { vec![] };
            set(|s| {
                if l.is_empty() {
                    s.marked.clear()
                }
                s.marked.extend(l)
            });
            traffic::fakes()
        }
        _ => {}
    }
}
async fn save_settings() {
    let mut body = json!({});
    for x in s().el.iter().flat_map(|e| e.qa("#b-set input")) {
        body[x.attr("name").unwrap_or_default()] = x.checked().into();
    }
    match post_ok("/api/bots/settings", &body, "bots.c.err_save").await {
        Ok(_) => toast(&t("bots.set.saved")),
        Err(e) => toast_err(&e.message),
    }
}
