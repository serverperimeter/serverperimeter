//! State of the User-Agent screen and the pieces its parts share: names, colours, policy buttons, hosts, markup.
use super::data::{Rule, *};
use super::labels::*;
use crate::prelude::*;
use crate::threat::bars_html;
use std::collections::HashMap;
use std::pin::Pin;

/// A copy is cheap: the data hangs on `Rc`s.
#[derive(Clone, Default)]
pub struct St {
    pub visible: bool,
    pub sub: String,
    pub d: Option<Rc<Ua>>,
    pub rules: Option<Rc<Vec<Rule>>>,
    pub rules_err: String,
    /// The rules were saved but HAProxy did not take them over.
    pub rules_warn: String,
    pub charts: Option<Rc<Charts>>,
    pub charts_err: String,
    pub charts_m: i64,
    pub charts_at: f64,
    /// Findings in the order of `DETECT`.
    pub det: Option<Rc<Vec<Vec<Finding>>>>,
    pub det_err: String,
    pub det_m: i64,
    pub det_at: f64,
    /// Catalogue; its counts cover the last 60 minutes whatever the window is.
    pub kat: Option<Rc<Catalog>>,
    pub kat_err: String,
    pub kat_at: f64,
    /// Category filter, "" = all.
    pub cat: String,
    /// Host the policies of the table apply to, "" = all.
    pub host: String,
    /// Pattern shown in the drawer, "" = closed.
    pub det_id: String,
}
thread_local! {
    static S: RefCell<St> = RefCell::default();
}
pub fn st() -> St {
    S.with_borrow(St::clone)
}
pub fn up(f: impl FnOnce(&mut St)) {
    S.with_borrow_mut(f)
}

// ---------- categories ----------
pub const CATS: [&str; 16] = [
    BROWSER_CAT, "arama motoru", AI_CAT, "AI ajan/MCP", "SEO aracı", "sosyal önizleme", "reklam", "pazarlama/veri", "feed okuyucu", "izleme/uptime", TOOL_CAT, "uygulama içi tarayıcı", "diğer bot", FAKE_CAT, EMPTY_CAT, UNKNOWN,
];
pub const TOOL_CAT: &str = "kütüphane/araç";
pub const EMPTY_CAT: &str = "boş";
pub const BOT_CATS: [&str; 10] = ["arama motoru", AI_CAT, "AI ajan/MCP", "SEO aracı", "sosyal önizleme", "reklam", "pazarlama/veri", "feed okuyucu", "izleme/uptime", "diğer bot"];
pub const AI_SUBS: [&str; 4] = ["AI eğitim", "AI arama", "AI asistan", AI_OTHER];

/// Tones that stay apart on the dark ground; red is kept for the fake browsers.
pub fn cat_color(c: &str) -> &'static str {
    const EXTRA: [&str; 5] = ["#6b7fa8", "#9a8a55", "#a37083", "#5f8f9f", "#7f9a5f"];
    match c {
        BROWSER_CAT => "#5aa6d1",
        "arama motoru" => "#62b389",
        AI_CAT => "#a68bd6",
        "AI ajan/MCP" => "#c58ad8",
        "SEO aracı" => "#c9a45c",
        "sosyal önizleme" => "#4fb8c6",
        "reklam" => "#b5bf55",
        "pazarlama/veri" => "#7d8fe0",
        "feed okuyucu" => "#d6c47e",
        "izleme/uptime" => "#5e9a92",
        TOOL_CAT => "#d9825b",
        "uygulama içi tarayıcı" => "#8fa35a",
        "diğer bot" => "#9aa3b5",
        FAKE_CAT => "#e5675f",
        EMPTY_CAT => "#c77c9e",
        UNKNOWN => "#6f7c8c",
        _ => EXTRA[c.encode_utf16().fold(0u32, |h, x| h.wrapping_mul(31).wrapping_add(x as u32)) as usize % EXTRA.len()],
    }
}
fn sub_color(s: &str) -> &'static str {
    match s {
        "AI eğitim" => "#d77fb3",
        "AI arama" => "#7f9be0",
        "AI asistan" => "#73c2a0",
        _ => "#9aa3b5",
    }
}
/// Shown form of a rule's value.
pub fn val_label(scope: &str, v: &str) -> String {
    match scope {
        "category" => cat_label(v),
        "subtype" => sub_label(v),
        "family" => fam_label(v),
        _ => v.into(),
    }
}
/// "12 rules" and the like: ua.n.<k>
pub fn cnt(k: &str, v: impl Into<Num>) -> String {
    let n = v.into().0;
    tf(&format!("ua.n.{k}"), &[("n", &n.unwrap_or(0.0)), ("v", &fmt(n))])
}

// ---------- policies ----------
/// Only bot families that can be verified may be allowed; the server refuses the others too.
pub fn no_allow(cat: &str) -> bool {
    [BROWSER_CAT, EMPTY_CAT, FAKE_CAT].contains(&cat)
}
pub const SCOPES: [&str; 7] = ["category", "subtype", "operator", "family", "pattern", "contains", "regex"];
pub fn scope_label(k: &str) -> String {
    if SCOPES.contains(&k) { t(&format!("ua.scope.{k}")) } else { k.into() }
}
pub fn pol_label(a: &str) -> String {
    if ["default", "allow", "challenge", "deny", "limit", "quota", "tarpit"].contains(&a) { t(&format!("ua.pol.{a}")) } else { a.into() }
}
pub fn act_tag(a: &str) -> String {
    let c = match a {
        "allow" => "ok",
        "challenge" | "limit" | "quota" => "chal",
        "deny" | "tarpit" => "deny",
        _ => "",
    };
    format!("<span class=\"tag {c}\">{}</span>", esc(if a.is_empty() { "—".into() } else { pol_label(a) }))
}
/// Policy of a row: from the rules once they are read, before that from the row itself.
pub fn policy_for(s: &St, scope: &str, value: &str, host: &str, own: &str) -> String {
    match &s.rules {
        Some(l) => rule_for(l, scope, value, host).map_or("default", |r| &r.action).into(),
        None if host.is_empty() => own.into(),
        None => "default".into(),
    }
}
/// The four policy buttons; a mark says that the policy is built in or that other hosts have rules too.
/// Returns (policy, markup).
pub fn pol_seg(s: &St, scope: &str, value: &str, cat: &str, host: &str, own: &str) -> (String, String) {
    let pol = policy_for(s, scope, value, host, own);
    let rules: &[Rule] = s.rules.as_ref().map_or(&[], |r| r);
    let cur = rule_for(rules, scope, value, host);
    let others: Vec<&Rule> = rules.iter().filter(|r| r.enabled && r.scope == scope && r.value == value && r.host != host).collect();
    let mut h = format!("<div class=\"seg sm ua-pol\" role=\"group\" aria-label=\"{}\">", te("ua.col.policy"));
    for v in ["default", "allow", "challenge", "deny"] {
        let on = if v == pol { format!("on pol-{v}") } else { String::new() };
        let off = if v == "allow" && no_allow(cat) { format!(" disabled title=\"{}\"", te("ua.pol.no_allow_tip")) } else { String::new() };
        h += &format!("<button type=\"button\" data-pol=\"{v}\" class=\"{on}\"{off}>{}</button>", pol_label(v));
    }
    h += "</div>";
    if let Some(r) = cur.filter(|r| r.builtin) {
        h += &format!("<span class=\"ua-oth\" title=\"{}\">{}</span>", esc(tf("ua.pol.builtin_tip", &[("name", &rule_name(r))])), t("ua.lc.builtin"));
    }
    if !others.is_empty() {
        let l: String = others.iter().map(|r| format!("\n{}: {}", if r.host.is_empty() { t("ua.lc.all_hosts") } else { r.host.clone() }, pol_label(&r.action))).collect();
        h += &format!("<span class=\"ua-oth\" title=\"{}\">+{}</span>", esc(t("ua.pol.others_tip") + &l), others.len());
    }
    (pol, h)
}
pub fn rule_name(r: &Rule) -> String {
    if r.name.is_empty() { val_label(&r.scope, &r.value) } else { r.name.clone() }
}
/// data- attributes of a row whose policy buttons were drawn by `pol_seg`.
pub fn row_attrs(scope: &str, value: &str, cat: &str, label: &str) -> String {
    format!("data-scope=\"{scope}\" data-val=\"{}\" data-cat=\"{}\" data-label=\"{}\"", esc(value), esc(cat), esc(label))
}

// ---------- hosts ----------
/// Hosts seen anywhere, busiest first.
pub fn host_list() -> Vec<String> {
    let s = st();
    let mut out: Vec<(String, f64)> = vec![];
    let mut ix: HashMap<String, usize> = HashMap::new();
    let mut add = |h: &str, n: f64| {
        if h.is_empty() || h == "-" {
            return;
        }
        match ix.get(h) {
            Some(i) => out[*i].1 += n,
            None => {
                ix.insert(h.into(), out.len());
                out.push((h.into(), n))
            }
        }
    };
    if let Some(d) = stats() {
        d.g("hosts").arr().iter().for_each(|h| add(h.g("host").s(), h.g("n").f()));
    }
    if let Some(d) = &s.d {
        d.patterns.iter().flat_map(|p| &p.hosts).for_each(|(h, n)| add(h, *n));
    }
    if let Some(c) = &s.charts {
        c.by_pattern.cols.iter().for_each(|h| add(h, 0.0));
    }
    if let Some(r) = &s.rules {
        r.iter().for_each(|r| add(&r.host, 0.0));
    }
    out.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| collate(&a.0, &b.0)));
    out.into_iter().map(|x| x.0).collect()
}
/// Options of a host choice; `all` names the entry for every host.
pub fn host_options(sel: &str, all: &str) -> String {
    let mut hs = host_list();
    if !sel.is_empty() && !hs.iter().any(|h| h == sel) {
        hs.insert(0, sel.into());
    }
    let l: String = hs.iter().map(|h| format!("<option{}>{}</option>", if h == sel { " selected" } else { "" }, esc(h))).collect();
    format!("<option value=\"\">{}</option>{l}", esc(all))
}

// ---------- patterns and the live log ----------
/// Every run of digits becomes "#".
pub fn to_pattern(ua: &str) -> String {
    squash(ua, |c| c.is_ascii_digit(), '#')
}
fn squash(s: &str, hit: impl Fn(char) -> bool, to: char) -> String {
    let mut out = String::with_capacity(s.len());
    let mut run = false;
    for c in s.chars() {
        let h = hit(c);
        if !h {
            out.push(c)
        } else if !run {
            out.push(to)
        }
        run = h;
    }
    out
}
/// Query of the live log: "#" of a pattern becomes the wildcard, and so does a quote, which cannot be written.
pub fn ua_query(s: &str) -> String {
    match s.trim() {
        "" | "-" => "sus:\"boş UA\"".into(),
        v => format!("ua:\"{}\"", squash(v, |c| "#\"*".contains(c), '*')),
    }
}

// ---------- markup ----------
pub fn sig_html(l: &[Signal], max: usize) -> String {
    if l.is_empty() {
        return DASH.into();
    }
    let tip: Vec<String> = l.iter().map(|s| if s.n > 1.0 { format!("{} ×{}", s.label, s.n) } else { s.label.clone() }).collect();
    let shown: String = l.iter().take(max).map(|s| format!("<span class=\"ua-sig\">{}{}</span>", esc(&s.label), if s.n > 1.0 { format!(" <b>×{}</b>", fmt(s.n)) } else { String::new() })).collect();
    let more = if l.len() > max { format!("<span class=\"mut small\">+{}</span>", l.len() - max) } else { String::new() };
    format!("<span class=\"ua-sigs\" title=\"{}\">{shown}{more}</span>", esc(tip.join("\n")))
}
pub fn blocked_html(blocked: f64, n: f64) -> String {
    let p = share(blocked, n);
    let c = if blocked != 0.0 { "c-deny" } else { "mut" };
    format!("<span class=\"ua-bp\" title=\"{}\"><i style=\"width:{:.1}%\"></i></span><span class=\"{c}\">{}</span>", esc(tf("ua.pol.blocked_tip", &[("b", &fmt(blocked)), ("v", &fmt(n))])), p.min(100.0), pct(p))
}
/// Percentage; 0 of nothing is 0.
pub fn share(part: f64, all: f64) -> f64 {
    if all != 0.0 { 100.0 * part / all } else { 0.0 }
}
pub fn swatch(color: &str) -> String {
    format!("<i class=\"sw\" style=\"background:{color}\"></i>")
}
pub fn cat_tag(cat: &str) -> String {
    format!("<span class=\"ua-ct{}\">{}{}</span>", if cat == FAKE_CAT { " fake" } else { "" }, swatch(cat_color(cat)), esc(cat_label(cat)))
}
/// A link out: always the same named window, no referrer.
pub fn ext_link(url: &str) -> String {
    let u = http_url(url);
    if u.is_empty() {
        return String::new();
    }
    format!("<a class=\"ua-ext\" href=\"{}\" target=\"hpm_ext\" rel=\"noreferrer noopener\" referrerpolicy=\"no-referrer\" title=\"{}\">↗</a>", esc(u), esc(tf("ua.meta.new_win", &[("url", &u)])))
}
pub fn sub_badge(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    format!("<span class=\"ua-subb\" style=\"--c:{}\" title=\"{}\">{}</span>", sub_color(s), te("ua.meta.sub_tip"), esc(sub_label(s)))
}
pub fn op_html(op: &str) -> String {
    if op.is_empty() { String::new() } else { format!("<span class=\"ua-op\" title=\"{0}\">{0}</span>", esc(op)) }
}
/// Subtype, company and link of a bot.
pub fn meta_html(m: Option<&Meta>) -> String {
    m.map(|m| sub_badge(&m.subtype) + &op_html(&m.operator) + &ext_link(&m.url)).unwrap_or_default()
}
pub const DASH: &str = "<span class=\"mut\">—</span>";
pub fn or_dash(s: &str) -> String {
    if s.is_empty() { DASH.into() } else { esc(s) }
}
pub fn when(on: bool, s: &str) -> &str {
    if on { s } else { "" }
}
pub fn empty(text: &str) -> String {
    format!("<div class=\"empty\">{text}</div>")
}
pub fn loading() -> String {
    empty(&t("common.loading"))
}
/// `key` has a place `{err}` for the message.
pub fn err_box(key: &str, err: &str) -> String {
    format!("<div class=\"empty err\">{}</div>", tf(key, &[("err", &esc(err))]))
}
/// Table heads from "ua.col.req|#IP|bots.h.type": keys are translated, "#" aligns to the right,
/// "^" adds the key of a tooltip.
pub fn ths(spec: &str) -> String {
    spec.split('|')
        .map(|c| {
            let (c, tip) = c.split_once('^').unwrap_or((c, ""));
            let (num, c) = c.strip_prefix('#').map_or(("", c), |c| (" class=\"num\"", c));
            let tip = if tip.is_empty() { String::new() } else { format!(" title=\"{}\"", te(tip)) };
            format!("<th{num}{tip}>{}</th>", key_or_text(c))
        })
        .collect()
}
pub fn key_or_text(c: &str) -> String {
    if c.starts_with("bots.") || c.starts_with("ua.") { te(c) } else { esc(c) }
}
pub fn tr_empty(span: usize, text: &str) -> String {
    format!("<tr><td colspan=\"{span}\" class=\"empty\">{text}</td></tr>")
}
pub fn bars(rows: &[(String, f64)], limit: usize) -> String {
    bars_as(rows, limit, &|k| esc(k))
}
/// `label` returns markup.
pub fn bars_as(rows: &[(String, f64)], limit: usize, label: &dyn Fn(&str) -> String) -> String {
    bars_html(rows, None, "", label, &|v| fmt(v), limit)
}
pub fn mono(x: &str) -> String {
    format!("<span class=\"mono\">{}</span>", esc(x))
}

// ---------- small tools of this slice ----------
/// Waits for all of them side by side (`Promise.all`); the results keep their order.
pub async fn all<T>(jobs: Vec<Pin<Box<dyn Future<Output = T>>>>) -> Vec<T> {
    let mut jobs: Vec<_> = jobs.into_iter().map(|j| (Some(j), None)).collect();
    std::future::poll_fn(move |cx| {
        for (job, out) in &mut jobs {
            if let Some(std::task::Poll::Ready(v)) = job.as_mut().map(|j| j.as_mut().poll(cx)) {
                *out = Some(v);
                *job = None;
            }
        }
        if jobs.iter().any(|j| j.0.is_some()) { std::task::Poll::Pending } else { std::task::Poll::Ready(jobs.iter_mut().filter_map(|j| j.1.take()).collect()) }
    })
    .await
}
/// Reads several addresses at once; the first error counts.
pub async fn get_all<const N: usize>(paths: [String; N]) -> Res<[Value; N]> {
    let jobs = paths.into_iter().map(|p| Box::pin(async move { api(&p).await }) as Pin<Box<dyn Future<Output = Res>>>).collect();
    let l = all(jobs).await.into_iter().collect::<Res<Vec<Value>>>()?;
    Ok(l.try_into().unwrap_or([const { Value::Null }; N]))
}
/// Fields of `b` put over those of `a`.
pub fn merge(mut a: Value, b: &Value) -> Value {
    if let (Some(a), Some(b)) = (a.as_object_mut(), b.as_object()) {
        a.extend(b.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    a
}
/// False when the browser offers no clipboard here (plain http) or refuses it.
pub async fn copy(text: &str) -> bool {
    let c = window().navigator().clipboard();
    let c: &JsValue = c.as_ref();
    !c.is_undefined() && wasm_bindgen_futures::JsFuture::from(c.unchecked_ref::<web_sys::Clipboard>().write_text(text)).await.is_ok()
}
/// Puts the open sub-tab into the address while this tab is the one shown there.
pub fn set_hash(tab: &str, sub: &str) {
    if window().location().hash().is_ok_and(|h| h.starts_with(&format!("#{tab}"))) {
        if let Ok(h) = window().history() {
            let _ = h.replace_state_with_url(&JsValue::NULL, "", Some(&format!("#{tab}?sub={sub}")));
        }
    }
}
/// Marks the open sub-tab in the bar and shows its panel (`<prefix><id>`).
pub fn paint_subs(root: &HtmlElement, bar: &str, prefix: &str, open: &str) {
    for b in root.qa(&format!("{bar} [data-sub]")) {
        let id = b.data("sub");
        let on = id == open;
        b.cls("on", on);
        b.set("aria-selected", if on { "true" } else { "false" });
        if let Some(p) = root.q(&format!("#{prefix}{id}")) {
            p.hide(!on)
        }
    }
}
/// Marks the button of a `.seg` whose `data-v` is `v`.
pub fn paint_seg(seg: &HtmlElement, v: &str) {
    seg.qa("button").iter().for_each(|b| b.cls("on", b.data("v") == v))
}
/// Value of the control that fired the event.
pub fn ev_val(e: &Event) -> String {
    e.target_el().map(|x| x.val()).unwrap_or_default()
}
/// Somebody is typing or choosing inside `el`: a redraw would take it away.
pub fn editing(el: &HtmlElement) -> bool {
    document().active_element().is_some_and(|a| a.is("input:not([type=checkbox]), select, textarea") && el.contains(Some(&a)))
}
pub fn focused(el: &HtmlElement) -> bool {
    document().active_element().as_ref() == Some(el.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn live_log_queries() {
        assert_eq!(to_pattern("Chrome/120.0.0"), "Chrome/#.#.#");
        assert_eq!(ua_query("Foo/#.#\"## x"), "ua:\"Foo/*.* x\"");
        assert_eq!(ua_query(" - "), "sus:\"boş UA\"");
    }
    #[test]
    fn unknown_categories_keep_their_colour() {
        assert_eq!(cat_color("yeni"), cat_color("yeni"));
        assert_eq!(cat_color(FAKE_CAT), "#e5675f");
    }
}
