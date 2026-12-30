//! Settings · audit log: who did what and when, and undoing it. The panel "last 24 hours" of simple mode uses the same
//! sentences and the same way back.
use super::super::{can_write, kit::*};
use super::phrases::{account, setting_name, url_rule, value, who, who_html};
use super::*;
use crate::i18n::has;

pub fn can_undo(it: &Value) -> bool {
    it.g("can_undo").on() && !it.g("undone").on() && can_write()
}
/// Asks, undoes, reports. True when it was undone.
pub async fn undo_entry(it: &Value) -> bool {
    if !confirm_box(&t("audit.undo_ask"), &cat!("<p class=\"au-quote\">", esc(sentence(it)), "</p>"), &t("audit.undo"), false).await {
        return false;
    }
    if let Err(e) = post_ok(&format!("/api/audit/{}/undo", it.g("id").text()), &json!({}), "audit.undo_failed").await {
        toast_err(&e.message);
        return false;
    }
    toast(&t("audit.undo_done"));
    emit("unbanned", &json!({}));
    true
}
/// Marks a row of the list as undone.
pub fn mark_undone(items: &mut [Value], id: &str) {
    if let Some(Value::Object(o)) = items.iter_mut().find(|x| x.g("id").text() == id) {
        o.insert("undone".into(), true.into());
    }
}
/// Row that holds the focus in a list with [data-undo] and [data-state], so that a redraw can give it back.
pub fn focused_row(bx: &HtmlElement) -> Option<String> {
    let a = active().filter(|a| bx.contains(Some(a)))?;
    [a.data("undo"), a.data("state")].into_iter().find(|s| !s.is_empty())
}
pub fn focus_row(bx: &HtmlElement, id: Option<String>) {
    if let Some(e) = id.and_then(|id| bx.q(&format!("[data-undo=\"{id}\"], [data-state=\"{id}\"]"))) {
        e.focus_()
    }
}
/// Button, "undone" or nothing.
pub fn undo_cell(it: &Value) -> String {
    let id = it.g("id").text();
    if it.g("undone").on() {
        cat!("<span class=\"tag\" data-state=\"", esc(id), "\" tabindex=\"-1\">", te("audit.undone"), "</span>")
    } else {
        when(can_undo(it), || cat!("<button type=\"button\" class=\"btn sm\" data-undo=\"", esc(id), "\" aria-label=\"", tfe("audit.undo_label", &[("what", &sentence(it))]), "\">", te("audit.undo"), "</button>"))
    }
}

// ---------------------------------------------------------------- texts of a row
/// Capital first letter, unless the phrase starts with something like "example.com".
fn capital(s: String) -> String {
    let end = s.char_indices().find(|c| !c.1.is_alphabetic());
    let first = s.chars().next();
    match (first, end) {
        (Some(f), Some((i, c))) if i > 0 && (c.is_whitespace() || c == ':') => {
            let up: String = js_sys::JsString::from(f.to_string()).to_locale_upper_case(Some(&locale())).into();
            up + &s[f.len_utf8()..]
        }
        _ => s,
    }
}
/// Old → new value of the known fields of a changed setting or URL rule: "Hour: 9 → 10".
fn changes(it: &Value) -> Vec<String> {
    let p = it.g("payload");
    if !matches!(it.g("action").s(), "setting" | "urlguard.update") || !p.g("old").on() || !p.g("new").on() {
        return vec![];
    }
    fn flat(o: &Value) -> Vec<(&str, &Value)> {
        o.entries().into_iter().flat_map(|(k, v)| if v.is_object() { v.entries() } else { vec![(k, v)] }).collect()
    }
    let show = |v: &Value| match v {
        Value::Bool(on) => t(pick(*on, "audit.on", "audit.off")),
        v => Some(v.text()).filter(|s| !s.is_empty()).unwrap_or_else(|| "—".into()),
    };
    let old = flat(p.g("old"));
    let was = |k: &str| old.iter().rev().find(|x| x.0 == k).map_or(&Value::Null, |x| x.1);
    flat(p.g("new"))
        .into_iter()
        .filter(|(k, v)| !v.is_array() && was(k) != *v && has(&format!("audit.field.{k}")))
        .map(|(k, v)| tf("audit.change", &[("name", &t(&format!("audit.field.{k}"))), ("old", &show(was(k))), ("new", &show(v))]))
        .collect()
}
fn target(it: &Value) -> String {
    let action = it.g("action").s();
    let p = if action == "undo" { it.g("payload").g("payload") } else { it.g("payload") };
    let x = |k: &str| p.g(k).text();
    let more = |k: &str| when(p.g(k).on(), || format!(" · {}", x(k)));
    match it.g("group").s() {
        "auth" => return x("ip"),
        "user" | "key" => return account(p),
        _ => {}
    }
    if action.starts_with("case.") {
        return format!("#{}{}", x("id"), more("ip"));
    }
    if p.g("kind").on() {
        return value(p) + &more("host");
    }
    if p.g("cc").on() {
        return cc_name(&x("cc")) + &more("host");
    }
    if p.g("key").on() {
        return setting_name(&x("key"));
    }
    if action.starts_with("urlguard.") {
        return url_rule(p);
    }
    let first = ["ip", "value", "unit", "prog", "file", "host", "user"].iter().find(|k| p.g(k).on());
    first.map(|k| x(k)).unwrap_or_else(|| when(action == "bots.feeds", || x("name")))
}

// ---------------------------------------------------------------- section
const PAGE: usize = 100;
const MAX: usize = 500;
const SPAN: [(&str, i64); 3] = [("24h", 1), ("7d", 7), ("30d", 30)];

struct S {
    el: Option<HtmlElement>,
    items: Vec<Value>,
    actors: Value,
    groups: Value,
    next: Value,
    seq: u64,
    /// What the drawn rows show; None: draw in any case.
    sig: Option<String>,
    q: String,
    group: String,
    /// "by:people", "by:auto", "a:<actor>" or "" for everyone.
    who: String,
    range: String,
}
impl Default for S {
    fn default() -> S {
        S {
            el: None,
            items: vec![],
            actors: Value::Null,
            groups: Value::Null,
            next: Value::Null,
            seq: 0,
            sig: None,
            q: String::new(),
            group: String::new(),
            who: "by:people".into(),
            range: "7d".into(),
        }
    }
}
section_state!(S);

#[derive(Clone, Copy, PartialEq)]
enum Load {
    /// From the start.
    New,
    /// The next page.
    More,
    /// The same rows again.
    Keep,
}
fn reload() {
    spawn(load(Load::New))
}

pub struct Audit;
impl Section for Audit {
    fn id(&self) -> &'static str {
        "audit"
    }
    fn title(&self) -> String {
        t("audit.title")
    }
    fn mount(&self, el: &HtmlElement) {
        let ranges: String = SPAN.iter().map(|(k, _)| cat!("<button type=\"button\" data-range=\"", k, "\">", te(&format!("audit.range.{k}")), "</button>")).collect();
        let heads: String = ["when", "who", "what", "target", "undo"].iter().map(|k| cat!("<th scope=\"col\">", te(&format!("audit.col.{k}")), "</th>")).collect();
        el.html(&cat!(
            "<div class=\"panel au\"><div class=\"ph wrap\"><h3>",
            te("audit.title"),
            "</h3><span class=\"hint\">",
            te("audit.sub"),
            "</span></div><form class=\"pb au-bar\" id=\"au-bar\"><label for=\"au-who\">",
            te("audit.f.who"),
            "<select class=\"in\" id=\"au-who\"></select></label><label for=\"au-kind\">",
            te("audit.f.kind"),
            "<select class=\"in\" id=\"au-kind\"></select></label><label for=\"au-q\">",
            te("audit.f.text"),
            "<input class=\"in\" type=\"search\" id=\"au-q\" value=\"\" placeholder=\"",
            te("audit.f.text_ph"),
            "\" autocomplete=\"off\" spellcheck=\"false\"></label><div class=\"seg\" role=\"group\" aria-label=\"",
            te("audit.f.range"),
            "\">",
            ranges,
            "</div></form><table class=\"tbl au-tbl\"><thead><tr>",
            heads,
            "</tr></thead><tbody id=\"au-rows\"><tr><td colspan=\"5\" class=\"empty\">",
            te("common.loading"),
            "</td></tr></tbody></table><div class=\"pb au-foot\"><span class=\"hint\" id=\"au-count\" role=\"status\"></span><button type=\"button\" class=\"btn\" id=\"au-more\" hidden>",
            te("audit.more"),
            "</button></div></div>"
        ));
        set(|s| s.el = Some(el.clone()));
        paint_filters();
        let bar = part("#au-bar");
        bar.on("submit", |e| e.prevent_default());
        bar.on("click", |e| {
            if let Some(b) = e.hit("[data-range]") {
                set(|s| s.range = b.data("range"));
                paint_filters();
                reload()
            }
        });
        part("#au-who").on("change", |_| {
            let v = part("#au-who").val();
            set(|s| s.who = v);
            reload()
        });
        part("#au-kind").on("change", |_| {
            let v = part("#au-kind").val();
            set(|s| s.group = v);
            reload()
        });
        let typed = debounce(300, || {
            let v = part("#au-q").val().trim().to_string();
            set(|s| s.q = v);
            reload()
        });
        part("#au-q").on("input", move |_| typed());
        part("#au-more").on("click", |_| spawn(load(Load::More)));
        part("#au-rows").on("click", |e| {
            if let Some(b) = e.hit("[data-undo]") {
                spawn(undo(b.data("undo")))
            }
        });
    }
    fn refresh(&self) -> Job {
        Box::pin(async {
            refresh().await;
            Ok(())
        })
    }
}
async fn undo(id: String) {
    let Some(it) = st(|s| by_id(&s.items, &id).cloned()) else { return };
    if !undo_entry(&it).await {
        return;
    }
    set(|s| {
        // an answer that was on its way before the undo must not bring the old state back
        s.seq += 1;
        mark_undone(&mut s.items, &id)
    });
    paint();
    if let Some(e) = part("#au-rows").q(&format!("[data-state=\"{id}\"]")) {
        e.focus_()
    }
    refresh().await;
}
/// Opened pages stay; when more rows are open than one request can bring, the list stays as it is.
async fn refresh() {
    if st(|s| s.items.len()) <= MAX {
        load(Load::Keep).await
    }
}
async fn load(how: Load) {
    let (seq, url) = set(|s| {
        s.seq += 1;
        let days = SPAN.iter().find(|x| x.0 == s.range).map_or(7, |x| x.1);
        let from = now().floor() as i64 - days * 86400;
        let limit = if how == Load::Keep { s.items.len().clamp(PAGE, MAX) } else { PAGE };
        let before = when(how == Load::More, || s.next.text());
        let q = qs(&[
            ("by", s.who.strip_prefix("by:").unwrap_or("")),
            ("actor", s.who.strip_prefix("a:").unwrap_or("")),
            ("group", &s.group),
            ("q", &s.q),
            ("from", &from.to_string()),
            ("limit", &limit.to_string()),
            ("before", &before),
        ]);
        (s.seq, format!("/api/audit{q}"))
    });
    let r = api(&url).await;
    if seq != st(|s| s.seq) {
        return;
    }
    match r {
        Ok(mut r) => {
            let mut take = |k: &str| r.get_mut(k).map(Value::take).unwrap_or_default();
            let items = match take("items") {
                Value::Array(a) => a,
                _ => vec![],
            };
            let (next, actors, groups) = (take("next"), take("actors"), take("groups"));
            set(|s| {
                if how == Load::More { s.items.extend(items) } else { s.items = items }
                (s.next, s.actors, s.groups) = (next, actors, groups)
            });
            paint_filters();
            paint()
        }
        Err(x) if how == Load::More || (how == Load::Keep && st(|s| !s.items.is_empty())) => toast_err(&x.message),
        Err(x) => {
            set(|s| {
                s.sig = None;
                s.items.clear();
                s.next = Value::Null
            });
            part("#au-rows").html(&cat!("<tr><td colspan=\"5\" class=\"empty err\">", esc(&x.message), "</td></tr>"));
            part("#au-count").txt("");
            part("#au-more").hide(true)
        }
    }
}

/// Options are written only when they changed: an open list would close otherwise.
fn fill(e: HtmlElement, html: String, val: &str) {
    if e.data("html") != html {
        e.html(&html);
        e.set_data("html", &html);
    }
    e.set_val(val);
}
fn paint_filters() {
    let (actors, groups, sel_who, group, range) = st(|s| (s.actors.clone(), s.groups.clone(), s.who.clone(), s.group.clone(), s.range.clone()));
    let opt = |v: &str, label: String| option(v, &label, false);
    let part_of = |auto: bool, label: &str| {
        let l: String = actors.arr().iter().filter(|a| a.g("auto").on() == auto).map(|a| opt(&format!("a:{}", a.g("name").s()), who(a.g("name").s()))).collect();
        when(!l.is_empty(), || cat!("<optgroup label=\"", te(label), "\">", l, "</optgroup>"))
    };
    let people = cat!(
        opt("by:people", t("audit.f.people")),
        opt("by:auto", t("audit.f.auto")),
        opt("", t("audit.f.everyone")),
        part_of(false, "audit.f.people"),
        part_of(true, "audit.f.auto")
    );
    fill(part("#au-who"), people, &sel_who);
    let kinds: String = groups.arr().iter().map(|g| opt(g.s(), t(&format!("audit.group_{}", g.s())))).collect();
    fill(part("#au-kind"), opt("", t("audit.f.any")) + &kinds, &group);
    for b in part("#au-bar").qa("[data-range]") {
        let on = b.data("range") == range;
        b.cls("on", on);
        b.set("aria-pressed", pick(on, "true", "false"));
    }
}

fn row(it: &Value) -> String {
    let p = it.g("payload");
    let fail = it.g("action").s() == "auth.fail";
    let (tg, diff, note) = (target(it), changes(it), p.g("note"));
    let small = |s: String| cat!("<div class=\"mut small\">", s, "</div>");
    // the tab the act was done in (older rows have it as the actor)
    let via = format!("audit.actor.{}", p.g("via").text());
    let undo = Some(undo_cell(it)).filter(|s| !s.is_empty()).unwrap_or_else(|| "<span class=\"mut\">—</span>".into());
    cat!(
        "<tr class=\"",
        pick(fail, "au-fail", ""),
        "\"><td class=\"au-when mut\" title=\"",
        esc(dtfull(it.g("ts"))),
        "\">",
        esc(dtm(it.g("ts"))),
        "</td><td class=\"au-who\">",
        who_html(it.g("actor").s()),
        when(p.g("via").on() && has(&via), || small(te(&via))),
        "</td><td class=\"au-what\">",
        when(fail, || cat!("<span class=\"tag deny\"><span aria-hidden=\"true\">✕ </span>", te("audit.failed_tag"), "</span> ")),
        esc(capital(phrase(it.g("action").s(), p))),
        when(!diff.is_empty(), || small(esc(diff.join(" · ")))),
        when(note.on(), || small(tfe("audit.note", &[("v", &note.text())]))),
        "</td><td class=\"au-target mono\">",
        if tg.is_empty() { "—".into() } else { esc(tg) },
        "</td><td class=\"au-undo\">",
        undo,
        "</td></tr>"
    )
}
fn paint() {
    let (n, more, sig, same) = st(|s| {
        let sig: String = s.items.iter().map(|i| format!("{}{},", i.g("id").text(), pick(i.g("undone").on(), "u", ""))).collect();
        let same = s.sig.as_ref() == Some(&sig);
        (s.items.len(), s.next.on(), sig, same)
    });
    part("#au-more").hide(!more);
    part("#au-count").txt(&when(n > 0, || tf("audit.count", &[("n", &n), ("c", &fmt(n))])));
    // nothing changed: the rows stay, and with them the keyboard focus
    if same {
        return;
    }
    let html = st(|s| s.items.iter().map(row).collect::<String>());
    set(|s| s.sig = Some(sig));
    let bx = part("#au-rows");
    let at = focused_row(&bx);
    bx.html(&if n > 0 { html } else { cat!("<tr><td colspan=\"5\" class=\"empty\">", te("audit.empty"), "</td></tr>") });
    focus_row(&bx, at);
}
