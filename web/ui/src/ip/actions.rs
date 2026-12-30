//! What clicks, fields and keys do. Every listener sits on the page, not on the rows.
use super::html::*;
use super::load::{self, doc, doc_or_err};
use super::{dialogs, export, ip, live, nav, own_api, page, play, root_el, st, up, Doc, Page};
use crate::prelude::*;
use crate::pro;

/// Text of a thrown JS value.
pub fn reason(v: &JsValue) -> String {
    let msg = js_sys::Reflect::get(v, &"message".into()).ok().and_then(|m| m.as_string()).filter(|m| !m.is_empty());
    msg.or_else(|| v.as_string()).unwrap_or_else(|| format!("{v:?}"))
}
fn ask_rule(r: Rule) {
    spawn(async move {
        action_dialog(r).await;
    })
}
/// The note says that the rule was added from this page; the audit log shows it.
fn own_rule(scope: &str, action: &str) {
    ask_rule(Rule { scope: scope.into(), action: action.into(), note: t("ip.note.profile"), ..Rule::ip(&ip()) })
}
fn other_rule(kind: &str, value: &str, name: &str) {
    ask_rule(Rule { name: name.into(), note: t("ip.note.profile_ip") + &ip(), ..Rule::of(kind, value) })
}
fn locked(s: &Page) -> bool {
    val(&s.p).g("protected").on()
}

pub fn listen_all() {
    let (root, doc) = (root_el(), document());
    root.on("input", |e| {
        if let Some(f) = e.target_el().filter(|x| x.id() == "ipp-f") {
            let v = f.val();
            up(|p| (p.ev_filter, p.ev_page) = (v, 1));
            load::sync_url();
            page::paint_events()
        }
    });
    root.on("submit", |e| {
        let Some(f) = e.target_el().filter(|x| x.is("[data-vsform]")) else { return };
        e.prevent_default();
        compare(f.q("[name=\"vs\"]").map(|i| i.val()).unwrap_or_default().trim())
    });
    root.on("click", click);
    listen(&doc, "change", change);
    listen(&doc, "click", nav_click);
    listen(&doc, "keydown", |e| {
        let k = e.kbd();
        if !(k.ctrl_key() || k.meta_key() || k.alt_key()) && e.hit("input, textarea, select").is_none() && press(&k.key()) {
            e.prevent_default()
        }
    });
    // no error stays unseen
    listen(&window(), "unhandledrejection", |e| {
        let r = js_sys::Reflect::get(&e, &"reason".into()).unwrap_or(JsValue::NULL);
        toast_err(&(t("ip.load.page_err") + &reason(&r)))
    });
}

fn compare(other: &str) {
    load::edit_url(|u| if other.is_empty() { u.search_params().delete("vs") } else { u.search_params().set("vs", other) });
    if other.is_empty() {
        up(|p| p.vs = None);
        page::paint_vs()
    } else {
        spawn(load::load_vs(other.into()))
    }
}

fn change(e: Event) {
    let Some(x) = e.target_el() else { return };
    match x.id().as_str() {
        "ipp-date" => {
            let d: Vec<i64> = x.val().split('-').filter_map(|v| v.parse().ok()).collect();
            if let [y, m, d] = d[..] {
                load::open_day(y * 10000 + m * 100 + d)
            }
        }
        "ipp-live" => live::set_live(x.checked()),
        "ipp-auto" => live::set_auto(x.checked()),
        _ if x.is("[data-bipall]") => {
            let on = x.checked();
            if let Some(s) = x.up(".ipp-sec") {
                s.qa("input[data-bip]").iter().for_each(|i| i.set_checked(on))
            }
        }
        _ if x.is("[data-sumtog]") => nav::set_summary(x.checked()),
        _ => {}
    }
}

/// Section list: folding all, opening the section jumped to.
fn nav_click(e: Event) {
    if let Some(b) = e.hit("[data-foldall]") {
        return nav::fold_all(b.data("foldall") == "1");
    }
    let to = e.hit("#ipp-nav a").and_then(|a| a.attr("href")).filter(|h| h.starts_with('#'));
    if let Some(s) = to.and_then(|h| find(&h)).filter(|s| s.has_cls("folded")) {
        nav::set_fold(&s.data("sec"), false)
    }
}

/// True when the key means something here.
fn press(k: &str) -> bool {
    let s = st();
    if s.p.is_none() || find("#modal").is_some_and(|m| !m.hidden()) {
        return false;
    }
    let free = !locked(&s);
    match k {
        "b" if free => own_rule("ip", ""),
        "c" if free => own_rule("ip", "challenge"),
        "w" if free => {
            if let Some(b) = root_el().q("[data-act=\"wl\"]") {
                b.click()
            }
        }
        "r" => load::refresh(),
        "n" => dialogs::note_dialog(),
        "l" => {
            if let Some(c) = find("#ipp-live") {
                let on = !c.checked();
                c.set_checked(on);
                live::set_live(on)
            }
        }
        "/" => {
            if let Some(f) = find("#ipp-f") {
                f.focus_()
            }
        }
        "?" => dialogs::keys_dialog(),
        _ => return false,
    }
    true
}

// ---------- clicks ----------
fn click(e: Event) {
    let Some(b) = e.hit("[data-play],[data-case],[data-fold],[data-goip],[data-day],[data-range],[data-min],[data-unban],[data-act]") else { return };
    if b.has_data("play") {
        play::play_session(b.data("play").parse().unwrap_or(0))
    } else if b.has_data("case") {
        e.prevent_default();
        pro::ip::open_case(b.data("case"))
    } else if b.has_data("fold") {
        let k = b.data("fold");
        nav::set_fold(&k, !nav::folded(&k))
    } else if b.has_data("goip") {
        let _ = window().open_with_url_and_target(&ip_url(&b.data("goip")), "_blank");
    } else if b.has_data("day") {
        load::open_day(b.data("day").parse().unwrap_or(0))
    } else if b.has_data("range") {
        load::set_range(&b.data("range"))
    } else if b.has_data("min") {
        pick_minute(b.data("min").parse().unwrap_or(0.0), b.data("w").parse().unwrap_or(60.0))
    } else if b.has_data("unban") {
        spawn(unban(b.data("unban"), b.data("label")))
    } else {
        act(&b.data("act"), b)
    }
}

/// Shows the events of one column of the chart.
fn pick_minute(at: f64, w: f64) {
    let archive = st().range.archive();
    up(|p| {
        p.ev_min = Some(at);
        p.min_evs = if archive { doc(json!({ "w": w })) } else { None };
    });
    page::paint_minute();
    page::paint_events();
    if let Some(b) = find("#ipp-ev") {
        let o = web_sys::ScrollIntoViewOptions::new();
        o.set_behavior(web_sys::ScrollBehavior::Smooth);
        o.set_block(web_sys::ScrollLogicalPosition::Start);
        b.scroll_into_view_with_scroll_into_view_options(&o)
    }
    if archive {
        return;
    }
    spawn(async move {
        let r = api(&own_api(&format!("events?from={at}&to={}", at + 60.0))).await;
        let here = up(|p| p.ev_min == Some(at) && !p.range.archive());
        match r {
            Ok(d) if here => {
                up(|p| p.min_evs = doc(d));
                page::paint_minute();
                page::paint_events()
            }
            Ok(_) => {}
            Err(e) => toast_err(&e.message),
        }
    })
}

async fn unban(id: String, label: String) {
    if !confirm_box(&t("ip.act.unban_q"), &format!("<code>{}</code>", esc(&label)), &t("common.remove"), true).await {
        return;
    }
    match post_ok("/api/unban", &json!({ "id": id.parse::<i64>().ok() }), "ip.act.unban_err").await {
        Ok(_) => {
            toast(&(t("ip.act.unbanned") + &label));
            load::refresh()
        }
        Err(e) => toast_err(&e.message),
    }
}
/// Reads one section on demand; an error shows in the section.
fn fetch_doc(path: String, set: fn(&mut Page, Doc), paint: fn()) {
    spawn(async move {
        let d = doc_or_err(api(&path).await);
        up(|p| set(p, d));
        paint()
    })
}
/// Marks the address as legitimate, or takes the mark back.
fn mark(body: Value, done: Option<&'static str>) {
    spawn(async move {
        let r = async {
            let m = post(&own_api("fp"), &body).await?;
            up(|p| p.fpm = doc(m));
            api("/api/ipfp").await
        };
        match r.await {
            Ok(l) => {
                up(|p| p.fps = doc(l));
                if let Some(k) = done {
                    toast(&t(k))
                }
                page::render()
            }
            Err(e) => toast_err(&e.message),
        }
    })
}
/// Question, then a rule sent to `path`.
async fn confirmed_rule(title: &str, value: &str, note: &str, ok: &str, path: &str, body: Value, done: String) {
    if !confirm_box(&t(title), &format!("<code>{}</code><p class=\"mut\">{}</p>", esc(value), t(note)), &t(ok), false).await {
        return;
    }
    match post_ok(path, &body, "ip.act.add_err").await {
        Ok(_) => {
            toast(&done);
            load::refresh()
        }
        Err(e) => toast_err(&e.message),
    }
}
fn bulk(b: &HtmlElement) {
    let Some(sec) = b.up(".ipp-sec") else { return };
    let l: Vec<(String, String)> = sec.qa("input[data-bip]").iter().filter(|i| i.checked()).map(|i| (i.data("bip"), i.data("basn"))).collect();
    if l.is_empty() {
        return toast_err(&t("ip.fpn.pick_first"));
    }
    let title = tx!("ip.fpn.bulk_title", s = sec.data("title"), n = l.len());
    crate::live::bulk_ban(l, title)
}

fn act(a: &str, b: HtmlElement) {
    let v = b.data("v");
    match a {
        "reload" => load::refresh(),
        "more" | "moreall" => {
            up(|p| p.ev_page = if a == "more" { p.ev_page.saturating_add(1) } else { usize::MAX });
            page::paint_events()
        }
        "note" => dialogs::note_dialog(),
        "watch" => dialogs::watch_dialog(),
        "mail" => spawn(export::mail_dialog()),
        "exp" => export::export_as(&v),
        "keys" => {
            press("?");
        }
        "copylink" => spawn(async {
            let href = window().location().href().unwrap_or_default();
            export::copy(&href, "ip.hd.copied").await
        }),
        "rdap" => fetch_doc(own_api("rdap"), |p, d| p.rdap = d, page::paint_ident),
        "minclear" => {
            up(|p| (p.ev_min, p.min_evs) = (None, None));
            page::paint_minute();
            page::paint_events()
        }
        "ban" => own_rule(&b.data("scope"), ""),
        "chal" => own_rule("ip", "challenge"),
        "asn" => {
            let s = st();
            let p = val(&s.p);
            other_rule("asn", p.g("asn").s(), p.g("asn_name").s())
        }
        "fp" => other_rule("fp", &v, ""),
        "netban" => other_rule("ip", &v, ""),
        "urlrule" => {
            let scope = b.data("scope");
            dialogs::url_rule_dialog(&b.data("host"), &v, or(&scope, "ip"))
        }
        "fpmark" => {
            let Some(why) = window().prompt_with_message_and_default(&t("ip.score.why"), "").ok().flatten() else { return };
            let s = st();
            let sc = val(&s.p).g("score");
            let parts: Vec<&Value> = sc.g("all").arr().iter().filter(|x| x.g("hit").on()).map(|x| x.g("k")).collect();
            let score = if sc.g("score").on() { sc.g("score").clone() } else { json!(0) };
            mark(json!({ "score": score, "parts": parts, "why": why }), Some("ip.score.marked"))
        }
        "fpdel" => mark(json!({ "delete": true }), None),
        "print" => {
            let _ = window().print();
        }
        "pfx" => {
            b.disable(true);
            let s = st();
            fetch_doc(format!("/api/asn/{}/prefixes?ip={}", encode(val(&s.p).g("asn").s()), encode(&s.ip)), |p, d| p.pfx = d, page::render)
        }
        "bulk" => bulk(&b),
        "uachal" => {
            let body = json!({ "op": "add", "scope": "contains", "value": v, "action": "challenge", "note": t("ip.note.profile_ip") + &ip() });
            spawn(async move { confirmed_rule("ip.act.ua_q", &v, "ip.act.ua_body", "ip.act.ua_ok", "/api/ua/rules", body, t("ip.act.ua_added")).await })
        }
        "wl" => {
            let me = ip();
            let body = json!({ "kind": "ip", "value": &*me, "action": "allow", "duration": "perm", "note": t("ip.note.panel") });
            spawn(async move { confirmed_rule("ip.act.wl_q", &me, "ip.act.wl_body", "common.add", "/api/ban", body, t("ip.act.wl_added") + &me).await })
        }
        a => pro::ip::act(a),
    }
}
