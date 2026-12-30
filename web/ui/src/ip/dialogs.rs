//! Dialogs: URL rule, note, watch, keys.
use super::html::*;
use super::load::{self, doc};
use super::{ip, own_api, st, up};
use crate::prelude::*;

/// Value of `[data-f="k"]`.
pub fn field(d: &HtmlElement, k: &str) -> String {
    d.q(&format!("[data-f=\"{k}\"]")).map(|e| e.val()).unwrap_or_default()
}
pub fn show_err(d: &HtmlElement, msg: &str) {
    if let Some(e) = d.q(".dlg-err") {
        e.txt(msg);
        e.hide(false)
    }
}
fn title_ip(key: &str) -> String {
    format!("<h4>{} · <span class=\"mono\">{}</span></h4>", t(key), esc(&*ip()))
}
pub(crate) fn checked(on: bool) -> &'static str {
    if on { " checked" } else { "" }
}

// ---------- URL protection rule (rate limit or challenge) ----------
pub fn url_rule_dialog(host: &str, path: &str, scope: &str) {
    let scopes = join([("ip", "ip.ug.per_ip"), ("fp", "ip.ug.per_fp"), ("all", "ip.ug.all")], "", |(v, l)| {
        format!("<option value=\"{v}\"{}>{}</option>", if v == scope { " selected" } else { "" }, t(l))
    });
    let m = open_modal(
        &format!(
            "<h4>{title}</h4>
    <div class=\"frm\">
      <label>Site</label><input class=\"in\" data-f=\"host\" value=\"{host}\">
      <label>{l_path}</label><input class=\"in\" data-f=\"path\" value=\"{path}\">
      <label>{l_match}</label><select class=\"in\" data-f=\"match\"><option value=\"prefix\">{prefix}</option><option value=\"exact\">{exact}</option></select>
      <label>{l_allow}</label><span><input class=\"in num\" style=\"width:80px\" data-f=\"limit\" value=\"30\"> {per} <input class=\"in num\" style=\"width:80px\" data-f=\"window\" value=\"60\"> {sec}</span>
      <label>{l_scope}</label><select class=\"in\" data-f=\"scope\">{scopes}</select>
      <label>{l_over}</label><select class=\"in\" data-f=\"action\"><option value=\"chal\">challenge</option><option value=\"rl\">{rl}</option></select>
    </div><div class=\"dlg-err\" hidden></div>
    <div class=\"dlg-foot\"><button type=\"button\" class=\"btn ghost\" data-x>{cancel}</button><button type=\"button\" class=\"btn warn\" data-ok>{add}</button></div>",
            title = t("ip.ug.title"),
            host = esc(host),
            l_path = t("ip.w.path"),
            path = esc(path),
            l_match = t("ip.w.match"),
            prefix = t("ip.ug.prefix"),
            exact = t("ip.ug.exact"),
            l_allow = t("ip.ug.allow"),
            per = t("ip.ug.req_per"),
            sec = unit("s"),
            l_scope = t("ip.w.scope"),
            l_over = t("ip.ug.over"),
            rl = t("ip.ug.rl429"),
            cancel = t("common.cancel"),
            add = t("ip.ug.add"),
        ),
        "",
    );
    m.dlg.must("[data-ok]").on("click", move |_| {
        let m = m.clone();
        let f = |k: &str| field(&m.dlg, k);
        let num = |k: &str| f(k).trim().parse::<f64>().ok();
        let body = json!({
            "host": f("host"), "path": f("path"), "match": f("match"), "limit": num("limit"), "window": num("window"),
            "scope": f("scope"), "action": f("action"), "note": t("ip.note.profile_ip") + &ip(),
        });
        spawn(async move {
            let err = match post("/api/urlguard/rules", &body).await {
                Ok(r) if r.g("err").on() => r.g("err").text(),
                Ok(_) => {
                    m.close();
                    toast(&t("ip.ug.added"));
                    return load::refresh();
                }
                Err(e) => e.message,
            };
            show_err(&m.dlg, &err)
        })
    });
}

// ---------- note, tags, watch ----------
pub fn note_dialog() {
    let s = st();
    let n = val(&s.note);
    let m = open_modal(
        &format!(
            "{}
    <div class=\"frm\"><label>{}</label><input class=\"in\" data-f=\"tags\" placeholder=\"{}\" value=\"{}\">
    <label>{}</label><textarea class=\"in\" data-f=\"note\" rows=\"4\" maxlength=\"1000\">{}</textarea></div>
    <div class=\"mut small\">{}</div>
    <div class=\"dlg-foot\"><button type=\"button\" class=\"btn ghost\" data-x>{}</button><button type=\"button\" class=\"btn pri\" data-ok>{}</button></div>",
            title_ip("ip.nt.title"),
            t("ip.nt.tags"),
            t("ip.nt.tags_ph"),
            join(n.g("tags").arr(), ", ", ev),
            t("ip.w.note"),
            ev(n.g("note")),
            t("ip.nt.help"),
            t("common.cancel"),
            t("common.save")
        ),
        "",
    );
    m.dlg.must("[data-ok]").on("click", move |_| {
        let m = m.clone();
        let body = json!({ "note": field(&m.dlg, "note"), "tags": field(&m.dlg, "tags") });
        spawn(async move {
            match post(&own_api("note"), &body).await {
                Ok(d) => {
                    up(|p| p.note = doc(d));
                    m.close();
                    toast(&t("ip.nt.saved"));
                    load::load_note().await
                }
                Err(e) => toast_err(&e.message),
            }
        })
    });
}
pub fn watch_dialog() {
    let s = st();
    let all = val(&s.watch);
    let w = all.g("watch");
    let telegram = if all.on() && !all.g("telegram").on() {
        format!("<div class=\"warnline\">{}</div>", t("ip.wt.no_tg"))
    } else {
        format!("<div class=\"small\">{} <button type=\"button\" class=\"btn xs\" data-tgtest>{}</button> <span class=\"mut\" data-tgres></span></div>", t("ip.wt.tg_ok"), t("ip.wt.test"))
    };
    let del = if w.on() { format!("<button type=\"button\" class=\"btn ghost danger\" data-del>{}</button>", t("ip.wt.del")) } else { String::new() };
    let m = open_modal(
        &format!(
            "{}
    {telegram}
    <div class=\"frm\"><label>{}</label><input class=\"in num\" data-f=\"rpm\" placeholder=\"{}\" value=\"{}\">
    <span></span><label class=\"chk\"><input type=\"checkbox\" data-f=\"ret\"{}> {}</label>
    <label>{}</label><input class=\"in\" data-f=\"note\" maxlength=\"200\" value=\"{}\"></div>
    <div class=\"mut small\">{}</div>
    <div class=\"dlg-foot\">{del}<button type=\"button\" class=\"btn ghost\" data-x>{}</button><button type=\"button\" class=\"btn pri\" data-ok>{}</button></div>",
            title_ip("ip.wt.title"),
            t("ip.wt.rpm"),
            t("ip.wt.rpm_ph"),
            if w.g("rpm").on() { ev(w.g("rpm")) } else { String::new() },
            checked(!w.on() || w.g("on_return").on()),
            t("ip.wt.ret"),
            t("ip.w.note"),
            ev(w.g("note")),
            t("ip.wt.help"),
            t("common.cancel"),
            t("common.save")
        ),
        "",
    );
    let save = |m: &Modal, body: Value, done: &'static str| {
        let m = m.clone();
        spawn(async move {
            match post(&own_api("watch"), &body).await {
                Ok(d) => {
                    up(|p| p.watch = doc(d));
                    m.close();
                    toast(&t(done));
                    load::load_note().await
                }
                Err(e) => toast_err(&e.message),
            }
        })
    };
    if let Some(b) = m.dlg.q("[data-del]") {
        let m = m.clone();
        b.on("click", move |_| save(&m, json!({ "delete": true }), "ip.wt.removed"));
    }
    if let (Some(b), Some(out)) = (m.dlg.q("[data-tgtest]"), m.dlg.q("[data-tgres]")) {
        b.on("click", move |_| {
            let out = out.clone();
            spawn(async move {
                out.txt(&match post("/api/alerts/test", &json!({})).await {
                    Ok(r) if r.g("ok").on() => t("ip.wt.sent"),
                    Ok(r) if r.g("err").on() => r.g("err").text(),
                    Ok(_) => t("ip.wt.not_sent"),
                    Err(e) => e.message,
                })
            })
        });
    }
    m.dlg.must("[data-ok]").on("click", move |_| {
        let ret = m.dlg.must("[data-f=\"ret\"]").checked();
        save(&m, json!({ "rpm": field(&m.dlg, "rpm"), "on_return": ret, "note": field(&m.dlg, "note") }), "ip.wt.saved")
    });
}

// ---------- keys ----------
pub fn keys_dialog() {
    let keys = [
        ("b", t("ip.key.ban")),
        ("c", "Challenge".into()),
        ("w", t("ip.key.wl")),
        ("r", t("ip.w.refresh")),
        ("l", t("ip.key.live")),
        ("n", t("ip.key.note")),
        ("/", t("ip.key.filter")),
        ("?", t("ip.key.keys")),
    ];
    open_modal(
        &format!(
            "<h4>{}</h4><table class=\"tbl compact\"><tbody>{}</tbody></table><div class=\"dlg-foot\"><button type=\"button\" class=\"btn\" data-x>{}</button></div>",
            t("ip.key.title"),
            join(&keys, "", |(k, l)| format!("<tr><td><kbd>{k}</kbd></td><td>{}</td></tr>", esc(l))),
            t("common.close")
        ),
        "",
    );
}
