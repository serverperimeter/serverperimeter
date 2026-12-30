//! Watch rule: the server tells Telegram when a request fits the query.
use super::query::Query;
use super::tn;
use crate::prelude::*;

pub async fn dialog(query: String) {
    let cur = match api("/api/alerts/watch").await {
        Ok(d) => d,
        Err(e) => return toast_err(&tf("live.watch.load_failed", &[("err", &e)])),
    };
    let rules = cur.g("rules").arr().to_vec();
    let warn = if cur.g("telegram_ready") == &Value::Bool(false) { format!("<div class=\"warnline\">{}</div>", t("live.watch.no_tg")) } else { String::new() };
    let waits = [60, 300, 900, 3600, 21600].map(|v| format!("<option value=\"{v}\"{}>{}</option>", if v == 300 { " selected" } else { "" }, t(&format!("live.watch.cd{v}")))).concat();
    let m = open_modal(
        &format!(
            r#"<h4>{title}</h4>
    <div class="dlg-body"><p class="mut">{body}</p></div>
    {warn}
    <div class="warnline" data-dup hidden></div>
    <div class="frm">
      <label for="lv-wn">{name}</label>
      <input class="in" id="lv-wn" maxlength="80" placeholder="{name_ph}">
      <label for="lv-wq">{l_query}</label>
      <div class="stack"><textarea class="in mono" id="lv-wq" rows="2" spellcheck="false" autocapitalize="off">{query}</textarea><div class="hint" data-qh></div></div>
      <label for="lv-wc">{wait}</label>
      <select class="in" id="lv-wc">{waits}</select>
    </div>
    <div class="dlg-err" hidden></div>
    <div class="dlg-foot"><button type="button" class="btn ghost" data-x>{cancel}</button><button type="button" class="btn pri" data-ok>{ok}</button></div>"#,
            title = t("live.watch.title"),
            body = t("live.watch.body"),
            name = t("live.watch.name"),
            name_ph = t("live.watch.name_ph"),
            l_query = t("live.watch.query"),
            query = esc(query),
            wait = t("live.watch.cooldown"),
            cancel = t("common.cancel"),
            ok = t("live.watch.submit"),
        ),
        "lv-dlg",
    );
    let d = m.dlg.clone();
    let (q_el, ok, err) = (d.must("#lv-wq"), d.must("[data-ok]"), d.must(".dlg-err"));
    let (hint, dup) = (d.must("[data-qh]"), d.must("[data-dup]"));
    let rules = Rc::new(rules);
    let (r, q, ok2) = (rules.clone(), q_el.clone(), ok.clone());
    let check = move || {
        let q = q.val();
        let q = q.trim();
        let bad = if q.is_empty() { Some(t("live.watch.empty")) } else { Query::new(q).err().map(|e| tf("live.watch.q_error", &[("err", &e)])) };
        hint.set_class_name(if bad.is_some() { "hint bad" } else { "hint" });
        let same = r.iter().find(|x| x.g("query").text().trim() == q);
        dup.hide(same.is_none());
        dup.txt(&same.map(|x| tf("live.watch.dup", &[("name", &if x.g("name").on() { x.g("name").text() } else { x.g("query").text() })])).unwrap_or_default());
        ok2.disable(bad.is_some() || same.is_some());
        hint.txt(&bad.unwrap_or_else(|| tn("live.watch.count", r.len())))
    };
    check();
    q_el.on("input", move |_| check());
    ok.clone().on("click", move |_| {
        let q = q_el.val().trim().to_string();
        let val = |s: &str| d.q(s).map(|e| e.val().trim().to_string()).unwrap_or_default();
        let name = Some(val("#lv-wn")).filter(|n| !n.is_empty()).unwrap_or_else(|| q.clone());
        let mut all = (*rules).clone();
        all.push(json!({ "name": name, "query": q, "cooldown_s": val("#lv-wc").parse().unwrap_or(300), "enabled": true }));
        ok.disable(true);
        err.hide(true);
        let (m, ok, err) = (m.clone(), ok.clone(), err.clone());
        spawn(async move {
            match post_ok("/api/alerts/watch", &json!({ "rules": all }), "live.watch.save_failed").await {
                Ok(_) => {
                    m.close();
                    toast(&tf("live.watch.done", &[("name", &name)]))
                }
                Err(e) => {
                    err.txt(&e.message);
                    err.hide(false);
                    ok.disable(false)
                }
            }
        })
    })
}
