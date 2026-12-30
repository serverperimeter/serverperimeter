//! Saved filters, and the way from a query to the history search.
use super::filter::{ACTS, BAN, BOTS, CHAL, STS};
use super::state::{dom, st};
use super::{controls, table};
use crate::prelude::*;

fn list() -> Vec<Value> {
    pref("l-saved").arr().iter().filter(|x| x.g("name").is_string()).cloned().collect()
}
pub fn paint() {
    let Some(d) = dom() else { return };
    let mut o = String::new();
    for (i, x) in list().iter().enumerate() {
        let (q, name) = (x.g("q").text(), ev(x.g("name")));
        o += &format!(
            "<span class=\"chip lv-sv\"><button type=\"button\" class=\"lv-sva\" data-sv=\"{i}\" title=\"{}\">{name}</button><button type=\"button\" data-svdel=\"{i}\" aria-label=\"{}\" title=\"{}\">×</button></span>",
            esc(if q.is_empty() { t("live.saved.no_query") } else { q }),
            tf("live.saved.delete", &[("name", &name)]),
            t("common.delete")
        );
    }
    d.id("l-saved").html(&if o.is_empty() { format!("<span class=\"mut small\">{}</span>", t("live.saved.none")) } else { o })
}
pub fn click(e: &Event) {
    let at = |k: &str| e.hit(&format!("[data-{k}]")).and_then(|b| b.data(k).parse::<usize>().ok());
    if let Some(i) = at("svdel") {
        let mut l = list();
        if i < l.len() {
            let x = l.remove(i);
            set_pref("l-saved", l);
            paint();
            toast(&tf("live.saved.deleted", &[("name", &x.g("name").s())]))
        }
    } else if let Some(x) = at("sv").and_then(|i| list().into_iter().nth(i)) {
        apply(&x)
    }
}
fn apply(x: &Value) {
    controls::set_query(x.g("q").s(), false);
    let known = |l: &[(&str, &str)], v: &Value| l.iter().find(|x| x.0 == v.s()).map(|x| x.0.to_string()).unwrap_or_default();
    st(|s| {
        s.f.st = known(&STS, x.g("st"));
        s.f.act = known(&ACTS, x.g("act"));
        s.f.hosts = x.g("hosts").arr().iter().map(|h| h.text()).collect();
        for (i, k) in [(BAN, "hb"), (CHAL, "hc"), (BOTS, "hv")] {
            s.f.hide[i] = x.g(k).on()
        }
    });
    controls::paint();
    table::rebuild();
    controls::sync_hash()
}
pub fn dialog() {
    let text = st(|s| s.f.text.clone());
    let m = open_modal(
        &format!(
            r#"<h4>{title}</h4>
    <div class="dlg-body"><p class="mut">{body}</p><code class="lv-wrapc">{q}</code></div>
    <div class="frm"><label for="lv-svn">{l_name}</label><input class="in" id="lv-svn" maxlength="40" autofocus value="{name}"></div>
    <div class="dlg-foot"><button type="button" class="btn ghost" data-x>{cancel}</button><button type="button" class="btn pri" data-ok>{save}</button></div>"#,
            title = t("live.chips.save"),
            body = t("live.saved.body"),
            q = esc(if text.is_empty() { t("live.saved.no_query_dlg") } else { text.clone() }),
            l_name = t("live.saved.name"),
            name = esc(text.chars().take(40).collect::<String>()),
            cancel = t("common.cancel"),
            save = t("common.save"),
        ),
        "",
    );
    let (name, ok) = (m.dlg.must("#lv-svn"), m.dlg.must("[data-ok]"));
    let n = name.clone();
    let save: Rc<dyn Fn()> = Rc::new(move || {
        let v = n.val().trim().to_string();
        if v.is_empty() {
            return n.focus_();
        }
        let mut l = list();
        l.retain(|x| x.g("name").s() != v);
        l.push(st(|s| {
            let f = &s.f;
            json!({ "name": v, "q": f.text, "st": f.st, "act": f.act, "hosts": f.hosts, "hb": f.hide[BAN], "hc": f.hide[CHAL], "hv": f.hide[BOTS] })
        }));
        l.drain(..l.len().saturating_sub(30));
        set_pref("l-saved", l);
        paint();
        m.close();
        toast(&tf("live.saved.done", &[("name", &v)]))
    });
    let s = save.clone();
    ok.on("click", move |_| s());
    name.on("keydown", move |e| {
        if e.key() == "Enter" {
            e.prevent_default();
            save()
        }
    })
}

/// The history search with the filters that it knows; the others are named.
pub fn to_history() {
    let (mut p, mut skipped) = (serde_json::Map::new(), vec![]);
    st(|s| {
        let f = &s.f;
        for x in &f.q.terms {
            let part = match x.field {
                _ if x.neg || x.value.contains('*') => None,
                Some("ip") => Some(("ip", x.value.clone())),
                Some("cc") => Some(("cc", x.value.to_uppercase())),
                Some("asn") => Some(("asn", x.value.to_uppercase())),
                Some("host") => Some(("host", x.value.clone())),
                Some("path") => Some(("path", x.orig.clone())),
                Some("st") if x.op == ":" && status(&x.value) => Some(("status", x.value.clone())),
                Some("act") if x.value != "blocked" => Some(("act", x.value.clone())),
                None => Some(("q", x.orig.clone())),
                _ => None,
            };
            match part.filter(|(k, _)| !p.contains_key(*k)) {
                Some((k, v)) => drop(p.insert(k.into(), v.into())),
                None => skipped.push(x.raw.clone()),
            }
        }
        if !f.st.is_empty() {
            if p.contains_key("status") {
                skipped.push(t("live.msg.skip_status"))
            } else {
                p.insert("status".into(), if f.st == "403" { "403".into() } else { format!("{}xx", f.st) }.into());
            }
        }
        if !f.act.is_empty() {
            if f.act == "deny" || p.contains_key("act") {
                skipped.push(t("live.msg.skip_action"))
            } else {
                p.insert("act".into(), f.act.as_str().into());
            }
        }
        match f.hosts.as_slice() {
            [] => {}
            [h] if !p.contains_key("host") => drop(p.insert("host".into(), h.as_str().into())),
            l => skipped.push(tf("live.msg.skip_hosts", &[("n", &l.len())])),
        }
    });
    go("gecmis", Value::Object(p));
    if !skipped.is_empty() {
        toast_err(&tf("live.msg.skipped", &[("v", &skipped.join(" · "))]))
    }
}
/// 404, or 1xx to 5xx
fn status(v: &str) -> bool {
    v.bytes().all(|b| b.is_ascii_digit()) || (v.ends_with("xx") && matches!(v.as_bytes().first(), Some(b'1'..=b'5')))
}
