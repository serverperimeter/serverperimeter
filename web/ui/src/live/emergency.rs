//! Emergency: the check page for every address of one site, for 15 minutes (a URL rule through /api/ban). Running ones stand
//! above the table with the time left and one button to stop them. Exempt, as in deploy/haproxy/frontend-rules.cfg.tpl:
//! the allow list, verified Google, allowed bots.
use super::state::dom;
use crate::prelude::*;

/// The server ties the value "/" to the site: ^site\.com/
fn whole_site(b: &Value) -> bool {
    let host = b.g("host").s();
    b.g("kind").s() == "url" && b.g("action").s() == "challenge" && !host.is_empty() && b.g("value").s() == format!("^{}/", host.replace('.', "\\."))
}
fn running() -> Vec<Value> {
    let now = now();
    bans().iter().flat_map(|b| b.arr()).filter(|b| whole_site(b) && !(b.g("expires").on() && b.g("expires").f() <= now)).cloned().collect()
}
pub fn paint() {
    let Some(bx) = dom().map(|d| d.id("l-emg")) else { return };
    let (l, w) = (running(), crate::shell::can_write());
    let key = l.iter().map(|b| b.g("id").text()).collect::<Vec<_>>().join(",");
    if bx.attr("data-key").as_deref() != Some(&key) {
        bx.set_data("key", &key);
        bx.hide(l.is_empty());
        let html: String = l
            .iter()
            .map(|b| {
                let id = b.g("id").i();
                let stop = if w { format!("<button type=\"button\" class=\"btn xs\" data-stop=\"{id}\">{}</button>", t("liverow.emg.stop")) } else { String::new() };
                format!("<div class=\"lv-emg\" data-id=\"{id}\"><b>{}</b> <span>{}</span> <span class=\"mut\" data-left></span><span class=\"sp\"></span>{stop}</div>", ev(b.g("host")), t("liverow.emg.on"))
            })
            .collect();
        bx.html(&html)
    }
    for (b, x) in l.iter().zip(bx.qa("[data-left]")) {
        x.txt(&if b.g("expires").on() { tf("liverow.emg.left", &[("v", &leftf(b.g("expires")))]) } else { t("liverow.emg.no_end") })
    }
}
pub async fn stop(id: i64) {
    let host = bans().and_then(|l| l.arr().iter().find(|b| b.g("id").i() == id).map(|b| b.g("host").text())).unwrap_or_default();
    match post_ok("/api/unban", &json!({ "id": id }), "core.unban.failed").await {
        Ok(_) => toast(&tf("liverow.emg.stopped", &[("host", &host)])),
        Err(e) => {
            toast_err(&e.message);
            // the button can be used again
            if let Some(b) = dom().and_then(|d| d.el.q(&format!("#l-emg [data-stop=\"{id}\"]"))) {
                b.disable(false)
            }
        }
    }
    let _ = load_bans().await;
    emit("unbanned", &json!({}))
}
pub fn dialog(hosts: Vec<String>, preset: &str) {
    let on: Vec<String> = running().iter().map(|b| b.g("host").text()).collect();
    let free: Vec<&String> = hosts.iter().filter(|h| !h.is_empty() && !on.contains(h)).collect();
    if free.is_empty() {
        return toast_err(&t(if on.is_empty() { "liverow.emg.no_site" } else { "liverow.emg.all_on" }));
    }
    let first = if free.iter().any(|h| *h == preset) { String::new() } else { format!("<option value=\"\">{}</option>", t("liverow.emg.pick")) };
    let opts: String = free.iter().map(|h| format!("<option{}>{}</option>", if *h == preset { " selected" } else { "" }, esc(h))).collect();
    let m = open_modal(
        &format!(
            r#"<h4>{title}</h4>
    <div class="frm"><label for="lv-emh">{site}</label>
      <select class="in" id="lv-emh" autofocus>{first}{opts}</select></div>
    <div class="dlg-body">
      <p>{what}</p>
      <p>{exempt}</p>
      <div class="warnline">{risk}</div>
      <p class="mut">{end}</p>
    </div>
    <div class="dlg-foot"><button type="button" class="btn ghost" data-x>{cancel}</button><button type="button" class="btn warn" data-ok disabled>{start}</button></div>"#,
            title = t("liverow.emg.title"),
            site = t("liverow.emg.site"),
            what = t("liverow.emg.what"),
            exempt = t("liverow.emg.exempt"),
            risk = t("liverow.emg.risk"),
            end = t("liverow.emg.end"),
            cancel = t("common.cancel"),
            start = t("liverow.emg.start"),
        ),
        "lv-dlg",
    );
    let (sel, ok) = (m.dlg.must("#lv-emh"), m.dlg.must("[data-ok]"));
    let (s, o) = (sel.clone(), ok.clone());
    let paint: Rc<dyn Fn()> = Rc::new(move || o.disable(s.val().is_empty()));
    paint();
    let p = paint.clone();
    sel.on("change", move |_| p());
    ok.clone().on("click", move |_| {
        let (host, m, paint) = (sel.val(), m.clone(), paint.clone());
        ok.disable(true);
        spawn(async move {
            let r = post_ban(&json!({ "kind": "url", "host": host, "value": "/", "action": "challenge", "duration": "15m", "note": t("liverow.emg.note") }), &host).await;
            if r.is_none() {
                return paint();
            }
            m.close();
            let _ = load_bans().await;
        })
    })
}
