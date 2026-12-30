//! Recordings are only periods with a name (/api/live/marks). The requests are not kept again but read from the server's log
//! files; once a file is gone, its recording cannot be played.
use super::play;
use crate::prelude::*;
use crate::ws::server_now;

thread_local! {
    static M: RefCell<Option<Vec<Value>>> = const { RefCell::new(None) };
    /// Second the log files begin with.
    static KEEPS: Cell<i64> = const { Cell::new(0) };
}
pub async fn load() -> Res<()> {
    let d = api("/api/live/marks").await?;
    KEEPS.set(d.g("keeps_from").i());
    M.with_borrow_mut(|m| *m = Some(d.g("marks").arr().to_vec()));
    Ok(())
}
pub fn running() -> Option<Value> {
    M.with_borrow(|m| m.iter().flatten().find(|m| m.g("to").is_null()).cloned())
}
pub fn name(m: &Value) -> String {
    if m.g("name").on() { m.g("name").text() } else { t("liverow.mark.unnamed") }
}
async fn send(body: Value, done: String) -> bool {
    let r = match post_ok("/api/live/marks", &body, "").await {
        Ok(_) => {
            toast(&done);
            load().await
        }
        Err(e) => Err(e),
    };
    if let Err(e) = &r {
        toast_err(&tf("liverow.mark.failed", &[("err", e)]))
    }
    r.is_ok()
}
pub async fn stop(m: &Value) -> bool {
    send(json!({ "op": "stop", "id": m.g("id") }), tf("liverow.mark.stopped", &[("name", &m.g("name").text())])).await
}

/// The part of a recording that can still be played; `cut`: its beginning is gone.
#[derive(Debug, PartialEq)]
pub struct Part {
    pub from: i64,
    pub to: i64,
    pub cut: bool,
}
fn playable(m: &Value, keeps: i64, now: f64) -> Option<Part> {
    let to = if m.g("to").is_null() { now.floor() as i64 } else { m.g("to").i() };
    let from = m.g("from").i();
    (to > keeps).then(|| Part { from: from.max(keeps), to, cut: from < keeps })
}

fn list() -> String {
    let Some(mut l) = M.with_borrow(|m| m.clone()) else { return format!("<div class=\"mut small\">{}</div>", t("common.loading")) };
    if l.is_empty() {
        return format!("<div class=\"mut small\">{}</div>", t("liverow.mark.none"));
    }
    l.sort_by(|a, b| b.g("from").f().total_cmp(&a.g("from").f()));
    let w = crate::shell::can_write();
    let mut o = String::from("<ul class=\"lv-marks\">");
    for m in &l {
        let (from, to, id) = (m.g("from"), m.g("to"), ev(m.g("id")));
        let p = playable(m, KEEPS.get(), server_now());
        let mut when = format!("{} – ", dtm(from));
        when += &if to.is_null() { t("liverow.mark.now") } else { format!("{} ({})", hms(to), spanf(to.f() - from.f())) };
        if m.g("by").on() {
            when += &format!(" · {}", m.g("by").text());
        }
        let gone = match &p {
            None => t("liverow.mark.gone"),
            Some(p) if p.cut => t("liverow.mark.cut"),
            _ => String::new(),
        };
        let gone = if gone.is_empty() { gone } else { format!("<div class=\"small c-chal\">{}</div>", esc(gone)) };
        let end = match (w, to.is_null()) {
            (false, _) => String::new(),
            (_, true) => format!("<button type=\"button\" class=\"btn xs warn\" data-stop=\"{id}\">{}</button>", t("liverow.mark.stop")),
            _ => format!("<button type=\"button\" class=\"btn xs ghost danger\" data-del=\"{id}\">{}</button>", t("common.delete")),
        };
        o += &format!(
            "<li><div><b>{}</b><div class=\"mut small\">{}</div>{gone}</div>
      <button type=\"button\" class=\"btn xs\" data-play=\"{id}\"{}>{}</button>
      {end}</li>",
            esc(name(m)),
            esc(when),
            if p.is_some() { "" } else { " disabled" },
            t("liverow.mark.play")
        );
    }
    o + "</ul>"
}
pub fn html() -> String {
    let form = if crate::shell::can_write() {
        format!(
            "<form class=\"lv-markf\"><label class=\"lv-vh\" for=\"lv-mkn\">{0}</label><input class=\"in sm\" id=\"lv-mkn\" maxlength=\"60\" placeholder=\"{1}\"><button type=\"submit\" class=\"btn xs pri\">{2}</button></form>",
            t("liverow.mark.name"),
            te("liverow.mark.name"),
            t("liverow.mark.start")
        )
    } else {
        String::new()
    };
    format!("{form}\n  <div data-list>{}</div>\n  <p class=\"mut small lv-marknote\">{}</p>", list(), t("liverow.mark.note"))
}
/// `el`: the box that holds `html`.
pub fn wire(el: &HtmlElement) {
    fn paint(el: &HtmlElement) {
        if let Some(l) = el.q("[data-list]").filter(|_| el.is_connected()) {
            l.html(&list())
        }
        play::paint_rec()
    }
    let e = el.clone();
    spawn(async move {
        match load().await {
            Ok(()) => paint(&e),
            Err(x) => {
                if let Some(l) = e.q("[data-list]") {
                    l.html(&format!("<div class=\"warnline\">{}</div>", esc(tf("liverow.mark.failed", &[("err", &x)]))))
                }
            }
        }
    });
    let e = el.clone();
    el.on("submit", move |x| {
        x.prevent_default();
        let (e, Some(i)) = (e.clone(), e.q("#lv-mkn")) else { return };
        spawn(async move {
            let name = i.val().trim().to_string();
            let body = if name.is_empty() { json!({ "op": "start" }) } else { json!({ "op": "start", "name": name }) };
            if send(body, t("liverow.mark.started")).await {
                i.set_val("");
                paint(&e)
            }
        })
    });
    let e = el.clone();
    el.on("click", move |x| {
        let Some(b) = x.hit("[data-play], [data-stop], [data-del]") else { return };
        let (go, stop_it) = (b.has_data("play"), b.has_data("stop"));
        let id = b.data(if go { "play" } else if stop_it { "stop" } else { "del" });
        let Some(m) = M.with_borrow(|m| m.iter().flatten().find(|m| m.g("id").text() == id).cloned()) else { return };
        if go {
            if let Some(p) = playable(&m, KEEPS.get(), server_now()) {
                play::play_mark(p, name(&m))
            }
            return;
        }
        let e = e.clone();
        spawn(async move {
            let done = if stop_it {
                stop(&m).await
            } else {
                confirm_box(&t("liverow.mark.del_ask"), &format!("<b>{}</b><p class=\"mut\">{}</p>", esc(name(&m)), t("liverow.mark.del_body")), &t("common.delete"), true).await
                    && send(json!({ "op": "delete", "id": m.g("id") }), t("liverow.mark.deleted")).await
            };
            if done {
                paint(&e)
            }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn what_can_be_played() {
        let m = json!({"from": 100, "to": 200});
        assert_eq!(playable(&m, 50, 999.0), Some(Part { from: 100, to: 200, cut: false }));
        assert_eq!(playable(&m, 150, 999.0), Some(Part { from: 150, to: 200, cut: true }));
        assert_eq!(playable(&m, 200, 999.0), None);
        assert_eq!(playable(&json!({"from": 100, "to": null}), 0, 300.9).map(|p| p.to), Some(300));
    }
}
