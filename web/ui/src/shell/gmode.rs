//! Global mode in the top bar: normal / permit everything / deny everything (GET and POST /api/mode).
use super::kit::*;
use crate::prelude::*;

thread_local! {
    static ST: RefCell<Value> = const { RefCell::new(Value::Null) };
}
fn st() -> Value {
    ST.with_borrow(|s| s.clone())
}
/// Addresses that always get through.
fn free_ips(st: &Value) -> String {
    let l: Vec<String> = st.g("self_ips").arr().iter().chain(st.g("allow").arr()).map(|x| x.text()).collect();
    esc(l.join(" · "))
}

fn paint() {
    let st = st();
    let mode = st.g("mode").s();
    if mode.is_empty() {
        return;
    }
    for b in find_all("#gmode button") {
        let on = b.data("gm") == mode;
        b.cls("on", on);
        b.cls("gm-permit", on && mode == "permit");
        b.cls("gm-deny", on && mode == "deny");
    }
    body().cls("gm-alert", mode != "normal");
    el("#gm-label").txt(&t(&format!("shell.gmode.{mode}")));
    let tone = match mode {
        "normal" => "ok",
        "permit" => "warn",
        _ => "bad",
    };
    el("#gm-lamp").set_class_name(&format!("lamp {tone}"));
    let old = find("#gm-banner");
    if mode == "normal" {
        if let Some(b) = old {
            b.remove()
        }
        return;
    }
    let b = old.unwrap_or_else(|| {
        let b = create("div", "");
        b.set_id("gm-banner");
        let _ = el("header.top").insert_adjacent_element("afterend", &b);
        b
    });
    b.set_class_name(&format!("gm-banner {mode}"));
    b.html(&if mode == "permit" { t("shell.gmode.banner_permit") } else { tf("shell.gmode.banner_deny", &[("ips", &cat!("<span class=\"mono\">", free_ips(&st), "</span>"))]) });
}

async fn set_mode(mode: String) {
    let old = st();
    if old.is_null() || old.g("mode").s() == mode {
        return;
    }
    let normal = mode == "normal";
    let body = tf(&format!("shell.gmode.confirm_{mode}"), &[("ips", &free_ips(&old))]);
    if !confirm_box(&t(&format!("shell.gmode.ask_{mode}")), &body, &t(pick(normal, "shell.gmode.back", "shell.gmode.turn_on")), !normal).await {
        return;
    }
    match post_ok("/api/mode", &json!({ "mode": mode }), "shell.gmode.failed").await {
        Ok(r) => {
            ST.with_borrow_mut(|s| *s = r);
            paint();
            el("#gm-pop").unset("open");
            toast_as(&t(&format!("shell.gmode.done_{mode}")), pick(normal, "ok", "err"));
        }
        Err(e) => toast_err(&e.message),
    }
}
async fn load() {
    if let Ok(r) = api("/api/mode").await {
        ST.with_borrow_mut(|s| *s = r);
        paint()
    }
}

pub fn init() {
    el("#gmode").on("click", |e| {
        if let Some(b) = e.hit("[data-gm]") {
            spawn(set_mode(b.data("gm")))
        }
    });
    spawn(load());
    Interval::default().set(30_000, || spawn(load()));
}
