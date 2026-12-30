//! Settings · alerts: Telegram, thresholds, test message.
use super::super::{can_write, is_admin, kit::*};
use super::*;

#[derive(Default)]
struct S {
    el: Option<HtmlElement>,
    d: Value,
}
section_state!(S);

pub struct Alerts;
impl Section for Alerts {
    fn id(&self) -> &'static str {
        "alerts"
    }
    fn title(&self) -> String {
        t("settings.sec.alerts")
    }
    fn mount(&self, el: &HtmlElement) {
        let k = |k: &str| t(&format!("settings.alerts.{k}"));
        let num = |id: &str, name: &str, label: &str| {
            cat!("<label for=\"", id, "\">", k(label), "</label><input class=\"in num\" id=\"", id, "\" name=\"", name, "\" type=\"number\" min=\"0\" step=\"any\">")
        };
        el.html(&cat!(
            "<div class=\"panel set-one\"><div class=\"ph\"><h3>",
            k("title"),
            "</h3><span class=\"sp\"></span><span class=\"sub\" id=\"a-tgsub\"></span></div><form class=\"pb frm\" id=\"a-alerts\" autocomplete=\"off\"><span></span><label class=\"chk\"><input type=\"checkbox\" name=\"enabled\"> ",
            k("enabled"),
            "</label><label for=\"a-tok\">",
            k("token"),
            "</label><div class=\"stack\"><input class=\"in mono\" id=\"a-tok\" name=\"telegram_token\" type=\"password\" autocomplete=\"new-password\" placeholder=\"",
            k("tokenPlaceholder"),
            "\">\n<label class=\"chk small\"><input type=\"checkbox\" name=\"telegram_token_clear\"> ",
            k("tokenClear"),
            "</label></div><label for=\"a-chat\">",
            k("chatId"),
            "</label><input class=\"in mono\" id=\"a-chat\" name=\"chat_id\"><label for=\"a-users\">",
            k("users"),
            "</label><input class=\"in mono\" id=\"a-users\" name=\"allowed_user_ids\" placeholder=\"123456, 789012\">",
            num("a-rps", "th_rps", "rps"),
            num("a-e5", "th_err5_pct", "err5"),
            num("a-ip", "th_single_ip_rpm", "singleIp"),
            num("a-af", "th_anomaly_factor", "anomaly"),
            "<span></span><div class=\"btnrow\"><button type=\"submit\" class=\"btn pri\">",
            t("settings.save"),
            "</button><button type=\"button\" class=\"btn\" id=\"a-test\">",
            k("test"),
            "</button></div>",
            when(!is_admin(), || "<span></span>".to_string() + &admin_note()),
            "</form></div>"
        ));
        set(|s| s.el = Some(el.clone()));
        let form = part("#a-alerts");
        form.on("submit", |e| {
            e.prevent_default();
            spawn(save())
        });
        lock(&form);
        let test = part("#a-test");
        test.on("click", |_| spawn(send_test()));
        // operators may send the test message too
        test.disable(!can_write());
    }
    fn refresh(&self) -> Job {
        Box::pin(async {
            let d = api("/api/alerts/settings").await?;
            set(|s| s.d = d);
            render();
            Ok(())
        })
    }
}

const LIMITS: [&str; 4] = ["rps", "err5_pct", "single_ip_rpm", "anomaly_factor"];

fn render() {
    let d = st(|s| s.d.clone());
    let form = part("#a-alerts");
    let f = |n: &str| form.must(&format!("[name=\"{n}\"]"));
    let token = d.g("telegram_token_set").on();
    f("enabled").set_checked(d.g("enabled").on());
    let tok = f("telegram_token");
    tok.set_val("");
    tok.set("placeholder", &t(pick(token, "settings.alerts.tokenSavedPlaceholder", "settings.notSet")));
    let clear = f("telegram_token_clear");
    clear.set_checked(false);
    clear.disable(!is_admin() || !token);
    f("chat_id").set_val(&d.g("chat_id").text());
    f("allowed_user_ids").set_val(&list_text(d.g("allowed_user_ids"), ", "));
    for k in LIMITS {
        f(&format!("th_{k}")).set_val(&d.g("thresholds").g(k).text());
    }
    part("#a-tgsub").html(&if token { cat!("<span class=\"tag ok\">", t("settings.alerts.tokenSaved"), "</span>") } else { cat!("<span class=\"tag\">", t("settings.alerts.tokenMissing"), "</span>") });
}

async fn save() {
    let form = part("#a-alerts");
    let mut ids = vec![];
    for x in field_val(&form, "allowed_user_ids").split([',', ' ', '\t', '\n']).filter(|x| !x.is_empty()) {
        let Ok(n) = x.parse::<i64>() else { return toast_err(&t("settings.alerts.usersInvalid")) };
        ids.push(n);
    }
    let mut th = serde_json::Map::new();
    for k in LIMITS {
        th.insert(k.into(), number(&field_val(&form, &format!("th_{k}"))));
    }
    let mut b = json!({ "enabled": field_on(&form, "enabled"), "chat_id": field_val(&form, "chat_id").trim(), "allowed_user_ids": ids, "thresholds": th });
    let token = field_val(&form, "telegram_token");
    let (token, clear) = (token.trim(), field_on(&form, "telegram_token_clear"));
    if !token.is_empty() {
        b["telegram_token"] = token.into();
    }
    if clear {
        b["telegram_token_clear"] = true.into();
    }
    match post_ok("/api/alerts/settings", &b, "settings.saveFailed").await {
        Ok(r) => {
            set(|s| {
                if r.has("thresholds") {
                    s.d = r
                } else {
                    let had = s.d.g("telegram_token_set").on();
                    merge(&mut s.d, &b);
                    s.d["telegram_token_set"] = (b.has("telegram_token") || (!clear && had)).into();
                }
            });
            render();
            toast(&t("settings.alerts.saved"))
        }
        Err(e) => toast_err(&e.message),
    }
}
async fn send_test() {
    let b = part("#a-test");
    b.disable(true);
    match post_ok("/api/alerts/test", &json!({}), "settings.alerts.sendFailed").await {
        Ok(_) => toast(&t("settings.alerts.testSent")),
        Err(e) => toast_err(&tf("settings.alerts.testFailed", &[("err", &e.message)])),
    }
    b.disable(false);
}
