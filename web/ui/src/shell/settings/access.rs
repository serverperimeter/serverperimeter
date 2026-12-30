//! Settings · access to the panel: list of allowed addresses. Also holds /api/security, which the connections use too.
use super::super::kit::*;
use super::*;

#[derive(Default)]
struct S {
    el: Option<HtmlElement>,
    sec: Value,
}
section_state!(S);

/// Answer of /api/security.
pub fn security() -> Value {
    st(|s| s.sec.clone())
}
pub async fn load_security() -> Res<()> {
    let d = api("/api/security").await?;
    set(|s| s.sec = d);
    Ok(())
}
pub async fn save_security(body: &Value) -> Res<()> {
    let r = post_ok("/api/security", body, "settings.saveFailed").await?;
    set(|s| merge(&mut s.sec, &r));
    Ok(())
}

pub struct Access;
impl Section for Access {
    fn id(&self) -> &'static str {
        "access"
    }
    fn title(&self) -> String {
        t("settings.sec.access")
    }
    fn mount(&self, el: &HtmlElement) {
        el.html(&cat!(
            "<div class=\"panel set-one\"><div class=\"ph\"><h3>",
            t("settings.access.title"),
            "</h3><span class=\"sp\"></span><span class=\"sub\" id=\"a-alsub\"></span></div><form class=\"pb\" id=\"a-allow\"><label class=\"lbl-block\" for=\"a-al\">",
            t("settings.access.label"),
            "</label><textarea class=\"in mono\" id=\"a-al\" rows=\"8\" spellcheck=\"false\" placeholder=\"203.0.113.7&#10;198.51.100.0/24\" aria-describedby=\"a-alhint\"></textarea><div class=\"hint\" id=\"a-alhint\" role=\"status\"></div><div class=\"btnrow\"><button type=\"submit\" class=\"btn pri\">",
            t("settings.access.save"),
            "</button><span class=\"sub\">",
            t("settings.access.hint"),
            "</span></div>",
            admin_note(),
            "</form></div>"
        ));
        set(|s| s.el = Some(el.clone()));
        part("#a-al").on("input", |_| {
            check();
        });
        let form = part("#a-allow");
        form.on("submit", |e| {
            e.prevent_default();
            spawn(save())
        });
        lock(&form);
    }
    fn refresh(&self) -> Job {
        Box::pin(async {
            load_security().await?;
            render();
            Ok(())
        })
    }
}

fn render() {
    let al = security();
    let al = al.g("allowlist").arr();
    let inp = part("#a-al");
    if active().as_ref() != Some(&inp) {
        inp.set_val(&al.iter().map(|x| x.text()).collect::<Vec<_>>().join("\n"));
    }
    part("#a-alsub").txt(&if al.is_empty() { t("settings.access.unrestricted") } else { tf("settings.access.count", &[("n", &al.len()), ("count", &fmt(al.len()))]) });
    check();
}
fn lines() -> Vec<String> {
    part("#a-al").val().split(['\n', ',']).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}
fn check() -> bool {
    let bad: Vec<String> = lines().into_iter().filter(|s| parse_cidr(s).is_none()).collect();
    let h = part("#a-alhint");
    h.txt(&when(!bad.is_empty(), || tf("settings.access.invalid", &[("list", &bad.join(", "))])));
    h.set_class_name(pick(bad.is_empty(), "hint", "hint bad"));
    bad.is_empty()
}
async fn save() {
    if !check() {
        return toast_err(&t("settings.access.invalidLines"));
    }
    let list: Vec<String> = lines().iter().filter_map(|s| parse_cidr(s)).map(|c| if c.single() { c.addr } else { c.str }).collect();
    let text = if list.is_empty() { t("settings.access.confirmEmpty") } else { tf("settings.access.confirmBody", &[("n", &list.len()), ("count", &fmt(list.len()))]) };
    if !confirm_box(&t("settings.access.confirmTitle"), &cat!("<p>", text, "</p>"), &t("settings.save"), false).await {
        return;
    }
    match save_security(&json!({ "allowlist": list })).await {
        Ok(()) => {
            let _ = part("#a-al").blur();
            render();
            toast(&t("settings.access.saved"))
        }
        Err(e) => toast_err(&e.message),
    }
}
