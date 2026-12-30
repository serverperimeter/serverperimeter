//! Settings · general: look and language, time zone, name of the product, plugins, link to the setup check.
//! Settings of the server are changed by administrators only; language and theme belong to everyone's own browser.
use super::super::frame::{set_theme, theme};
use super::super::{is_admin, kit::*};
use super::{sites, *};
use crate::i18n::{langs, set_lang};

#[derive(Default)]
struct S {
    el: Option<HtmlElement>,
}
section_state!(S);

pub struct General;
impl Section for General {
    fn id(&self) -> &'static str {
        "general"
    }
    fn title(&self) -> String {
        t("settings.sec.general")
    }
    fn mount(&self, el: &HtmlElement) {
        el.html(&cat!(
            "<div class=\"set-cols\"><div class=\"panel\"><div class=\"ph\"><h3>",
            te("product.look.title"),
            "</h3></div><form class=\"pb frm\" id=\"p-look\"></form></div><div class=\"panel\"><div class=\"ph\"><h3>",
            te("product.plugins.title"),
            "</h3></div><div class=\"pb\" id=\"p-plug\">",
            loading(),
            "</div></div><div class=\"panel\"><div class=\"ph\"><h3>",
            te("product.sites.title"),
            "</h3></div><div class=\"pb\" id=\"p-sites\">",
            loading(),
            "</div></div></div>"
        ));
        set(|s| s.el = Some(el.clone()));
        let look = part("#p-look");
        look.on("submit", |e| {
            e.prevent_default();
            if is_admin() {
                spawn(save_look())
            }
        });
        look.on("change", |e| {
            let Some(x) = e.target_el() else { return };
            match x.attr("name").as_deref() {
                Some("my_lang") => set_lang(&x.val()),
                Some("my_theme") => set_theme(&x.val()),
                _ => {}
            }
        });
        part("#p-plug").on("change", |e| {
            if let Some(x) = e.target_el().filter(|x| !x.data("plug").is_empty()) {
                spawn(change_plugin(x))
            }
        });
        sites::mount(&part("#p-sites"));
    }
    fn refresh(&self) -> Job {
        Box::pin(async {
            let ((ui, plugins), sites) = join(join(api("/api/ui"), api("/api/plugins")), sites::refresh()).await;
            let (ui, plugins) = (ui?, plugins?);
            sites?;
            render_look(&ui);
            render_plugins(plugins.g("plugins").arr());
            Ok(())
        })
    }
}

fn render_look(u: &Value) {
    let form = part("#p-look");
    if form.q(":focus").is_some() {
        return;
    }
    let adm = is_admin();
    let dis = pick(adm, "", " disabled");
    let themes: String = ["light", "dark"].iter().map(|v| option(v, &t(&format!("shell.theme.{v}")), *v == theme())).collect();
    let server_tz = u.g("server_tz").text();
    let server_langs: Vec<String> = u.g("langs").arr().iter().map(|x| x.text()).collect();
    form.html(&cat!(
        "<label for=\"p-lang\">",
        te("product.look.my_lang"),
        "</label><select class=\"in\" id=\"p-lang\" name=\"my_lang\">",
        lang_options(&langs(), &lang()),
        "</select><label for=\"p-theme\">",
        te("product.look.my_theme"),
        "</label><select class=\"in\" id=\"p-theme\" name=\"my_theme\">",
        themes,
        "</select><span></span><div class=\"hint\">",
        te("product.look.personal"),
        "</div><label for=\"p-tz\">",
        te("product.look.tz"),
        "</label><select class=\"in\" id=\"p-tz\" name=\"tz\"",
        dis,
        ">",
        zone_options(&u.g("tz").text(), &server_tz, &["UTC", "Europe/Istanbul", "Europe/London", "Europe/Berlin", "America/New_York"]),
        "</select><span></span><div class=\"hint\">",
        tfe("product.look.tz_hint", &[("tz", &server_tz)]),
        "</div><label for=\"p-slang\">",
        te("product.look.server_lang"),
        "</label><select class=\"in\" id=\"p-slang\" name=\"lang\"",
        dis,
        ">",
        lang_options(&server_langs, u.g("lang").s()),
        "</select><span></span><div class=\"hint\">",
        te("product.look.server_lang_hint"),
        "</div><label for=\"p-brand\">",
        te("product.look.brand"),
        "</label><input class=\"in\" id=\"p-brand\" name=\"brand\" maxlength=\"40\" value=\"",
        ev(u.g("brand")),
        "\"",
        dis,
        "><span></span><div class=\"btnrow\">",
        if adm {
            cat!("<button type=\"submit\" class=\"btn pri\">", te("common.save"), "</button>\n<a class=\"btn ghost\" href=\"/setup\">", te("product.setup_link"), "</a>")
        } else {
            cat!("<span class=\"sub\">", te("product.admin_only"), "</span>")
        },
        "</div>"
    ));
}
async fn save_look() {
    let form = part("#p-look");
    let b = json!({ "tz": field_val(&form, "tz"), "lang": field_val(&form, "lang"), "brand": field_val(&form, "brand") });
    match post("/api/ui", &b).await {
        Ok(_) => {
            toast(&t("product.look.saved"));
            // zone and name are read when the page loads
            reload_in(600)
        }
        Err(e) => toast_err(&e.message),
    }
}

/// Check box of a plugin; the setup wizard shows the same row.
pub fn plugin_row(p: &Value, on: bool, disabled: bool) -> String {
    let key = p.g("key").text();
    cat!(
        "<label class=\"plug\"><input type=\"checkbox\" data-plug=\"",
        esc(&key),
        "\"",
        pick(on, " checked", ""),
        pick(disabled, " disabled", ""),
        ">\n<span><b>",
        te(&format!("product.plugins.{key}.name")),
        "</b>",
        when(!p.g("found").on(), || cat!(" <span class=\"tag chal\">", te("product.plugins.not_found"), "</span>")),
        "<br><span class=\"mut small\">",
        te(&format!("product.plugins.{key}.desc")),
        "</span></span></label>"
    )
}
fn render_plugins(l: &[Value]) {
    let adm = is_admin();
    let rows: String = l.iter().map(|p| plugin_row(p, p.g("on").on(), !adm)).collect();
    part("#p-plug").html(&cat!(rows, "<div class=\"hint\">", te("product.plugins.help"), "</div>"));
}
async fn change_plugin(x: HtmlElement) {
    let key = x.data("plug");
    let mut b = serde_json::Map::new();
    b.insert(key.clone(), x.checked().into());
    match post("/api/plugins", &Value::Object(b)).await {
        Ok(r) => {
            let restart = r.g("plugins").arr().iter().any(|p| p.g("key").s() == key && p.g("restart").on());
            toast(&t(pick(restart, "product.plugins.saved_restart", "product.plugins.saved")));
            reload_in(900)
        }
        Err(e) => {
            toast_err(&e.message);
            x.set_checked(!x.checked())
        }
    }
}
