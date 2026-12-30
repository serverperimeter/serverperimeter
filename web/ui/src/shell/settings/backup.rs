//! Settings · backup: download the configuration, automatic copies, restore from a file (restore.rs). Administrators only.
use super::super::kit::*;
use super::{restore, *};
use wasm_bindgen_futures::JsFuture;

#[derive(Default)]
struct S {
    el: Option<HtmlElement>,
    info: Value,
}
section_state!(S);

/// Answer of /api/backup/info.
pub fn info() -> Value {
    st(|s| s.info.clone())
}
pub fn section_name(id: &Value) -> String {
    t(&format!("backup.sec.{}", id.s()))
}

/// POST for answers that are a file and bodies in several parts; the text of an error comes from the server.
pub async fn post_raw(url: &str, body: &JsValue, json: bool) -> Res<web_sys::Response> {
    let fail = |message: String, status: u16| ApiError { message, status, data: Value::Null };
    let init = web_sys::RequestInit::new();
    init.set_method("POST");
    init.set_credentials(web_sys::RequestCredentials::SameOrigin);
    init.set_body(body);
    if let Ok(h) = web_sys::Headers::new() {
        let _ = h.set("X-SP-Lang", &lang());
        if json {
            let _ = h.set("Content-Type", "application/json");
        }
        init.set_headers(&h);
    }
    let r: web_sys::Response = JsFuture::from(window().fetch_with_str_and_init(url, &init)).await.map_err(|_| fail(t("core.api.unreachable"), 0))?.unchecked_into();
    let status = r.status();
    if status == 401 {
        to_login();
        return Err(fail(t("core.api.session_ended"), status));
    }
    if !r.ok() {
        let err = response_json(&r).await.g("err").text();
        return Err(fail(if err.is_empty() { format!("HTTP {status}") } else { err }, status));
    }
    Ok(r)
}
pub async fn response_json(r: &web_sys::Response) -> Value {
    let Ok(p) = r.text() else { return Value::Null };
    JsFuture::from(p).await.ok().and_then(|s| s.as_string()).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub struct Backup;
impl Section for Backup {
    fn id(&self) -> &'static str {
        "backup"
    }
    fn title(&self) -> String {
        t("backup.title")
    }
    fn admin_only(&self) -> bool {
        true
    }
    fn mount(&self, el: &HtmlElement) {
        let check = |name: &str, on: bool, id: &str| {
            cat!(
                "<label class=\"chk bk-chk\"><input type=\"checkbox\" name=\"",
                name,
                "\"",
                pick(on, " checked", ""),
                " aria-describedby=\"",
                id,
                "\"> ",
                te(&format!("backup.dl.{name}")),
                "</label><p class=\"hint bk-ind\" id=\"",
                id,
                "\">",
                te(&format!("backup.dl.{name}_hint")),
                "</p>"
            )
        };
        el.html(&cat!(
            "<div class=\"cols2 settings\"><div class=\"panel\"><div class=\"ph\"><h3>",
            te("backup.dl.title"),
            "</h3></div><div class=\"pb\"><p class=\"bk-p\">",
            te("backup.dl.intro"),
            "</p><ul class=\"bk-list\" id=\"bk-what\"><li class=\"mut\">",
            te("common.loading"),
            "</li></ul><p class=\"hint\">",
            te("backup.dl.not_included"),
            "</p><p class=\"hint warn\" id=\"bk-unlisted\" hidden></p><form id=\"bk-dl\">",
            check("users", true, "bk-uh"),
            check("secrets", false, "bk-sh"),
            "<div class=\"warnline\" id=\"bk-warn\" role=\"status\" hidden>",
            te("backup.dl.secrets_warn"),
            "</div><button type=\"submit\" class=\"btn pri\">",
            te("backup.dl.button"),
            "</button></form></div></div><div class=\"panel\"><div class=\"ph\"><h3>",
            te("backup.auto.title"),
            "</h3></div><div class=\"pb\"><label class=\"chk bk-chk\"><input type=\"checkbox\" id=\"bk-auto\"> ",
            te("backup.auto.on"),
            "</label><p class=\"hint\" id=\"bk-autoh\"></p></div><div id=\"bk-files\">",
            loading(),
            "</div></div><div class=\"panel bk-wide\"><div class=\"ph\"><h3>",
            te("backup.rs.title"),
            "</h3></div><div class=\"pb\" id=\"bk-rs\"></div></div></div>"
        ));
        set(|s| s.el = Some(el.clone()));
        let dl = part("#bk-dl");
        let d = dl.clone();
        dl.on("change", move |_| part("#bk-warn").hide(!field_on(&d, "secrets")));
        dl.on("submit", |e| {
            e.prevent_default();
            spawn(download())
        });
        part("#bk-auto").on("change", |_| spawn(toggle_auto()));
        restore::mount(part("#bk-rs"));
    }
    fn refresh(&self) -> Job {
        Box::pin(refresh())
    }
}
pub async fn refresh() -> Res<()> {
    let (info, list) = join(api("/api/backup/info"), api("/api/backup/list")).await;
    let (info, list) = (info?, list?);
    render_info(&info);
    render_files(list.g("files").arr());
    set(|s| s.info = info);
    Ok(())
}

fn render_info(i: &Value) {
    let line = |s: &Value| {
        cat!(
            "<li><span>",
            esc(section_name(s.g("id"))),
            when(s.g("needs").on(), || cat!(" <span class=\"tag\">", te("backup.dl.optional"), "</span>")),
            "</span><b>",
            fmt(s.g("n")),
            "</b></li>"
        )
    };
    let lines: String = i.g("sections").arr().iter().map(line).collect();
    part("#bk-what").html(&cat!(lines, "<li class=\"mut\"><span>", te("backup.dl.size"), "</span><span>", esc(bytesf(i.g("size"))), "</span></li>"));
    let un = part("#bk-unlisted");
    un.hide(i.g("unlisted").arr().is_empty());
    un.txt(&tf("backup.dl.unlisted", &[("list", &list_text(i.g("unlisted"), ", "))]));
    part("#bk-auto").set_checked(i.g("auto").g("on").on());
    part("#bk-autoh").txt(&tf("backup.auto.hint", &[("keep", &i.g("auto").g("keep").text()), ("keep_restore", &i.g("keep_restore").text()), ("dir", &i.g("dir").text())]));
}
fn render_files(files: &[Value]) {
    let row = |f: &Value| {
        let name = f.g("name").text();
        cat!(
            "<tr><td title=\"",
            esc(&name),
            "\">",
            esc(dtfull(f.g("created"))),
            "</td><td>",
            te(&format!("backup.auto.kind_{}", f.g("kind").s())),
            "</td><td class=\"num\">",
            esc(bytesf(f.g("size"))),
            "</td><td class=\"r\"><a class=\"btn xs\" href=\"/api/backup/file/",
            encode(&name),
            "\" download aria-label=\"",
            tfe("backup.auto.download_one", &[("name", &name)]),
            "\">",
            te("backup.auto.download"),
            "</a></td></tr>"
        )
    };
    part("#bk-files").html(&if files.is_empty() {
        empty(&t("backup.auto.none"))
    } else {
        cat!(
            "<table class=\"tbl compact\"><thead><tr><th>",
            te("backup.auto.when"),
            "</th><th>",
            te("backup.auto.kind"),
            "</th><th class=\"num\">",
            te("backup.auto.size"),
            "</th><th><span class=\"bk-vh\">",
            te("backup.auto.download"),
            "</span></th></tr></thead><tbody>",
            files.iter().map(row).collect::<String>(),
            "</tbody></table>"
        )
    });
}

async fn download() {
    let form = part("#bk-dl");
    let b = form.must("button");
    b.disable(true);
    let r = save_file(&json!({ "users": field_on(&form, "users"), "secrets": field_on(&form, "secrets") })).await;
    match r {
        Ok(()) => toast(&t("backup.dl.done")),
        Err(e) => toast_err(&e.message),
    }
    b.disable(false);
}
async fn save_file(what: &Value) -> Res<()> {
    let js = |_| ApiError { message: t("core.api.unreachable"), status: 0, data: Value::Null };
    let r = post_raw("/api/backup/export", &what.to_string().into(), true).await?;
    let head = r.headers().get("content-disposition").ok().flatten().unwrap_or_default();
    let name = head.split_once("filename=\"").and_then(|x| x.1.split('"').next()).filter(|n| !n.is_empty()).unwrap_or("serverperimeter-backup.json.gz").to_string();
    let blob: web_sys::Blob = JsFuture::from(r.blob().map_err(js)?).await.map_err(js)?.unchecked_into();
    let url = web_sys::Url::create_object_url_with_blob(&blob).map_err(js)?;
    let a = create("a", "");
    a.set("href", &url);
    a.set("download", &name);
    body().add(&a);
    a.click();
    a.remove();
    after(10_000, move || {
        let _ = web_sys::Url::revoke_object_url(&url);
    });
    Ok(())
}
async fn toggle_auto() {
    let c = part("#bk-auto");
    match post("/api/backup/settings", &json!({ "auto": c.checked() })).await {
        Ok(r) => {
            let on = r.g("auto").g("on").on();
            set(|s| merge(&mut s.info, &r));
            toast(&t(pick(on, "backup.auto.turned_on", "backup.auto.turned_off")))
        }
        Err(e) => {
            c.set_checked(!c.checked());
            toast_err(&e.message)
        }
    }
}
