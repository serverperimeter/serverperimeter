//! Settings · users: accounts, API keys and the sessions of everybody. Administrators only.
use super::super::kit::*;
use super::account::{pw_length, role_name, session_table, sign_out, PW_MIN};
use super::*;

#[derive(Default)]
struct S {
    el: Option<HtmlElement>,
    users: Value,
    keys: Value,
}
section_state!(S);

const NAME_ATTRS: &str = "autocomplete=\"off\" autocapitalize=\"off\" spellcheck=\"false\" autofocus>";

fn sites_text(h: &Value) -> String {
    if h.arr().is_empty() { t("account.all_sites") } else { list_text(h, ", ") }
}
fn parse_sites(v: &str) -> Vec<&str> {
    v.split(|c: char| c.is_whitespace() || c == ',' || c == ';').filter(|s| !s.is_empty()).collect()
}
fn role_options(sel: &str) -> String {
    ["viewer", "operator", "admin"].iter().map(|r| option(r, &role_name(&json!(r)), *r == sel)).collect()
}
fn sites_field(id: &str, hosts: &Value) -> String {
    cat!(
        "<label for=\"",
        id,
        "\">",
        te("account.sites"),
        "</label><div class=\"stack\"><textarea class=\"in mono\" id=\"",
        id,
        "\" name=\"hosts\" rows=\"3\" spellcheck=\"false\" autocapitalize=\"off\" placeholder=\"example.com&#10;shop.example.com\" aria-describedby=\"",
        id,
        "-h\">",
        esc(list_text(hosts, "\n")),
        "</textarea>\n<div class=\"hint\" id=\"",
        id,
        "-h\">",
        te("account.sites_hint"),
        "</div></div>"
    )
}

pub struct Users;
impl Section for Users {
    fn id(&self) -> &'static str {
        "users"
    }
    fn title(&self) -> String {
        t("account.users.title")
    }
    fn admin_only(&self) -> bool {
        true
    }
    fn mount(&self, el: &HtmlElement) {
        let panel = |title: &str, button: String, id: &str, help: &str| {
            cat!(
                "<div class=\"panel\"><div class=\"ph wrap\"><h3>",
                te(title),
                "</h3>",
                button,
                "</div><div id=\"",
                id,
                "\">",
                loading(),
                "</div><div class=\"pb hint\">",
                te(help),
                "</div></div>"
            )
        };
        let button = |id: &str, label: &str| cat!("<span class=\"sp\"></span><button type=\"button\" class=\"btn sm\" id=\"", id, "\">", te(label), "</button>");
        el.html(&cat!(
            panel("account.users.title", button("us-add", "account.users.add"), "us-list", "account.users.roles_help"),
            panel("account.keys.title", button("us-kadd", "account.keys.add"), "us-keys", "account.keys.help"),
            panel("account.sess.all_title", String::new(), "us-sess", "account.sess.all_help")
        ));
        set(|s| s.el = Some(el.clone()));
        part("#us-add").on("click", |_| user_dialog(None));
        part("#us-kadd").on("click", |_| key_dialog());
        part("#us-list").on("click", |e| {
            if let Some(b) = e.hit("[data-uedit]") {
                let u = st(|s| by_id(s.users.arr(), &b.data("uedit")).cloned());
                if u.is_some() {
                    user_dialog(u)
                }
            }
        });
        part("#us-keys").on("click", |e| {
            if let Some(b) = e.hit("[data-krev]") {
                spawn(revoke_key(b.data("krev")))
            }
        });
        part("#us-sess").on("click", |e| sign_out(&e, true, render_sessions));
    }
    fn refresh(&self) -> Job {
        Box::pin(async {
            let users = async {
                render_users(api("/api/users").await?);
                Ok(())
            };
            let keys = async {
                render_keys(api("/api/keys").await?);
                Ok(())
            };
            let ((a, b), c): ((Res<()>, Res<()>), Res<()>) = join(join(users, keys), load_sessions()).await;
            a.and(b).and(c)
        })
    }
}
fn render_sessions(rows: &[Value]) {
    part("#us-sess").html(&session_table(rows, true))
}
async fn load_sessions() -> Res<()> {
    render_sessions(api("/api/sessions?all=1").await?.g("sessions").arr());
    Ok(())
}
fn table(heads: &[&str], rows: String) -> String {
    let h: String = heads.iter().map(|k| cat!("<th>", te(k), "</th>")).collect();
    cat!("<div class=\"tablewrap\"><table class=\"tbl\"><thead><tr>", h, "<th></th></tr></thead><tbody>", rows, "</tbody></table></div>")
}

// ---------- users ----------
fn render_users(mut r: Value) {
    let rows = r.get_mut("users").map(Value::take).unwrap_or_default();
    let row = |u: &Value| {
        let (off, last) = (u.g("disabled").on(), u.g("last_login"));
        cat!(
            "<tr class=\"",
            pick(off, "mut", ""),
            "\"><td><b>",
            ev(u.g("name")),
            "</b>",
            when(u.g("totp").on(), || cat!(" <span class=\"tag ok\" title=\"", te("account.users.totp_tip"), "\">2FA</span>")),
            when(off, || cat!(" <span class=\"tag\">", te("account.users.disabled"), "</span>")),
            "</td><td>",
            esc(role_name(u.g("role"))),
            "</td><td class=\"set-sites\">",
            esc(sites_text(u.g("hosts"))),
            "</td><td title=\"",
            when(last.on(), || esc(dtfull(last))),
            "\">",
            if last.on() { esc(ago(last)) } else { "—".into() },
            "</td><td class=\"acts\"><button type=\"button\" class=\"btn xs\" data-uedit=\"",
            ev(u.g("id")),
            "\" aria-label=\"",
            te("account.users.edit"),
            ": ",
            ev(u.g("name")),
            "\">",
            te("account.users.edit"),
            "</button></td></tr>"
        )
    };
    let html = table(&["account.users.name", "account.users.role", "account.sites", "account.users.last"], rows.arr().iter().map(row).collect());
    set(|s| s.users = rows);
    part("#us-list").html(&html);
}

fn user_html(u: Option<&Value>, own: bool) -> String {
    let null = Value::Null;
    let v = u.unwrap_or(&null);
    let password = if own {
        cat!("<span class=\"set-k\">", te("account.pw.new"), "</span><div class=\"hint\">", te("account.users.pw_self"), "</div>")
    } else {
        cat!(
            "<label for=\"pu-p\">",
            te(pick(u.is_some(), "account.pw.new", "account.users.password")),
            "</label><div class=\"stack\"><input class=\"in\" id=\"pu-p\" name=\"password\" type=\"password\" autocomplete=\"new-password\" placeholder=\"",
            tfe("account.pw.min", &[("min", &PW_MIN)]),
            "\">",
            when(u.is_some(), || cat!("<div class=\"hint\">", te("account.users.pw_edit_hint"), "</div>")),
            "</div>"
        )
    };
    cat!(
        "<h4>",
        if u.is_some() { tfe("account.users.edit_title", &[("name", &v.g("name").text())]) } else { te("account.users.add") },
        "</h4><form class=\"frm\" id=\"pu-form\" autocomplete=\"off\" novalidate>",
        when(u.is_none(), || cat!("<label for=\"pu-n\">", te("account.users.name"), "</label><input class=\"in\" id=\"pu-n\" name=\"name\" ", NAME_ATTRS)),
        "<label for=\"pu-r\">",
        te("account.users.role"),
        "</label><select class=\"in\" id=\"pu-r\" name=\"role\">",
        role_options(if u.is_some() { v.g("role").s() } else { "operator" }),
        "</select>",
        sites_field("pu-h", v.g("hosts")),
        password,
        when(v.g("totp").on(), || {
            cat!(
                "<span class=\"set-k\">",
                te("account.totp.title"),
                "</span><div class=\"stack\"><div><button type=\"button\" class=\"btn\" data-totp-off>",
                te("account.users.totp_off"),
                "</button></div><div class=\"hint\">",
                te("account.users.totp_off_hint"),
                "</div></div>"
            )
        }),
        when(u.is_some(), || cat!("<span></span><label class=\"chk\"><input type=\"checkbox\" name=\"disabled\"", pick(v.g("disabled").on(), " checked", ""), "> ", te("account.users.disable"), "</label>")),
        "</form><div class=\"set-ask\" role=\"group\" hidden><span></span><button type=\"button\" class=\"btn danger\" data-yes></button><button type=\"button\" class=\"btn ghost\" data-no>",
        te("common.cancel"),
        "</button></div><div class=\"dlg-err\" role=\"alert\" hidden></div><div class=\"dlg-foot\">",
        when(u.is_some(), || cat!("<button type=\"button\" class=\"btn ghost danger\" data-del>", te("common.delete"), "</button><span class=\"sp\"></span>")),
        "<button type=\"button\" class=\"btn ghost\" data-x>",
        te("common.cancel"),
        "</button><button type=\"submit\" form=\"pu-form\" class=\"btn pri\" data-ok>",
        te("common.save"),
        "</button></div>"
    )
}
type Request = std::pin::Pin<Box<dyn Future<Output = Res>>>;
/// The open dialog of a user.
struct Dialog {
    m: Modal,
    /// Id of the edited user; null for a new one.
    id: Value,
    /// The own account: its role or sites may have changed, the page is loaded again.
    own: bool,
    yes: RefCell<Option<Rc<dyn Fn()>>>,
}
impl Dialog {
    fn err(&self, msg: &str) {
        show_err(&self.m.dlg.must(".dlg-err"), msg)
    }
    /// A failure stays in the dialog; on success the list is drawn again and the dialog closes.
    fn run(self: &Rc<Self>, req: Request, done: String) {
        let d = self.clone();
        self.err("");
        self.m.dlg.must(".set-ask").hide(true);
        let buttons = self.m.dlg.qa("button");
        buttons.iter().for_each(|b| b.disable(true));
        spawn(async move {
            match req.await {
                Ok(r) => {
                    d.m.close();
                    render_users(r);
                    toast(&done);
                    if d.own {
                        return reload_in(600);
                    }
                    if let Some(b) = st(|s| s.el.clone()).and_then(|e| e.q(&format!("[data-uedit=\"{}\"]", d.id.text()))) {
                        b.focus_()
                    }
                    let _ = load_sessions().await;
                }
                Err(x) if d.m.dlg.is_connected() => {
                    d.err(&x.message);
                    buttons.iter().for_each(|b| b.disable(false))
                }
                Err(x) => toast_err(&x.message),
            }
        })
    }
    /// Asks inside the dialog (`confirm_box` would close it).
    fn ask(self: &Rc<Self>, text: String, ok: String, op: &'static str, done: &'static str) {
        self.err("");
        let ask = self.m.dlg.must(".set-ask");
        ask.must("span").txt(&text);
        let yes = ask.must("[data-yes]");
        yes.txt(&ok);
        // weak: the dialog holds this closure
        let d = Rc::downgrade(self);
        *self.yes.borrow_mut() = Some(Rc::new(move || {
            let Some(d) = d.upgrade() else { return };
            let b = json!({ "op": op, "id": d.id });
            d.run(Box::pin(async move { post("/api/users", &b).await }), t(done))
        }));
        ask.hide(false);
        yes.focus_();
    }
    fn save(self: &Rc<Self>) {
        let form = self.m.dlg.must("form");
        let pw = field_val(&form, "password");
        let new = self.id.is_null();
        if (new || !pw.is_empty()) && !pw_length(&pw) {
            self.err(&tf("account.pw.short", &[("min", &PW_MIN)]));
            if let Some(f) = field(&form, "password") {
                f.focus_()
            }
            return;
        }
        let hosts = field_val(&form, "hosts");
        let (hosts, role) = (parse_sites(&hosts), field_val(&form, "role"));
        let first = if new {
            json!({ "op": "create", "name": field_val(&form, "name").trim(), "role": role, "password": pw, "hosts": hosts })
        } else {
            json!({ "op": "update", "id": self.id, "role": role, "disabled": field_on(&form, "disabled"), "hosts": hosts })
        };
        let second = (!new && !pw.is_empty()).then(|| json!({ "op": "password", "id": self.id, "password": pw }));
        let req = async move {
            let r = post("/api/users", &first).await?;
            match second {
                Some(b) => post("/api/users", &b).await,
                None => Ok(r),
            }
        };
        self.run(Box::pin(req), t("account.users.saved"))
    }
}
fn user_dialog(u: Option<Value>) {
    let name = u.as_ref().map(|u| u.g("name").text()).unwrap_or_default();
    let own = u.is_some() && name == user();
    let m = open_modal(&user_html(u.as_ref(), own), "");
    let id = u.map(|u| u.g("id").clone()).unwrap_or_default();
    let d = Rc::new(Dialog { m, id, own, yes: RefCell::default() });
    let dlg = d.m.dlg.clone();
    let x = d.clone();
    dlg.must("[data-yes]").on("click", move |_| {
        let f = x.yes.borrow().clone();
        if let Some(f) = f {
            f()
        }
    });
    let x = dlg.clone();
    dlg.must("[data-no]").on("click", move |_| {
        x.must(".set-ask").hide(true);
        x.must("[data-ok]").focus_()
    });
    let x = d.clone();
    dlg.must("form").on("submit", move |e| {
        e.prevent_default();
        x.save()
    });
    if let Some(b) = dlg.q("[data-totp-off]") {
        let (x, n) = (d.clone(), name.clone());
        b.on("click", move |_| x.ask(tf("account.users.totp_off_ask", &[("name", &n)]), t("account.users.totp_off"), "totp_off", "account.users.totp_off_done"))
    }
    if let Some(b) = dlg.q("[data-del]") {
        b.on("click", move |_| d.ask(tf("account.users.delete_ask", &[("name", &name)]), t("common.delete"), "delete", "account.users.deleted"))
    }
}

// ---------- API keys ----------
fn render_keys(mut r: Value) {
    let rows = r.get_mut("keys").map(Value::take).unwrap_or_default();
    let or_dash = |v: &Value| if v.on() { ev(v) } else { "—".into() };
    let row = |k: &Value| {
        let used = k.g("last_used");
        cat!(
            "<tr><td><b>",
            ev(k.g("name")),
            "</b></td><td class=\"mono\">",
            ev(k.g("prefix")),
            "…</td><td>",
            esc(role_name(k.g("role"))),
            "</td><td class=\"set-sites\">",
            esc(sites_text(k.g("hosts"))),
            "</td><td title=\"",
            esc(dtfull(k.g("created"))),
            "\">",
            or_dash(k.g("by")),
            " · ",
            esc(ago(k.g("created"))),
            "</td><td title=\"",
            when(used.on(), || esc(dtfull(used))),
            "\">",
            if used.on() { cat!(esc(ago(used)), " · <span class=\"mono\">", or_dash(k.g("last_ip")), "</span>") } else { te("account.keys.unused") },
            "</td><td class=\"acts\"><button type=\"button\" class=\"btn xs danger\" data-krev=\"",
            ev(k.g("id")),
            "\" aria-label=\"",
            te("account.keys.revoke"),
            ": ",
            ev(k.g("name")),
            "\">",
            te("account.keys.revoke"),
            "</button></td></tr>"
        )
    };
    let html = if rows.arr().is_empty() {
        empty(&t("account.keys.none"))
    } else {
        table(&["account.keys.name", "account.keys.key", "account.users.role", "account.sites", "account.keys.created", "account.keys.used"], rows.arr().iter().map(row).collect())
    };
    set(|s| s.keys = rows);
    part("#us-keys").html(&html);
}
async fn revoke_key(id: String) {
    let Some(k) = st(|s| by_id(s.keys.arr(), &id).cloned()) else { return };
    let title = tf("account.keys.revoke_ask", &[("name", &k.g("name").text())]);
    if !confirm_box(&title, &cat!("<p>", te("account.keys.revoke_body"), "</p>"), &t("account.keys.revoke_ok"), true).await {
        return;
    }
    match post("/api/keys", &json!({ "op": "revoke", "id": k.g("id") })).await {
        Ok(r) => {
            render_keys(r);
            toast(&t("account.keys.revoked"))
        }
        Err(x) => toast_err(&x.message),
    }
}
fn key_dialog() {
    let m = open_modal(
        &cat!(
            "<h4>",
            te("account.keys.add"),
            "</h4><form class=\"frm\" id=\"pk-form\" autocomplete=\"off\" novalidate><label for=\"pk-n\">",
            te("account.keys.name"),
            "</label><input class=\"in\" id=\"pk-n\" name=\"name\" maxlength=\"32\" ",
            NAME_ATTRS,
            "<label for=\"pk-r\">",
            te("account.users.role"),
            "</label><select class=\"in\" id=\"pk-r\" name=\"role\">",
            role_options("viewer"),
            "</select>",
            sites_field("pk-h", &Value::Null),
            "</form><div class=\"dlg-err\" role=\"alert\" hidden></div><div class=\"dlg-foot\"><button type=\"button\" class=\"btn ghost\" data-x>",
            te("common.cancel"),
            "</button><button type=\"submit\" form=\"pk-form\" class=\"btn pri\" data-ok>",
            te("account.keys.create"),
            "</button></div>"
        ),
        "",
    );
    let form = m.dlg.must("form");
    form.clone().on("submit", move |e| {
        e.prevent_default();
        let (m, form) = (m.clone(), form.clone());
        spawn(async move {
            let (ok, err) = (m.dlg.must("[data-ok]"), m.dlg.must(".dlg-err"));
            ok.disable(true);
            let hosts = field_val(&form, "hosts");
            let b = json!({ "op": "create", "name": field_val(&form, "name").trim(), "role": field_val(&form, "role"), "hosts": parse_sites(&hosts) });
            match post("/api/keys", &b).await {
                Ok(r) => {
                    m.close();
                    let secret = r.g("secret").text();
                    render_keys(r);
                    secret_dialog(&secret)
                }
                Err(x) => {
                    show_err(&err, &x.message);
                    ok.disable(false)
                }
            }
        })
    });
}
fn secret_dialog(secret: &str) {
    let curl = format!("curl -H \"Authorization: Bearer {secret}\" \"{}/api/stats?m=5\"", window().location().origin().unwrap_or_default());
    let line = |id: &str, text: &str, label: &str| {
        cat!(
            "<div class=\"mut small\">",
            te(label),
            "</div><div class=\"set-copy\"><code id=\"",
            id,
            "\">",
            esc(text),
            "</code><button type=\"button\" class=\"btn\" data-copy=\"",
            id,
            "\" aria-label=\"",
            te("account.copy"),
            ": ",
            te(label),
            "\">",
            te("account.copy"),
            "</button></div>"
        )
    };
    let m = open_modal(
        &cat!(
            "<h4>",
            te("account.keys.secret_title"),
            "</h4><div class=\"warnline\">",
            te("account.keys.secret_warn"),
            "</div>",
            line("pk-secret", secret, "account.keys.key"),
            line("pk-curl", &curl, "account.keys.example"),
            "<div class=\"dlg-foot\"><button type=\"button\" class=\"btn\" data-x>",
            te("common.close"),
            "</button></div>"
        ),
        "",
    );
    let dlg = m.dlg.clone();
    m.dlg.on("click", move |e| {
        let Some(c) = e.hit("[data-copy]").and_then(|b| dlg.q(&format!("#{}", b.data("copy")))) else { return };
        spawn(async move {
            if copy(&c.get_txt()).await {
                toast(&t("account.copied"))
            } else {
                select_text(&c);
                toast(&t("account.copy_manual"))
            }
        })
    });
}
