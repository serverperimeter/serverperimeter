//! Settings · my account: identity, password, two-step verification, open sessions. The table of sessions is shared with
//! the users section.
use super::super::kit::*;
use super::*;

pub const PW_MIN: usize = 10;

#[derive(Default)]
struct S {
    el: Option<HtmlElement>,
    me: Value,
    /// The QR code is on screen.
    enrolling: bool,
}
section_state!(S);

pub fn role_name(r: &Value) -> String {
    t(&format!("product.role.{}", r.s()))
}
pub fn pw_length(v: &str) -> bool {
    v.encode_utf16().count() >= PW_MIN
}

// ---------- name of a device ----------
/// Major version after the first of `names` in the text; the name has to start a word.
fn version<'a>(ua: &'a str, names: &[&str]) -> Option<&'a str> {
    let at = |name: &&str| {
        ua.match_indices(*name).find_map(|(i, _)| {
            if ua[..i].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                return None;
            }
            let r = &ua[i + name.len()..];
            let n = r.bytes().take_while(u8::is_ascii_digit).count();
            (n > 0).then(|| (i, &r[..n]))
        })
    };
    names.iter().filter_map(at).min_by_key(|x| x.0).map(|x| x.1)
}
const BROWSERS: [(&str, &[&str]); 6] = [
    ("Edge", &["Edg/", "Edge/", "EdgA/", "EdgiOS/"]),
    ("Opera", &["OPR/"]),
    ("Samsung Internet", &["SamsungBrowser/"]),
    ("Yandex", &["YaBrowser/"]),
    ("Firefox", &["Firefox/", "FxiOS/"]),
    ("Chrome", &["Chrome/", "CriOS/", "HeadlessChrome/"]),
];
const SYSTEMS: [(&str, &[&str]); 7] =
    [("iPhone", &["iPhone"]), ("iPad", &["iPad"]), ("Android", &["Android"]), ("Windows", &["Windows"]), ("ChromeOS", &["CrOS"]), ("macOS", &["Mac OS X", "Macintosh"]), ("Linux", &["Linux"])];
/// User agent → "Chrome 143 · Windows"; "" when neither browser nor system is known.
fn known_device(ua: &str) -> String {
    let browser = BROWSERS
        .iter()
        .find_map(|(n, keys)| version(ua, keys).map(|v| format!("{n} {v}")))
        .or_else(|| version(ua, &["Version/"]).filter(|_| ua.contains(" Safari/")).map(|v| format!("Safari {v}")));
    let system = SYSTEMS.iter().find(|s| s.1.iter().any(|k| ua.contains(k))).map(|s| s.0.to_string());
    browser.into_iter().chain(system).collect::<Vec<_>>().join(" · ")
}
fn device(ua: &str) -> String {
    let d = known_device(ua);
    if !d.is_empty() {
        d
    } else if ua.is_empty() {
        t("common.unknown")
    } else {
        ua.chars().take(40).collect()
    }
}

// ---------- table of sessions ----------
pub fn session_table(rows: &[Value], with_user: bool) -> String {
    if rows.is_empty() {
        return empty(&t("common.none"));
    }
    let out = te("account.sess.out");
    let row = |s: &Value| {
        let (dev, cur) = (esc(device(s.g("ua").s())), s.g("current").on());
        let button = if cur {
            cat!("<a class=\"btn xs\" href=\"/logout\">", out, "</a>")
        } else {
            cat!("<button type=\"button\" class=\"btn xs\" data-sout=\"", ev(s.g("id")), "\" aria-label=\"", out, ": ", dev, ", ", ev(s.g("ip")), "\">", out, "</button>")
        };
        cat!(
            "<tr>",
            when(with_user, || cat!("<td><b>", ev(s.g("user")), "</b></td>")),
            "<td title=\"",
            ev(s.g("ua")),
            "\">",
            dev,
            when(cur, || cat!(" <span class=\"tag ok\">", te("account.sess.current"), "</span>")),
            "</td><td class=\"mono\">",
            if s.g("ip").on() { ev(s.g("ip")) } else { "—".into() },
            "</td><td>",
            esc(dtm(s.g("created"))),
            "</td><td title=\"",
            esc(dtm(s.g("seen"))),
            "\">",
            esc(ago(s.g("seen"))),
            "</td><td class=\"acts\">",
            button,
            "</td></tr>"
        )
    };
    cat!(
        "<div class=\"tablewrap\"><table class=\"tbl\"><thead><tr>",
        when(with_user, || cat!("<th>", te("account.users.name"), "</th>")),
        "<th>",
        te("account.sess.device"),
        "</th><th>IP</th><th>",
        te("account.sess.started"),
        "</th><th>",
        te("account.sess.seen"),
        "</th><th></th></tr></thead><tbody>",
        rows.iter().map(row).collect::<String>(),
        "</tbody></table></div>"
    )
}
/// Click in a table of sessions; `all`: the answer is to hold those of every user.
pub fn sign_out(e: &Event, all: bool, render: fn(&[Value])) {
    let Some(b) = e.hit("[data-sout]") else { return };
    b.disable(true);
    spawn(async move {
        match post("/api/sessions", &json!({ "op": "revoke", "id": b.data("sout"), "all": all })).await {
            Ok(r) => {
                render(r.g("sessions").arr());
                toast(&t("account.sess.done"))
            }
            Err(x) => {
                toast_err(&x.message);
                b.disable(false)
            }
        }
    })
}

pub struct Account;
impl Section for Account {
    fn id(&self) -> &'static str {
        "account"
    }
    fn title(&self) -> String {
        t("account.title")
    }
    fn mount(&self, el: &HtmlElement) {
        let pw = |id: &str, name: &str, label: &str, auto: &str, ph: String| {
            cat!("<label for=\"", id, "\">", te(label), "</label><input class=\"in\" id=\"", id, "\" name=\"", name, "\" type=\"password\" autocomplete=\"", auto, "\"", ph, ">")
        };
        el.html(&cat!(
            "<div class=\"set-cols\"><div class=\"panel\"><div class=\"ph\"><h3>",
            te("account.me.title"),
            "</h3></div><div class=\"pb\" id=\"ac-me\">",
            loading(),
            "</div></div><div class=\"panel\"><div class=\"ph\"><h3>",
            te("account.pw.title"),
            "</h3></div><form class=\"pb frm\" id=\"ac-pw\" novalidate><input type=\"text\" name=\"username\" autocomplete=\"username\" value=\"",
            esc(user()),
            "\" readonly hidden>",
            pw("ac-old", "old", "account.pw.old", "current-password", String::new()),
            pw("ac-new", "new", "account.pw.new", "new-password", cat!(" placeholder=\"", tfe("account.pw.min", &[("min", &PW_MIN)]), "\"")),
            pw("ac-rep", "repeat", "account.pw.repeat", "new-password", String::new()),
            "<span></span><div class=\"hint\">",
            te("account.pw.hint"),
            "</div><div class=\"dlg-err inline set-wide\" role=\"alert\" hidden></div><span></span><div class=\"btnrow\"><button type=\"submit\" class=\"btn pri\">",
            te("account.pw.save"),
            "</button></div></form></div><div class=\"panel\"><div class=\"ph\"><h3>",
            te("account.totp.title"),
            "</h3><span class=\"sp\"></span><span id=\"ac-totp-st\"></span></div><div class=\"pb\" id=\"ac-totp\">",
            loading(),
            "</div></div></div><div class=\"panel\"><div class=\"ph wrap\"><h3>",
            te("account.sess.title"),
            "</h3><span class=\"sp\"></span><button type=\"button\" class=\"btn sm\" id=\"ac-others\" disabled>",
            te("account.sess.others"),
            "</button></div><div id=\"ac-sess\">",
            loading(),
            "</div></div>"
        ));
        set(|s| s.el = Some(el.clone()));
        part("#ac-pw").on("submit", |e| {
            e.prevent_default();
            spawn(save_password())
        });
        let totp = part("#ac-totp");
        totp.on("submit", |e| {
            e.prevent_default();
            if let Some(f) = e.hit("form") {
                spawn(totp_submit(f))
            }
        });
        totp.on("click", |e| {
            if let Some(b) = e.hit("[data-totp]") {
                spawn(totp_click(b))
            }
        });
        part("#ac-sess").on("click", |e| sign_out(&e, false, render_sessions));
        part("#ac-others").on("click", |_| spawn(sign_out_others()));
    }
    fn refresh(&self) -> Job {
        Box::pin(async {
            let me = async {
                let me = api("/api/me").await?;
                set(|s| s.me = me);
                render_me();
                // an entry that is half done is not wiped
                if !st(|s| s.enrolling) && !has_focus(&part("#ac-totp")) {
                    draw_totp()
                }
                Ok(())
            };
            let (a, b): (Res<()>, Res<()>) = join(me, load_sessions()).await;
            a.and(b)
        })
    }
}
async fn load_sessions() -> Res<()> {
    render_sessions(api("/api/sessions").await?.g("sessions").arr());
    Ok(())
}
/// The other sessions were closed: read them again.
fn sessions_changed() {
    spawn(async {
        let _ = load_sessions().await;
    })
}

fn render_me() {
    let m = st(|s| s.me.clone());
    part("#ac-me").html(&cat!(
        "<dl class=\"set-facts\"><dt>",
        te("account.users.name"),
        "</dt><dd><b>",
        ev(m.g("name")),
        "</b></dd><dt>",
        te("account.users.role"),
        "</dt><dd>",
        esc(role_name(m.g("role"))),
        "</dd>",
        when(m.g("hosts").on(), || cat!("<dt>", te("account.sites"), "</dt><dd class=\"set-sites\">", esc(list_text(m.g("hosts"), ", ")), "</dd>")),
        "</dl><div class=\"hint\">",
        te("account.users.roles_help"),
        "</div>"
    ));
}

async fn save_password() {
    let form = part("#ac-pw");
    let (err, btn) = (form.must(".dlg-err"), form.must("button"));
    let (old, new) = (field_val(&form, "old"), field_val(&form, "new"));
    let bad = if old.is_empty() {
        Some(("old", t("account.pw.need_old")))
    } else if !pw_length(&new) {
        Some(("new", tf("account.pw.short", &[("min", &PW_MIN)])))
    } else if new != field_val(&form, "repeat") {
        Some(("repeat", t("account.pw.mismatch")))
    } else {
        None
    };
    if let Some((name, msg)) = bad {
        show_err(&err, &msg);
        if let Some(f) = field(&form, name) {
            f.focus_()
        }
        return;
    }
    show_err(&err, "");
    btn.disable(true);
    match post("/api/me/password", &json!({ "old": old, "new": new })).await {
        Ok(_) => {
            reset(&form);
            toast(&t("account.pw.saved"));
            sessions_changed()
        }
        Err(x) => show_err(&err, &x.message),
    }
    btn.disable(false);
}

// ---------- two-step verification ----------
fn code_input() -> String {
    cat!(
        "<label class=\"set-k\" for=\"ac-code\">",
        te("account.totp.code"),
        "</label><input class=\"in mono code\" id=\"ac-code\" name=\"code\" inputmode=\"numeric\" maxlength=\"6\" placeholder=\"123456\" autocomplete=\"one-time-code\">"
    )
}
const TOTP_ERR: &str = "<div class=\"dlg-err\" role=\"alert\" hidden></div>";

fn draw_totp() {
    let on = st(|s| s.me.g("totp").on());
    part("#ac-totp-st").html(&cat!("<span class=\"tag", pick(on, " ok", ""), "\">", te(pick(on, "account.totp.on", "account.totp.off")), "</span>"));
    part("#ac-totp").html(&if on {
        cat!(
            "<p class=\"set-p\">",
            te("account.totp.on_help"),
            "</p><form class=\"inline-form\" data-op=\"disable\" novalidate>",
            code_input(),
            "<button type=\"submit\" class=\"btn danger\">",
            te("account.totp.disable"),
            "</button></form>",
            TOTP_ERR
        )
    } else {
        cat!("<p class=\"set-p\">", te("account.totp.off_help"), "</p><button type=\"button\" class=\"btn pri\" data-totp=\"enable\">", te("account.totp.enable"), "</button>", TOTP_ERR)
    });
}
async fn totp_click(b: HtmlElement) {
    if b.data("totp") == "cancel" {
        set(|s| s.enrolling = false);
        return draw_totp();
    }
    b.disable(true);
    let r = match post("/api/me/totp", &json!({ "op": "enable" })).await {
        Ok(r) => r,
        Err(x) => {
            show_err(&part("#ac-totp").must(".dlg-err"), &x.message);
            return b.disable(false);
        }
    };
    set(|s| s.enrolling = true);
    let secret = web_sys::Url::new(r.g("otpauth_uri").s()).ok().and_then(|u| u.search_params().get("secret")).unwrap_or_default();
    let bx = part("#ac-totp");
    // the QR code is an SVG drawn by the server (paths only)
    bx.html(&cat!(
        "<p class=\"set-p\">",
        te("account.totp.scan"),
        "</p><div class=\"set-totp\"><div class=\"set-qr\" role=\"img\" aria-label=\"",
        te("account.totp.qr"),
        "\">",
        r.g("qr_svg").s(),
        "</div><div>",
        when(!secret.is_empty(), || cat!("<div class=\"mut small\">", te("account.totp.manual"), "</div><code class=\"secret\">", esc(&secret), "</code>")),
        "<form class=\"inline-form\" data-op=\"confirm\" novalidate>",
        code_input(),
        "<button type=\"submit\" class=\"btn pri\">",
        te("common.confirm"),
        "</button><button type=\"button\" class=\"btn ghost\" data-totp=\"cancel\">",
        te("common.cancel"),
        "</button></form><div class=\"hint\">",
        te("account.totp.others"),
        "</div>",
        TOTP_ERR,
        "</div></div>"
    ));
    bx.must("#ac-code").focus_();
}
async fn totp_submit(form: HtmlElement) {
    let op = form.data("op");
    let (err, btn, inp) = (part("#ac-totp").must(".dlg-err"), form.must("[type=submit]"), form.must("#ac-code"));
    let code = inp.val().trim().to_string();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        show_err(&err, &t("account.totp.need_code"));
        return inp.focus_();
    }
    btn.disable(true);
    match post("/api/me/totp", &json!({ "op": op, "code": code })).await {
        Ok(r) => {
            set(|s| {
                s.enrolling = false;
                merge(&mut s.me, &json!({ "totp": r.g("totp") }))
            });
            draw_totp();
            toast(&t(pick(op == "confirm", "account.totp.enabled", "account.totp.disabled")));
            sessions_changed()
        }
        Err(x) => {
            show_err(&err, &x.message);
            btn.disable(false);
            select_input(&inp)
        }
    }
}

// ---------- my sessions ----------
fn render_sessions(rows: &[Value]) {
    part("#ac-sess").html(&session_table(rows, false));
    part("#ac-others").disable(rows.iter().all(|s| s.g("current").on()));
}
async fn sign_out_others() {
    if !confirm_box(&t("account.sess.others_ask"), &cat!("<p>", te("account.sess.others_body"), "</p>"), &t("account.sess.others"), true).await {
        return;
    }
    match post("/api/sessions", &json!({ "op": "revoke_others" })).await {
        Ok(r) => {
            render_sessions(r.g("sessions").arr());
            toast(&t("account.sess.others_done"))
        }
        Err(x) => toast_err(&x.message),
    }
}

#[cfg(test)]
mod tests {
    use super::known_device;
    #[test]
    fn device_names() {
        for (ua, name) in [
            ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", "Chrome 143 · Windows"),
            ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.1", "Edge 143 · Windows"),
            ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", "Safari 18 · iPhone"),
            ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 HeadlessChrome/143.0.0.0 Safari/537.36", "Chrome 143 · Linux"),
            ("curl/8.5.0", ""),
        ] {
            assert_eq!(known_device(ua), name);
        }
    }
}
