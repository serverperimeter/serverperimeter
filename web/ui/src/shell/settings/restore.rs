//! Settings · backup: restore from a file in three steps (choose → review → confirm).
use super::super::kit::*;
use super::backup::{info, post_raw, response_json, section_name};
use super::*;

struct S {
    el: Option<HtmlElement>,
    step: usize,
    /// Answer of the review.
    prev: Rc<Value>,
    mode: String,
    /// Answer of the restore; null before it.
    result: Value,
}
impl Default for S {
    fn default() -> S {
        S { el: None, step: 1, prev: Rc::default(), mode: "merge".into(), result: Value::Null }
    }
}
section_state!(S);

pub fn mount(el: HtmlElement) {
    set(|s| s.el = Some(el.clone()));
    el.on("submit", |e| {
        e.prevent_default();
        let Some(form) = e.hit("form") else { return };
        match st(|s| s.step) {
            1 => spawn(upload(form)),
            3 => spawn(restore(form)),
            _ => {}
        }
    });
    el.on("click", |e| {
        if let Some(n) = e.hit("[data-step]").and_then(|b| b.data("step").parse().ok()) {
            go_step(n)
        }
    });
    el.on("change", |e| {
        if let Some(x) = e.target_el().filter(|x| x.attr("name").as_deref() == Some("mode")) {
            set(|s| s.mode = x.val());
            paint_counts()
        }
        check_ready()
    });
    el.on("input", |_| check_ready());
    render()
}
fn focus_head() {
    part(".bk-h").focus_()
}
fn go_step(n: usize) {
    set(|s| {
        s.step = n;
        if n == 1 {
            s.prev = Rc::default();
            s.result = Value::Null
        }
    });
    render();
    focus_head()
}

fn head(k: &str) -> String {
    cat!("<h4 class=\"bk-h\" tabindex=\"-1\">", te(&format!("backup.rs.{k}")), "</h4>")
}
const ERR: &str = "<div class=\"dlg-err\" role=\"alert\" hidden></div>";

fn render() {
    let (step, prev, mode, result) = st(|s| (s.step, s.prev.clone(), s.mode.clone(), s.result.clone()));
    let html = if result.on() {
        result_html(&result)
    } else {
        let li = |(i, k): (usize, &&str)| {
            let cls = match (i + 1).cmp(&step) {
                std::cmp::Ordering::Less => "done",
                std::cmp::Ordering::Equal => "on",
                _ => "",
            };
            cat!("<li class=\"", cls, "\"", pick(cls == "on", " aria-current=\"step\"", ""), ">", te(&format!("backup.rs.{k}")), "</li>")
        };
        let steps: String = ["step_file", "step_review", "step_confirm"].iter().enumerate().map(li).collect();
        let body = match step {
            1 => file_html(),
            2 => review_html(&prev),
            _ => confirm_html(&prev, &mode),
        };
        cat!("<ol class=\"bk-steps\">", steps, "</ol>", body)
    };
    st(|s| s.el.clone()).expect("mounted").html(&html);
    paint_counts();
    check_ready()
}
fn file_html() -> String {
    cat!(
        "<form>",
        head("step_file"),
        "<p class=\"bk-p\">",
        te("backup.rs.file_help"),
        "</p><label class=\"bk-lbl\" for=\"bk-file\">",
        te("backup.rs.file"),
        "</label><div class=\"btnrow\"><input class=\"in bk-file\" type=\"file\" id=\"bk-file\" name=\"file\" accept=\".gz,.json,application/gzip,application/json\" required><button type=\"submit\" class=\"btn pri\">",
        te("backup.rs.review"),
        "</button></div>",
        ERR,
        "</form>"
    )
}
async fn upload(form: HtmlElement) {
    let (err, b) = (form.must(".dlg-err"), form.must("button"));
    let Some(f) = form.must("#bk-file").dyn_ref::<HtmlInputElement>().and_then(|i| i.files()).and_then(|l| l.get(0)) else { return };
    if let Some(max) = info().g("max_upload").n().filter(|m| f.size() > *m) {
        return show_err(&err, &tf("backup.rs.too_big", &[("max", &bytesf(max))]));
    }
    let Ok(data) = web_sys::FormData::new() else { return };
    let _ = data.append_with_blob("file", &f);
    b.disable(true);
    match post_raw("/api/backup/preview", &data, false).await {
        Ok(r) => {
            let p = Rc::new(response_json(&r).await);
            set(|s| {
                s.prev = p;
                s.mode = "merge".into()
            });
            go_step(2)
        }
        Err(x) => {
            show_err(&err, &x.message);
            b.disable(false)
        }
    }
}

fn warn_box(title: &str, items: String) -> String {
    when(!items.is_empty(), || cat!("<div class=\"bk-warns\"><b>", te(title), "</b><ul>", items, "</ul></div>"))
}
fn review_html(p: &Value) -> String {
    let f = p.g("file");
    let host = if f.g("host").on() { f.g("host").text() } else { "—".into() };
    let made = if f.g("created").on() { dtfull(f.g("created")) } else { "—".into() };
    let cols = ["add", "change", "remove", "same"];
    let heads: String = cols.iter().map(|k| cat!("<th class=\"num\">", te(&format!("backup.rs.col_{k}")), "</th>")).collect();
    let row = |s: &Value| {
        let n = |k: &&str| {
            let v = s.g("replace").g(k);
            cat!("<td class=\"num", pick(v.on() && *k != "same", "", " mut"), "\">", fmt(v), "</td>")
        };
        cat!("<tr><td>", esc(section_name(s.g("id"))), "</td>", cols.iter().map(n).collect::<String>(), "</tr>")
    };
    cat!(
        head("step_review"),
        "<p class=\"bk-p\">",
        tfe("backup.rs.from", &[("host", &host), ("when", &made)]),
        when(f.g("version").on(), || format!(" {}", tfe("backup.rs.version", &[("v", &f.g("version").text())]))),
        "</p>",
        warn_box("backup.rs.warnings", p.g("warnings").arr().iter().map(|w| cat!("<li>", ev(w), "</li>")).collect()),
        "<table class=\"tbl compact bk-tbl\"><thead><tr><th>",
        te("backup.rs.section"),
        "</th>",
        heads,
        "</tr></thead><tbody>",
        p.g("sections").arr().iter().map(row).collect::<String>(),
        "</tbody></table><p class=\"hint\">",
        te("backup.rs.col_help"),
        "</p><div class=\"btnrow bk-foot\"><button type=\"button\" class=\"btn ghost\" data-step=\"1\">",
        te("backup.rs.other_file"),
        "</button><button type=\"button\" class=\"btn pri\" data-step=\"3\">",
        te("backup.rs.next"),
        "</button></div>"
    )
}
fn confirm_html(p: &Value, mode: &str) -> String {
    let secs = p.g("sections").arr();
    let radio = |m: &&str| {
        cat!(
            "<label class=\"bk-opt\"><input type=\"radio\" name=\"mode\" value=\"",
            m,
            "\"",
            pick(*m == mode, " checked", ""),
            "><span><b>",
            te(&format!("backup.rs.mode_{m}")),
            "</b><br><span class=\"mut small\">",
            te(&format!("backup.rs.mode_{m}_help")),
            "</span></span></label>"
        )
    };
    let section = |s: &Value| {
        let id = ev(s.g("id"));
        cat!(
            "<label class=\"bk-opt\"><input type=\"checkbox\" name=\"sec\" value=\"",
            id,
            "\" checked><span>",
            esc(section_name(s.g("id"))),
            "<br><span class=\"mut small\" data-count=\"",
            id,
            "\"></span></span></label>"
        )
    };
    let secrets = secs.iter().any(|s| s.g("id").s() == "secrets");
    cat!(
        "<form>",
        head("step_confirm"),
        "<fieldset class=\"bk-fs\"><legend>",
        te("backup.rs.mode"),
        "</legend>",
        ["merge", "replace"].iter().map(radio).collect::<String>(),
        "</fieldset><fieldset class=\"bk-fs\"><legend>",
        te("backup.rs.choose"),
        "</legend>",
        secs.iter().map(section).collect::<String>(),
        "</fieldset>",
        when(secrets, || {
            cat!(
                "<label class=\"bk-opt\"><input type=\"checkbox\" name=\"snap\"><span>",
                te("backup.rs.snap_secrets"),
                "<br><span class=\"mut small\">",
                te("backup.rs.snap_secrets_help"),
                "</span></span></label>"
            )
        }),
        "<p class=\"bk-p\">",
        te("backup.rs.safety"),
        "</p><label class=\"bk-lbl\" for=\"bk-host\">",
        tfe("backup.rs.type_host", &[("host", &info().g("host").text())]),
        "</label><input class=\"in mono bk-host\" id=\"bk-host\" name=\"host\" autocomplete=\"off\" autocapitalize=\"none\" spellcheck=\"false\">",
        ERR,
        "<div class=\"btnrow bk-foot\"><button type=\"button\" class=\"btn ghost\" data-step=\"2\">",
        te("backup.rs.back"),
        "</button><button type=\"submit\" class=\"btn danger\" disabled>",
        te("backup.rs.run"),
        "</button></div></form>"
    )
}
fn count_text(c: &Value) -> String {
    let l: Vec<String> = ["add", "change", "remove"].iter().filter(|k| c.g(k).on()).map(|k| tf(&format!("backup.rs.n_{k}"), &[("v", &fmt(c.g(k)))])).collect();
    if l.is_empty() { t("backup.rs.n_none") } else { l.join(", ") }
}
fn root_el() -> Option<HtmlElement> {
    st(|s| s.el.clone())
}
fn paint_counts() {
    let (prev, mode) = st(|s| (s.prev.clone(), s.mode.clone()));
    for e in root_el().map(|r| r.qa("[data-count]")).unwrap_or_default() {
        if let Some(s) = by_id(prev.g("sections").arr(), &e.data("count")) {
            e.txt(&count_text(s.g(&mode)))
        }
    }
}
fn picked(form: &HtmlElement) -> Vec<String> {
    form.qa("[name=\"sec\"]:checked").iter().map(|x| x.val()).collect()
}
/// The last step is open to the button once the name of the server is typed and something is chosen.
fn check_ready() {
    let Some(form) = root_el().and_then(|r| r.q("form")).filter(|f| f.q("#bk-host").is_some()) else { return };
    let host = info().g("host").text().to_lowercase();
    let ok = !host.is_empty() && field_val(&form, "host").trim().to_lowercase() == host && !picked(&form).is_empty();
    form.must("[type=\"submit\"]").disable(!ok);
}
async fn restore(form: HtmlElement) {
    let b = form.must("[type=\"submit\"]");
    b.disable(true);
    let (prev, mode) = st(|s| (s.prev.clone(), s.mode.clone()));
    let what = json!({ "token": prev.g("token"), "sections": picked(&form), "mode": mode, "snapshot_secrets": field_on(&form, "snap") });
    match post("/api/backup/restore", &what).await {
        Ok(r) => {
            set(|s| s.result = r);
            render();
            focus_head();
            if let Err(x) = super::backup::refresh().await {
                toast_err(&x.message)
            }
        }
        Err(x) => {
            show_err(&form.must(".dlg-err"), &x.message);
            b.disable(false)
        }
    }
}
fn result_html(r: &Value) -> String {
    let problems = r.g("problems").arr();
    cat!(
        head(pick(problems.is_empty(), "done", "done_partly")),
        warn_box("backup.rs.problems", problems.iter().map(|p| cat!("<li>", te(&format!("backup.step.{}", p.g("step").s())), ": ", ev(p.g("err")), "</li>")).collect()),
        "<ul class=\"bk-list bk-res\">",
        r.g("sections").arr().iter().map(|s| cat!("<li><span>", esc(section_name(s.g("id"))), "</span><span>", esc(count_text(s)), "</span></li>")).collect::<String>(),
        "</ul><p class=\"bk-p\">",
        tfe("backup.rs.copy", &[("name", &r.g("copy").text())]),
        "</p>",
        when(r.g("restart").on(), || cat!("<p class=\"bk-p\">", te("backup.rs.restart"), "</p>")),
        "<div class=\"btnrow bk-foot\"><button type=\"button\" class=\"btn ghost\" data-step=\"1\">",
        te("backup.rs.again"),
        "</button><a class=\"btn pri\" href=\"/\">",
        te("backup.rs.reload"),
        "</a></div>"
    )
}
