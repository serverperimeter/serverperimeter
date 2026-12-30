//! Audit log with undo, and the settings: rate limit, challenge, bots, Cloudflare zones.
use super::*;

pub fn init() {
    f("k-audit").on("click", |e| {
        if let Some(b) = e.hit("[data-undo]") {
            run(undo(b.data("undo")))
        }
    });
    for (id, url, label, reload) in [
        ("k-rl", "/api/ratelimit", "rules.set.rl", true),
        ("k-ch", "/api/challenge", "rules.set.ch_label", false),
        ("k-bot", "/api/bots/settings", "rules.set.bot_label", false),
    ] {
        f(id).on("submit", move |e| {
            e.prevent_default();
            spawn(save(f(id), url, t(label), reload));
        });
    }
}

// ---------- audit log ----------
pub async fn load_audit() -> Res<()> {
    let a = api("/api/audit?limit=200").await?;
    render_audit(a.g("items").arr());
    Ok(())
}
fn action(a: &Value) -> String {
    let k = match a.g("action").s() {
        "ban" | "add" => "add",
        "unban" | "remove" => "remove",
        "undo" => "undo",
        "expire" => "expire",
        "ratelimit" => "ratelimit",
        "challenge" => "challenge",
        "bots" => "bots",
        "karar-sırası" => "order",
        x => return crate::shell::phrase(x, a.g("payload")),
    };
    t(&format!("rules.audit.a.{k}"))
}
fn payload(p: &Value) -> String {
    let one = |k: &str, v: &Value| {
        let skip = v.is_null() || v == &Value::Bool(false) || v.as_str() == Some("");
        (!skip).then(|| h![k, "=", if v.is_object() || v.is_array() { v.to_string() } else { v.text() }])
    };
    let l: Vec<String> = match p {
        Value::Object(o) => o.iter().filter_map(|(k, v)| one(k, v)).collect(),
        Value::Array(a) => a.iter().enumerate().filter_map(|(i, v)| one(&i.to_string(), v)).collect(),
        _ => return p.text(),
    };
    l.join(" ")
}
fn render_audit(l: &[Value]) {
    let rows = each(l, |a| {
        let (p, at) = (esc(payload(a.g("payload"))), esc(dtf(a.g("ts"))));
        let undone = a.g("undone").on();
        let act = if undone {
            h!["<span class=\"tag\">", t("rules.audit.undone"), "</span>"]
        } else {
            when(crate::shell::can_undo(a), || h!["<button type=\"button\" class=\"btn xs ghost\" data-undo=\"", a.g("id"), "\">", t("rules.audit.undo_btn"), "</button>"])
        };
        h![
            "<tr class=\"", pick(undone, "undone"), "\">
<td class=\"mut\" title=\"", at, "\">", at, "</td><td>", a.g("actor"), "</td><td>", esc(action(a)), "</td>
<td class=\"clip w-payload mono\" title=\"", p, "\">", p, "</td><td class=\"r\">", act, "</td></tr>"
        ]
    });
    me().must("#k-audit tbody").html(&or(rows, || h!["<tr><td colspan=\"5\" class=\"empty\">", t("common.none"), "</td></tr>"]));
}
async fn undo(id: String) -> Res<()> {
    if !confirm_box(&t("rules.audit.undo_q"), &h!["<code>#", esc(&id), "</code>"], &t("rules.audit.undo_ok"), false).await {
        return Ok(());
    }
    post_ok(&format!("/api/audit/{}/undo", encode(&id)), &json!({}), "rules.err.undo").await?;
    toast(&t("rules.audit.undo_done"));
    let jobs: Vec<Job> = vec![Box::pin(async { load_bans().await.map(|_| ()) }), Box::pin(load_audit())];
    join(jobs).await;
    emit("unbanned", &json!({}));
    Ok(())
}

// ---------- settings ----------
fn fill(form: &HtmlElement, d: &Value) {
    for x in form.qa("[name]") {
        let k = x.attr("name").unwrap_or_default();
        if !d.has(&k) {
            continue;
        }
        if x.attr("type").as_deref() == Some("checkbox") {
            x.set_checked(d.g(&k).on())
        } else {
            x.set_val(&d.g(&k).text())
        }
    }
}
async fn load_into(id: &str, url: &str) -> Res<()> {
    let d = api(url).await?;
    fill(&f(id), &d);
    Ok(())
}
pub async fn load_settings() {
    let jobs: Vec<Job> = vec![
        Box::pin(load_into("k-rl", "/api/ratelimit")),
        Box::pin(load_into("k-ch", "/api/challenge")),
        Box::pin(load_into("k-bot", "/api/bots/settings")),
        Box::pin(async {
            let html = match api("/api/cf/zones").await {
                Ok(z) => zones(z.arr()),
                Err(e) => h!["<tbody><tr><td class=\"empty err\">", tx!("rules.set.zones_err", v = esc(&e.message)), "</td></tr></tbody>"],
            };
            f("k-cf-zones").html(&html);
            Ok(())
        }),
    ];
    if let Some(Err(e)) = join(jobs).await.into_iter().find(Res::is_err) {
        toast_err(&tx!("rules.set.load_err", v = e.message))
    }
}
fn zones(l: &[Value]) -> String {
    if l.is_empty() {
        return h!["<tbody><tr><td class=\"empty\">", t("rules.set.no_zones"), "</td></tr></tbody>"];
    }
    let rows = each(l, |x| {
        let (id, err) = (x.g("zone_id").text(), x.g("err"));
        let short = cut(&id, 10);
        let st = if x.g("ok").on() {
            h!["<span class=\"tag ok\">", t("rules.set.connected"), "</span>"]
        } else {
            h!["<span class=\"tag deny\" title=\"", err, "\">", t("rules.set.error"), "</span><div class=\"small c-deny clip\" title=\"", err, "\">", err, "</div>"]
        };
        h![
            "<tr><td><b>", x.g("zone"), "</b><div class=\"mut mono small\" title=\"", esc(&id), "\">", esc(short), pick(short.len() < id.len(), "…"), "</div></td><td class=\"mut\">", x.g("source_env"), "</td><td>", st, "</td></tr>"
        ]
    });
    h![thead(&[&t("rules.set.zone"), &t("rules.col.source"), &t("rules.col.status")]), "<tbody>", rows, "</tbody>"]
}
async fn save(form: HtmlElement, url: &'static str, label: String, reload: bool) {
    let mut b = json!({});
    for x in form.qa("[name]") {
        let k = x.attr("name").unwrap_or_default();
        let v = match x.attr("type").as_deref() {
            Some("checkbox") => x.checked().into(),
            Some("number") => {
                let v = num_of(&x);
                if v <= 0.0 {
                    return toast_err(&h![label, ": ", tx!("rules.set.bad_value", k = k)]);
                }
                num(v)
            }
            _ => x.val().into(),
        };
        b[k] = v;
    }
    if reload && !confirm_box(&tx!("rules.set.save_q", v = label), &h!["<p>", t("rules.set.save_body"), "</p>"], &t("rules.set.save_ok"), false).await {
        return;
    }
    let btn = form.must("[type=submit]");
    btn.disable(true);
    match post_ok(url, &b, "rules.err.save").await {
        Ok(r) => {
            toast(&tx!("rules.set.saved", v = label));
            fill(&form, &r);
        }
        Err(e) => toast_err(&h![label, ": ", e.message]),
    }
    btn.disable(false);
}
