//! CSV, JSON and Markdown files, the e-mail to the network's owner.
use super::html::*;
use super::load::doc_or_err;
use super::page::{paint_ident, range_title};
use super::{own_api, st, up, Page};
use crate::prelude::*;

fn iso(sec: f64) -> String {
    let d = js_sys::Date::new(&(sec * 1000.0).into());
    if d.get_time().is_nan() { String::new() } else { d.to_iso_string().into() }
}
/// The last `n` events as log lines.
fn sample_lines(s: &Page, n: usize) -> String {
    join(&s.events[s.events.len().saturating_sub(n)..], "\n", |e| {
        let act = match e.g("act").s() {
            "" | "-" => String::new(),
            a => format!(" [{a}]"),
        };
        format!("{} {} -> {}{act} \"{}\"", iso(e.g("ts").f()), request_text(e, "query"), e.g("st").text(), cut(&e.g("ua").text(), 80))
    })
}

// ---------- files ----------
fn download(name: &str, text: &str, kind: &str) {
    let o = web_sys::BlobPropertyBag::new();
    o.set_type(kind);
    let Ok(blob) = web_sys::Blob::new_with_str_sequence_and_options(&js_sys::Array::of1(&text.into()), &o) else { return };
    let Ok(url) = web_sys::Url::create_object_url_with_blob(&blob) else { return };
    let a = create("a", "");
    a.set("href", &url);
    a.set("download", name);
    a.click();
    after(1000, move || {
        let _ = web_sys::Url::revoke_object_url(&url);
    });
}
/// Quotes when needed; text a spreadsheet would read as a formula gets an apostrophe.
fn csv_cell(s: &str) -> String {
    let formula = s.starts_with(['=', '+', '@', '-']);
    if !formula && !s.contains(['"', ',', '\n']) {
        return s.into();
    }
    format!("\"{}{}\"", if formula { "'" } else { "" }, s.replace('"', "\"\""))
}
fn csv(s: &Page) -> String {
    const COLS: [&str; 15] = ["ts", "ip", "cc", "asn", "st", "bytes", "ms", "method", "host", "path", "query", "ua", "fp", "act", "ref"];
    let rows = join(s.events.iter(), "", |e| format!("\n{},{}", iso(e.g("ts").f()), join(COLS, ",", |c| csv_cell(&e.g(c).text()))));
    format!("\u{feff}time,{}{rows}", COLS.join(","))
}
fn markdown(s: &Page) -> String {
    let p = val(&s.p);
    let (b, r) = (p.g("behavior"), p.g("recommend"));
    let list = |v: &Value, f: &dyn Fn(&Value) -> String| if v.arr().is_empty() { format!("- {}", t("ip.w.none")) } else { join(v.arr(), "\n", f) };
    let rdns = p.g("rdns").text();
    let score = p.g("score").g("score");
    format!(
        "# {}: {}\n\n- {}: {} · {} {}\n- rDNS: {}\n- {}: {} · {}\n- {}: {} / 100 · {}: {} ({})\n- {}: {}\n\n## {}\n\n{}\n\n## {}\n\n{}\n\n## {}\n\n```\n{}\n```\n",
        t("ip.md.title"),
        s.ip,
        t("ip.w.cc_asn"),
        p.g("cc").text(),
        p.g("asn").text(),
        p.g("asn_name").text(),
        or(&rdns, "—"),
        t("ip.md.range"),
        range_title(s),
        tx!("ip.md.sum", a = b.g("n").text(), b = b.g("blocked").text(), c = b.g("unique_paths").text()),
        t("ip.score.name"),
        if score.is_null() { "—".into() } else { score.text() },
        t("ip.md.rec"),
        rec_label(r),
        r.g("why").text(),
        t("ip.md.final"),
        final_label(p.g("decisions").g("trace")),
        t("ip.md.signals"),
        list(p.g("signals"), &|x| format!("- **{}**: {}", sig_label(x), x.g("why").text())),
        t("ip.md.parts"),
        list(p.g("score").g("parts"), &|x| format!("- {}{} {}", if x.g("w").f() > 0.0 { "+" } else { "" }, x.g("w").text(), part_label(x))),
        t("ip.md.samples"),
        sample_lines(s, 20)
    )
}
pub fn export_as(kind: &str) {
    let s = st();
    let stamp = iso(now()).chars().take(16).filter(|c| !matches!(c, ':' | 'T')).collect::<String>();
    let base = format!("ip-{}-{stamp}", s.ip.replace([':', '.'], "_"));
    match kind {
        "json" => {
            let mut p = val(&s.p).clone();
            p["events"] = s.events.iter().map(|e| (**e).clone()).collect();
            let text = js_sys::JSON::parse(&p.to_string()).and_then(|v| js_sys::JSON::stringify_with_replacer_and_space(&v, &JsValue::NULL, &1.into()));
            if let Some(text) = text.ok().and_then(|x| x.as_string()) {
                download(&format!("{base}.json"), &text, "application/json")
            }
        }
        "csv" => download(&format!("{base}.csv"), &csv(&s), "text/csv"),
        _ => download(&format!("{base}.md"), &markdown(&s), "text/markdown"),
    }
}

// ---------- clipboard ----------
/// Copies and says so; without a clipboard (plain HTTP, no permission) the reason is shown.
pub async fn copy(text: &str, done: &str) {
    let nav = window().navigator();
    let there = js_sys::Reflect::get(&nav, &"clipboard".into()).is_ok_and(|c| c.is_truthy());
    let r = if there { wasm_bindgen_futures::JsFuture::from(nav.clipboard().write_text(text)).await.map_err(|e| super::actions::reason(&e)) } else { Err("clipboard".into()) };
    match r {
        Ok(_) => toast(&t(done)),
        Err(e) => toast_err(&(t("ip.load.page_err") + &e)),
    }
}

// ---------- e-mail ----------
pub(crate) fn bad_signals(p: &Value, f: impl Fn(&Value) -> String) -> String {
    join(p.g("signals").arr().iter().filter(|s| s.g("lvl").s() != "good"), "; ", f)
}
pub async fn mail_dialog() {
    if st().rdap.is_none() {
        let d = doc_or_err(api(&own_api("rdap")).await);
        up(|p| p.rdap = d);
        paint_ident()
    }
    let s = st();
    let p = val(&s.p);
    let (to, b) = (val(&s.rdap).g("abuse_email").text(), p.g("behavior"));
    let subject = format!("Abuse report: {}", s.ip);
    let text = format!(
        "Hello,\n\nWe observed abusive traffic from {} ({} {}) against our servers.\n\nWindow: {} - {}\nRequests: {}, blocked: {}, distinct paths: {}\nSignals: {}\n\nSample log lines (UTC):\n{}\n\nPlease investigate.\n",
        s.ip,
        p.g("asn").text(),
        p.g("asn_name").text(),
        iso(b.g("first").f()),
        iso(b.g("last").f()),
        b.g("n").text(),
        b.g("blocked").text(),
        b.g("unique_paths").text(),
        bad_signals(p, |x| format!("{} ({})", sig_label(x), x.g("why").text())),
        sample_lines(&s, 15)
    );
    let send = if to.is_empty() {
        String::new()
    } else {
        format!("<a class=\"btn pri\" href=\"mailto:{}?subject={}&body={}\">{}</a>", esc(&to), encode(&subject), encode(cut(&text, 1800)), t("ip.mail.open"))
    };
    let m = open_modal(
        &format!(
            "<h4>{}</h4>
    <div class=\"frm\"><label>{}</label><input class=\"in\" value=\"{}\" placeholder=\"{}\">
    <label>{}</label><input class=\"in\" value=\"{}\"></div>
    <textarea class=\"in mono\" rows=\"14\" data-f=\"b\">{}</textarea>
    <div class=\"mut small\">{}</div>
    <div class=\"dlg-foot\"><button type=\"button\" class=\"btn ghost\" data-x>{}</button><button type=\"button\" class=\"btn\" data-copy>{}</button>{send}</div>",
            t("ip.mail.title"),
            t("ip.mail.to"),
            esc(&to),
            t("ip.mail.no_addr"),
            t("ip.mail.subject"),
            esc(&subject),
            esc(&text),
            t("ip.mail.note"),
            t("common.close"),
            t("ip.mail.copy")
        ),
        "",
    );
    let area = m.dlg.must("[data-f=\"b\"]");
    m.dlg.must("[data-copy]").on("click", move |_| {
        let text = area.val();
        spawn(async move { copy(&text, "ip.mail.copied").await })
    });
}

#[cfg(test)]
mod tests {
    use super::csv_cell;
    #[test]
    fn csv_cells() {
        for (a, b) in [("a b", "a b"), ("a,b", "\"a,b\""), ("a\"b", "\"a\"\"b\""), ("=1+1", "\"'=1+1\""), ("-", "\"'-\""), ("", "")] {
            assert_eq!(csv_cell(a), b);
        }
    }
}
