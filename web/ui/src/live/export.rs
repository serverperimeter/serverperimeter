//! The rows on screen as CSV or JSON, made in the browser.
use super::place::Row;
use super::signs::signs;
use super::state::st;
use super::tn;
use crate::prelude::*;

const COLS: [&str; 22] = ["ts", "ip", "cc", "via", "asn", "fe", "st", "bytes", "ms", "method", "host", "path", "query", "ref", "ua", "fp", "act", "al", "bot", "bv", "new", "sus"];

fn cell(v: &Value) -> String {
    let mut s = v.text();
    // a spreadsheet would run these as a formula; the server's CSV does the same, and only for texts
    if v.is_string() && (s.starts_with(['=', '+', '@', '\t', '\r']) || (s.starts_with('-') && s.len() > 1)) {
        s.insert(0, '\'')
    }
    if s.contains(['"', ',', '\r', '\n']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s }
}
fn as_json(r: &Row, group: bool, fold: bool) -> Value {
    let mut o = serde_json::Map::new();
    for k in COLS {
        if k == "sus" {
            o.insert(k.into(), signs(&r.ev).into());
        } else if let Some(v) = r.ev.get(k) {
            o.insert(k.into(), v.clone());
        }
    }
    if group {
        o.insert("n".into(), r.n.into());
        o.insert("first_ts".into(), r.first.into());
    }
    if fold {
        o.insert("files".into(), r.files.into());
    }
    Value::Object(o)
}
/// One space deep, as the files of the panel always were. A line break inside a text is escaped, so lines are safe to cut.
fn pretty(v: &Value) -> String {
    let two = serde_json::to_string_pretty(v).unwrap_or_default();
    let mut o = String::with_capacity(two.len());
    for l in two.lines() {
        let body = l.trim_start_matches(' ');
        if !o.is_empty() {
            o.push('\n')
        }
        o += &l[..(l.len() - body.len()) / 2];
        o += body
    }
    o
}
fn as_csv(rows: &[&Row], group: bool, fold: bool) -> String {
    let mut o = String::from("\u{feff}time,") + &COLS.join(",");
    if group {
        o += ",n,first_ts";
    }
    if fold {
        o += ",files";
    }
    for r in rows {
        o += &format!("\r\n{}", tz_full(r.ev.g("ts").f()));
        for k in COLS {
            o.push(',');
            o += &if k == "sus" { cell(&signs(&r.ev).join("|").into()) } else { cell(r.ev.g(k)) };
        }
        if group {
            o += &format!(",{},{}", r.n, r.first);
        }
        if fold {
            o += &format!(",{}", r.files);
        }
    }
    o + "\r\n"
}
/// kind: "csv" or "json"
pub fn rows(kind: &str) {
    let (n, text) = st(|s| {
        let l: Vec<&Row> = s.list().collect();
        let text = if kind == "json" { pretty(&l.iter().map(|r| as_json(r, s.group, s.fold)).collect()) } else { as_csv(&l, s.group, s.fold) };
        (l.len(), text)
    });
    if n == 0 {
        return toast_err(&t("live.export.none"));
    }
    let stamp: String = tz_full(now()).chars().filter(char::is_ascii_digit).collect();
    let (day, time) = stamp.split_at(8);
    let mime = if kind == "json" { "application/json" } else { "text/csv;charset=utf-8" };
    if download(&text, mime, &format!("hpm-canli-{day}-{time}.{kind}")).is_ok() {
        toast(&tn("live.export.done", n))
    }
}
fn download(text: &str, mime: &str, name: &str) -> Result<(), JsValue> {
    let o = web_sys::BlobPropertyBag::new();
    o.set_type(mime);
    let b = web_sys::Blob::new_with_str_sequence_and_options(&js_sys::Array::of1(&text.into()), &o)?;
    let url = web_sys::Url::create_object_url_with_blob(&b)?;
    let a = create("a", "");
    a.set("href", &url);
    a.set("download", name);
    body().add(&a);
    a.click();
    a.remove();
    after(4000, move || drop(web_sys::Url::revoke_object_url(&url)));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cells() {
        for (v, s) in [(json!("=1+1"), "'=1+1"), (json!("-"), "-"), (json!("-x"), "'-x"), (json!(-5), "-5"), (json!("a,\"b\""), "\"a,\"\"b\"\"\""), (Value::Null, ""), (json!(true), "true")] {
            assert_eq!(cell(&v), s);
        }
    }
}
