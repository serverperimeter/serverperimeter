//! Cells and small markup shared by several screens.
use super::*;

pub(crate) const NONE: &str = "<span class=\"mut\">—</span>";
fn count_of(r: &Value) -> f64 {
    ["n", "count", "value"].iter().map(|k| r.g(k)).find(|v| !v.is_null()).map_or(0.0, |v| v.f())
}
/// pairs(x, key): [[k, n]…], [{key, n}…] or {k: n} as a list, largest first
pub fn pairs(x: &Value, key: &str) -> Vec<(String, f64)> {
    let mut out: Vec<(String, f64)> = match x {
        Value::Array(a) => a
            .iter()
            .map(|r| match r {
                Value::Object(_) => ([key, "key", "name", "value"].iter().map(|k| r.g(k)).find(|v| !v.is_null()).map(|v| v.text()).unwrap_or_default(), count_of(r)),
                Value::Array(p) => (r.at(0).text(), p.get(1).map_or(0.0, |v| v.f())),
                r => (r.text(), 0.0),
            })
            .collect(),
        Value::Object(o) => o.iter().map(|(k, v)| (k.clone(), v.f())).collect(),
        _ => vec![],
    };
    out.sort_by(|a, b| b.1.total_cmp(&a.1));
    out
}

pub fn ip_cell(ip: &str) -> String {
    if ip.is_empty() {
        return NONE.into();
    }
    let e = esc(ip);
    format!("<span class=\"ipl mono\" data-ip=\"{e}\" role=\"button\" tabindex=\"0\" title=\"{}\">{e}</span>", t("threat.act.ip_details"))
}
pub fn asn_cell(asn: &str, name: &str) -> String {
    if asn.is_empty() || asn == "-" {
        return NONE.into();
    }
    let (e, n) = (esc(asn), esc(name));
    let name = if n.is_empty() { String::new() } else { format!("<span class=\"asnname\" title=\"{n}\">{n}</span>") };
    format!("<span class=\"asncell\"><button type=\"button\" class=\"cclink mono\" data-asn=\"{e}\" title=\"{}\">{e}</button>{name}</span>", t("threat.act.asn_details"))
}
/// `<button data-asn>` alone
pub fn asn_link(asn: &str) -> String {
    let e = esc(asn);
    format!("<button type=\"button\" class=\"cclink mono\" data-asn=\"{e}\">{e}</button>")
}
pub fn score_html(s: &Value) -> String {
    let v = (s.f() + 0.5).floor().clamp(0.0, 100.0);
    let c = if v >= 75.0 {
        "hi"
    } else if v >= 50.0 {
        "mid"
    } else if v >= 25.0 {
        "lo"
    } else {
        ""
    };
    format!("<span class=\"tx-score {c}\" title=\"{}\"><i style=\"width:{v}%\"></i><b>{v}</b></span>", tf("threat.score_tip", &[("v", &v)]))
}

/// barsHtml: `label` returns markup, `fmtv` text; `max` None = the largest value.
pub fn bars_html(rows: &[(String, f64)], max: Option<f64>, cls: &str, label: &dyn Fn(&str) -> String, fmtv: &dyn Fn(f64) -> String, limit: usize) -> String {
    bars_extra(rows, max, cls, label, fmtv, limit, &|_| String::new())
}
/// Bars with counts and, after each, the markup `extra(key)`.
pub fn bars_extra(rows: &[(String, f64)], max: Option<f64>, cls: &str, label: &dyn Fn(&str) -> String, fmtv: &dyn Fn(f64) -> String, limit: usize, extra: &dyn Fn(&str) -> String) -> String {
    let r = &rows[..rows.len().min(limit)];
    if r.is_empty() {
        return "<div class=\"mut small\">—</div>".into();
    }
    let m = max.filter(|m| *m > 0.0).unwrap_or_else(|| r.iter().fold(1.0, |a, x| x.1.max(a)));
    let mut o = format!("<div class=\"tx-bars {cls}\">");
    for (k, v) in r {
        o += &format!(
            "<div class=\"tx-bar\"><span class=\"clip\" title=\"{}\">{}</span><span class=\"track\"><i style=\"width:{:.1}%\"></i></span><span class=\"num\">{}</span>{}</div>",
            esc(k),
            label(k),
            (100.0 * v / m).max(1.0),
            fmtv(*v),
            extra(k)
        );
    }
    o + "</div>"
}
/// `<colgroup>`: 0 leaves the column free, 1 to 40 is a percentage, anything above is pixels.
pub fn colgroup(widths: &[u32]) -> String {
    let mut o = String::from("<colgroup>");
    for w in widths {
        o += &match w {
            0 => "<col>".into(),
            1..=40 => format!("<col style=\"width:{w}%\">"),
            w => format!("<col style=\"width:{w}px\">"),
        };
    }
    o + "</colgroup>"
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pairs_of_every_shape() {
        let want = vec![("b".to_string(), 5.0), ("a".to_string(), 2.0)];
        assert_eq!(pairs(&json!({"a": 2, "b": 5}), "cc"), want);
        assert_eq!(pairs(&json!([["a", 2], ["b", 5]]), "cc"), want);
        assert_eq!(pairs(&json!([{"cc": "a", "n": 2}, {"key": "b", "count": 5}]), "cc"), want);
        assert!(pairs(&Value::Null, "cc").is_empty());
    }
}
