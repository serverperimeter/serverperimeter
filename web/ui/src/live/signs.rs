//! Signs of a suspicious request, as the server finds them. An event says them itself (`sus`); when it does not
//! (history, or there are none) they are worked out here from the same list.
use super::query::space;
use crate::json::{Jx, Value};
use std::borrow::Cow;

const SCAN: [&str; 8] = ["/.env", "/.git", "wp-login.php", "xmlrpc.php", "/wp-admin", "phpmyadmin", "/vendor/phpunit", "/cgi-bin/"];
const INJECT: [&str; 6] = ["../", "etc/passwd", "<script", "%3cscript", "sleep(", "benchmark("];
const TOOL: [&str; 19] = [
    "sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei", "wpscan", "dirbuster", "gobuster", "ffuf", "curl/", "python-requests", "python-urllib", "go-http-client", "libwww-perl", "wget/",
    "httpclient", "java/", "okhttp",
];
const QUERY_MAX: usize = 600;

/// Text of a field; "" when it is missing.
pub fn txt<'a>(e: &'a Value, k: &str) -> Cow<'a, str> {
    match e.g(k) {
        Value::String(s) => Cow::Borrowed(s),
        Value::Null | Value::Bool(false) => Cow::Borrowed(""),
        v => Cow::Owned(v.text()),
    }
}
/// In lower case; borrowed when it already is.
pub fn low(s: &str) -> Cow<'_, str> {
    if s.bytes().any(|b| b.is_ascii_uppercase() || b >= 128) { Cow::Owned(s.to_lowercase()) } else { Cow::Borrowed(s) }
}

/// union(space | %20 | +)+select
fn union_select(s: &str) -> bool {
    s.match_indices("union").any(|(i, _)| {
        let from = &s[i + 5..];
        let mut r = from;
        while let Some(x) = r.strip_prefix("%20").or_else(|| r.strip_prefix(|c| c == '+' || space(c))) {
            r = x;
        }
        r.len() < from.len() && r.starts_with("select")
    })
}
/// ' or '1'='1
fn quote_or(s: &str) -> bool {
    s.match_indices('\'').any(|(i, _)| {
        let r = s[i + 1..].trim_start_matches(space);
        r.strip_prefix("or").is_some_and(|r| r.trim_start_matches(space).starts_with("'1'='1"))
    })
}

pub fn suspicious(e: &Value) -> Vec<&'static str> {
    let (path, query, ua) = (e.g("path").s(), e.g("query").s(), e.g("ua").s());
    let mut s = String::with_capacity(path.len() + query.len() + 1);
    s.push_str(path);
    if !query.is_empty() {
        s.push('?');
        s.push_str(query);
    }
    s.make_ascii_lowercase();
    let mut out = vec![];
    if SCAN.iter().any(|x| s.contains(x)) {
        out.push("tarama");
    }
    if INJECT.iter().any(|x| s.contains(x)) || union_select(&s) || quote_or(&s) || (query.len() > QUERY_MAX && query.chars().count() > QUERY_MAX) {
        out.push("enjeksiyon");
    }
    if ua.is_empty() || ua == "-" {
        out.push("boş UA");
    } else {
        let ua = ua.to_ascii_lowercase();
        if TOOL.iter().any(|x| ua.contains(x)) {
            out.push("araç");
        }
    }
    out
}
/// Keys of the signs of an event. They are data (`sus:tarama`); `sus_label` translates them.
pub fn signs(e: &Value) -> Vec<&str> {
    match e.g("sus") {
        Value::Array(a) => a.iter().map(|x| x.s()).collect(),
        _ => suspicious(e),
    }
}
/// ua/labels.js susLabel
pub fn sus_label(s: &str) -> String {
    let k = match s {
        "tarama" => "scan",
        "enjeksiyon" => "injection",
        "boş UA" => "empty_ua",
        "araç" => "tool",
        _ => return s.into(),
    };
    crate::i18n::t(&format!("live.sus.{k}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;
    #[test]
    fn finds_signs() {
        let f = |path: &str, query: &str, ua: &str| suspicious(&json!({"path": path, "query": query, "ua": ua}));
        assert_eq!(f("/WP-Login.php", "", "Mozilla"), ["tarama"]);
        assert_eq!(f("/x", "id=1 UNION+%20 SELECT 2", "Mozilla"), ["enjeksiyon"]);
        assert_eq!(f("/x", "id=unionselect", "Mozilla"), Vec::<&str>::new());
        assert_eq!(f("/x", "u=' OR  '1'='1", "Curl/8"), ["enjeksiyon", "araç"]);
        assert_eq!(f("/x", &"ş".repeat(600), "-"), ["boş UA"]);
        assert_eq!(f("/x", &"ş".repeat(601), "a"), ["enjeksiyon"]);
        assert_eq!(signs(&json!({"sus": ["tarama"], "ua": ""})), ["tarama"]);
    }
}
