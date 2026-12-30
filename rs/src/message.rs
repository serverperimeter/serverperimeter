//! Messages that leave the panel: filling in the templates, their language, and the way to Telegram.

use crate::db::Db;

/// What the interface is set to, as far as a message needs it: (time zone, language, product name).
pub fn ui(db: &Db) -> (jiff::tz::TimeZone, String, String, String) {
    let text = |k: &str| db.setting(k).and_then(|v| v.as_str().map(str::to_string)).filter(|s| !s.is_empty());
    let name = text("ui_tz").unwrap_or_else(crate::setup::server_tz);
    let tz = jiff::tz::TimeZone::get(&name).unwrap_or(jiff::tz::TimeZone::UTC);
    (tz, name, text("ui_lang").unwrap_or_else(|| "tr".into()), text("brand").unwrap_or_else(|| "ServerPerimeter".into()))
}

pub enum Arg {
    S(String),
    F(f64),
    D(i64),
}

/// The `%` formatting of the message templates: `%s`, `%d`, `%.Nf`, `%+.Nf`, `%%`.
pub fn format(template: &str, args: &[Arg]) -> String {
    let (mut out, mut args, mut it) = (String::new(), args.iter(), template.chars().peekable());
    while let Some(c) = it.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let mut spec = String::new();
        while let Some(&n) = it.peek() {
            it.next();
            if n.is_ascii_alphabetic() || n == '%' {
                spec.push(n);
                break;
            }
            spec.push(n);
        }
        if spec == "%" {
            out.push('%');
            continue;
        }
        let plus = spec.starts_with('+');
        let digits = spec.split('.').nth(1).and_then(|d| d.trim_end_matches(char::is_alphabetic).parse::<usize>().ok());
        match (spec.chars().last(), args.next()) {
            (Some('f'), Some(Arg::F(v))) if plus => out.push_str(&format!("{:+.*}", digits.unwrap_or(6), v)),
            (Some('f'), Some(Arg::F(v))) => out.push_str(&format!("{:.*}", digits.unwrap_or(6), v)),
            (_, Some(Arg::D(v))) => out.push_str(&v.to_string()),
            (_, Some(Arg::S(v))) => out.push_str(v),
            (_, Some(Arg::F(v))) => out.push_str(&v.to_string()),
            (_, None) => {}
        }
    }
    out
}

/// 1234567 → "1.234.567" in Turkish, "1,234,567" otherwise.
pub fn grouped(v: i64, lang: &str) -> String {
    let digits = v.abs().to_string();
    let sep = if lang == "tr" { '.' } else { ',' };
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(sep);
        }
        out.push(c);
    }
    if v < 0 {
        out.insert(0, '-');
    }
    out
}

/// What the Telegram channel still lacks.
pub fn telegram_missing(db: &Db) -> Option<&'static str> {
    if db.setting("telegram_token").and_then(|t| t.as_str().map(str::is_empty)).unwrap_or(true) {
        return Some("Telegram token tanımlı değil");
    }
    let chat = db.setting("alerts").and_then(|a| a.get("chat_id").cloned());
    if chat.is_none_or(|c| c.is_null() || c == "") { Some("Telegram chat_id tanımlı değil") } else { None }
}

/// The language of what is sent out.
pub fn language(db: &Db) -> String {
    ui(db).2
}

pub async fn telegram(db: &Db, http: &reqwest::Client, text: &str) -> Result<(), String> {
    crate::telegram::post(db, http, text, None).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_templates() {
        let s = |v: &str| Arg::S(v.into());
        assert_eq!(format("Engellenen: %s (%%%.1f)%s", &[s("1.234"), Arg::F(12.345), s(" (+7%)")]), "Engellenen: 1.234 (%12.3) (+7%)");
        assert_eq!(format("Blocked: %s (%.1f%%)%s", &[s("1,234"), Arg::F(0.05), s("")]), "Blocked: 1,234 (0.1%)");
        assert_eq!(format("Ortalama yanıt süresi: %d ms", &[Arg::D(42)]), "Ortalama yanıt süresi: 42 ms");
        assert_eq!(format("%s: %.2f", &[s("a"), Arg::F(1.0)]), "a: 1.00");
        assert_eq!((grouped(1234567, "tr"), grouped(1234567, "en"), grouped(999, "tr"), grouped(0, "de"), grouped(1000, "de")), ("1.234.567".into(), "1,234,567".into(), "999".into(), "0".into(), "1,000".into()));
    }
}
