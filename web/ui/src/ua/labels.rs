//! Shown names of UA categories, AI subtypes, families and suspicion marks. The values themselves are identifiers of the
//! server (rules, filters, history) and stay as they are; a value without a translation is shown unchanged.
use crate::i18n::{has, t, tf};

pub const AI_CAT: &str = "AI botu";
pub const BROWSER_CAT: &str = "tarayıcı";
pub const FAKE_CAT: &str = "sahte tarayıcı";
/// Suffix the server adds to a family name that is already taken.
const SIMILAR: &str = " (benzer ad)";

fn slug(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.to_lowercase().chars() {
        let c = match c {
            'ç' => 'c',
            'ğ' => 'g',
            'ı' => 'i',
            'ö' => 'o',
            'ş' => 's',
            'ü' => 'u',
            c => c,
        };
        if c.is_ascii_alphanumeric() {
            out.push(c)
        } else if !out.is_empty() && !out.ends_with('_') {
            out.push('_')
        }
    }
    if out.ends_with('_') {
        out.pop();
    }
    out
}
fn label(ns: &str, v: &str, miss: &str) -> String {
    let k = format!("ua.{ns}.{}", slug(v));
    if has(&k) { t(&k) } else { miss.into() }
}
pub fn cat_label(c: &str) -> String {
    label("cat", c, c)
}
pub fn sub_label(s: &str) -> String {
    label("sub", s, s)
}
pub fn cat_desc(c: &str) -> String {
    label("cat_desc", c, "")
}
pub fn sub_desc(s: &str) -> String {
    label("sub_desc", s, "")
}
pub fn fam_label(f: &str) -> String {
    match f.strip_suffix(SIMILAR) {
        Some(v) => tf("ua.fam_similar", &[("v", &v)]),
        None => label("fam", f, f),
    }
}
pub fn sus_label(s: &str) -> String {
    t(match s {
        "tarama" => "live.sus.scan",
        "enjeksiyon" => "live.sus.injection",
        "boş UA" => "live.sus.empty_ua",
        "araç" => "live.sus.tool",
        _ => return s.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::slug;
    #[test]
    fn slugs_match_the_translation_keys() {
        for (v, k) in [("kütüphane/araç", "kutuphane_arac"), ("AI (diğer)", "ai_diger"), ("boş", "bos"), ("(x)", "x")] {
            assert_eq!(slug(v), k);
        }
    }
}
