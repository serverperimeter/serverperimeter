//! Texts: `t("namespace.key")`, `tf("namespace.key", &[("name", &value)])`.
//! The files are web/src/locales/<lang>/<namespace>.json, joined at build time into one data file per language.
//! A plural is {"one": "…", "other": "…"} and is chosen by the value of `n`. A missing key falls back to the source
//! language (tr), then to the key itself.
use crate::dom::*;
use crate::json::{Jx, Value};
use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::fmt::Display;
use wasm_bindgen::{JsCast, JsValue};

pub const SOURCE: &str = "tr";

enum Text {
    One(String),
    Plural(HashMap<String, String>),
}
type Texts = HashMap<String, Text>;

thread_local! {
    static M: RefCell<(Texts, Texts)> = RefCell::default();
    static LANG: OnceCell<String> = const { OnceCell::new() };
    static LANGS: OnceCell<Vec<String>> = const { OnceCell::new() };
    static PLURAL: OnceCell<js_sys::Intl::PluralRules> = const { OnceCell::new() };
}

/// Languages of this build, sorted.
pub fn langs() -> Vec<String> {
    LANGS.with(|l| l.get().cloned().unwrap_or_default())
}
pub fn lang() -> String {
    LANG.with(|l| l.get().cloned().unwrap_or_else(|| SOURCE.into()))
}
pub fn locale() -> String {
    match lang().as_str() {
        "tr" => "tr-TR".into(),
        "en" => "en-GB".into(),
        "de" => "de-DE".into(),
        l => l.into(),
    }
}
/// `[locale]` as the Intl constructors want it.
pub fn locale_arr() -> js_sys::Array {
    js_sys::Array::of1(&locale().into())
}

fn flatten(pre: &str, o: &Value, out: &mut Texts) {
    for (k, v) in o.entries() {
        let key = format!("{pre}.{k}");
        match v {
            Value::Object(m) if !m.contains_key("other") => flatten(&key, v, out),
            Value::Object(m) => {
                out.insert(key, Text::Plural(m.iter().map(|(k, v)| (k.clone(), v.text())).collect()));
            }
            _ => {
                out.insert(key, Text::One(v.text()));
            }
        }
    }
}

async fn load(code: &str) -> Texts {
    let mut out = Texts::new();
    let v = body().data("v");
    if let Some(d) = crate::core::fetch_text(&format!("/static/dist/locales/{code}.json?v={v}")).await.and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
        for (ns, o) in d.entries() {
            flatten(ns, o, &mut out);
        }
    }
    out
}

pub async fn init() {
    let all: Vec<String> = env!("UI_LANGS").split(',').map(String::from).collect();
    let ok = |c: &String| all.contains(c);
    let nav: String = window().navigator().language().unwrap_or_default().chars().take(2).collect::<String>().to_lowercase();
    let want = ls_get("hpm.lang").filter(ok).or(Some(nav).filter(ok)).unwrap_or_else(|| if all.iter().any(|l| l == "en") { "en".into() } else { SOURCE.into() });
    let main = load(&want).await;
    let back = if want == SOURCE { Texts::new() } else { load(SOURCE).await };
    M.with_borrow_mut(|m| *m = (main, back));
    root().set("lang", &want);
    // the login page opens in the same language
    let _ = document().unchecked_ref::<web_sys::HtmlDocument>().set_cookie(&format!("hpm_lang={want};path=/;max-age=31536000;samesite=strict"));
    LANG.with(|l| l.set(want).ok());
    LANGS.with(|l| l.set(all).ok());
}

pub fn has(key: &str) -> bool {
    M.with_borrow(|(m, fb)| m.contains_key(key) || fb.contains_key(key))
}
pub fn t(key: &str) -> String {
    tf(key, &[])
}
pub fn tf(key: &str, p: &[(&str, &dyn Display)]) -> String {
    M.with_borrow(|(m, fb)| {
        let raw = match m.get(key).or_else(|| fb.get(key)) {
            None => return key.to_string(),
            Some(Text::One(s)) => s.as_str(),
            Some(Text::Plural(forms)) => {
                let n = p.iter().find(|x| x.0 == "n").and_then(|x| x.1.to_string().parse::<f64>().ok()).unwrap_or(0.0);
                let rule = PLURAL.with(|r| r.get_or_init(|| js_sys::Intl::PluralRules::new(&locale_arr(), &js_sys::Object::new())).select(n));
                let rule: String = JsValue::from(rule).as_string().unwrap_or_default();
                forms.get(&rule).or_else(|| forms.get("other")).map(String::as_str).unwrap_or(key)
            }
        };
        fill(raw, p)
    })
}
/// Replaces `{name}`; unknown names stay as they are.
fn fill(raw: &str, p: &[(&str, &dyn Display)]) -> String {
    if p.is_empty() || !raw.contains('{') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len() + 16);
    let mut rest = raw;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let end = rest.find('}');
        match end.and_then(|e| p.iter().find(|x| x.0 == &rest[1..e]).map(|x| (e, x.1))) {
            Some((e, v)) => {
                // an empty sum of floats is -0
                let v = v.to_string();
                out.push_str(if v == "-0" { "0" } else { &v });
                rest = &rest[e + 1..];
            }
            None => {
                out.push('{');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

pub fn set_lang(code: &str) {
    if code == lang() || !langs().iter().any(|l| l == code) {
        return;
    }
    ls_set("hpm.lang", code);
    let _ = window().location().reload();
}
/// Name of a language in that language: "Türkçe".
pub fn lang_name(code: &str) -> String {
    let n = display_name(code, "language", code).unwrap_or_else(|| code.into());
    let mut c = n.chars();
    c.next().map(|f| js_sys::JsString::from(f.to_string()).to_locale_upper_case(Some(code)).as_string().unwrap_or_default() + c.as_str()).unwrap_or_default()
}
/// `new Intl.DisplayNames([lang], {type}).of(code)`
pub fn display_name(lang: &str, kind: &str, code: &str) -> Option<String> {
    let intl = js_sys::Reflect::get(&js_sys::global(), &"Intl".into()).ok()?;
    let ctor: js_sys::Function = js_sys::Reflect::get(&intl, &"DisplayNames".into()).ok()?.dyn_into().ok()?;
    let o = js_sys::Object::new();
    js_sys::Reflect::set(&o, &"type".into(), &kind.into()).ok()?;
    let d = js_sys::Reflect::construct(&ctor, &js_sys::Array::of2(&js_sys::Array::of1(&lang.into()), &o)).ok()?;
    let of: js_sys::Function = js_sys::Reflect::get(&d, &"of".into()).ok()?.dyn_into().ok()?;
    of.call1(&d, &code.into()).ok()?.as_string()
}

#[cfg(test)]
mod tests {
    use super::fill;
    #[test]
    fn fills_known_names_only() {
        assert_eq!(fill("{n} istek, {x} {", &[("n", &5)]), "5 istek, {x} {");
        assert_eq!(fill("{n} istek", &[("n", &[0f64; 0].iter().sum::<f64>())]), "0 istek");
    }
}
