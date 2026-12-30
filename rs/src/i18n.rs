//! Language of a request and translation of server messages. Messages are written in the source language (Turkish);
//! `locales/<lang>.json` maps them to other languages. The error code is derived from the source text, so it is
//! the same in every language.

use axum::http::{header, HeaderMap};
use regex::Regex;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use crate::lock::Mutex;
use std::sync::LazyLock;

pub const SOURCE: &str = "tr";
/// Answers larger than this (raw request dumps) are not translated.
pub const LOCALIZE_MAX: usize = 1_500_000;

/// A placeholder in a message: `%%`, `%s`, `%d`, `%r`, `%.1f`, `%3d`.
static HOLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"%%|%[sdr]|%\.\d+f|%\d*d").expect("pattern"));
static SEPARATOR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r", |; | · ").expect("pattern"));

/// Fields whose value is data, not prose: keys, identifiers, what the visitor sent, codes the interface branches on.
const SKIP_KEYS: &[&str] = &[
    // a message already written in the language of the notifications
    "preview",
    "ip", "value", "host", "path", "query", "ua", "fp", "asn", "asn_name", "cc", "id", "key", "name", "url", "ref", "method", "rdns", "pattern", "user", "db",
    "sql", "kind", "action", "act", "day", "tags", "cat", "sub", "fam", "bot", "claimed", "mode", "role", "tz", "lang", "brand", "duration", "source", "scope",
    "status", "state", "type", "lvl", "level", "basis", "coverage", "via", "step", "verdict", "code", "result_code", "value_code", "final_code", "winner_code",
    "verdict_code", "health_code", "why_code", "why_value", "reason_code", "dc_source_code", "kind_code", "kind_name", "group_code", "basis_code", "parser_code",
    "status_code", "scope_code", "how_codes", "step_code", "sus", "fams", "families", "cats", "subtype", "svc", "svcs",
];

fn skip(key: &str) -> bool {
    SKIP_KEYS.contains(&key)
}

struct Pattern {
    rx: Regex,
    source: String,
    target: String,
}

/// One language: messages without placeholders, and patterns for those with.
pub struct Catalog {
    exact: HashMap<String, String>,
    /// by the first four characters before the first placeholder
    by_head: HashMap<String, Vec<usize>>,
    /// patterns that start with a placeholder
    open: Vec<usize>,
    patterns: Vec<Pattern>,
    memo: Mutex<HashMap<String, Option<String>>>,
}

pub struct Catalogs(HashMap<String, Catalog>);

fn pattern_of(source: &str) -> Option<Regex> {
    let mut rx = String::from("(?s)^");
    let mut at = 0;
    for h in HOLE.find_iter(source) {
        rx.push_str(&regex::escape(&source[at..h.start()]));
        rx.push_str(match h.as_str() {
            "%%" => "%",
            "%s" | "%r" => "(.*?)",
            _ => r"(-?[\d.,]+)",
        });
        at = h.end();
    }
    rx.push_str(&regex::escape(&source[at..]));
    rx.push('$');
    Regex::new(&rx).ok()
}

impl Catalog {
    pub fn new(raw: HashMap<String, String>) -> Catalog {
        let mut c = Catalog { exact: HashMap::new(), by_head: HashMap::new(), open: Vec::new(), patterns: Vec::new(), memo: Mutex::default() };
        let mut with_holes = Vec::new();
        for (k, v) in raw {
            if k.contains('%') {
                with_holes.push((k, v));
            } else {
                c.exact.insert(k, v);
            }
        }
        // the more specific pattern first; equal lengths in a fixed order
        with_holes.sort_by(|a, b| b.0.chars().count().cmp(&a.0.chars().count()).then_with(|| a.0.cmp(&b.0)));
        for (source, target) in with_holes {
            let Some(rx) = pattern_of(&source) else { continue };
            let head: String = HOLE.split(&source).next().unwrap_or("").chars().collect();
            let i = c.patterns.len();
            if head.chars().count() >= 4 {
                c.by_head.entry(head.chars().take(4).collect()).or_default().push(i);
            } else {
                c.open.push(i);
            }
            c.patterns.push(Pattern { rx, source, target });
        }
        c
    }

    fn candidates<'a>(&'a self, v: &str) -> impl Iterator<Item = &'a Pattern> {
        let head: String = v.chars().take(4).collect();
        self.by_head.get(&head).into_iter().flatten().chain(&self.open).map(|i| &self.patterns[*i])
    }

    fn fill(&self, p: &Pattern, v: &str, depth: usize) -> Option<String> {
        let m = p.rx.captures(v)?;
        let mut groups = m.iter().skip(1).map(|g| g.map_or("", |g| g.as_str()));
        Some(
            HOLE.replace_all(&p.target, |h: &regex::Captures| {
                if &h[0] == "%%" {
                    "%".to_string()
                } else {
                    // a captured value that is itself in the catalog (a field name, say) is translated too
                    groups.next().map_or(String::new(), |g| self.text(g, depth + 1).unwrap_or_else(|| g.to_string()))
                }
            })
            .into_owned(),
        )
    }

    /// The text in this language: exact entry, then a pattern, then the parts between ", ", "; " and " · ".
    fn text(&self, v: &str, depth: usize) -> Option<String> {
        if let Some(t) = self.exact.get(v) {
            return Some(t.clone());
        }
        if depth > 3 || v.chars().count() > 400 {
            return None;
        }
        if let Some(hit) = self.memo.lock().unwrap_or_else(|e| e.into_inner()).get(v) {
            return hit.clone();
        }
        let mut t = self.candidates(v).find_map(|p| self.fill(p, v, depth));
        if t.is_none() && SEPARATOR.is_match(v) {
            let mut out = String::new();
            let (mut at, mut any) = (0, false);
            for sep in SEPARATOR.find_iter(v).map(|m| (m.start(), m.end())).chain([(v.len(), v.len())]) {
                let part = &v[at..sep.0];
                match self.text(part, depth + 1) {
                    Some(tr) => {
                        any = true;
                        out.push_str(&tr);
                    }
                    None => out.push_str(part),
                }
                out.push_str(&v[sep.0..sep.1]);
                at = sep.1;
            }
            t = any.then_some(out);
        }
        let mut memo = self.memo.lock().unwrap_or_else(|e| e.into_inner());
        if memo.len() > 50_000 {
            memo.clear();
        }
        memo.insert(v.to_string(), t.clone());
        t
    }

    /// Translates the prose in a JSON answer in place. Items of a list are judged by the field that holds the list.
    pub fn localize(&self, o: &mut Value, depth: usize, parent: Option<&str>) {
        if depth > 8 {
            return;
        }
        let one = |key: Option<&str>, v: &mut Value, parent: Option<&str>| match v {
            Value::String(s) => {
                let n = s.chars().count();
                if n < 3 || n > 400 || key.is_some_and(skip) || (s.is_ascii() && !s.contains(' ')) {
                    return;
                }
                if let Some(t) = self.text(s, 0) {
                    *s = t;
                }
            }
            Value::Object(_) | Value::Array(_) => self.localize(v, depth + 1, parent),
            _ => {}
        };
        match o {
            Value::Array(items) => {
                if parent.is_some_and(skip) {
                    return;
                }
                for v in items {
                    one(None, v, parent);
                }
            }
            Value::Object(map) => {
                for (k, v) in map.iter_mut() {
                    one(Some(k), v, Some(k));
                }
            }
            _ => {}
        }
    }
}

pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|kv| {
        let (k, v) = kv.trim().split_once('=')?;
        (k == name).then_some(v)
    })
}

/// The best language of `Accept-Language` among `have`: highest quality first, exact tag or its primary part.
pub fn accepted<'a>(headers: &HeaderMap, have: &[&'a str]) -> Option<&'a str> {
    let raw = headers.get(header::ACCEPT_LANGUAGE)?.to_str().ok()?;
    let mut tags: Vec<(f32, &str)> = raw
        .split(',')
        .filter_map(|t| {
            let mut p = t.trim().split(';');
            let tag = p.next()?.trim();
            let q = p.find_map(|x| x.trim().strip_prefix("q=")?.parse::<f32>().ok()).unwrap_or(1.0);
            (!tag.is_empty() && q > 0.0).then_some((q, tag))
        })
        .collect();
    tags.sort_by(|a, b| b.0.total_cmp(&a.0));
    tags.iter().find_map(|(_, tag)| {
        let primary = tag.split('-').next().unwrap_or(tag);
        have.iter().copied().find(|h| h.eq_ignore_ascii_case(tag) || h.eq_ignore_ascii_case(primary))
    })
}

pub fn code_of(source: &str) -> String {
    format!("E{:08x}", crc32fast::hash(source.as_bytes()))
}

impl Catalogs {
    pub fn load(dir: &Path) -> Catalogs {
        let mut all = HashMap::new();
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            let (Some(lang), Some("json")) = (p.file_stem().and_then(|s| s.to_str()), p.extension().and_then(|s| s.to_str())) else { continue };
            match std::fs::read_to_string(&p).ok().and_then(|s| serde_json::from_str::<HashMap<String, String>>(&s).ok()) {
                Some(c) => {
                    all.insert(lang.to_string(), Catalog::new(c));
                }
                None => eprintln!("serverperimeter: translation catalog not readable: {}", p.display()),
            }
        }
        Catalogs(all)
    }

    fn known(&self, lang: &str) -> bool {
        lang == SOURCE || self.0.contains_key(lang)
    }

    /// `X-SP-Lang`, then the `hpm_lang` cookie, then `Accept-Language`, then the source language.
    pub fn request_lang(&self, headers: &HeaderMap) -> String {
        for v in [headers.get("x-sp-lang").and_then(|v| v.to_str().ok()), cookie(headers, "hpm_lang")] {
            let lang: String = v.unwrap_or("").chars().take(2).collect::<String>().to_ascii_lowercase();
            if lang.len() == 2 && lang.bytes().all(|b| b.is_ascii_lowercase()) && self.known(&lang) {
                return lang;
            }
        }
        let mut have: Vec<&str> = vec![SOURCE];
        let mut rest: Vec<&str> = self.0.keys().map(String::as_str).collect();
        rest.sort_unstable();
        have.extend(rest);
        accepted(headers, &have).unwrap_or(SOURCE).to_string()
    }

    /// A message template (with `%s` holes) in `lang`, for texts this program writes itself.
    pub fn template<'a>(&'a self, source: &'a str, lang: &str) -> &'a str {
        let Some(c) = self.0.get(lang) else { return source };
        c.exact.get(source).or_else(|| c.patterns.iter().find(|p| p.source == source).map(|p| &p.target)).map_or(source, String::as_str)
    }

    /// A finished source text whose template is not at hand (a reason, a title) in `lang`, piece by piece where the
    /// catalog knows only the pieces; what it does not know stays.
    pub fn prose(&self, msg: &str, lang: &str) -> String {
        self.0.get(lang).filter(|_| lang != SOURCE).and_then(|c| c.text(msg, 0)).unwrap_or_else(|| msg.to_string())
    }

    /// A message without placeholders in `lang`; the source text when the catalog has no entry.
    pub fn text<'a>(&'a self, msg: &'a str, lang: &str) -> &'a str {
        self.0.get(lang).and_then(|c| c.exact.get(msg)).map_or(msg, String::as_str)
    }

    /// A message in `lang`, and the source message or pattern it came from (the error code is derived from that).
    pub fn translate(&self, msg: &str, lang: &str) -> (String, String) {
        let Some(c) = self.0.get(lang).filter(|_| lang != SOURCE) else {
            // the text stays; the pattern is looked up in any catalog so that the code does not depend on the language
            let template = self.0.get("en").filter(|c| !c.exact.contains_key(msg)).and_then(|c| c.patterns.iter().find(|p| p.rx.is_match(msg)).map(|p| p.source.clone()));
            return (msg.to_string(), template.unwrap_or_else(|| msg.to_string()));
        };
        if let Some(t) = c.exact.get(msg) {
            return (t.clone(), msg.to_string());
        }
        c.candidates(msg).find_map(|p| Some((c.fill(p, msg, 0)?, p.source.clone()))).unwrap_or_else(|| (msg.to_string(), msg.to_string()))
    }

    /// Prepares a JSON answer for the language of the request: an `err` message is translated and gets its code in
    /// every language; other prose only outside the source language and below the size limit.
    pub fn finish(&self, v: &mut Value, lang: &str, size: usize) {
        if let Some(o) = v.as_object_mut() {
            if let Some(err) = o.get("err").and_then(|e| e.as_str()).filter(|_| size <= 8192).map(str::to_string) {
                let (text, template) = self.translate(&err, lang);
                o.insert("err".into(), text.into());
                o.insert("err_code".into(), code_of(&template).into());
            }
        }
        if size <= LOCALIZE_MAX {
            if let Some(c) = self.0.get(lang).filter(|_| lang != SOURCE) {
                c.localize(v, 0, None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.append(*k, v.parse().unwrap());
        }
        m
    }

    #[test]
    fn error_code_is_stable() {
        assert_eq!(code_of("Oturum gerekli."), "E2dcfa507");
        assert_eq!(code_of("Bu işlem için yetkiniz yok."), "E235c049f");
    }

    #[test]
    fn language_order() {
        let c = Catalogs(HashMap::from([("en".to_string(), Catalog::new(HashMap::new())), ("de".to_string(), Catalog::new(HashMap::new()))]));
        assert_eq!(c.request_lang(&h(&[("cookie", "a=1; hpm_lang=de"), ("accept-language", "en")])), "de");
        assert_eq!(c.request_lang(&h(&[("x-sp-lang", "en"), ("cookie", "hpm_lang=de")])), "en");
        assert_eq!(c.request_lang(&h(&[("cookie", "hpm_lang=fr"), ("accept-language", "fr;q=0.9, en-GB;q=0.8, de;q=0.1")])), "en");
        assert_eq!(c.request_lang(&h(&[("accept-language", "fr")])), "tr");
        assert_eq!(c.request_lang(&h(&[])), "tr");
    }

    fn english() -> Catalogs {
        let raw = [
            ("Oturum gerekli.", "Sign-in required."),
            ("geçersiz ağ: %s", "invalid network: %s"),
            ("%s sayı olmalı", "%s must be a number"),
            ("eşik", "threshold"),
            ("%d istek, %%%d hata", "%d requests, %d%% errors"),
            ("kural eklendi", "rule added"),
            ("süre doldu", "expired"),
        ];
        Catalogs(HashMap::from([("en".to_string(), Catalog::new(raw.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()))]))
    }

    #[test]
    fn messages_with_placeholders() {
        let c = english();
        assert_eq!(c.translate("geçersiz ağ: 10.0.0.0/33", "en"), ("invalid network: 10.0.0.0/33".into(), "geçersiz ağ: %s".into()));
        assert_eq!(c.translate("eşik sayı olmalı", "en").0, "threshold must be a number", "a captured value from the catalog is translated too");
        assert_eq!(c.translate("12 istek, %3 hata", "en").0, "12 requests, 3% errors");
        assert_eq!(c.translate("bilinmeyen", "en"), ("bilinmeyen".into(), "bilinmeyen".into()));
        assert_eq!(c.translate("geçersiz ağ: x", "tr"), ("geçersiz ağ: x".into(), "geçersiz ağ: %s".into()), "the code comes from the pattern in every language");
        assert_eq!(code_of(&c.translate("geçersiz ağ: x", "tr").1), code_of(&c.translate("geçersiz ağ: y", "en").1));
    }

    #[test]
    fn answers_are_translated_in_place() {
        let c = english();
        let mut v = serde_json::json!({
            "err": "geçersiz ağ: 1.2.3.4/40", "note": "kural eklendi; süre doldu", "name": "kural eklendi", "tags": ["süre doldu"],
            "items": [{"why": "süre doldu", "host": "süre doldu"}, "kural eklendi"], "short": "ab", "token": "kural-eklendi", "n": 3,
        });
        let before = v.clone();
        c.finish(&mut v, "en", 200);
        assert_eq!(
            v,
            serde_json::json!({
                "err": "invalid network: 1.2.3.4/40", "note": "rule added; expired", "name": "kural eklendi", "tags": ["süre doldu"],
                "items": [{"why": "expired", "host": "süre doldu"}, "rule added"], "short": "ab", "token": "kural-eklendi", "n": 3,
                "err_code": code_of("geçersiz ağ: %s"),
            })
        );
        let mut tr = before.clone();
        c.finish(&mut tr, "tr", 200);
        assert_eq!((tr["note"].clone(), tr["err_code"].clone()), (before["note"].clone(), serde_json::json!(code_of("geçersiz ağ: %s"))));
        let mut big = before.clone();
        c.finish(&mut big, "en", LOCALIZE_MAX + 1);
        assert_eq!(big, before, "too large: left as it is");
    }

    #[test]
    fn cookies_split_over_several_fields() {
        let m = h(&[("cookie", "hpm_lang=en"), ("cookie", "hpm=abc")]);
        assert_eq!(cookie(&m, "hpm"), Some("abc"));
        assert_eq!(cookie(&m, "hp"), None);
    }
}
