//! What a user agent is: its family, its category, its version, and what is odd about it.
//!
//! The first step that fits decides: nothing sent → the table (`ua_table`) → without a sign of a program, a browser or a
//! forged browser → the catalogue of crawlers (ai.robots.txt and crawler-user-agents, fetched once a day into
//! `uacatalog.json`; the last copy stays when they cannot be fetched) → any other sign of a program ("diğer bot", named
//! after what the user agent calls itself) → unknown.
//!
//! The rules (`ua_rules`) are built from the same steps. Where a catalogue entry overlaps an earlier step, that shows in
//! the known user agents (`Corpus`: the examples of the catalogue and what the traffic brought).
//!
//! The expressions are written for HAProxy (PCRE) and for ASCII letters and digits; `compile` makes the same of them here.

use crate::collector::Sym;
use crate::lock::Mutex;
use crate::ua_table::{BROWSERS, FORGED, GENERIC, TABLE};
use crate::App;
use fancy_regex::Regex;
use indexmap::IndexMap;
use memchr::memmem::Finder;
use serde_json::Value;
use sha1::{Digest, Sha1};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, LazyLock, OnceLock};

pub const CATS: [&str; 16] = [
    "tarayıcı", "arama motoru", "reklam", "sosyal önizleme", "AI botu", "AI ajan/MCP", "SEO aracı", "pazarlama/veri", "feed okuyucu", "izleme/uptime", "kütüphane/araç",
    "uygulama içi tarayıcı", "sahte tarayıcı", "diğer bot", "boş", "bilinmeyen",
];
pub const SUBTYPES: [&str; 4] = ["AI eğitim", "AI arama", "AI asistan", "AI (diğer)"];
const BOT_CATS: [&str; 11] =
    ["arama motoru", "reklam", "sosyal önizleme", "AI botu", "AI ajan/MCP", "SEO aracı", "pazarlama/veri", "feed okuyucu", "izleme/uptime", "kütüphane/araç", "diğer bot"];
/// The blocks of the table and of the catalogue, in this order.
const ORDER: [&str; 12] = [
    "arama motoru", "reklam", "sosyal önizleme", "AI botu", "AI ajan/MCP", "SEO aracı", "pazarlama/veri", "feed okuyucu", "izleme/uptime", "uygulama içi tarayıcı",
    "kütüphane/araç", "diğer bot",
];
pub const EMPTY_FAM: &str = "Boş UA";
/// Added to a name taken from a user agent when a known family is called the same.
pub const SAME_NAME: &str = " (benzer ad)";
pub const SCANNER: &str = "Güvenlik tarayıcı";
const HEADLESS: [&str; 3] = ["Headless Chrome", "PhantomJS", "Puppeteer/Playwright"];
const CHROMIUM: [&str; 12] = ["Chrome", "Edge", "Opera", "Samsung Internet", "Yandex Browser", "Vivaldi", "Huawei Browser", "MIUI Browser", "QQ Browser", "Silk", "UC Browser", "DuckDuckGo"];
/// A version below this is old.
const OLD_MAJOR: [(&str, i64); 10] = [
    ("Chrome", 100), ("Firefox", 90), ("Edge", 100), ("Opera", 85), ("Samsung Internet", 15), ("Yandex Browser", 21), ("Safari", 13), ("IE", 100_000), ("UC Browser", 13),
    ("Opera Mini", 50),
];

/// Numbers of the steps: the table from 0, the browsers, the forged browsers, the catalogue, the rest.
pub const ST_BROWSER: i64 = TABLE.len() as i64;
pub const ST_FORGED: i64 = ST_BROWSER + BROWSERS.len() as i64;
pub const ST_CATALOG: i64 = ST_FORGED + FORGED.len() as i64;
pub const ST_GENERIC: i64 = 1_000_000;
pub const ST_UNKNOWN: i64 = 1_000_001;
const ST_EMPTY: i64 = -1;

const FILE: &str = "uacatalog.json";
const SOURCES: [(&str, &str); 2] = [
    ("robots", "https://raw.githubusercontent.com/ai-robots-txt/ai.robots.txt/main/robots.json"),
    ("crawlers", "https://raw.githubusercontent.com/monperrus/crawler-user-agents/master/crawler-user-agents.json"),
];
const FETCH_EVERY: f64 = 86400.0;
const PARSED: usize = 200_000;
const CORPUS: usize = 300_000;

const TAG_CAT: [(&str, &str); 12] = [
    ("ai-crawler", "AI botu"), ("advertising", "reklam"), ("social-preview", "sosyal önizleme"), ("feed-reader", "feed okuyucu"), ("search-engine", "arama motoru"), ("seo", "SEO aracı"),
    ("monitoring", "izleme/uptime"), ("scanner", "kütüphane/araç"), ("browser-automation", "kütüphane/araç"), ("http-library", "kütüphane/araç"), ("archiver", "diğer bot"),
    ("academic", "diğer bot"),
];

/// A catalogue entry that fits one of these is not taken: visitors would pass for crawlers.
const VISITORS: [&str; 12] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:150.0) Gecko/20100101 Firefox/150.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:150.0) Gecko/20100101 Firefox/150.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36 Edg/150.0.0.0",
    "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/28.0 Chrome/130.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/150.0.0.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 13; SM-A515F Build/TP1A; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/150.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36 OPR/120.0.0.0",
];
/// Always among the known user agents, beside `VISITORS`.
const EXAMPLES: [&str; 9] = [
    "Mozilla/5.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36",
    "Mozilla/5.0 (compatible; XyzBot/1.0; +http://xyz.example/bot)",
    "python-requests/2.31.0",
    "curl/8.5.0",
    "Go-http-client/2.0",
    "Dalvik/2.1.0 (Linux; U; Android 9.0; ZTE BA520 Build/MRA58K)",
    "node",
];

pub fn is_bot(cat: &str) -> bool {
    BOT_CATS.contains(&cat)
}

pub fn is_chromium(fam: &str) -> bool {
    CHROMIUM.contains(&fam)
}

pub fn old_below(fam: &str) -> Option<i64> {
    OLD_MAJOR.iter().find(|(f, _)| *f == fam).map(|(_, v)| *v)
}

pub fn is_old(fam: &str, major: Option<i64>) -> bool {
    major.is_some_and(|v| old_below(fam).is_some_and(|o| v < o))
}

pub fn table_index(fam: &str) -> Option<usize> {
    static AT: LazyLock<HashMap<&str, usize>> = LazyLock::new(|| TABLE.iter().enumerate().map(|(i, s)| (s.0, i)).collect());
    AT.get(fam).copied()
}

pub fn browser_index(fam: &str) -> Option<usize> {
    BROWSERS.iter().position(|b| b.0 == fam)
}

pub fn forged_index(fam: &str) -> Option<usize> {
    FORGED.iter().position(|b| b.0 == fam)
}

/// Names a crawler of the catalogue cannot have.
fn reserved(name: &str) -> bool {
    name == EMPTY_FAM || browser_index(name).is_some() || forged_index(name).is_some()
}

// ---------- expressions ----------

/// The expression as the engine here reads it the way PCRE reads the original: `\d`, `\w`, `\s` are ASCII, `\<` and
/// `\>` are the characters themselves, and a `[` inside a class is no class of its own.
fn ascii(rx: &str) -> String {
    let mut out = String::with_capacity(rx.len() + 16);
    let mut it = rx.chars().peekable();
    let mut class = false;
    while let Some(c) = it.next() {
        match c {
            '\\' => {
                let Some(n) = it.next() else {
                    out.push('\\');
                    break;
                };
                let set = match n {
                    'd' | 'D' => "0-9",
                    'w' | 'W' => "0-9A-Za-z_",
                    's' | 'S' => " \\t\\n\\r\\x0b\\x0c",
                    _ => "",
                };
                if !set.is_empty() && !(class && n.is_ascii_uppercase()) {
                    match (class, n.is_ascii_uppercase()) {
                        (true, _) => out.push_str(set),
                        (_, not) => {
                            out.push_str(if not { "[^" } else { "[" });
                            out.push_str(set);
                            out.push(']');
                        }
                    }
                } else if n == '<' || n == '>' {
                    out.push(n);
                } else if n == 'Z' && !class {
                    out.push_str("\\z");
                } else {
                    out.push('\\');
                    out.push(n);
                }
            }
            '[' if class => out.push_str("\\["),
            '&' | '~' if class => {
                out.push('\\');
                out.push(c);
            }
            '[' => {
                class = true;
                out.push('[');
                if it.next_if_eq(&'^').is_some() {
                    out.push('^');
                }
                if it.next_if_eq(&']').is_some() {
                    out.push_str("\\]");
                }
            }
            ']' if class => {
                class = false;
                out.push(']');
            }
            _ => out.push(c),
        }
    }
    out
}

pub fn compile(rx: &str) -> Result<Regex, String> {
    fancy_regex::RegexBuilder::new(&ascii(rx)).backtrack_limit(5_000_000).build().map_err(|e| e.to_string())
}

fn fixed(rx: &str) -> regex::Regex {
    regex::Regex::new(rx).expect("a fixed expression")
}

/// The alternatives of an expression at the top level.
fn alternatives(rx: &str) -> Vec<String> {
    let (mut out, mut cur, mut depth, mut class) = (Vec::new(), String::new(), 0i32, false);
    let mut it = rx.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            cur.push(c);
            cur.extend(it.next());
            continue;
        }
        if class {
            class = c != ']';
        } else {
            match c {
                '[' => class = true,
                '(' => depth += 1,
                ')' => depth -= 1,
                '|' if depth == 0 => {
                    out.push(std::mem::take(&mut cur));
                    continue;
                }
                _ => {}
            }
        }
        cur.push(c);
    }
    out.push(cur);
    out
}

/// The text every match of an alternative starts with, in lower case; empty when there is none.
fn leading_text(alt: &str) -> String {
    let a: Vec<char> = alt.chars().collect();
    let at = |i: usize| a.get(i).copied();
    let mut i = 0;
    // assertions of no width at the start
    loop {
        match (at(i), at(i + 1), at(i + 2)) {
            (Some('\\'), Some('b'), _) => i += 2,
            (Some('^'), ..) => i += 1,
            (Some('('), Some('?'), Some('<')) => {
                let mut depth = 0;
                while let Some(c) = at(i) {
                    i += 1;
                    match c {
                        '\\' => i += 1,
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => break,
        }
    }
    let mut out = String::new();
    while let Some(c) = at(i) {
        let (ch, step) = if c == '\\' {
            match at(i + 1) {
                Some('x') => match (at(i + 2).and_then(|h| h.to_digit(16)), at(i + 3).and_then(|l| l.to_digit(16))) {
                    (Some(h), Some(l)) => (char::from((h * 16 + l) as u8), 4),
                    _ => break,
                },
                Some(n) if !n.is_alphanumeric() => (n, 2),
                _ => break,
            }
        } else if ".^$*+?{}[]()|".contains(c) {
            break;
        } else {
            (c, 1)
        };
        if matches!(at(i + step), Some('?' | '*' | '{')) {
            break;
        }
        out.push(ch.to_ascii_lowercase());
        i += step;
    }
    out
}

/// Texts one of which is in every user agent the expression fits; `None` when one is too short to tell.
fn hints(rx: &str) -> Option<Vec<Finder<'static>>> {
    let texts: BTreeSet<String> = alternatives(rx).iter().map(|a| leading_text(a)).collect();
    texts.iter().all(|t| t.chars().count() >= 3).then(|| texts.iter().map(|t| Finder::new(t.as_bytes()).into_owned()).collect())
}

fn hinted(hints: &Option<Vec<Finder<'static>>>, low: &str) -> bool {
    hints.as_ref().is_none_or(|h| h.iter().any(|f| f.find(low.as_bytes()).is_some()))
}

/// One step of the table or the catalogue.
pub struct Stage {
    pub i: i64,
    pub fam: String,
    pub cat: &'static str,
    pub sub: Option<&'static str>,
    rx: String,
    any_case: bool,
    compiled: OnceLock<Option<Regex>>,
    hints: Option<Vec<Finder<'static>>>,
}

impl Stage {
    fn new(i: i64, fam: String, cat: &'static str, sub: Option<&'static str>, rx: String, any_case: bool) -> Stage {
        let hints = hints(&rx);
        Stage { i, fam, cat, sub, rx, any_case, compiled: OnceLock::new(), hints }
    }

    /// The expression as part of a larger one.
    pub fn group(&self) -> String {
        group(&self.rx, self.any_case)
    }

    /// `low`: the user agent in lower case. The end of the match.
    fn find(&self, ua: &str, low: &str) -> Option<usize> {
        if !hinted(&self.hints, low) {
            return None;
        }
        self.compiled.get_or_init(|| compile(&self.group()).ok()).as_ref()?.find(ua).ok()?.map(|m| m.end())
    }
}

fn group(rx: &str, any_case: bool) -> String {
    format!("{}{rx})", if any_case { "(?i:" } else { "(?:" })
}

pub static STAGES: LazyLock<Vec<Stage>> =
    LazyLock::new(|| TABLE.iter().enumerate().map(|(i, (fam, cat, rx, sub, _))| Stage::new(i as i64, fam.to_string(), cat, *sub, rx.to_string(), true)).collect());

struct Browser {
    fam: &'static str,
    rx: Regex,
    version: Regex,
    hints: Option<Vec<Finder<'static>>>,
}

static BROWSER: LazyLock<Vec<Browser>> = LazyLock::new(|| {
    BROWSERS
        .iter()
        .map(|(fam, rx, before)| Browser {
            fam,
            rx: compile(&group(rx, true)).expect("a browser"),
            version: compile(&format!("(?i:{before}(\\d+))")).expect("a version"),
            hints: hints(rx),
        })
        .collect()
});
static FORGED_RX: LazyLock<Vec<(&str, Option<regex::Regex>)>> = LazyLock::new(|| FORGED.iter().map(|(f, rx)| (*f, rx.map(|r| fixed(&format!("(?i){r}"))))).collect());
static GENERIC_RX: LazyLock<regex::Regex> = LazyLock::new(|| fixed(&format!("(?i){GENERIC}")));

// ---------- the catalogue ----------

#[derive(Default, Clone)]
pub struct Meta {
    pub operator: Option<String>,
    pub url: Option<String>,
    pub desc: Option<String>,
    pub source: Option<&'static str>,
}

impl Meta {
    /// Takes over what is not known yet.
    fn fill(&mut self, m: &Meta) {
        for (have, new) in [(&mut self.operator, &m.operator), (&mut self.url, &m.url), (&mut self.desc, &m.desc)] {
            if have.is_none() {
                have.clone_from(new);
            }
        }
        self.source = self.source.or(m.source);
    }
}

/// The user agents seen so far: the step that decided, and for each step of the catalogue all it fits.
#[derive(Default)]
pub struct Corpus {
    pub step: HashMap<Sym, i64>,
    pub fits: HashMap<i64, HashSet<Sym>>,
}

#[derive(Default)]
pub struct Catalog {
    pub stages: Vec<Stage>,
    pub by_fam: HashMap<String, Vec<usize>>,
    pub meta: IndexMap<String, Meta>,
    /// goes up with every catalogue loaded
    pub version: u64,
    pub updated: Option<f64>,
    pub corpus: Mutex<Corpus>,
}

impl Catalog {
    pub fn add_known(&self, uas: impl IntoIterator<Item = Sym>) {
        let new: Vec<Sym> = {
            let c = self.corpus.lock().unwrap_or_else(|e| e.into_inner());
            uas.into_iter().filter(|u| !c.step.contains_key(u)).take(CORPUS.saturating_sub(c.step.len())).collect()
        };
        // looked at without the lock
        let looked: Vec<(Sym, i64, Vec<i64>)> = new
            .into_iter()
            .map(|u| {
                let low = u.to_ascii_lowercase();
                let fits = self.stages.iter().filter(|s| s.find(&u, &low).is_some()).map(|s| s.i).collect();
                let step = self.classify(&u).step;
                (u, step, fits)
            })
            .collect();
        let mut c = self.corpus.lock().unwrap_or_else(|e| e.into_inner());
        for (u, step, fits) in looked {
            for i in fits {
                c.fits.entry(i).or_default().insert(u.clone());
            }
            c.step.insert(u, step);
        }
    }

    fn classify(&self, ua: &str) -> Kind {
        let kind = |fam: &str, cat, major, sub, step| Kind { fam: fam.to_string(), cat, major, sub, step };
        if ua.is_empty() || ua == "-" {
            return kind(EMPTY_FAM, "boş", None, None, ST_EMPTY);
        }
        let low = ua.to_ascii_lowercase();
        for s in STAGES.iter() {
            if let Some(end) = s.find(ua, &low) {
                return kind(&s.fam, s.cat, version_at(&ua[end..]), s.sub, s.i);
            }
        }
        let program = GENERIC_RX.is_match(ua);
        if !program {
            for (k, b) in BROWSER.iter().enumerate() {
                if hinted(&b.hints, &low) && b.rx.is_match(ua).unwrap_or(false) {
                    let v = b.version.captures(ua).ok().flatten().and_then(|c| c.get(1).map(|v| v.as_str().parse().unwrap_or(i64::MAX)));
                    return kind(b.fam, "tarayıcı", v, None, ST_BROWSER + k as i64);
                }
            }
            if ua.starts_with("Mozilla/") {
                if let Some(k) = FORGED_RX.iter().position(|(_, rx)| rx.as_ref().is_none_or(|r| r.is_match(ua))) {
                    return kind(FORGED_RX[k].0, "sahte tarayıcı", None, None, ST_FORGED + k as i64);
                }
            }
        }
        if let Some(s) = self.stages.iter().find(|s| s.find(ua, &low).is_some()) {
            return kind(&s.fam, s.cat, None, s.sub, s.i);
        }
        let mut name = own_name(ua);
        if table_index(&name).is_some() || reserved(&name) || self.by_fam.contains_key(&name) {
            name.push_str(SAME_NAME);
        }
        let (cat, step) = if program { ("diğer bot", ST_GENERIC) } else { ("bilinmeyen", ST_UNKNOWN) };
        Kind { fam: name, cat, major: None, sub: None, step }
    }
}

struct Kind {
    fam: String,
    cat: &'static str,
    major: Option<i64>,
    sub: Option<&'static str>,
    step: i64,
}

/// The number right behind a name: `/12`, ` v12`, `12`.
fn version_at(rest: &str) -> Option<i64> {
    let r = rest.strip_prefix(['/', ' ', 'v']).unwrap_or(rest);
    let r = r.strip_prefix('v').unwrap_or(r);
    let n = r.bytes().take(4).take_while(u8::is_ascii_digit).count();
    r[..n].parse().ok()
}

/// What the program calls itself: the site when the user agent is an address, else the first name that stands out.
fn own_name(ua: &str) -> String {
    static SITE: LazyLock<regex::Regex> = LazyLock::new(|| fixed(r"^https?://([A-Za-z0-9][\w.\-]{0,60})"));
    static COMPATIBLE: LazyLock<regex::Regex> = LazyLock::new(|| fixed(r"compatible;\s*([A-Za-z][\w.\-]{0,40})"));
    static BOT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?<![\w.\-])([A-Za-z][\w.\-]{0,40}?(?:bot|Bot|BOT|crawler|Crawler|spider|Spider))(?![\w\-])").expect("a fixed expression"));
    static FIRST: LazyLock<regex::Regex> = LazyLock::new(|| fixed(r"^([A-Za-z][\w.\-]{0,40})"));
    let one = |rx: &regex::Regex| rx.captures(ua).and_then(|c| c.get(1)).map(|m| m.as_str());
    one(&SITE)
        .or_else(|| one(&COMPATIBLE))
        .or_else(|| BOT.captures(ua).ok().flatten().and_then(|c| c.get(1)).map(|m| m.as_str()))
        .or_else(|| one(&FIRST))
        .map_or_else(|| "Diğer".into(), |n| n.trim_end_matches(['.', '-']).to_string())
}

fn cut(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { s.chars().take(n).chain(['…']).collect() }
}

/// `[Name](address) …` → the text without its links, the address.
fn linked(v: &Value) -> (Option<String>, Option<String>) {
    static LINK: LazyLock<regex::Regex> = LazyLock::new(|| fixed(r"\]\((https?://[^)\s]+)\)"));
    static WHOLE: LazyLock<regex::Regex> = LazyLock::new(|| fixed(r"\[([^\]]*)\]\([^)]*\)"));
    static BARE: LazyLock<regex::Regex> = LazyLock::new(|| fixed(r"https?://[^\s)\]]+"));
    let t = v.as_str().unwrap_or("").trim();
    let low = t.to_lowercase();
    if t.is_empty() || ["unclear", "not applicable", "unknown", "no information"].iter().any(|p| low.starts_with(p)) {
        return (None, None);
    }
    let url = LINK.captures(t).map(|c| c[1].to_string());
    let text = WHOLE.replace_all(t, "$1").replace('`', "").trim().to_string();
    let url = url.or_else(|| BARE.find(&text).map(|m| m.as_str().trim_end_matches(['.', ',']).to_string()));
    (Some(cut(&text, 160)).filter(|s| !s.is_empty()), url)
}

/// What ai.robots.txt says a crawler does → category and kind.
fn ai_kind(function: &Value) -> (&'static str, Option<&'static str>) {
    let f = function.as_str().unwrap_or("").to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| f.contains(w));
    if has(&["agent"]) {
        ("AI ajan/MCP", None)
    } else if has(&["assistant", "user-initiated", "user initiated", "user-triggered", "prompt", "companion"]) {
        ("AI botu", Some("AI asistan"))
    } else if has(&["search"]) {
        ("AI botu", Some("AI arama"))
    } else if has(&["scrap", "train", "data provider", "dataset", "llm", "language model", "data is sold", "collects data", "crawl", "data collection"]) {
        ("AI botu", Some("AI eğitim"))
    } else {
        ("AI botu", Some("AI (diğer)"))
    }
}

/// The family name of an entry of crawler-user-agents: what its expression finds in the first example, or its plain text.
fn crawler_name(pattern: &str, examples: &[&str]) -> String {
    static ESCAPED: LazyLock<regex::Regex> = LazyLock::new(|| fixed(r"\\(.)"));
    static CASES: LazyLock<regex::Regex> = LazyLock::new(|| fixed(r"\[([A-Za-z])[A-Za-z]\]"));
    let tidy = |s: &str| s.trim_matches([' ', '.', '-', '_']).chars().take(60).collect::<String>();
    if let Ok(rx) = compile(pattern) {
        for e in examples {
            let Some(m) = rx.find(e).ok().flatten().map(|m| m.as_str().trim()).filter(|m| !m.is_empty()) else { continue };
            let n = tidy(m.split(['/', ';', '(', ')', '[', ']', '{', '}', '+', ',']).next().unwrap_or(""));
            if n.chars().count() >= 3 {
                return n;
            }
        }
    }
    let n = ESCAPED.replace_all(pattern, "$1");
    let n = CASES.replace_all(&n, "$1");
    let n = tidy(n.trim_matches(['^', '$']).split(['/', ';', '(', ')', '[', ']', '{', '}', '|', '^', '$', '?', '*', '+', '\\']).next().unwrap_or(""));
    if n.is_empty() { pattern.chars().take(60).collect() } else { n }
}

struct Entry {
    fam: String,
    cat: &'static str,
    sub: Option<&'static str>,
    rx: String,
    any_case: bool,
    meta: Meta,
    examples: Vec<String>,
}

fn entries(raw: &Value) -> Vec<Entry> {
    static MARKETING: LazyLock<regex::Regex> = LazyLock::new(|| {
        fixed(r"(?i)zoominfo|builtwith|wappalyzer|similartech|similarweb|clearbit|hunter\.io|owler|crunchbase|leadiq|apollo\.io|dataminer|lead\s*gen|sales\s*intelligence|b2b\s*data")
    });
    static AGENT: LazyLock<regex::Regex> = LazyLock::new(|| fixed(r"(?i)\bMCP\b|WebMCP|\bagentic\b|AI\s*agent"));
    let mut out = Vec::new();
    let mut kinds: HashMap<String, Option<&'static str>> = HashMap::new();
    for (token, v) in raw["robots"].as_object().into_iter().flatten().filter(|(_, v)| v.is_object()) {
        let (cat, sub) = ai_kind(&v["function"]);
        kinds.insert(token.to_lowercase(), sub);
        if token.starts_with('_') || token.chars().count() < 3 {
            continue;
        }
        let ((operator, its_url), (desc, url)) = (linked(&v["operator"]), linked(&v["description"]));
        out.push(Entry {
            fam: token.clone(),
            cat,
            sub,
            rx: literal(token, false),
            any_case: true,
            meta: Meta { operator, url: its_url.or(url), desc, source: Some("ai.robots.txt") },
            examples: vec![format!("Mozilla/5.0 (compatible; {token}/1.0)")],
        });
    }
    for e in raw["crawlers"].as_array().into_iter().flatten() {
        let Some(pattern) = e["pattern"].as_str() else { continue };
        let (url, desc) = (e["url"].as_str().unwrap_or(""), e["description"].as_str().unwrap_or(""));
        let text = format!("{pattern} {url} {desc}");
        let tagged = |t: &str| e["tags"].as_array().is_some_and(|a| a.iter().any(|x| x == t));
        let cat = if MARKETING.is_match(&text) {
            "pazarlama/veri"
        } else if AGENT.is_match(&text) {
            "AI ajan/MCP"
        } else {
            TAG_CAT.iter().find(|(t, _)| tagged(t)).map_or("diğer bot", |(_, c)| c)
        };
        let examples: Vec<&str> = e["instances"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let fam = crawler_name(pattern, &examples);
        out.push(Entry {
            cat,
            sub: (cat == "AI botu").then(|| kinds.get(&fam.to_lowercase()).copied().flatten().unwrap_or("AI (diğer)")),
            fam,
            rx: pattern.replace(' ', r"\x20"),
            any_case: false,
            meta: Meta {
                operator: None,
                url: (url.starts_with("http://") || url.starts_with("https://")).then(|| url.to_string()),
                desc: Some(cut(desc.trim(), 160)).filter(|d| !d.is_empty()),
                source: Some("crawler-user-agents"),
            },
            examples: examples.into_iter().take(20).map(str::to_string).collect(),
        });
    }
    out
}

fn table_stage(ua: &str) -> Option<usize> {
    let low = ua.to_ascii_lowercase();
    STAGES.iter().position(|s| s.find(ua, &low).is_some())
}

/// Text as an expression with the same meaning everywhere. `digits`: a `#` stands for any run of digits.
pub fn literal(s: &str, digits: bool) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '#' if digits => out.push_str(r"[\d#]+"),
            ' ' => out.push_str(r"\x20"),
            c if c.is_alphanumeric() || c == '_' || c as u32 > 127 => out.push(c),
            c if c.is_ascii_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => {
                out.push('\\');
                out.push(c);
            }
        }
    }
    out
}

/// The expressions HAProxy does not take, found with few starts of `haproxy -c`: all at once, then halves of what failed.
pub fn refused(list: &[String]) -> HashSet<String> {
    let mut bad = HashSet::new();
    let mut todo = vec![list];
    while let Some(part) = todo.pop() {
        if part.is_empty() || crate::enforce::haproxy_takes(part) {
            continue;
        }
        if let [one] = part {
            bad.insert(one.clone());
        } else {
            let (a, b) = part.split_at(part.len() / 2);
            todo.extend([a, b]);
        }
    }
    bad
}

fn build(raw: &Value, version: u64) -> Catalog {
    let entries = entries(raw);
    let mut c = Catalog { version, updated: raw["updated"].as_f64(), ..Catalog::default() };
    let lower: HashMap<String, &str> = TABLE.iter().map(|s| (s.0.to_lowercase(), s.0)).collect();
    let mut names: HashMap<String, String> = HashMap::new();
    let mut keep: Vec<(String, &'static str, Option<&'static str>, &str, bool)> = Vec::new();
    for e in &entries {
        let Ok(rx) = compile(&group(&e.rx, e.any_case)) else { continue };
        if std::iter::once("").chain(VISITORS).any(|v| rx.is_match(v).unwrap_or(true)) {
            continue;
        }
        let at = || (!e.examples.is_empty()).then(|| e.examples.iter().map(|u| table_stage(u)).collect::<Option<Vec<_>>>().map(|v| TABLE[v[0]].0)).flatten();
        if let Some(fam) = lower.get(&e.fam.to_lowercase()).copied().or_else(at) {
            c.meta.entry(fam.to_string()).or_default().fill(&e.meta);
            continue;
        }
        let own = if reserved(&e.fam) { format!("{} (bot)", e.fam) } else { e.fam.clone() };
        let name = names.entry(own.to_lowercase()).or_insert(own).clone();
        c.meta.entry(name.clone()).or_default().fill(&e.meta);
        keep.push((name, e.cat, e.sub, &e.rx, e.any_case));
    }
    let all: Vec<String> = keep.iter().map(|k| group(k.3, k.4)).collect::<BTreeSet<_>>().into_iter().collect();
    let bad = refused(&all);
    keep.retain(|k| !bad.contains(&group(k.3, k.4)));
    // the entries of one family stay together under the category of the first
    let mut first: HashMap<String, (&'static str, Option<&'static str>)> = HashMap::new();
    for k in &mut keep {
        (k.1, k.2) = *first.entry(k.0.clone()).or_insert((k.1, k.2));
    }
    keep.sort_by_key(|k| (ORDER.iter().position(|o| *o == k.1), k.2.and_then(|s| SUBTYPES.iter().position(|x| *x == s))));
    for (fam, cat, sub, rx, any_case) in keep {
        c.by_fam.entry(fam.clone()).or_default().push(c.stages.len());
        c.stages.push(Stage::new(ST_CATALOG + c.stages.len() as i64, fam, cat, sub, rx.to_string(), any_case));
    }
    // the examples of the entries left out too: they show where the catalogue and the table overlap
    c.add_known(entries.iter().flat_map(|e| e.examples.iter().map(|u| u.as_str().into())).chain(VISITORS.into_iter().chain(EXAMPLES).map(Sym::from)));
    c
}

// ---------- one user agent ----------

/// Something odd about a user agent.
pub struct Sign {
    pub k: &'static str,
    pub label: String,
    pub w: i64,
}

pub struct Ua {
    /// the user agent with `#` for every run of digits, and twelve digits that stand for it
    pub pattern: String,
    pub pid: String,
    pub fam: String,
    pub cat: &'static str,
    pub major: Option<i64>,
    /// the kind of an AI crawler
    pub sub: Option<&'static str>,
    pub st: i64,
    pub dev: &'static str,
    pub eng: &'static str,
    /// the crawler it claims to be, of those that can be verified
    pub claim: Option<&'static str>,
    pub sig: Vec<Sign>,
}

impl Ua {
    pub fn json(&self, ua: &str) -> Value {
        let (os, model) = if is_bot(self.cat) || self.cat == "boş" { Default::default() } else { os_dev(ua) };
        serde_json::json!({
            "pattern": self.pattern, "id": self.pid, "fam": self.fam, "cat": self.cat, "subtype": self.sub, "major": self.major, "os": os, "device": self.dev,
            "model": model, "engine": self.eng,
        })
    }
}

/// Every run of digits becomes `#`.
pub fn without_digits(s: &str) -> String {
    static DIGITS: LazyLock<regex::Regex> = LazyLock::new(|| fixed(r"\d+"));
    if !s.is_ascii() {
        return DIGITS.replace_all(s, "#").into_owned();
    }
    let (mut out, mut in_number) = (String::with_capacity(s.len()), false);
    for c in s.chars() {
        let digit = c.is_ascii_digit();
        if !digit {
            out.push(c);
        } else if !in_number {
            out.push('#');
        }
        in_number = digit;
    }
    out
}

pub fn id_of(pattern: &str) -> String {
    let mut id = data_encoding::HEXLOWER.encode(&Sha1::digest(pattern.as_bytes()));
    id.truncate(12);
    id
}

fn engine(ua: &str, fam: &str, cat: &str) -> &'static str {
    let has = |s: &str| ua.contains(s);
    if is_bot(cat) || matches!(cat, "boş" | "bilinmeyen") && !ua.starts_with("Mozilla/") {
        "-"
    } else if has("Trident/") || has("MSIE ") {
        "Trident"
    } else if has("Presto/") {
        "Presto"
    } else if EDGE.is_match(ua) {
        "EdgeHTML"
    } else if is_chromium(fam) || has("Chrome/") && has("AppleWebKit/537.36") {
        "Blink"
    } else if has("AppleWebKit/") {
        "WebKit"
    } else if has("Gecko/") || has("Firefox/") {
        "Gecko"
    } else {
        "-"
    }
}
static EDGE: LazyLock<regex::Regex> = LazyLock::new(|| fixed(r"\bEdge/\d"));

fn device(ua: &str, cat: &str) -> &'static str {
    static MOBILE: LazyLock<regex::Regex> = LazyLock::new(|| fixed(r"(?i)Mobi|iPhone|iPod|Android|Windows Phone|Opera Mini|BlackBerry|webOS"));
    static TABLET: LazyLock<regex::Regex> = LazyLock::new(|| fixed(r"(?i)iPad|Tablet|Kindle|Silk/|PlayBook|Nexus (?:7|9|10)\b|SM-T\d"));
    static NOT_MOBILE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)Android(?!.*Mobi)").expect("a fixed expression"));
    if is_bot(cat) || cat == "bilinmeyen" && GENERIC_RX.is_match(ua) {
        "bot"
    } else if cat == "boş" {
        "-"
    } else if TABLET.is_match(ua) || ua.contains("Android") && NOT_MOBILE.is_match(ua).unwrap_or(false) {
        "tablet"
    } else if MOBILE.is_match(ua) {
        "mobile"
    } else {
        "desktop"
    }
}

/// Combinations of system, browser and version that do not exist.
pub fn impossible(ua: &str, fam: &str) -> Vec<String> {
    static NOT_WINDOWS: LazyLock<regex::Regex> = LazyLock::new(|| fixed("Android|iPhone|iPad|Macintosh|Linux"));
    static APPLE: LazyLock<regex::Regex> = LazyLock::new(|| fixed("iPhone|iPad|iPod"));
    static ANDROID: LazyLock<regex::Regex> = LazyLock::new(|| fixed(r"Android (\d+)(?:\.(\d+))?"));
    static WINDOWS: LazyLock<regex::Regex> = LazyLock::new(|| fixed(r"Windows NT (\d+)\.(\d+)"));
    static CHROME: LazyLock<regex::Regex> = LazyLock::new(|| fixed(r"\bChrome/((\d+)\.(\d+)\.(\d+)\.(\d+))"));
    static FIREFOX: LazyLock<regex::Regex> = LazyLock::new(|| fixed(r"\bFirefox/(\d+)"));
    static MAC: LazyLock<regex::Regex> = LazyLock::new(|| fixed(r"Mac OS X (\d+)[_.](\d+)(?:[_.](\d+))?"));
    /// the last Chrome for an Android version
    const LAST: [(i64, i64); 4] = [(4, 81), (5, 95), (6, 106), (7, 119)];
    let has = |s: &str| ua.contains(s);
    let num = |s: &str| s.parse::<i64>().unwrap_or(i64::MAX);
    let mut out = Vec::new();
    if (fam == "IE" || has("MSIE ") || has("Trident/")) && NOT_WINDOWS.is_match(ua) && !has("Windows Phone") {
        out.push("Internet Explorer yalnız Windows'ta çalışır".to_string());
    }
    let chrome = CHROME.captures(ua);
    let cv = chrome.as_ref().map(|c| num(&c[2]));
    if let Some(w) = WINDOWS.captures(ua) {
        let wv = (num(&w[1]), num(&w[2]));
        if wv.0 >= 11 {
            out.push(format!("Windows 11 de UA'da 'Windows NT 10.0' görünür; 'NT {}.{}' sahte", wv.0, wv.1));
        }
        if let Some(c) = cv.filter(|_| fam == "Chrome") {
            if wv < (6, 1) && c >= 50 {
                out.push(format!("Chrome {c} Windows XP/Vista'da çalışmaz (son sürüm 49)"));
            } else if wv < (10, 0) && c >= 110 {
                out.push(format!("Chrome {c} Windows 7/8'de çalışmaz (son sürüm 109)"));
            }
        }
        if let Some(f) = FIREFOX.captures(ua).filter(|f| wv < (6, 0) && num(&f[1]) >= 53) {
            out.push(format!("Firefox {} Windows XP'de çalışmaz (son sürüm 52)", &f[1]));
        }
        if has("Android") && !has("Windows Phone") {
            out.push("Aynı UA'da hem Android hem Windows NT var".into());
        }
    }
    if APPLE.is_match(ua) {
        if has("Android") {
            out.push("Aynı UA'da hem iOS hem Android var".into());
        }
        if fam == "Chrome" && !has("CriOS/") && has("Chrome/") {
            out.push("iOS'ta Chrome 'CriOS' olarak görünür; 'Chrome/' iOS'ta sahte".into());
        }
        if fam == "Firefox" && !has("FxiOS/") && has("Firefox/") {
            out.push("iOS'ta Firefox 'FxiOS' olarak görünür; 'Firefox/' iOS'ta sahte".into());
        }
    }
    if let (Some(c), Some(v), "Chrome") = (&chrome, cv, fam) {
        if let Some(a) = ANDROID.captures(ua).filter(|_| !has("; wv)")) {
            let av = num(&a[1]);
            if let Some((_, last)) = LAST.iter().find(|(l, last)| av <= *l && v > *last) {
                out.push(format!("Chrome {v} Android {av}'de çalışmaz (son sürüm {last})"));
            }
        }
        if v >= 110 {
            if let Some(m) = MAC.captures(ua).filter(|m| (&m[1], &m[2], m.get(3).map(|x| x.as_str())) != ("10", "15", Some("7"))) {
                out.push(format!("Chrome 107+ macOS sürümünü '10_15_7' olarak dondurur; '{}' sahte", &m[0]["Mac OS X ".len()..]));
            }
            if (&c[3], &c[4], &c[5]) != ("0", "0", "0") && !has("CriOS/") {
                out.push(format!("Chrome 101+ sürümü 'N.0.0.0' biçiminde gönderir; tam sürüm ({}) otomasyon/sahte işareti", &c[1]));
            }
        }
    }
    out
}

fn signs(ua: &str, k: &Kind) -> Vec<Sign> {
    let sign = |k, label: String, w| Sign { k, label, w };
    if k.cat == "boş" {
        return vec![sign("bos", "Boş UA".into(), 40)];
    }
    let mut s = Vec::new();
    if k.cat == "sahte tarayıcı" {
        s.push(sign("sahte", "Tarayıcı taklidi: Mozilla/ ile başlıyor ama tarayıcı adı/sürümü yok (kesik ya da uydurma UA)".into(), 70));
    }
    if k.fam == SCANNER {
        s.push(sign("tarama", "Güvenlik tarama aracı".into(), 70));
    } else if HEADLESS.contains(&k.fam.as_str()) {
        s.push(sign("headless", format!("Başsız/otomasyon tarayıcısı ({})", k.fam), 45));
    } else if k.cat == "kütüphane/araç" {
        s.push(sign("arac", format!("HTTP kütüphanesi/araç ({})", k.fam), 35));
    }
    if let Some(v) = k.major.filter(|_| k.cat == "tarayıcı" && is_old(&k.fam, k.major)) {
        s.push(sign("eski", format!("Eski sürüm: {} {v}", k.fam), if k.fam == "Chrome" && v < 80 { 30 } else { 20 }));
    }
    if matches!(k.cat, "tarayıcı" | "uygulama içi tarayıcı" | "bilinmeyen" | "sahte tarayıcı") {
        s.extend(impossible(ua, &k.fam).into_iter().map(|why| sign("imkansiz", why, 40)));
    }
    s
}

#[derive(Default)]
struct Shared {
    catalog: Arc<Catalog>,
    parsed: HashMap<Box<str>, Arc<Ua>>,
}

static SHARED: LazyLock<Mutex<Shared>> = LazyLock::new(Mutex::default);

#[track_caller]
fn shared() -> crate::lock::MutexGuard<'static, Shared> {
    SHARED.lock().unwrap_or_else(|e| e.into_inner())
}

/// The catalogue in use.
pub fn catalog() -> Arc<Catalog> {
    shared().catalog.clone()
}

/// Everything about a user agent. Asked for every request, so the answers are kept.
pub fn parse(ua: &str) -> Arc<Ua> {
    let c = {
        let g = shared();
        if let Some(u) = g.parsed.get(ua) {
            return u.clone();
        }
        g.catalog.clone()
    };
    let k = c.classify(ua);
    let pattern = if ua.is_empty() { "-".into() } else { without_digits(ua) };
    let out = Arc::new(Ua {
        pid: id_of(&pattern),
        pattern,
        dev: device(ua, k.cat),
        eng: engine(ua, &k.fam, k.cat),
        claim: crate::botcheck::claim(ua).map(|i| crate::botcheck::BOTS[i].0),
        sig: signs(ua, &k),
        fam: k.fam,
        cat: k.cat,
        major: k.major,
        sub: k.sub,
        st: k.step,
    });
    let mut g = shared();
    if g.catalog.version == c.version {
        if g.parsed.len() >= PARSED {
            g.parsed.clear();
        }
        g.parsed.insert(ua.into(), out.clone());
    }
    out
}

/// Loads the copy on disk; `fetch`: brings it up to date first when it is a day old. → whether a new one is in use
pub fn refresh(app: &App, rt: Option<&tokio::runtime::Handle>) -> bool {
    let path = app.cfg.base.join(FILE);
    let have: Option<Value> = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).filter(Value::is_object);
    let age = have.as_ref().map(|v| crate::db::now() - v["updated"].as_f64().unwrap_or(0.0));
    let mut raw = have;
    if let Some(rt) = rt.filter(|_| age.is_none_or(|a| a > FETCH_EVERY - 600.0)) {
        let got = rt.block_on(fetch());
        if !got.is_empty() {
            let mut new = raw.take().unwrap_or_else(|| serde_json::json!({}));
            for (k, v) in got {
                new[k] = v;
            }
            new["updated"] = crate::db::now().into();
            let tmp = path.with_extension("json.tmp");
            if let Err(e) = std::fs::write(&tmp, new.to_string()).and_then(|()| std::fs::rename(&tmp, &path)) {
                eprintln!("serverperimeter: {}: {e}", path.display());
            }
            raw = Some(new);
        }
    }
    let Some(raw) = raw else { return false };
    let now = catalog();
    if raw["updated"].as_f64() == now.updated && !now.stages.is_empty() {
        return false;
    }
    let new = build(&raw, now.version + 1);
    eprintln!("serverperimeter: catalogue of crawlers: {} expressions, {} families", new.stages.len(), new.by_fam.len());
    let mut g = shared();
    g.catalog = Arc::new(new);
    g.parsed.clear();
    true
}

async fn fetch() -> Vec<(&'static str, Value)> {
    let http = reqwest::Client::builder().user_agent("Mozilla/5.0 (ServerPerimeter bot catalog)").timeout(std::time::Duration::from_secs(30)).build().unwrap_or_default();
    let mut out = Vec::new();
    for (k, url) in SOURCES {
        let got = async {
            let r = http.get(url).send().await.and_then(reqwest::Response::error_for_status).map_err(|e| e.to_string())?;
            serde_json::from_slice::<Value>(&r.bytes().await.map_err(|e| e.to_string())?).map_err(|e| format!("{url}: {e}"))
        };
        match got.await {
            Ok(v) if v.is_object() || v.is_array() => out.push((k, v)),
            Ok(_) => eprintln!("serverperimeter: catalogue of crawlers: {url}: not a list"),
            Err(e) => eprintln!("serverperimeter: catalogue of crawlers not fetched: {e}"),
        }
    }
    out
}

// ---------- system and device ----------

/// One line of the ua-parser project's rules (github.com/ua-parser/uap-core, Apache 2.0): an expression and what
/// becomes of its groups. `ua_devices.json` holds those for systems and devices.
#[derive(serde::Deserialize)]
struct Rules {
    os: Vec<(String, String, String)>,
    device: Vec<(String, String, String, String)>,
}

/// Compiled when first needed: a look at one user agent seldom gets past the common ones.
struct Lazy(String, OnceLock<Option<regex::bytes::Regex>>);

impl Lazy {
    fn captures<'a>(&self, ua: &'a str) -> Option<regex::bytes::Captures<'a>> {
        self.1.get_or_init(|| regex::bytes::RegexBuilder::new(&self.0).unicode(false).build().ok()).as_ref()?.captures(ua.as_bytes())
    }
}

type Lines<T> = Vec<(Lazy, T)>;
static KNOWN: LazyLock<(Lines<[String; 2]>, Lines<[String; 3]>)> = LazyLock::new(|| {
    let r: Rules = serde_json::from_str(include_str!("ua_devices.json")).expect("the rules for devices");
    let lazy = |rx| Lazy(rx, OnceLock::new());
    (r.os.into_iter().map(|(rx, a, b)| (lazy(rx), [a, b])).collect(), r.device.into_iter().map(|(rx, a, b, c)| (lazy(rx), [a, b, c])).collect())
});

/// `$1` … `$9` replaced by the groups.
fn fill(template: &str, c: &regex::bytes::Captures) -> String {
    let mut out = String::new();
    let mut it = template.chars().peekable();
    while let Some(ch) = it.next() {
        match it.peek().and_then(|d| d.to_digit(10)).filter(|_| ch == '$') {
            Some(d) => {
                it.next();
                if let Some(m) = c.get(d as usize).filter(|_| d > 0) {
                    out.push_str(&String::from_utf8_lossy(m.as_bytes()));
                }
            }
            None => out.push(ch),
        }
    }
    out.trim().to_string()
}

/// Operating system, and make and model of the device; empty when they cannot be told.
pub fn os_dev(ua: &str) -> (String, String) {
    let (systems, devices) = &*KNOWN;
    let os = systems.iter().find_map(|(rx, [fam, major])| rx.captures(ua).map(|c| (fill(fam, &c), fill(major, &c))));
    let os = match os {
        Some((fam, major)) if fam != "Other" => format!("{fam} {major}").trim().to_string(),
        _ => String::new(),
    };
    let device = devices.iter().find_map(|(rx, t)| rx.captures(ua).map(|c| t.each_ref().map(|t| fill(t, &c))));
    let device = match device {
        Some([fam, make, model]) if fam != "Other" => format!("{make} {model}").trim().to_string(),
        _ => String::new(),
    };
    (os, device)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(ua: &str) -> (String, &'static str, Option<i64>) {
        let k = Catalog::default().classify(ua);
        (k.fam, k.cat, k.major)
    }

    #[test]
    fn ua_steps() {
        assert_eq!(kind(VISITORS[0]), ("Chrome".into(), "tarayıcı", Some(150)));
        assert_eq!(kind(VISITORS[7]), ("Edge".into(), "tarayıcı", Some(150)));
        assert_eq!(kind(VISITORS[4]), ("Safari".into(), "tarayıcı", Some(18)));
        assert_eq!(kind(VISITORS[10]), ("Android WebView".into(), "uygulama içi tarayıcı", None));
        assert_eq!(kind("TelegramBot (like TwitterBot)").0, "TelegramBot");
        assert_eq!(kind("something (like Twitterbot)").1, "diğer bot");
        assert_eq!(kind("node"), ("Node.js".into(), "kütüphane/araç", None));
        assert_eq!(kind("curl/8.5.0"), ("curl".into(), "kütüphane/araç", Some(8)));
        assert_eq!(kind(EXAMPLES[0]).0, "Sahte tarayıcı (platformsuz)");
        assert_eq!(kind(EXAMPLES[3]), ("XyzBot".into(), "diğer bot", None));
        assert_eq!(kind("Chrome").0, "Chrome (benzer ad)");
        assert_eq!((kind("-").0.as_str(), kind("").1), (EMPTY_FAM, "boş"));
    }

    #[test]
    fn ua_table_and_devices_compile() {
        assert!(STAGES.iter().all(|s| compile(&s.group()).is_ok()));
        let r: Rules = serde_json::from_str(include_str!("ua_devices.json")).unwrap();
        for rx in r.os.iter().map(|x| &x.0).chain(r.device.iter().map(|x| &x.0)) {
            assert!(regex::bytes::RegexBuilder::new(rx).unicode(false).build().is_ok(), "{rx}");
        }
        assert_eq!(os_dev(VISITORS[0]), ("Windows 10".into(), String::new()));
        assert_eq!(os_dev(VISITORS[8]), ("Android 14".into(), "Samsung SM-S918B".into()));
        assert_eq!(os_dev(VISITORS[3]), ("iOS 18".into(), "Apple iPhone".into()));
    }

    #[test]
    fn ua_patterns() {
        assert_eq!(without_digits("a1/22.3 #4 5"), "a#/#.# ## #");
        assert_eq!(without_digits("12"), "#");
        assert_eq!(id_of("-"), "3bc15c8aae3e");
        let rx = compile(r"^[[\w]+\<\d\>$").unwrap();
        assert!(rx.is_match("[a<1>").unwrap() && !rx.is_match("[é<1>").unwrap());
        assert_eq!(leading_text(r"(?<!like\x20)Twitterbot"), "twitterbot");
        assert_eq!(leading_text(r"\bcurl/"), "curl/");
        assert!(hints(r"bot\b|bot/|www\.").is_some() && hints(r"\bEdg(?:e|A)?/\d|OP").is_none());
        assert_eq!(crawler_name(r"[Bb]log Bot\/", &[]), "Blog Bot");
    }
}
