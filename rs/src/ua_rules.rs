//! Rules by user agent: allow, ask to verify, block, slow down, so many requests a minute or a day.
//!
//! A rule names a category, a kind of AI crawler, a company, a family (`Chrome<100`: with a version limit), one pattern,
//! a piece of text or an expression. It becomes one or more expressions in HAProxy's maps:
//!
//! - block → `ua_rule_deny`, ask → `ua_chal`; with a site → `ua_host_deny` / `ua_host_chal`, looked up with
//!   `site|user agent`; with a path, and slowing down → `ua_path_deny` / `ua_path_chal` / `ua_tp`, looked up with
//!   `site/path?query|user agent`. HAProxy has no variable for a user agent that was not sent, so a rule that fits an
//!   empty one goes to the maps by site too.
//! - so many requests → the crawler maps (`botpolicy` writes them with what `limit_items` says).
//! - allow is written nowhere: it becomes an exception inside the wider rules that overlap it.
//!
//! An expression says the same as the classification does: it holds the step itself and leaves out what an earlier step
//! takes. For the catalogue and for names taken from user agents only the overlaps seen in known user agents are left out.

use crate::collector::{Event, Sym};
use crate::enforce::{record, switched, whole};
use crate::util::most_common;
use crate::setup::truthy;
use crate::cache::cached;
use crate::ua_catalog::{self as cat, catalog, compile, literal, parse, Stage, ST_BROWSER, ST_CATALOG, ST_GENERIC, ST_UNKNOWN, STAGES, SUBTYPES};
use crate::ua_table::{BROWSERS, FORGED, GENERIC, TABLE};
use crate::urlguard::{decimals, escape};
use crate::App;
use fancy_regex::Regex;
use indexmap::{IndexMap, IndexSet};
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

pub const SETTING: &str = "ua_rules";
const MAPS: [&str; 7] = ["ua_rule_deny", "ua_host_deny", "ua_chal", "ua_host_chal", "ua_path_deny", "ua_path_chal", "ua_tp"];
/// Not a map of its own: these go into the crawler maps.
const LIMITED: &str = "ua_rl";
pub const ACTIONS: [&str; 6] = ["allow", "challenge", "deny", "limit", "quota", "tarpit"];
pub const SCOPES: [&str; 7] = ["category", "subtype", "operator", "family", "pattern", "contains", "regex"];
/// Nobody can verify these, and everybody can send them.
const NO_ALLOW: [&str; 3] = ["tarayıcı", "boş", "sahte tarayıcı"];
const EXTRA: [&str; 7] = ["rate", "quota", "rl_scope", "path", "hours", "expires", "cf"];
/// Where a union can be split, its parts are kept below this many characters.
const MAX_ENTRY: usize = 3800;
/// No entry may be longer: HAProxy 1.8 reads a map line into 16 KB.
const HARD_ENTRY: usize = 14_000;
const KEEP: Duration = Duration::from_secs(60);

struct Builtin {
    id: &'static str,
    name: &'static str,
    scope: &'static str,
    value: &'static str,
    action: &'static str,
    note: &'static str,
}

const fn builtin(id: &'static str, name: &'static str, scope: &'static str, value: &'static str, action: &'static str, note: &'static str) -> Builtin {
    Builtin { id, name, scope, value, action, note }
}

const BUILTINS: [Builtin; 11] = [
    builtin("b-bos", "Boş UA → doğrulama", "category", "boş", "challenge", "User-Agent başlığı göndermeyen istekler"),
    builtin(
        "b-arac",
        "HTTP kütüphaneleri → engel",
        "regex",
        r"(?i)(?:python-requests|\bcurl/|Go-http-client|libwww-perl|\bwget/|scrapy|okhttp|\bjava/)",
        "deny",
        "python-requests, curl, Go-http-client, libwww, wget, scrapy, okhttp, Java",
    ),
    builtin(
        "b-tarayici-tarama",
        "Güvenlik tarayıcıları → engel",
        "regex",
        r"(?i)(?:sqlmap|nikto|nmap|masscan|zgrab|nuclei|wpscan|dirbuster|gobuster|ffuf|Fuzz\x20Faster\x20U\x20Fool)",
        "deny",
        "sqlmap, nikto, nmap, masscan, zgrab, nuclei, wpscan, dirbuster, gobuster, ffuf",
    ),
    builtin("b-eski-chrome", "Eski Chrome (<100) → doğrulama", "family", "Chrome<100", "challenge", "Chrome ana sürümü 100'ün altında"),
    builtin("b-eski-firefox", "Eski Firefox (<90) → doğrulama", "family", "Firefox<90", "challenge", "Firefox ana sürümü 90'ın altında"),
    builtin("b-headless", "HeadlessChrome → doğrulama", "regex", "HeadlessChrome", "challenge", "Başsız Chrome (otomasyon)"),
    builtin(
        "b-kisa",
        "Çok kısa / bozuk UA → doğrulama",
        "regex",
        r"^(?:[^-].{0,8}|Mozilla/[\d.]+|(?i:Mozila)/.*|Mozilla/[\d.]+\x20\(\))$",
        "challenge",
        "10 karakterden kısa, yalnız 'Mozilla/5.0' ya da yazım hatalı (Mozila) UA'lar",
    ),
    builtin("b-sahte", "Sahte tarayıcı → doğrulama", "category", "sahte tarayıcı", "challenge", "Mozilla/ ile başlayıp tarayıcı adı/sürümü taşımayan UA'lar"),
    builtin(
        "b-ai-robots",
        "ai.robots.txt listesi → engel",
        "regex",
        concat!(
            r"GPTBot|ClaudeBot|anthropic-ai|Claude-Web|CCBot|Google-Extended|Applebot-Extended|Bytespider|",
            r"meta-externalagent|FacebookBot|PerplexityBot|cohere-ai|cohere-training-data-crawler|Diffbot|",
            r"ImagesiftBot|Omgilibot|omgili|PetalBot|Timpibot|YouBot|AI2Bot|Ai2Bot-Dolma|Amazonbot|",
            r"Kangaroo\x20Bot|PanguBot|Scrapy|img2dataset|DuckAssistBot|ICC-Crawler|Sidetrade|VelenPublicWebCrawler|",
            r"Webzio-Extended|iaskspider|ISSCyberRiskCrawler|FriendlyCrawler|Brightbot|Crawlspace|TikTokSpider"
        ),
        "deny",
        "github.com/ai-robots-txt/ai.robots.txt listesindeki eğitim/kazıma botları (kullanıcı tetiklemeli olanlar hariç)",
    ),
    builtin("b-ai-egitim", "AI eğitim botları → engel", "subtype", "AI eğitim", "deny", "Model eğitimi için veri toplayan AI tarayıcıları (GPTBot, ClaudeBot, CCBot…)"),
    builtin(
        "b-pazarlama",
        "Pazarlama/veri botları → engel",
        "category",
        "pazarlama/veri",
        "deny",
        "ZoomInfo, BuiltWith, Wappalyzer, SimilarTech… gibi şirket/teknoloji veri toplayıcıları",
    ),
];

/// Text of a request value the way a form or a script may send it; missing and null are nothing.
fn text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        v => v.to_string(),
    }
}

// ---------- the parts of an expression ----------

fn negative(rx: &str) -> String {
    if rx.is_empty() { String::new() } else { format!("(?!.*?(?i:{rx}))") }
}

fn positive(rx: &str) -> String {
    format!("(?=.*?(?i:{rx}))")
}

/// None of these steps.
fn none_of<'a>(stages: impl IntoIterator<Item = &'a Stage>) -> String {
    let all: Vec<String> = stages.into_iter().map(Stage::group).collect();
    if all.is_empty() { String::new() } else { format!("(?!.*?(?:{}))", all.join("|")) }
}

const EMPTY: &str = "-?$";
const NOTHING: &str = "(?!)";
static NOT_TABLE: LazyLock<String> = LazyLock::new(|| none_of(STAGES.iter()));
static ANY_BROWSER: LazyLock<String> = LazyLock::new(|| BROWSERS.map(|b| b.1).join("|"));
static NOT_PROGRAM: LazyLock<String> = LazyLock::new(|| negative(GENERIC));
static PROGRAM: LazyLock<String> = LazyLock::new(|| positive(GENERIC));
/// Neither a browser nor a forged one.
static NOT_BROWSER: LazyLock<String> = LazyLock::new(|| format!("(?!{}(?:{}|(?=Mozilla/)))", *NOT_PROGRAM, positive(&ANY_BROWSER)));
static FORGED_ANY: LazyLock<String> = LazyLock::new(|| format!("(?=Mozilla/){}{}", *NOT_PROGRAM, negative(&ANY_BROWSER)));
static UNKNOWN: LazyLock<String> = LazyLock::new(|| format!("{}{}(?!Mozilla/)(?!-?$)", *NOT_PROGRAM, negative(&ANY_BROWSER)));

/// The whole numbers from 0 to `n` - 1.
fn below(n: i64) -> String {
    let s = (n - 1).to_string();
    let len = s.len();
    let digits = |n: usize| match n {
        0 => String::new(),
        1 => r"\d".to_string(),
        n => format!("\\d{{{n}}}"),
    };
    let mut out: Vec<String> = (1..len).map(|l| if l == 1 { r"\d".into() } else { format!("[1-9]\\d{{{}}}", l - 1) }).collect();
    for (i, c) in s.bytes().enumerate() {
        let (d, low) = (c - b'0', u8::from(i == 0 && len > 1));
        if d > low {
            let range = if d - 1 == low { low.to_string() } else { format!("[{low}-{}]", d - 1) };
            out.push(format!("{}{range}{}", &s[..i], digits(len - i - 1)));
        }
    }
    out.push(s);
    format!("(?:{})(?!\\d)", out.join("|"))
}

/// One user agent exactly, as the value of an expression rule; `None` for none and for one too long.
pub fn exact(ua: &str) -> Option<String> {
    if ua.is_empty() || ua == "-" {
        return None;
    }
    let rx = format!("^{}$", literal(ua, false));
    (rx.chars().count() <= 1024).then_some(rx)
}

/// Alternatives at the top level? And where `^` stands.
fn form(rx: &str) -> (bool, Vec<usize>) {
    let c: Vec<char> = rx.chars().collect();
    let (mut i, mut depth, mut class, mut alternatives, mut carets) = (0, 0i32, false, false, Vec::new());
    while i < c.len() {
        match c[i] {
            '\\' => i += 1,
            ']' if class => class = false,
            _ if class => {}
            '[' => {
                class = true;
                i += usize::from(c.get(i + 1) == Some(&'^'));
                i += usize::from(c.get(i + 1) == Some(&']'));
            }
            '(' => depth += 1,
            ')' => depth -= 1,
            '|' if depth == 0 => alternatives = true,
            '^' => carets.push(i),
            _ => {}
        }
        i += 1;
    }
    (alternatives, carets)
}

/// Checks an expression somebody typed → as it is stored, and as a part that starts at the user agent's start.
fn typed(value: &str) -> Result<(String, String), String> {
    static FLAGS: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^\(\?([imsx]+)\)").expect("a fixed expression"));
    let v = value.replace("\\ ", r"\x20").replace(' ', r"\x20");
    if v.is_empty() || v.chars().count() > 1024 {
        return Err("regex boş ya da çok uzun (en fazla 1024 karakter)".into());
    }
    if v.contains(char::is_whitespace) {
        return Err("regex'te sekme/satır sonu olamaz (boşluk için \\x20 kullanın)".into());
    }
    let (flags, body) = FLAGS.captures(&v).map_or(("", v.as_str()), |m| (m.get(1).map_or("", |f| f.as_str()), &v[m[0].len()..]));
    compile(body).map_err(|e| format!("geçersiz düzenli ifade: {e}"))?;
    let (alternatives, carets) = form(body);
    if carets.iter().any(|p| *p != 0) {
        return Err("'^' yalnız ifadenin en başında kullanılabilir (UA başı)".into());
    }
    if !carets.is_empty() && alternatives {
        return Err("'^' ile en üst düzeyde '|' birlikte kullanılamaz; gruplayın: ^(?:a|b)".into());
    }
    let inner = if carets.is_empty() { format!(".*?(?:{body})") } else { body[1..].to_string() };
    let part = format!("(?{flags}:{inner})");
    Ok((v, part))
}

/// `Chrome<100` → the family and the version limit.
pub fn split_family(value: &str) -> (&str, Option<i64>) {
    if let Some((fam, cap)) = value.rsplit_once('<') {
        let (fam, cap) = (fam.trim(), cap.trim());
        if !fam.is_empty() && (1..=5).contains(&cap.len()) && cap.bytes().all(|b| b.is_ascii_digit()) {
            return (fam, cap.parse().ok());
        }
    }
    (value.trim(), None)
}

/// Groups whose union stays below `limit` characters.
fn chunks(parts: Vec<String>, limit: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in parts {
        match out.last_mut().filter(|o| o.chars().count() + p.chars().count() < limit) {
            Some(o) => {
                o.push('|');
                o.push_str(&p);
            }
            None => out.push(p),
        }
    }
    out
}

fn room(taken: usize) -> usize {
    MAX_ENTRY.saturating_sub(taken).max(600)
}

type Wanted<'a> = &'a dyn Fn(&str, &str, Option<&str>) -> bool;

/// The steps before that these overlap with, left out.
fn leave_out(c: &cat::Catalog, steps: &BTreeSet<i64>) -> String {
    none_of(steps.iter().filter_map(|s| if *s < ST_BROWSER { STAGES.get(*s as usize) } else { c.stages.get((*s - ST_CATALOG) as usize) }))
}

/// The steps, before `before`, of the known user agents that fit although the rule does not mean them.
fn overlaps<'a>(steps: &HashMap<Sym, i64>, among: impl Iterator<Item = &'a Sym>, fits: impl Fn(&str) -> bool, wanted: Wanted, before: i64) -> BTreeSet<i64> {
    let mut out = BTreeSet::new();
    for u in among {
        let Some(step) = steps.get(u).copied().filter(|s| (0..ST_BROWSER).contains(s) || (ST_CATALOG..before).contains(s)) else { continue };
        if out.contains(&step) || !fits(u) {
            continue;
        }
        let k = parse(u);
        if !wanted(k.cat, &k.fam, k.sub) {
            out.insert(step);
        }
    }
    out
}

/// Runs of wanted steps in the table, without the unwanted ones before them.
fn from_table(wanted: Wanted) -> Vec<String> {
    let (mut out, mut run, mut outside) = (Vec::new(), Vec::new(), Vec::new());
    let mut close = |run: &mut Vec<String>, outside: &[&Stage]| {
        if !run.is_empty() {
            let ex = none_of(outside.iter().copied());
            out.extend(chunks(std::mem::take(run), room(ex.chars().count())).into_iter().map(|p| format!("(?=.*?(?:{p})){ex}")));
        }
    };
    for s in STAGES.iter() {
        if wanted(s.cat, &s.fam, s.sub) {
            run.push(s.group());
        } else {
            close(&mut run, &outside);
            outside.push(s);
        }
    }
    close(&mut run, &outside);
    out
}

fn from_catalog(c: &cat::Catalog, wanted: Wanted) -> Vec<String> {
    let mut groups: IndexMap<BTreeSet<i64>, Vec<String>> = IndexMap::new();
    {
        let known = c.corpus.lock().unwrap_or_else(|e| e.into_inner());
        for s in c.stages.iter().filter(|s| wanted(s.cat, &s.fam, s.sub)) {
            let over = known.fits.get(&s.i).map(|u| overlaps(&known.step, u.iter(), |_| true, wanted, s.i)).unwrap_or_default();
            groups.entry(over).or_default().push(s.group());
        }
    }
    let mut out = Vec::new();
    for (over, parts) in groups {
        let ex = leave_out(c, &over) + &NOT_BROWSER;
        out.extend(chunks(parts, room(ex.chars().count())).into_iter().map(|p| format!("(?=.*?(?:{p})){ex}")));
    }
    out
}

/// Families named after what the user agents call themselves. `program`: with a sign of a program, else unknown ones.
fn from_names(c: &cat::Catalog, fams: &[&str], program: bool, wanted: Wanted) -> Vec<String> {
    let base: &str = if program { &PROGRAM } else { &UNKNOWN };
    // only user agents an earlier step takes can be an overlap
    let known: HashMap<Sym, i64> = {
        let k = c.corpus.lock().unwrap_or_else(|e| e.into_inner());
        k.step.iter().filter(|(_, s)| (0..ST_BROWSER).contains(*s) || (ST_CATALOG..ST_GENERIC).contains(*s)).map(|(u, s)| (u.clone(), *s)).collect()
    };
    let mut fams = fams.to_vec();
    fams.sort_unstable();
    let mut groups: IndexMap<(BTreeSet<i64>, bool), Vec<String>> = IndexMap::new();
    for fam in fams {
        let (part, token) = if fam == "Diğer" {
            (format!("{base}(?![A-Za-z])"), None)
        } else {
            let t = fam.strip_suffix(cat::SAME_NAME).unwrap_or(fam);
            (format!("{base}(?=.*?(?<![\\w.\\-]){}(?![\\w.\\-]))", escape(t)), Some(t))
        };
        let among = known.keys().filter(|u| token.is_none_or(|t| u.contains(t)));
        let over = {
            let rx = std::cell::LazyCell::new(|| pattern(&format!("^{part}")).ok());
            overlaps(&known, among, |u| rx.as_ref().is_some_and(|r| r.is_match(u).unwrap_or(false)), wanted, ST_GENERIC)
        };
        groups.entry((over, token.is_some())).or_default().push(token.map_or(part, escape));
    }
    let mut out = Vec::new();
    for ((over, tokens), parts) in groups {
        let ex = leave_out(c, &over);
        if tokens {
            let all = chunks(parts, room(ex.chars().count() + base.chars().count() + 40));
            out.extend(all.into_iter().map(|p| format!("{base}(?=.*?(?<![\\w.\\-])(?:{p})(?![\\w.\\-])){ex}")));
        } else {
            out.extend(parts.into_iter().map(|p| p + &ex));
        }
    }
    out
}

/// The families without a step of their own that were seen: programs, and unknown ones.
pub struct Names {
    program: IndexSet<String>,
    unknown: IndexSet<String>,
}

fn names(app: &App) -> Arc<Names> {
    let c = catalog();
    cached(&app.ua.names, c.version, KEEP, || {
        let mut seen: IndexSet<Sym> = app.log.window(60).iter().map(|e| e.ua.clone()).collect();
        let kept = app.ua.track().patterns(crate::db::now() - 30.0 * 86400.0);
        seen.extend(kept.iter().map(|p| Sym::from(p.replace('#', "1"))));
        c.add_known(seen.iter().cloned());
        seen.extend(c.corpus.lock().unwrap_or_else(|e| e.into_inner()).step.iter().filter(|(_, s)| matches!(**s, ST_GENERIC | ST_UNKNOWN)).map(|(u, _)| u.clone()));
        let mut n = Names { program: IndexSet::new(), unknown: IndexSet::new() };
        for u in seen {
            let k = parse(&u);
            let list = match k.cat {
                "diğer bot" => &mut n.program,
                "bilinmeyen" => &mut n.unknown,
                _ => continue,
            };
            if !list.contains(&k.fam) {
                list.insert(k.fam.clone());
            }
        }
        Arc::new(n)
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Origin {
    Empty,
    Table,
    Browser(usize),
    Forged(usize),
    Catalog,
    Program,
    Unknown,
}

/// A family's category, kind, and the step it comes from; `None`: not seen yet.
fn family(app: &App, fam: &str) -> Option<(&'static str, Option<&'static str>, Origin)> {
    let base = split_family(fam).0;
    if base == cat::EMPTY_FAM {
        return Some(("boş", None, Origin::Empty));
    }
    if let Some(i) = cat::table_index(base) {
        return Some((TABLE[i].1, TABLE[i].3, Origin::Table));
    }
    if let Some(k) = cat::browser_index(base) {
        return Some(("tarayıcı", None, Origin::Browser(k)));
    }
    if let Some(k) = cat::forged_index(base) {
        return Some(("sahte tarayıcı", None, Origin::Forged(k)));
    }
    let c = catalog();
    if let Some(s) = c.by_fam.get(base).map(|l| &c.stages[l[0]]) {
        return Some((s.cat, s.sub, Origin::Catalog));
    }
    let n = names(app);
    if n.program.contains(base) {
        Some(("diğer bot", None, Origin::Program))
    } else {
        n.unknown.contains(base).then_some(("bilinmeyen", None, Origin::Unknown))
    }
}

/// Each company with its families, from the table and the catalogue.
pub fn operators() -> IndexMap<String, Vec<String>> {
    let mut out: IndexMap<String, Vec<String>> = IndexMap::new();
    for (fam, .., op) in TABLE {
        if let Some(op) = op {
            out.entry(op.into()).or_default().push(fam.into());
        }
    }
    let c = catalog();
    for (fam, m) in c.meta.iter().filter(|(f, _)| c.by_fam.contains_key(*f)) {
        if let Some(op) = &m.operator {
            let l = out.entry(op.clone()).or_default();
            if !l.contains(fam) {
                l.push(fam.clone());
            }
        }
    }
    out
}

fn families_of(op: &str) -> Vec<String> {
    let op = op.trim().to_lowercase();
    operators().into_iter().find(|(k, _)| k.to_lowercase() == op).map(|x| x.1).unwrap_or_default()
}

/// What a rule aims at, as parts that start where the user agent does; it acts when one of them fits.
fn parts(app: &App, scope: &str, value: &str) -> Result<Arc<Vec<String>>, String> {
    cached(&app.ua.parts, (scope.to_string(), value.to_string(), catalog().version), KEEP, || build_parts(app, scope, value).map(Arc::new))
}

fn build_parts(app: &App, scope: &str, value: &str) -> Result<Vec<String>, String> {
    let c = catalog();
    let or_nothing = |v: Vec<String>| if v.is_empty() { vec![NOTHING.to_string()] } else { v };
    Ok(match scope {
        "category" => {
            if !cat::CATS.contains(&value) {
                return Err(format!("geçersiz kategori: {value}"));
            }
            match value {
                "boş" => vec![EMPTY.into()],
                "tarayıcı" => vec![format!("{}{}{}", *NOT_PROGRAM, positive(&ANY_BROWSER), *NOT_TABLE)],
                "sahte tarayıcı" => vec![format!("{}{}", *FORGED_ANY, *NOT_TABLE)],
                _ => {
                    let wanted: Wanted = &|c, _, _| c == value;
                    let n = names(app);
                    let mut out = from_table(wanted);
                    out.extend(from_catalog(&c, wanted));
                    let own = |l: &IndexSet<String>, program| from_names(&c, &l.iter().map(String::as_str).collect::<Vec<_>>(), program, wanted);
                    match value {
                        "diğer bot" => out.extend(own(&n.program, true)),
                        "bilinmeyen" => out.extend(own(&n.unknown, false)),
                        _ => {}
                    }
                    or_nothing(out)
                }
            }
        }
        "subtype" => {
            if !SUBTYPES.contains(&value) {
                return Err(format!("geçersiz AI alt türü: {value} ({})", SUBTYPES.join(", ")));
            }
            let wanted: Wanted = &|c, _, s| c == "AI botu" && s == Some(value);
            let mut out = from_table(wanted);
            out.extend(from_catalog(&c, wanted));
            or_nothing(out)
        }
        "operator" => {
            let fams = families_of(value);
            if fams.is_empty() {
                return Err(format!("bilinen bot ailesi olmayan şirket: {value}"));
            }
            let (table, other): (Vec<String>, Vec<String>) = fams.into_iter().partition(|f| cat::table_index(f).is_some());
            let mut out = if table.is_empty() { Vec::new() } else { from_table(&|_, f, _| table.iter().any(|t| t == f)) };
            if !other.is_empty() {
                out.extend(from_catalog(&c, &|_, f, _| other.iter().any(|t| t == f)));
            }
            or_nothing(out)
        }
        "family" => return family_parts(&c, value, family(app, value).map(|x| x.2)),
        "pattern" => {
            if value.is_empty() || value.chars().count() > 2000 {
                return Err("kalıp boş ya da çok uzun".into());
            }
            vec![if value == "-" { EMPTY.into() } else { literal(value, true) + "$" }]
        }
        "regex" => vec![typed(value)?.1],
        "contains" => {
            if !(3..=200).contains(&value.chars().count()) {
                return Err("aranan metin 3–200 karakter olmalı".into());
            }
            // a blank ends the key of a map line
            vec![format!("(?i:.*?{})", escape(value)).replace("\\ ", r"\x20").replace(' ', r"\x20")]
        }
        _ => return Err(format!("geçersiz kapsam ({})", SCOPES.join(", "))),
    })
}

fn family_parts(c: &cat::Catalog, value: &str, from: Option<Origin>) -> Result<Vec<String>, String> {
    static NAME: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^(?:[A-Za-z][\w.\-]{0,40}|[A-Za-z0-9][\w.\-]{0,60})$").expect("a fixed expression"));
    let (fam, cap) = split_family(value);
    if cap.is_some() && cat::browser_index(fam).is_none() {
        return Err("sürüm sınırı ('<N') yalnız tarayıcı ailelerinde kullanılabilir".into());
    }
    if cap.is_some_and(|c| !(1..=100_000).contains(&c)) {
        return Err("sürüm sınırı 1..100000 olmalı".into());
    }
    let wanted: Wanted = &|_, f, _| f == fam;
    Ok(match from {
        Some(Origin::Empty) => vec![EMPTY.into()],
        Some(Origin::Table) => from_table(wanted),
        Some(Origin::Browser(k)) => {
            let (_, rx, before) = BROWSERS[k];
            let earlier = BROWSERS[..k].iter().map(|b| b.1).collect::<Vec<_>>().join("|");
            let version = cap.map(|c| positive(&(before.to_string() + &below(c)))).unwrap_or_default();
            vec![format!("{}{}{version}{}{}", *NOT_PROGRAM, positive(rx), *NOT_TABLE, negative(&earlier))]
        }
        Some(Origin::Forged(k)) => {
            let earlier = FORGED[..k].iter().filter_map(|f| f.1).collect::<Vec<_>>().join("|");
            vec![format!("{}{}{}{}", *FORGED_ANY, FORGED[k].1.map(positive).unwrap_or_default(), negative(&earlier), *NOT_TABLE)]
        }
        Some(Origin::Catalog) => from_catalog(c, wanted),
        _ => {
            let token = fam.strip_suffix(cat::SAME_NAME).unwrap_or(fam);
            if token != "Diğer" && !NAME.is_match(token) {
                return Err(format!("bilinmeyen aile: {fam}"));
            }
            // a name not seen yet is written both ways
            let mut out = Vec::new();
            if from != Some(Origin::Unknown) {
                out.extend(from_names(c, &[fam], true, wanted));
            }
            if from != Some(Origin::Program) {
                out.extend(from_names(c, &[fam], false, wanted));
            }
            out
        }
    })
}

// ---------- a rule ----------

#[derive(Clone)]
pub struct Rule {
    pub id: String,
    pub scope: String,
    pub value: String,
    pub action: String,
    pub host: Option<String>,
    pub enabled: bool,
    pub note: String,
    /// the name of a ready-made rule
    pub name: Option<&'static str>,
    created: Option<Value>,
    /// of `EXTRA`: requests a minute (`rate`) or in 24 hours (`quota`), counted for each site or for all (`rl_scope`);
    /// `path`, `hours` ("22-6"), `expires`, and `cf`: mirrored to Cloudflare
    pub extra: Map<String, Value>,
}

impl Rule {
    /// A rule that is not stored, to see what it would do.
    pub fn trial(scope: String, value: String, action: String, host: Option<String>, extra: Map<String, Value>) -> Rule {
        Rule { id: String::new(), scope, value, action, host, enabled: true, note: String::new(), name: None, created: None, extra }
    }

    fn read(m: &Map<String, Value>) -> Rule {
        let get = |k: &str| m.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        Rule {
            id: get("id"),
            scope: get("scope"),
            value: get("value"),
            action: get("action"),
            host: Some(get("host")).filter(|h| !h.is_empty()),
            enabled: m.get("enabled").is_none_or(truthy),
            note: get("note"),
            name: None,
            created: m.get("created").filter(|c| !c.is_null()).cloned(),
            extra: EXTRA.iter().filter_map(|k| Some((k.to_string(), m.get(*k).filter(|v| !v.is_null() && *v != "")?.clone()))).collect(),
        }
    }

    pub fn json(&self) -> Value {
        let mut v = json!({
            "id": self.id, "scope": self.scope, "value": self.value, "action": self.action, "host": self.host, "enabled": self.enabled, "note": self.note,
            "builtin": self.name.is_some(),
        });
        if let Some(n) = self.name {
            v["name"] = n.into();
        }
        if let Some(c) = &self.created {
            v["created"] = c.clone();
        }
        for (k, x) in &self.extra {
            v[k] = x.clone();
        }
        v
    }

    fn word(&self, k: &str) -> Option<&str> {
        self.extra.get(k).and_then(Value::as_str)
    }

    pub fn expires(&self) -> Option<f64> {
        self.extra.get("expires").and_then(Value::as_f64).filter(|e| *e != 0.0)
    }

    /// On, not over, and inside its hours.
    pub fn active(&self) -> bool {
        self.enabled && self.expires().is_none_or(|e| crate::db::now() < e) && self.word("hours").is_none_or(in_hours)
    }

    fn is_allow(&self) -> bool {
        self.action == "allow"
    }
}

/// "22-6": is it that time now, by the clock of this server?
fn in_hours(h: &str) -> bool {
    let Some((a, b)) = h.split_once('-').and_then(|(a, b)| Some((a.parse::<i8>().ok()?, b.parse::<i8>().ok()?))) else { return true };
    let now = jiff::Zoned::now().hour();
    if a < b { (a..b).contains(&now) } else { now >= a || now < b }
}

fn wide(scope: &str) -> f64 {
    match scope {
        "category" => 5.0,
        "subtype" => 4.0,
        "regex" | "contains" => 3.0,
        "operator" => 2.5,
        "family" => 2.0,
        _ => 1.0,
    }
}

type Aim = (Option<String>, Option<String>, Option<String>);

/// The category, family and kind a rule aims at, as far as they are certain.
fn aim(app: &App, scope: &str, value: &str) -> Aim {
    let own = |s: &str| Some(s.to_string());
    match scope {
        "category" => (own(value), None, None),
        "subtype" => (own("AI botu"), None, own(value)),
        "operator" => {
            let cats: HashSet<Option<&str>> = families_of(value).iter().map(|f| family(app, f).map(|x| x.0)).collect();
            (if cats.len() == 1 { cats.into_iter().next().flatten().map(str::to_string) } else { None }, None, None)
        }
        "family" => {
            let fam = split_family(value).0;
            let k = family(app, fam);
            (k.map(|x| x.0.to_string()), own(fam), k.and_then(|x| x.1).map(str::to_string))
        }
        "pattern" if matches!(value, "" | "-") => (own("boş"), own(cat::EMPTY_FAM), None),
        "pattern" => {
            let k = parse(&value.replace('#', "1"));
            (own(k.cat), own(&k.fam), k.sub.map(str::to_string))
        }
        _ => (None, None, None),
    }
}

/// Does the allowing rule `a` take something out of `r`: `r` is the wider one, and both can mean the same requests.
fn excepted(app: &App, r: &Rule, a: &Rule) -> bool {
    if a.host.is_some() && r.host.is_some() && a.host != r.host {
        return false;
    }
    let (wa, wr) = (wide(&a.scope), wide(&r.scope));
    if wr < wa || wr == wa && !(r.host.is_none() && a.host.is_some()) {
        return false;
    }
    let ((rc, rf, rs), (ac, af, asub)) = (aim(app, &r.scope, &r.value), aim(app, &a.scope, &a.value));
    match r.scope.as_str() {
        "category" | "subtype" if ac.is_some() && ac != rc => false,
        "subtype" if asub.is_some() && asub != rs => false,
        "family" | "pattern" if af.is_some() && af != rf => false,
        "operator" => af.is_none_or(|f| families_of(&r.value).contains(&f)),
        _ => true,
    }
}

/// An expression compiled for this program; they are used again and again.
fn pattern(rx: &str) -> Result<Arc<Regex>, String> {
    static KEPT: LazyLock<crate::lock::Mutex<HashMap<String, Arc<Regex>>>> = LazyLock::new(Default::default);
    if let Some(r) = KEPT.lock().unwrap_or_else(|e| e.into_inner()).get(rx) {
        return Ok(r.clone());
    }
    let r = Arc::new(compile(rx)?);
    let mut g = KEPT.lock().unwrap_or_else(|e| e.into_inner());
    if g.len() >= 8192 {
        g.clear();
    }
    g.insert(rx.into(), r.clone());
    Ok(r)
}

fn host_pattern(host: &str) -> String {
    escape(host) + if host.contains(':') { "" } else { r"(?::\d+)?" }
}

/// A path as in robots.txt: a start, `*` for anything, `$` for the end. HAProxy's `url` is the path and the query.
fn path_pattern(p: &str) -> String {
    let (body, end) = p.strip_suffix('$').map_or((p, false), |b| (b, true));
    let mut out = String::new();
    for c in body.chars() {
        match c {
            '*' => out.push_str("[^|]*"),
            '.' => out.push_str(r"\."),
            c if c.is_ascii_alphanumeric() || "/-_".contains(c) => out.push(c),
            // HAProxy compares bytes
            c => c.encode_utf8(&mut [0; 4]).bytes().for_each(|b| out.push_str(&format!("\\x{b:02x}"))),
        }
    }
    if end {
        out.push_str(r"(?=\||\?)");
    }
    out
}

pub type Entries = Vec<(&'static str, String)>;

/// A rule as entries of maps; none for an allowing rule. `allows`: the rules that may take something out of it.
pub fn entries(app: &App, r: &Rule, allows: &[Rule]) -> Result<Entries, String> {
    let targets = parts(app, &r.scope, &r.value)?;
    if r.is_allow() {
        return Ok(Vec::new());
    }
    let (mut everywhere, mut on_site) = (String::new(), Vec::new());
    for a in allows.iter().filter(|a| a.enabled && (a.id.is_empty() || a.id != r.id)) {
        if !excepted(app, r, a) {
            continue;
        }
        let Ok(p) = parts(app, &a.scope, &a.value) else { continue };
        let part = if let [one] = &p[..] { one.clone() } else { format!("(?:{})", p.join("|")) };
        match a.host.as_ref().filter(|_| r.host.is_none()) {
            Some(h) => on_site.push((host_pattern(h), part)),
            None => everywhere.push_str(&format!("(?!{part})")),
        }
    }
    let (deny, path) = (r.action == "deny", r.word("path"));
    let mut out = Vec::with_capacity(targets.len());
    for t in targets.iter() {
        // the rule's own part first: the exceptions are looked at only for what it fits
        let ua = if everywhere.is_empty() { t.clone() } else { format!("(?={t}){everywhere}") };
        let raw = format!("^{ua}");
        let rx = pattern(&raw).map_err(|e| format!("derlenen ifade geçersiz: {e}"))?;
        let empty = ["", "-"].iter().any(|s| rx.is_match(s).unwrap_or(false));
        let host = r.host.as_deref().map(host_pattern);
        let entry = match r.action.as_str() {
            "limit" | "quota" => (LIMITED, raw),
            action if path.is_some() || action == "tarpit" => {
                let ex: String = if host.is_some() { String::new() } else { on_site.iter().map(|(h, a)| format!("(?!{h}[^|]*\\|{a})")).collect() };
                let map = match action {
                    "deny" => "ua_path_deny",
                    "challenge" => "ua_path_chal",
                    _ => "ua_tp",
                };
                (map, format!("^{ex}{}{}[^|]*\\|{ua}", host.as_deref().unwrap_or("[^/|]*"), path.map(path_pattern).unwrap_or_default()))
            }
            _ => {
                let by_site = if deny { "ua_host_deny" } else { "ua_host_chal" };
                if let Some(h) = host {
                    (by_site, format!("^{h}\\|{ua}"))
                } else if !on_site.is_empty() || empty {
                    let ex: String = on_site.iter().map(|(h, a)| format!("(?!{h}\\|{a})")).collect();
                    (by_site, format!("^{ex}[^|]*\\|{ua}"))
                } else {
                    (if deny { "ua_rule_deny" } else { "ua_chal" }, raw)
                }
            }
        };
        let n = entry.1.chars().count();
        if n > HARD_ENTRY {
            return Err(format!("derlenen ifade çok büyük ({n} karakter > {HARD_ENTRY}); daha dar bir kapsam ya da daha az izin kuralı kullanın"));
        }
        out.push(entry);
    }
    Ok(out)
}

/// What a request's address is to HAProxy: path and query.
fn url_of(e: &Event) -> String {
    let path = if e.path.is_empty() { "/" } else { &e.path };
    if e.query.is_empty() { path.to_string() } else { format!("{path}?{}", e.query) }
}

/// Does a rule act on a request? The same expressions on the same texts as in HAProxy.
pub struct Matcher {
    raw: Vec<Arc<Regex>>,
    by_site: Vec<Arc<Regex>>,
    by_url: Vec<Arc<Regex>>,
    seen: HashMap<(Option<Sym>, Sym), bool>,
}

impl Matcher {
    pub fn new(entries: &Entries) -> Matcher {
        let of = |maps: &[&str]| entries.iter().filter(|(m, _)| maps.contains(m)).filter_map(|(_, rx)| pattern(rx).ok()).collect();
        Matcher { raw: of(&["ua_rule_deny", "ua_chal", LIMITED]), by_site: of(&["ua_host_deny", "ua_host_chal"]), by_url: of(&["ua_path_deny", "ua_path_chal", "ua_tp"]), seen: HashMap::new() }
    }

    pub fn fits(&mut self, e: &Event) -> bool {
        let any = |l: &[Arc<Regex>], s: &str| l.iter().any(|rx| rx.is_match(s).unwrap_or(false));
        let host = if &*e.host == "-" { "" } else { &e.host };
        let ua = if &*e.ua == "-" { "" } else { &e.ua };
        if !self.by_url.is_empty() {
            return any(&self.by_url, &format!("{host}{}|{ua}", url_of(e)));
        }
        let key = ((!self.by_site.is_empty()).then(|| e.host.clone()), e.ua.clone());
        if let Some(v) = self.seen.get(&key) {
            return *v;
        }
        let v = !ua.is_empty() && any(&self.raw, ua) || !self.by_site.is_empty() && any(&self.by_site, &format!("{host}|{ua}"));
        if self.seen.len() >= 500_000 {
            self.seen.clear();
        }
        self.seen.insert(key, v);
        v
    }
}

// ---------- the stored rules ----------

struct State {
    seq: i64,
    rules: Vec<Map<String, Value>>,
    builtins: Map<String, Value>,
}

impl State {
    fn read(app: &App) -> State {
        let v = app.db.setting(SETTING).unwrap_or_default();
        State {
            seq: v["seq"].as_i64().unwrap_or(0),
            rules: v["rules"].as_array().into_iter().flatten().filter(|r| truthy(&r["id"])).filter_map(|r| r.as_object().cloned()).collect(),
            builtins: v["builtins"].as_object().cloned().unwrap_or_default(),
        }
    }

    fn json(&self) -> Value {
        json!({"seq": self.seq, "rules": self.rules, "builtins": self.builtins})
    }

    fn list(&self) -> Vec<Rule> {
        let ready = BUILTINS.iter().map(|b| {
            let o = self.builtins.get(b.id).unwrap_or(&Value::Null);
            Rule {
                id: b.id.into(),
                scope: b.scope.into(),
                value: b.value.into(),
                action: o["action"].as_str().filter(|a| matches!(*a, "challenge" | "deny")).unwrap_or(b.action).into(),
                host: None,
                enabled: truthy(&o["enabled"]),
                note: b.note.into(),
                name: Some(b.name),
                created: None,
                extra: Map::new(),
            }
        });
        ready.chain(self.rules.iter().map(Rule::read)).collect()
    }
}

pub fn list(app: &App) -> Vec<Rule> {
    State::read(app).list()
}

/// The allowing rules. `now`: only those that are in force at this moment.
fn allowing(rules: &[Rule], now: bool) -> Vec<Rule> {
    rules.iter().filter(|r| r.is_allow() && if now { r.active() } else { r.enabled }).cloned().collect()
}

/// Every rule with its entries, or why it has none.
fn compiled(app: &App, rules: Vec<Rule>) -> Vec<(Rule, Result<Entries, String>)> {
    // the user agents of the traffic have to be known before the overlaps are looked for
    names(app);
    let allows = allowing(&rules, true);
    rules.into_iter().map(|r| (entries(app, &r, &allows), r)).map(|(e, r)| (r, e)).collect()
}

/// What HAProxy says against an expression. `ask`: all that will be asked about, so that one start answers for them.
fn refusals(app: &App, ask: &[&str]) -> HashMap<String, String> {
    let new: Vec<String> = {
        let g = app.ua.pcre.lock().unwrap_or_else(|e| e.into_inner());
        ask.iter().filter(|rx| !g.contains_key(**rx)).map(|rx| rx.to_string()).collect::<BTreeSet<_>>().into_iter().collect()
    };
    if !new.is_empty() {
        let bad = cat::refused(&new);
        let told: Vec<(String, Option<String>)> = new.into_iter().map(|rx| (bad.contains(&rx).then(|| crate::enforce::pcre_error(&rx)).flatten(), rx)).map(|(e, rx)| (rx, e)).collect();
        let mut g = app.ua.pcre.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() > 5000 {
            g.clear();
        }
        g.extend(told);
    }
    let g = app.ua.pcre.lock().unwrap_or_else(|e| e.into_inner());
    ask.iter().filter_map(|rx| Some((rx.to_string(), g.get(*rx)?.clone()?))).collect()
}

/// map → (expression, rule)
type Items = IndexMap<&'static str, Vec<(String, String)>>;

/// Everything the rules in force put into the maps, and what kept a rule out.
fn items(app: &App, st: &State) -> (Items, Vec<String>) {
    let mut out: Items = MAPS.into_iter().chain([LIMITED]).map(|m| (m, Vec::new())).collect();
    let (mut seen, mut errs) = (HashSet::new(), Vec::new());
    let done: Vec<_> = compiled(app, st.list()).into_iter().filter(|(r, _)| !r.is_allow() && r.active()).collect();
    let all: Vec<&str> = done.iter().filter_map(|(_, e)| e.as_ref().ok()).flatten().map(|(_, rx)| rx.as_str()).collect();
    let bad = refusals(app, &all);
    for (r, e) in &done {
        let list = match e {
            Ok(l) => l,
            Err(e) => {
                errs.push(format!("{}: {e}", r.id));
                continue;
            }
        };
        if let Some(why) = list.iter().find_map(|(_, rx)| bad.get(rx)) {
            errs.push(format!("{}: HAProxy (PCRE) kabul etmedi: {why}", r.id));
            continue;
        }
        for (map, rx) in list {
            if seen.insert((*map, rx.as_str())) {
                out[map].push((rx.clone(), r.id.clone()));
            }
        }
    }
    (out, errs)
}

/// What the maps were last written from.
#[derive(Default)]
pub struct Applied {
    from: Option<Value>,
    items: Items,
    pub warn: Option<String>,
}

/// The rules that limit how often, as entries of the crawler maps: expression → key, key → requests a minute, keys counted
/// for each site, key → requests in 24 hours.
#[derive(Default)]
pub struct Limits {
    pub ua: Vec<(String, String)>,
    pub rl: Vec<(String, String)>,
    pub rl_site: Vec<(String, String)>,
    pub quota: Vec<(String, String)>,
}

pub fn limit_items(app: &App) -> Limits {
    let written = app.ua.applied().items.get(LIMITED).cloned().unwrap_or_default();
    let mut out = Limits::default();
    if written.is_empty() {
        return out;
    }
    let rules: HashMap<String, Rule> = list(app).into_iter().map(|r| (r.id.clone(), r)).collect();
    let mut keys = HashSet::new();
    for (rx, id) in written {
        let Some(r) = rules.get(&id) else { continue };
        let limit = r.action == "limit";
        let Some(n) = r.extra.get(if limit { "rate" } else { "quota" }).and_then(whole) else { continue };
        let key = format!("ua-{id}");
        out.ua.push((rx, key.clone()));
        // a rule of several entries has one counter
        if !keys.insert(id) {
            continue;
        }
        if r.word("rl_scope") == Some("site") {
            out.rl_site.push((key.clone(), "1".into()));
        }
        (if limit { &mut out.rl } else { &mut out.quota }).push((key, n.to_string()));
    }
    out
}

/// Writes the maps; `Applied::warn` tells what went wrong. The rules are stored by now: `limit_items` reads them.
fn write(app: &App, st: &State, built: Option<(Items, Vec<String>)>) {
    let (items, mut errs) = built.unwrap_or_else(|| items(app, st));
    let ok = MAPS.iter().fold(true, |ok, m| app.writer.maps.sync(m, &items[m]) && ok);
    if !ok {
        errs.push("harita runtime senkronu başarısız (dosyalar yazıldı)".into());
    }
    let warn = (!errs.is_empty()).then(|| errs.join("; "));
    *app.ua.applied() = Applied { from: Some(st.json()), items, warn };
    // the limits are entries of the crawler maps
    crate::botpolicy::apply_policy(app);
    app.ua.forget();
}

/// Writes the maps from what is stored (after settings were restored); the warning when something went wrong.
pub fn sync(app: &App) -> Result<(), String> {
    let _one = app.ua.one();
    write(app, &State::read(app), None);
    cloudflare(app);
    app.ua.applied().warn.clone().map_or(Ok(()), Err)
}

/// Writes the maps again when the stored rules changed (also by taking back a record of the audit log); `look`: also when
/// the same rules now lead to other entries: a new catalogue, new names, the hours or the end of a rule.
pub fn follow(app: &App, look: bool) {
    let _one = app.ua.one();
    let st = State::read(app);
    if app.ua.applied().from.as_ref() != Some(&st.json()) {
        write(app, &st, None);
    } else if look {
        let built = items(app, &st);
        let same = app.ua.applied().items == built.0;
        if !same {
            write(app, &st, Some(built));
        }
    }
}

fn cloudflare(app: &App) {
    app.writer.cloudflare_changed();
}

fn save(app: &App, st: &State, actor: &str) -> Result<(), String> {
    let (old, new) = (app.db.setting(SETTING).unwrap_or(Value::Null), st.json());
    if old != new {
        app.db.set_setting(SETTING, &new).map_err(|e| e.to_string())?;
        record(&app.db, actor, "setting", &json!({"key": SETTING, "old": old, "new": new}), Some(&json!({"op": "setting", "key": SETTING, "value": old})));
    }
    write(app, st, None);
    cloudflare(app);
    Ok(())
}

// ---------- what is asked for ----------

fn norm_host(v: &Value) -> Result<Option<String>, String> {
    let raw = text(v);
    let h = raw.trim().to_lowercase().trim_end_matches('.').to_string();
    if h.is_empty() {
        return Ok(None);
    }
    if crate::enforce::HOST.is_match(&h) { Ok(Some(h)) } else { Err(format!("geçersiz host: {raw}")) }
}

/// The optional fields of a rule.
pub fn extras(j: &Value, action: &str) -> Result<Map<String, Value>, String> {
    static HOURS: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^([0-9]{1,2})\s*-\s*([0-9]{1,2})$").expect("a fixed expression"));
    let mut out = Map::new();
    let limited = matches!(action, "limit" | "quota");
    if action == "limit" {
        let n = whole(&j["rate"]).ok_or("hız sınırı için istek/dk sayısı gerekli")?;
        if !(1..=100_000).contains(&n) {
            return Err("istek/dk 1–100000 olmalı".into());
        }
        out.insert("rate".into(), n.into());
    }
    if action == "quota" {
        let n = whole(&j["quota"]).ok_or("günlük kota için istek sayısı gerekli")?;
        if !(1..=10_000_000).contains(&n) {
            return Err("günlük kota 1–10.000.000 olmalı".into());
        }
        out.insert("quota".into(), n.into());
    }
    if limited {
        out.insert("rl_scope".into(), if j["rl_scope"] == "site" { "site" } else { "all" }.into());
    }
    let p = text(&j["path"]).trim().to_string();
    if !p.is_empty() {
        if limited || action == "allow" {
            return Err("yol kalıbı yalnız engel, challenge ve yavaşlatmada kullanılabilir".into());
        }
        if !p.starts_with('/') || p.chars().count() > 200 || p.contains(['|', ' ']) {
            return Err("yol kalıbı '/' ile başlamalı, boşluk ve '|' içermemeli (en çok 200 karakter)".into());
        }
        out.insert("path".into(), p.into());
    }
    let h = text(&j["hours"]).trim().to_string();
    if !h.is_empty() {
        let two = HOURS.captures(&h).and_then(|m| Some((m[1].parse::<u8>().ok()?, m[2].parse::<u8>().ok()?)));
        let (a, b) = two.filter(|(a, b)| *a <= 23 && *b <= 24 && a != b).ok_or("saat penceresi 'BAŞ-BİTİŞ' biçiminde olmalı, ör. 2-7 ya da 22-6 (Türkiye saati)")?;
        out.insert("hours".into(), format!("{a}-{b}").into());
    }
    let days = &j["expires_days"];
    if truthy(days) && *days != "0" {
        let d = days.as_f64().or_else(|| days.as_str()?.trim().parse().ok()).ok_or("süre gün olarak sayı olmalı")?;
        if !(d > 0.0 && d <= 3650.0) {
            return Err("süre 0–3650 gün olmalı".into());
        }
        out.insert("expires".into(), ((crate::db::now() + d * 86400.0).round() as i64).into());
    }
    if switched(&j["cf"]) {
        if action != "deny" {
            return Err("Cloudflare'e yalnız engel kuralları itilebilir".into());
        }
        out.insert("cf".into(), true.into());
    }
    Ok(out)
}

type Asked = (String, String, String, Option<String>);

/// Scope, value, action and site, checked and tidied. A mistake in the target shows here.
pub fn validate(app: &App, scope: &Value, value: &Value, action: &str, host: &Value) -> Result<Asked, String> {
    let (scope, action) = (text(scope).trim().to_string(), action.trim().to_string());
    let mut value = if scope == "pattern" { text(value) } else { text(value).trim().to_string() };
    if !SCOPES.contains(&scope.as_str()) {
        return Err(format!("geçersiz kapsam ({})", SCOPES.join(", ")));
    }
    if !ACTIONS.contains(&action.as_str()) {
        return Err(format!("geçersiz eylem ({})", ACTIONS.join(", ")));
    }
    if value.is_empty() {
        return Err("değer boş olamaz".into());
    }
    if scope == "regex" {
        value = typed(&value)?.0;
    }
    if scope == "operator" {
        let low = value.to_lowercase();
        value = operators().into_keys().find(|k| k.to_lowercase() == low).unwrap_or(value);
    }
    let host = norm_host(host)?;
    parts(app, &scope, &value)?;
    if action == "allow" {
        if let Some(c) = aim(app, &scope, &value).0.filter(|c| NO_ALLOW.contains(&c.as_str())) {
            return Err(format!("'{c}' için izin verilemez: izin yalnız doğrulanabilen bot aileleri için anlamlıdır (UA kolayca taklit edilir)"));
        }
    }
    Ok((scope, value, action, host))
}

fn no(err: impl Into<String>) -> Value {
    json!({"ok": false, "err": err.into()})
}

/// Why a rule should not be saved without `force`: genuine crawlers, every browser, half of the traffic.
fn guard(app: &App, r: &Rule, force: bool) -> Option<Value> {
    if r.is_allow() || force {
        return None;
    }
    let sim = match simulate(app, r, 60) {
        Ok(s) => s,
        Err(e) => return Some(no(e)),
    };
    let hit: Vec<String> = sim["bots"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|b| b["policy"] != "deny")
        .take(5)
        .map(|b| format!("{} ({} istek, {} IP, politika: {})", text(&b["fam"]), b["n"], b["ips"], text(&b["policy"])))
        .collect();
    let (total, n) = (sim["total"].as_u64().unwrap_or(0), sim["requests"].as_u64().unwrap_or(0));
    let err = if !hit.is_empty() {
        format!("Bu kural son 60 dk'da doğrulanmış botlara uyuyor: {}. Bot politikasını kullanın ya da force ile zorlayın.", hit.join(", "))
    } else if r.scope == "category" && r.value == "tarayıcı" {
        format!("Tarayıcı kategorisinin tamamına {} tüm gerçek ziyaretçileri etkiler; emin iseniz force ile zorlayın.", if r.action == "deny" { "engel" } else { "doğrulama" })
    } else if total >= 100 && n * 2 >= total {
        format!("Bu kural son 60 dk'daki isteklerin %{}'ine uyuyor; emin iseniz force ile zorlayın.", percent(n, total))
    } else {
        return None;
    };
    Some(json!({"ok": false, "need_force": true, "sim": sim, "err": err}))
}

pub fn percent(a: u64, b: u64) -> i64 {
    (100.0 * a as f64 / b as f64).round_ties_even() as i64
}

/// A new rule, as asked for.
#[derive(Default)]
pub struct New<'a> {
    pub scope: Value,
    pub value: Value,
    pub action: String,
    pub host: Value,
    pub note: String,
    pub actor: &'a str,
    pub force: bool,
    pub disabled: bool,
    pub extra: Map<String, Value>,
}

/// → `{ok, id?, err?, need_force?}`
pub fn add(app: &App, new: New) -> Value {
    let checked = validate(app, &new.scope, &new.value, &new.action, &new.host).and_then(|a| {
        if matches!(a.2.as_str(), "limit" | "quota") {
            if a.3.is_some() {
                return Err("hız sınırı ve günlük kota bütün sitelerde geçerlidir; site başına ayrı sayaç için 'sayaç: site başına' seçin".into());
            }
            numbered(&a.2, &new.extra)?;
        }
        Ok(a)
    });
    let (scope, value, action, host) = match checked {
        Ok(a) => a,
        Err(e) => return no(e),
    };
    let _one = app.ua.one();
    let mut st = State::read(app);
    let rules = st.list();
    if let Some(r) = rules.iter().find(|r| r.scope == scope && r.value == value && r.host == host && r.extra.get("path") == new.extra.get("path")) {
        return match r.name {
            Some(n) => no(format!("Bu kural hazır kural olarak var ({n}); onu açın.")),
            None => json!({"ok": false, "err": format!("Aynı kapsam/değer/host için kural zaten var ({})", r.id), "id": r.id}),
        };
    }
    let id = format!("r{}", st.seq + 1);
    let created = crate::db::now().round() as i64;
    let mut raw = json!({
        "id": id, "scope": scope, "value": value, "action": action, "host": host, "enabled": !new.disabled, "note": new.note.chars().take(300).collect::<String>(), "created": created,
    });
    for (k, v) in new.extra {
        raw[k] = v;
    }
    let Value::Object(raw) = raw else { unreachable!() };
    let rule = Rule::read(&raw);
    let made = match entries(app, &rule, &allowing(&rules, false)) {
        Ok(e) => e,
        Err(e) => return no(e),
    };
    let all: Vec<&str> = made.iter().map(|(_, rx)| rx.as_str()).collect();
    if let Some(why) = refusals(app, &all).into_values().next() {
        return no(format!("HAProxy (PCRE) bu ifadeyi kabul etmedi: {why}"));
    }
    if rule.enabled {
        if let Some(g) = guard(app, &rule, new.force) {
            return g;
        }
    }
    st.seq += 1;
    st.rules.push(raw);
    if let Err(e) = save(app, &st, new.actor) {
        return no(e);
    }
    let mut out = json!({"ok": true, "id": id});
    if let Some(w) = &app.ua.applied().warn {
        out["warn"] = w.as_str().into();
    }
    out
}

/// A limit without its number would limit nothing.
fn numbered(action: &str, extra: &Map<String, Value>) -> Result<(), String> {
    match action {
        "limit" if !extra.contains_key("rate") => Err("hız sınırı için istek/dk sayısı gerekli".into()),
        "quota" if !extra.contains_key("quota") => Err("günlük kota için istek sayısı gerekli".into()),
        _ => Ok(()),
    }
}

fn saved(app: &App, st: &State, actor: &str, id: Option<&str>) -> Value {
    let mut out = match save(app, st, actor) {
        Ok(()) => json!({"ok": true}),
        Err(e) => no(e),
    };
    if let Some(id) = id {
        out["id"] = id.into();
    }
    out
}

/// The switch beside a category, a family …: one action for it, or `default` for none.
pub fn set(app: &App, scope: &str, value: &str, action: &str, host: &Value, force: bool, actor: &str) -> Value {
    if action == "default" {
        let host = match norm_host(host) {
            Ok(h) => h,
            Err(e) => return no(e),
        };
        let _one = app.ua.one();
        let mut st = State::read(app);
        let n = st.rules.len();
        st.rules.retain(|r| {
            let r = Rule::read(r);
            !(r.scope == scope && r.value == value && r.host == host)
        });
        let mut changed = n != st.rules.len();
        if let Some(b) = BUILTINS.iter().find(|b| b.scope == scope && b.value == value && host.is_none()) {
            if let Some(o) = st.builtins.get_mut(b.id).filter(|o| truthy(&o["enabled"])) {
                o["enabled"] = false.into();
                changed = true;
            }
        }
        return if changed { saved(app, &st, actor, None) } else { json!({"ok": true}) };
    }
    let (scope, value, action, site) = match validate(app, &scope.into(), &value.into(), action, host) {
        Ok(a) => a,
        Err(e) => return no(e),
    };
    {
        let _one = app.ua.one();
        let mut st = State::read(app);
        if let Some(b) = BUILTINS.iter().find(|b| b.scope == scope && b.value == value && site.is_none()) {
            if action == "allow" {
                return no("Hazır kurala izin verilemez; kapatın ya da ayrı izin kuralı ekleyin.");
            }
            let mut cand = Rule::trial(scope, value, action.clone(), None, Map::new());
            cand.id = b.id.into();
            if let Some(g) = guard(app, &cand, force) {
                return g;
            }
            st.builtins.insert(b.id.into(), json!({"enabled": true, "action": action}));
            return saved(app, &st, actor, Some(b.id));
        }
        let rules = st.list();
        let at = st.rules.iter().position(|r| {
            let r = Rule::read(r);
            r.scope == scope && r.value == value && r.host == site
        });
        if let Some(at) = at {
            let mut cand = Rule::read(&st.rules[at]);
            (cand.action, cand.enabled) = (action.clone(), true);
            let allows: Vec<Rule> = allowing(&rules, false).into_iter().filter(|a| a.id != cand.id).collect();
            if let Err(e) = numbered(&action, &cand.extra).and_then(|()| entries(app, &cand, &allows).map(|_| ())) {
                return no(e);
            }
            if let Some(g) = guard(app, &cand, force) {
                return g;
            }
            st.rules[at].insert("action".into(), action.into());
            st.rules[at].insert("enabled".into(), true.into());
            return saved(app, &st, actor, Some(&cand.id));
        }
    }
    add(app, New { scope: scope.into(), value: value.into(), action, host: site.into(), actor, force, ..New::default() })
}

pub fn toggle(app: &App, id: &str, on: bool, force: bool, actor: &str) -> Value {
    let _one = app.ua.one();
    let mut st = State::read(app);
    let Some(mut rule) = st.list().into_iter().find(|r| r.id == id) else { return no("kural bulunamadı") };
    if on && !rule.enabled {
        rule.enabled = true;
        if let Some(g) = guard(app, &rule, force) {
            return g;
        }
    }
    if rule.name.is_some() {
        st.builtins.insert(id.into(), json!({"enabled": on, "action": rule.action}));
    } else {
        for r in st.rules.iter_mut().filter(|r| r.get("id").is_some_and(|i| i == id)) {
            r.insert("enabled".into(), on.into());
        }
    }
    saved(app, &st, actor, None)
}

pub fn delete(app: &App, id: &str, actor: &str) -> Value {
    if BUILTINS.iter().any(|b| b.id == id) {
        return no("Hazır kurallar silinemez; kapatabilirsiniz.");
    }
    let _one = app.ua.one();
    let mut st = State::read(app);
    let n = st.rules.len();
    st.rules.retain(|r| r.get("id").is_none_or(|i| i != id));
    if n == st.rules.len() { no("kural bulunamadı") } else { saved(app, &st, actor, None) }
}

/// The rules as the interface shows them: with their first expression and the requests of the last hour they acted on.
pub fn public(app: &App) -> Value {
    let v = cached(&app.ua.views, "rules".into(), crate::useragents::TTL, || {
        let evs: Vec<Arc<Event>> = app.log.window(60).into_iter().filter(|e| matches!(&*e.act, "ua" | "uatp" | "rl" | "chal" | "chal-ok")).collect();
        let rows: Vec<Value> = compiled(app, list(app))
            .into_iter()
            .map(|(r, made)| {
                let mut o = r.json();
                let first = made.as_ref().ok().and_then(|e| e.first());
                (o["regex"], o["map"], o["hits"], o["active"]) = (json!(first.map(|f| &f.1)), json!(first.map(|f| f.0)), 0.into(), r.active().into());
                match &made {
                    Err(e) => o["err"] = e.as_str().into(),
                    Ok(e) if !e.is_empty() && r.enabled => {
                        let acts: &[&str] = match r.action.as_str() {
                            "deny" => &["ua"],
                            "tarpit" => &["uatp"],
                            "limit" | "quota" => &["rl"],
                            _ => &["chal", "chal-ok"],
                        };
                        let mut m = Matcher::new(e);
                        o["hits"] = evs.iter().filter(|e| acts.contains(&&*e.act) && m.fits(e)).count().into();
                    }
                    Ok(_) => {}
                }
                o
            })
            .collect();
        Arc::new(Value::from(rows))
    });
    (*v).clone()
}

/// (scope, value) → the rule in force there, one for all sites first, and how many there are.
pub type Policies = HashMap<(String, String), (Value, usize)>;

pub fn policies(app: &App) -> Policies {
    let mut by: HashMap<(String, String), Vec<Rule>> = HashMap::new();
    for r in list(app).into_iter().filter(|r| r.enabled) {
        by.entry((r.scope.clone(), r.value.clone())).or_default().push(r);
    }
    by.into_iter()
        .map(|(k, mut l)| {
            l.sort_by(|a, b| a.host.cmp(&b.host));
            let r = &l[0];
            (k, (json!({"id": r.id, "action": r.action, "host": r.host, "builtin": r.name.is_some()}), l.len()))
        })
        .collect()
}

/// Matchers of the enabled rules that ask to verify.
pub fn asking(app: &App) -> Vec<Matcher> {
    let rules = list(app);
    let allows = allowing(&rules, false);
    rules.iter().filter(|r| r.enabled && r.action == "challenge").filter_map(|r| entries(app, r, &allows).ok()).map(|e| Matcher::new(&e)).collect()
}

/// The blocking rule this user agent runs into on a site, for the robots.txt made from the rules.
pub fn deny_rule_for(app: &App, host: &str, ua: &str) -> Option<String> {
    let rules = list(app);
    let allows = allowing(&rules, true);
    let ua = if ua == "-" { "" } else { ua };
    let subject = format!("{host}|{ua}");
    rules.iter().filter(|r| r.action == "deny" && r.active() && r.host.as_deref().is_none_or(|h| h == host) && r.word("path").is_none()).find_map(|r| {
        let hit = entries(app, r, &allows).ok()?.iter().any(|(map, rx)| {
            let s = if *map == "ua_rule_deny" { ua } else { &subject };
            !(ua.is_empty() && *map == "ua_rule_deny") && pattern(rx).is_ok_and(|p| p.is_match(s).unwrap_or(false))
        });
        hit.then(|| format!("{}: {}", r.scope, r.value))
    })
}

/// Blocked user agents to be mirrored to Cloudflare: (site or nothing, text in lower case). Only plain text rules without
/// path and hours: the free plan has no expressions.
pub fn cf_ua_terms(app: &App, zone: &str) -> Vec<(String, String)> {
    static PLAIN: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^[A-Za-z0-9 ._/+:;()-]{3,120}$").expect("a fixed expression"));
    list(app)
        .into_iter()
        .filter(|r| r.extra.get("cf").is_some_and(truthy) && r.action == "deny" && r.scope == "contains" && r.active())
        .filter(|r| r.word("path").is_none() && r.word("hours").is_none() && PLAIN.is_match(&r.value))
        .map(|r| (r.host.unwrap_or_default(), r.value.to_lowercase()))
        .filter(|(h, _)| h.is_empty() || h == zone || h.strip_suffix(zone).is_some_and(|p| p.ends_with('.')))
        .collect()
}

// ---------- what a rule would do ----------

pub fn blocked(act: &str) -> bool {
    act == "rl" || crate::collector::BAN_ACTS.contains(&act)
}

#[derive(Default)]
struct Effect {
    total: u64,
    n: u64,
    blocked: u64,
    ips: HashSet<Sym>,
    sites: IndexMap<Sym, u64>,
    ccs: IndexMap<Sym, u64>,
    uas: IndexMap<Sym, u64>,
}

impl Effect {
    /// → whether the rule fits this request
    fn take(&mut self, m: &mut Matcher, e: &Event) -> bool {
        self.total += 1;
        if !m.fits(e) {
            return false;
        }
        self.n += 1;
        self.blocked += u64::from(blocked(&e.act));
        self.ips.insert(e.ip.clone());
        for (m, k) in [(&mut self.sites, &e.host), (&mut self.ccs, &e.cc), (&mut self.uas, &e.ua)] {
            *m.entry(k.clone()).or_default() += 1;
        }
        true
    }

    fn json(&self, made: &Entries, bots: Vec<Value>) -> Value {
        let top = |m: &IndexMap<Sym, u64>, name: &str| -> Vec<Value> { most_common(m).iter().take(20).map(|(k, n)| json!({name: &**k, "n": n})).collect() };
        let sum = |only: &str| bots.iter().filter(|b| only.is_empty() || b["policy"] == only).filter_map(|b| b["n"].as_u64()).sum::<u64>();
        let first = made.first();
        json!({
            "requests": self.n, "ips": self.ips.len(), "verified_bots": sum(""), "allowed_bots": sum("allow"), "already_blocked": self.blocked,
            "by_host": top(&self.sites, "host"), "by_cc": top(&self.ccs, "cc"), "bots": bots, "regex": first.map(|f| &f.1), "map": first.map(|f| f.0),
            "sample": most_common(&self.uas).iter().take(5).map(|x| &*x.0).collect::<Vec<_>>(), "total": self.total,
        })
    }
}

/// The entries a rule would have. An allowing rule is shown as what it would let through.
fn trial_entries(app: &App, r: &Rule, now: bool) -> Result<Entries, String> {
    let mut r = r.clone();
    if r.is_allow() {
        r.action = "deny".into();
    }
    entries(app, &r, &allowing(&list(app), now))
}

/// The effect on the last `m` minutes.
pub fn simulate(app: &App, r: &Rule, m: i64) -> Result<Value, String> {
    let made = trial_entries(app, r, false)?;
    let (mut rx, mut out) = (Matcher::new(&made), Effect::default());
    let mut crawlers: IndexMap<&str, (u64, HashSet<Sym>)> = IndexMap::new();
    let mut genuine: HashMap<(Sym, Sym), Option<&str>> = HashMap::new();
    for e in app.log.window(m) {
        if !out.take(&mut rx, &e) || parse(&e.ua).claim.is_none() {
            continue;
        }
        let name = *genuine.entry((e.ip.clone(), e.ua.clone())).or_insert_with(|| match app.botcheck.status(&e.ip, &e.ua) {
            (name, Some(true)) => name,
            _ => None,
        });
        if let Some(name) = name {
            let b = crawlers.entry(name).or_default();
            b.0 += 1;
            b.1.insert(e.ip.clone());
        }
    }
    crawlers.sort_by(|_, a, _, b| b.0.cmp(&a.0));
    let bots = crawlers.iter().map(|(fam, (n, ips))| json!({"fam": fam, "n": n, "ips": ips.len(), "policy": crate::botpolicy::policy_of(app, Some(fam))})).collect();
    let mut v = out.json(&made, bots);
    v["minutes"] = m.into();
    Ok(v)
}

/// The effect on the last hours, read back from the request log for at most 45 seconds.
pub fn simulate_log(app: &App, r: &Rule, hours: i64) -> Result<Value, String> {
    let made = trial_entries(app, r, true)?;
    let (mut rx, mut out) = (Matcher::new(&made), Effect::default());
    let read = crate::urlguard::read_back(app.cfg.get("log_file"), hours as f64, Duration::from_secs(45), None, |e| {
        out.take(&mut rx, &e);
    });
    let (covered, partial) = read.map_err(|e| format!("günlük okunamadı: {e}"))?;
    let mut v = out.json(&made, Vec::new());
    (v["minutes"], v["covered_hours"], v["partial"]) = (((covered * 60.0).round() as i64).into(), decimals(covered, 1).into(), partial.into());
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ua_version_limit() {
        for n in [1, 2, 9, 10, 11, 90, 100, 105, 1000, 4711] {
            let rx = compile(&format!("^/{}", below(n))).unwrap();
            for x in (0..12).chain(n - 2..n + 3).chain(n * 10..n * 10 + 2).filter(|x| *x >= 0) {
                assert_eq!(rx.is_match(&format!("/{x}.0")).unwrap(), x < n, "{x} < {n}: {}", below(n));
            }
        }
    }

    #[test]
    fn ua_typed_expressions() {
        assert_eq!(typed("a b").unwrap(), (r"a\x20b".into(), r"(?:.*?(?:a\x20b))".into()));
        assert_eq!(typed("(?i)^x[^a|]").unwrap().1, "(?i:x[^a|])");
        assert!(typed("a|^b").is_err() && typed("^a|b").is_err() && typed("(").is_err() && typed("a\tb").is_err());
        assert_eq!(split_family("Chrome < 100"), ("Chrome", Some(100)));
        assert_eq!(split_family("Chrome<x"), ("Chrome<x", None));
        assert_eq!(path_pattern("/a.b*/c$"), r"/a\.b[^|]*/c(?=\||\?)");
        assert_eq!(chunks(vec!["aa".into(), "bb".into(), "c".into()], 6), ["aa|bb", "c"]);
    }

    /// The expression of a step fits a user agent exactly when the classification ends there.
    #[test]
    fn ua_steps_as_expressions() {
        let uas = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/99.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Linux; Android 13; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/150.0.0.0 Mobile Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36", "TelegramBot (like TwitterBot)", "Twitterbot/1.0", "GPTBot/1.1 ClaudeBot", "ClaudeBot/1.0", "curl/8.0 Googlebot", "curl/8.0", "node", "",
            "Mozilla/5.0 (Windows NT 10.0) Chrome/150.0.0.0 Edg/150.0.0.0 Safari/537.36",
        ];
        let test = |parts: Vec<String>, wanted: &dyn Fn(&cat::Ua) -> bool| {
            let rx: Vec<_> = parts.iter().map(|p| pattern(&format!("^{p}")).unwrap()).collect();
            for u in uas {
                assert_eq!(rx.iter().any(|r| r.is_match(u).unwrap()), wanted(&parse(u)), "{u}");
            }
        };
        for c in ["arama motoru", "sosyal önizleme", "AI botu", "uygulama içi tarayıcı", "kütüphane/araç"] {
            test(from_table(&|x, _, _| x == c), &|u| u.cat == c);
        }
        test(vec![format!("{}{}{}", *NOT_PROGRAM, positive(&ANY_BROWSER), *NOT_TABLE)], &|u| u.cat == "tarayıcı");
        test(vec![format!("{}{}", *FORGED_ANY, *NOT_TABLE)], &|u| u.cat == "sahte tarayıcı");
        test(vec![EMPTY.into()], &|u| u.cat == "boş");
    }
}
