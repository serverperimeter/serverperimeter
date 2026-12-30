//! Answers of /api/ua/* in the shape the screens use; small differences in the server's form are tolerated.
use super::labels::AI_CAT;
use crate::i18n::t;
use crate::json::{Jx, Value};
use std::collections::{HashMap, HashSet};

pub const UNKNOWN: &str = "bilinmeyen";
pub const AI_OTHER: &str = "AI (diğer)";

/// First of these fields that is not null (`a ?? b`).
pub fn pick<'a>(v: &'a Value, keys: &[&str]) -> &'a Value {
    let last = v.g(keys[keys.len() - 1]);
    keys.iter().map(|k| v.g(k)).find(|x| !x.is_null()).unwrap_or(last)
}
pub fn pick_s(v: &Value, keys: &[&str], miss: &str) -> String {
    let x = pick(v, keys);
    if x.is_null() { miss.into() } else { x.text() }
}
/// Policy of a row: a word or `{action}`.
pub fn pol_of(p: &Value) -> String {
    let a = if p.is_string() { p.s() } else { p.g("action").s() };
    if a.is_empty() { "default".into() } else { a.into() }
}
fn texts(v: &Value) -> Vec<String> {
    v.arr().iter().map(Jx::text).collect()
}

#[derive(Clone, Debug, PartialEq)]
pub struct Version {
    pub v: String,
    pub n: f64,
    pub old: bool,
}
/// What is known about a bot; "" = unknown.
#[derive(Clone, Default)]
pub struct Meta {
    pub operator: String,
    pub url: String,
    pub desc: String,
    pub subtype: String,
}
#[derive(Clone)]
pub struct Signal {
    pub label: String,
    pub n: f64,
}
#[derive(Clone)]
pub struct Cat {
    pub cat: String,
    pub n: f64,
    pub ips: f64,
    pub blocked: f64,
    pub policy: String,
}
pub struct Fam {
    pub fam: String,
    pub cat: String,
    pub n: f64,
    pub ips: f64,
    pub blocked: f64,
    pub policy: String,
    pub versions: Vec<Version>,
    pub meta: Option<Meta>,
}
#[derive(Clone)]
pub struct Pat {
    pub id: String,
    pub pattern: String,
    pub fam: String,
    pub cat: String,
    pub n: f64,
    pub ips: f64,
    pub blocked: f64,
    pub score: f64,
    pub signals: Vec<Signal>,
    pub samples: Vec<String>,
    pub meta: Option<Meta>,
    pub policy: String,
    pub hosts: Vec<(String, f64)>,
}
/// Row of the lists "new" and "rising".
pub struct Listed {
    pub id: Option<String>,
    pub pattern: String,
    pub cat: String,
    pub n: Value,
    pub ips: Value,
    pub prev: Option<f64>,
    pub factor: Option<f64>,
}
pub struct Ua {
    pub minutes: Value,
    pub parser: String,
    pub parser_code: String,
    pub coverage: Value,
    pub total: f64,
    pub categories: Vec<Cat>,
    pub families: Vec<Fam>,
    pub patterns: Vec<Pat>,
    pub new: Vec<Listed>,
    pub rising: Vec<Listed>,
    by_id: HashMap<String, usize>,
    fam_cat: HashMap<String, String>,
}
impl Ua {
    pub fn pat(&self, id: &str) -> Option<&Pat> {
        self.by_id.get(id).map(|i| &self.patterns[*i])
    }
    pub fn fam_cat(&self, fam: &str) -> Option<&str> {
        self.fam_cat.get(fam).map(String::as_str)
    }
}

/// `parseFloat`: the number at the start of a text.
fn lead_num(s: &str) -> Option<f64> {
    let s = s.trim_start();
    let mut dot = false;
    let end = s.char_indices().find(|(i, c)| !(c.is_ascii_digit() || (*i == 0 && "+-".contains(*c)) || (*c == '.' && !std::mem::replace(&mut dot, true)))).map_or(s.len(), |x| x.0);
    s[..end].parse().ok()
}
fn old_guess(fam: &str, v: &str) -> bool {
    let Some(x) = lead_num(v) else { return false };
    match fam.to_lowercase().as_str() {
        "firefox" | "firefox mobile" => x.trunc() < 90.0,
        "chrome" | "chrome mobile" | "chrome mobile ios" | "chrome mobile webview" | "chromium" | "edge" | "headlesschrome" => x.trunc() < 100.0,
        _ => false,
    }
}
pub fn versions(list: &Value, fam: &str) -> Vec<Version> {
    let mk = |v: String, n: f64, old: Option<bool>| {
        let old = old.unwrap_or_else(|| old_guess(fam, &v));
        Version { v, n, old }
    };
    let mut out: Vec<Version> = match list {
        Value::Array(a) => a.iter().map(|x| if x.is_object() { mk(pick_s(x, &["v", "name"], ""), pick(x, &["n", "value"]).f(), x.g("old").as_bool()) } else { mk(x.text(), 0.0, None) }).collect(),
        v => v.entries().into_iter().map(|(k, n)| mk(k.into(), n.f(), None)).collect(),
    };
    out.retain(|x| !x.v.is_empty());
    let num = |x: &Version| lead_num(&x.v).unwrap_or(f64::INFINITY);
    out.sort_by(|a, b| num(a).total_cmp(&num(b)).then_with(|| a.v.cmp(&b.v)));
    out
}
pub fn signals(list: &Value) -> Vec<Signal> {
    list.arr().iter().map(|s| if s.is_object() { pick_s(s, &["label", "k"], "") } else { s.text() }).filter(|l| !l.is_empty()).map(|label| Signal { label, n: 0.0 }).collect()
}
/// A web address without characters that could end an attribute; "" for anything else.
pub fn http_url(u: &str) -> &str {
    let u = u.trim();
    let rest = u.split_once("://").filter(|(s, _)| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https")).map_or("", |x| x.1);
    if rest.is_empty() || rest.contains(|c: char| c.is_whitespace() || "\"'<>".contains(c)) { "" } else { u }
}
pub fn meta(m: &Value) -> Option<Meta> {
    let out = Meta { operator: m.g("operator").text(), url: http_url(m.g("url").s()).into(), desc: pick(m, &["desc", "description"]).text(), subtype: m.g("subtype").text() };
    (!(out.operator.is_empty() && out.url.is_empty() && out.desc.is_empty() && out.subtype.is_empty())).then_some(out)
}

pub fn ua(d: &Value) -> Ua {
    let categories: Vec<Cat> =
        d.g("categories").arr().iter().map(|c| Cat { cat: pick_s(c, &["cat", "name"], UNKNOWN), n: c.g("n").f(), ips: c.g("ips").f(), blocked: c.g("blocked").f(), policy: pol_of(c.g("policy")) }).collect();
    let families: Vec<Fam> = d
        .g("families")
        .arr()
        .iter()
        .map(|f| {
            let fam = pick_s(f, &["fam", "name"], "?");
            Fam {
                cat: pick_s(f, &["cat"], UNKNOWN),
                n: f.g("n").f(),
                ips: f.g("ips").f(),
                blocked: f.g("blocked").f(),
                policy: pol_of(f.g("policy")),
                versions: versions(f.g("versions"), &fam),
                meta: meta(f.g("meta")),
                fam,
            }
        })
        .collect();
    let raw = d.g("patterns").arr();
    let patterns: Vec<Pat> = raw
        .iter()
        .map(|p| Pat {
            id: p.g("id").text(),
            pattern: p.g("pattern").text(),
            fam: pick_s(p, &["fam"], "?"),
            cat: pick_s(p, &["cat"], UNKNOWN),
            n: p.g("n").f(),
            ips: p.g("ips").f(),
            blocked: p.g("blocked").f(),
            score: p.g("score").f(),
            signals: signals(p.g("signals")),
            samples: texts(p.g("samples")),
            meta: meta(p.g("meta")),
            policy: pol_of(p.g("policy")),
            hosts: crate::threat::pairs(p.g("hosts_top"), "host"),
        })
        .collect();
    let by_id: HashMap<String, usize> = patterns.iter().enumerate().map(|(i, p)| (p.id.clone(), i)).collect();
    let listed = |k: &str| -> Vec<Listed> {
        d.g(k)
            .arr()
            .iter()
            .filter_map(|x| {
                let known = !x.is_object();
                let x = if known { &raw[*by_id.get(&x.text())?] } else { x };
                Some(Listed {
                    id: (known || !x.g("id").is_null()).then(|| x.g("id").text()),
                    pattern: x.g("pattern").text(),
                    cat: if known { pick_s(x, &["cat"], UNKNOWN) } else { x.g("cat").text() },
                    n: x.g("n").clone(),
                    ips: x.g("ips").clone(),
                    prev: x.g("prev").n(),
                    factor: x.g("factor").n(),
                })
            })
            .collect()
    };
    let total = d.g("coverage").g("total").f();
    Ua {
        minutes: d.g("minutes").clone(),
        parser: d.g("parser").text(),
        parser_code: d.g("parser_code").text(),
        coverage: d.g("coverage").clone(),
        total: if total != 0.0 { total } else { categories.iter().map(|c| c.n).sum() },
        new: listed("new"),
        rising: listed("rising"),
        fam_cat: families.iter().map(|f| (f.fam.clone(), f.cat.clone())).collect(),
        categories,
        families,
        patterns,
        by_id,
    }
}

// ---------- rules ----------
#[derive(Clone)]
pub struct Rule {
    pub id: String,
    pub scope: String,
    pub value: String,
    pub action: String,
    /// "" = every host
    pub host: String,
    pub enabled: bool,
    pub note: String,
    pub builtin: bool,
    pub name: String,
    /// As the server sent it: rate, quota, path, hours, expiry, hits, err, regex…
    pub raw: Value,
}
const PRESETS: [&str; 6] = ["b-bos", "b-arac", "b-tarayici-tarama", "b-eski-chrome", "b-eski-firefox", "b-headless"];

pub fn rules(r: &Value) -> Vec<Rule> {
    let or = |v: &Value, miss: &str| if v.on() { v.text() } else { miss.into() };
    let list = if r.is_array() { r } else { r.g("rules") };
    list.arr()
        .iter()
        .filter(|x| x.is_object())
        .map(|x| {
            let id = x.g("id").text();
            let name = if x.g("name").on() {
                x.g("name").text()
            } else if PRESETS.contains(&id.as_str()) {
                t(&format!("ua.preset.{id}"))
            } else {
                String::new()
            };
            Rule {
                scope: or(x.g("scope"), "regex"),
                value: x.g("value").text(),
                action: or(x.g("action"), "deny"),
                host: or(x.g("host"), ""),
                enabled: x.g("enabled") != &Value::Bool(false),
                note: or(x.g("note"), ""),
                builtin: x.g("builtin").on(),
                name,
                id,
                raw: x.clone(),
            }
        })
        .collect()
}
/// The enabled rule with exactly this scope, value and host: own rules come before the built-in ones.
pub fn rule_for<'a>(rules: &'a [Rule], scope: &str, value: &str, host: &str) -> Option<&'a Rule> {
    let hit = |r: &&Rule| r.enabled && r.scope == scope && r.value == value && r.host == host;
    rules.iter().filter(hit).find(|r| !r.builtin).or_else(|| rules.iter().find(hit))
}

// ---------- charts ----------
#[derive(Default)]
pub struct Series {
    pub cats: Vec<String>,
    /// Time and one value per category.
    pub rows: Vec<(f64, Vec<f64>)>,
    pub step: f64,
}
pub struct VerFam {
    pub fam: String,
    pub cat: String,
    pub versions: Vec<Version>,
}
#[derive(Default)]
pub struct Heat {
    /// (id, label)
    pub rows: Vec<(String, String)>,
    pub cols: Vec<String>,
    pub cells: Vec<HeatCell>,
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HeatCell {
    pub r: usize,
    pub c: usize,
    pub n: f64,
    pub blocked: f64,
}
#[derive(Clone)]
pub struct FlowNode {
    pub name: String,
    pub kind: String,
}
#[derive(Default)]
pub struct Flow {
    pub nodes: Vec<FlowNode>,
    pub links: Vec<(usize, usize, f64)>,
}
pub struct Charts {
    pub ts: Series,
    /// `None`: the server sent no versions of its own.
    pub versions: Option<Vec<VerFam>>,
    pub by_pattern: Heat,
    pub by_country: Heat,
    pub flow: Flow,
}

fn series(ts: &Value, step: &Value) -> Series {
    let step = if ts.g("step").on() { ts.g("step").f() } else { step.f() };
    let mut cats = texts(ts.g("cats"));
    let mut points: Vec<(f64, Vec<(&str, f64)>)> = if let Some(p) = ts.g("points").as_array() {
        p.iter()
            .map(|p| {
                let src = if p.g("by").is_object() { p.g("by") } else { p };
                (p.g("t").f(), src.entries().into_iter().filter(|x| !["t", "total", "by"].contains(&x.0)).map(|(k, v)| (k, v.f())).collect())
            })
            .collect()
    } else {
        let s = ts.g("series").entries();
        let len = s.iter().map(|x| x.1.arr().len()).max().unwrap_or(0);
        let st = if step != 0.0 { step } else { 60.0 };
        if cats.is_empty() {
            cats = s.iter().map(|x| x.0.into()).collect();
        }
        (0..len).map(|i| (ts.g("t0").f() + i as f64 * st, s.iter().map(|(k, v)| (*k, v.at(i).f())).collect())).collect()
    };
    if cats.is_empty() {
        let mut seen = HashSet::new();
        cats = points.iter().flat_map(|p| &p.1).filter(|x| seen.insert(x.0)).map(|x| x.0.into()).collect();
    }
    points.sort_by(|a, b| a.0.total_cmp(&b.0));
    // the largest category lies at the bottom
    let mut sum: HashMap<&str, f64> = HashMap::new();
    for (k, v) in points.iter().flat_map(|p| &p.1) {
        *sum.entry(k).or_default() += v;
    }
    let of = |c: &String| sum.get(c.as_str()).copied().unwrap_or(0.0);
    cats.retain(|c| of(c) > 0.0);
    cats.sort_by(|a, b| of(b).total_cmp(&of(a)));
    let rows = points.iter().map(|p| (p.0, cats.iter().map(|c| p.1.iter().find(|x| x.0 == c).map_or(0.0, |x| x.1)).collect())).collect();
    Series { cats, rows, step }
}
/// Versions of the families in /api/ua, for a server that sends no tree.
pub fn versions_of(ua: &Ua) -> Vec<VerFam> {
    top_versions(ua.families.iter().map(|f| (f.n, VerFam { fam: f.fam.clone(), cat: f.cat.clone(), versions: f.versions.clone() })).collect())
}
fn top_versions(mut l: Vec<(f64, VerFam)>) -> Vec<VerFam> {
    l.retain(|x| !x.1.versions.is_empty());
    l.sort_by(|a, b| b.0.total_cmp(&a.0));
    l.truncate(14);
    l.into_iter().map(|x| x.1).collect()
}
fn ver_tree(v: &Value, ua: Option<&Ua>) -> Option<Vec<VerFam>> {
    let one = |f: &Value, name: &[&str], list: &str| {
        let fam = pick_s(f, name, "?");
        let cat = pick_s(f, &["cat"], ua.and_then(|u| u.fam_cat(&fam)).unwrap_or(UNKNOWN));
        VerFam { versions: versions(f.g(list), &fam), cat, fam }
    };
    if let Some(l) = v.g("children").as_array() {
        return Some(l.iter().map(|f| one(f, &["name", "fam"], "children")).collect());
    }
    if let Some(l) = v.as_array() {
        return Some(top_versions(l.iter().map(|f| (f.g("n").f(), one(f, &["fam", "name"], "versions"))).collect()));
    }
    v.on().then(|| ua.map(versions_of).unwrap_or_default())
}
fn heat(h: &Value) -> Heat {
    let rows: Vec<(String, String)> = h
        .g("rows")
        .arr()
        .iter()
        .enumerate()
        .map(|(i, r)| if r.is_object() { (pick_s(r, &["id", "label"], &i.to_string()), pick_s(r, &["label", "id"], "")) } else { (r.text(), r.text()) })
        .collect();
    let cols: Vec<String> = h.g("cols").arr().iter().map(|c| if c.is_object() { pick_s(c, &["label", "id", "host", "cc"], "") } else { c.text() }).collect();
    let mut ri: HashMap<&str, usize> = HashMap::new();
    for (i, r) in rows.iter().enumerate() {
        ri.insert(&r.0, i);
        ri.entry(&r.1).or_insert(i);
    }
    let ci: HashMap<&str, usize> = cols.iter().enumerate().map(|(i, c)| (c.as_str(), i)).collect();
    // a cell names its row and column by position or by text
    let ix = |v: &Value, len: usize, m: &HashMap<&str, usize>| v.as_u64().map(|i| i as usize).filter(|i| *i < len).or_else(|| m.get(v.text().as_str()).copied());
    let cells = h
        .g("cells")
        .arr()
        .iter()
        .filter_map(|x| {
            let cell = HeatCell { r: ix(pick(x, &["r", "row"]), rows.len(), &ri)?, c: ix(pick(x, &["c", "col"]), cols.len(), &ci)?, n: x.g("n").f(), blocked: x.g("blocked").f() };
            (cell.n > 0.0).then_some(cell)
        })
        .collect();
    Heat { rows, cols, cells }
}
fn flow(s: &Value) -> Flow {
    let raw = s.g("nodes").arr();
    let ids: Vec<String> = raw.iter().enumerate().map(|(i, n)| pick_s(n, &["id"], &i.to_string())).collect();
    let ix: HashMap<&str, usize> = ids.iter().enumerate().map(|(i, x)| (x.as_str(), i)).collect();
    let of = |v: &Value| v.as_u64().map(|i| i as usize).filter(|i| *i < raw.len()).or_else(|| ix.get(v.text().as_str()).copied());
    let nodes = raw.iter().zip(&ids).map(|(n, id)| FlowNode { name: pick_s(n, &["name"], id), kind: n.g("kind").text() }).collect();
    let links = s.g("links").arr().iter().filter_map(|l| Some((of(l.g("source"))?, of(l.g("target"))?, l.g("value").f()))).filter(|l| l.0 != l.1 && l.2 > 0.0).collect();
    Flow { nodes, links }
}
fn pick_on<'a>(v: &'a Value, a: &str, b: &str) -> &'a Value {
    if v.g(a).on() { v.g(a) } else { v.g(b) }
}
pub fn charts(c: &Value, ua: Option<&Ua>) -> Charts {
    let h = c.g("heat");
    Charts {
        ts: series(c.g("timeseries"), c.g("step")),
        versions: ver_tree(c.g("versions"), ua),
        by_pattern: heat(pick_on(h, "pattern_host", "ph")),
        by_country: heat(pick_on(h, "cat_cc", "cc")),
        flow: flow(c.g("sankey")),
    }
}

// ---------- catalogue ----------
pub struct Bot {
    pub fam: String,
    pub cat: String,
    pub subtype: String,
    pub n: f64,
    pub ips: f64,
    pub meta: Meta,
    pub verified: bool,
    pub source: String,
    pub policy: String,
}
/// Totals of a category or (inside the AI bots) of a subtype.
pub struct Group {
    pub name: String,
    pub n: f64,
    pub ips: f64,
    pub bots: f64,
    pub policy: String,
}
pub struct Catalog {
    pub cats: Vec<Group>,
    pub subtypes: Vec<Group>,
    pub bots: Vec<Bot>,
    /// Age and size of the source: (updated, families, patterns)
    pub info: Option<(Value, f64, f64)>,
    pub operators: Vec<(String, Vec<String>)>,
}
/// Totals from the server, or counted from the bots when it sent none.
fn groups<'a>(list: &Value, keys: &[&str], bots: impl Iterator<Item = (&'a str, &'a Bot)>) -> Vec<Group> {
    let mut own: Vec<Group> = vec![];
    let mut ix: HashMap<&str, usize> = HashMap::new();
    for (k, b) in bots {
        let i = *ix.entry(k).or_insert_with(|| {
            own.push(Group { name: k.into(), n: 0.0, ips: 0.0, bots: 0.0, policy: "default".into() });
            own.len() - 1
        });
        own[i].n += b.n;
        own[i].ips += b.ips;
        own[i].bots += 1.0;
    }
    if list.arr().is_empty() {
        return own;
    }
    list.arr()
        .iter()
        .map(|c| {
            let name = pick_s(c, keys, "");
            let bots = c.g("bots").n().unwrap_or_else(|| ix.get(name.as_str()).map_or(0.0, |i| own[*i].bots));
            Group { n: c.g("n").f(), ips: c.g("ips").f(), bots, policy: pol_of(c.g("policy")), name }
        })
        .collect()
}
pub fn catalog(d: &Value) -> Catalog {
    let bots: Vec<Bot> = d
        .g("bots")
        .arr()
        .iter()
        .filter(|b| b.is_object())
        .map(|b| Bot {
            fam: pick_s(b, &["fam", "name"], "?"),
            cat: pick_s(b, &["cat"], "diğer bot"),
            subtype: b.g("subtype").text(),
            n: b.g("n").f(),
            ips: b.g("ips").f(),
            meta: meta(b).unwrap_or_default(),
            verified: b.g("verified") == &Value::Bool(true),
            source: b.g("source").text(),
            policy: pol_of(b.g("policy")),
        })
        .collect();
    let i = d.g("catalog");
    Catalog {
        cats: groups(d.g("cats"), &["cat", "name"], bots.iter().map(|b| (b.cat.as_str(), b))),
        subtypes: groups(d.g("subtypes"), &["subtype", "name"], bots.iter().filter(|b| b.cat == AI_CAT).map(|b| (if b.subtype.is_empty() { AI_OTHER } else { &b.subtype }, b))),
        info: i.is_object().then(|| (i.g("updated").clone(), i.g("families").f(), i.g("patterns").f())),
        operators: d.g("operators").arr().iter().map(|o| (o.g("operator").text(), texts(o.g("families")))).collect(),
        bots,
    }
}

// ---------- findings ----------
pub const DETECT: [&str; 10] = ["old_versions", "impossible", "fp_mismatch", "rotation_ip", "rotation_fp", "crowd", "html_only", "tools", "lang_mismatch", "new_uas"];

#[derive(Clone, Default)]
pub struct Finding {
    pub id: Option<String>,
    pub pattern: Option<String>,
    pub ua: Option<String>,
    pub fp: String,
    pub ip: String,
    pub cat: String,
    pub fam: String,
    pub host: String,
    pub path: String,
    pub fams: Vec<String>,
    pub uas: Vec<String>,
    pub reason: String,
    pub n: f64,
    pub ips: f64,
    pub ip_list: Vec<String>,
    /// Rule the server proposes.
    pub suggest: Value,
}
/// Findings of every kind, in the order of `DETECT`.
pub fn detect(d: &Value) -> Vec<Vec<Finding>> {
    let opt = |v: &Value| (!v.is_null()).then(|| v.text());
    DETECT
        .iter()
        .map(|k| {
            d.g(k)
                .arr()
                .iter()
                .filter(|e| e.is_object())
                .map(|e| {
                    let l = if e.g("ip_list").arr().is_empty() { e.g("ips") } else { e.g("ip_list") };
                    let ip_list: Vec<String> = l.arr().iter().map(|x| if x.is_object() { x.g("ip").text() } else { x.text() }).filter(|x| !x.is_empty()).collect();
                    Finding {
                        id: opt(e.g("id")),
                        pattern: opt(e.g("pattern")),
                        ua: opt(e.g("ua")),
                        fp: e.g("fp").text(),
                        ip: e.g("ip").text(),
                        cat: e.g("cat").text(),
                        fam: e.g("fam").text(),
                        host: e.g("host").text(),
                        path: e.g("path").text(),
                        fams: texts(e.g("fams")),
                        uas: texts(e.g("uas")),
                        reason: e.g("reason").text(),
                        n: e.g("n").f(),
                        ips: e.g("ips").as_f64().unwrap_or(ip_list.len() as f64),
                        ip_list,
                        suggest: e.g("suggest").clone(),
                    }
                })
                .collect()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;

    #[test]
    fn versions_sort_by_number_and_guess_age() {
        let v = versions(&json!([{ "v": "120", "n": 5 }, { "name": "99.0", "value": "3" }, "x", { "v": "", "n": 1 }, { "v": "130", "old": true }]), "Chrome Mobile");
        let got: Vec<_> = v.iter().map(|x| (x.v.as_str(), x.n, x.old)).collect();
        assert_eq!(got, [("99.0", 3.0, true), ("120", 5.0, false), ("130", 0.0, true), ("x", 0.0, false)]);
        assert!(!versions(&json!({ "12": 1 }), "Safari")[0].old);
    }
    #[test]
    fn series_from_points_and_from_columns() {
        let a = series(&json!({ "points": [{ "t": 20, "by": { "a": 1, "b": 5 } }, { "t": 10, "total": 9, "a": 2, "z": 0 }] }), &json!(10));
        assert_eq!((a.cats, a.rows, a.step), (vec!["b".to_string(), "a".into()], vec![(10.0, vec![0.0, 2.0]), (20.0, vec![5.0, 1.0])], 10.0));
        let b = series(&json!({ "t0": 100, "series": { "a": [1, 2], "b": [4] } }), &Value::Null);
        assert_eq!((b.cats, b.rows), (vec!["b".to_string(), "a".into()], vec![(100.0, vec![4.0, 1.0]), (160.0, vec![0.0, 2.0])]));
    }
    #[test]
    fn heat_cells_by_position_or_name() {
        let h = heat(&json!({ "rows": [{ "id": "p1", "label": "Foo" }, "7"], "cols": ["a.com", { "host": "b.com" }],
            "cells": [{ "r": 0, "c": 1, "n": 3 }, { "row": "Foo", "col": "a.com", "n": 2, "blocked": 1 }, { "r": 7, "c": 0, "n": 1 }, { "r": 0, "c": 0, "n": 0 }, { "r": "none", "c": 0, "n": 1 }] }));
        let c = |r, c, n, blocked| HeatCell { r, c, n, blocked };
        assert_eq!(h.cells, [c(0, 1, 3.0, 0.0), c(0, 0, 2.0, 1.0), c(1, 0, 1.0, 0.0)]);
    }
    #[test]
    fn only_plain_web_addresses() {
        assert_eq!(http_url(" HTTPS://a.com/x "), "HTTPS://a.com/x");
        for bad in ["javascript:alert(1)", "https://", "https://a.com/\"x", "ftp://a.com", ""] {
            assert_eq!(http_url(bad), "", "{bad}");
        }
    }
    #[test]
    fn catalogue_counts_what_the_server_leaves_out() {
        let c = catalog(&json!({ "bots": [{ "fam": "A", "cat": AI_CAT, "n": 2, "ips": 1 }, { "fam": "B", "cat": AI_CAT, "subtype": "AI arama", "n": 3 }], "cats": [{ "cat": AI_CAT, "n": 9 }] }));
        assert_eq!((c.cats[0].n, c.cats[0].bots), (9.0, 2.0));
        assert_eq!(c.subtypes.iter().map(|s| (s.name.as_str(), s.n)).collect::<Vec<_>>(), [(AI_OTHER, 2.0), ("AI arama", 3.0)]);
    }
}
