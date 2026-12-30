//! What the user agents of the last minutes tell: the overview, one pattern in detail, what looks forged or automated, the
//! charts and the list of known crawlers.
//!
//! Everything starts from `Agg`, the requests gathered by user agent and then by pattern, family, category, address and
//! fingerprint. It is computed once for each window and kept for ten seconds.

use crate::collector::{Event, Sym};
use crate::util::{bump, most_common};
use crate::cache::cached;
use crate::ua_catalog::{self as cat, catalog, is_old, parse, Ua, CATS, STAGES, SUBTYPES};
use crate::ua_rules::{blocked, exact, operators, percent, policies, split_family, Policies};
use crate::ua_table::{BROWSERS, TABLE};
use crate::urlguard::decimals;
use crate::useragents::TTL;
use crate::App;
use indexmap::{IndexMap, IndexSet};
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::Hash;
use std::sync::{Arc, LazyLock};

const PATTERNS: usize = 500;
/// The same user agent from this many addresses, with this share of its requests to one URL, is a crowd.
pub const CROWD_IPS: usize = 20;
const CROWD_SHARE: f64 = 0.6;
/// An address or a fingerprint with this many user agents changes them.
const ROTATING: usize = 5;
/// Requests from one address without a single static file before that is odd for a browser.
const PAGES_ONLY: u64 = 20;
const LISTED: usize = 200;
/// Families whose newest version is known from the traffic: higher ones are made up.
const NEWEST: [&str; 3] = ["Chrome", "Edge", "Firefox"];

type Count<K> = IndexMap<K, u64>;

/// The first of the most frequent ones.
fn most<K>(m: &Count<K>) -> Option<(&K, u64)> {
    m.iter().fold(None, |best: Option<(&K, u64)>, (k, n)| if best.is_some_and(|b| b.1 >= *n) { best } else { Some((k, *n)) })
}

fn top<K: Clone + Hash + Eq + AsRef<str>>(m: &Count<K>, n: usize, name: &str) -> Vec<Value> {
    most_common(m).iter().take(n).map(|(k, c)| json!({name: k.as_ref(), "n": c})).collect()
}

fn add<K: Clone + Hash + Eq>(to: &mut Count<K>, from: &Count<K>) {
    for (k, n) in from {
        *to.entry(k.clone()).or_default() += n;
    }
}

/// The addresses in the order of their text.
fn sorted(ips: &HashSet<Sym>) -> Vec<&Sym> {
    let mut v: Vec<&Sym> = ips.iter().collect();
    v.sort_unstable();
    v
}

/// The requests of one user agent.
struct Agent {
    is: Arc<Ua>,
    n: u64,
    blocked: u64,
    /// asked to verify
    asked: u64,
    /// blocked by a user agent rule
    by_ua: u64,
    ips: HashSet<Sym>,
    cc: Count<Sym>,
    asn: Count<Sym>,
    host: Count<Sym>,
    fp: Count<Sym>,
    /// without Accept-Language
    no_language: u64,
    first: f64,
    last: f64,
}

struct Pattern {
    is: Arc<Ua>,
    n: u64,
    blocked: u64,
    ips: HashSet<Sym>,
    cc: Count<Sym>,
    asn: Count<Sym>,
    host: Count<Sym>,
    fp: Count<Sym>,
    no_language: u64,
    uas: Count<Sym>,
    versions: Count<i64>,
    first: f64,
    signals: Vec<Value>,
    score: i64,
}

struct Family {
    is: Arc<Ua>,
    n: u64,
    blocked: u64,
    ips: HashSet<Sym>,
    versions: Count<i64>,
    version_ips: IndexMap<i64, HashSet<Sym>>,
    /// the address the crawler itself names
    url: Option<String>,
}

#[derive(Default)]
struct Sum {
    n: u64,
    blocked: u64,
    ips: HashSet<Sym>,
}

impl Sum {
    fn add(&mut self, a: &Agent) {
        self.n += a.n;
        self.blocked += a.blocked;
        self.ips.extend(a.ips.iter().cloned());
    }
}

/// The requests of one TLS fingerprint.
#[derive(Default)]
struct Print {
    n: u64,
    uas: IndexSet<Sym>,
    groups: BTreeSet<String>,
    fams: BTreeSet<String>,
}

pub struct Agg {
    at: f64,
    m: i64,
    total: usize,
    uas: IndexMap<Sym, Agent>,
    /// by the id of the pattern
    patterns: IndexMap<String, Pattern>,
    families: IndexMap<String, Family>,
    cats: HashMap<&'static str, Sum>,
    subs: HashMap<&'static str, Sum>,
    ip_uas: IndexMap<Sym, Vec<Sym>>,
    prints: IndexMap<Sym, Print>,
    /// address → requests, country, operator
    ips: HashMap<Sym, (u64, Sym, Sym)>,
    crowd: Vec<Value>,
    newest: HashMap<&'static str, i64>,
}

/// Browsers that share an engine share their fingerprints.
fn group_of(k: &Ua) -> &str {
    match k.cat {
        "tarayıcı" if cat::is_chromium(&k.fam) => "Chromium",
        "uygulama içi tarayıcı" => "uygulama",
        _ => &k.fam,
    }
}

fn is_browser_group(g: &str) -> bool {
    g == "Chromium" || BROWSERS.iter().any(|b| b.0 == g)
}

fn no_language(e: &Event) -> bool {
    matches!(&*e.al, "" | "-")
}

fn url_in(ua: &str) -> Option<String> {
    static URL: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"\+?(https?://[^\s;)]+)").expect("a fixed expression"));
    URL.captures(ua).map(|c| c[1].trim_end_matches(['.', ',', ';']).to_string())
}

pub fn agg(app: &App, m: i64) -> Arc<Agg> {
    cached(&app.ua.aggs, m, TTL, || Arc::new(build(app, m)))
}

fn gather(evs: &[Arc<Event>]) -> IndexMap<Sym, Agent> {
    let mut uas: IndexMap<Sym, Agent> = IndexMap::new();
    for e in evs {
        let a = match uas.get_mut(&e.ua) {
            Some(a) => a,
            None => uas.entry(e.ua.clone()).or_insert_with(|| Agent {
                is: parse(&e.ua),
                n: 0,
                blocked: 0,
                asked: 0,
                by_ua: 0,
                ips: HashSet::new(),
                cc: Count::new(),
                asn: Count::new(),
                host: Count::new(),
                fp: Count::new(),
                no_language: 0,
                first: e.ts,
                last: e.ts,
            }),
        };
        a.n += 1;
        a.blocked += u64::from(blocked(&e.act));
        a.by_ua += u64::from(&*e.act == "ua");
        a.asked += u64::from(&*e.act == "chal");
        a.no_language += u64::from(no_language(e));
        a.last = e.ts;
        if !a.ips.contains(&e.ip) {
            a.ips.insert(e.ip.clone());
        }
        for (m, k) in [(&mut a.cc, &e.cc), (&mut a.asn, &e.asn), (&mut a.host, &e.host), (&mut a.fp, &e.fp)] {
            match m.get_mut(k) {
                Some(n) => *n += 1,
                None => {
                    m.insert(k.clone(), 1);
                }
            }
        }
    }
    uas
}

/// A signal of a pattern: what it says, its weight, the requests that carry it, and those of the user agent whose
/// words are shown.
struct Signal {
    label: String,
    w: i64,
    n: u64,
    of: u64,
}

fn build(app: &App, m: i64) -> Agg {
    let at = crate::db::now();
    let evs = app.log.window(m);
    let uas = gather(&evs);
    let mut ips: HashMap<Sym, (u64, Sym, Sym)> = HashMap::new();
    for e in &evs {
        match ips.get_mut(&e.ip) {
            Some(x) => x.0 += 1,
            None => {
                ips.insert(e.ip.clone(), (1, e.cc.clone(), e.asn.clone()));
            }
        }
    }
    let mut ip_uas: IndexMap<Sym, Vec<Sym>> = IndexMap::new();
    let mut prints: IndexMap<Sym, Print> = IndexMap::new();
    let mut patterns: IndexMap<String, Pattern> = IndexMap::new();
    let mut signals: HashMap<String, IndexMap<&'static str, Signal>> = HashMap::new();
    let mut families: IndexMap<String, Family> = IndexMap::new();
    let (mut cats, mut subs) = (HashMap::<&str, Sum>::new(), HashMap::<&str, Sum>::new());
    for (ua, a) in &uas {
        for ip in &a.ips {
            ip_uas.entry(ip.clone()).or_default().push(ua.clone());
        }
        for (fp, n) in a.fp.iter().filter(|(fp, _)| !matches!(&***fp, "" | "-")) {
            let p = prints.entry(fp.clone()).or_default();
            p.n += n;
            p.uas.insert(ua.clone());
            p.groups.insert(group_of(&a.is).into());
            p.fams.insert(a.is.fam.clone());
        }
        let p = patterns.entry(a.is.pid.clone()).or_insert_with(|| Pattern {
            is: a.is.clone(),
            n: 0,
            blocked: 0,
            ips: HashSet::new(),
            cc: Count::new(),
            asn: Count::new(),
            host: Count::new(),
            fp: Count::new(),
            no_language: 0,
            uas: Count::new(),
            versions: Count::new(),
            first: a.first,
            signals: Vec::new(),
            score: 0,
        });
        p.n += a.n;
        p.blocked += a.blocked;
        p.no_language += a.no_language;
        p.ips.extend(a.ips.iter().cloned());
        for (to, from) in [(&mut p.cc, &a.cc), (&mut p.asn, &a.asn), (&mut p.host, &a.host), (&mut p.fp, &a.fp)] {
            add(to, from);
        }
        p.uas.insert(ua.clone(), a.n);
        p.first = p.first.min(a.first);
        let f = families.entry(a.is.fam.clone()).or_insert_with(|| Family { is: a.is.clone(), n: 0, blocked: 0, ips: HashSet::new(), versions: Count::new(), version_ips: IndexMap::new(), url: None });
        f.n += a.n;
        f.blocked += a.blocked;
        f.ips.extend(a.ips.iter().cloned());
        if f.url.is_none() && matches!(a.is.cat, "diğer bot" | "bilinmeyen") {
            f.url = url_in(ua);
        }
        if let Some(v) = a.is.major {
            *p.versions.entry(v).or_default() += a.n;
            *f.versions.entry(v).or_default() += a.n;
            f.version_ips.entry(v).or_default().extend(a.ips.iter().cloned());
        }
        let own = signals.entry(a.is.pid.clone()).or_default();
        for s in &a.is.sig {
            match own.get_mut(s.k) {
                None => {
                    own.insert(s.k, Signal { label: s.label.clone(), w: s.w, n: a.n, of: a.n });
                }
                Some(x) => {
                    x.n += a.n;
                    if a.n > x.of {
                        (x.label, x.w, x.of) = (s.label.clone(), s.w, a.n);
                    }
                }
            }
        }
        cats.entry(a.is.cat).or_default().add(a);
        if let Some(s) = a.is.sub {
            subs.entry(s).or_default().add(a);
        }
    }
    // the version most addresses have is the newest there is, give or take
    let newest: HashMap<&str, i64> = NEWEST
        .into_iter()
        .filter_map(|fam| {
            let f = families.get(fam).filter(|f| f.ips.len() >= 20)?;
            Some((fam, f.version_ips.iter().map(|(v, ips)| (ips.len(), *v)).max()?.1))
        })
        .collect();
    let crowd = crowds(app, &evs, uas.iter().map(|(ua, a)| (ua, a.n, &a.ips)), CROWD_IPS);
    let mut crowd_of: HashMap<&str, &Value> = HashMap::new();
    for c in &crowd {
        crowd_of.entry(c["id"].as_str().unwrap_or("")).or_insert(c);
    }
    for (id, p) in &mut patterns {
        let mut sig = signals.remove(id).unwrap_or_default();
        let (fam, cat, n) = (p.is.fam.as_str(), p.is.cat, p.n);
        let mut put = |k: &'static str, label: String, w: i64, n: u64| {
            sig.entry(k).or_insert(Signal { label, w, n, of: 0 });
        };
        if let Some(cur) = newest.get(fam) {
            let ahead = || p.versions.iter().filter(|(v, _)| **v > cur + 3);
            if let Some(v) = ahead().map(|x| x.0).max() {
                put("gelecek", format!("Henüz çıkmamış sürüm: {fam} {v} (güncel ≈ {cur})"), 30, ahead().map(|x| x.1).sum());
            }
        }
        if cat == "tarayıcı" && n >= 5 && p.no_language * 2 >= n {
            put("dil_yok", format!("Tarayıcı ama isteklerin %{}'i Accept-Language göndermiyor", percent(p.no_language, n)), 25, n);
        }
        if let Some((fp, k)) = most(&p.fp) {
            if let Some(x) = prints.get(fp).filter(|x| x.groups.len() >= 2 && (matches!(cat, "tarayıcı" | "uygulama içi tarayıcı") || x.groups.iter().any(|g| is_browser_group(g)))) {
                let others: Vec<&str> = x.groups.iter().map(String::as_str).filter(|g| *g != group_of(&p.is)).take(4).collect();
                if !others.is_empty() {
                    put("fp_karisik", format!("Aynı parmak izi başka UA aileleriyle de görüldü: {}", others.join(", ")), 20, k);
                }
            }
        }
        let rotating = p.ips.iter().filter(|ip| ip_uas[*ip].len() >= ROTATING).count();
        if rotating * 2 >= p.ips.len() {
            put("rotasyon", format!("IP'lerinin çoğu UA döndürüyor (IP başına ≥{ROTATING} farklı UA)"), 15, n);
        }
        if let Some(c) = crowd_of.get(id.as_str()) {
            let share = (100.0 * c["share"].as_f64().unwrap_or(0.0)).round_ties_even();
            put("kalabalik", format!("Aynı UA {} IP'den, isteklerin %{share}'i tek URL kalıbında", c["ips"]), 20, n);
        }
        if let Some((ua, claim)) = most(&p.uas).and_then(|(ua, _)| Some((ua, uas[ua].is.claim?))) {
            let known: Vec<bool> = p.ips.iter().take(300).filter_map(|ip| app.botcheck.status(ip, ua).1).collect();
            let fake = known.iter().filter(|v| !**v).count();
            if fake > 0 && fake * 2 >= known.len() {
                put("sahte_bot", format!("{claim} olduğunu söylüyor ama IP'lerin %{}'i doğrulanamadı", percent(fake as u64, known.len() as u64)), 50, n);
            }
        }
        if n >= 5 && p.blocked * 2 >= n {
            put("engelli", format!("İsteklerin %{}'i zaten engelleniyor", percent(p.blocked, n)), 10, n);
        }
        // a pattern joins many versions: what only some of its requests carry counts for less
        let mut out: Vec<(i64, Value)> = Vec::new();
        for (k, s) in sig {
            let share = s.n as f64 / n as f64;
            if share < 0.02 {
                continue;
            }
            let label = if share < 0.95 { format!("{} (isteklerin %{}'i)", s.label, percent(s.n, n).max(1)) } else { s.label };
            let w = if share >= 0.5 { s.w } else { ((s.w as f64 * share * 2.0).round_ties_even() as i64).max(1) };
            out.push((w, json!({"k": k, "label": label, "w": w, "share": decimals(share, 3)})));
        }
        out.sort_by_key(|x| -x.0);
        p.score = out.iter().map(|x| x.0).sum::<i64>().min(100);
        p.signals = out.into_iter().map(|x| x.1).collect();
    }
    Agg { at, m, total: evs.len(), uas, patterns, families, cats, subs, ip_uas, prints, ips, crowd, newest }
}

/// User agents, exactly the same, from many addresses and mostly for one URL. Genuine crawlers are left out.
fn crowds<'a>(app: &App, evs: &[Arc<Event>], uas: impl Iterator<Item = (&'a Sym, u64, &'a HashSet<Sym>)>, least: usize) -> Vec<Value> {
    type Urls = IndexMap<String, (u64, HashSet<Sym>)>;
    let mut found: IndexMap<&Sym, (u64, &HashSet<Sym>, Urls)> =
        uas.filter(|(ua, _, ips)| ips.len() >= least && !matches!(&***ua, "" | "-")).map(|(ua, n, ips)| (ua, (n, ips, Urls::new()))).collect();
    if found.is_empty() {
        return Vec::new();
    }
    for e in evs {
        if let Some(f) = found.get_mut(&e.ua) {
            let u = f.2.entry(format!("{}{}", e.host, cat::without_digits(&e.path))).or_default();
            u.0 += 1;
            u.1.insert(e.ip.clone());
        }
    }
    let mut out: Vec<(usize, Value)> = Vec::new();
    for (ua, (n, ips, urls)) in &found {
        let Some((url, (k, from))) = urls.iter().fold(None, |best: Option<(&String, &(u64, HashSet<Sym>))>, x| if best.is_some_and(|b| b.1 .0 >= x.1 .0) { best } else { Some(x) }) else { continue };
        let share = *k as f64 / *n as f64;
        if share < CROWD_SHARE || from.len() < least {
            continue;
        }
        let is = parse(ua);
        if is.claim.is_some() {
            let known: Vec<bool> = ips.iter().take(200).filter_map(|ip| app.botcheck.status(ip, ua).1).collect();
            if !known.is_empty() && known.iter().filter(|v| **v).count() * 2 >= known.len() {
                continue;
            }
        }
        let (host, path) = url.split_once('/').unwrap_or((url, ""));
        let list = sorted(from);
        out.push((
            list.len(),
            json!({
                "reason": format!("Aynı UA {} farklı IP'den; isteklerin %{}'i tek URL kalıbına ({host}/{path}) gidiyor", ips.len(), percent(*k, *n)),
                "n": n, "ips": ips.len(), "ip_list": list[..list.len().min(50)].iter().map(|i| &***i).collect::<Vec<_>>(), "ua": &***ua, "id": is.pid, "pattern": is.pattern,
                "fam": is.fam, "cat": is.cat, "host": host, "path": format!("/{path}"), "share": decimals(share, 3),
                "suggest": {"scope": "pattern", "value": is.pattern, "action": "challenge"},
            }),
        ));
    }
    out.sort_by_key(|x| std::cmp::Reverse(x.1["ips"].as_u64()));
    out.into_iter().map(|x| x.1).collect()
}

/// The crowds of the last `m` minutes, the largest first.
pub fn crowd(app: &App, m: i64, least: usize) -> Vec<Value> {
    if least == CROWD_IPS {
        return agg(app, m).crowd.clone();
    }
    let evs = app.log.window(m);
    let mut uas: IndexMap<&Sym, (u64, HashSet<Sym>)> = IndexMap::new();
    for e in &evs {
        let u = uas.entry(&e.ua).or_default();
        u.0 += 1;
        if !u.1.contains(&e.ip) {
            u.1.insert(e.ip.clone());
        }
    }
    crowds(app, &evs, uas.iter().map(|(ua, (n, ips))| (*ua, *n, ips)), least)
}

// ---------- overview ----------

/// Who runs a family, a page about it, one sentence, the kind of an AI crawler.
fn about(fam: &str, own_url: Option<String>) -> Value {
    let base = split_family(fam).0;
    let c = catalog();
    let m = c.meta.get(base);
    let table = cat::table_index(base);
    let url = m.and_then(|m| m.url.clone()).or(own_url).filter(|u| u.starts_with("http://") || u.starts_with("https://"));
    let sub = match table {
        Some(i) => TABLE[i].3,
        None => c.by_fam.get(base).and_then(|l| c.stages[l[0]].sub),
    };
    let operator = table.and_then(|i| TABLE[i].4).or(m.and_then(|m| m.operator.as_deref()));
    json!({"operator": operator, "url": url, "desc": m.and_then(|m| m.desc.as_deref()), "subtype": sub})
}

fn versions(fam: &str, v: &Count<i64>) -> Vec<Value> {
    let mut l: Vec<(i64, u64)> = v.iter().map(|(v, n)| (*v, *n)).collect();
    l.sort_unstable_by_key(|x| std::cmp::Reverse(x.0));
    l.into_iter().map(|(v, n)| json!({"v": v, "n": n, "old": is_old(fam, Some(v))})).collect()
}

/// Puts the rule in force for (scope, value) into a row.
fn with_policy(row: &mut Value, pol: &Policies, scope: &str, value: &str, count: bool) {
    let p = pol.get(&(scope.to_string(), value.to_string()));
    row["policy"] = p.map_or(Value::Null, |p| p.0.clone());
    if let Some(p) = p.filter(|_| count) {
        row["rules_n"] = p.1.into();
    }
}

fn pattern_row(app: &App, p: &Pattern, pol: &Policies) -> Value {
    let main = most(&p.uas).map_or("", |x| x.0);
    let mut v = json!({
        "id": p.is.pid, "pattern": p.is.pattern, "fam": p.is.fam, "cat": p.is.cat, "n": p.n, "ips": p.ips.len(), "blocked": p.blocked, "ccs_top": top(&p.cc, 5, "cc"),
        "asns_top": most_common(&p.asn).iter().take(5).map(|(a, n)| json!({"asn": &**a, "name": app.asn_names.name(a), "n": n})).collect::<Vec<_>>(),
        "hosts_top": top(&p.host, 5, "host"), "samples": samples(&p.uas, 5), "score": p.score, "signals": p.signals, "meta": about(&p.is.fam, url_in(main)),
    });
    with_policy(&mut v, pol, "pattern", &p.is.pattern, true);
    v
}

fn samples(uas: &Count<Sym>, n: usize) -> Vec<String> {
    most_common(uas).into_iter().take(n).map(|x| x.0.to_string()).collect()
}

fn by_requests<'a, T>(all: impl Iterator<Item = &'a T>, n: impl Fn(&T) -> u64) -> Vec<&'a T> {
    let mut v: Vec<&T> = all.collect();
    v.sort_by_key(|x| std::cmp::Reverse(n(x)));
    v
}

pub fn overview(app: &App, m: i64) -> Arc<Value> {
    cached(&app.ua.views, format!("overview {m}"), TTL, || Arc::new(build_overview(app, m)))
}

fn build_overview(app: &App, m: i64) -> Value {
    let a = agg(app, m);
    let pol = policies(app);
    let none = Sum::default();
    let cat_rows: Vec<Value> = CATS
        .iter()
        .map(|c| {
            let s = a.cats.get(c).unwrap_or(&none);
            let share = if a.total > 0 { decimals(100.0 * s.n as f64 / a.total as f64, 2) } else { 0.0 };
            let mut v = json!({"cat": c, "n": s.n, "ips": s.ips.len(), "blocked": s.blocked, "share": share});
            with_policy(&mut v, &pol, "category", c, true);
            v
        })
        .collect();
    let fams: Vec<Value> = by_requests(a.families.values(), |f| f.n)
        .into_iter()
        .take(300)
        .map(|f| {
            let mut l = versions(&f.is.fam, &f.versions);
            l.truncate(40);
            let mut v = json!({"fam": f.is.fam, "cat": f.is.cat, "n": f.n, "ips": f.ips.len(), "blocked": f.blocked, "versions": l, "meta": about(&f.is.fam, f.url.clone())});
            with_policy(&mut v, &pol, "family", &f.is.fam, true);
            if let Some(c) = f.is.claim {
                v["bot_policy"] = crate::botpolicy::policy_of(app, Some(c)).into();
            }
            v
        })
        .collect();
    let list = by_requests(a.patterns.values(), |p| p.n);
    let line = |p: &Pattern| json!({"id": p.is.pid, "pattern": p.is.pattern, "fam": p.is.fam, "cat": p.is.cat, "n": p.n});
    let (since, prev) = (a.at - m as f64 * 60.0, before(app, &a));
    let mut new = Vec::new();
    // before the first look every pattern would seem new
    if let Some(first) = app.ua.track().firsts(a.patterns.keys()) {
        for p in &list {
            let f = first.get(&p.is.pid).copied().unwrap_or(p.first);
            if f != 0.0 && f >= since {
                let mut v = line(p);
                (v["ips"], v["first"]) = (p.ips.len().into(), decimals(f, 1).into());
                new.push(v);
            }
        }
    }
    let mut rising: Vec<(f64, Value)> = Vec::new();
    for p in list.iter().filter(|p| p.n >= 10) {
        let Some(was) = prev.get(&p.is.pid) else { continue };
        let factor = p.n as f64 / was.max(0.5);
        if factor >= 2.0 {
            let factor = decimals(factor, 1);
            let mut v = line(p);
            (v["prev"], v["factor"]) = (decimals(*was, 1).into(), factor.into());
            rising.push((factor * (p.n as f64 + 1.0).log10(), v));
        }
    }
    rising.sort_by(|x, y| y.0.total_cmp(&x.0));
    let of = |c: &str| a.cats.get(c).map_or(0, |s| s.n);
    new.truncate(100);
    json!({
        "minutes": m,
        "coverage": {"total": a.total, "uas": a.uas.len(), "patterns": a.patterns.len(), "families": a.families.len(), "ips": a.ip_uas.len(), "empty": of("boş"), "unknown": of("bilinmeyen"),
                     "ua_blocked": a.uas.values().map(|u| u.by_ua).sum::<u64>(), "ua_chal": asked_by_rules(app, &a)},
        "categories": cat_rows, "families": fams, "patterns": list.iter().take(PATTERNS).map(|p| pattern_row(app, p, &pol)).collect::<Vec<_>>(),
        "new": new, "rising": rising.into_iter().take(50).map(|x| x.1).collect::<Vec<_>>(), "parser": "ua-parser", "parser_code": "ua_parser",
    })
}

/// Requests asked to verify that a user agent rule fits (the log does not say which rule asked).
fn asked_by_rules(app: &App, a: &Agg) -> usize {
    if a.uas.values().all(|u| u.asked == 0) {
        return 0;
    }
    let mut rules = crate::ua_rules::asking(app);
    if rules.is_empty() {
        return 0;
    }
    app.log.window(a.m).iter().filter(|e| &*e.act == "chal" && rules.iter_mut().any(|r| r.fits(e))).count()
}

/// Requests of each pattern in the time before: the window before this one, or for an hour the mean of the last 24.
fn before(app: &App, a: &Agg) -> HashMap<String, f64> {
    if a.m > 30 {
        return app.ua.track().hourly_mean((a.at / 3600.0).floor() as i64);
    }
    let end = a.at - a.m as f64 * 60.0;
    let start = end - a.m as f64 * 60.0;
    let mut out: HashMap<String, f64> = HashMap::new();
    for e in app.log.window(2 * a.m).iter().filter(|e| (start..end).contains(&e.ts)) {
        *out.entry(parse(&e.ua).pid.clone()).or_default() += 1.0;
    }
    out
}

// ---------- one pattern ----------

pub fn pattern(app: &App, id: &str, m: i64) -> Option<Value> {
    let a = agg(app, m);
    let p = a.patterns.get(id)?;
    struct Visitor {
        n: u64,
        blocked: u64,
        cc: Sym,
        asn: Sym,
        ua: Sym,
    }
    let mut ips: IndexMap<Sym, Visitor> = IndexMap::new();
    let mut hosts: IndexMap<Sym, (u64, u64)> = IndexMap::new();
    let (mut paths, mut languages) = (Count::<Box<str>>::new(), Count::<Sym>::new());
    let mut prints: IndexMap<Sym, (u64, HashSet<Sym>)> = IndexMap::new();
    let mut silent = 0u64;
    for e in app.log.window(m).iter().filter(|e| p.uas.contains_key(&e.ua)) {
        let b = u64::from(blocked(&e.act));
        let f = ips.entry(e.ip.clone()).or_insert_with(|| Visitor { n: 0, blocked: 0, cc: e.cc.clone(), asn: e.asn.clone(), ua: e.ua.clone() });
        f.n += 1;
        f.blocked += b;
        let h = hosts.entry(e.host.clone()).or_default();
        h.0 += 1;
        h.1 += b;
        bump(&mut paths, e.path.clone());
        let f = prints.entry(e.fp.clone()).or_default();
        f.0 += 1;
        f.1.insert(e.ip.clone());
        if no_language(e) {
            silent += 1;
        } else {
            bump(&mut languages, e.al.clone());
        }
    }
    ips.sort_by(|_, a, _, b| b.n.cmp(&a.n));
    hosts.sort_by(|_, a, _, b| b.0.cmp(&a.0));
    prints.sort_by(|_, a, _, b| b.0.cmp(&a.0));
    let claims = p.uas.keys().any(|u| a.uas[u].is.claim.is_some());
    let rows: Vec<Value> = ips
        .iter()
        .take(500)
        .map(|(ip, f)| {
            let bot = claims.then(|| app.botcheck.status(ip, &f.ua)).map(|(claimed, verified)| json!({"claimed": claimed, "verified": verified}));
            json!({"ip": &**ip, "cc": &*f.cc, "asn": &*f.asn, "asn_name": app.asn_names.name(&f.asn), "n": f.n, "blocked": f.blocked, "bot": bot})
        })
        .collect();
    let main = most(&p.uas)?.0;
    let mut v = json!({
        "id": id, "pattern": p.is.pattern, "fam": p.is.fam, "cat": p.is.cat, "n": p.n, "ips_n": p.ips.len(), "blocked": p.blocked, "score": p.score, "signals": p.signals,
        "samples": samples(&p.uas, 20), "parsed": a.uas[main].is.json(main), "meta": about(&p.is.fam, url_in(main)), "ips": rows,
        "hosts": hosts.iter().take(50).map(|(h, x)| json!({"host": &**h, "n": x.0, "blocked": x.1})).collect::<Vec<_>>(), "paths": top(&paths, 50, "path"),
        "versions": versions(&p.is.fam, &p.versions),
        "fps": prints.iter().take(30).map(|(fp, x)| json!({"fp": &**fp, "n": x.0, "ips": x.1.len(),
            "fams": a.prints.get(fp).map(|p| p.fams.iter().take(10).collect::<Vec<_>>()).unwrap_or_default()})).collect::<Vec<_>>(),
        "al": {"missing_pct": decimals(100.0 * silent as f64 / p.n as f64, 1), "top": top(&languages, 10, "al")},
    });
    with_policy(&mut v, &policies(app), "pattern", &p.is.pattern, false);
    Some(v)
}

// ---------- what stands out ----------

/// The languages usual in a country; `None`: nothing can be said.
fn languages(cc: &str) -> Option<&'static [&'static str]> {
    Some(match cc {
        "TR" => &["tr", "ku", "az"],
        "DE" | "AT" => &["de"],
        "CH" => &["de", "fr", "it"],
        "FR" => &["fr"],
        "BE" => &["fr", "nl"],
        "NL" => &["nl"],
        "RU" => &["ru"],
        "BY" => &["ru", "be"],
        "KZ" => &["ru", "kk"],
        "UA" => &["uk", "ru"],
        "CN" | "TW" | "HK" => &["zh"],
        "JP" => &["ja"],
        "KR" => &["ko"],
        "ES" => &["es", "ca", "eu", "gl"],
        "MX" | "AR" | "CO" => &["es"],
        "IT" => &["it"],
        "BR" | "PT" => &["pt"],
        "PL" => &["pl"],
        "IR" => &["fa"],
        "SA" | "AE" | "EG" => &["ar"],
        "IQ" => &["ar", "ku"],
        "ID" => &["id"],
        "VN" => &["vi"],
        "TH" => &["th"],
        "GR" => &["el"],
        "RO" => &["ro"],
        "AZ" => &["az", "ru", "tr"],
        "BG" => &["bg"],
        "CZ" => &["cs"],
        "SE" => &["sv"],
        "NO" => &["nb", "no", "nn"],
        "DK" => &["da"],
        "FI" => &["fi", "sv"],
        "HU" => &["hu"],
        "IL" => &["he", "ar", "ru"],
        _ => return None,
    })
}

pub fn detect(app: &App, m: i64) -> Arc<Value> {
    cached(&app.ua.views, format!("detect {m}"), TTL, || Arc::new(build_detect(app, m)))
}

/// `n`, `ips` and `ip_list` of a finding.
fn from_ips(v: &mut Value, n: u64, ips: &HashSet<Sym>) {
    let l = sorted(ips);
    (v["n"], v["ips"]) = (n.into(), l.len().into());
    v["ip_list"] = l.iter().take(50).map(|i| Value::from(&***i)).collect();
}

fn build_detect(app: &App, m: i64) -> Value {
    let a = agg(app, m);
    let evs = app.log.window(m);
    let list = by_requests(a.patterns.values(), |p| p.n);
    let union = |uas: &mut dyn Iterator<Item = &Sym>| -> HashSet<Sym> { uas.flat_map(|u| a.uas[u].ips.iter().cloned()).collect() };
    let busiest = |uas: &mut dyn Iterator<Item = &Sym>| -> Vec<String> {
        let mut l: Vec<&Sym> = uas.collect();
        l.sort_by_key(|u| std::cmp::Reverse(a.uas[*u].n));
        l.iter().take(10).map(|u| u.to_string()).collect()
    };
    let row = |p: &Pattern, reason: String, suggest: Value| json!({"reason": reason, "id": p.is.pid, "pattern": p.is.pattern, "fam": p.is.fam, "cat": p.is.cat, "score": p.score, "suggest": suggest});
    // some user agents of a pattern only
    let part = |p: &Pattern, uas: &[&Sym], reason: String, suggest: Value| {
        let mut v = row(p, reason, suggest);
        from_ips(&mut v, uas.iter().map(|u| a.uas[*u].n).sum(), &union(&mut uas.iter().copied()));
        let l = busiest(&mut uas.iter().copied());
        (v["ua"], v["uas"]) = (l[0].as_str().into(), json!(l));
        v
    };
    let mut old = Vec::new();
    for p in list.iter().filter(|p| p.is.cat == "tarayıcı") {
        let uas: Vec<&Sym> = p.uas.keys().filter(|u| is_old(&p.is.fam, a.uas[*u].is.major)).collect();
        let Some(limit) = cat::old_below(&p.is.fam).filter(|_| !uas.is_empty()) else { continue };
        let vs: BTreeSet<i64> = uas.iter().filter_map(|u| a.uas[*u].is.major).collect();
        let vs: Vec<String> = vs.iter().take(6).map(i64::to_string).collect();
        let reason = format!("Eski sürüm: {} {} (eşik {limit}); güncel tarayıcılar kendini otomatik günceller", p.is.fam, vs.join("/"));
        old.push(part(p, &uas, reason, json!({"scope": "family", "value": format!("{}<{limit}", p.is.fam), "action": "challenge"})));
        if old.len() >= LISTED {
            break;
        }
    }
    // by exact user agent: a pattern joins all versions
    let mut impossible = Vec::new();
    let mut uas: Vec<(&Sym, &Agent)> = a.uas.iter().collect();
    uas.sort_by_key(|x| std::cmp::Reverse(x.1.n));
    for (ua, x) in uas {
        let mut why: Vec<String> = x.is.sig.iter().filter(|s| s.k == "imkansiz").map(|s| s.label.clone()).collect();
        if let (Some(cur), Some(v)) = (a.newest.get(x.is.fam.as_str()), x.is.major) {
            if x.is.cat == "tarayıcı" && v > cur + 3 {
                why.push(format!("Henüz çıkmamış sürüm: {} {v} (güncel ≈ {cur})", x.is.fam));
            }
        }
        if why.is_empty() {
            continue;
        }
        why.truncate(3);
        let suggest = match exact(ua) {
            Some(rx) => json!({"scope": "regex", "value": rx, "action": "challenge"}),
            None => json!({"scope": "pattern", "value": x.is.pattern, "action": "challenge"}),
        };
        impossible.push(part(&a.patterns[&x.is.pid], &[ua], why.join("; "), suggest));
        if impossible.len() >= LISTED {
            break;
        }
    }
    let mut prints: Vec<(&Sym, &Print)> = a.prints.iter().collect();
    prints.sort_by_key(|x| std::cmp::Reverse(x.1.n));
    let print_row = |fp: &Sym, x: &Print, ips: &HashSet<Sym>, reason: String| {
        let mut v = json!({"reason": reason, "fp": &**fp, "uas": busiest(&mut x.uas.iter()), "fams": x.fams.iter().take(10).collect::<Vec<_>>()});
        from_ips(&mut v, x.n, ips);
        v
    };
    let mixed: Vec<Value> = prints
        .iter()
        .filter(|(_, x)| x.groups.len() >= 2 && x.groups.iter().any(|g| is_browser_group(g)))
        .take(LISTED)
        .map(|(fp, x)| {
            let groups: Vec<&str> = x.groups.iter().take(6).map(String::as_str).collect();
            print_row(fp, x, &union(&mut x.uas.iter()), format!("Aynı parmak izi ({fp}) farklı UA aileleriyle görüldü: {}; tarayıcı UA'sı taklit ediliyor olabilir", groups.join(", ")))
        })
        .collect();
    let mut rotating: Vec<(&Sym, &Vec<Sym>)> = a.ip_uas.iter().filter(|x| x.1.len() >= ROTATING).collect();
    rotating.sort_by_key(|x| std::cmp::Reverse(x.1.len()));
    let rotation_ip: Vec<Value> = rotating
        .into_iter()
        .take(LISTED)
        .map(|(ip, uas)| {
            let fams: BTreeSet<&str> = uas.iter().map(|u| a.uas[u].is.fam.as_str()).collect();
            let (n, cc, asn) = &a.ips[ip];
            let nat = if fams.len() <= 2 { "; mobil operatör/ofis NAT'ı da olabilir" } else { "" };
            json!({
                "reason": format!("Aynı IP'den {} farklı UA ({} aile){nat}", uas.len(), fams.len()), "n": n, "ips": 1, "ip_list": [&**ip], "ip": &**ip, "cc": &**cc, "asn": &**asn,
                "uas": busiest(&mut uas.iter()), "fams": fams.iter().take(10).collect::<Vec<_>>(),
            })
        })
        .collect();
    // many user agents behind one fingerprint, but few addresses
    let mut many: Vec<(&Sym, &Print)> = a.prints.iter().filter(|x| x.1.uas.len() >= ROTATING).collect();
    many.sort_by_key(|x| std::cmp::Reverse(x.1.uas.len()));
    let mut rotation_fp = Vec::new();
    for (fp, x) in many {
        let ips = union(&mut x.uas.iter());
        if (x.uas.len() as f64) < 1.5 * ips.len().max(1) as f64 {
            continue;
        }
        rotation_fp.push(print_row(fp, x, &ips, format!("Aynı parmak izi ({fp}) {} farklı UA ile ama yalnız {} IP'den: UA döndürülüyor", x.uas.len(), ips.len())));
        if rotation_fp.len() >= LISTED {
            break;
        }
    }
    let tools: Vec<Value> = by_requests(a.families.values().filter(|f| f.is.cat == "kütüphane/araç"), |f| f.n)
        .into_iter()
        .filter_map(|f| {
            let own: Vec<&&Pattern> = list.iter().filter(|p| p.is.fam == f.is.fam).take(10).collect();
            let main = own.first()?;
            let kind = if f.is.fam == cat::SCANNER { "Güvenlik tarama aracı" } else { "Kütüphane/araç" };
            let mut v = row(main, format!("{kind}: {} UA'sı ({} istek, {} IP)", f.is.fam, f.n, f.ips.len()), json!({"scope": "family", "value": f.is.fam, "action": "deny"}));
            from_ips(&mut v, f.n, &f.ips);
            v["ua"] = most(&main.uas).map_or("", |x| x.0).into();
            v["uas"] = own.iter().filter_map(|p| p.uas.first()).map(|x| Value::from(&**x.0)).collect();
            Some(v)
        })
        .collect();
    let first: HashMap<String, f64> =
        overview(app, m)["new"].as_array().into_iter().flatten().filter_map(|x| Some((x["id"].as_str()?.to_string(), x["first"].as_f64()?))).collect();
    let new: Vec<Value> = list
        .iter()
        .filter_map(|p| Some((p, *first.get(&p.is.pid)?)))
        .take(LISTED)
        .map(|(p, f)| {
            let at = jiff::Timestamp::from_second(f as i64).map(|t| t.to_zoned(jiff::tz::TimeZone::system()).strftime("%H:%M:%S").to_string()).unwrap_or_default();
            let mut v = row(p, format!("İlk kez görülen UA kalıbı (ilk: {at})"), json!({"scope": "pattern", "value": p.is.pattern, "action": "challenge"}));
            from_ips(&mut v, p.n, &p.ips);
            (v["ua"], v["first"]) = (most(&p.uas).map_or("", |x| x.0).into(), f.into());
            v
        })
        .collect();
    json!({
        "old_versions": old, "impossible": impossible, "fp_mismatch": mixed, "rotation_ip": rotation_ip, "rotation_fp": rotation_fp, "crowd": a.crowd.iter().take(LISTED).collect::<Vec<_>>(),
        "html_only": pages_only(&evs), "tools": tools, "lang_mismatch": odd_languages(&evs), "new_uas": new,
    })
}

/// Browsers that never fetch a style sheet, a script or a picture. Cloudflare answers for static files itself, so only
/// requests that came directly count.
fn pages_only(evs: &[Arc<Event>]) -> Vec<Value> {
    static ASSET: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"(?i)\.(?:css|js|mjs|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|map)$|/favicon|/wp-content/|/static/|/assets/").expect("a fixed expression"));
    struct Visitor<'a> {
        n: u64,
        assets: bool,
        uas: Count<Sym>,
        cc: &'a Sym,
        asn: &'a Sym,
    }
    let mut by: IndexMap<&Sym, Visitor> = IndexMap::new();
    for e in evs.iter().filter(|e| &*e.via != "cf" && parse(&e.ua).cat == "tarayıcı") {
        let v = by.entry(&e.ip).or_insert_with(|| Visitor { n: 0, assets: false, uas: Count::new(), cc: &e.cc, asn: &e.asn });
        v.n += 1;
        v.assets = v.assets || ASSET.is_match(&e.path);
        bump(&mut v.uas, e.ua.clone());
    }
    by.sort_by(|_, a, _, b| b.n.cmp(&a.n));
    by.iter()
        .filter(|(_, v)| v.n >= PAGES_ONLY && !v.assets)
        .take(LISTED)
        .map(|(ip, v)| {
            let ua = most(&v.uas).map_or("", |x| x.0);
            let k = parse(ua);
            json!({
                "reason": format!("Tarayıcı UA'sı, {} istek, hiç CSS/JS/görsel yok (yalnız sayfa çekiyor)", v.n), "n": v.n, "ips": 1, "ip_list": [&***ip], "ip": &***ip,
                "cc": &**v.cc, "asn": &**v.asn, "ua": ua, "uas": samples(&v.uas, 10), "fam": k.fam, "cat": k.cat,
                "suggest": exact(ua).map(|rx| json!({"scope": "regex", "value": rx, "action": "challenge"})),
            })
        })
        .collect()
}

/// Browsers whose language is unusual where they are: a weak sign.
fn odd_languages(evs: &[Arc<Event>]) -> Vec<Value> {
    #[derive(Default)]
    struct Odd {
        n: u64,
        ips: HashSet<Sym>,
        uas: Count<Sym>,
        fams: BTreeSet<String>,
    }
    let mut by: IndexMap<(Sym, String), Odd> = IndexMap::new();
    for e in evs.iter().filter(|e| !no_language(e)) {
        let Some(usual) = languages(&e.cc) else { continue };
        let k = parse(&e.ua);
        if !matches!(k.cat, "tarayıcı" | "uygulama içi tarayıcı") {
            continue;
        }
        let lang = e.al.split([',', ';', '-']).next().unwrap_or("").trim().to_lowercase();
        if matches!(lang.as_str(), "" | "en" | "*") || usual.contains(&lang.as_str()) {
            continue;
        }
        let o = by.entry((e.cc.clone(), lang)).or_default();
        o.n += 1;
        o.ips.insert(e.ip.clone());
        bump(&mut o.uas, e.ua.clone());
        if !o.fams.contains(&k.fam) {
            o.fams.insert(k.fam.clone());
        }
    }
    by.sort_by(|_, a, _, b| b.n.cmp(&a.n));
    by.iter()
        .take(100)
        .map(|((cc, lang), o)| {
            let uas = samples(&o.uas, 10);
            let mut v = json!({
                "reason": format!("{cc} konumlu IP'lerden '{lang}' dilli tarayıcı (zayıf sinyal: VPN/yurt dışı kullanıcı olabilir)"), "cc": &**cc, "lang": lang,
                "ua": uas[0], "uas": uas, "fams": o.fams.iter().take(10).collect::<Vec<_>>(),
            });
            from_ips(&mut v, o.n, &o.ips);
            v
        })
        .collect()
}

// ---------- charts ----------

pub fn charts(app: &App, m: i64, step: i64) -> Arc<Value> {
    cached(&app.ua.views, format!("charts {m} {step}"), TTL, || Arc::new(build_charts(app, m, step)))
}

/// Category, country, operator, and what became of the request.
type Way = (&'static str, Sym, Sym, Sym);

fn build_charts(app: &App, m: i64, step: i64) -> Value {
    let now = crate::db::now();
    let evs = app.log.window(m);
    let start = ((now - m as f64 * 60.0) / step as f64).floor() as i64 * step;
    let slots = ((now - start as f64) / step as f64).floor() as usize + 1;
    let mut series = vec![[0u64; CATS.len()]; slots];
    let mut cells: IndexMap<(String, Sym), (u64, u64)> = IndexMap::new();
    let mut by_cc: IndexMap<(&'static str, Sym), (u64, u64)> = IndexMap::new();
    let (mut patterns, mut hosts, mut ccs) = (Count::<String>::new(), Count::<Sym>::new(), Count::<Sym>::new());
    let mut ways: Count<Way> = Count::new();
    let passed: Sym = "-".into();
    for e in &evs {
        let k = parse(&e.ua);
        if let (Some(b), Some(c)) = (series.get_mut(((e.ts - start as f64) / step as f64).floor() as usize), CATS.iter().position(|c| *c == k.cat)) {
            b[c] += 1;
        }
        let b = u64::from(blocked(&e.act));
        let x = cells.entry((k.pid.clone(), e.host.clone())).or_default();
        (x.0, x.1) = (x.0 + 1, x.1 + b);
        let x = by_cc.entry((k.cat, e.cc.clone())).or_default();
        (x.0, x.1) = (x.0 + 1, x.1 + b);
        bump(&mut patterns, k.pid.clone());
        bump(&mut hosts, e.host.clone());
        bump(&mut ccs, e.cc.clone());
        bump(&mut ways, (k.cat, e.cc.clone(), e.asn.clone(), if &*e.act == "chal-ok" { passed.clone() } else { e.act.clone() }));
    }
    let points: Vec<Value> = series
        .iter()
        .enumerate()
        .map(|(i, row)| {
            let mut p = Map::from_iter([("t".to_string(), Value::from(start + i as i64 * step))]);
            p.extend(CATS.iter().zip(row).map(|(c, n)| (c.to_string(), (*n).into())));
            p.into()
        })
        .collect();
    let a = agg(app, m);
    let versions: Vec<Value> = by_requests(a.families.values().filter(|f| !f.versions.is_empty()), |f| f.n)
        .into_iter()
        .take(12)
        .map(|f| {
            let l: Vec<Value> = most_common(&f.versions).into_iter().take(30).map(|(v, n)| json!({"name": v.to_string(), "v": v, "value": n, "old": is_old(&f.is.fam, Some(v))})).collect();
            json!({"name": f.is.fam, "cat": f.is.cat, "children": l})
        })
        .collect();
    let first = |m: &Count<Sym>| -> IndexSet<Sym> { most_common(m).into_iter().take(20).map(|x| x.0).collect() };
    let (rows, cols, countries): (IndexSet<String>, _, _) = (most_common(&patterns).into_iter().take(25).map(|x| x.0).collect(), first(&hosts), first(&ccs));
    let cat_rows: IndexSet<&str> = CATS.into_iter().filter(|c| by_cc.keys().any(|k| k.0 == *c)).collect();
    let cell = |r: Option<usize>, c: Option<usize>, v: &(u64, u64)| Some(json!({"r": r?, "c": c?, "n": v.0, "blocked": v.1}));
    let names = |s: &IndexSet<Sym>| s.iter().map(|x| Value::from(&**x)).collect::<Value>();
    json!({
        "step": step, "minutes": m, "timeseries": {"cats": CATS, "points": points}, "versions": {"name": "root", "children": versions},
        "heat": {
            "pattern_host": {
                "rows": rows.iter().map(|id| {
                    let p = a.patterns.get(id);
                    json!({"id": id, "label": p.map_or(id, |p| &p.is.pattern).chars().take(120).collect::<String>(), "fam": p.map_or("", |p| &p.is.fam)})
                }).collect::<Vec<_>>(),
                "cols": names(&cols), "cells": cells.iter().filter_map(|((p, h), v)| cell(rows.get_index_of(p), cols.get_index_of(h), v)).collect::<Vec<_>>(),
            },
            "cat_cc": {
                "rows": cat_rows.iter().map(|c| json!({"id": c, "label": c})).collect::<Vec<_>>(),
                "cols": names(&countries), "cells": by_cc.iter().filter_map(|((c, cc), v)| cell(cat_rows.get_index_of(c), countries.get_index_of(cc), v)).collect::<Vec<_>>(),
            },
        },
        "sankey": sankey(app, &ways),
    })
}

/// category → country → operator → what became of it; the rest beyond the most frequent is one node.
fn sankey(app: &App, ways: &Count<Way>) -> Value {
    let (mut ccs, mut asns) = (Count::<&str>::new(), Count::<&str>::new());
    for ((_, cc, asn, _), n) in ways {
        *ccs.entry(cc).or_default() += n;
        *asns.entry(asn).or_default() += n;
    }
    let keep = |m: &Count<&'_ str>, n: usize| -> HashSet<String> { most_common(m).into_iter().take(n).map(|x| x.0.to_string()).collect() };
    let (ccs, asns) = (keep(&ccs, 10), keep(&asns, 12));
    let mut links: Count<(String, String)> = Count::new();
    for ((cat, cc, asn, act), n) in ways {
        let c = format!("cc:{}", if ccs.contains(&**cc) { cc } else { "diğer" });
        let a = format!("asn:{}", if asns.contains(&**asn) { asn } else { "diğer" });
        *links.entry((format!("cat:{cat}"), c.clone())).or_default() += n;
        *links.entry((c, a.clone())).or_default() += n;
        *links.entry((a, format!("act:{act}"))).or_default() += n;
    }
    let ids: BTreeSet<&str> = links.keys().flat_map(|(s, t)| [s.as_str(), t.as_str()]).collect();
    let mut nodes = Vec::with_capacity(ids.len());
    for kind in ["cat", "cc", "asn", "act"] {
        for id in &ids {
            let Some(name) = id.strip_prefix(kind).and_then(|r| r.strip_prefix(':')) else { continue };
            let operator = if kind == "asn" && !matches!(name, "diğer" | "-") { app.asn_names.name(name) } else { String::new() };
            nodes.push(json!({"id": id, "name": if operator.is_empty() { name.to_string() } else { format!("{name} {operator}") }, "kind": kind}));
        }
    }
    json!({"nodes": nodes, "links": links.iter().map(|((s, t), n)| json!({"source": s, "target": t, "value": n})).collect::<Vec<_>>()})
}

// ---------- the known crawlers ----------

/// Every family of the table and the catalogue, with its traffic of the last hour and the rule for it.
pub fn known(app: &App) -> Arc<Value> {
    cached(&app.ua.views, "catalog".into(), TTL, || {
        let (a, pol, c) = (agg(app, 60), policies(app), catalog());
        let mut sample: HashMap<&str, &Sym> = HashMap::new();
        for (ua, x) in a.uas.iter().filter(|x| x.1.is.claim.is_some()) {
            sample.entry(&x.is.fam).or_insert(ua);
        }
        let (mut rows, mut seen) = (Vec::new(), HashSet::new());
        let (mut of_cat, mut of_sub) = (HashMap::<&str, u64>::new(), HashMap::<&str, u64>::new());
        let from = |fam: &str| c.meta.get(fam).and_then(|m| m.source).unwrap_or("crawler-user-agents");
        for (s, source) in STAGES.iter().map(|s| (s, "tablo")).chain(c.stages.iter().map(|s| (s, from(&s.fam)))) {
            if !seen.insert(s.fam.as_str()) {
                continue;
            }
            *of_cat.entry(s.cat).or_default() += 1;
            if let Some(k) = s.sub {
                *of_sub.entry(k).or_default() += 1;
            }
            let f = a.families.get(&s.fam);
            let mut verified = None;
            if let (Some(f), Some(ua)) = (f, sample.get(s.fam.as_str())) {
                for ip in f.ips.iter().take(200) {
                    verified = match app.botcheck.status(ip, ua).1 {
                        Some(true) => Some(true),
                        Some(false) => verified.or(Some(false)),
                        None => verified,
                    };
                }
            }
            let mut v = about(&s.fam, f.and_then(|f| f.url.clone()));
            (v["fam"], v["cat"], v["subtype"], v["n"], v["ips"], v["verified"], v["source"]) =
                (s.fam.as_str().into(), s.cat.into(), s.sub.into(), f.map_or(0, |f| f.n).into(), f.map_or(0, |f| f.ips.len()).into(), verified.into(), source.into());
            with_policy(&mut v, &pol, "family", &s.fam, false);
            rows.push(v);
        }
        let sum = |m: &HashMap<&'static str, Sum>, k: &str| m.get(k).map_or((0, 0), |s| (s.n, s.ips.len()));
        let cats: Vec<Value> = CATS
            .iter()
            .map(|k| {
                let (n, ips) = sum(&a.cats, k);
                let mut v = json!({"cat": k, "n": n, "ips": ips, "bots": of_cat.get(k).unwrap_or(&0)});
                with_policy(&mut v, &pol, "category", k, false);
                v
            })
            .collect();
        let subs: Vec<Value> = SUBTYPES
            .iter()
            .map(|k| {
                let (n, ips) = sum(&a.subs, k);
                let mut v = json!({"cat": "AI botu", "subtype": k, "n": n, "ips": ips, "bots": of_sub.get(k).unwrap_or(&0)});
                with_policy(&mut v, &pol, "subtype", k, false);
                v
            })
            .collect();
        let mut companies: Vec<(String, Vec<String>)> = operators().into_iter().collect();
        companies.sort_by_cached_key(|x| x.0.to_lowercase());
        let companies: Vec<Value> = companies
            .into_iter()
            .map(|(op, mut fams)| {
                fams.sort_unstable();
                let mut v = json!({"operator": op, "n": fams.iter().filter_map(|f| a.families.get(f)).map(|f| f.n).sum::<u64>(), "families": fams});
                with_policy(&mut v, &pol, "operator", &op, false);
                v
            })
            .collect();
        Arc::new(json!({
            "cats": cats, "subtypes": subs, "bots": rows, "operators": companies, "catalog": {"updated": c.updated, "families": c.by_fam.len(), "patterns": c.stages.len()},
        }))
    })
}
