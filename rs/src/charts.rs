//! Aggregations of the request window for the charts: world map, flow diagram, tree map, sunburst, response times.
//!
//! Equal counts keep the order in which they were first seen, so the charts do not reshuffle between refreshes; the
//! maps here are insertion-ordered for that reason.

use crate::collector::{Event, Sym};
use indexmap::IndexMap;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use crate::lock::Mutex;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

const SANKEY_TOP: usize = 12;
const OTHER: &str = "diğer";

/// Network operator names by AS number, from the file the installer keeps up to date.
pub struct AsnNames {
    path: String,
    state: Mutex<(Option<Instant>, Option<SystemTime>, Arc<HashMap<String, String>>)>,
}

/// "13335", "as13335", "AS13335" → "AS13335".
pub fn norm_asn(asn: &str) -> String {
    let s = asn.trim().to_uppercase();
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) {
        format!("AS{s}")
    } else {
        s
    }
}

impl AsnNames {
    pub fn new(path: &str) -> AsnNames {
        AsnNames { path: path.to_string(), state: Mutex::new((None, None, Arc::default())) }
    }

    fn map(&self) -> Arc<HashMap<String, String>> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.0.is_some_and(|t| t.elapsed() < Duration::from_secs(600)) {
            return s.2.clone();
        }
        let stamp = std::fs::metadata(&self.path).and_then(|m| m.modified()).ok();
        if s.0.is_none() || stamp != s.1 {
            let mut m = HashMap::new();
            match std::fs::read(&self.path) {
                Ok(raw) => {
                    for line in String::from_utf8_lossy(&raw).lines() {
                        let (k, v) = line.split_once('\t').unwrap_or((line, ""));
                        if !k.is_empty() {
                            m.insert(k.trim().to_uppercase(), v.trim().to_string());
                        }
                    }
                }
                Err(e) => eprintln!("serverperimeter: operator names not read ({}): {e}", self.path),
            }
            s.2 = Arc::new(m);
            s.1 = stamp;
        }
        s.0 = Some(Instant::now());
        s.2.clone()
    }

    /// The operator's name, or "" when it is not known.
    pub fn name(&self, asn: &str) -> String {
        self.map().get(&norm_asn(asn)).cloned().unwrap_or_default()
    }
}

fn status_class(st: i32) -> Option<&'static str> {
    match st {
        403 => Some("403"),
        200..=299 => Some("2xx"),
        300..=399 => Some("3xx"),
        400..=499 => Some("4xx"),
        500.. => Some("5xx"),
        _ => None,
    }
}

/// The value `p` percent of the sorted values are at or below.
pub(crate) fn pct(sorted: &[i64], p: f64) -> i64 {
    match sorted.len() {
        0 => 0,
        n => sorted[(n - 1).min((p / 100.0 * (n - 1) as f64 + 0.5) as usize)],
    }
}

/// Keys by count, largest first; equal counts stay in first-seen order.
fn ranked<K: Clone, V: Clone>(m: &IndexMap<K, V>, count: impl Fn(&V) -> u64) -> Vec<(K, V)> {
    let mut v: Vec<(K, V)> = m.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    v.sort_by_key(|(_, v)| std::cmp::Reverse(count(v)));
    v
}

type Combo = (Sym, Sym, Sym, i32, Sym, Sym);

/// (country, operator, site, status, action, route) → requests: the common base of the distributions.
fn combos(evs: &[Arc<Event>]) -> IndexMap<Combo, u64> {
    let mut c = IndexMap::new();
    for e in evs {
        *c.entry((e.cc.clone(), e.asn.clone(), e.host.clone(), e.st, e.act.clone(), e.via.clone())).or_insert(0) += 1;
    }
    c
}

/// Requests per country, with those blocked and those asked to verify.
pub fn geo(evs: &[Arc<Event>]) -> Value {
    let (mut all, mut blocked, mut asked): (IndexMap<Sym, u64>, HashMap<Sym, u64>, HashMap<Sym, u64>) = Default::default();
    for ((cc, _, _, st, act, _), n) in combos(evs) {
        *all.entry(cc.clone()).or_insert(0) += n;
        if &*act == "chal" {
            *asked.entry(cc).or_insert(0) += n;
        } else if st == 403 {
            *blocked.entry(cc).or_insert(0) += n;
        }
    }
    let countries: Vec<Value> = ranked(&all, |n| *n)
        .into_iter()
        .map(|(cc, n)| json!({"cc": &*cc, "n": n, "blocked": blocked.get(&cc).copied().unwrap_or(0), "challenged": asked.get(&cc).copied().unwrap_or(0)}))
        .collect();
    json!({"countries": countries, "target": {"lat": 48.86, "lon": 2.35}})
}

/// Country → operator → site → status class; beyond the twelve largest of each layer everything is "other".
pub fn sankey(evs: &[Arc<Event>], names: &AsnNames) -> Value {
    let mut flows: IndexMap<(Sym, Sym, Sym, i32), u64> = IndexMap::new();
    for ((cc, asn, host, st, _, _), n) in combos(evs) {
        *flows.entry((cc, asn, host, st)).or_insert(0) += n;
    }
    let mut totals: [IndexMap<String, u64>; 4] = Default::default();
    let mut rows = Vec::with_capacity(flows.len());
    for ((cc, asn, host, st), n) in flows {
        let row = [cc.to_string(), asn.to_string(), host.to_string(), status_class(st).unwrap_or(OTHER).to_string()];
        for (t, v) in totals.iter_mut().zip(&row) {
            *t.entry(v.clone()).or_insert(0) += n;
        }
        rows.push((row, n));
    }
    let keep: Vec<HashSet<String>> = totals.iter().map(|t| ranked(t, |n| *n).into_iter().take(SANKEY_TOP).map(|(k, _)| k).collect()).collect();
    const KINDS: [&str; 4] = ["cc", "asn", "host", "status"];
    let mut links: IndexMap<(String, String), u64> = IndexMap::new();
    let mut used: HashSet<(usize, String)> = HashSet::new();
    for (row, n) in rows {
        let ids: Vec<String> = (0..4).map(|l| format!("{}:{}", KINDS[l], if keep[l].contains(&row[l]) { row[l].as_str() } else { "*" })).collect();
        for (l, id) in ids.iter().enumerate() {
            used.insert((l, id.clone()));
        }
        for w in ids.windows(2) {
            *links.entry((w[0].clone(), w[1].clone())).or_insert(0) += n;
        }
    }
    let mut used: Vec<(usize, String)> = used.into_iter().collect();
    used.sort();
    let nodes: Vec<Value> = used
        .into_iter()
        .map(|(l, id)| {
            let v = &id[KINDS[l].len() + 1..];
            let name = if v == "*" {
                OTHER.to_string()
            } else if l == 1 {
                let nm: String = names.name(v).chars().take(32).collect();
                format!("{v} {nm}").trim().to_string()
            } else {
                v.to_string()
            };
            json!({"id": id, "name": name, "kind": KINDS[l]})
        })
        .collect();
    let links: Vec<Value> = ranked(&links, |n| *n).into_iter().map(|((a, b), n)| json!({"source": a, "target": b, "value": n})).collect();
    json!({"nodes": nodes, "links": links})
}

/// The first two segments of a path ("/a/b/c" → "/a/b").
pub(crate) fn path2(p: &str) -> &str {
    let Some(i) = p.get(1..).and_then(|r| r.find('/')).map(|i| i + 1) else { return if p.is_empty() { "/" } else { p } };
    p[i + 1..].find('/').map_or(p, |j| &p[..i + 1 + j])
}

/// The first segment of a path ("/a/b" → "/a").
fn path1(p: &str) -> &str {
    match p.get(1..).and_then(|r| r.find('/')) {
        Some(i) => &p[..i + 1],
        None if p.is_empty() => "/",
        None => p,
    }
}

/// Query string with every value replaced by `*`.
fn starred(q: &str) -> String {
    q.split('&').map(|part| part.split_once('=').map_or(part.to_string(), |(k, _)| format!("{k}=*"))).collect::<Vec<_>>().join("&")
}

/// "b=1&a=2&b=3" → "a=*&b=*": parameter names sorted, values hidden.
fn query_pattern(raw: &str) -> String {
    const NONE: &str = "(parametresiz)";
    if raw.is_empty() {
        return NONE.into();
    }
    let mut names: Vec<String> = raw.split('&').filter(|p| !p.is_empty()).map(|p| p.split('=').next().unwrap_or("").chars().take(40).collect()).collect();
    names.sort();
    names.dedup();
    let mut s = names.iter().take(15).map(|n| format!("{n}=*")).collect::<Vec<_>>().join("&");
    if names.len() > 15 {
        s.push_str("&…");
    }
    if s.is_empty() {
        NONE.into()
    } else {
        s
    }
}

fn leaves(counts: &IndexMap<String, u64>, limit: usize) -> Vec<Value> {
    let top = ranked(counts, |n| *n);
    let mut kids: Vec<Value> = top.iter().take(limit).map(|(k, v)| json!({"name": k, "value": v})).collect();
    let rest: u64 = top.iter().skip(limit).map(|(_, v)| *v).sum();
    if rest > 0 {
        kids.push(json!({"name": OTHER, "value": rest}));
    }
    kids
}

type Paths = IndexMap<String, (u64, IndexMap<String, u64>)>;

/// Site → first two path segments → query pattern.
pub fn treemap(evs: &[Arc<Event>]) -> Value {
    let mut raw: IndexMap<(Sym, &str, String), u64> = IndexMap::new();
    for e in evs {
        *raw.entry((e.host.clone(), path2(&e.path), starred(&e.query))).or_insert(0) += 1;
    }
    let mut tree: IndexMap<Sym, (u64, Paths)> = IndexMap::new();
    for ((host, p2, q), n) in raw {
        let h = tree.entry(host).or_default();
        h.0 += n;
        let p = h.1.entry(p2.to_string()).or_default();
        p.0 += n;
        *p.1.entry(query_pattern(&q)).or_insert(0) += n;
    }
    let hosts = ranked(&tree, |v| v.0);
    let mut children: Vec<Value> = hosts
        .iter()
        .take(25)
        .map(|(host, (_, paths))| {
            let top = ranked(paths, |v| v.0);
            let mut kids: Vec<Value> = top.iter().take(15).map(|(p, (_, q))| json!({"name": p, "children": leaves(q, 8)})).collect();
            let rest: u64 = top.iter().skip(15).map(|(_, v)| v.0).sum();
            if rest > 0 {
                kids.push(json!({"name": OTHER, "children": [{"name": OTHER, "value": rest}]}));
            }
            json!({"name": &**host, "children": kids})
        })
        .collect();
    let rest: u64 = hosts.iter().skip(25).map(|(_, v)| v.0).sum();
    if rest > 0 {
        children.push(json!({"name": OTHER, "children": [{"name": OTHER, "children": [{"name": OTHER, "value": rest}]}]}));
    }
    json!({"name": "root", "children": children})
}

/// Status class → site → first path segment.
pub fn sunburst(evs: &[Arc<Event>]) -> Value {
    let mut raw: IndexMap<(i32, Sym, &str), u64> = IndexMap::new();
    for e in evs {
        *raw.entry((e.st, e.host.clone(), path1(&e.path))).or_insert(0) += 1;
    }
    let mut tree: HashMap<&'static str, IndexMap<Sym, (u64, IndexMap<String, u64>)>> = HashMap::new();
    for ((st, host, p1), n) in raw {
        let Some(cls) = status_class(st) else { continue };
        let h = tree.entry(cls).or_default().entry(host).or_default();
        h.0 += n;
        *h.1.entry(p1.to_string()).or_insert(0) += n;
    }
    let mut children = Vec::new();
    for cls in ["2xx", "3xx", "4xx", "403", "5xx"] {
        let Some(hosts) = tree.get(cls).filter(|h| !h.is_empty()) else { continue };
        let top = ranked(hosts, |v| v.0);
        let mut kids: Vec<Value> = top.iter().take(15).map(|(host, (_, paths))| json!({"name": &**host, "children": leaves(paths, 10)})).collect();
        let rest: u64 = top.iter().skip(15).map(|(_, v)| v.0).sum();
        if rest > 0 {
            kids.push(json!({"name": OTHER, "children": [{"name": OTHER, "value": rest}]}));
        }
        children.push(json!({"name": cls, "children": kids}));
    }
    json!({"name": "root", "children": children})
}

/// Response times in buckets that double (0, 1, 2–3, 4–7 ms, …), with the usual percentiles; one site or all.
pub fn latency(evs: &[Arc<Event>], host: &str) -> Value {
    let mut vals: Vec<i64> = evs.iter().filter(|e| e.ms >= 0 && (host.is_empty() || &*e.host == host)).map(|e| e.ms).collect();
    vals.sort_unstable();
    let bucket = |v: i64| (64 - v.leading_zeros()) as usize;
    let top = vals.last().map_or(0, |v| bucket(*v));
    let mut hist = vec![0u64; top + 1];
    for v in &vals {
        hist[bucket(*v)] += 1;
    }
    let buckets: Vec<Value> = hist.iter().enumerate().map(|(i, n)| json!({"lo": if i == 0 { 0u64 } else { 1 << (i - 1) }, "hi": 1u64 << i, "n": n})).collect();
    json!({"buckets": buckets, "p50": pct(&vals, 50.0), "p95": pct(&vals, 95.0), "p99": pct(&vals, 99.0)})
}

/// Rounds to `places` decimals.
fn round_to(x: f64, places: i32) -> f64 {
    let f = 10f64.powi(places);
    (x * f).round() / f
}

/// Nearest whole number, a tie going to the even one.
fn round_even(x: f64) -> i64 {
    let r = x.round();
    if (x - x.trunc()).abs() == 0.5 && r as i64 % 2 != 0 {
        (r - x.signum()) as i64
    } else {
        r as i64
    }
}

/// What `stats` needs to know beyond the requests themselves.
pub struct StatsContext<'a> {
    pub names: &'a AsnNames,
    /// Networks under an active block or verification rule: their addresses are left out of the address list.
    pub ruled: &'a crate::netset::NetSet,
    pub ruled_count: usize,
    pub protected: &'a crate::netset::NetSet,
    pub server_ip: &'a str,
    pub protected_asns: &'a [String],
    /// Crawler claim and verification of each (address, user agent) pair, in order.
    pub crawlers: &'a dyn Fn(&[(&str, &str)]) -> Vec<Value>,
}

/// The overview: headline numbers, countries, sites, operators and the busiest addresses (at most 3000).
pub fn stats(evs: &[Arc<Event>], m: i64, now: f64, cx: &StatsContext) -> Value {
    let mut per_ip: IndexMap<Sym, u64> = IndexMap::new();
    let mut last: HashMap<Sym, &Arc<Event>> = HashMap::new();
    let mut blocked_ip: HashMap<Sym, u64> = HashMap::new();
    for e in evs {
        bump(&mut per_ip, e.ip.clone());
        last.insert(e.ip.clone(), e);
        if e.st == 403 && &*e.act != "chal" {
            *blocked_ip.entry(e.ip.clone()).or_insert(0) += 1;
        }
    }
    let (mut by_cc, mut by_host, mut by_asn): (IndexMap<Sym, u64>, IndexMap<Sym, u64>, IndexMap<Sym, u64>) = Default::default();
    let (mut blocked_cc, mut blocked_asn, mut errors_host): (HashMap<Sym, u64>, HashMap<Sym, u64>, HashMap<Sym, u64>) = Default::default();
    let (mut blocked, mut asked, mut errors, mut via_cf) = (0u64, 0u64, 0u64, 0u64);
    for ((cc, asn, host, st, act, via), n) in combos(evs) {
        *by_cc.entry(cc.clone()).or_insert(0) += n;
        *by_host.entry(host.clone()).or_insert(0) += n;
        *by_asn.entry(asn.clone()).or_insert(0) += n;
        if &*act == "chal" {
            asked += n;
        } else if st == 403 {
            *blocked_cc.entry(cc).or_insert(0) += n;
            *blocked_asn.entry(asn).or_insert(0) += n;
            blocked += n;
        }
        if st >= 500 {
            *errors_host.entry(host).or_insert(0) += n;
            errors += n;
        }
        if &*via == "cf" {
            via_cf += n;
        }
    }
    let mut times: Vec<i64> = evs.iter().filter(|e| e.ms >= 0).map(|e| e.ms).collect();
    times.sort_unstable();
    let top_hosts: Vec<(Sym, u64)> = ranked(&by_host, |n| *n).into_iter().take(100).collect();
    let mut host_times: HashMap<&Sym, Vec<i64>> = top_hosts.iter().map(|(h, _)| (h, Vec::new())).collect();
    for e in evs.iter().filter(|e| e.ms >= 0) {
        if let Some(v) = host_times.get_mut(&e.host) {
            v.push(e.ms);
        }
    }
    let hosts: Vec<Value> = top_hosts
        .iter()
        .map(|(h, n)| {
            let v = host_times.get_mut(h).expect("built from the same list");
            v.sort_unstable();
            json!({"host": &**h, "n": n, "err5": errors_host.get(h).copied().unwrap_or(0), "p95": pct(v, 95.0)})
        })
        .collect();
    let total = evs.len() as u64;
    let window = (m * 60) as f64;
    let span = evs.first().map_or(window, |e| (now - e.ts).min(window).max(1.0));
    let cards = json!({
        "total": total, "rps": round_to(total as f64 / span, 2),
        "unique_ips": per_ip.len() - usize::from(per_ip.contains_key("-")),
        "countries": by_cc.keys().filter(|c| !matches!(&***c, "-" | "--")).count(),
        "blocked": blocked, "challenged": asked, "err5": errors,
        "cf_pct": if total > 0 { round_to(100.0 * via_cf as f64 / total as f64, 1) } else { 0.0 },
        "avg_ms": if times.is_empty() { 0 } else { round_even(times.iter().sum::<i64>() as f64 / times.len() as f64) },
        "p95_ms": pct(&times, 95.0),
        "mb": round_to(evs.iter().map(|e| e.bytes).sum::<i64>() as f64 / 1_048_576.0, 1),
        "bans": cx.ruled_count,
    });
    let shown = |ip: &str| match ip.parse::<std::net::IpAddr>() {
        Ok(a) => !cx.ruled.contains(a),
        Err(_) => false,
    };
    let chosen: Vec<(Sym, u64)> = ranked(&per_ip, |n| *n).into_iter().filter(|(ip, _)| shown(ip)).take(3000).collect();
    let mut sites: HashMap<&Sym, IndexMap<Sym, u64>> = chosen.iter().map(|(ip, _)| (ip, IndexMap::new())).collect();
    for e in evs {
        if let Some(s) = sites.get_mut(&e.ip) {
            bump(s, e.host.clone());
        }
    }
    let pairs: Vec<(&str, &str)> = chosen.iter().map(|(ip, _)| (&**ip, &*last[ip].ua)).collect();
    let crawlers = (cx.crawlers)(&pairs);
    let ips: Vec<Value> = chosen
        .iter()
        .zip(crawlers)
        .map(|((ip, n), bot)| {
            let e = last[ip];
            let mut top: Vec<(u64, &Sym)> = sites[ip].iter().map(|(h, c)| (*c, h)).collect();
            top.sort_by(|a, b| b.cmp(a));
            let line = if e.query.is_empty() { format!("{} {}{}", e.method, e.host, e.path) } else { format!("{} {}{}?{}", e.method, e.host, e.path, e.query) };
            json!({
                "ip": &**ip, "cc": &*e.cc, "asn": &*e.asn, "asn_name": cx.names.name(&e.asn), "via": &*e.via, "n": n,
                "blocked": blocked_ip.get(ip).copied().unwrap_or(0),
                "hosts": top.iter().take(3).map(|(c, h)| format!("{h}({c})")).collect::<Vec<_>>().join(", "),
                "last": line, "ua": &*e.ua, "fp": &*e.fp, "bot": bot,
                "protected": ip.parse::<std::net::IpAddr>().map_or(true, |a| cx.protected.contains(a)),
            })
        })
        .collect();
    json!({
        "minutes": m, "cards": cards,
        "countries": ranked(&by_cc, |n| *n).iter().map(|(c, n)| json!({"cc": &**c, "n": n, "blocked": blocked_cc.get(c).copied().unwrap_or(0)})).collect::<Vec<_>>(),
        "hosts": hosts,
        "asns": ranked(&by_asn, |n| *n).iter().take(200).map(|(a, n)| json!({"asn": &**a, "name": cx.names.name(a), "n": n, "blocked": blocked_asn.get(a).copied().unwrap_or(0)})).collect::<Vec<_>>(),
        "ips": ips, "server_ip": cx.server_ip, "protected_asns": cx.protected_asns,
    })
}

/// What HAProxy does to a request other than letting it through, in the order the interface lists them.
pub const BLOCK_ACTS: [&str; 16] = ["ban", "abuse", "feed", "trap", "lock", "rdns", "ua", "uatp", "bot", "fp", "asn", "cc", "url", "rl", "gfake", "chal"];

fn bump<K: std::hash::Hash + Eq>(m: &mut IndexMap<K, u64>, k: K) {
    *m.entry(k).or_insert(0) += 1;
}

fn counts(m: &IndexMap<Sym, u64>) -> Value {
    Value::Object(m.iter().map(|(k, v)| (k.to_string(), json!(v))).collect())
}

fn top_names(m: &IndexMap<Sym, u64>, n: usize) -> String {
    ranked(m, |v| *v).iter().take(n).map(|(h, c)| format!("{h}({c})")).collect::<Vec<_>>().join(", ")
}

struct BlockedIp {
    first: Arc<Event>,
    n: u64,
    acts: IndexMap<Sym, u64>,
    hosts: IndexMap<Sym, u64>,
    from: f64,
    to: f64,
}

/// Only the requests that were blocked or asked to verify, grouped by reason. `rules`: id, kind, value, action and
/// hits of the rules that acted in the last hour, most hits first.
pub fn blocked(all: &[Arc<Event>], m: i64, step: i64, now: f64, names: &AsnNames, rules: Vec<Value>) -> Value {
    let evs: Vec<&Arc<Event>> = all.iter().filter(|e| BLOCK_ACTS.contains(&&*e.act)).collect();
    let t0 = ((now - (m * 60) as f64) / step as f64).floor() as i64 * step;
    let buckets = ((now - t0 as f64) / step as f64).floor() as usize + 1;
    let mut series: HashMap<&str, Vec<u64>> = HashMap::new();
    let (mut by_act, mut by_cc, mut by_asn, mut by_host): (IndexMap<Sym, u64>, IndexMap<Sym, u64>, IndexMap<Sym, u64>, IndexMap<Sym, u64>) = Default::default();
    let mut by_path: IndexMap<String, u64> = IndexMap::new();
    let (mut cc_act, mut asn_act, mut host_act): (HashMap<Sym, IndexMap<Sym, u64>>, HashMap<Sym, IndexMap<Sym, u64>>, HashMap<Sym, IndexMap<Sym, u64>>) = Default::default();
    let mut act_cc: HashMap<Sym, IndexMap<Sym, u64>> = HashMap::new();
    let mut act_ips: HashMap<Sym, HashSet<Sym>> = HashMap::new();
    let mut ips: IndexMap<Sym, BlockedIp> = IndexMap::new();
    for e in &evs {
        let i = ((e.ts - t0 as f64) / step as f64).floor();
        if i >= 0.0 && (i as usize) < buckets {
            series.entry(BLOCK_ACTS.iter().copied().find(|a| *a == &*e.act).unwrap_or("")).or_insert_with(|| vec![0; buckets])[i as usize] += 1;
        }
        bump(&mut by_act, e.act.clone());
        bump(&mut by_cc, e.cc.clone());
        bump(cc_act.entry(e.cc.clone()).or_default(), e.act.clone());
        bump(&mut by_asn, e.asn.clone());
        bump(asn_act.entry(e.asn.clone()).or_default(), e.act.clone());
        bump(&mut by_host, e.host.clone());
        bump(host_act.entry(e.host.clone()).or_default(), e.act.clone());
        bump(&mut by_path, format!("{}{}", e.host, path1(&e.path)));
        bump(act_cc.entry(e.act.clone()).or_default(), e.cc.clone());
        act_ips.entry(e.act.clone()).or_default().insert(e.ip.clone());
        let r = ips.entry(e.ip.clone()).or_insert_with(|| BlockedIp { first: (*e).clone(), n: 0, acts: IndexMap::new(), hosts: IndexMap::new(), from: e.ts, to: e.ts });
        r.n += 1;
        bump(&mut r.acts, e.act.clone());
        bump(&mut r.hosts, e.host.clone());
        r.to = r.to.max(e.ts);
        r.from = r.from.min(e.ts);
    }
    let mut top: Vec<&BlockedIp> = ips.values().collect();
    top.sort_by_key(|r| std::cmp::Reverse(r.n));
    let top_ips: Vec<Value> = top
        .into_iter()
        .take(500)
        .map(|r| {
            let e = &r.first;
            json!({
                "ip": &*e.ip, "cc": &*e.cc, "asn": &*e.asn, "n": r.n, "acts": counts(&r.acts), "hosts": top_names(&r.hosts, 3),
                "first": r.from, "last": r.to, "ua": &*e.ua, "asn_name": names.name(&e.asn),
            })
        })
        .collect();
    let acts = ranked(&by_act, |n| *n);
    let tree: Vec<Value> = acts
        .iter()
        .map(|(a, _)| json!({"name": &**a, "children": ranked(&act_cc[a], |n| *n).iter().take(15).map(|(c, v)| json!({"name": &**c, "value": v})).collect::<Vec<_>>()}))
        .collect();
    // the series keep the fixed order of reasons, without those that did not occur
    let mut shown = serde_json::Map::new();
    for a in BLOCK_ACTS {
        if by_act.contains_key(a) {
            shown.insert(a.into(), json!(series.remove(a).unwrap_or_else(|| vec![0; buckets])));
        }
    }
    json!({
        "minutes": m, "step": step, "t0": t0, "total": evs.len(), "total_all": all.len(),
        "unique_ips": ips.len(), "countries": by_cc.len(), "asns": by_asn.len(),
        "by_act": acts.iter().map(|(a, n)| json!({"act": &**a, "n": n, "ips": act_ips[a].len()})).collect::<Vec<_>>(),
        "series": shown,
        "by_cc": ranked(&by_cc, |n| *n).iter().take(40).map(|(c, n)| json!({"cc": &**c, "n": n, "acts": counts(&cc_act[c])})).collect::<Vec<_>>(),
        "by_asn": ranked(&by_asn, |n| *n).iter().take(40).map(|(a, n)| json!({"asn": &**a, "name": names.name(a), "n": n, "acts": counts(&asn_act[a])})).collect::<Vec<_>>(),
        "by_host": ranked(&by_host, |n| *n).iter().take(30).map(|(h, n)| json!({"host": &**h, "n": n, "acts": counts(&host_act[h])})).collect::<Vec<_>>(),
        "by_path": ranked(&by_path, |n| *n).iter().take(30).map(|(p, n)| json!({"path": p, "n": n})).collect::<Vec<_>>(),
        "rules": rules, "ips": top_ips, "tree": {"name": "root", "children": tree},
    })
}

/// Requests the server made to itself: sites calling their own address, health checks, loops.
pub fn own(evs: &[Arc<Event>], m: i64, now: f64, own_ips: &[&str]) -> Value {
    let mut per_min: HashMap<i64, u64> = HashMap::new();
    let mut key: IndexMap<(Sym, &str), Vec<&Arc<Event>>> = IndexMap::new();
    let (mut by_ip, mut by_host, mut uas): (IndexMap<Sym, u64>, IndexMap<Sym, u64>, IndexMap<Sym, u64>) = Default::default();
    for e in evs {
        *per_min.entry(((now - e.ts) / 60.0).floor() as i64).or_insert(0) += 1;
        key.entry((e.host.clone(), &e.path)).or_default().push(e);
        bump(&mut by_ip, e.ip.clone());
        bump(&mut by_host, e.host.clone());
        bump(&mut uas, e.ua.clone());
    }
    let recent = |e: &Arc<Event>| now - e.ts <= 60.0;
    let mut order: Vec<(&(Sym, &str), &Vec<&Arc<Event>>)> = key.iter().collect();
    order.sort_by_key(|(_, v)| std::cmp::Reverse(v.len()));
    let paths: Vec<Value> = order
        .into_iter()
        .take(100)
        .map(|((host, path), sub)| {
            let mut ms: Vec<i64> = sub.iter().filter(|e| e.ms >= 0).map(|e| e.ms).collect();
            ms.sort_unstable();
            let mut ips: Vec<&str> = sub.iter().map(|e| &*e.ip).collect::<HashSet<_>>().into_iter().collect();
            ips.sort_unstable();
            let mut agents: IndexMap<Sym, u64> = IndexMap::new();
            sub.iter().for_each(|e| bump(&mut agents, e.ua.clone()));
            json!({
                "host": &**host, "path": path, "n": sub.len(), "last60": sub.iter().filter(|e| recent(e)).count(), "ips": ips,
                "s5": sub.iter().filter(|e| e.st >= 500).count(), "p95": ms.get((ms.len() as f64 * 0.95) as usize),
                "uas": ranked(&agents, |n| *n).iter().take(3).map(|(u, _)| u.to_string()).collect::<Vec<_>>(),
                "last": sub.iter().map(|e| e.ts).fold(f64::MIN, f64::max),
            })
        })
        .collect();
    let suspect: Vec<&Value> = paths.iter().filter(|p| p["last60"].as_u64() >= Some(30) || (p["s5"].as_u64() > Some(0) && p["n"].as_u64() >= Some(10))).collect();
    json!({
        "minutes": m, "self_ips": own_ips, "n": evs.len(), "rpm_last": evs.iter().filter(|e| recent(e)).count(),
        "s5": evs.iter().filter(|e| e.st >= 500).count(),
        "by_ip": ranked(&by_ip, |n| *n).iter().map(|(i, n)| json!({"ip": &**i, "n": n})).collect::<Vec<_>>(),
        "by_host": ranked(&by_host, |n| *n).iter().take(30).map(|(h, n)| json!({"host": &**h, "n": n})).collect::<Vec<_>>(),
        "uas": ranked(&uas, |n| *n).iter().take(15).map(|(u, n)| json!({"ua": &**u, "n": n})).collect::<Vec<_>>(),
        "per_min": (0..m).map(|k| json!({"ago": k, "n": per_min.get(&k).copied().unwrap_or(0)})).collect::<Vec<_>>(),
        "paths": paths, "suspect": suspect,
        "events": evs.iter().skip(evs.len().saturating_sub(300)).map(|e| e.json()).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounding() {
        assert_eq!((round_even(0.5), round_even(1.5), round_even(2.5), round_even(2.4), round_even(2.6), round_even(7.0)), (0, 2, 2, 2, 3, 7));
        assert_eq!((round_to(19.346, 2), round_to(26.45, 1), round_to(0.0, 1)), (19.35, 26.5, 0.0));
    }

    #[test]
    fn overview() {
        let names = AsnNames::new("/nonexistent");
        let line = |ip: &str, cc: &str, via: &str, host: &str, st: i32, act: &str, ms: i64, bytes: i64| {
            let l = format!(r#"haproxy[1]: {ip} {cc} {via} AS1 [25/Dec/2026:00:00:02] web {st} {bytes} {ms} "GET {host}/p?q=1" "ua-{ip}" f {act} "-""#);
            Arc::new(crate::collector::parse_line(&l, &mut Default::default()).unwrap())
        };
        let evs = vec![
            line("198.51.100.1", "TR", "cf", "a.com", 200, "-", 10, 1_048_576),
            line("198.51.100.1", "TR", "cf", "b.com", 200, "-", 11, 0),
            line("198.51.100.1", "TR", "cf", "b.com", 403, "ban", 0, 0),
            line("198.51.100.2", "DE", "direct", "a.com", 403, "chal", -1, 0),
            line("203.0.113.7", "--", "direct", "a.com", 502, "-", 30, 524_288),
            line("10.1.1.1", "-", "direct", "a.com", 200, "-", 5, 0),
            line("-", "US", "direct", "a.com", 400, "-", 5, 0),
        ];
        let ruled = crate::netset::NetSet::new(["203.0.113.0/24"]);
        let protected = crate::netset::NetSet::new(["10.0.0.0/8"]);
        let asns = vec!["AS13335".to_string()];
        let cx = StatsContext {
            names: &names, ruled: &ruled, ruled_count: 1, protected: &protected, server_ip: "192.0.2.1", protected_asns: &asns,
            crawlers: &|pairs| pairs.iter().map(|(ip, ua)| json!({"asked": format!("{ip} {ua}")})).collect(),
        };
        let s = stats(&evs, 5, evs[0].ts + 100.0, &cx);
        assert_eq!(
            s["cards"],
            json!({"total": 7, "rps": 0.07, "unique_ips": 4, "countries": 3, "blocked": 1, "challenged": 1, "err5": 1, "cf_pct": 42.9, "avg_ms": 10, "p95_ms": 30, "mb": 1.5, "bans": 1})
        );
        assert_eq!(s["countries"][0], json!({"cc": "TR", "n": 3, "blocked": 1}));
        assert_eq!(s["hosts"][0], json!({"host": "a.com", "n": 5, "err5": 1, "p95": 30}));
        let ips: Vec<&str> = s["ips"].as_array().unwrap().iter().map(|r| r["ip"].as_str().unwrap()).collect();
        assert_eq!(ips, ["198.51.100.1", "198.51.100.2", "10.1.1.1"], "an address under a rule and a line without an address are left out");
        assert_eq!(s["ips"][0]["hosts"], "b.com(2), a.com(1)");
        assert_eq!((s["ips"][0]["last"].as_str(), s["ips"][0]["blocked"].as_u64(), s["ips"][0]["protected"].as_bool()), (Some("GET b.com/p?q=1"), Some(1), Some(false)));
        assert_eq!(s["ips"][0]["bot"], json!({"asked": "198.51.100.1 ua-198.51.100.1"}));
        assert_eq!(s["ips"][2]["protected"], true);
        assert_eq!(stats(&[], 5, 0.0, &cx)["cards"]["rps"], 0.0);
    }

    #[test]
    fn blocked_requests_by_reason() {
        let names = AsnNames::new("/nonexistent");
        let mut evs = vec![
            ev("TR", "AS1", "a.com", "/x/y", 403, "ban", 1),
            ev("TR", "AS1", "a.com", "/x/z", 403, "ban", 1),
            ev("DE", "AS2", "b.com", "/", 403, "chal", 1),
            ev("DE", "AS2", "b.com", "/", 200, "-", 1),
            ev("US", "AS3", "b.com", "/", 429, "rl", 1),
        ];
        let now = evs[0].ts + 30.0;
        Arc::get_mut(&mut evs[2]).unwrap().ts += 20.0;
        let b = blocked(&evs, 1, 10, now, &names, vec![json!({"id": 7})]);
        assert_eq!((b["total"].as_u64(), b["total_all"].as_u64(), b["unique_ips"].as_u64(), b["countries"].as_u64()), (Some(4), Some(5), Some(1), Some(3)));
        assert_eq!(b["by_act"], json!([{"act": "ban", "n": 2, "ips": 1}, {"act": "chal", "n": 1, "ips": 1}, {"act": "rl", "n": 1, "ips": 1}]));
        let keys: Vec<&String> = b["series"].as_object().unwrap().keys().collect();
        assert_eq!(keys, ["ban", "rl", "chal"], "the fixed order of reasons, only those that occurred");
        let t0 = b["t0"].as_i64().unwrap();
        assert_eq!(t0 % 10, 0);
        let at = |ts: f64| ((ts - t0 as f64) / 10.0).floor() as usize;
        assert_eq!(b["series"]["ban"][at(evs[0].ts)], 2);
        assert_eq!(b["series"]["chal"][at(evs[2].ts)], 1);
        assert_eq!(b["by_path"][0], json!({"path": "a.com/x", "n": 2}));
        assert_eq!(b["by_cc"][0], json!({"cc": "TR", "n": 2, "acts": {"ban": 2}}));
        assert_eq!(b["ips"][0]["hosts"], "a.com(2), b.com(2)");
        assert_eq!(b["ips"][0]["acts"], json!({"ban": 2, "chal": 1, "rl": 1}));
        assert_eq!((b["ips"][0]["first"].as_f64(), b["ips"][0]["last"].as_f64()), (Some(evs[0].ts), Some(evs[2].ts)));
        assert_eq!(b["tree"]["children"][0], json!({"name": "ban", "children": [{"name": "TR", "value": 2}]}));
        assert_eq!(b["rules"], json!([{"id": 7}]));
    }

    #[test]
    fn requests_from_the_server_itself() {
        let mut evs: Vec<Arc<Event>> = (0..12).map(|i| ev("--", "-", "a.com", "/cron", if i < 2 { 502 } else { 200 }, "-", i)).collect();
        evs.push(ev("--", "-", "b.com", "/ping", 200, "-", -1));
        let now = evs[0].ts + 200.0;
        Arc::get_mut(&mut evs[12]).unwrap().ts = now - 10.0;
        let o = own(&evs, 5, now, &["127.0.0.1"]);
        assert_eq!((o["n"].as_u64(), o["rpm_last"].as_u64(), o["s5"].as_u64()), (Some(13), Some(1), Some(2)));
        assert_eq!(o["paths"][0]["host"], "a.com");
        assert_eq!((o["paths"][0]["n"].as_u64(), o["paths"][0]["p95"].as_i64(), o["paths"][0]["s5"].as_u64()), (Some(12), Some(11), Some(2)));
        assert_eq!(o["paths"][1]["p95"], Value::Null, "no response time was measured");
        assert_eq!(o["suspect"].as_array().unwrap().len(), 1, "errors on a path called ten times or more");
        assert_eq!(o["per_min"], json!([{"ago": 0, "n": 1}, {"ago": 1, "n": 0}, {"ago": 2, "n": 0}, {"ago": 3, "n": 12}, {"ago": 4, "n": 0}]));
        assert_eq!(o["events"].as_array().unwrap().len(), 13);
        assert_eq!(o["events"][0]["ref"], "-");
    }

    fn ev(cc: &str, asn: &str, host: &str, path: &str, st: i32, act: &str, ms: i64) -> Arc<Event> {
        let line = format!(r#"haproxy[1]: 192.0.2.1 {cc} direct {asn} [25/Dec/2026:00:00:02] web {st} 1 {ms} "GET {host}{path}" "x" f {act} "-""#);
        Arc::new(crate::collector::parse_line(&line, &mut Default::default()).unwrap())
    }

    #[test]
    fn path_and_query_shapes() {
        assert_eq!((path2(""), path2("/"), path2("/a"), path2("/a/b"), path2("/a/b/c/d")), ("/", "/", "/a", "/a/b", "/a/b"));
        assert_eq!((path1(""), path1("/"), path1("/a"), path1("/a/b/c")), ("/", "/", "/a", "/a"));
        assert_eq!(starred("a=1&b=&c&d=x=y"), "a=*&b=*&c&d=*");
        assert_eq!(query_pattern("b=1&a=2&b=3&&"), "a=*&b=*");
        assert_eq!((query_pattern(""), query_pattern("&")), ("(parametresiz)".to_string(), "(parametresiz)".to_string()));
        let many: String = (0..20).map(|i| format!("p{i:02}=1")).collect::<Vec<_>>().join("&");
        assert!(query_pattern(&many).ends_with("p14=*&…"));
    }

    #[test]
    fn percentiles_and_buckets() {
        assert_eq!((pct(&[], 95.0), pct(&[7], 95.0), pct(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 50.0), pct(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 95.0)), (0, 7, 6, 10));
        let evs = vec![ev("TR", "AS1", "a.com", "/", 200, "-", 0), ev("TR", "AS1", "a.com", "/", 200, "-", 1), ev("TR", "AS1", "b.com", "/", 200, "-", 5), ev("TR", "AS1", "b.com", "/", 200, "-", -1)];
        let all = latency(&evs, "");
        assert_eq!(all["buckets"], json!([{"lo": 0, "hi": 1, "n": 1}, {"lo": 1, "hi": 2, "n": 1}, {"lo": 2, "hi": 4, "n": 0}, {"lo": 4, "hi": 8, "n": 1}]));
        assert_eq!((all["p50"].as_i64(), latency(&evs, "b.com")["p99"].as_i64(), latency(&evs, "none")["buckets"].clone()), (Some(1), Some(5), json!([{"lo": 0, "hi": 1, "n": 0}])));
    }

    #[test]
    fn countries_keep_first_seen_order_on_ties() {
        let evs = vec![
            ev("DE", "AS1", "a.com", "/", 200, "-", 1),
            ev("TR", "AS1", "a.com", "/", 403, "ban", 1),
            ev("TR", "AS1", "a.com", "/", 403, "chal", 1),
            ev("US", "AS1", "a.com", "/", 200, "-", 1),
            ev("DE", "AS1", "a.com", "/", 500, "-", 1),
        ];
        assert_eq!(
            geo(&evs)["countries"],
            json!([{"cc": "DE", "n": 2, "blocked": 0, "challenged": 0}, {"cc": "TR", "n": 2, "blocked": 1, "challenged": 1}, {"cc": "US", "n": 1, "blocked": 0, "challenged": 0}])
        );
    }

    #[test]
    fn trees_fold_the_tail_into_other() {
        let mut evs = Vec::new();
        for i in 0..27 {
            for _ in 0..(30 - i) {
                evs.push(ev("TR", "AS1", &format!("h{i:02}.com"), "/p/q/r?x=1", 200, "-", 1));
            }
        }
        let t = treemap(&evs);
        let kids = t["children"].as_array().unwrap();
        assert_eq!(kids.len(), 26);
        assert_eq!(kids[0], json!({"name": "h00.com", "children": [{"name": "/p/q", "children": [{"name": "x=*", "value": 30}]}]}));
        assert_eq!(kids[25]["children"][0]["children"][0], json!({"name": OTHER, "value": 5 + 4}));
        let s = sunburst(&evs);
        assert_eq!(s["children"][0]["name"], "2xx");
        assert_eq!(s["children"][0]["children"].as_array().unwrap().len(), 16);
        assert_eq!(s["children"][0]["children"][0], json!({"name": "h00.com", "children": [{"name": "/p", "value": 30}]}));
    }

    #[test]
    fn flow_layers() {
        let names = AsnNames::new("/nonexistent");
        let evs = vec![ev("TR", "AS1", "a.com", "/", 200, "-", 1), ev("TR", "AS1", "a.com", "/", 200, "-", 1), ev("DE", "AS2", "a.com", "/", 403, "ban", 1), ev("DE", "AS2", "a.com", "/", 100, "-", 1)];
        let s = sankey(&evs, &names);
        let ids: Vec<&str> = s["nodes"].as_array().unwrap().iter().map(|n| n["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["cc:DE", "cc:TR", "asn:AS1", "asn:AS2", "host:a.com", "status:2xx", "status:403", "status:diğer"]);
        assert_eq!(s["links"][0], json!({"source": "cc:TR", "target": "asn:AS1", "value": 2}));
        assert_eq!(s["links"].as_array().unwrap().iter().map(|l| l["value"].as_u64().unwrap()).sum::<u64>(), 12);
        assert_eq!((norm_asn(" as13335 "), norm_asn("13335"), norm_asn(""), norm_asn("-")), ("AS13335".into(), "AS13335".into(), String::new(), "-".to_string()));
    }
}
