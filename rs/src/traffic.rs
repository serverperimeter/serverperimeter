//! Who sends the requests of the last minutes: networks of 256 addresses, addresses that share a fingerprint, user agent
//! or operator, one address, one operator; and the hours of the week by `minute_stats`.

use crate::collector::Event;
use crate::history::Args;
use crate::util::most_common;
use crate::netset::{Net, NetSet};
use crate::App;
use indexmap::IndexMap;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

const NODES: usize = 300;
const BLOCKS: usize = 5000;

fn bump<K: std::hash::Hash + Eq>(m: &mut IndexMap<K, u64>, k: K) {
    *m.entry(k).or_default() += 1;
}

fn count<'a>(keys: impl Iterator<Item = &'a str>) -> Vec<(&'a str, u64)> {
    let mut m = IndexMap::new();
    keys.for_each(|k| bump(&mut m, k));
    most_common(&m)
}

fn blocked(e: &Event) -> bool {
    e.st == 403 && &*e.act != "chal"
}

fn statuses<'a>(evs: impl Iterator<Item = &'a Event>) -> Map<String, Value> {
    let mut m = IndexMap::new();
    evs.for_each(|e| bump(&mut m, e.st));
    most_common(&m).into_iter().map(|(st, n)| (st.to_string(), n.into())).collect()
}

fn window(app: &App, q: &Args, default: i64) -> (i64, Vec<Arc<Event>>) {
    let m = crate::minutes_or(q.get("m").map(String::as_str), default);
    (m, app.log.window(m))
}

/// The networks under a rule that blocks or asks to verify.
fn ruled(app: &App) -> Result<NetSet, String> {
    let list = crate::rules::load(&app.db).map_err(|e| e.to_string())?;
    Ok(NetSet::new(list.iter().filter(|r| r.action != "allow" && matches!(r.kind.as_str(), "ip" | "net")).map(|r| r.value.as_str())))
}

fn or_error(r: Result<Value, String>) -> (u16, Value) {
    match r {
        Ok(v) => (200, v),
        Err(e) => (500, json!({"ok": false, "err": e})),
    }
}

// ---------- addresses ----------

struct Source<'a> {
    ip: &'a str,
    n: u64,
    blocked: u64,
    last: &'a Event,
}

/// The addresses that are under no rule yet, the busiest first.
fn sources<'a>(evs: &'a [Arc<Event>], ruled: &NetSet) -> Vec<Source<'a>> {
    let mut m: IndexMap<&str, Source> = IndexMap::new();
    for e in evs {
        let s = m.entry(&e.ip).or_insert(Source { ip: &e.ip, n: 0, blocked: 0, last: e });
        s.n += 1;
        s.blocked += u64::from(blocked(e));
        s.last = e;
    }
    let mut v: Vec<Source> = m.into_values().filter(|s| s.ip.parse::<IpAddr>().is_ok_and(|a| !ruled.contains(a))).collect();
    v.sort_by_key(|s| std::cmp::Reverse(s.n));
    v
}

/// IPv4 networks of 256 addresses; country and operator are those of the busiest address in each.
fn ipspace(evs: &[Arc<Event>], ruled: &NetSet) -> Value {
    let mut blocks: IndexMap<u32, Source> = IndexMap::new();
    for s in sources(evs, ruled) {
        let Ok(a) = s.ip.parse::<Ipv4Addr>() else { continue };
        let b = blocks.entry(u32::from(a) & !255).or_insert(Source { n: 0, blocked: 0, ..s });
        b.n += s.n;
        b.blocked += s.blocked;
    }
    let mut top: Vec<(u32, Source)> = blocks.into_iter().collect();
    top.sort_by_key(|b| std::cmp::Reverse(b.1.n));
    top.truncate(BLOCKS);
    json!({"blocks": top.iter().map(|(net, b)| json!({"net": format!("{}/24", Ipv4Addr::from(*net)), "n": b.n, "blocked": b.blocked, "cc": &*b.last.cc, "asn": &*b.last.asn})).collect::<Vec<_>>()})
}

pub fn ipspace_now(app: &App, q: &Args) -> (u16, Value) {
    or_error(ruled(app).map(|r| ipspace(&window(app, q, 5).1, &r)))
}

/// The busiest addresses as points. Those with the same usual fingerprint, user agent or operator are tied to the
/// busiest of them.
fn graph(evs: &[Arc<Event>], ruled: &NetSet) -> Value {
    let mut top = sources(evs, ruled);
    top.truncate(NODES);
    let at: HashMap<&str, usize> = top.iter().enumerate().map(|(i, s)| (s.ip, i)).collect();
    let mut seen: Vec<[IndexMap<&str, u64>; 2]> = vec![Default::default(); top.len()];
    for e in evs {
        if let Some(i) = at.get(&*e.ip) {
            bump(&mut seen[*i][0], &*e.fp);
            bump(&mut seen[*i][1], &*e.ua);
        }
    }
    let usual = |k: usize| seen.iter().map(|s| most_common(&s[k])[0].0).collect::<Vec<&str>>();
    let mut links = Vec::new();
    for (kind, values) in [("fp", usual(0)), ("ua", usual(1)), ("asn", top.iter().map(|s| &*s.last.asn).collect())] {
        let mut groups: IndexMap<&str, Vec<usize>> = IndexMap::new();
        for (i, v) in values.into_iter().enumerate().filter(|(_, v)| !matches!(*v, "" | "-")) {
            groups.entry(v).or_default().push(i);
        }
        for g in groups.values() {
            links.extend(g[1..].iter().map(|i| json!({"source": top[g[0]].ip, "target": top[*i].ip, "kind": kind, "weight": g.len()})));
        }
    }
    let nodes: Vec<Value> = top.iter().map(|s| json!({"id": s.ip, "n": s.n, "cc": &*s.last.cc, "asn": &*s.last.asn, "blocked": s.blocked})).collect();
    json!({"nodes": nodes, "links": links})
}

pub fn graph_now(app: &App, q: &Args) -> (u16, Value) {
    or_error(ruled(app).map(|r| graph(&window(app, q, 5).1, &r)))
}

// ---------- the week ----------

fn heatmap(c: &rusqlite::Connection, days: i64, host: &str, now: i64) -> rusqlite::Result<Value> {
    let since = now / 60 * 60 - days * 86400;
    let mut cells = [[0i64; 2]; 168];
    let tz = jiff::tz::TimeZone::system();
    let mut q = c.prepare("SELECT minute, SUM(total), SUM(s403) - SUM(chal) FROM minute_stats WHERE minute >= ?1 AND (?2 = '' OR host = ?2) GROUP BY minute")?;
    let mut rows = q.query((since, host))?;
    while let Some(r) = rows.next()? {
        let t = jiff::Timestamp::from_second(r.get(0)?).unwrap_or_default().to_zoned(tz.clone());
        let cell = &mut cells[t.weekday().to_monday_zero_offset() as usize * 24 + t.hour() as usize];
        cell[0] += r.get::<_, Option<i64>>(1)?.unwrap_or(0);
        cell[1] += r.get::<_, Option<i64>>(2)?.unwrap_or(0);
    }
    Ok(json!({"cells": cells.iter().enumerate().map(|(i, c)| json!({"dow": i / 24, "hour": i % 24, "n": c[0], "blocked": c[1]})).collect::<Vec<_>>()}))
}

/// Requests by day of the week (0: Monday) and hour, over 1 to 8 days, of one site or all.
pub fn heatmap_now(app: &App, q: &Args) -> (u16, Value) {
    let days = q.get("days").and_then(|d| d.trim().parse().ok()).unwrap_or(7).clamp(1, 8);
    let host = q.get("host").map(|h| h.trim().to_lowercase()).unwrap_or_default();
    let v = app.answers.keep(&format!("heatmap|{host}"), days, 60, || {
        crate::db::reader(app).and_then(|c| heatmap(&c, days, &host, crate::db::now() as i64).map_err(|e| e.to_string())).unwrap_or_else(|e| json!({"ok": false, "err": e}))
    });
    (if v["ok"] == false { 500 } else { 200 }, v)
}

// ---------- one address, one operator ----------

/// What is known here of an address. `rdns` and `abuse` are filled in by the caller.
pub fn address(app: &App, addr: IpAddr, m: i64) -> Result<Value, String> {
    let ip = addr.to_string();
    let evs: Vec<Arc<Event>> = app.log.window(m).into_iter().filter(|e| *e.ip == *ip).collect();
    let (cc, asn, ua) = match evs.last() {
        Some(e) => (e.cc.to_string(), e.asn.to_string(), &*e.ua),
        None => {
            let loaded = |map: &str, none: &str| crate::botcheck::runtime_value(app, map, &ip).unwrap_or_else(|| none.into());
            (loaded("geoip_map", "--"), loaded("asn_map", "-"), "")
        }
    };
    let mut rules = crate::rules::load(&app.db).map_err(|e| e.to_string())?;
    rules.retain(|r| r.action != "allow" && matches!(r.kind.as_str(), "ip" | "net") && Net::parse(&r.value).is_some_and(|n| n.contains(addr)));
    let mut bans = crate::rules::listing(&rules, &HashMap::new(), false);
    bans.reverse();
    // not counted here, which is not the same as none
    bans.iter_mut().for_each(|b| b["hits_60m"] = Value::Null);
    let mut paths: IndexMap<String, u64> = IndexMap::new();
    evs.iter().for_each(|e| bump(&mut paths, format!("{}{}", e.host, e.path)));
    Ok(json!({
        "ip": ip, "cc": cc, "asn": asn, "asn_name": app.asn_names.name(&asn), "rdns": null,
        "bot": app.bots.status_many(&app.db, [(&*ip, ua)])[0].json(), "abuse": null, "protected": crate::protected_set(app).contains(addr),
        "bans": bans, "n": evs.len(), "abuse_listed": app.pro.abuse_listed(&ip),
        "statuses": statuses(evs.iter().map(|e| &**e)),
        "paths": most_common(&paths).iter().take(30).map(|(p, n)| json!({"path": p, "n": n})).collect::<Vec<_>>(),
        "uas": count(evs.iter().map(|e| &*e.ua)).iter().take(10).map(|(u, n)| json!({"ua": u, "n": n})).collect::<Vec<_>>(),
        "fps": count(evs.iter().map(|e| &*e.fp).filter(|f| *f != "-")).iter().map(|f| f.0).collect::<Vec<_>>(),
        "events": evs[evs.len().saturating_sub(100)..].iter().map(|e| e.json()).collect::<Vec<_>>(),
    }))
}

struct Member<'a> {
    first: &'a Event,
    latest: &'a Event,
    n: u64,
    blocked: u64,
    hosts: IndexMap<&'a str, u64>,
}

/// `GET /api/asn/<asn>`.
pub fn operator(app: &App, asn: &str, q: &Args) -> (u16, Value) {
    let asn = crate::charts::norm_asn(asn);
    if matches!(asn.as_str(), "" | "-") {
        return (400, json!({"err": "geçersiz ASN"}));
    }
    let ruled = match ruled(app) {
        Ok(r) => r,
        Err(e) => return or_error(Err(e)),
    };
    let (m, mut evs) = window(app, q, 60);
    evs.retain(|e| *e.asn == *asn);
    let mut members: IndexMap<&str, Member> = IndexMap::new();
    for e in &evs {
        let r = members.entry(&e.ip).or_insert_with(|| Member { first: e, latest: e, n: 0, blocked: 0, hosts: IndexMap::new() });
        r.n += 1;
        r.blocked += u64::from(blocked(e));
        bump(&mut r.hosts, &*e.host);
        if e.ts >= r.latest.ts {
            r.latest = e;
        }
    }
    let mut top: Vec<&Member> = members.values().collect();
    top.sort_by_key(|r| std::cmp::Reverse(r.n));
    let ips: Vec<Value> = top
        .iter()
        .take(1000)
        .map(|r| {
            let e = r.first;
            let hosts: Vec<String> = most_common(&r.hosts).iter().take(3).map(|(h, c)| format!("{h}({c})")).collect();
            json!({
                "ip": &*e.ip, "cc": &*e.cc, "via": &*e.via, "n": r.n, "blocked": r.blocked, "hosts": hosts.join(", "), "last": r.latest.ts, "ua": &*r.latest.ua,
                "banned": e.ip.parse::<IpAddr>().is_ok_and(|a| ruled.contains(a)),
            })
        })
        .collect();
    // the map has more than half a million lines
    let nets = app.answers.keep(&format!("networks|{asn}"), 0, 600, || crate::geoip::networks_of(&std::fs::read_to_string(app.cfg.get("asn_map")).unwrap_or_default(), &asn).into());
    let nets = nets.as_array().map_or(&[][..], Vec::as_slice);
    let v4: u64 = nets.iter().filter_map(|n| Net::parse(n.as_str()?)).filter(|n| n.first.is_ipv4()).map(|n| 1u64 << (32 - n.len)).sum();
    let named = |key: &str, list: Vec<(&str, u64)>| list.iter().take(20).map(|(k, n)| json!({key: k, "n": n})).collect::<Vec<_>>();
    let v = json!({
        "asn": asn, "name": app.asn_names.name(&asn), "minutes": m, "protected": app.cfg.list("protected_asns").contains(&asn),
        "n": evs.len(), "blocked": top.iter().map(|r| r.blocked).sum::<u64>(), "unique_ips": top.len(),
        "countries": named("cc", count(evs.iter().map(|e| &*e.cc))), "hosts": named("host", count(evs.iter().map(|e| &*e.host))),
        "statuses": statuses(evs.iter().map(|e| &**e)),
        "ips": ips, "prefixes": &nets[..nets.len().min(2000)], "prefix_count": nets.len(), "ipv4_addresses": v4,
    });
    (200, v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_networks_and_ties() {
        let line = |ip: &str, cc: &str, fp: &str, asn: &str, act: &str| {
            let l = format!(r#"haproxy[1]: {ip} {cc} cf {asn} [25/Dec/2026:00:00:01] web 403 1 2 "GET a.com/" "ua-{ip}" {fp} {act} "-""#);
            Arc::new(crate::collector::parse_line(&l, &mut Default::default()).unwrap())
        };
        let evs = [
            line("192.0.2.1", "DE", "x", "AS1", "chal"), line("192.0.2.9", "TR", "x", "AS2", "ban"), line("192.0.2.9", "TR", "x", "AS2", "ban"),
            line("198.51.100.1", "US", "-", "AS2", "-"), line("203.0.113.1", "US", "x", "AS1", "ban"), line("2001:db8::1", "FR", "-", "-", "-"),
        ];
        let ruled = NetSet::new(["203.0.113.0/24"]);
        assert_eq!(ipspace(&evs, &ruled)["blocks"], json!([{"net": "192.0.2.0/24", "n": 3, "blocked": 2, "cc": "TR", "asn": "AS2"}, {"net": "198.51.100.0/24", "n": 1, "blocked": 1, "cc": "US", "asn": "AS2"}]));
        let g = graph(&evs, &ruled);
        assert_eq!(g["nodes"].as_array().unwrap().len(), 4);
        assert_eq!(g["links"], json!([{"source": "192.0.2.9", "target": "192.0.2.1", "kind": "fp", "weight": 2}, {"source": "192.0.2.9", "target": "198.51.100.1", "kind": "asn", "weight": 2}]));
        assert_eq!(crate::geoip::networks_of("1.0.0.0/24 AS13335\n1.0.4.0/22 AS133\n2001:db8::/32 AS13335\n", "AS13335"), ["1.0.0.0/24", "2001:db8::/32"]);
    }
}
