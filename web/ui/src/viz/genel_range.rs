//! Statistics of a chosen range, counted here from its events; same fields as /api/stats.
use crate::prelude::*;
use std::collections::HashMap;

/// Part of the server's protected ranges that is known here; used when an address is not in the statistics.
const LOCAL_PROTECTED: [&str; 7] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7", "fe80::/10"];

pub fn protected_nets(server_ip: &str) -> Vec<Net> {
    LOCAL_PROTECTED.iter().copied().chain([server_ip]).filter_map(parse_cidr).collect()
}
/// Groups in the order they first appear.
struct Groups<T>(HashMap<String, usize>, Vec<T>);
impl<T> Groups<T> {
    fn new() -> Self {
        Groups(HashMap::new(), vec![])
    }
    fn at(&mut self, k: &str, new: impl FnOnce() -> T) -> &mut T {
        let i = match self.0.get(k) {
            Some(i) => *i,
            None => {
                self.0.insert(k.into(), self.1.len());
                self.1.push(new());
                self.1.len() - 1
            }
        };
        &mut self.1[i]
    }
}
#[derive(Default)]
struct Host {
    name: String,
    n: u64,
    err5: u64,
    ms: Vec<f64>,
}
#[derive(Default)]
struct Client<'a> {
    first: Option<&'a Value>,
    last: Option<&'a Value>,
    n: u64,
    blocked: u64,
    hosts: Vec<(String, u64)>,
}

pub fn aggregate(events: &[Value], stats: &Value, protected: &[Net]) -> Value {
    let known: HashMap<&str, &Value> = stats.g("ips").arr().iter().map(|e| (e.g("ip").s(), e)).collect();
    let names: HashMap<&str, &str> = stats.g("asns").arr().iter().map(|a| (a.g("asn").s(), a.g("name").s())).collect();
    let name_of = |asn: &str| names.get(asn).copied().unwrap_or("");
    let (mut ccs, mut asns) = (Groups::<(String, u64, u64)>::new(), Groups::<(String, u64, u64)>::new());
    let (mut hosts, mut ips) = (Groups::<Host>::new(), Groups::<Client>::new());
    for e in events {
        let st = e.g("st").f();
        let blocked = (st == 403.0) as u64;
        let bump = |g: &mut Groups<(String, u64, u64)>, k: &str| {
            let c = g.at(k, || (k.into(), 0, 0));
            c.1 += 1;
            c.2 += blocked;
        };
        bump(&mut ccs, e.g("cc").s());
        let asn = e.g("asn").s();
        if !asn.is_empty() && asn != "-" {
            bump(&mut asns, asn);
        }
        let host = e.g("host").s();
        let h = hosts.at(host, || Host { name: host.into(), ..Host::default() });
        h.n += 1;
        h.err5 += (st >= 500.0) as u64;
        h.ms.push(e.g("ms").f());
        let i = ips.at(e.g("ip").s(), || Client { first: Some(e), ..Client::default() });
        i.n += 1;
        i.blocked += blocked;
        i.last = Some(e);
        match i.hosts.iter_mut().find(|h| h.0 == host) {
            Some(h) => h.1 += 1,
            None => i.hosts.push((host.into(), 1)),
        }
    }
    let ip_row = |c: &mut Client| {
        let (first, last) = (c.first.unwrap_or(&Value::Null), c.last.unwrap_or(&Value::Null));
        c.hosts.sort_by_key(|h| std::cmp::Reverse(h.1));
        let ip = first.g("ip").s();
        let k = known.get(ip).copied().unwrap_or(&Value::Null);
        let safe = if k.g("protected").is_null() { parse_ip(ip).is_some_and(|a| protected.iter().any(|n| contains(n, a))).into() } else { k.g("protected").clone() };
        let name = k.g("asn_name").s();
        let q = last.g("query").s();
        let q = q.strip_prefix('?').unwrap_or(q);
        json!({
            "ip": ip, "cc": first.g("cc"), "asn": first.g("asn"), "asn_name": if name.is_empty() { name_of(first.g("asn").s()) } else { name },
            "via": first.g("via"), "n": c.n, "blocked": c.blocked, "fp": first.g("fp"), "bot": k.g("bot"), "protected": safe, "ua": last.g("ua"),
            "hosts": c.hosts.iter().take(3).map(|(h, n)| format!("{h}({n})")).collect::<Vec<_>>().join(", "),
            "last": format!("{} {}{}{}{q}", Some(last.g("method").s()).filter(|m| !m.is_empty()).unwrap_or("GET"), last.g("host").s(), last.g("path").s(), if last.g("query").on() { "?" } else { "" }),
        })
    };
    let host_row = |h: &mut Host| {
        h.ms.sort_by(f64::total_cmp);
        json!({ "host": h.name, "n": h.n, "err5": h.err5, "p95": h.ms.get(((h.ms.len() as f64 * 0.95) as usize).min(h.ms.len() - 1)) })
    };
    fn rows<T>(mut l: Vec<T>, n: impl Fn(&T) -> u64, mut row: impl FnMut(&mut T) -> Value) -> Vec<Value> {
        l.sort_by_key(|x| std::cmp::Reverse(n(x)));
        l.iter_mut().map(&mut row).collect()
    }
    json!({
        "total": events.len(),
        "countries": rows(ccs.1, |c| c.1, |c| json!({ "cc": c.0, "n": c.1, "blocked": c.2 })),
        "hosts": rows(hosts.1, |h| h.n, host_row),
        "asns": rows(asns.1, |a| a.1, |a| json!({ "asn": a.0, "name": name_of(&a.0), "n": a.1, "blocked": a.2 })),
        "ips": rows(ips.1, |c| c.n, ip_row),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counts_a_range() {
        let e = |ip: &str, host: &str, st: u64, ms: u64| json!({ "ip": ip, "cc": "TR", "asn": "AS1", "host": host, "st": st, "ms": ms, "path": "/p", "query": "?a=1", "ua": "x" });
        let ev = [e("1.1.1.1", "b", 200, 9), e("1.1.1.1", "a", 403, 1), e("1.1.1.1", "a", 500, 5), e("10.0.0.9", "a", 200, 2)];
        let stats = json!({ "ips": [{ "ip": "1.1.1.1", "asn_name": "One", "protected": false, "bot": { "claimed": "g" } }], "asns": [{ "asn": "AS1", "name": "Net" }] });
        let r = aggregate(&ev, &stats, &protected_nets("9.9.9.9"));
        assert_eq!(r["countries"], json!([{ "cc": "TR", "n": 4, "blocked": 1 }]));
        assert_eq!(r["hosts"][0], json!({ "host": "a", "n": 3, "err5": 1, "p95": 5.0 }));
        let ip = &r["ips"][0];
        assert_eq!((ip["hosts"].s(), ip["last"].s(), ip["asn_name"].s(), &ip["protected"]), ("a(2), b(1)", "GET a/p?a=1", "One", &json!(false)));
        assert_eq!((r["ips"][1]["asn_name"].s(), &r["ips"][1]["protected"]), ("Net", &json!(true)));
        assert_eq!(aggregate(&[], &Value::Null, &[])["ips"], json!([]));
    }
}
