//! Rules (block, ask to verify, allow) and what they mean for HAProxy: which map file each rule belongs to, what each
//! map must contain, and which rule made HAProxy act on a request.
//!
//! This module only reads; `enforce` is the writer.

use crate::collector::{Event, Sym};
use crate::db::Db;
use crate::netset::Net;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

/// Maps built from the rule table, in the order they are synchronised.
pub const RULE_MAPS: [&str; 11] = ["wl", "ban", "fp_ban", "asn_ban", "cc_ban", "cc_host_ban", "url_deny", "chal_ip", "chal_asn", "chal_cc", "chal_url"];

#[derive(Debug, Clone)]
pub struct Rule {
    pub id: i64,
    pub kind: String,
    pub value: String,
    pub host: Option<String>,
    pub action: String,
    pub note: String,
    /// as chosen: "1h", "24h", "7d", "idle7d", "forever", …
    pub duration: String,
    pub created: f64,
    /// fixed end, for rules that do not age by idleness
    pub expires: Option<f64>,
    /// days without a hit after which the rule is dropped
    pub idle_days: Option<i64>,
    pub last_hit: Option<f64>,
    pub created_by: String,
    pub push_cf: bool,
}

pub fn load(db: &Db) -> rusqlite::Result<Vec<Rule>> {
    let c = db.conn();
    let mut s = c.prepare_cached(
        "SELECT id, kind, value, host, action, note, duration, created, expires, idle_days, last_hit, created_by, push_cf FROM enf_rules WHERE active = 1 ORDER BY id",
    )?;
    let rows = s.query_map([], from_row)?;
    rows.collect()
}

/// A row whose first thirteen columns are those `load` selects.
pub fn from_row(r: &rusqlite::Row) -> rusqlite::Result<Rule> {
    Ok(Rule {
        id: r.get(0)?,
        kind: r.get(1)?,
        value: r.get(2)?,
        host: r.get::<_, Option<String>>(3)?.filter(|h| !h.is_empty()),
        action: r.get(4)?,
        note: r.get(5)?,
        duration: r.get(6)?,
        created: r.get(7)?,
        expires: r.get(8)?,
        idle_days: r.get::<_, Option<i64>>(9)?.filter(|d| *d != 0),
        last_hit: r.get(10)?,
        created_by: r.get(11)?,
        push_cf: r.get::<_, i64>(12)? != 0,
    })
}

/// The rules as the interface lists them, newest first. `hits`: requests each rule acted on in the last hour and the
/// time of the latest; a hit keeps an idle-aged rule alive, so it moves the end shown.
pub fn listing(rules: &[Rule], hits: &HashMap<i64, (u64, f64)>, with_allow: bool) -> Vec<serde_json::Value> {
    rules
        .iter()
        .rev()
        .filter(|r| with_allow || r.action != "allow")
        .map(|r| {
            let hit = hits.get(&r.id);
            // a request from before the rule existed did not hit it, even though it now counts among the matches
            let last = match (r.last_hit, hit.map(|h| h.1).filter(|t| *t >= r.created)) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            let end = match r.idle_days {
                Some(days) => Some(last.filter(|l| *l != 0.0).unwrap_or(r.created) + days as f64 * 86400.0),
                None => r.expires,
            };
            serde_json::json!({
                "id": r.id, "kind": r.kind, "value": r.value, "host": r.host, "action": r.action, "note": r.note, "created": r.created,
                "expires": end, "expires_at": end, "created_by": r.created_by, "hits_60m": hit.map_or(0, |h| h.0), "last_hit": last,
                "idle_days": r.idle_days, "duration": r.duration, "push_cf": r.push_cf,
            })
        })
        .collect()
}

/// Never blocked or asked to verify: the server's own address, Cloudflare's ranges, private and local networks.
pub fn protected_nets(server_ip: &str, cloudflare_file: &str, local: &[String]) -> Vec<Net> {
    let own = format!("{server_ip}/{}", if server_ip.contains(':') { 128 } else { 32 });
    let fixed = [
        own.as_str(), "172.16.100.0/24", "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.168.0.0/16", "::/128", "::1/128", "fc00::/7", "fe80::/10",
    ];
    let file = std::fs::read_to_string(cloudflare_file).unwrap_or_else(|e| {
        eprintln!("serverperimeter: Cloudflare ranges not read ({cloudflare_file}): {e}");
        String::new()
    });
    let lines = file.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'));
    let mut seen = HashSet::new();
    fixed.iter().copied().chain(local.iter().map(String::as_str)).chain(lines).filter_map(Net::parse).filter(|n| seen.insert(*n)).collect()
}

/// Addresses on the interfaces, IPv6 first, link-local included.
pub fn local_addrs() -> Vec<String> {
    let (mut six, mut four) = (Vec::new(), Vec::new());
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `list` when it returns 0
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        eprintln!("serverperimeter: own addresses not read: {}", std::io::Error::last_os_error());
        return six;
    }
    let mut at = list;
    while !at.is_null() {
        // SAFETY: an entry of the list, which is freed below; the family says what `ifa_addr` points to
        unsafe {
            let addr = (*at).ifa_addr;
            if !addr.is_null() {
                match i32::from((*addr).sa_family) {
                    libc::AF_INET6 => six.push(std::net::Ipv6Addr::from((*addr.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr).to_string()),
                    libc::AF_INET => four.push(std::net::Ipv4Addr::from(u32::from_be((*addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr)).to_string()),
                    _ => {}
                }
            }
            at = (*at).ifa_next;
        }
    }
    // SAFETY: from getifaddrs, freed once
    unsafe { libc::freeifaddrs(list) };
    six.append(&mut four);
    six
}

/// The map a rule is written to.
pub fn route(r: &Rule) -> &'static str {
    if r.action == "allow" {
        return "wl";
    }
    let deny = r.action == "deny";
    match r.kind.as_str() {
        "ip" | "net" => if deny { "ban" } else { "chal_ip" },
        "asn" => if deny { "asn_ban" } else { "chal_asn" },
        "cc" if r.host.is_some() => "cc_host_ban",
        "cc" => if deny { "cc_ban" } else { "chal_cc" },
        "fp" => "fp_ban",
        _ => if deny { "url_deny" } else { "chal_url" },
    }
}

fn map_key(r: &Rule) -> String {
    match (&r.host, r.kind.as_str()) {
        (Some(h), "cc") => format!("{h}:{}", r.value),
        _ => r.value.clone(),
    }
}

/// What a rule map must contain: `(key, value)` lines in order, the first rule winning a repeated key.
pub fn desired(name: &str, rules: &[Rule], protected: &[Net]) -> Vec<(String, String)> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    if name == "wl" {
        for n in protected {
            let k = n.key();
            if seen.insert(k.clone()) {
                out.push((k, "sys".to_string()));
            }
        }
    }
    for r in rules.iter().filter(|r| route(r) == name) {
        let k = map_key(r);
        if seen.insert(k.clone()) {
            out.push((k, format!("id{}", r.id)));
        }
    }
    out
}

#[cfg(test)]
pub fn render(items: &[(String, String)]) -> String {
    items.iter().map(|(k, v)| format!("{k} {v}\n")).collect()
}

// ---------------- which rule acted ----------------

/// Networks grouped by prefix length: address → the rules that cover it.
#[derive(Default)]
struct NetIndex(HashMap<(bool, u8), HashMap<u128, Vec<i64>>>);

impl NetIndex {
    fn add(&mut self, n: Net, id: i64) {
        self.0.entry((n.first.is_ipv6(), n.len)).or_default().entry(n.bits().0).or_default().push(id);
    }

    fn lookup(&self, ip: &str, out: &mut Vec<i64>) {
        let Ok(a) = ip.parse::<IpAddr>() else { return };
        let (x, width, v6) = match a {
            IpAddr::V4(a) => (u128::from(u32::from(a)), 32u32, false),
            IpAddr::V6(a) => (u128::from(a), 128, true),
        };
        for ((ver, len), nets) in &self.0 {
            if *ver == v6 {
                let shift = width - u32::from(*len);
                let base = if shift >= 128 { 0 } else { (x >> shift) << shift };
                if let Some(ids) = nets.get(&base) {
                    out.extend(ids);
                }
            }
        }
    }
}

#[derive(Default)]
pub struct Matcher {
    ban: NetIndex,
    chal_ip: NetIndex,
    allow: NetIndex,
    asn: HashMap<String, Vec<i64>>,
    chal_asn: HashMap<String, Vec<i64>>,
    cc: HashMap<String, Vec<i64>>,
    cc_host: HashMap<(String, String), Vec<i64>>,
    chal_cc: HashMap<String, Vec<i64>>,
    fp: HashMap<String, Vec<i64>>,
    url: Vec<(fancy_regex::Regex, i64)>,
    chal_url: Vec<(fancy_regex::Regex, i64)>,
}

fn url_of(host: &str, path: &str, query: &str) -> String {
    if query.is_empty() {
        format!("{host}{path}")
    } else {
        format!("{host}{path}?{query}")
    }
}

impl Matcher {
    /// A rule whose value cannot be read (a network or a pattern) matches nothing.
    pub fn new(rules: &[Rule]) -> Matcher {
        let mut m = Matcher::default();
        for r in rules {
            let deny = r.action == "deny";
            match r.kind.as_str() {
                "ip" | "net" => {
                    let Some(n) = Net::parse(&r.value) else { continue };
                    match r.action.as_str() {
                        "deny" => m.ban.add(n, r.id),
                        "challenge" => m.chal_ip.add(n, r.id),
                        _ => m.allow.add(n, r.id),
                    }
                }
                "asn" => (if deny { &mut m.asn } else { &mut m.chal_asn }).entry(r.value.clone()).or_default().push(r.id),
                "cc" => match &r.host {
                    Some(h) => m.cc_host.entry((h.clone(), r.value.clone())).or_default().push(r.id),
                    None => (if deny { &mut m.cc } else { &mut m.chal_cc }).entry(r.value.clone()).or_default().push(r.id),
                },
                "fp" => m.fp.entry(r.value.clone()).or_default().push(r.id),
                "url" => {
                    if let Ok(rx) = fancy_regex::Regex::new(&r.value) {
                        (if deny { &mut m.url } else { &mut m.chal_url }).push((rx, r.id));
                    }
                }
                _ => {}
            }
        }
        m
    }

    fn has_allow(&self) -> bool {
        !self.allow.0.is_empty()
    }

    /// The rules behind what HAProxy did with a request (`act` in the log line).
    pub fn matching(&self, e: &Event) -> Vec<i64> {
        let mut out = Vec::new();
        let get = |m: &HashMap<String, Vec<i64>>, k: &str, out: &mut Vec<i64>| out.extend(m.get(k).into_iter().flatten());
        let urls = |list: &[(fancy_regex::Regex, i64)], out: &mut Vec<i64>| {
            if !list.is_empty() {
                let u = url_of(&e.host, &e.path, &e.query);
                out.extend(list.iter().filter(|(rx, _)| rx.is_match(&u).unwrap_or(false)).map(|(_, id)| *id));
            }
        };
        match &*e.act {
            "-" | "" => self.allow.lookup(&e.ip, &mut out),
            "ban" => self.ban.lookup(&e.ip, &mut out),
            "fp" => get(&self.fp, &e.fp, &mut out),
            "asn" => get(&self.asn, &e.asn, &mut out),
            "cc" => {
                get(&self.cc, &e.cc, &mut out);
                out.extend(self.cc_host.get(&(e.host.to_string(), e.cc.to_string())).into_iter().flatten());
            }
            "url" => urls(&self.url, &mut out),
            "chal" | "chal-ok" => {
                self.chal_ip.lookup(&e.ip, &mut out);
                get(&self.chal_asn, &e.asn, &mut out);
                get(&self.chal_cc, &e.cc, &mut out);
                urls(&self.chal_url, &mut out);
            }
            _ => {}
        }
        out
    }

    /// Requests each rule acted on, and the time of the latest one.
    pub fn hits(&self, events: &[Arc<Event>]) -> HashMap<i64, (u64, f64)> {
        // Many requests share what decides the match; each distinct combination is matched once.
        type Key = (Sym, Option<Sym>, Option<Sym>, Option<Sym>, Option<Sym>, Option<Sym>, Option<(Box<str>, Box<str>)>);
        let mut groups: HashMap<Key, (u64, f64, Arc<Event>)> = HashMap::new();
        let allow = self.has_allow();
        for e in events {
            let (ip, asn, cc, host, fp) = (|| Some(e.ip.clone()), || Some(e.asn.clone()), || Some(e.cc.clone()), || Some(e.host.clone()), || Some(e.fp.clone()));
            let url = || Some((e.path.clone(), e.query.clone()));
            let key: Key = match &*e.act {
                "-" | "" if allow => (e.act.clone(), ip(), None, None, None, None, None),
                "ban" => (e.act.clone(), ip(), None, None, None, None, None),
                "fp" => (e.act.clone(), None, None, None, None, fp(), None),
                "asn" => (e.act.clone(), None, asn(), None, None, None, None),
                "cc" => (e.act.clone(), None, None, cc(), host(), None, None),
                "url" => (e.act.clone(), None, None, None, host(), None, url()),
                "chal" | "chal-ok" => (e.act.clone(), ip(), asn(), cc(), host(), None, url()),
                _ => continue,
            };
            let g = groups.entry(key).or_insert_with(|| (0, 0.0, e.clone()));
            g.0 += 1;
            g.1 = g.1.max(e.ts);
        }
        let mut out: HashMap<i64, (u64, f64)> = HashMap::new();
        for (n, ts, e) in groups.into_values() {
            for id in self.matching(&e) {
                let h = out.entry(id).or_insert((0, 0.0));
                h.0 += n;
                h.1 = h.1.max(ts);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_addresses_are_read_from_the_system() {
        let l = local_addrs();
        assert!(l.iter().any(|a| a == "127.0.0.1"), "{l:?}");
        assert!(l.iter().all(|a| a.parse::<std::net::IpAddr>().is_ok()), "{l:?}");
    }

    fn rule(id: i64, kind: &str, value: &str, host: Option<&str>, action: &str) -> Rule {
        Rule {
            id, kind: kind.into(), value: value.into(), host: host.map(Into::into), action: action.into(), note: String::new(), duration: "idle7d".into(),
            created: 1000.0, expires: None, idle_days: Some(7), last_hit: None, created_by: "ayse".into(), push_cf: false,
        }
    }

    #[test]
    fn list_for_the_interface() {
        let mut r = vec![rule(1, "ip", "203.0.113.5", None, "deny"), rule(2, "ip", "192.0.2.9", None, "allow"), rule(3, "cc", "CN", None, "deny"), rule(4, "asn", "AS1", None, "deny")];
        r[0].last_hit = Some(5000.0);
        r[2].idle_days = None;
        r[2].expires = Some(9000.0);
        r[2].duration = "24h".into();
        r[3].idle_days = None;
        let hits = HashMap::from([(1, (12u64, 6000.0)), (3, (4u64, 7000.0))]);
        let l = listing(&r, &hits, false);
        assert_eq!(l.iter().map(|x| x["id"].as_i64().unwrap()).collect::<Vec<_>>(), [4, 3, 1]);
        assert_eq!((l[2]["hits_60m"].as_u64(), l[2]["last_hit"].as_f64(), l[2]["expires"].as_f64()), (Some(12), Some(6000.0), Some(6000.0 + 7.0 * 86400.0)));
        assert_eq!((l[1]["expires"].as_f64(), l[1]["last_hit"].as_f64(), l[1]["idle_days"].is_null()), (Some(9000.0), Some(7000.0), true), "a fixed end does not move with hits");
        assert_eq!((l[0]["expires"].is_null(), l[0]["expires_at"].is_null(), l[0]["hits_60m"].as_u64()), (true, true, Some(0)), "no end at all");
        let all = listing(&r, &hits, true);
        assert_eq!((all.len(), all[2]["expires"].as_f64()), (4, Some(1000.0 + 7.0 * 86400.0)), "never hit: counted from when it was made");
    }

    fn rules() -> Vec<Rule> {
        vec![
            rule(1, "ip", "203.0.113.5", None, "deny"),
            rule(2, "net", "198.51.100.0/24", None, "deny"),
            rule(3, "ip", "192.0.2.9", None, "allow"),
            rule(4, "asn", "AS64500", None, "deny"),
            rule(5, "cc", "CN", None, "deny"),
            rule(6, "cc", "RU", Some("shop.example"), "deny"),
            rule(7, "cc", "BR", None, "challenge"),
            rule(8, "url", r"^shop\.example/admin(?!/public)", None, "deny"),
            rule(9, "ip", "203.0.113.5", None, "deny"),
            rule(10, "net", "not-a-network", None, "deny"),
            rule(11, "fp", "abc123", None, "deny"),
            rule(12, "ip", "203.0.113.77", None, "challenge"),
        ]
    }

    #[test]
    fn every_rule_lands_in_its_map() {
        let r = rules();
        let prot = vec![Net::parse("10.0.0.0/8").unwrap(), Net::parse("192.0.2.9").unwrap()];
        let lines = |name| render(&desired(name, &r, &prot));
        assert_eq!(lines("wl"), "10.0.0.0/8 sys\n192.0.2.9 sys\n", "a protected address wins over an allow rule for the same key");
        assert_eq!(lines("ban"), "203.0.113.5 id1\n198.51.100.0/24 id2\nnot-a-network id10\n", "the first rule keeps a repeated key");
        assert_eq!(lines("asn_ban"), "AS64500 id4\n");
        assert_eq!(lines("cc_ban"), "CN id5\n");
        assert_eq!(lines("cc_host_ban"), "shop.example:RU id6\n");
        assert_eq!(lines("chal_cc"), "BR id7\n");
        assert_eq!(lines("url_deny"), "^shop\\.example/admin(?!/public) id8\n");
        assert_eq!(lines("fp_ban"), "abc123 id11\n");
        assert_eq!(lines("chal_ip"), "203.0.113.77 id12\n");
        assert_eq!(lines("chal_asn") + &lines("chal_url"), "");
    }

    #[test]
    fn which_rule_acted() {
        let m = Matcher::new(&rules());
        let ev = |ip: &str, act: &str, asn: &str, cc: &str, host: &str, path: &str, fp: &str| {
            let line = format!(r#"haproxy[1]: {ip} {cc} direct {asn} [25/Dec/2026:00:00:02] web 403 1 1 "GET {host}{path}" "x" {fp} {act} "-""#);
            Arc::new(crate::collector::parse_line(&line, &mut Default::default()).unwrap())
        };
        let ids = |e: &Arc<Event>| {
            let mut v = m.matching(e);
            v.sort_unstable();
            v
        };
        assert_eq!(ids(&ev("203.0.113.5", "ban", "AS1", "TR", "a.com", "/", "f")), [1, 9]);
        assert_eq!(ids(&ev("198.51.100.200", "ban", "AS1", "TR", "a.com", "/", "f")), [2]);
        assert_eq!(ids(&ev("192.0.2.9", "-", "AS1", "TR", "a.com", "/", "f")), [3]);
        assert_eq!(ids(&ev("192.0.2.9", "ban", "AS1", "TR", "a.com", "/", "f")), [0i64; 0]);
        assert_eq!(ids(&ev("9.9.9.9", "asn", "AS64500", "TR", "a.com", "/", "f")), [4]);
        assert_eq!(ids(&ev("9.9.9.9", "cc", "AS1", "RU", "shop.example", "/", "f")), [6]);
        assert_eq!(ids(&ev("9.9.9.9", "cc", "AS1", "RU", "other.example", "/", "f")), [0i64; 0]);
        assert_eq!(ids(&ev("9.9.9.9", "cc", "AS1", "CN", "shop.example", "/", "f")), [5]);
        assert_eq!(ids(&ev("9.9.9.9", "url", "AS1", "TR", "shop.example", "/admin/x", "f")), [8]);
        assert_eq!(ids(&ev("9.9.9.9", "url", "AS1", "TR", "shop.example", "/admin/public", "f")), [0i64; 0]);
        assert_eq!(ids(&ev("203.0.113.77", "chal", "AS1", "BR", "a.com", "/", "f")), [7, 12]);
        assert_eq!(ids(&ev("9.9.9.9", "fp", "AS1", "TR", "a.com", "/", "abc123")), [11]);
        assert_eq!(ids(&ev("9.9.9.9", "rl", "AS1", "TR", "a.com", "/", "f")), [0i64; 0]);

        let evs = vec![
            ev("203.0.113.5", "ban", "AS1", "TR", "a.com", "/", "f"),
            ev("203.0.113.5", "ban", "AS1", "TR", "b.com", "/x", "f"),
            ev("9.9.9.9", "cc", "AS1", "CN", "a.com", "/", "f"),
            ev("9.9.9.9", "-", "AS1", "CN", "a.com", "/", "f"),
        ];
        let h = m.hits(&evs);
        assert_eq!((h[&1].0, h[&9].0, h[&5].0, h.len()), (2, 2, 1, 3));
    }

    #[test]
    fn protected_list_order_and_duplicates() {
        let p = protected_nets("203.0.113.10", "/nonexistent", &["203.0.113.10".into(), "fe80::1".into(), "172.16.100.2".into()]);
        let keys: Vec<String> = p.iter().map(Net::key).collect();
        assert_eq!(&keys[..3], ["203.0.113.10", "172.16.100.0/24", "0.0.0.0/8"]);
        assert_eq!(keys.iter().filter(|k| *k == "203.0.113.10").count(), 1);
        assert_eq!(&keys[keys.len() - 2..], ["fe80::1", "172.16.100.2"], "a single address inside a protected network is still listed");
    }
}
