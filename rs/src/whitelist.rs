//! Everything that exempts a request from the rules, in one place: allow rules added by hand, crawler addresses
//! allowed automatically, Google's published ranges, allowed crawlers, reverse DNS allowances, Cloudflare's networks,
//! the addresses that pass in "deny all" mode, and those exempt from the rate limit.
//!
//! The server's own addresses and the system networks are not listed; only their number is given.

use crate::collector::Event;
use crate::netset::{Net, NetSet};
use indexmap::IndexMap;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

/// key, title, description (both in the source language), map file
const SOURCES: [(&str, &str, &str, Option<&str>); 8] = [
    ("manual", "Elle whitelist", "Kurallar / bu ekrandan eklenen IP ve ağlar. Hiçbir ban, challenge veya hız sınırı uygulanmaz.", None),
    ("autobot", "Otomatik bot whitelist'i", "Bot doğrulaması açıkken doğrulanmış bot IP'leri 24 saatliğine eklenir.", None),
    ("google", "Google (resmî listeler)", "Karar sırasında 'Google (doğrulanmış)' katmanı.", Some("google_ok")),
    ("bots", "İzinli botlar", "Botlar sekmesinde 'İzin ver' denen botların doğrulanmış IP'leri.", Some("bot_allow")),
    ("rdns", "rDNS izni", "rDNS sekmesinde izin verilen alanların ileri doğrulanmış IP'leri.", Some("rdns_allow")),
    ("cf", "Cloudflare ağları", "Kenar sunucuları; gerçek ziyaretçi IP'si CF-Connecting-IP'den okunur, bu ağlar asla banlanmaz.", None),
    ("modeallow", "All deny izinli", "Üst bar All deny açıkken geçebilen IP'ler.", Some("mode_allow")),
    ("rlexempt", "Hız sınırı muaf", "Genel hız sınırına takılmayan IP'ler (doğrulanmış botlar).", Some("rl_exempt")),
];
/// Sources whose entries are summarised by their label.
const GROUPED: [&str; 5] = ["google", "bots", "rdns", "rlexempt", "cf"];

struct Entry {
    value: String,
    label: String,
    /// the rule behind it, for the two sources that come from rules
    rule: Option<Value>,
}

pub struct Sources {
    by_key: HashMap<&'static str, (Vec<Entry>, NetSet)>,
    hidden: usize,
}

fn read_map(dir: &Path, name: &str) -> Vec<(String, String)> {
    std::fs::read_to_string(dir.join(format!("{name}.map")))
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split_once(' ').map_or((l.to_string(), String::new()), |(k, v)| (k.to_string(), v.trim().to_string())))
        .collect()
}

/// A small network (a /24 or longer, a /64 or longer) around one of the server's own addresses.
fn around_own(value: &str, own: &[IpAddr]) -> bool {
    Net::parse(value).is_some_and(|n| n.len >= if n.first.is_ipv4() { 24 } else { 64 } && own.iter().any(|a| n.contains(*a)))
}

impl Sources {
    /// `rules`: the rule list as the interface gets it, allow rules included.
    pub fn build(rules: &[Value], map_dir: &Path, cloudflare_file: &str, own: &[IpAddr]) -> Sources {
        let mut raw: HashMap<&'static str, Vec<Entry>> = HashMap::new();
        for r in rules.iter().filter(|r| r["action"] == "allow") {
            let key = if r["created_by"] == "bots" { "autobot" } else { "manual" };
            let text = |k: &str| r[k].as_str().unwrap_or("").to_string();
            raw.entry(key).or_default().push(Entry { value: text("value"), label: text("note"), rule: Some(r.clone()) });
        }
        for (key, _, _, map) in SOURCES {
            if let Some(map) = map {
                raw.insert(key, read_map(map_dir, map).into_iter().map(|(value, label)| Entry { value, label, rule: None }).collect());
            }
        }
        let cf = std::fs::read_to_string(cloudflare_file).unwrap_or_default();
        raw.insert("cf", cf.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')).map(|l| Entry { value: l.trim().into(), label: "Cloudflare".into(), rule: None }).collect());
        let hidden = read_map(map_dir, "wl").iter().filter(|(_, v)| v == "sys").count();
        let by_key = raw
            .into_iter()
            .map(|(key, mut entries)| {
                entries.retain(|e| !around_own(&e.value, own) && e.label != "self" && e.label != "sys");
                let set = NetSet::new(entries.iter().map(|e| e.value.as_str()));
                (key, (entries, set))
            })
            .collect();
        Sources { by_key, hidden }
    }

    /// Every source with its entries (at most 400 shown each), filtered by `q`, and how much of the last `m` minutes
    /// of traffic each source covered.
    pub fn listing(&self, events: &[Arc<Event>], m: i64, q: &str) -> Value {
        let mut per_ip: HashMap<&str, u64> = HashMap::new();
        for e in events {
            *per_ip.entry(&e.ip).or_insert(0) += 1;
        }
        let mut hits: HashMap<&str, (u64, u64)> = HashMap::new();
        for (ip, n) in &per_ip {
            let Ok(addr) = ip.parse::<IpAddr>() else { continue };
            for (key, (entries, set)) in &self.by_key {
                if !entries.is_empty() && set.contains(addr) {
                    let h = hits.entry(key).or_insert((0, 0));
                    h.0 += n;
                    h.1 += 1;
                }
            }
        }
        let empty = (Vec::new(), NetSet::default());
        let sources: Vec<Value> = SOURCES
            .iter()
            .map(|(key, label, desc, _)| {
                let (rows, _) = self.by_key.get(key).unwrap_or(&empty);
                let groups = GROUPED.contains(key).then(|| {
                    let mut g: IndexMap<&str, u64> = IndexMap::new();
                    for e in rows {
                        *g.entry(if e.label.is_empty() { "-" } else { &e.label }).or_insert(0) += 1;
                    }
                    let mut v: Vec<(&str, u64)> = g.into_iter().collect();
                    v.sort_by_key(|x| std::cmp::Reverse(x.1));
                    v.truncate(40);
                    v
                });
                let chosen: Vec<&Entry> = rows.iter().filter(|e| q.is_empty() || e.value.to_lowercase().contains(q) || e.label.to_lowercase().contains(q)).collect();
                let entries: Vec<Value> = chosen
                    .iter()
                    .take(400)
                    .map(|e| {
                        let mut o = json!({"value": e.value, "label": e.label});
                        if let Some(r) = &e.rule {
                            for (to, from) in [("id", "id"), ("kind", "kind"), ("created", "created"), ("created_by", "created_by"), ("expires", "expires_at"), ("hits", "hits_60m")] {
                                o[to] = r[from].clone();
                            }
                        }
                        o
                    })
                    .collect();
                let h = hits.get(key).copied().unwrap_or((0, 0));
                json!({
                    "key": key, "label": label, "desc": desc, "count": rows.len(), "match": chosen.len(), "editable": *key == "manual",
                    "hits": h.0, "hit_ips": h.1, "groups": groups.filter(|g| !g.is_empty()), "entries": entries,
                })
            })
            .collect();
        json!({"m": m, "total": events.len(), "sources": sources, "hidden_sys": self.hidden})
    }

    /// The sources that cover one address, each with the entry that does.
    pub fn check(&self, ip: IpAddr, text: &str, protected: bool) -> Value {
        let found: Vec<Value> = SOURCES
            .iter()
            .filter_map(|(key, label, _, _)| {
                let (rows, _) = self.by_key.get(key).filter(|(rows, set)| !rows.is_empty() && set.contains(ip))?;
                let entry = rows.iter().find(|e| Net::parse(&e.value).is_some_and(|n| n.contains(ip))).map(|e| json!({"value": e.value, "label": e.label}));
                Some(json!({"key": key, "label": label, "entry": entry}))
            })
            .collect();
        let verdict = if found.is_empty() { "whitelist'te değil" } else { "whitelist'te" };
        json!({"ip": text, "in": found, "protected": protected, "verdict": verdict})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sources() -> (Sources, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("gw-wl-{}-{:?}", std::process::id(), std::thread::current().id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("google_ok.map"), "66.249.64.0/19 googlebot\n34.100.0.0/16 special\n66.102.0.0/20 googlebot\n").unwrap();
        std::fs::write(dir.join("mode_allow.map"), "192.0.2.1 self\n198.51.100.9 admin\n").unwrap();
        std::fs::write(dir.join("wl.map"), "10.0.0.0/8 sys\n127.0.0.0/8 sys\n203.0.113.5 id1\n").unwrap();
        std::fs::write(dir.join("cf.txt"), "# ranges\n173.245.48.0/20\n").unwrap();
        let rules = vec![
            json!({"id": 3, "kind": "ip", "value": "203.0.113.5", "action": "allow", "note": "ofis", "created": 5.0, "created_by": "ayse", "expires_at": null, "hits_60m": 4}),
            json!({"id": 2, "kind": "ip", "value": "66.249.66.1", "action": "allow", "note": "Googlebot doğrulandı", "created": 4.0, "created_by": "bots", "expires_at": 90.0, "hits_60m": 0}),
            json!({"id": 1, "kind": "ip", "value": "192.0.2.77", "action": "deny", "note": "", "created": 3.0, "created_by": "ayse"}),
            json!({"id": 4, "kind": "net", "value": "192.0.2.0/24", "action": "allow", "note": "kendi ağımız", "created": 6.0, "created_by": "ayse"}),
        ];
        let own = ["192.0.2.1".parse().unwrap()];
        (Sources::build(&rules, &dir, dir.join("cf.txt").to_str().unwrap(), &own), dir)
    }

    fn ev(ip: &str) -> Arc<Event> {
        let line = format!(r#"haproxy[1]: {ip} TR direct AS1 [25/Dec/2026:00:00:02] web 200 1 1 "GET a.com/" "x" f - "-""#);
        Arc::new(crate::collector::parse_line(&line, &mut Default::default()).unwrap())
    }

    #[test]
    fn sources_and_their_traffic() {
        let (s, dir) = sources();
        let evs = vec![ev("203.0.113.5"), ev("203.0.113.5"), ev("66.249.66.1"), ev("66.249.70.9"), ev("8.8.8.8"), ev("-")];
        let l = s.listing(&evs, 60, "");
        assert_eq!((l["total"].as_u64(), l["hidden_sys"].as_u64()), (Some(6), Some(2)));
        let src = |key: &str| l["sources"].as_array().unwrap().iter().find(|x| x["key"] == key).unwrap().clone();
        let manual = src("manual");
        assert_eq!((manual["count"].as_u64(), manual["hits"].as_u64(), manual["hit_ips"].as_u64(), manual["editable"].as_bool()), (Some(1), Some(2), Some(1), Some(true)), "the rule around the server's own address is not listed");
        assert_eq!(manual["entries"][0], json!({"value": "203.0.113.5", "label": "ofis", "id": 3, "kind": "ip", "created": 5.0, "created_by": "ayse", "expires": null, "hits": 4}));
        assert_eq!(manual["groups"], Value::Null);
        assert_eq!((src("autobot")["count"].as_u64(), src("autobot")["hits"].as_u64()), (Some(1), Some(1)));
        let google = src("google");
        assert_eq!((google["count"].as_u64(), google["hits"].as_u64(), google["hit_ips"].as_u64()), (Some(3), Some(2), Some(2)));
        assert_eq!(google["groups"], json!([["googlebot", 2], ["special", 1]]));
        assert_eq!((src("modeallow")["count"].as_u64(), src("cf")["count"].as_u64(), src("rdns")["count"].as_u64()), (Some(1), Some(1), Some(0)), "the server's own entry in the mode list is left out");
        let filtered = s.listing(&evs, 60, "special");
        let g = filtered["sources"].as_array().unwrap().iter().find(|x| x["key"] == "google").unwrap();
        assert_eq!((g["count"].as_u64(), g["match"].as_u64(), g["entries"].as_array().unwrap().len()), (Some(3), Some(1), 1));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn one_address() {
        let (s, dir) = sources();
        let c = s.check("66.249.66.1".parse().unwrap(), "66.249.66.1", false);
        let keys: Vec<&str> = c["in"].as_array().unwrap().iter().map(|x| x["key"].as_str().unwrap()).collect();
        assert_eq!(keys, ["autobot", "google"]);
        assert_eq!((c["in"][1]["entry"].clone(), c["verdict"].as_str()), (json!({"value": "66.249.64.0/19", "label": "googlebot"}), Some("whitelist'te")));
        let none = s.check("8.8.8.8".parse().unwrap(), "8.8.8.8", true);
        assert_eq!((none["in"].as_array().unwrap().len(), none["verdict"].as_str(), none["protected"].as_bool()), (0, Some("whitelist'te değil"), Some(true)));
        let _ = std::fs::remove_dir_all(dir);
    }
}
