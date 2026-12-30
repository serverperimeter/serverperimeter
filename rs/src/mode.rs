//! The switch in the top bar: normal, let everyone through ("permit"), or let only listed addresses through ("deny").
//!
//! permit: HAProxy treats every visitor as allowed; no block, verification or rate limit applies.
//! deny:   everyone but the addresses in `mode_allow.map` (the server's own and the administrators') gets 403.
//! The state is one line in `mode.map` ("mode permit|deny"; no line is normal) and takes effect at once.

use crate::db::Db;
use crate::haproxy::Maps;
use crate::netset::Net;
use serde_json::{json, Value};
use std::net::IpAddr;

pub const MODES: [&str; 3] = ["normal", "permit", "deny"];

pub fn current(db: &Db) -> String {
    db.setting("mode").and_then(|v| v.as_str().filter(|m| MODES.contains(m)).map(str::to_string)).unwrap_or_else(|| "normal".into())
}

pub fn allow_list(db: &Db) -> Vec<String> {
    db.setting("mode_allow").and_then(|v| v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())).unwrap_or_default()
}

pub fn state(db: &Db, own: &[&str]) -> Value {
    json!({"mode": current(db), "allow": allow_list(db), "self_ips": own, "since": db.setting("mode_since")})
}

/// Writes both maps, files and running copies. `own`: the server's addresses, sorted.
pub fn apply(maps: &Maps, own: &[&str], mode: &str, allow: &[String]) -> bool {
    let items: Vec<(String, String)> = own.iter().map(|a| (a.to_string(), "self".to_string())).chain(allow.iter().map(|a| (a.clone(), "admin".to_string()))).collect();
    let listed = maps.sync("mode_allow", &items);
    let line = if mode == "normal" { Vec::new() } else { vec![("mode".to_string(), mode.to_string())] };
    maps.sync("mode", &line) && listed
}

/// What a change request asks for → (mode, allow list), or the reason it is refused. In "deny" the caller is added
/// unless already covered, so that whoever turns it on is not locked out.
pub fn wanted(j: &Value, now_mode: &str, now_allow: Vec<String>, own: &[&str], caller: &str) -> Result<(String, Vec<String>), String> {
    let mode = match j.get("mode") {
        None => now_mode.to_string(),
        Some(Value::String(m)) if MODES.contains(&m.as_str()) => m.clone(),
        Some(_) => return Err("mod: normal, permit ya da deny".into()),
    };
    let mut allow = now_allow;
    if let Some(list) = j.get("allow") {
        allow.clear();
        for a in list.as_array().map(Vec::as_slice).unwrap_or_default() {
            let text = a.as_str().map_or_else(|| a.to_string(), str::to_string);
            allow.push(Net::parse(&text).ok_or_else(|| format!("geçersiz IP/ağ: {text}"))?.key());
        }
    }
    let covered = |ip: IpAddr| allow.iter().any(|a| Net::parse(a).is_some_and(|n| n.contains(ip)));
    if mode == "deny" && !caller.is_empty() && !own.contains(&caller) && !caller.parse::<IpAddr>().is_ok_and(covered) {
        allow.push(caller.to_string());
    }
    Ok((mode, allow))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_change_asks_for() {
        let own = ["127.0.0.1", "203.0.113.1"];
        let w = |j: Value, caller: &str| wanted(&j, "normal", vec!["198.51.100.7".into()], &own, caller);
        assert_eq!(w(json!({}), "192.0.2.5"), Ok(("normal".into(), vec!["198.51.100.7".into()])));
        assert_eq!(w(json!({"mode": "deny"}), "192.0.2.5"), Ok(("deny".into(), vec!["198.51.100.7".into(), "192.0.2.5".into()])), "whoever turns it on stays in");
        assert_eq!(w(json!({"mode": "deny"}), "198.51.100.7").unwrap().1.len(), 1);
        assert_eq!(w(json!({"mode": "deny"}), "203.0.113.1").unwrap().1.len(), 1, "the server itself is always let through");
        assert_eq!(w(json!({"mode": "deny", "allow": ["192.0.2.77/24", " 2001:db8::1 "]}), "192.0.2.5"), Ok(("deny".into(), vec!["192.0.2.0/24".into(), "2001:db8::1".into()])));
        assert_eq!(w(json!({"mode": "permit", "allow": null}), "192.0.2.5"), Ok(("permit".into(), vec![])));
        assert_eq!(w(json!({"allow": ["x"]}), "192.0.2.5"), Err("geçersiz IP/ağ: x".into()));
        assert_eq!(w(json!({"mode": "open"}), "192.0.2.5"), Err("mod: normal, permit ya da deny".into()));
        assert_eq!(w(json!({"mode": null}), "192.0.2.5"), Err("mod: normal, permit ya da deny".into()));
    }

    #[test]
    fn both_maps_are_written() {
        let dir = std::env::temp_dir().join(format!("gw-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let maps = Maps::new(dir.clone(), dir.join("no.sock"));
        assert!(!apply(&maps, &["127.0.0.1"], "deny", &["192.0.2.5".into()]), "no HAProxy answers here");
        assert_eq!(std::fs::read_to_string(dir.join("mode_allow.map")).unwrap(), "127.0.0.1 self\n192.0.2.5 admin\n");
        assert_eq!(std::fs::read_to_string(dir.join("mode.map")).unwrap(), "mode deny\n");
        apply(&maps, &["127.0.0.1"], "normal", &[]);
        assert_eq!(std::fs::read_to_string(dir.join("mode.map")).unwrap(), "");
        let _ = std::fs::remove_dir_all(dir);
    }
}
