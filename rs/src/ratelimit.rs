//! The general rate limit: requests per minute for each real visitor address, and how long one that went over stays
//! blocked. It lives in haproxy.cfg, in a block per frontend and one for the counting table.
//!
//! Frontend names are free: every frontend that carries the panel's decision rules must have a block under its own
//! name, and there must be a table block. A missing one is an error, so the limit is never half applied in silence.

use crate::db::Db;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::LazyLock;

static BEGIN_FE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*#\s*BEGIN\s+HPM-RATELIMIT\s+(\S+)").expect("pattern"));
static END_FE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*#\s*END\s+HPM-RATELIMIT\s+(\S+)").expect("pattern"));
static BEGIN_TABLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*#\s*BEGIN\s+HPM-RATELIMIT-TABLE\b").expect("pattern"));
static END_TABLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*#\s*END\s+HPM-RATELIMIT-TABLE\b").expect("pattern"));
static SECTION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(global|defaults|frontend|backend|listen|userlist|peers|resolvers|cache|program)\b\s*(\S*)").expect("pattern"));
static DECISION_RULE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*http-request\s.*\btxn\.act\b").expect("pattern"));

#[derive(Debug, Clone, PartialEq)]
pub struct Limit {
    pub enabled: bool,
    pub req_per_min: i64,
    pub block_minutes: i64,
    pub exempt_verified_bots: bool,
}

impl Limit {
    /// A stored setting read leniently: what is missing or unreadable takes its default.
    pub fn from(v: Option<&Value>) -> Limit {
        let get = |k: &str| v.and_then(|v| v.get(k));
        let flag = |k: &str, d: bool| get(k).map_or(d, |x| !matches!(x, Value::Null | Value::Bool(false)) && x.as_f64() != Some(0.0) && x.as_str() != Some(""));
        let int = |k: &str, d: i64| get(k).and_then(crate::enforce::whole).unwrap_or(d);
        Limit { enabled: flag("enabled", false), req_per_min: int("req_per_min", 300), block_minutes: int("block_minutes", 10), exempt_verified_bots: flag("exempt_verified_bots", true) }
    }

    pub fn stored(db: &Db) -> Limit {
        Limit::from(db.setting("ratelimit").as_ref())
    }

    pub fn json(&self) -> Value {
        json!({"enabled": self.enabled, "req_per_min": self.req_per_min, "block_minutes": self.block_minutes, "exempt_verified_bots": self.exempt_verified_bots})
    }

    /// The limit a change request asks for, starting from this one; or why it is refused.
    pub fn changed_by(&self, j: &Value) -> Result<Limit, String> {
        let mut new = self.clone();
        let int = |k: &str, lo: i64, hi: i64| -> Result<Option<i64>, String> {
            let Some(v) = j.get(k) else { return Ok(None) };
            let n = crate::enforce::whole(v).ok_or_else(|| format!("{k} tamsayı olmalı"))?;
            if (lo..=hi).contains(&n) { Ok(Some(n)) } else { Err(format!("{k} {lo}–{hi} aralığında olmalı")) }
        };
        if let Some(v) = j.get("enabled") {
            new.enabled = crate::enforce::switched(v);
        }
        if let Some(n) = int("req_per_min", 1, 1_000_000)? {
            new.req_per_min = n;
        }
        if let Some(n) = int("block_minutes", 1, 10080)? {
            new.block_minutes = n;
        }
        if let Some(v) = j.get("exempt_verified_bots") {
            new.exempt_verified_bots = crate::enforce::switched(v);
        }
        Ok(new)
    }

    fn frontend_lines(&self, exempt_map: &str) -> Vec<String> {
        if !self.enabled {
            return Vec::new();
        }
        let cond = "{ var(txn.real) -m found } !{ var(txn.wl) -m found }";
        let ex = if self.exempt_verified_bots { format!(" !{{ var(txn.cip),map_ip({exempt_map}) -m found }}") } else { String::new() };
        vec![
            format!("    http-request track-sc0 var(txn.cip) table st_ip if {cond}{ex}"),
            format!("    http-request sc-inc-gpc0(0) if {cond} {{ sc0_http_req_rate gt {} }}", self.req_per_min),
            format!("    http-request set-var(txn.act) str(rl) if {cond} !{{ var(txn.act) -m found }} {{ sc0_get_gpc0 gt 0 }}"),
        ]
    }

    fn table_lines(&self) -> Vec<String> {
        vec!["backend st_ip".into(), format!("    stick-table type string len 40 size 1m expire {}m store http_req_rate(60s),gpc0", self.block_minutes)]
    }

    /// haproxy.cfg with the rate-limit blocks written for this limit. `exempt_map`: the path of the map of addresses
    /// the limit does not count.
    pub fn render(&self, text: &str, exempt_map: &str) -> Result<String, String> {
        let lines: Vec<&str> = text.split('\n').collect();
        let mut out: Vec<String> = Vec::with_capacity(lines.len() + 8);
        let (mut seen, mut managed) = (BTreeSet::<String>::new(), BTreeSet::<String>::new());
        let mut frontend: Option<String> = None;
        let mut i = 0;
        while i < lines.len() {
            let line = lines[i];
            if let Some(sec) = SECTION.captures(line) {
                frontend = (&sec[1] == "frontend").then(|| sec[2].to_string());
            } else if let (Some(fe), true) = (&frontend, DECISION_RULE.is_match(line)) {
                if !fe.is_empty() {
                    managed.insert(fe.clone());
                }
            }
            let table = BEGIN_TABLE.is_match(line);
            let key = if table { Some("TABLE".to_string()) } else { BEGIN_FE.captures(line).map(|m| m[1].to_string()) };
            let Some(key) = key else {
                out.push(line.to_string());
                i += 1;
                continue;
            };
            if !table && frontend.as_deref() != Some(key.as_str()) {
                return Err(format!("haproxy.cfg: bilinmeyen HPM-RATELIMIT bloğu: {key}"));
            }
            if seen.contains(&key) {
                return Err(format!("haproxy.cfg: {key} bloğu birden fazla"));
            }
            let end = (i + 1..lines.len()).find(|j| if table { END_TABLE.is_match(lines[*j]) } else { END_FE.captures(lines[*j]).is_some_and(|m| m[1] == key) });
            let Some(end) = end else { return Err(format!("haproxy.cfg: {key} bloğunun END satırı yok")) };
            seen.insert(key);
            out.push(line.to_string());
            out.extend(if table { self.table_lines() } else { self.frontend_lines(exempt_map) });
            out.push(lines[end].to_string());
            i = end + 1;
        }
        let mut missing: BTreeSet<String> = managed.iter().chain(std::iter::once(&"TABLE".to_string())).filter(|k| !seen.contains(*k)).cloned().collect();
        if !seen.iter().any(|k| k != "TABLE") {
            missing.insert("frontend".into());
        }
        if !missing.is_empty() {
            return Err(format!("haproxy.cfg: HPM-RATELIMIT blokları eksik: {}", missing.into_iter().collect::<Vec<_>>().join(", ")));
        }
        Ok(out.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: &str = "global\n    daemon\nfrontend fe_http\n    bind :80\n    http-request set-var(txn.act) str(ban) if x\n    # BEGIN HPM-RATELIMIT fe_http\n    stale\n    # END HPM-RATELIMIT fe_http\nfrontend other\n    bind :81\n# BEGIN HPM-RATELIMIT-TABLE\nbackend st_ip\n    old\n# END HPM-RATELIMIT-TABLE\n";

    #[test]
    fn blocks_follow_the_limit() {
        let on = Limit { enabled: true, req_per_min: 120, block_minutes: 5, exempt_verified_bots: true };
        let text = on.render(CFG, "/m/rl_exempt.map").unwrap();
        assert!(text.contains("    # BEGIN HPM-RATELIMIT fe_http\n    http-request track-sc0 var(txn.cip) table st_ip if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.cip),map_ip(/m/rl_exempt.map) -m found }\n    http-request sc-inc-gpc0(0) if { var(txn.real) -m found } !{ var(txn.wl) -m found } { sc0_http_req_rate gt 120 }\n    http-request set-var(txn.act) str(rl) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { sc0_get_gpc0 gt 0 }\n    # END HPM-RATELIMIT fe_http\n"));
        assert!(text.contains("# BEGIN HPM-RATELIMIT-TABLE\nbackend st_ip\n    stick-table type string len 40 size 1m expire 5m store http_req_rate(60s),gpc0\n# END HPM-RATELIMIT-TABLE\n") && !text.contains("stale"));
        assert_eq!(on.render(&text, "/m/rl_exempt.map").unwrap(), text);
        let off = Limit { enabled: false, ..on.clone() }.render(&text, "/m/rl_exempt.map").unwrap();
        assert!(off.contains("    # BEGIN HPM-RATELIMIT fe_http\n    # END HPM-RATELIMIT fe_http\n") && off.contains("expire 5m"), "off: no rules, the table stays");
        assert!(!Limit { exempt_verified_bots: false, ..on.clone() }.render(CFG, "/m/x").unwrap().contains("/m/x"));
    }

    #[test]
    fn a_file_that_would_apply_the_limit_by_halves_is_refused() {
        let l = Limit::from(None);
        let err = |t: &str| l.render(t, "/m/x").unwrap_err();
        assert_eq!(err(&CFG.replace("    # BEGIN HPM-RATELIMIT fe_http\n    stale\n    # END HPM-RATELIMIT fe_http\n", "")), "haproxy.cfg: HPM-RATELIMIT blokları eksik: fe_http, frontend");
        assert_eq!(err(&CFG.replace("# END HPM-RATELIMIT-TABLE\n", "")), "haproxy.cfg: TABLE bloğunun END satırı yok");
        assert_eq!(err(&CFG.replace("RATELIMIT fe_http", "RATELIMIT fe_x")), "haproxy.cfg: bilinmeyen HPM-RATELIMIT bloğu: fe_x");
        assert_eq!(err(&format!("{CFG}# BEGIN HPM-RATELIMIT-TABLE\n# END HPM-RATELIMIT-TABLE\n")), "haproxy.cfg: TABLE bloğu birden fazla");
        assert_eq!(err("global\n"), "haproxy.cfg: HPM-RATELIMIT blokları eksik: TABLE, frontend");
    }

    #[test]
    fn stored_and_requested_values() {
        assert_eq!(Limit::from(None), Limit { enabled: false, req_per_min: 300, block_minutes: 10, exempt_verified_bots: true });
        let l = Limit::from(Some(&json!({"enabled": 1, "req_per_min": "50", "exempt_verified_bots": false, "other": 1})));
        assert_eq!(l, Limit { enabled: true, req_per_min: 50, block_minutes: 10, exempt_verified_bots: false });
        assert_eq!(l.changed_by(&json!({"enabled": "evet", "block_minutes": 3})).unwrap(), Limit { block_minutes: 3, ..l.clone() });
        assert_eq!(l.changed_by(&json!({"enabled": "no"})).unwrap().enabled, false);
        assert_eq!(l.changed_by(&json!({"req_per_min": 0})), Err("req_per_min 1–1000000 aralığında olmalı".into()));
        assert_eq!(l.changed_by(&json!({"block_minutes": "x"})), Err("block_minutes tamsayı olmalı".into()));
        assert_eq!(l.json().to_string(), r#"{"enabled":true,"req_per_min":50,"block_minutes":10,"exempt_verified_bots":false}"#);
    }
}
