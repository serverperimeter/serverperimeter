//! The decision order: the allow and block layers HAProxy walks through for every request, in the order the
//! administrator chose, with what each layer acted on in the last hour.
//!
//! An allow layer switches off the block layers after it; a block layer before it wins. "Deny all" and "permit all"
//! are always on top; the allow list cannot be switched off; verification and the rate limit stay below the rest.
//! Changing the order rewrites HAProxy's configuration.

use crate::collector::Event;
use crate::db::Db;
use crate::netset::NetSet;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

struct Layer {
    id: &'static str,
    label: &'static str,
    allow: bool,
    pinned: bool,
    toggle: bool,
    /// what HAProxy logs when this layer blocks
    act: &'static str,
    desc: &'static str,
}

const fn layer(id: &'static str, label: &'static str, allow: bool, act: &'static str, desc: &'static str) -> Layer {
    Layer { id, label, allow, pinned: false, toggle: true, act, desc }
}

/// In the default order. Labels and descriptions are in the source language of the interface.
const LAYERS: [Layer; 20] = [
    Layer { pinned: true, toggle: false, ..layer("lock", "All deny (kilit)", false, "lock", "Üst bar All deny açıksa izinli IP'ler dışındaki herkes. Her şeyin üstünde.") },
    Layer { pinned: true, toggle: false, ..layer("permit", "All permit", true, "", "Üst bar All permit açıksa herkese izin.") },
    Layer { toggle: false, ..layer("wl", "Whitelist", true, "", "Elle eklenen whitelist, doğrulanmış bot otomatik whitelist'i ve korumalı ağlar (Cloudflare, sunucu).") },
    layer("google_ok", "Google (doğrulanmış)", true, "", "Google'ın resmî IP listelerindeki (Googlebot, AdsBot, Google-adstxt…) ve rDNS ile doğrulanmış IP'ler."),
    layer("google_fake", "Sahte Google", false, "gfake", "UA Google tarayıcısı gibi görünüyor ama IP Google'ın listelerinde yok."),
    layer("bot_allow", "İzinli botlar", true, "", "Botlar sekmesinde 'İzin ver' denen botların doğrulanmış IP'leri."),
    layer("bot_site_allow", "Bot site izni", true, "", "Botlar sekmesinde site bazında 'İzin ver' denen botların doğrulanmış IP'leri (yalnız o sitede)."),
    layer("rdns_allow", "rDNS izin", true, "", "rDNS sekmesinde 'İzin ver' denen alan/kalıpların ileri doğrulanmış IP'leri."),
    layer("rdns", "rDNS engel", false, "rdns", "rDNS sekmesinde 'Engelle' denen alan/kalıplar."),
    layer("ban", "IP / ağ banı", false, "ban", "Kurallar, Hızlı ban, grafik/kampanya aksiyonları."),
    layer("abuse", "AbuseIPDB", false, "abuse", "AbuseIPDB kara listesi (24 saat)."),
    layer("feed", "Tehdit akışları", false, "feed", "Spamhaus, FireHOL level1/2, ET, Tor (engelle modundakiler)."),
    layer("trap", "Honeypot", false, "trap", "Tuzak yollar (/.env, /wp-login.php WordPress olmayan sitelerde…)."),
    layer("bot", "Bot engeli", false, "bot", "Botlar sekmesinde 'Engelle' denen botlar (UA'ya göre)."),
    layer("bot_rules", "Bot site / yol / sahte engeli", false, "bot", "Botlar sekmesi: site bazında engel, yol kuralları / robots.txt zorlaması, sahte bot politikası 'Engelle'."),
    layer("ua", "User-Agent kuralı", false, "ua", "User-Agent sekmesindeki engel kuralları (genel, site bazlı, yol bazlı) ve yavaşlatma (tarpit)."),
    layer("fp", "Parmak izi banı", false, "fp", "Header parmak izine göre ban."),
    layer("asn", "ASN banı", false, "asn", "Ağ sağlayıcısına (ASN) göre ban."),
    layer("cc", "Ülke banı", false, "cc", "Ülke banı (genel + site bazlı)."),
    layer("url", "URL kalıbı banı", false, "url", "host+url regex kuralları."),
];

// ---------------- the block in haproxy.cfg ----------------

const REAL: &str = "{ var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found }";
const REAL_ANY_ACT: &str = "{ var(txn.real) -m found } !{ var(txn.wl) -m found }";
pub const MARK: &str = "# BEGIN HPM-DECISION";
/// The acts the single "deny with 403" line answers to.
const DENY_ACTS: &str = "ban abuse feed trap bot ua fp asn cc url rl lock rdns gfake";
/// A key line that used to stand outside the block; the block writes it now.
const LEGACY: &str = "http-request set-header X-Hpm-U %[var(txn.host)]%[url]";

fn deny(act: &str, cond: &str) -> String {
    format!("http-request set-var(txn.act) str({act}) if {REAL} {cond}")
}

fn allow(cond: &str) -> String {
    format!("http-request set-var(txn.wl) int(1) if {cond}")
}

/// The HAProxy lines of a layer. `m`: the map directory with a trailing slash.
fn lines(id: &str, m: &str) -> Vec<String> {
    let ip = |map: &str| format!("{{ var(txn.cip),map_ip({m}{map}.map) -m found }}");
    match id {
        "lock" => vec![format!("http-request set-var(txn.act) str(lock) if {{ var(txn.mode) -m str deny }} !{{ var(txn.cip),map_ip({m}mode_allow.map) -m found }}")],
        "permit" => vec![allow("{ var(txn.mode) -m str permit }")],
        "wl" => vec![allow(&ip("wl"))],
        "google_ok" => vec![allow(&ip("google_ok"))],
        "google_fake" => vec![deny("gfake", &format!("{{ var(txn.ua),map_reg({m}google_ua.map) -m found }} !{{ var(txn.cip),map_ip({m}google_ok.map) -m found }}"))],
        "bot_allow" => vec![allow(&ip("bot_allow"))],
        "bot_site_allow" => vec![allow(&format!("{{ req.fhdr(X-Hpm-BVH),map({m}bot_host.map) -m str allow }}"))],
        "rdns_allow" => vec![allow(&ip("rdns_allow"))],
        "rdns" => vec![deny("rdns", &ip("rdns_deny"))],
        "ban" => vec![deny("ban", &ip("ban"))],
        "abuse" => vec![deny("abuse", &ip("abuse"))],
        "feed" => vec![deny("feed", &ip("feed"))],
        "trap" => vec![deny("trap", &format!("{{ req.fhdr(X-Hpm-U2),map_reg({m}trap.map) -m found }}"))],
        "bot" => vec![deny("bot", &format!("{{ var(txn.ua),map_reg({m}ua_deny.map) -m found }}"))],
        "bot_rules" => vec![
            deny("bot", &format!("{{ req.fhdr(X-Hpm-BH),map({m}bot_host.map) -m str deny }}")),
            deny("bot", &format!("{{ req.fhdr(X-Hpm-BP),map_reg({m}bot_path.map) -m found }}")),
            deny("bot", &format!("{{ var(txn.bot) -m found }} {{ var(txn.cip),map_ip({m}bot_fake.map) -m str deny }}")),
        ],
        "ua" => vec![
            deny("ua", &format!("{{ var(txn.ua),map_reg({m}ua_rule_deny.map) -m found }}")),
            deny("ua", &format!("{{ req.fhdr(X-Hpm-HUA),map_reg({m}ua_host_deny.map) -m found }}")),
            deny("ua", &format!("{{ req.fhdr(X-Hpm-UUA),map_reg({m}ua_path_deny.map) -m found }}")),
            deny("uatp", &format!("{{ req.fhdr(X-Hpm-UUA),map_reg({m}ua_tp.map) -m found }}")),
        ],
        "fp" => vec![deny("fp", &format!("{{ var(txn.fp),map({m}fp_ban.map) -m found }}"))],
        "asn" => vec![deny("asn", &format!("{{ var(txn.asn),map({m}asn_ban.map) -m found }}"))],
        "cc" => vec![deny("cc", &format!("{{ var(txn.cc),map({m}cc_ban.map) -m found }}")), deny("cc", &format!("{{ req.fhdr(X-Hpm-Hcc),map({m}cc_host_ban.map) -m found }}"))],
        "url" => vec![deny("url", &format!("{{ req.fhdr(X-Hpm-U),map_reg({m}url_deny.map) -m found }}"))],
        _ => Vec::new(),
    }
}

/// The block: the keys every layer needs, then the layers in order (one that is off leaves a comment), then cleanup.
/// `url` is the whole address on HTTP/2 and in `GET http://host/path`, so the host+url key is built from `txn.pq`.
fn block(order: &[&str], off: &[&str], m: &str) -> Vec<String> {
    let ind = "    ";
    let mut out: Vec<String> = [
        "http-request set-var(txn.pq) url,regsub(^https?://[^/?]*/?,/,i)".to_string(),
        "http-request set-header X-Hpm-U %[var(txn.host)]%[var(txn.pq)]".into(),
        "http-request set-header X-Hpm-U2 %[var(txn.host)]%[var(txn.pq)]".into(),
        "http-request set-header X-Hpm-HUA %[var(txn.host)]|%[var(txn.ua)]".into(),
        "http-request set-header X-Hpm-UUA %[var(txn.host)]%[var(txn.pq)]|%[var(txn.ua)]".into(),
        format!("http-request set-var(txn.bot) var(txn.ua),map_reg({m}bot_ua.map)"),
        format!("http-request set-var(txn.bv) var(txn.cip),map_ip({m}bot_ver.map)"),
        "http-request set-header X-Hpm-BH %[var(txn.bot)]|%[var(txn.host)]".into(),
        "http-request set-header X-Hpm-BVH %[var(txn.bv)]|%[var(txn.host)]".into(),
        "http-request set-header X-Hpm-BP %[var(txn.bot)]|%[var(txn.host)]%[var(txn.pq)]".into(),
        format!("http-request set-var(txn.mode) str(mode),map({m}mode.map,normal)"),
    ]
    .iter()
    .map(|l| format!("{ind}{l}"))
    .collect();
    for id in order {
        let Some(l) = by_id(id) else { continue };
        if off.contains(id) {
            out.push(format!("{ind}# [kapalı] {}", l.label));
        } else {
            out.push(format!("{ind}# {}", l.label));
            out.extend(lines(id, m).into_iter().map(|x| format!("{ind}{x}")));
        }
    }
    out.push(format!("{ind}http-request del-header X-Hpm-U2"));
    out
}

fn indent(line: &str) -> &str {
    &line[..line.len() - line.trim_start().len()]
}

/// Lines that must stand outside the block in every frontend are added where they are missing: the daily quota per
/// user agent, verification by path and user agent, and the answers that go with them.
fn with_extras(text: &str, m: &str) -> String {
    let kept: Vec<&str> = text.split('\n').filter(|l| l.trim() != LEGACY).collect();
    let have: std::collections::HashSet<&str> = kept.iter().map(|l| l.trim()).collect();
    let after: [(&str, Vec<String>); 3] = [
        (
            "track-sc1 req.fhdr(X-Hpm-BRL) table st_bot",
            vec![
                format!("http-request set-var(txn.uaq) var(txn.bot),map_str_int({m}ua_quota.map) if {{ var(txn.bot) -m found }}"),
                format!("http-request track-sc2 req.fhdr(X-Hpm-BRL) table st_uaq if {{ var(txn.uaq) -m found }} {REAL_ANY_ACT}"),
                format!("http-request set-var(txn.act) str(rl) if {{ var(txn.uaq) -m found }} {REAL} {{ sc2_http_req_cnt(st_uaq),sub(txn.uaq) -m int gt 0 }}"),
            ],
        ),
        ("ua_host_chal.map) -m found }", vec![format!("http-request set-var(txn.chal) int(1) if {REAL} {{ req.fhdr(X-Hpm-UUA),map_reg({m}ua_path_chal.map) -m found }}")]),
        ("http-request del-header X-Hpm-HUA", vec!["http-request del-header X-Hpm-UUA".to_string()]),
    ];
    let before_deny = ["http-request deny deny_status 429 if { var(txn.act) -m str rl } { var(txn.uaq) -m found }", "http-request tarpit deny_status 403 if { var(txn.act) -m str uatp }"];
    let mut out: Vec<String> = Vec::with_capacity(kept.len() + 16);
    for line in &kept {
        let s = line.trim();
        if s.starts_with("http-request deny deny_status 403 if { var(txn.act) -m str ") {
            out.extend(before_deny.iter().filter(|x| !have.contains(**x)).map(|x| format!("{}{x}", indent(line))));
        }
        out.push(line.to_string());
        for (anchor, add) in &after {
            if s.contains(anchor) && s.starts_with("http-request") {
                out.extend(add.iter().filter(|x| !have.contains(x.as_str())).map(|x| format!("{}{x}", indent(line))));
            }
        }
    }
    let mut text = out.join("\n");
    if !have.contains("backend st_uaq") {
        text = format!("{}\n\nbackend st_uaq\n    stick-table type string len 128 size 20k expire 24h store http_req_cnt\n", text.trim_end_matches('\n'));
    }
    text
}

/// A file from before the block had markers: the decision lines strewn over a frontend go, and an empty block is put
/// in front of its rate-limit block. The rest stays; a file that is not the panel's gets no block.
fn with_markers(text: &str, m: &str) -> String {
    static FRONTEND: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"^frontend\s+(\S+)").expect("pattern"));
    static LIMIT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"^\s*# BEGIN HPM-RATELIMIT\s+(\S+)").expect("pattern"));
    const HEADINGS: [&str; 7] = ["--- karar ---", "GENEL MOD", "bot politikası", "rDNS politikası", "AbuseIPDB kara listesi", "tehdit akışları", "User-Agent kuralları"];
    let every: Vec<&str> = LAYERS.iter().map(|l| l.id).collect();
    let mut managed: std::collections::HashSet<String> = block(&every, &[], m).iter().map(|l| l.trim().to_string()).filter(|l| !l.starts_with('#')).collect();
    managed.insert(format!("http-request set-var(txn.act) str(ban) if {REAL_ANY_ACT} {{ var(txn.cip),map_ip({m}ban.map) -m found }}"));
    let (mut out, mut frontend): (Vec<String>, Option<&str>) = (Vec::new(), None);
    for line in text.split('\n') {
        let s = line.trim();
        if let Some(c) = FRONTEND.captures(line) {
            frontend = c.get(1).map(|g| g.as_str());
        }
        if let Some(fe) = frontend {
            if managed.contains(s) || (s.starts_with("# ") && HEADINGS.iter().any(|h| s.contains(h))) {
                continue;
            }
            if LIMIT.captures(line).is_some_and(|c| &c[1] == fe) {
                out.push(format!("    {MARK} {fe} (ServerPerimeter → Karar sırası yeniden yazar; elle düzenlemeyin)"));
                out.push(format!("    # END HPM-DECISION {fe}"));
            }
        }
        out.push(line.to_string());
    }
    out.join("\n")
}

/// haproxy.cfg with the decision block of every frontend written anew. A file that has neither the block's markers
/// nor a place for them is not one this program manages and comes back as it is.
pub fn render_cfg(text: &str, order: &[&str], off: &[&str], map_dir: &str) -> String {
    static DENY_LINE: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"(http-request deny deny_status 403 if \{ var\(txn\.act\) -m str )([^}]*)\}").expect("pattern"));
    static BEGIN: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"^\s*# BEGIN HPM-DECISION (\S+)").expect("pattern"));
    static END: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"^\s*# END HPM-DECISION (\S+)").expect("pattern"));
    let m = format!("{}/", map_dir.trim_end_matches('/'));
    let marked = if text.contains(MARK) { std::borrow::Cow::Borrowed(text) } else { with_markers(text, &m).into() };
    if !marked.contains(MARK) {
        return text.to_string();
    }
    let text = with_extras(&marked, &m);
    let text = DENY_LINE.replace_all(&text, |c: &regex::Captures| format!("{}{DENY_ACTS} }}", &c[1]));
    let body = block(order, off, &m);
    let (mut out, mut skip) = (Vec::new(), false);
    for line in text.split('\n') {
        if BEGIN.is_match(line) {
            out.push(line.to_string());
            out.extend(body.iter().cloned());
            skip = true;
        } else if END.is_match(line) {
            skip = false;
            out.push(line.to_string());
        } else if !skip {
            out.push(line.to_string());
        }
    }
    out.join("\n")
}

/// What a save asks for → the setting to store, or the reason it is refused: every layer must be in the order.
pub fn wanted(j: &Value) -> Result<Value, String> {
    let known = |k: &str| -> Vec<&'static Layer> { j[k].as_array().map(|a| a.iter().filter_map(|x| by_id(x.as_str()?)).collect()).unwrap_or_default() };
    let mut order: Vec<&str> = Vec::new();
    for l in known("order") {
        if !order.contains(&l.id) {
            order.push(l.id);
        }
    }
    if order.len() != LAYERS.len() {
        return Err("sıra bütün katmanları içermeli".into());
    }
    let off: Vec<&str> = known("off").iter().filter(|l| l.toggle).map(|l| l.id).collect();
    Ok(json!({"order": order, "off": off}))
}

pub fn default_setting() -> Value {
    json!({"order": LAYERS.iter().map(|l| l.id).collect::<Vec<_>>(), "off": []})
}

fn by_id(id: &str) -> Option<&'static Layer> {
    LAYERS.iter().find(|l| l.id == id)
}

/// The stored order made whole: unknown names dropped, a layer the stored order does not know put after its
/// neighbour of the default order, the pinned ones first. And the layers switched off.
pub fn state(db: &Db) -> (Vec<&'static str>, Vec<&'static str>) {
    let v = db.setting("decision_order").filter(Value::is_object).unwrap_or_else(|| json!({}));
    let names = |k: &str| -> Vec<&'static Layer> { v[k].as_array().map(|a| a.iter().filter_map(|x| by_id(x.as_str()?)).collect()).unwrap_or_default() };
    let mut order: Vec<&'static str> = names("order").iter().map(|l| l.id).collect();
    for (i, l) in LAYERS.iter().enumerate() {
        if !order.contains(&l.id) {
            let at = LAYERS[..i].iter().rev().find_map(|p| order.iter().position(|x| *x == p.id)).map_or(0, |p| p + 1);
            order.insert(at, l.id);
        }
    }
    let mut out: Vec<&'static str> = LAYERS.iter().filter(|l| l.pinned).map(|l| l.id).collect();
    out.extend(order.into_iter().filter(|id| !by_id(id).is_some_and(|l| l.pinned)));
    let mut off: Vec<&'static str> = names("off").iter().filter(|l| l.toggle).map(|l| l.id).collect();
    off.sort_unstable();
    off.dedup();
    (out, off)
}

// ---------------- addresses that are allowed and blocked at once ----------------

/// An address of the last hour that an allow layer and a block list both hold.
struct Conflict {
    ip: crate::collector::Sym,
    n: u64,
    allow: Vec<&'static str>,
    deny: Vec<&'static str>,
}

impl Conflict {
    /// Does it get through: the first of its layers that is on decides, and with no block layer on nothing stops it.
    fn passes(&self, order: &[&str], off: &[&str]) -> bool {
        let first = |ids: &[&'static str]| order.iter().position(|x| ids.contains(x) && !off.contains(x));
        match (first(&self.allow), first(&self.deny)) {
            (_, None) => true,
            (None, _) => false,
            (Some(a), Some(d)) => a < d,
        }
    }
}

fn find_conflicts(app: &crate::App, most: usize) -> Vec<Conflict> {
    let rules = crate::rules::load(&app.db).unwrap_or_default();
    let of = |allow: bool| NetSet::new(rules.iter().filter(|r| matches!(r.kind.as_str(), "ip" | "net") && (r.action == "allow") == allow).map(|r| r.value.as_str()));
    let dir = std::path::Path::new(app.cfg.get("map_dir"));
    let map = |name: &str| {
        let text = std::fs::read_to_string(dir.join(format!("{name}.map"))).unwrap_or_default();
        NetSet::new(text.lines().filter_map(|l| l.split_whitespace().next()))
    };
    let (listed, blocked, bots, rdns, feed) = (of(true), of(false), map("bot_allow"), map("rdns_allow"), map("feed"));
    let mut ips: indexmap::IndexMap<crate::collector::Sym, u64> = Default::default();
    app.log.window(60).iter().for_each(|e| crate::util::bump(&mut ips, e.ip.clone()));
    let named = |l: [(&'static str, bool); 3]| l.into_iter().filter(|x| x.1).map(|x| x.0).collect::<Vec<_>>();
    let found = crate::util::most_common(&ips).into_iter().filter_map(|(ip, n)| {
        let a = ip.parse::<IpAddr>().ok()?;
        let allow = named([("wl", listed.contains(a)), ("bot_allow", bots.contains(a)), ("rdns_allow", rdns.contains(a))]);
        if allow.is_empty() {
            return None;
        }
        let deny = named([("abuse", app.pro.abuse_listed(&ip)), ("ban", blocked.contains(a)), ("feed", feed.contains(a))]);
        (!deny.is_empty()).then_some(Conflict { ip, n, allow, deny })
    });
    found.take(most).collect()
}

/// `GET /api/order/conflicts`: those addresses, the busiest first, and which side wins.
pub fn conflicts(app: &crate::App) -> Value {
    let (order, off) = state(&app.db);
    let row = |c: &Conflict| {
        let (winner, code) = if c.passes(&order, &off) { ("izin", "allow") } else { ("engel", "block") };
        json!({"ip": &*c.ip, "n": c.n, "allow": c.allow, "deny": c.deny, "winner": winner, "winner_code": code})
    };
    json!({"items": find_conflicts(app, 300).iter().map(row).collect::<Vec<_>>()})
}

/// What another order (`wanted`) would change for the requests of the last hour. Nothing is stored.
pub fn simulate(app: &crate::App, new: &Value) -> Value {
    let ids = |k: &str| -> Vec<&str> { new[k].as_array().into_iter().flatten().filter_map(Value::as_str).collect() };
    let ((order, off), (new_order, new_off)) = (state(&app.db), (ids("order"), ids("off")));
    let (mut ips, mut blocked, mut allowed) = (0, 0, 0);
    for c in find_conflicts(app, 5000) {
        match (c.passes(&order, &off), c.passes(&new_order, &new_off)) {
            (true, false) => (ips, blocked) = (ips + 1, blocked + c.n),
            (false, true) => (ips, allowed) = (ips + 1, allowed + c.n),
            _ => {}
        }
    }
    json!({"ok": true, "changed_ips": ips, "changed_requests": blocked + allowed, "newly_blocked_requests": blocked, "newly_allowed_requests": allowed,
           "note": "Yalnız izin ve engel listesinde birlikte bulunan IP'ler hesaplanır (AbuseIPDB, IP banı, tehdit akışı × whitelist, izinli bot, rDNS izin)."})
}

/// The way of one request through the layers, asked of the maps HAProxy has loaded. The `…_code` keys name the texts for
/// the interface.
pub fn trace(app: &crate::App, ip: &str, ua: &str, host: &str, path: &str, query: &str, fp: &str) -> Value {
    let m = app.cfg.get("map_dir").trim_end_matches('/');
    let get = |map: &str, key: &str| crate::botcheck::map_value(app, &format!("{m}/{map}.map"), key);
    let of = |map: &str, none: &str| crate::botcheck::runtime_value(app, map, ip).unwrap_or_else(|| none.into());
    let (cc, asn, mode) = (of("geoip_map", "--"), of("asn_map", "-"), crate::mode::current(&app.db));
    let url = if query.is_empty() { format!("{host}{path}") } else { format!("{host}{path}?{query}") };
    let (order, off) = state(&app.db);
    let (mut steps, mut allowed, mut act) = (Vec::new(), false, None::<&str>);
    for l in order.iter().filter_map(|id| by_id(id)) {
        let kind = if l.allow { "allow" } else { "deny" };
        if off.contains(&l.id) {
            steps.push(json!({"id": l.id, "label": l.label, "kind": kind, "result": "kapalı", "result_code": "off"}));
            continue;
        }
        let first = |keys: &[(&str, &str)]| keys.iter().filter(|(_, k)| !k.is_empty() && *k != "|" && !k.ends_with(':')).find_map(|(map, k)| get(map, k));
        let mut code = None;
        let (hit, value) = match l.id {
            "lock" => (mode == "deny" && get("mode_allow", ip).is_none(), None),
            "permit" => (mode == "permit", None),
            "google_fake" => {
                let hit = !ua.is_empty() && get("google_ua", ua).is_some() && get("google_ok", ip).is_none();
                code = hit.then_some("ua_google");
                (hit, hit.then(|| "UA Google, IP listede değil".to_string()))
            }
            id => {
                let v = match id {
                    "wl" | "google_ok" | "bot_allow" | "rdns_allow" | "ban" | "abuse" | "feed" => first(&[(id, ip)]),
                    "rdns" => first(&[("rdns_deny", ip)]),
                    "trap" => first(&[("trap", &url)]),
                    "bot" => first(&[("ua_deny", ua)]),
                    "ua" => first(&[("ua_rule_deny", ua), ("ua_host_deny", &format!("{host}|{ua}"))]),
                    "fp" => first(&[("fp_ban", fp)]),
                    "asn" => first(&[("asn_ban", &asn)]),
                    "cc" => first(&[("cc_ban", &cc), ("cc_host_ban", &format!("{host}:{cc}"))]),
                    "url" => first(&[("url_deny", &url)]),
                    _ => None,
                };
                (v.is_some(), v)
            }
        };
        let (result, result_code) = match (hit, l.allow) {
            (false, _) => ("hayır", "no"),
            (true, true) if act.is_some() => ("izin (ama daha önce engellendi)", "allow_late"),
            (true, true) => {
                allowed = true;
                ("izin", "allow")
            }
            (true, false) if l.id == "lock" => {
                act = act.or(Some("lock"));
                ("ENGEL (kilit)", "deny_lock")
            }
            (true, false) if allowed => ("eşleşti ama whitelist/izin önce geldi", "match_allowed"),
            (true, false) if act.is_some() => ("eşleşti (zaten engellendi)", "match_denied"),
            (true, false) => {
                act = Some(l.act);
                ("ENGEL", "deny")
            }
        };
        steps.push(json!({"id": l.id, "label": l.label, "kind": kind, "result": result, "result_code": result_code, "value": value, "value_code": code}));
    }
    let (end, end_code) = match act {
        Some(a) => (format!("403 ({a})"), "deny"),
        None if allowed => ("izin (whitelist sınıfı)".into(), "allow"),
        None => ("geçti (challenge/hız sınırı ayrıca değerlendirilir)".into(), "pass"),
    };
    json!({"ip": ip, "cc": cc, "asn": asn, "mode": mode, "steps": steps, "final": end, "final_code": end_code})
}

/// The address sets behind the allow layers that are counted.
pub struct Allowed {
    /// allow rules and the protected networks
    pub listed: NetSet,
    pub protected: NetSet,
    pub bots: NetSet,
    pub rdns: NetSet,
}

/// What the screen shows: the layers in order, the fixed ones below, and the requests of the last hour each one
/// let through or stopped.
pub fn public(db: &Db, events: &[Arc<Event>], allowed: &Allowed, mode: &str) -> Value {
    let mut acts: HashMap<&str, u64> = HashMap::new();
    let mut ips: HashMap<&str, u64> = HashMap::new();
    for e in events {
        *acts.entry(&e.act).or_insert(0) += 1;
        *ips.entry(&e.ip).or_insert(0) += 1;
    }
    let (mut wl, mut bots, mut rdns) = (0u64, 0u64, 0u64);
    for (ip, n) in &ips {
        let Ok(a) = ip.parse::<IpAddr>() else { continue };
        if allowed.listed.contains(a) || allowed.protected.contains(a) {
            wl += n;
        }
        if allowed.bots.contains(a) {
            bots += n;
        }
        if allowed.rdns.contains(a) {
            rdns += n;
        }
    }
    let act = |a: &str| acts.get(a).copied().unwrap_or(0);
    let hits = |l: &Layer| match l.id {
        "permit" if mode == "permit" => events.len() as u64,
        "wl" => wl,
        "bot_allow" => bots,
        "rdns_allow" => rdns,
        _ if l.allow => 0,
        _ => act(l.act),
    };
    let (order, off) = state(db);
    let layers: Vec<Value> = order
        .iter()
        .filter_map(|id| by_id(id))
        .map(|l| json!({"id": l.id, "label": l.label, "kind": if l.allow { "allow" } else { "deny" }, "desc": l.desc, "pinned": l.pinned, "toggle": l.toggle, "on": !off.contains(&l.id), "hits": hits(l)}))
        .collect();
    let fixed = json!([
        {"id": "rl", "label": "Hız sınırı", "kind": "deny", "desc": "Gerçek IP başına istek/dk sınırı (Kurallar).", "pinned": true, "toggle": false, "on": true, "hits": act("rl")},
        {"id": "chal", "label": "Challenge (IP / ASN / ülke / URL / UA)", "kind": "chal", "desc": "Engel değil, doğrulama sayfası. Her zaman engellerin altında.", "pinned": true, "toggle": false, "on": true, "hits": act("chal") + act("chal-ok")},
    ]);
    json!({"layers": layers, "fixed_after": fixed, "total": events.len(), "mode": mode})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db(tag: &str, stored: Option<&str>) -> (Db, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("gw-order-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(dir.join("t.db").to_str().unwrap()).unwrap();
        db.conn().execute_batch("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)").unwrap();
        if let Some(s) = stored {
            db.conn().execute("INSERT INTO settings VALUES ('decision_order', ?1)", [s]).unwrap();
        }
        (db, dir)
    }

    #[test]
    fn stored_order_is_made_whole() {
        let (d, dir) = db("state", None);
        let (order, off) = state(&d);
        assert_eq!(order.len(), 20);
        assert_eq!((&order[..3], off.is_empty()), (&["lock", "permit", "wl"][..], true));
        let _ = std::fs::remove_dir_all(dir);

        // an order saved before "google_fake" and "trap" existed, with the pinned ones moved and a stranger in it
        let stored = r#"{"order": ["ban", "wl", "permit", "gone", "google_ok", "bot_allow", "bot_site_allow", "rdns_allow", "rdns", "abuse", "feed", "bot", "bot_rules", "ua", "fp", "asn", "cc", "url", "lock"],
                         "off": ["wl", "feed", "lock", "nope", "abuse", "feed"]}"#;
        let (d, dir) = db("state2", Some(stored));
        let (order, off) = state(&d);
        assert_eq!(&order[..6], ["lock", "permit", "ban", "wl", "google_ok", "google_fake"], "pinned first; a new layer follows its neighbour");
        assert_eq!(order[order.iter().position(|x| *x == "feed").unwrap() + 1], "trap");
        assert_eq!((order.len(), off), (20, vec!["abuse", "feed"]), "what cannot be switched off stays on");
        let _ = std::fs::remove_dir_all(dir);
    }

    const CFG: &str = "global\n    daemon\n\nfrontend fe_http\n    bind :80\n    http-request set-header X-Hpm-U %[var(txn.host)]%[url]\n    # BEGIN HPM-DECISION fe_http (rewritten)\n    old line\n    # END HPM-DECISION fe_http\n    http-request track-sc1 req.fhdr(X-Hpm-BRL) table st_bot if x\n\tht\n    http-request del-header X-Hpm-HUA\n    http-request deny deny_status 403 if { var(txn.act) -m str ban abuse }\n";

    #[test]
    fn the_block_in_the_configuration() {
        let (order, off): (Vec<&str>, Vec<&str>) = (LAYERS.iter().map(|l| l.id).collect(), vec!["fp"]);
        let out = render_cfg(CFG, &order, &off, "/etc/haproxy/hpm/");
        assert!(!out.contains("old line") && !out.contains("%[url]"), "the block is replaced; the old key line goes");
        assert!(out.contains("    # [kapalı] Parmak izi banı\n    # ASN banı\n    http-request set-var(txn.act) str(asn) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { var(txn.asn),map(/etc/haproxy/hpm/asn_ban.map) -m found }\n"));
        assert!(out.contains("    # BEGIN HPM-DECISION fe_http (rewritten)\n    http-request set-var(txn.pq) url,regsub(^https?://[^/?]*/?,/,i)\n"));
        assert!(out.contains("    http-request del-header X-Hpm-U2\n    # END HPM-DECISION fe_http\n"));
        assert!(out.contains("table st_bot if x\n    http-request set-var(txn.uaq) var(txn.bot),map_str_int(/etc/haproxy/hpm/ua_quota.map) if { var(txn.bot) -m found }\n"));
        assert!(out.contains("    http-request del-header X-Hpm-HUA\n    http-request del-header X-Hpm-UUA\n    http-request deny deny_status 429 if { var(txn.act) -m str rl } { var(txn.uaq) -m found }\n    http-request tarpit deny_status 403 if { var(txn.act) -m str uatp }\n    http-request deny deny_status 403 if { var(txn.act) -m str ban abuse feed trap bot ua fp asn cc url rl lock rdns gfake }\n\nbackend st_uaq\n    stick-table"));
        assert_eq!(render_cfg(&out, &order, &off, "/etc/haproxy/hpm"), out, "a second pass changes nothing");
        assert_eq!(render_cfg("frontend x\n    bind :80\n", &order, &off, "/m"), "frontend x\n    bind :80\n", "a file this program does not manage");
        let moved: Vec<&str> = order.iter().copied().filter(|x| *x != "cc").collect();
        let again = render_cfg(&out, &[&["cc"][..], &moved[..]].concat(), &[], "/etc/haproxy/hpm");
        assert!(again.find("cc_ban.map").unwrap() < again.find("mode_allow.map").unwrap() && again.contains("# Parmak izi banı\n"));
    }

    #[test]
    fn a_file_from_before_the_markers() {
        let (order, off): (Vec<&str>, Vec<&str>) = (LAYERS.iter().map(|l| l.id).collect(), Vec::new());
        let old_ban = "    http-request set-var(txn.act) str(ban) if { var(txn.real) -m found } !{ var(txn.wl) -m found } { var(txn.cip),map_ip(/m/ban.map) -m found }\n";
        let text = format!("frontend web\n    bind :80\n    # --- karar ---\n{old_ban}    http-request del-header X-Hpm-U2\n    # BEGIN HPM-RATELIMIT web\n    # END HPM-RATELIMIT web\n");
        let out = render_cfg(&text, &order, &off, "/m");
        assert!(!out.contains("--- karar ---") && !out.contains(old_ban) && out.matches("del-header X-Hpm-U2").count() == 1);
        assert!(out.contains("    bind :80\n    # BEGIN HPM-DECISION web (ServerPerimeter → Karar sırası yeniden yazar; elle düzenlemeyin)\n    http-request set-var(txn.pq)"));
        assert!(out.contains("    # END HPM-DECISION web\n    # BEGIN HPM-RATELIMIT web\n"));
        assert_eq!(render_cfg(&out, &order, &off, "/m"), out, "a second pass changes nothing");
    }

    #[test]
    fn who_wins_when_both_hold_an_address() {
        let c = Conflict { ip: "192.0.2.1".into(), n: 1, allow: vec!["wl", "rdns_allow"], deny: vec!["ban"] };
        let order = ["ban", "wl", "rdns_allow"];
        assert_eq!((c.passes(&order, &[]), c.passes(&order, &["ban"]), c.passes(&["rdns_allow", "ban", "wl"], &[]), c.passes(&["rdns_allow", "ban", "wl"], &["rdns_allow"])), (false, true, true, false));
    }

    #[test]
    fn what_a_save_asks_for() {
        let all: Vec<&str> = LAYERS.iter().map(|l| l.id).rev().collect();
        let v = wanted(&json!({"order": all, "off": ["fp", "wl", "lock", "nope"]})).unwrap();
        assert_eq!((v["order"][0].as_str(), v["off"].clone()), (Some("url"), json!(["fp"])), "what cannot be switched off is left out");
        assert_eq!(wanted(&json!({"order": &all[1..]})), Err("sıra bütün katmanları içermeli".into()));
        assert_eq!(wanted(&json!({})), Err("sıra bütün katmanları içermeli".into()));
        assert_eq!(default_setting()["order"].as_array().unwrap().len(), 20);
    }

    #[test]
    fn what_each_layer_acted_on() {
        let (d, dir) = db("hits", Some(r#"{"off": ["fp"]}"#));
        let ev = |ip: &str, act: &str| {
            let line = format!(r#"haproxy[1]: {ip} TR direct AS1 [25/Dec/2025:00:00:02] web 200 1 1 "GET a.example/" "x" f {act} "-""#);
            Arc::new(crate::collector::parse_line(&line, &mut Default::default()).unwrap())
        };
        let evs = vec![ev("198.51.100.1", "-"), ev("198.51.100.1", "-"), ev("10.0.0.5", "-"), ev("192.0.2.9", "ban"), ev("192.0.2.9", "chal"), ev("192.0.2.9", "chal-ok"), ev("203.0.113.4", "bot"), ev("203.0.113.5", "rl")];
        let allowed = Allowed { listed: NetSet::new(["198.51.100.0/24"]), protected: NetSet::new(["10.0.0.0/8"]), bots: NetSet::new(["203.0.113.4"]), rdns: NetSet::default() };
        let v = public(&d, &evs, &allowed, "normal");
        let hit = |id: &str| v["layers"].as_array().unwrap().iter().find(|l| l["id"] == id).unwrap()["hits"].as_u64().unwrap();
        assert_eq!((hit("wl"), hit("bot_allow"), hit("rdns_allow"), hit("ban"), hit("bot"), hit("bot_rules"), hit("permit"), hit("google_ok")), (3, 1, 0, 1, 1, 1, 0, 0));
        assert_eq!((v["fixed_after"][0]["hits"].as_u64(), v["fixed_after"][1]["hits"].as_u64(), v["total"].as_u64()), (Some(1), Some(2), Some(8)));
        let fp = v["layers"].as_array().unwrap().iter().find(|l| l["id"] == "fp").unwrap();
        assert_eq!((fp["on"].as_bool(), fp["kind"].as_str(), v["layers"][2]["toggle"].as_bool()), (Some(false), Some("deny"), Some(false)));
        assert_eq!(public(&d, &evs, &allowed, "permit")["layers"][1]["hits"], 8);
        let _ = std::fs::remove_dir_all(dir);
    }
}
