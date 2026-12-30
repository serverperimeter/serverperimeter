//! More about the addresses in the rows: banned now or not (/api/ipstate); kind of network and AbuseIPDB score come from
//! the paid modules (pro::facts). All asked in batches and kept; the table, the address card, the side
//! view and the row's detail read from here. `on_look(fn(kind, addresses))` runs when something changed.
use crate::prelude::*;
use std::collections::{HashMap, HashSet};

pub(crate) type Ips = HashSet<String>;
type Sub = Rc<dyn Fn(&str, &Ips)>;
#[derive(Default)]
struct Look {
    /// {map, val}
    ban: HashMap<String, Rc<Value>>,
    ban_at: HashMap<String, f64>,
}
thread_local! {
    static L: RefCell<Look> = RefCell::default();
    static SUBS: RefCell<Vec<Sub>> = const { RefCell::new(Vec::new()) };
    static BAN_BUSY: Cell<bool> = const { Cell::new(false) };
}
pub fn on_look(f: impl Fn(&str, &Ips) + 'static) {
    SUBS.with_borrow_mut(|s| s.push(Rc::new(f)))
}
pub(crate) fn fire(kind: &str, ips: Ips) {
    if !ips.is_empty() {
        let l = SUBS.with_borrow(|s| s.clone());
        l.iter().for_each(|f| f(kind, &ips))
    }
}

/// The query without its question mark.
pub fn q_of(e: &Value) -> &str {
    let q = e.g("query").s();
    q.strip_prefix('?').unwrap_or(q)
}
/// host/path?query
pub fn url_of(e: &Value) -> String {
    let q = q_of(e);
    format!("{}{}{}{q}", e.g("host").s(), e.g("path").s(), if q.is_empty() { "" } else { "?" })
}
pub fn req_text(e: &Value) -> String {
    format!("{} {}", e.g("method").s(), url_of(e))
}
/// "" for missing and for "-".
pub fn dash<'a>(e: &'a Value, k: &str) -> &'a str {
    match e.g(k).s() {
        "-" => "",
        s => s,
    }
}

/// Addresses not asked for within `every` ms, at most 2000.
pub(crate) fn stale(ips: &[String], at: &HashMap<String, f64>, now: f64, every: f64) -> Vec<String> {
    ips.iter().filter(|ip| !ip.is_empty() && *ip != "-" && at.get(*ip).is_none_or(|x| now - x >= every)).take(2000).cloned().collect()
}
/// Takes the answers over and says whose changed.
pub(crate) fn take(m: &mut HashMap<String, Rc<Value>>, need: &[String], mut r: Value) -> Ips {
    let mut changed = Ips::new();
    for ip in need {
        let v = r.get_mut(ip).map(Value::take).filter(|v| v.on());
        if m.get(ip).map(|x| &**x) != v.as_ref() {
            changed.insert(ip.clone());
        }
        match v {
            Some(v) => m.insert(ip.clone(), Rc::new(v)),
            None => m.remove(ip),
        };
    }
    changed
}

// ---------- banned now (not when the row came, but today's state of the address) ----------
pub fn ban(ip: &str) -> Option<Rc<Value>> {
    L.with_borrow(|l| l.ban.get(ip).cloned())
}
/// The list a ban comes from: ban | abuse | feed | …
pub fn banned_by(ip: &str, maps: &[&str]) -> bool {
    L.with_borrow(|l| l.ban.get(ip).is_some_and(|b| maps.contains(&b.g("map").s())))
}
/// A rule was added or taken away: the states are asked again in the next round.
pub fn forget_bans() {
    L.with_borrow_mut(|l| l.ban_at.clear())
}
/// Allowed bots and addresses on the allow list are never stopped by a ban: they do not count as banned.
pub fn exempt(e: &Value) -> bool {
    e.g("bp").s() == "allow" || e.g("wl") == &Value::Bool(true)
}
pub fn is_banned(e: &Value) -> bool {
    L.with_borrow(|l| l.ban.contains_key(e.g("ip").s())) && !exempt(e)
}
/// When the row itself passed (no 403), the ban came after it: "banned later".
pub fn ban_tag(e: &Value) -> String {
    let Some(b) = ban(e.g("ip").s()) else { return String::new() };
    let (map, val) = (b.g("map").s(), b.g("val").text());
    let mut src = match map {
        "ban" => t("live.ban.src_manual"),
        "abuse" => "AbuseIPDB".into(),
        "feed" => t("live.ban.src_feed"),
        m => m.into(),
    };
    if !val.is_empty() && val != map {
        src += &format!(" ({val})");
    }
    let (cls, tip, text) = if exempt(e) {
        let bot = e.g("bp").s() == "allow";
        let who = t(if bot { "live.ban.exempt_bot" } else { "live.ban.exempt_wl" });
        ("ok", tf("live.ban.exempt_tip", &[("who", &who), ("src", &src)]), if bot { "live.ban.tag_bot" } else { "live.ban.tag_wl" })
    } else if e.g("st").i() == 403 {
        ("deny", tf("live.ban.tag_tip", &[("src", &src)]), "live.ban.tag")
    } else {
        ("warn", tf("live.ban.later_tip", &[("src", &src)]), "live.ban.later")
    };
    format!("<span class=\"tag {cls} lv-bantag\" title=\"{}\">{}</span>", esc(tip), t(text))
}
pub async fn poll_bans(ips: Vec<String>) {
    if BAN_BUSY.get() {
        return;
    }
    let now = now_ms();
    let need = L.with_borrow(|l| stale(&ips, &l.ban_at, now, 20_000.0));
    if need.is_empty() {
        return;
    }
    BAN_BUSY.set(true);
    let r = post("/api/ipstate", &json!({ "ips": need })).await;
    BAN_BUSY.set(false);
    let Ok(r) = r else { return };
    let changed = L.with_borrow_mut(|l| {
        if l.ban_at.len() > 20_000 {
            l.ban_at.clear();
        }
        l.ban_at.extend(need.iter().map(|ip| (ip.clone(), now)));
        take(&mut l.ban, &need, r)
    });
    fire("ban", changed)
}

// ---------- short list of requests (row detail, address card, side view, pinned ones) ----------
pub fn act_name(a: &str) -> String {
    act_label(a).unwrap_or_else(|| a.into())
}
/// Tag of what was done with the request; "" when nothing was.
pub fn act_tag(e: &Value) -> String {
    match dash(e, "act") {
        "" => String::new(),
        a => format!("<span class=\"acttag {}\">{}</span>", ev_class(e), esc(act_name(a))),
    }
}
pub fn mini_rows<'a>(list: impl IntoIterator<Item = &'a Rc<Value>>, with_ip: bool) -> String {
    let mut o = String::new();
    for e in list {
        o += &format!("<tr class=\"{}\"><td class=\"mono lv-m-t\">{}</td>", ev_class(e), hms(e.g("ts")));
        if with_ip {
            let ip = ev(e.g("ip"));
            o += &format!("<td class=\"mono lv-m-ip\" title=\"{ip}\">{ip}</td>");
        }
        o += &format!(
            "<td class=\"num st lv-m-st\">{}</td><td class=\"clip\" title=\"{}\">{} {}{}{}</td><td class=\"lv-m-a\">{}</td></tr>",
            ev(e.g("st")),
            esc(req_text(e)),
            ev(e.g("method")),
            ev(e.g("host")),
            ev(e.g("path")),
            if q_of(e).is_empty() { "" } else { "<span class=\"mut\">?…</span>" },
            act_tag(e)
        );
    }
    o
}
