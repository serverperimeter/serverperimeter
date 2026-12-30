//! The filters of the log and the ready-made views.
use super::look::{banned_by, is_banned};
use super::query::{fmt_term, has_term, is_blocked, Query};
use super::signs::signs;
use super::{is_false, is_true};
use crate::prelude::*;
use crate::pro::facts::net_fits;

/// Hide boxes: (element and preference, short name in a shared address, text key)
pub const HIDES: [(&str, &str, &str); 6] = [
    ("l-hideban", "hb", "ban"),
    ("l-hidechal", "hc", "chal"),
    ("l-hidebots", "hv", "bots"),
    ("l-hideallowed", "ha", "allowed"),
    ("l-hideabuse", "hx", "abuse"),
    ("l-hidewl", "hw", "wl"),
];
pub const BAN: usize = 0;
pub const CHAL: usize = 1;
pub const BOTS: usize = 2;
pub const ALLOWED: usize = 3;
pub const ABUSE: usize = 4;
pub const WL: usize = 5;

/// (value, text or its key)
pub const ACTS: [(&str, &str); 6] = [("", "live.act.any"), ("deny", "live.act.deny"), ("chal", "challenge"), ("chal-ok", "live.act.chal_ok"), ("rl", "live.act.rl"), ("-", "live.act.none")];
pub const STS: [(&str, &str); 6] = [("", "common.all"), ("2", "2xx"), ("3", "3xx"), ("4", "4xx"), ("403", "403"), ("5", "5xx")];
pub const METHODS: [&str; 7] = ["GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"];
/// Kept in saved preferences; the screen shows its translation.
pub const METHOD_MISC: &str = "diğer";

#[derive(Clone, PartialEq)]
pub struct Sort {
    pub c: &'static str,
    /// 1 | -1
    pub d: i32,
    /// How many clicks led here.
    pub n: i64,
}
impl Sort {
    pub fn read(v: &Value) -> Option<Sort> {
        let c = super::state::cols().iter().find(|c| c.id == v.g("c").s())?.id;
        Some(Sort { c, d: if v.g("d").f() < 0.0 { -1 } else { 1 }, n: v.g("n").i() })
    }
    pub fn json(s: &Option<Sort>) -> Value {
        s.as_ref().map_or(Value::Null, |s| json!({ "c": s.c, "d": s.d, "n": s.n }))
    }
}

/// Hide boxes that the query overrules: what was asked for is always shown.
#[derive(Clone, Copy, Default)]
pub struct Over {
    pub ban: bool,
    pub chal: bool,
    pub bot: bool,
}
impl Over {
    pub fn of(q: &Query) -> Over {
        let mut o = Over::default();
        for t in q.terms.iter().filter(|t| !t.neg) {
            match t.field {
                Some("act") => (o.ban, o.chal) = (true, true),
                Some("bot") if t.value != "none" && t.value != "fake" => o.bot = true,
                Some("ip" | "asn" | "fp") => o = Over { ban: true, chal: true, bot: true },
                _ => {}
            }
        }
        o
    }
}

#[derive(Default)]
pub struct Filter {
    pub text: String,
    pub q: Query,
    /// Why the text in the box is no query; the last good one stays in force.
    pub err: String,
    pub over: Over,
    pub st: String,
    pub act: String,
    /// "" | only | hide
    pub ban_st: String,
    pub hosts: Vec<String>,
    pub nets: Vec<String>,
    pub methods: Vec<String>,
    pub hide: [bool; 6],
    /// Extra condition of the attack view, which the query language cannot say.
    pub attack: bool,
    /// "Clear": older events are not shown.
    pub cleared: f64,
}
impl Filter {
    /// `all`: what "Clear" removed counts too (incident summary).
    pub fn fits(&self, e: &Value, all: bool) -> bool {
        let (act, over) = (e.g("act").s(), self.over);
        if !all && self.cleared > 0.0 && e.g("ts").f() <= self.cleared {
            return false;
        }
        if self.attack && !(is_blocked(act) || act == "chal" || is_false(e.g("bv")) || !signs(e).is_empty()) {
            return false;
        }
        if self.hide[BAN] && !over.ban && self.act != "deny" && self.act != "rl" && is_blocked(act) {
            return false;
        }
        if self.hide[CHAL] && !over.chal && self.act != "chal" && act == "chal" {
            return false;
        }
        if !over.bot && ((self.hide[BOTS] && is_true(e.g("bv"))) || (self.hide[ALLOWED] && e.g("bp").s() == "allow")) {
            return false;
        }
        // what passed before the ban too
        if self.hide[ABUSE] && !over.ban && (matches!(act, "abuse" | "feed" | "trap") || (banned_by(e.g("ip").s(), &["abuse", "feed"]) && is_banned(e))) {
            return false;
        }
        if self.hide[WL] && !over.ban && is_true(e.g("wl")) {
            return false;
        }
        if !self.ban_st.is_empty() && is_banned(e) != (self.ban_st == "only") {
            return false;
        }
        let st = e.g("st").i();
        let st_ok = match self.st.as_str() {
            "" => true,
            "403" => st == 403,
            "4" => (400..500).contains(&st) && st != 403,
            s => (st / 100).to_string() == s,
        };
        let act_ok = match self.act.as_str() {
            "" => true,
            "deny" => is_deny(act),
            "-" => matches!(act, "" | "-"),
            a => act == a,
        };
        if !st_ok || !act_ok || !(self.hosts.is_empty() || self.hosts.iter().any(|h| h == e.g("host").s())) || !net_fits(&self.nets, e) {
            return false;
        }
        if !self.methods.is_empty() {
            let m = e.g("method").s();
            let m = if METHODS.contains(&m) { m } else { METHOD_MISC };
            if !self.methods.iter().any(|x| x == m) {
                return false;
            }
        }
        self.q.fits(e)
    }
    /// All filters on screen in the query language, for a watch rule.
    pub fn composed(&self) -> String {
        let mut p: Vec<String> = if self.text.is_empty() { vec![] } else { vec![self.text.clone()] };
        let mut add = |x: String| {
            if !p.iter().any(|y| has_term(y, &x)) {
                p.push(x)
            }
        };
        match self.st.as_str() {
            "" => {}
            "403" => add("st:403".into()),
            s => add(format!("st:{s}xx")),
        }
        match self.act.as_str() {
            "" => {}
            "deny" => add("act:blocked".into()),
            a => add(format!("act:{a}")),
        }
        if let [h] = self.hosts.as_slice() {
            fmt_term("host", h, false).into_iter().for_each(&mut add);
        }
        if self.hide[BAN] && !self.over.ban && self.act != "deny" && self.act != "rl" {
            add("-act:blocked".into());
        }
        if self.hide[CHAL] && !self.over.chal && self.act != "chal" {
            add("-act:chal".into());
        }
        if self.hide[BOTS] && !self.over.bot {
            add("-bot:verified".into());
        }
        p.join(" ")
    }
}

// ---------- ready-made views: columns + filter + order in one click; the reader's own settings stay under "All" ----------
pub const VIEW_IDS: [&str; 5] = ["all", "attack", "error", "bot", "perf"];
pub fn view_label(id: &str) -> String {
    t(&format!("liverow.view.{id}"))
}
pub fn view_hint(id: &str) -> String {
    t(&format!("liverow.view.{id}_tip"))
}
/// Only what reached the site.
const REACHED: &str = "-act:blocked -act:chal";

/// Everything a view sets.
#[derive(Clone, Default)]
pub struct Snap {
    pub q: String,
    pub st: String,
    pub act: String,
    pub ban_st: String,
    pub nets: Vec<String>,
    pub methods: Vec<String>,
    pub cols: Vec<&'static str>,
    pub sort: Option<Sort>,
    pub fold: bool,
    pub group: bool,
    pub hide: [bool; 6],
    pub attack: bool,
}
pub fn view(id: &str) -> Option<Snap> {
    let s = Snap::default();
    Some(match id {
        "attack" => Snap {
            cols: vec!["ts", "ip", "cc", "asn", "net", "st", "req", "ua", "act", "flags", "score"],
            hide: [false, false, true, true, false, true],
            attack: true,
            ..s
        },
        "error" => Snap { cols: vec!["ts", "ip", "st", "ms", "req", "ref", "ua", "flags"], q: format!("st>=400 {REACHED}"), ..s },
        "bot" => Snap { cols: vec!["ts", "ip", "asn", "st", "ms", "bytes", "req", "ua", "act"], q: "bot:any".into(), ..s },
        "perf" => Snap { cols: vec!["ts", "ms", "st", "bytes", "req", "via", "cc", "ip"], q: REACHED.into(), sort: Some(Sort { c: "ms", d: -1, n: 1 }), ..s },
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn filter(q: &str) -> Filter {
        let q = Query::new(q).unwrap();
        Filter { over: Over::of(&q), q, ..Filter::default() }
    }
    #[test]
    fn asking_for_something_overrules_the_hide_boxes() {
        let e = json!({"ip": "1.2.3.4", "act": "ban", "bv": true, "st": 403, "ts": 5});
        for (q, seen) in [("", false), ("ip:1.2.3.4", true), ("act:ban", false), ("act:ban bot:verified", true), ("-ip:9.9.9.9", false)] {
            let f = Filter { hide: [true; 6], ..filter(q) };
            assert_eq!(f.fits(&e, false), seen, "{q}");
        }
        let f = Filter { cleared: 5.0, ..filter("") };
        assert!(!f.fits(&e, false) && f.fits(&e, true));
    }
    #[test]
    fn status_buttons_keep_403_apart() {
        for (b, st, ok) in [("4", 404, true), ("4", 403, false), ("403", 403, true), ("5", 502, true), ("2", 301, false)] {
            assert_eq!(Filter { st: b.into(), ..filter("") }.fits(&json!({ "st": st }), false), ok, "{b} {st}");
        }
    }
    #[test]
    fn composed_query_reads_back() {
        let mut f = Filter { text: "st:4xx".into(), st: "4".into(), act: "deny".into(), hosts: vec!["a.com".into()], hide: [true; 6], ..filter("st:4xx") };
        assert_eq!(f.composed(), "st:4xx act:blocked host:a.com -act:chal -bot:verified");
        assert!(Query::new(&f.composed()).is_ok());
        f.hosts.push("b.com".into());
        assert_eq!(f.composed(), "st:4xx act:blocked -act:chal -bot:verified");
    }
}
