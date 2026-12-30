//! The query language of the live log; the server (liveq.rs) reads it the same way.
//! - Terms are separated by spaces and joined by "and"; double quotes keep spaces together, an open quote is an error.
//! - `-term` (longer than one character) turns a term around; a lone `-` is a plain word.
//! - `field:value` only for known fields; an unknown prefix (IPv6, URL) makes the whole term a plain word.
//! - `*` in a value: pattern for the whole value. Without it host/path/q/ua/al/ref look for a part, others for the value.
//! - `ref` is the site a request came from ("-" when there is none).
//! - st/ms/bytes: `> < >= <= =` (`ms>2000`, `ms:>2000`, `ms:2000`); `st:4xx`, `st:403`.
use super::signs::{low, signs, txt};
use crate::i18n::{t, tf};
use crate::json::{Jx, Value};
use crate::util::{contains, parse_cidr, parse_ip, Net};

const FIELDS: [&str; 19] = ["ip", "cc", "asn", "host", "path", "q", "ua", "st", "ms", "bytes", "act", "via", "bot", "fp", "method", "al", "new", "sus", "ref"];
const NUMERIC: [&str; 3] = ["st", "ms", "bytes"];
const PARTS: [&str; 6] = ["host", "path", "q", "ua", "al", "ref"];
const BARE: [&str; 9] = ["ip", "cc", "asn", "host", "path", "query", "ua", "act", "fp"];
/// Outcomes of a rule that stopped the request.
pub const BLOCKED: [&str; 15] = ["ban", "abuse", "feed", "trap", "lock", "rdns", "ua", "uatp", "bot", "fp", "asn", "cc", "url", "rl", "gfake"];
pub fn is_blocked(act: &str) -> bool {
    BLOCKED.contains(&act)
}

#[derive(Debug)]
enum Word {
    Is(String),
    Has(String),
    /// Pieces between the `*`; true: the pattern stands for the whole value.
    Like(Vec<String>, bool),
}
impl Word {
    fn new(v: &str, part: bool, whole: bool) -> Word {
        if v.contains('*') {
            Word::Like(v.split('*').map(String::from).collect(), whole)
        } else if part {
            Word::Has(v.into())
        } else {
            Word::Is(v.into())
        }
    }
    fn fits(&self, s: &str) -> bool {
        let s = low(s);
        match self {
            Word::Is(v) => *s == **v,
            Word::Has(v) => s.contains(v.as_str()),
            Word::Like(p, whole) => like(&s, p, *whole),
        }
    }
}
fn like(s: &str, parts: &[String], whole: bool) -> bool {
    let (mut rest, mut mid) = (s, parts);
    if whole {
        // a pattern has at least one `*`, so there are two pieces or more
        let (Some(first), Some(last)) = (parts.first(), parts.last()) else { return false };
        let Some(r) = rest.strip_prefix(first.as_str()).and_then(|r| r.strip_suffix(last.as_str())) else { return false };
        rest = r;
        mid = &parts[1..parts.len() - 1];
    }
    for p in mid {
        match rest.find(p.as_str()) {
            Some(i) => rest = &rest[i + p.len()..],
            None => return false,
        }
    }
    true
}

#[derive(Debug)]
enum What {
    Field(&'static str, Word),
    Num(&'static str, &'static str, f64),
    Status(f64),
    /// three characters, `x` stands for any digit
    StatusLike(String),
    Net(Net),
    Verified(bool),
    AnyBot(bool),
    Blocked,
    New(bool),
    AnySign(bool),
    Sign(String),
    Bare(Word),
}
impl What {
    fn fits(&self, e: &Value) -> bool {
        match self {
            What::Field(k, w) => w.fits(&txt(e, if *k == "q" { "query" } else { k })),
            What::Num(k, op, n) => e.g(k).as_f64().is_some_and(|x| match *op {
                ">" => x > *n,
                "<" => x < *n,
                ">=" => x >= *n,
                "<=" => x <= *n,
                _ => x == *n,
            }),
            What::Status(n) => e.g("st").as_f64() == Some(*n),
            What::StatusLike(p) => e.g("st").as_i64().is_some_and(|x| {
                let s = x.to_string();
                s.len() == 3 && s.bytes().zip(p.bytes()).all(|(a, b)| if b == b'x' { a.is_ascii_digit() } else { a == b })
            }),
            What::Net(n) => parse_ip(e.g("ip").s()).is_some_and(|a| contains(n, a)),
            What::Verified(v) => e.g("bv") == &Value::Bool(*v),
            What::AnyBot(v) => e.g("bot").on() == *v,
            What::Blocked => is_blocked(e.g("act").s()),
            What::New(v) => (e.g("new") == &Value::Bool(true)) == *v,
            What::AnySign(v) => signs(e).is_empty() != *v,
            What::Sign(s) => signs(e).iter().any(|x| *low(x) == **s),
            What::Bare(w) => BARE.iter().any(|k| w.fits(&txt(e, k))),
        }
    }
}

#[derive(Debug)]
pub struct Term {
    pub neg: bool,
    /// `None` for a plain word.
    pub field: Option<&'static str>,
    /// ":" (value, part, pattern, class) or the comparison; "" for a plain word
    pub op: &'static str,
    pub value: String,
    /// The value as it was typed, not in lower case.
    pub orig: String,
    pub raw: String,
    what: What,
}
#[derive(Default, Debug)]
pub struct Query {
    pub terms: Vec<Term>,
}
impl Query {
    /// The error is a text for the reader.
    pub fn new(q: &str) -> Result<Query, String> {
        Ok(Query { terms: tokenize(q)?.into_iter().map(term).collect::<Result<_, _>>()? })
    }
    /// An empty query fits everything.
    pub fn fits(&self, e: &Value) -> bool {
        self.terms.iter().all(|t| t.what.fits(e) != t.neg)
    }
}

// ---------- reading ----------
pub fn space(c: char) -> bool {
    (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}'
}
/// `start` and `end`: place in the text, quotes included.
#[derive(Debug, PartialEq)]
pub struct Tok {
    pub raw: String,
    pub start: usize,
    pub end: usize,
}
pub fn tokenize(q: &str) -> Result<Vec<Tok>, String> {
    let (mut out, mut cur, mut quoted, mut any, mut start) = (vec![], String::new(), false, false, 0);
    for (i, c) in q.char_indices() {
        if c != '"' && !quoted && space(c) {
            if any {
                out.push(Tok { raw: std::mem::take(&mut cur), start, end: i });
            }
            any = false;
            continue;
        }
        if !any {
            start = i;
            any = true;
        }
        if c == '"' {
            quoted = !quoted
        } else {
            cur.push(c)
        }
    }
    if quoted {
        return Err(t("live.qerr.quote"));
    }
    if any {
        out.push(Tok { raw: cur, start, end: q.len() });
    }
    Ok(out)
}

fn compared(v: &str) -> Option<(&'static str, &str)> {
    [">=", "<=", ">", "<", "="].into_iter().find_map(|o| v.strip_prefix(o).map(|r| (o, r)))
}
fn num(f: &'static str, op: &'static str, v: &str) -> Result<What, String> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let plain = v.strip_prefix('-').unwrap_or(v);
    let good = plain.split_once('.').map_or(digits(plain), |(a, b)| digits(a) && digits(b));
    match v.parse() {
        Ok(n) if good => Ok(What::Num(f, op, n)),
        _ => Err(tf("live.qerr.number", &[("field", &f), ("v", &if v.is_empty() { t("live.qerr.empty") } else { v.into() })])),
    }
}
/// (test, operator, value)
fn field(f: &'static str, v: &str) -> Result<(What, &'static str, String), String> {
    let word = |v: &str, part| What::Field(f, Word::new(v, part, true));
    let what = match f {
        "st" | "ms" | "bytes" => match compared(v) {
            Some((op, n)) => return Ok((num(f, op, n)?, op, n.into())),
            None if f != "st" => return Ok((num(f, "=", v)?, "=", v.into())),
            None if v.len() == 3 && v.bytes().all(|b| b.is_ascii_digit() || b == b'x') => match v.parse() {
                Ok(n) => What::Status(n),
                Err(_) => What::StatusLike(v.into()),
            },
            None => return Err(tf("live.qerr.status", &[("v", &v)])),
        },
        "ip" if v.contains('/') => What::Net(parse_cidr(v).ok_or_else(|| tf("live.qerr.cidr", &[("v", &v)]))?),
        "asn" => {
            let a = if v.bytes().all(|b| b.is_ascii_digit()) { format!("as{v}") } else { v.into() };
            return Ok((word(&a, false), ":", a));
        }
        "bot" => match v {
            "verified" => What::Verified(true),
            "fake" => What::Verified(false),
            "any" => What::AnyBot(true),
            "none" => What::AnyBot(false),
            _ => word(v, false),
        },
        "act" if v == "blocked" => What::Blocked,
        "new" => match v {
            "1" => What::New(true),
            "0" => What::New(false),
            _ => return Err(t("live.qerr.new")),
        },
        "sus" => match v {
            "1" => What::AnySign(true),
            "0" => What::AnySign(false),
            _ => What::Sign(v.into()),
        },
        _ => word(v, PARTS.contains(&f)),
    };
    Ok((what, ":", v.into()))
}
fn term(tok: Tok) -> Result<Term, String> {
    let (raw, neg) = strip(&tok.raw);
    let lower = raw.to_lowercase();
    let mut hit = None;
    if let Some((head, v)) = lower.split_once(':') {
        let head = if head == "query" { "q" } else { head };
        if let Some(f) = FIELDS.into_iter().find(|f| *f == head) {
            if v.is_empty() {
                return Err(tf("live.qerr.value", &[("field", &f)]));
            }
            hit = Some((f, field(f, v)?));
        }
    }
    if hit.is_none() {
        for f in NUMERIC {
            if let Some((op, n)) = lower.strip_prefix(f).and_then(compared) {
                hit = Some((f, (num(f, op, n)?, op, n.to_string())));
            }
        }
    }
    let (field, (what, op, value)) = match hit {
        Some((f, x)) => (Some(f), x),
        None => (None, (What::Bare(Word::new(&lower, true, false)), "", lower)),
    };
    let orig = match raw.split_once(':') {
        Some((_, v)) if op == ":" => v.to_string(),
        _ if field.is_none() => raw.to_string(),
        _ => value.clone(),
    };
    Ok(Term { neg, field, op, value, orig, raw: tok.raw, what })
}

// ---------- editing the text (click to filter, ready-made chips) ----------
/// `field:value` as it can be typed; `None` when it cannot.
pub fn fmt_term(field: &str, value: &str, neg: bool) -> Option<String> {
    let mut v = value;
    if v.contains('"') {
        // a quote cannot be written inside a term: where a part is enough, the longest piece without one is used
        if !PARTS.contains(&field) {
            return None;
        }
        v = v.split('"').map(str::trim).fold("", |a, b| if b.chars().count() > a.chars().count() { b } else { a });
    }
    if v.is_empty() {
        return None;
    }
    let q = if v.contains(space) { "\"" } else { "" };
    Some(format!("{}{field}:{q}{v}{q}", if neg { "-" } else { "" }))
}
fn strip(raw: &str) -> (&str, bool) {
    match raw.strip_prefix('-') {
        Some(r) if !r.is_empty() => (r, true),
        _ => (raw, false),
    }
}
/// The same term in the text, whatever its case, quotes or sign: (place, turned around).
fn find_term(q: &str, t: &str) -> Option<(Tok, bool)> {
    let want = tokenize(t).ok()?;
    let [w] = want.as_slice() else { return None };
    let w = strip(&w.raw).0.to_lowercase();
    tokenize(q).ok()?.into_iter().find_map(|tok| {
        let (r, neg) = strip(&tok.raw);
        (r.to_lowercase() == w).then_some(neg).map(|n| (tok, n))
    })
}
/// Adds a term; the same one stays, the opposite one is replaced.
pub fn add_term(q: &str, t: &str) -> String {
    if let Some((tok, neg)) = find_term(q, t) {
        return if neg == strip(t).1 { q.into() } else { format!("{}{t}{}", &q[..tok.start], &q[tok.end..]) };
    }
    let base = q.trim_end_matches(space);
    if base.is_empty() { t.into() } else { format!("{base} {t}") }
}
pub fn remove_term(q: &str, t: &str) -> String {
    let Some((tok, _)) = find_term(q, t) else { return q.into() };
    let rest = format!("{}{}", &q[..tok.start], &q[tok.end..]);
    // two spaces or more become one, a single one stays what it was
    let (mut out, mut run) = (String::with_capacity(rest.len()), String::new());
    for c in rest.chars() {
        if space(c) {
            run.push(c);
            continue;
        }
        out.push_str(if run.chars().count() > 1 { " " } else { &run });
        run.clear();
        out.push(c);
    }
    out.trim_matches(space).into()
}
pub fn has_term(q: &str, t: &str) -> bool {
    find_term(q, t).is_some_and(|h| h.1 == strip(t).1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;

    fn ev() -> Value {
        json!({"ip": "189.113.65.7", "cc": "BR", "asn": "AS1234", "host": "Shop.example.com", "path": "/wp-login.php", "query": "a=1&B=2", "ua": "Mozilla/5.0 Python Requests",
            "st": 404, "ms": 2500, "bytes": 10, "act": "-", "via": "cf", "fp": "t13d", "method": "POST", "al": "tr-TR", "ref": "www.google.com", "new": true, "bot": "Googlebot", "bv": false})
    }
    fn hit(q: &str) -> bool {
        Query::new(q).unwrap_or_else(|e| panic!("{q}: {e}")).fits(&ev())
    }
    #[test]
    fn fields_and_words() {
        for q in [
            "", "  ", "ip:189.113.65.7", "ip:189.113.64.0/20", "cc:br", "asn:1234", "asn:as1234", "host:shop", "HOST:EXAMPLE", "path:login", "q:b=2", "query:a=1", "ua:\"python requests\"",
            "method:post", "via:cf", "fp:t13d", "al:tr", "ref:google", "new:1", "bot:fake", "bot:any", "bot:googlebot", "sus:1", "sus:tarama", "sus:TARAMA", "wp-login", "1234", "python",
            "b=2 cc:br",
        ] {
            assert!(hit(q), "{q}");
        }
        for q in ["ip:189.113.65", "ip:10.0.0.0/8", "cc:b", "asn:123", "host:other", "via:c", "new:0", "bot:verified", "bot:none", "bot:google", "sus:0", "sus:araç", "nothing", "act:blocked", "wp-login host:none"] {
            assert!(!hit(q), "{q}");
        }
    }
    #[test]
    fn numbers_and_status() {
        for q in ["ms>2000", "ms:>2000", "ms>=2500", "ms<=2500", "ms=2500", "ms:2500", "ms<2500.5", "bytes>-1", "st:404", "st:4xx", "st:xx4", "st>=400", "st:>=400", "st=404"] {
            assert!(hit(q), "{q}");
        }
        for q in ["ms>2500", "ms<2500", "st:403", "st:5xx", "st<404", "bytes:11"] {
            assert!(!hit(q), "{q}");
        }
        // only numbers are compared
        assert!(!Query::new("ms>1").unwrap().fits(&json!({"ms": "5"})));
        assert!(!Query::new("st:4xx").unwrap().fits(&json!({"st": 4040})));
    }
    #[test]
    fn negation() {
        assert!(hit("-cc:tr") && !hit("-cc:br") && !hit("-wp-login") && hit("-act:blocked"));
        assert!(hit("-\"no such\""));
        // a lone minus is a word: the action of this request
        assert!(hit("-"));
        let q = Query::new("-ST:404").unwrap();
        assert_eq!((q.terms[0].neg, q.terms[0].field, q.terms[0].op, q.terms[0].raw.as_str()), (true, Some("st"), ":", "-ST:404"));
    }
    #[test]
    fn wildcards() {
        for q in ["host:shop*", "host:*.com", "host:*example*", "host:s*p.*.com", "path:/wp-*.php", "host:*", "wp*php", "bot:google*", "ip:189.*", "cc:*"] {
            assert!(hit(q), "{q}");
        }
        for q in ["host:example*", "host:*shop", "path:wp-*", "php*wp", "host:shop.example.com*shop.example.com"] {
            assert!(!hit(q), "{q}");
        }
        assert!(Query::new("ref:*").unwrap().fits(&json!({})));
        assert!(!Query::new("path:/a*a").unwrap().fits(&json!({"path": "/a"})));
    }
    #[test]
    fn unknown_prefix_is_a_word() {
        let q = Query::new("2a03:2880::1").unwrap();
        assert_eq!((q.terms[0].field, q.terms[0].op), (None, ""));
        assert!(q.fits(&json!({"ip": "2a03:2880::1"})));
        assert!(Query::new("https://Shop").unwrap().fits(&json!({"ua": "+https://shop.example"})));
    }
    #[test]
    fn wrong_input() {
        for q in ["\"open", "ua:\"a b", "host:", "st:abc", "st:4", "st:4xxx", "st:", "ms:fast", "ms>", "ms>1.", "ms>1e3", "bytes:>x", "ip:1.2.3.4/40", "ip:x/8", "new:2", "ms:=>5"] {
            assert!(Query::new(q).is_err(), "{q}");
        }
    }
    #[test]
    fn keeps_what_was_typed() {
        let q = Query::new("path:/Foo Bar \"Two Words\" asn:99 ms:>5").unwrap();
        let o: Vec<_> = q.terms.iter().map(|t| (t.value.as_str(), t.orig.as_str())).collect();
        assert_eq!(o, [("/foo", "/Foo"), ("bar", "Bar"), ("two words", "Two Words"), ("as99", "99"), ("5", "5")]);
    }
    #[test]
    fn editing() {
        assert_eq!(fmt_term("ua", "a b", true).unwrap(), "-ua:\"a b\"");
        assert_eq!(fmt_term("ua", "x \"longer part\" y", false).unwrap(), "ua:\"longer part\"");
        assert_eq!(fmt_term("cc", "a\"b", false), None);
        assert_eq!(fmt_term("cc", "", false), None);
        assert_eq!(add_term("cc:TR ", "st:5xx"), "cc:TR st:5xx");
        assert_eq!(add_term("cc:TR", "cc:tr"), "cc:TR");
        assert_eq!(add_term("a -cc:TR b", "cc:tr"), "a cc:tr b");
        assert_eq!(add_term("ua:\"a b\" x", "-ua:\"A B\""), "-ua:\"A B\" x");
        assert_eq!(remove_term("a cc:tr b", "cc:TR"), "a b");
        assert_eq!(remove_term("ş \"sus:boş UA\"", "sus:\"boş UA\""), "ş");
        assert!(has_term("st:5XX", "st:5xx") && !has_term("-st:5xx", "st:5xx") && !has_term("\"", "x"));
    }
}
