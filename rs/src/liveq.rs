//! The query language of the live log (`ip:1.2.3.0/24 st:4xx -host:shop ms>500`), as the interface's own script reads it.
//! Terms are joined by "and"; a leading `-` turns one around; an unknown prefix makes the whole term a plain word.

use crate::collector::Event;
use regex::Regex;
use std::net::IpAddr;

const FIELDS: [&str; 19] = ["ip", "cc", "asn", "host", "path", "q", "ua", "st", "ms", "bytes", "act", "via", "bot", "fp", "method", "al", "ref", "new", "sus"];
pub const BLOCKED: [&str; 15] = ["ban", "abuse", "feed", "trap", "lock", "rdns", "ua", "uatp", "bot", "fp", "asn", "cc", "url", "rl", "gfake"];

/// What the log line itself does not say; asked only by queries that need it.
#[derive(Default)]
pub struct More {
    pub sus: Vec<&'static str>,
    pub bot: Option<&'static str>,
    pub verified: Option<bool>,
}

enum Word {
    Is(String),
    Has(String),
    Like(Regex),
}

impl Word {
    /// `anchored`: a pattern stands for the whole value.
    fn new(v: &str, part: bool, anchored: bool) -> Word {
        if v.contains('*') {
            let rx = v.split('*').map(regex::escape).collect::<Vec<_>>().join(".*");
            let rx = if anchored { format!("(?is)^{rx}$") } else { format!("(?is){rx}") };
            return Regex::new(&rx).map_or_else(|_| Word::Is(v.into()), Word::Like);
        }
        if part { Word::Has(v.into()) } else { Word::Is(v.into()) }
    }

    fn fits(&self, s: &str) -> bool {
        match self {
            Word::Is(v) => s.to_lowercase() == *v,
            Word::Has(v) => s.to_lowercase().contains(v.as_str()),
            Word::Like(rx) => rx.is_match(s),
        }
    }
}

enum What {
    Field(&'static str, Word),
    Number(&'static str, String, f64),
    /// a status with `x` for any digit
    Status(String),
    Net(IpAddr, u32),
    Verified(bool),
    AnyBot(bool),
    Bot(Word),
    Stopped,
    Suspicious(bool),
    Sign(String),
    New(bool),
    Plain(Word),
}

pub struct Query(Vec<(bool, What)>);

fn field<'a>(e: &'a Event, k: &str) -> &'a str {
    match k {
        "ip" => &e.ip,
        "cc" => &e.cc,
        "asn" => &e.asn,
        "host" => &e.host,
        "path" => &e.path,
        "q" => &e.query,
        "ua" => &e.ua,
        "act" => &e.act,
        "via" => &e.via,
        "fp" => &e.fp,
        "method" => &e.method,
        "ref" => &e.referer,
        _ => &e.al,
    }
}

fn first_bits(ip: IpAddr, len: u32) -> u128 {
    let (n, all) = match ip {
        IpAddr::V4(a) => (u32::from(a) as u128, 32),
        IpAddr::V6(a) => (u128::from(a), 128),
    };
    n.checked_shr(all - len).unwrap_or(0)
}

/// Splits at spaces outside double quotes; the quotes go.
fn terms(q: &str) -> Result<Vec<String>, String> {
    let (mut out, mut cur, mut quoted, mut any) = (Vec::new(), String::new(), false, false);
    for c in q.chars() {
        if c == '"' {
            (quoted, any) = (!quoted, true);
        } else if c.is_whitespace() && !quoted {
            if any {
                out.push(std::mem::take(&mut cur));
            }
            any = false;
        } else {
            cur.push(c);
            any = true;
        }
    }
    if quoted {
        return Err("Kapanmamış tırnak işareti".into());
    }
    if any {
        out.push(cur);
    }
    Ok(out)
}

/// `>=500` → (">=", "500")
fn compared(v: &str) -> Option<(&str, &str)> {
    [">=", "<=", ">", "<", "="].iter().find_map(|o| v.strip_prefix(o).map(|r| (*o, r)))
}

fn number(f: &'static str, op: &str, v: &str) -> Result<What, String> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let plain = v.strip_prefix('-').unwrap_or(v);
    let good = plain.split_once('.').map_or(digits(plain), |(a, b)| digits(a) && digits(b));
    match v.parse::<f64>() {
        Ok(n) if good => Ok(What::Number(f, op.into(), n)),
        _ => Err(format!("{f} için sayı bekleniyor: {}", if v.is_empty() { "(boş)" } else { v })),
    }
}

fn known_field(f: &'static str, v: &str) -> Result<What, String> {
    Ok(match f {
        "st" | "ms" | "bytes" => match compared(v) {
            Some((op, n)) => number(f, op, n)?,
            None if f != "st" => number(f, "=", v)?,
            None if v.len() == 3 && v.bytes().all(|b| b.is_ascii_digit() || b == b'x') => What::Status(v.into()),
            None => return Err(format!("Geçersiz durum kodu: {v} (ör. 403, 4xx, >=500)")),
        },
        "ip" if v.contains('/') => {
            let bad = || format!("Geçersiz CIDR: {v}");
            let (a, l) = v.split_once('/').ok_or_else(bad)?;
            let (a, l) = (a.parse::<IpAddr>().map_err(|_| bad())?, l.parse::<u32>().map_err(|_| bad())?);
            if l > if a.is_ipv4() { 32 } else { 128 } {
                return Err(bad());
            }
            What::Net(a, l)
        }
        "asn" if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => What::Field(f, Word::new(&format!("as{v}"), false, true)),
        "bot" => match v {
            "verified" => What::Verified(true),
            "fake" => What::Verified(false),
            "any" => What::AnyBot(true),
            "none" => What::AnyBot(false),
            v => What::Bot(Word::new(v, false, true)),
        },
        "act" if v == "blocked" => What::Stopped,
        "new" => match v {
            "1" => What::New(true),
            "0" => What::New(false),
            _ => return Err("new: değeri 1 ya da 0 olmalı".into()),
        },
        "sus" => match v {
            "1" => What::Suspicious(true),
            "0" => What::Suspicious(false),
            v => What::Sign(v.into()),
        },
        f => What::Field(f, Word::new(v, matches!(f, "host" | "path" | "q" | "ua" | "al" | "ref"), true)),
    })
}

fn term(raw: &str) -> Result<(bool, What), String> {
    let (not, raw) = match raw.strip_prefix('-') {
        Some(r) if !r.is_empty() => (true, r),
        _ => (false, raw),
    };
    let low = raw.to_lowercase();
    if let Some((head, v)) = low.split_once(':') {
        let head = if head == "query" { "q" } else { head };
        if let Some(f) = FIELDS.iter().find(|f| **f == head) {
            if v.is_empty() {
                return Err(format!("{f}: için değer gerekli"));
            }
            return Ok((not, known_field(f, v)?));
        }
    } else {
        for f in ["st", "ms", "bytes"] {
            if let Some((op, n)) = low.strip_prefix(f).and_then(compared) {
                return Ok((not, number(f, op, n)?));
            }
        }
    }
    Ok((not, What::Plain(Word::new(&low, true, false))))
}

impl Query {
    pub fn new(q: &str) -> Result<Query, String> {
        terms(q)?.iter().map(|t| term(t)).collect::<Result<_, _>>().map(Query)
    }

    /// Does an answer need the signs and the crawler of a request?
    pub fn wants_more(&self) -> bool {
        self.0.iter().any(|(_, w)| matches!(w, What::Verified(_) | What::AnyBot(_) | What::Bot(_) | What::Suspicious(_) | What::Sign(_)))
    }

    /// `new`: this is the first request of its address in a day.
    pub fn fits_live(&self, e: &Event, m: &More, new: bool) -> bool {
        self.0.iter().all(|(not, w)| {
            *not != match w {
                What::Field(k, v) => v.fits(field(e, k)),
                What::Number(f, op, n) => {
                    let x = match *f {
                        "st" => e.st as f64,
                        "ms" => e.ms as f64,
                        _ => e.bytes as f64,
                    };
                    match op.as_str() {
                        ">" => x > *n,
                        "<" => x < *n,
                        ">=" => x >= *n,
                        "<=" => x <= *n,
                        _ => x == *n,
                    }
                }
                What::Status(p) => {
                    let s = e.st.to_string();
                    s.len() == 3 && s.bytes().zip(p.bytes()).all(|(a, b)| if b == b'x' { a.is_ascii_digit() } else { a == b })
                }
                What::Net(a, l) => e.ip.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv4() == a.is_ipv4() && first_bits(ip, *l) == first_bits(*a, *l)),
                What::Verified(v) => m.verified == Some(*v),
                What::AnyBot(any) => m.bot.is_some() == *any,
                What::Bot(v) => v.fits(m.bot.unwrap_or("")),
                What::Stopped => BLOCKED.contains(&&*e.act),
                What::Suspicious(any) => m.sus.is_empty() != *any,
                What::Sign(s) => m.sus.iter().any(|x| x.to_lowercase() == *s),
                What::New(yes) => *yes == new,
                What::Plain(v) => ["ip", "cc", "asn", "host", "path", "q", "ua", "act", "fp"].iter().any(|k| v.fits(field(e, k))),
            }
        })
    }
}
