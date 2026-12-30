//! What a single request gives away: the signatures of the live log (scan, injection, tool, empty user agent) and the
//! kind of attack (sqli, xss, lfi, rce, ssrf; scan).

use crate::collector::Event;
use regex::Regex;
use std::sync::LazyLock;

pub const SUS: [&str; 4] = ["tarama", "enjeksiyon", "araç", "boş UA"];
pub const ATTACKS: [(&str, &str); 6] =
    [("sqli", "SQL enjeksiyonu"), ("xss", "XSS"), ("lfi", "Dosya okuma / yol geçişi (LFI)"), ("rce", "Komut çalıştırma (RCE)"), ("ssrf", "SSRF"), ("scan", "Tarama")];
pub const SCAN: u8 = 1 << 5;

static ATTACK_RX: LazyLock<[Regex; 5]> = LazyLock::new(|| {
    [
        concat!(
            r"(?i)union(?:\s|/\*.*?\*/)+(?:all\s+)?select\b|\bselect\b.{1,80}\bfrom\b.{1,80}\bwhere\b|information_schema",
            r"|\bsleep\s*\(\s*\d|pg_sleep|benchmark\s*\(|waitfor\s+delay|extractvalue\s*\(|updatexml\s*\(",
            r#"|load_file\s*\(|into\s+(?:out|dump)file|@@version|'\s*(?:or|and)\s+['"\d]|\b(?:or|and)\s+\d+\s*=\s*\d+"#,
            r"|;\s*drop\s+table|\bconcat\s*\(.{0,40}0x"
        ),
        concat!(
            r"(?i)<\s*script|javascript\s*:|\bon(?:error|load|mouseover|focus|click|toggle)\s*=|<\s*(?:svg|img|iframe|body|details)\b",
            r"|document\.cookie|\balert\s*\(|\bprompt\s*\(|\bconfirm\s*\("
        ),
        concat!(r"(?i)\.\./|\.\.\\|/etc/(?:passwd|shadow|hosts)\b|/proc/self/|win\.ini|boot\.ini|php://(?:filter|input)", r"|(?:expect|zip|phar)://|\bfile://"),
        concat!(
            r"(?i)\$\{jndi:|/bin/(?:ba)?sh\b|\b(?:system|passthru|shell_exec|popen|proc_open|exec|eval|assert",
            r"|call_user_func(?:_array)?)\s*\(|base64_decode\s*\(|phpinfo\s*\(|allow_url_include|auto_prepend_file",
            r"|invokefunction|(?:;|\||&&|`|\$\()\s*(?:wget|curl|cat|uname|whoami|bash|sh|nc|chmod|rm|id)(?:\s|$|;|\||`|\))"
        ),
        concat!(
            r"(?i)(?:=|^)(?:https?|gopher|dict|ftp|ldap|tftp)://(?:127\.|0\.0\.0\.0|localhost|169\.254\.|10\.|192\.168\.",
            r"|172\.(?:1[6-9]|2\d|3[01])\.|\[?::1|metadata\.google)|169\.254\.169\.254|metadata\.google\.internal",
            r"|\bgopher://|\bdict://"
        ),
    ]
    .map(|rx| Regex::new(rx).expect("attack pattern"))
});
/// Before the attack patterns: each of their branches needs one of these characters or words.
const PRE_CHARS: [char; 13] = ['\'', '"', '<', '>', '(', ')', ';', '|', '`', '$', '@', '{', '\\'];
const PRE_WORDS: [&str; 28] = [
    "union", "select", "information_schema", "pg_sleep", "waitfor", "outfile", "dumpfile", "javascript", "onerror", "onload", "onmouse", "onfocus", "onclick", "ontoggle",
    "document.cookie", "..", "/etc/", "/proc/", "win.ini", "boot.ini", "://", "/bin/", "allow_url_include", "auto_prepend_file", "invokefunction", "&&", "169.254", "metadata.google",
];
static PRE_WS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\s(?:or|and)\s").unwrap());

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// `+` as a space and `%XX` as its byte; each run of escaped bytes is read as UTF-8 on its own.
fn unquote_plus(s: &str) -> String {
    let s = s.replace('+', " ");
    let b = s.as_bytes();
    let (mut out, mut run, mut i) = (String::with_capacity(s.len()), Vec::new(), 0);
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                run.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        if !run.is_empty() {
            out.push_str(&String::from_utf8_lossy(&run));
            run.clear();
        }
        let next = (i + 1..=b.len()).find(|j| s.is_char_boundary(*j)).unwrap_or(b.len());
        out.push_str(&s[i..next]);
        i = next;
    }
    out.push_str(&String::from_utf8_lossy(&run));
    out
}

/// Path and query with URL encoding taken off (twice, for double encoding).
fn target(e: &Event) -> String {
    let mut t = if e.query.is_empty() { e.path.to_string() } else { format!("{}?{}", e.path, e.query) };
    if t.len() > 4096 {
        t = t.chars().take(4096).collect();
    }
    if t.contains('%') || t.contains('+') {
        t = unquote_plus(&t);
        if t.contains('%') {
            t = unquote_plus(&t);
        }
    }
    t
}

fn maybe_attack(t: &str) -> bool {
    if t.contains(PRE_CHARS) {
        return true;
    }
    let low = t.to_lowercase();
    PRE_WORDS.iter().any(|w| low.contains(w)) || PRE_WS.is_match(t)
}

/// (signatures of the live log, kinds of attack), each as bits in the order of `SUS` and `ATTACKS`.
pub fn classify(e: &Event) -> (u8, u8) {
    let mut sus = 0u8;
    for tag in crate::live::suspicious(e) {
        if let Some(i) = SUS.iter().position(|s| *s == tag) {
            sus |= 1 << i;
        }
    }
    let t = target(e);
    let mut att = 0u8;
    if maybe_attack(&t) {
        for (i, rx) in ATTACK_RX.iter().enumerate() {
            if rx.is_match(&t) {
                att |= 1 << i;
            }
        }
    }
    if sus & 1 != 0 {
        att |= SCAN;
    }
    (sus, att)
}

pub fn bits<'a>(names: impl Iterator<Item = &'a str> + 'a, set: u8) -> impl Iterator<Item = &'a str> + 'a {
    names.enumerate().filter(move |(i, _)| set & (1 << i) != 0).map(|(_, n)| n)
}

pub fn sus_names(set: u8) -> impl Iterator<Item = &'static str> {
    bits(SUS.into_iter(), set)
}

pub fn attack_names(set: u8) -> impl Iterator<Item = &'static str> {
    bits(ATTACKS.iter().map(|a| a.0), set)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_texts() {
        assert_eq!(unquote_plus("a+b%20c%C3%A7%ZZ%e2%82"), "a b cç%ZZ\u{fffd}");
    }
}
