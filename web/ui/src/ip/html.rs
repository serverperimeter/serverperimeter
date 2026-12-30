//! Building blocks of the page: value boxes, tables, bars, sections, and names of the codes the server sends.
use crate::i18n::has;
use crate::prelude::*;
use std::fmt::Display;

/// `tx!("ip.u.req", n = 5)`: a text with values.
macro_rules! tx {
    ($k:expr $(, $n:ident = $v:expr)* $(,)?) => { crate::i18n::tf($k, &[$((stringify!($n), &$v as &dyn std::fmt::Display)),*]) };
}
pub(crate) use tx;

static NIL: Value = Value::Null;
/// The answer, or `null` while it is missing.
pub fn val(o: &Option<Rc<Value>>) -> &Value {
    o.as_deref().unwrap_or(&NIL)
}
/// JS `Math.round`
pub fn round(v: f64) -> f64 {
    (v + 0.5).floor()
}
/// First `n` characters.
pub fn cut(s: &str, n: usize) -> &str {
    s.char_indices().nth(n).map_or(s, |(i, _)| &s[..i])
}
pub fn or<'a>(s: &'a str, other: &'a str) -> &'a str {
    if s.is_empty() { other } else { s }
}
/// Escaped text of a value, "—" when there is none.
pub fn ev_dash(v: &Value) -> String {
    if v.on() { ev(v) } else { "—".into() }
}
/// Text of a value, "—" for null (zero stays).
pub fn or_dash(v: &Value) -> String {
    if v.is_null() { "—".into() } else { ev(v) }
}
pub fn pctf(v: &Value) -> String {
    v.n().map_or("—".into(), |n| format!("{}%", round(n * 100.0)))
}
pub fn ip_url(ip: &str) -> String {
    format!("/ip/{}", encode(ip))
}
pub fn ip_link(ip: &Value) -> String {
    format!("<a class=\"mono\" href=\"{}\" target=\"_blank\">{}</a>", ip_url(&ip.text()), ev(ip))
}
pub fn mono(v: &Value) -> String {
    format!("<span class=\"mono\">{}</span>", ev(v))
}
pub fn mut_(s: impl Display) -> String {
    format!("<span class=\"mut\">{s}</span>")
}
pub fn empty(text: impl Display) -> String {
    format!("<div class=\"empty\">{text}</div>")
}
pub fn empty_err(v: &Value) -> String {
    format!("<div class=\"empty err\">{}</div>", ev(v))
}
pub fn small_mut(text: impl Display) -> String {
    format!("<div class=\"mut small\">{text}</div>")
}
pub fn tag(cls: &str, html: impl Display) -> String {
    if cls.is_empty() { format!("<span class=\"tag\">{html}</span>") } else { format!("<span class=\"tag {cls}\">{html}</span>") }
}
/// `<name ×count>` tags of a list of {k, n}.
pub fn count_tags(v: &Value, cls: &str) -> String {
    join(v.arr(), " ", |x| tag(cls, format!("{} ×{}", ev(x.g("k")), fmt(x.g("n")))))
}
pub fn join<T>(l: impl IntoIterator<Item = T>, sep: &str, f: impl FnMut(T) -> String) -> String {
    l.into_iter().map(f).collect::<Vec<_>>().join(sep)
}
/// Red number, or `none` when it is zero.
pub fn bad_n(v: &Value, none: &str) -> String {
    if v.on() { format!("<span class=\"c-deny\">{}</span>", fmt(v)) } else { none.into() }
}

pub fn kv(label: &str, value: impl Display, cls: &str) -> String {
    format!("<div class=\"ipp-kpi\"><span class=\"mut\">{}</span><b class=\"{cls}\">{value}</b></div>", esc(label))
}
/// `kv` with a translated label.
pub fn kvt(key: &str, value: impl Display, cls: &str) -> String {
    kv(&t(key), value, cls)
}

// ---------- tables ----------
type Cell_<'a, R> = Box<dyn Fn(&R) -> String + 'a>;
pub struct Col<'a, R = Value> {
    h: String,
    num: bool,
    f: Cell_<'a, R>,
    /// Present: the cell is clipped and shows this text as its title.
    clip: Option<Cell_<'a, R>>,
}
impl<'a, R> Col<'a, R> {
    pub fn any(h: impl Into<String>, f: impl Fn(&R) -> String + 'a) -> Self {
        Col { h: h.into(), num: false, f: Box::new(f), clip: None }
    }
    pub fn num(mut self) -> Self {
        self.num = true;
        self
    }
    /// `f`: plain text of the title
    pub fn clip(mut self, f: impl Fn(&R) -> String + 'a) -> Self {
        self.clip = Some(Box::new(f));
        self
    }
}
/// Column whose closure writes markup.
pub fn col<'a>(h: impl Into<String>, f: impl Fn(&Value) -> String + 'a) -> Col<'a> {
    Col::any(h, f)
}
pub fn key<'a>(h: impl Into<String>, k: &'a str) -> Col<'a> {
    col(h, move |r| ev(r.g(k)))
}
pub fn key_clip<'a>(h: impl Into<String>, k: &'a str) -> Col<'a> {
    key(h, k).clip(move |r| r.g(k).text())
}
pub fn count<'a>(h: impl Into<String>, k: &'a str) -> Col<'a> {
    col(h, move |r| fmt(r.g(k))).num()
}
pub fn table<'r, R: 'r>(rows: impl IntoIterator<Item = &'r R>, cols: &[Col<R>], none: &str) -> String {
    let mut body = String::new();
    for r in rows {
        body.push_str("<tr>");
        for c in cols {
            let cls = if c.num { "num" } else if c.clip.is_some() { "clip" } else { "" };
            body.push_str(&format!("<td class=\"{cls}\""));
            if let Some(f) = &c.clip {
                body.push_str(&format!(" title=\"{}\"", esc(f(r))));
            }
            body.push('>');
            body.push_str(&(c.f)(r));
            body.push_str("</td>");
        }
        body.push_str("</tr>");
    }
    if body.is_empty() {
        return empty(if none.is_empty() { te("common.none") } else { esc(none) });
    }
    let head = join(cols, "", |c| format!("<th class=\"{}\">{}</th>", if c.num { "num" } else { "" }, esc(&c.h)));
    format!("<table class=\"tbl compact\"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>")
}

// ---------- bars ----------
pub fn bars(list: &[(String, f64)]) -> String {
    if list.is_empty() {
        return empty(t("common.none"));
    }
    let max = list.iter().fold(1.0, |a: f64, x| a.max(x.1));
    join(list, "", |(k, n)| {
        format!("<div class=\"strow\"><span class=\"clip\" title=\"{k}\">{k}</span><span class=\"track\"><i style=\"width:{:.1}%\"></i></span><span class=\"num\">{}</span></div>", 100.0 * n / max, fmt(*n), k = esc(k))
    })
}
/// Bars of a list of {k, n}.
pub fn bars_of(v: &Value) -> String {
    bars(&v.arr().iter().map(|x| (x.g("k").text(), x.g("n").f())).collect::<Vec<_>>())
}

// ---------- names of the codes ----------
/// Short labels are written from the code of the server; without a text for the code its own text shows.
pub fn by_code(ns: &str, code: &Value, text: &Value) -> String {
    let k = format!("ip.{ns}.{}", code.text());
    if code.on() && has(&k) { t(&k) } else { text.text() }
}
pub fn sig_label(s: &Value) -> String {
    by_code("sig", s.g("code"), s.g("title"))
}
pub fn part_label(x: &Value) -> String {
    by_code("part", x.g("k"), if x.g("label").is_null() { x.g("k") } else { x.g("label") })
}
pub fn rec_label(r: &Value) -> String {
    by_code("rec", r.g("code"), r.g("label"))
}
pub fn res_label(code: &str) -> String {
    t(&format!("rules.order.res.{code}"))
}
pub fn final_label(trace: &Value) -> String {
    match trace.g("final_code").s() {
        "deny" => trace.g("final").text(),
        c => res_label(&format!("final_{c}")),
    }
}
/// Name of what was done to a request.
pub fn act_name(act: &str) -> String {
    act_label(act).filter(|s| !s.is_empty()).unwrap_or_else(|| act.into())
}
/// Name of the action of a rule.
pub fn rule_name(action: &Value) -> String {
    match action.s() {
        "allow" => "Whitelist".into(),
        a => action_label(a).unwrap_or_else(|| a.into()),
    }
}
pub fn act_tag(e: &Value) -> String {
    match e.g("act").s() {
        "" | "-" => String::new(),
        a => format!("<span class=\"acttag {}\">{}</span>", ev_class(e), esc(act_name(a))),
    }
}
/// Status code in its colour.
pub fn stc(st: &str) -> String {
    format!("<span class=\"stc {}\">{}</span>", ev_class(&json!({ "st": st, "act": "-" })), esc(st))
}
/// `{"200": 5, …}` as coloured codes with counts.
pub fn status_counts(v: &Value) -> String {
    join(v.entries(), " ", |(s, n)| format!("{}×{}", stc(s), fmt(n)))
}
/// "GET host/path?query"
pub fn request_text(e: &Value, q: &str) -> String {
    let query = e.g(q).text();
    format!("{} {}{}{}{query}", e.g("method").text(), e.g("host").text(), e.g("path").text(), if query.is_empty() { "" } else { "?" })
}
/// 20261130 → "30.11"
pub fn day_str(d: i64) -> String {
    format!("{:02}.{:02}", d % 100, d / 100 % 100)
}

// ---------- sections ----------
/// Sections shown in summary mode. The keys do not depend on the language: address anchor, folding, summary mode.
const CORE: [&str; 5] = ["davranis-degerlendirmesi", "zaman", "karar-zinciri", "karsilastirma", "olaylar"];

fn strip_tags(s: &str) -> String {
    let (mut out, mut rest) = (String::with_capacity(s.len()), s);
    while let Some(i) = rest.find('<') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        match rest.find('>').filter(|e| *e > 1) {
            Some(e) => rest = &rest[e + 1..],
            None => {
                out.push('<');
                rest = &rest[1..];
            }
        }
    }
    out + rest
}
/// `title`, `body` and `extra` are markup; `k` is the key of the section.
pub fn sec(title: &str, body: &str, extra: &str, k: &str) -> String {
    let folded = super::nav::folded(k);
    let name = strip_tags(title);
    format!(
        "<section class=\"ipp-sec{core}{fold}\" id=\"s-{k}\" data-sec=\"{k}\" data-title=\"{name}\"><h3><button type=\"button\" class=\"ipp-fold\" data-fold=\"{k}\" title=\"{tip}\" aria-expanded=\"{open}\">▾</button>{title}{extra}</h3><div class=\"ipp-body\">{body}</div></section>",
        core = if CORE.contains(&k) { " core" } else { "" },
        fold = if folded { " folded" } else { "" },
        name = esc(name.split(" · ").next().unwrap_or("")),
        tip = t("ip.nav.fold"),
        open = !folded,
        extra = if extra.is_empty() { String::new() } else { format!(" {}", mut_(extra)) },
    )
}
/// `sec` with a translated title and nothing beside it.
pub fn sect(title: &str, body: &str, k: &str) -> String {
    sec(&t(title), body, "", k)
}
pub fn cols(inner: impl Display) -> String {
    format!("<div class=\"ipp-cols\">{inner}</div>")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tags_leave_the_title() {
        assert_eq!(strip_tags("a ↔ <a href=\"x\">b</a> < c <> d"), "a ↔ b  d");
        assert_eq!(strip_tags("5 < 6"), "5 < 6");
        assert_eq!(strip_tags("<>x"), "<>x");
    }
    #[test]
    fn cuts_at_characters() {
        assert_eq!(cut("çğış", 2), "çğ");
        assert_eq!(cut("ab", 5), "ab");
    }
}
