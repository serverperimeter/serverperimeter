//! Click-to-sort for tables: every `.tbl` in a container sorts by the clicked heading (again: reversed, third: first order).
//! Values are read from the text of the cells: numbers as the panel's language writes them (1.234,5 / 1,234.5), %, spans
//! (sn/dk/sa/g or s/min/h/d), sizes (B/KB/MB/GB), dates (dd/mm hh:mm).
//! The order survives a redraw: a MutationObserver applies it again.
//! Tables that sort themselves (th[data-psort], th[data-c], th[data-sort]) and those with a single row are left alone.
use crate::prelude::*;
use std::cmp::Ordering;
use std::collections::HashMap;
use web_sys::{HtmlTableElement, HtmlTableRowElement, HtmlTableSectionElement};

// ---------------------------------------------------------------- values (no browser needed)
pub struct Format {
    group: String,
    dec: String,
    /// Lower-case name, factor, is a time span.
    units: Vec<(String, f64, bool)>,
    /// What stands before the span in "vor 5 min"; "" where the word follows.
    ago: String,
}
#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Num(f64),
    Text(String),
}
impl Format {
    /// `spans`: names of second, minute, hour, day and the long names of a day.
    pub fn new(group: &str, dec: &str, spans: &[(&str, f64)], ago: &str) -> Format {
        let fixed = [("b", 1.0), ("kb", 1024.0), ("mb", 1_048_576.0), ("gb", 1_073_741_824.0), ("tb", 1_099_511_627_776.0)];
        let mut units: Vec<(String, f64, bool)> = fixed.iter().map(|x| (x.0.into(), x.1, false)).collect();
        units.push(("ms".into(), 0.001, true));
        units.extend(spans.iter().map(|x| (x.0.trim().to_lowercase(), x.1, true)));
        Format { group: group.into(), dec: dec.into(), units, ago: ago.trim().to_lowercase() }
    }
    fn unit(&self, name: &str) -> Option<(f64, bool)> {
        let n = name.to_lowercase();
        self.units.iter().find(|u| u.0 == n).map(|u| (u.1, u.2))
    }
}

/// Takes exactly `n` digits off the front.
fn digits(s: &str, n: usize) -> Option<(f64, &str)> {
    let d = s.get(..n).filter(|d| d.bytes().all(|b| b.is_ascii_digit()))?;
    Some((d.parse().ok()?, &s[n..]))
}
/// "30/11 21:26", "30.11.2026 21:26:05", "30/11/2026, 21:26", "30.11., 21:26", "30.11.2026" as a number that grows with time.
fn date(s: &str) -> Option<f64> {
    let (d, s) = digits(s, 2)?;
    let (mo, mut s) = digits(s.strip_prefix(['/', '.'])?, 2)?;
    let mut y = None;
    if let Some(r) = s.strip_prefix(['/', '.']) {
        // German closes a date without a year with a dot
        match digits(r, 4) {
            Some((v, rest)) => (y, s) = (Some(v), rest),
            None => s = r,
        }
    }
    let whole = |time: f64| y.unwrap_or(2000.0) * 1e10 + mo * 1e8 + d * 1e6 + time;
    if y.is_some() && s.is_empty() {
        return Some(whole(0.0));
    }
    let s = s.strip_prefix(',').unwrap_or(s);
    let r = s.trim_start();
    if r.len() == s.len() {
        return None;
    }
    let (h, r) = digits(r, 2)?;
    let (mi, r) = digits(r.strip_prefix(':')?, 2)?;
    let sec = r.strip_prefix(':').and_then(|r| digits(r, 2)).map_or(0.0, |x| x.0);
    Some(whole(h * 1e4 + mi * 100.0 + sec))
}
/// Number at the start of `s` and what follows it.
fn number<'a>(s: &'a str, f: &Format) -> Option<(f64, &'a str)> {
    let (neg, body) = match s.strip_prefix(['-', '+']) {
        Some(r) => (s.starts_with('-'), r),
        None => (false, s),
    };
    let mut plain = String::new();
    let (mut at, mut end) = (0, 0);
    while let Some(c) = body[at..].chars().next() {
        if c.is_ascii_digit() {
            plain.push(c);
            at += 1;
            end = at;
        } else if !f.group.is_empty() && body[at..].starts_with(&f.group) {
            at += f.group.len();
        } else {
            break;
        }
    }
    if end == 0 {
        return None;
    }
    if let Some(r) = body[end..].strip_prefix(f.dec.as_str()) {
        let n = r.bytes().take_while(u8::is_ascii_digit).count();
        if n > 0 {
            plain.push('.');
            plain.push_str(&r[..n]);
            end += f.dec.len() + n;
        }
    }
    let v: f64 = plain.parse().ok()?;
    Some((if neg { -v } else { v }, &body[end..]))
}
/// Value of a cell; `None` when it is empty or a dash.
pub fn parse(text: &str, f: &Format) -> Option<Val> {
    let t = text.trim();
    if t.is_empty() || t == "—" || t == "-" {
        return None;
    }
    if let Some(n) = date(t) {
        return Some(Val::Num(n));
    }
    let text = || Some(Val::Text(t.to_lowercase()));
    // 1.2.3.4 is no number, even where the dot groups thousands
    let word = t.split_whitespace().next().unwrap_or("");
    if word.split('/').next().is_some_and(|w| w.parse::<std::net::Ipv4Addr>().is_ok()) {
        return text();
    }
    let mut s = t;
    if !f.ago.is_empty() && s.get(..f.ago.len()).is_some_and(|p| p.to_lowercase() == f.ago) {
        s = s[f.ago.len()..].trim_start();
    }
    let s = s.trim_start_matches(['~', '≥', '≤', '<', '>', '%', '+']).trim_start();
    let Some((mut n, rest)) = number(s, f) else { return text() };
    // "21:26" or "2026-11-30" only begins with a number
    if rest.chars().next().is_some_and(|c| !(c.is_whitespace() || c.is_alphanumeric() || matches!(c, '_' | '%' | '×'))) {
        return text();
    }
    let mut words = rest.split_whitespace();
    if let Some((mut factor, span)) = words.next().and_then(|u| f.unit(u)) {
        n *= factor;
        // "2 h 5 min"
        while span {
            let Some(v) = words.next().filter(|w| w.bytes().all(|b| b.is_ascii_digit())).and_then(|w| w.parse::<f64>().ok()) else { break };
            match words.next().and_then(|u| f.unit(u)) {
                Some((x, true)) if x < factor => {
                    n += v * x;
                    factor = x;
                }
                _ => break,
            }
        }
    }
    Some(Val::Num(n))
}
/// Numbers first, then text, empty cells last.
fn order(a: &Option<Val>, b: &Option<Val>, text: impl Fn(&str, &str) -> Ordering) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (None, _) => Ordering::Greater,
        (_, None) => Ordering::Less,
        (Some(Val::Num(a)), Some(Val::Num(b))) => a.total_cmp(b),
        (Some(Val::Num(_)), _) => Ordering::Less,
        (_, Some(Val::Num(_))) => Ordering::Greater,
        (Some(Val::Text(a)), Some(Val::Text(b))) => text(a, b),
    }
}

// ---------------------------------------------------------------- tables
thread_local! {
    static FORMAT: Rc<Format> = Rc::new(page_format());
}
fn page_format() -> Format {
    let (group, dec) = separators();
    let mut spans: Vec<(String, f64)> = [("s", 1.0), ("min", 60.0), ("h", 3600.0), ("d", 86400.0)].iter().map(|x| (unit(x.0), x.1)).collect();
    for n in [1, 2] {
        spans.push((tf("core.unit.days", &[("n", &n)]).chars().filter(|c| !c.is_ascii_digit() && !c.is_whitespace()).collect(), 86400.0));
    }
    let spans: Vec<(&str, f64)> = spans.iter().map(|x| (x.0.as_str(), x.1)).collect();
    let ago = t("core.time.ago");
    Format::new(&group, &dec, &spans, ago.split("{v}").next().unwrap_or(""))
}

#[derive(Clone, Copy)]
struct Sort {
    col: usize,
    desc: bool,
    turned: bool,
}
fn items(c: web_sys::HtmlCollection) -> Vec<HtmlElement> {
    (0..c.length()).filter_map(|i| c.item(i)).map(|e| e.unchecked_into()).collect()
}
fn cells(row: &HtmlElement) -> Vec<HtmlElement> {
    items(row.unchecked_ref::<HtmlTableRowElement>().cells())
}
fn cell_val(td: Option<&HtmlElement>, f: &Format) -> Option<Val> {
    let td = td?;
    parse(&td.attr("data-sortv").unwrap_or_else(|| td.inner_text()), f)
}
/// Heading cells, body and its rows of a table that may be sorted here.
struct Parts {
    heads: Vec<HtmlElement>,
    body: HtmlTableSectionElement,
    rows: Vec<HtmlElement>,
}
fn parts(table: &HtmlElement) -> Option<Parts> {
    let tb: &HtmlTableElement = table.dyn_ref()?;
    let head = tb.t_head()?;
    if head.q("[data-psort],[data-c],[data-sort]").is_some() {
        return None;
    }
    let body: HtmlTableSectionElement = tb.t_bodies().item(0)?.unchecked_into();
    let rows = items(body.rows());
    if rows.len() < 2 {
        return None;
    }
    let first: HtmlElement = head.rows().item(0)?.unchecked_into();
    Some(Parts { heads: cells(&first), body, rows })
}
fn key_of(table: &HtmlElement, p: &Parts) -> String {
    let title = table.up(".panel").and_then(|x| x.q("h3, h4")).map(|h| h.get_txt().trim().to_string()).unwrap_or_default();
    let heads: Vec<String> = p.heads.iter().map(|c| c.get_txt().trim().to_string()).collect();
    format!("{title}::{}", heads.join("|"))
}
fn index(row: &HtmlElement) -> i64 {
    row.data("tsi").parse().unwrap_or(0)
}
fn apply(p: &Parts, sort: Option<Sort>) {
    for th in &p.heads {
        th.cls("ts-th", true);
        th.cls("sorted", false);
        th.unset("data-dir");
    }
    let Some(st) = sort else { return };
    let Some(th) = p.heads.get(st.col) else { return };
    th.cls("sorted", true);
    th.set_data("dir", if st.desc { "▼" } else { "▲" });
    let f = FORMAT.with(Rc::clone);
    let mut rows: Vec<(Option<Val>, i64, &HtmlElement)> = p
        .rows
        .iter()
        .filter(|r| r.q("td[colspan]").is_none())
        .filter_map(|r| cells(r).get(st.col).map(|td| (cell_val(Some(td), &f), index(r), r)))
        .collect();
    let by = |a: &(Option<Val>, i64, &HtmlElement), b: &(Option<Val>, i64, &HtmlElement)| {
        let o = order(&a.0, &b.0, collate);
        (if st.desc { o.reverse() } else { o }).then(a.1.cmp(&b.1))
    };
    // moving rows wakes the observer: rows that are in order already stay where they are
    if rows.is_sorted_by(|a, b| by(a, b) != Ordering::Greater) {
        return;
    }
    rows.sort_by(by);
    for r in rows {
        let _ = p.body.append_child(r.2);
    }
}

type Sorts = Rc<RefCell<HashMap<String, Sort>>>;
fn scan(root: &HtmlElement, sorts: &Sorts) {
    for table in root.qa("table.tbl") {
        let Some(p) = parts(&table) else { continue };
        for (i, r) in p.rows.iter().enumerate() {
            if !r.has_data("tsi") {
                r.set_data("tsi", &i.to_string());
            }
        }
        let st = sorts.borrow().get(&key_of(&table, &p)).copied();
        apply(&p, st);
    }
}
fn click(root: &HtmlElement, sorts: &Sorts, e: &Event) -> Option<()> {
    let th = e.hit("th")?;
    if e.hit("a,button,input,select,label").is_some() {
        return None;
    }
    let table = th.up("table.tbl").filter(|t| root.contains(Some(t)))?;
    let p = parts(&table)?;
    let col = p.heads.iter().position(|h| *h == th)?;
    let key = key_of(&table, &p);
    let old = sorts.borrow().get(&key).copied();
    let new = match old {
        Some(s) if s.col == col && !s.turned => Some(Sort { col, desc: !s.desc, turned: true }),
        Some(s) if s.col == col => None,
        _ => {
            let f = FORMAT.with(Rc::clone);
            let sample = p.rows.iter().find_map(|r| cell_val(cells(r).get(col), &f));
            Some(Sort { col, desc: matches!(sample, Some(Val::Num(_))), turned: false })
        }
    };
    match new {
        Some(s) => {
            sorts.borrow_mut().insert(key, s);
        }
        None => {
            sorts.borrow_mut().remove(&key);
            let mut rows = p.rows.clone();
            rows.sort_by_key(index);
            for r in &rows {
                let _ = p.body.append_child(r);
            }
        }
    }
    apply(&p, new);
    Some(())
}

pub fn enable_sort(root: &HtmlElement) {
    let sorts = Sorts::default();
    let (r, s) = (root.clone(), sorts.clone());
    root.on("click", move |e| {
        click(&r, &s, &e);
    });
    let (r, s) = (root.clone(), sorts.clone());
    let later = RafOnce::new(move || scan(&r, &s));
    super::frame::observe(root, move || later.call());
    scan(root, &sorts);
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tr() -> Format {
        Format::new(".", ",", &[("sn", 1.0), ("dk", 60.0), ("sa", 3600.0), ("g", 86400.0), ("gün", 86400.0)], "")
    }
    fn en() -> Format {
        Format::new(",", ".", &[("s", 1.0), ("min", 60.0), ("h", 3600.0), ("d", 86400.0), ("day", 86400.0), ("days", 86400.0)], "")
    }
    fn de() -> Format {
        Format::new(".", ",", &[("s", 1.0), ("min", 60.0), ("h", 3600.0), ("d", 86400.0), ("Tag", 86400.0), ("Tage", 86400.0)], "vor ")
    }
    fn n(s: &str, f: Format) -> f64 {
        match parse(s, &f) {
            Some(Val::Num(n)) => n,
            v => panic!("{s}: {v:?}"),
        }
    }
    fn is_text(s: &str, f: Format) {
        assert_eq!(parse(s, &f), Some(Val::Text(s.to_lowercase())));
    }

    #[test]
    fn numbers_of_each_language() {
        assert_eq!(n("1.234.567,5", tr()), 1_234_567.5);
        assert_eq!(n("1.234,5", de()), 1234.5);
        assert_eq!(n("1,234.5", en()), 1234.5);
        assert_eq!(n("-12", en()), -12.0);
        assert_eq!(n("1.234 istek", tr()), 1234.0);
        assert_eq!(n("≥ 50", en()), 50.0);
    }
    #[test]
    fn percent_and_factor() {
        assert_eq!(n("12,3%", tr()), 12.3);
        assert_eq!(n("%12,3", tr()), 12.3);
        assert_eq!(n("<0.1%", en()), 0.1);
        assert_eq!(n("3,5×", de()), 3.5);
    }
    #[test]
    fn spans() {
        assert_eq!(n("5 dk önce", tr()), 300.0);
        assert_eq!(n("3 gün önce", tr()), 259_200.0);
        assert_eq!(n("2 sa 5 dk", tr()), 7500.0);
        assert_eq!(n("250 ms", tr()), 0.25);
        assert_eq!(n("1,5 sn", tr()), 1.5);
        assert_eq!(n("2 days ago", en()), 172_800.0);
        assert_eq!(n("4 d 2 h", en()), 352_800.0);
        assert_eq!(n("vor 5 min", de()), 300.0);
        assert_eq!(n("vor 2 Tage", de()), 172_800.0);
        // the second number has no unit of its own
        assert_eq!(n("5 min 20 requests", en()), 300.0);
    }
    #[test]
    fn sizes() {
        assert_eq!(n("1,5 KB", tr()), 1536.0);
        assert!(n("1.1 GB", en()) > n("900 MB", en()));
        assert!(n("1 TB", en()) > n("900 GB", en()));
    }
    #[test]
    fn dates_grow_with_time() {
        assert!(n("01.12 00:10", tr()) > n("30.11 21:26", tr()));
        assert!(n("01/12, 00:10:00", en()) > n("30/11, 21:26:05", en()));
        assert!(n("01.12., 00:10", de()) > n("30.11., 21:26", de()));
        assert!(n("01.01.2027 00:00", tr()) > n("31.12.2026 23:59:59", tr()));
        assert!(n("01/01/2027, 00:00:00", en()) > n("31/12/2026, 23:59:59", en()));
        assert!(n("01.01.2027, 00:00", de()) > n("31.12.2026, 23:59", de()));
        assert!(n("01.12.2026", tr()) > n("30.11.2026", tr()));
        assert!(n("30/11, 21:26:06", en()) > n("30/11, 21:26:05", en()));
    }
    #[test]
    fn text_stays_text() {
        for s in ["ornek.com", "21:26:05", "2026-11-30", "1.2.3.4", "10.0.0.0/8", "10.100.200.100"] {
            is_text(s, tr());
        }
        is_text("von hand", de());
        for s in ["", "  ", "—", "-"] {
            assert_eq!(parse(s, &en()), None);
        }
    }
    #[test]
    fn order_of_mixed_cells() {
        let v = |s| parse(s, &en());
        let o = |a, b| order(&v(a), &v(b), str::cmp);
        assert_eq!(o("5", "abc"), Ordering::Less);
        assert_eq!(o("—", "abc"), Ordering::Greater);
        assert_eq!(o("9", "10"), Ordering::Less);
        assert_eq!(o("", "—"), Ordering::Equal);
    }
}
