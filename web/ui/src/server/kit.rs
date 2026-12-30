//! Small helpers of the server screens: markup joined from parts, texts with named values, requests side by side.
use crate::prelude::*;
use std::future::poll_fn;
use std::pin::Pin;
use std::task::Poll;

/// A piece of markup or of a text. In markup (`put`) a JSON value is escaped; everything else goes in as it is.
pub trait Part {
    fn put(&self, o: &mut String);
    /// Plain text, for `tx!`.
    fn arg(&self) -> String {
        let mut s = String::new();
        self.put(&mut s);
        s
    }
}
impl Part for str {
    fn put(&self, o: &mut String) {
        o.push_str(self)
    }
}
impl Part for String {
    fn put(&self, o: &mut String) {
        o.push_str(self)
    }
}
impl Part for Value {
    fn put(&self, o: &mut String) {
        o.push_str(&ev(self))
    }
    fn arg(&self) -> String {
        self.text()
    }
}
impl<T: Part + ?Sized> Part for &T {
    fn put(&self, o: &mut String) {
        (**self).put(o)
    }
    fn arg(&self) -> String {
        (**self).arg()
    }
}
macro_rules! shown { ($($t:ty)*) => { $(impl Part for $t { fn put(&self, o: &mut String) { o.push_str(&self.to_string()) } })* } }
shown!(i32 i64 u32 usize f64);

/// Joins its parts into one string: `h!["<b>", v.g("name"), "</b>"]`.
macro_rules! h {
    ($($x:expr),* $(,)?) => {{
        let mut s = String::new();
        $($crate::server::kit::Part::put(&$x, &mut s);)*
        s
    }};
}
/// `tf` with named values: `tx!("ns.key", n = 5, v = name)`.
macro_rules! tx {
    ($k:expr $(, $n:ident = $v:expr)* $(,)?) => {
        crate::i18n::tf($k, &[$((stringify!($n), &$crate::server::kit::Part::arg(&$v) as &dyn std::fmt::Display)),*])
    };
}
pub(crate) use {h, tx};

pub fn when(on: bool, f: impl FnOnce() -> String) -> String {
    if on { f() } else { String::new() }
}
pub fn pick(on: bool, s: &'static str) -> &'static str {
    if on { s } else { "" }
}
/// `s`, or `alt` when it is empty.
pub fn or(s: String, alt: impl FnOnce() -> String) -> String {
    if s.is_empty() { alt() } else { s }
}
pub fn each(l: &[Value], f: impl FnMut(&Value) -> String) -> String {
    l.iter().map(f).collect()
}
pub fn joined<T>(l: impl IntoIterator<Item = T>, sep: &str, f: impl FnMut(T) -> String) -> String {
    l.into_iter().map(f).collect::<Vec<_>>().join(sep)
}
/// Plain texts of a list with a separator.
pub fn list(v: &Value, sep: &str) -> String {
    joined(v.arr(), sep, Jx::text)
}
/// The first `n` characters.
pub fn cut(s: &str, n: usize) -> &str {
    s.char_indices().nth(n).map_or(s, |(i, _)| &s[..i])
}
/// `Math.round`
pub fn round(v: f64) -> f64 {
    (v + 0.5).floor()
}
pub fn max_of(l: impl IntoIterator<Item = f64>, floor: f64) -> f64 {
    l.into_iter().fold(floor, f64::max)
}
pub fn has_text(l: &Value, s: &str) -> bool {
    l.arr().iter().any(|x| x.s() == s)
}
/// Adds the text, or takes it out when it is there.
pub fn flip(l: &mut Vec<String>, k: &str) {
    match l.iter().position(|x| x == k) {
        Some(i) => {
            l.remove(i);
        }
        None => l.push(k.into()),
    }
}
/// `<option>`s; the current one is selected.
pub fn options<V: ToString>(l: &[(V, String)], cur: impl ToString) -> String {
    let cur = cur.to_string();
    joined(l, "", |(v, l)| {
        let v = v.to_string();
        h!["<option value=\"", v, "\"", pick(v == cur, " selected"), ">", l, "</option>"]
    })
}
/// Buttons of a `.seg` with `data-<attr>`; the current one is "on".
pub fn seg<V: ToString>(attr: &str, l: &[(V, String)], cur: impl ToString) -> String {
    let cur = cur.to_string();
    joined(l, "", |(v, l)| {
        let v = v.to_string();
        h!["<button type=\"button\" data-", attr, "=\"", v, "\"", pick(v == cur, " class=\"on\""), ">", l, "</button>"]
    })
}
/// An address that opens the address panel.
pub fn ipl(ip: &Value) -> String {
    h!["<span class=\"ipl mono\" data-ip=\"", ip, "\" role=\"button\" tabindex=\"0\">", ip, "</span>"]
}
/// Table head: a text starting with "#" is a column of numbers.
pub fn thead(cols: &[&str]) -> String {
    let c = joined(cols, "", |c| match c.strip_prefix('#') {
        Some(c) => h!["<th class=\"num\">", c, "</th>"],
        None => h!["<th>", c, "</th>"],
    });
    h!["<thead><tr>", c, "</tr></thead>"]
}
pub fn empty(text: &str) -> String {
    h!["<div class=\"empty\">", text, "</div>"]
}
/// `text` is plain.
pub fn failed(text: &str) -> String {
    h!["<div class=\"empty err\">", esc(text), "</div>"]
}
/// Points of a `<polyline>`; `y` gives the height of a value.
pub fn points(v: &[f64], w: f64, y: impl Fn(f64) -> f64) -> String {
    let n = (v.len().max(2) - 1) as f64;
    joined(v.iter().enumerate(), " ", |(i, v)| format!("{:.1},{:.1}", i as f64 * w / n, y(*v)))
}

/// Runs a job; a failure becomes a toast.
pub fn run(f: impl Future<Output = Res<()>> + 'static) {
    spawn(async {
        if let Err(e) = f.await {
            toast_err(&e.message)
        }
    })
}
/// Runs a job whose failure nobody has to see.
pub fn quiet(f: impl Future<Output = Res<()>> + 'static) {
    spawn(async {
        let _ = f.await;
    })
}
/// `Promise.allSettled`
pub async fn join<T: 'static>(l: Vec<Pin<Box<dyn Future<Output = T>>>>) -> Vec<T> {
    let mut l: Vec<_> = l.into_iter().map(|f| (f, None)).collect();
    poll_fn(move |cx| {
        let mut ready = true;
        for (f, out) in &mut l {
            if out.is_none() {
                match f.as_mut().poll(cx) {
                    Poll::Ready(v) => *out = Some(v),
                    Poll::Pending => ready = false,
                }
            }
        }
        if ready { Poll::Ready(l.iter_mut().filter_map(|x| x.1.take()).collect()) } else { Poll::Pending }
    })
    .await
}
/// POST to an address that reports a failure in `err`.
pub async fn post_err(path: &str, body: &Value) -> Res {
    let d = post(path, body).await?;
    if d.g("err").on() {
        return Err(ApiError { message: d.g("err").text(), status: 200, data: d });
    }
    Ok(d)
}
/// A number as JS sends it: 5, not 5.0.
pub fn num(v: f64) -> Value {
    if v.fract() == 0.0 && v.abs() < 9e15 { json!(v as i64) } else { json!(v) }
}
/// Number in a field; 0 when it is empty or no number.
pub fn num_of(e: &HtmlElement) -> f64 {
    e.val().trim().parse().unwrap_or(0.0)
}
pub fn fail(message: String) -> ApiError {
    ApiError { message, status: 0, data: Value::Null }
}
/// `&key=value`, or nothing for an empty value.
pub fn and(key: &str, v: &str) -> String {
    when(!v.is_empty(), || format!("&{key}={}", encode(v)))
}

/// The user is typing or choosing inside `e`: a refresh on the timer must not replace the field.
pub fn typing_in(e: &HtmlElement) -> bool {
    document().active_element().is_some_and(|a| a.is("input,select,textarea") && e.contains(Some(&a)))
}
pub fn smooth_to(e: &HtmlElement, start: bool) {
    let o = web_sys::ScrollIntoViewOptions::new();
    o.set_behavior(web_sys::ScrollBehavior::Smooth);
    if start {
        o.set_block(web_sys::ScrollLogicalPosition::Start);
    }
    e.scroll_into_view_with_scroll_into_view_options(&o);
}
pub fn top_of(e: &HtmlElement) -> f64 {
    e.get_bounding_client_rect().top()
}
/// Replaces the content of `e`; neither the page nor its other parts move while it is empty.
pub fn swap_html(e: &HtmlElement, html: &str, after: impl FnOnce()) {
    let y = window().scroll_y().unwrap_or(0.0);
    e.css("min-height", &format!("{}px", e.offset_height()));
    e.html(html);
    after();
    e.css("min-height", "");
    if (window().scroll_y().unwrap_or(0.0) - y).abs() > 1.0 {
        window().scroll_to_with_x_and_y(0.0, y);
    }
}
pub fn drag(e: &Event) -> Option<web_sys::DataTransfer> {
    e.unchecked_ref::<web_sys::DragEvent>().data_transfer()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn values_are_escaped_in_markup() {
        assert_eq!(h!["<b>", json!("<i>"), "</b>", 5, json!(null), 1.5], "<b>&lt;i&gt;</b>51.5");
    }
    #[test]
    fn cuts_whole_characters() {
        assert_eq!(cut("şüğ", 2), "şü");
        assert_eq!(cut("ab", 5), "ab");
    }
}
