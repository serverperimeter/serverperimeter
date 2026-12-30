//! Small helpers of this slice only.
use crate::prelude::*;
use std::future::poll_fn;
use std::pin::pin;
use std::task::Poll;
use wasm_bindgen_futures::JsFuture;

/// Writes its arguments one after the other: `cat!("<b>", te("x"), "</b>")`.
macro_rules! cat {
    ($($x:expr),* $(,)?) => { $crate::shell::kit::written(&[$(&$x as &dyn std::fmt::Display),*]) };
}
pub(crate) use cat;
pub fn written(parts: &[&dyn std::fmt::Display]) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    for p in parts {
        let _ = write!(s, "{p}");
    }
    s
}
/// `f()` when `on`, else nothing.
pub fn when(on: bool, f: impl FnOnce() -> String) -> String {
    if on { f() } else { String::new() }
}
/// `a` or `b`, for class names and attributes.
pub fn pick<'a>(on: bool, a: &'a str, b: &'a str) -> &'a str {
    if on { a } else { b }
}
/// Escaped translation with values.
pub fn tfe(key: &str, p: &[(&str, &dyn std::fmt::Display)]) -> String {
    esc(tf(key, p))
}
pub fn option(value: &str, label: &str, selected: bool) -> String {
    cat!("<option value=\"", esc(value), "\"", pick(selected, " selected", ""), ">", esc(label), "</option>")
}
pub fn loading() -> String {
    cat!("<div class=\"empty\">", te("common.loading"), "</div>")
}
pub fn empty(text: &str) -> String {
    cat!("<div class=\"empty\">", esc(text), "</div>")
}
pub fn failed(text: &str) -> String {
    cat!("<div class=\"empty err\">", esc(text), "</div>")
}

// ---------- the signed-in account ----------
pub fn role() -> String {
    body().data("role")
}
pub fn user() -> String {
    body().data("user")
}
/// The account sees only some sites.
pub fn scoped() -> bool {
    body().data("scoped") == "1"
}

// ---------- waiting for several requests ----------
pub async fn join<A, B>(a: impl Future<Output = A>, b: impl Future<Output = B>) -> (A, B) {
    let (mut a, mut b) = (pin!(a), pin!(b));
    let (mut x, mut y) = (None, None);
    poll_fn(move |cx| {
        if x.is_none() {
            if let Poll::Ready(v) = a.as_mut().poll(cx) {
                x = Some(v)
            }
        }
        if y.is_none() {
            if let Poll::Ready(v) = b.as_mut().poll(cx) {
                y = Some(v)
            }
        }
        if x.is_some() && y.is_some() { x.take().zip(y.take()).map_or(Poll::Pending, Poll::Ready) } else { Poll::Pending }
    })
    .await
}

// ---------- values ----------
pub fn merge(into: &mut Value, from: &Value) {
    match (into.as_object_mut(), from.as_object()) {
        (Some(a), Some(b)) => a.extend(b.iter().map(|(k, v)| (k.clone(), v.clone()))),
        (None, Some(_)) => *into = from.clone(),
        _ => {}
    }
}
/// Number typed into a field: whole ones without ".0", null when it is empty or no number.
pub fn number(s: &str) -> Value {
    match s.trim().parse::<f64>() {
        Ok(n) if n.fract() == 0.0 && n.abs() < 9e15 => (n as i64).into(),
        Ok(n) => n.into(),
        Err(_) => Value::Null,
    }
}
/// Number of a data attribute, as the server wants ids.
pub fn id_of(s: &str) -> Value {
    s.parse::<i64>().map(Value::from).unwrap_or(Value::Null)
}
pub fn list_text(v: &Value, sep: &str) -> String {
    v.arr().iter().map(|x| x.text()).collect::<Vec<_>>().join(sep)
}
pub fn by_id<'a>(l: &'a [Value], id: &str) -> Option<&'a Value> {
    l.iter().find(|x| x.g("id").text() == id)
}

// ---------- page ----------
pub fn active() -> Option<HtmlElement> {
    document().active_element().map(|e| e.unchecked_into())
}
pub fn has_focus(b: &HtmlElement) -> bool {
    active().is_some_and(|a| b.contains(Some(&a)))
}
pub fn prop(e: &HtmlElement, k: &str) -> JsValue {
    js_sys::Reflect::get(e, &k.into()).unwrap_or(JsValue::NULL)
}
/// Field of a form by its name.
pub fn field(form: &HtmlElement, name: &str) -> Option<HtmlElement> {
    form.q(&format!("[name=\"{name}\"]"))
}
pub fn field_val(form: &HtmlElement, name: &str) -> String {
    field(form, name).map(|e| e.val()).unwrap_or_default()
}
pub fn field_on(form: &HtmlElement, name: &str) -> bool {
    field(form, name).is_some_and(|e| e.checked())
}
pub fn reset(form: &HtmlElement) {
    if let Some(f) = form.dyn_ref::<web_sys::HtmlFormElement>() {
        f.reset()
    }
}
/// Selects the text of an input.
pub fn select_input(e: &HtmlElement) {
    if let Some(i) = e.dyn_ref::<HtmlInputElement>() {
        i.select()
    }
}
pub fn show_err(b: &HtmlElement, msg: &str) {
    b.txt(msg);
    b.hide(msg.is_empty());
}
pub fn hash() -> String {
    window().location().hash().unwrap_or_default()
}
pub fn set_url(url: &str) {
    let _ = window().history().and_then(|h| h.replace_state_with_url(&JsValue::NULL, "", Some(url)));
}
pub fn reload_in(ms: i32) {
    after(ms, || {
        let _ = window().location().reload();
    })
}
pub fn open_window(url: &str, target: &str) {
    let _ = window().open_with_url_and_target(url, target);
}
pub fn inner_size() -> (f64, f64) {
    let n = |v: Result<JsValue, JsValue>| v.ok().and_then(|v| v.as_f64()).unwrap_or(0.0);
    (n(window().inner_width()), n(window().inner_height()))
}
/// The element is laid out (not hidden, not inside something hidden).
pub fn laid_out(e: &HtmlElement) -> bool {
    e.get_client_rects().length() > 0
}
/// Copies to the clipboard; false when the browser does not allow it.
pub async fn copy(text: &str) -> bool {
    let c = window().navigator().clipboard();
    // missing on plain http
    if AsRef::<JsValue>::as_ref(&c).is_undefined() {
        return false;
    }
    JsFuture::from(c.write_text(text)).await.is_ok()
}
pub fn select_text(e: &HtmlElement) {
    if let Ok(Some(s)) = window().get_selection() {
        let _ = s.select_all_children(e);
    }
}

/// `Intl.supportedValuesOf('timeZone')`
fn intl_zones() -> Option<Vec<String>> {
    let intl = js_sys::Reflect::get(&js_sys::global(), &"Intl".into()).ok()?;
    let f: js_sys::Function = js_sys::Reflect::get(&intl, &"supportedValuesOf".into()).ok()?.dyn_into().ok()?;
    let l: js_sys::Array = f.call1(&intl, &"timeZone".into()).ok()?.dyn_into().ok()?;
    Some(l.iter().filter_map(|z| z.as_string()).collect())
}
/// Options of a time zone list: the chosen one, the server's, then the rest (`fallback` where the browser has no list).
pub fn zone_options(sel: &str, server: &str, fallback: &[&str]) -> String {
    let mut l = vec![sel.to_string()];
    if server != sel {
        l.push(server.into());
    }
    let rest = intl_zones().unwrap_or_else(|| fallback.iter().map(|z| z.to_string()).collect());
    l.extend(rest.into_iter().filter(|z| z != sel && z != server));
    l.iter().map(|z| cat!("<option", pick(z == sel, " selected", ""), ">", esc(z), "</option>")).collect()
}
/// Options of a language list.
pub fn lang_options(langs: &[String], sel: &str) -> String {
    langs.iter().map(|c| option(c, &crate::i18n::lang_name(c), c == sel)).collect()
}
