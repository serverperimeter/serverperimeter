//! What the charts share: messages, names of collecting nodes, tooltips.
use super::tree::{Node, Placed};
use crate::prelude::*;
use futures_channel::oneshot;

pub fn empty_state(el: &HtmlElement, html: &str) {
    el.html(&format!("<div class=\"empty\">{html}</div>"))
}
/// The same for errors (class "err").
pub fn empty_err(el: &HtmlElement, html: &str) {
    el.html(&format!("<div class=\"empty err\">{html}</div>"))
}
/// nodeName(v): shown name of a collecting node; the server sends fixed Turkish values.
pub fn node_name(v: &str) -> String {
    match v {
        "diğer" => t("dash.chart.rest"),
        "(sorgusuz)" => t("dash.chart.no_query"),
        "(parametresiz)" => t("dash.chart.no_params"),
        _ => v.into(),
    }
}
/// Tooltip of the elements with `data-i` inside `svg`.
pub(super) fn tips(svg: &HtmlElement, html: impl Fn(usize) -> Option<String> + 'static) {
    svg.on("mousemove", move |e| match e.hit("[data-i]").and_then(|x| html(x.data("i").parse().ok()?)) {
        Some(h) => tip::show(&h, e.mouse()),
        None => tip::hide(),
    });
    svg.on("mouseleave", |_| tip::hide());
}
/// `{name, value, children}` of the server; a node with children counts only through them.
pub(super) fn node_of(v: &Value) -> Node {
    let children: Vec<Node> = v.g("children").arr().iter().map(node_of).collect();
    Node { name: v.g("name").text(), value: if children.is_empty() { v.g("value").f() } else { 0.0 }, data: Value::Null, children }
}
/// Place above `i` in the tree with the given depth.
pub(super) fn above(l: &[Placed], mut i: usize, depth: usize) -> usize {
    while l[i].depth > depth {
        let Some(p) = l[i].parent else { break };
        i = p;
    }
    i
}
/// First `n` characters.
pub(super) fn head(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}
/// Starts a job at once, so that several run side by side; the receiver gives its result.
pub(super) fn start<T: 'static>(f: impl Future<Output = T> + 'static) -> oneshot::Receiver<T> {
    let (tx, rx) = oneshot::channel();
    spawn(async move {
        let _ = tx.send(f.await);
    });
    rx
}
