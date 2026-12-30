//! The live log: flow summary and tables on top, the log below it.
//! `stream` feeds everything from the socket; `screen` is the tab; the rest are its parts.
use crate::prelude::*;

pub(crate) mod actions;
mod alerts;
mod bulk;
mod card;
pub(crate) mod controls;
mod detail;
mod emergency;
mod export;
mod feed;
mod filter;
mod flow;
mod flow_chart;
mod flow_data;
mod flow_heat;
mod flow_math;
mod flow_tv;
mod grid;
mod keys;
pub(crate) mod look;
mod marks;
mod pattern;
mod place;
mod play;
mod pops;
mod query;
mod quick;
mod range;
mod replay;
mod report;
mod rows;
mod saved;
mod screen;
mod seconds;
mod side;
mod signs;
pub(crate) mod state;
mod stream;
mod table;
mod tables;
mod tables_cluster;
mod tables_ip;
mod tables_logic;
mod tables_views;
pub(crate) mod template;
mod watch;
mod why;
mod win;

pub(crate) use screen::Live;

/// live/actions.js bulkBan: pairs of (address, its network; "" when unknown)
pub fn bulk_ban(list: Vec<(String, String)>, title: String) {
    bulk::bulk_ban(list.into_iter().map(|(ip, asn)| bulk::Pick { ip, asn, bv: false }).collect(), &title)
}
/// live/query.js susOf(ev): suspicion keys of an event
pub fn sus_of(ev: &Value) -> Vec<String> {
    signs::signs(ev).into_iter().map(String::from).collect()
}
/// Listens to the stream (sound and browser notifications work without opening the tab). Call before `ws::start`.
pub fn start() {
    stream::start()
}

// ---------- small helpers of this directory ----------
/// Text with a number in it: `{n}` chooses the plural, `{v}` is the number as it is written.
pub(crate) fn tn(key: &str, n: usize) -> String {
    tf(key, &[("n", &n), ("v", &fmt(n))])
}
/// `s` cut to `n` characters, the last one an ellipsis.
fn cut(s: &str, n: usize) -> String {
    match s.char_indices().nth(n) {
        None => s.into(),
        Some(_) => s.chars().take(n - 1).chain(['…']).collect(),
    }
}
/// A regular expression from data; the error is the browser's text.
fn regex(src: &str, flags: &str) -> Result<js_sys::RegExp, String> {
    let ctor = js_sys::Reflect::get(&js_sys::global(), &"RegExp".into()).map_err(|_| String::new())?;
    js_sys::Reflect::construct(ctor.unchecked_ref::<js_sys::Function>(), &js_sys::Array::of2(&src.into(), &flags.into()))
        .map(|r| r.unchecked_into())
        .map_err(|e| e.dyn_ref::<js_sys::Error>().map(|e| String::from(e.message())).unwrap_or_default())
}
/// Click on a part of `root`, when it is there.
pub(crate) fn click(root: &HtmlElement, sel: &str, f: impl Fn() + 'static) {
    if let Some(b) = root.q(sel) {
        b.on("click", move |_| f())
    }
}
fn active() -> Option<Element> {
    document().active_element()
}
fn focus_still(e: &HtmlElement) {
    let o = web_sys::FocusOptions::new();
    o.set_prevent_scroll(true);
    let _ = e.focus_with_options(&o);
}
fn is_true(v: &Value) -> bool {
    v == &Value::Bool(true)
}
fn is_false(v: &Value) -> bool {
    v == &Value::Bool(false)
}

/// Opens the form for a user agent rule that starts from a part of the user agent.
async fn ua_rule(value: String, note: &str) {
    crate::ua::policy_dialog(crate::ua::Policy {
        op: "add".into(),
        scope: "contains".into(),
        value,
        edit_value: true,
        action: "deny".into(),
        note: note.into(),
        title: t("live.msg.ua_rule_title"),
        ..Default::default()
    })
    .await;
}
