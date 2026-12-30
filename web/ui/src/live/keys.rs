//! Shortcuts of the live log. Not in text fields, not while a dialog or menu is open, not on other buttons.
use super::screen::{keys_ready, run_key, view_size};
use super::state::Dom;
use crate::prelude::*;

const TYPING: &str = "input:not([type=\"checkbox\"]):not([type=\"radio\"]), textarea, select, [contenteditable]";
const NATIVE: &str = "button, a[href], summary, input, [role=\"button\"], [role=\"menuitem\"]";

/// `native`: the focus is on something that uses keys itself; `in_log`: in the table, or nowhere.
fn action(key: &str, repeat: bool, native: bool, in_log: bool) -> Option<(&'static str, i64)> {
    Some(match key {
        "/" => ("search", 0),
        "?" => ("help", 0),
        _ if !in_log => return None,
        "ArrowDown" => ("move", 1),
        "ArrowUp" => ("move", -1),
        "PageDown" => ("move", 10),
        "PageUp" => ("move", -10),
        "Escape" => ("clear", 0),
        _ if native => return None,
        "Enter" => ("open", 0),
        " " => ("pause", 0),
        _ if repeat => return None,
        "b" | "B" => ("ban", 0),
        "w" | "W" => ("allow", 0),
        _ => return None,
    })
}
pub fn wire(d: &Dom) {
    let wrap = d.wrap.clone();
    listen(&document(), "keydown", move |e| {
        if e.default_prevented() || !keys_ready() {
            return;
        }
        let k = e.kbd();
        let el = e.target_el().unwrap_or_else(body);
        if k.ctrl_key() || k.meta_key() || k.alt_key() || el.up(TYPING).is_some() {
            return;
        }
        let r = wrap.get_bounding_client_rect();
        let in_view = r.top() < view_size().1 - 80.0 && r.bottom() > 80.0;
        let in_log = wrap.contains(Some(&el)) || (el == body() && in_view);
        if let Some((name, by)) = action(&k.key(), k.repeat(), el.up(NATIVE).is_some(), in_log) {
            if run_key(name, by) {
                e.prevent_default()
            }
        }
    })
}
pub fn dialog() {
    let space = t("liverow.keys.space");
    let l = [("↑ ↓", "move"), ("Page Up / Page Down", "page"), ("Enter", "open"), ("B", "ban"), ("W", "allow"), (&space, "pause"), ("/", "search"), ("Esc", "clear"), ("?", "help")];
    let rows = l.map(|(k, n)| format!("<dt><kbd>{}</kbd></dt><dd>{}</dd>", esc(k), t(&format!("liverow.keys.{n}")))).concat();
    open_modal(
        &format!("<h4>{}</h4>\n    <dl class=\"lv-keys\">{rows}</dl>\n    <div class=\"dlg-foot\"><button type=\"button\" class=\"btn\" data-x data-ok>{}</button></div>", t("liverow.keys.title"), t("common.close")),
        "",
    );
}

#[cfg(test)]
mod tests {
    use super::action;
    #[test]
    fn keys() {
        assert_eq!(action("/", false, true, false), Some(("search", 0)));
        assert_eq!(action("ArrowUp", true, true, true), Some(("move", -1)));
        assert_eq!(action("Enter", false, true, true), None);
        assert_eq!(action("b", true, false, true), None);
        assert_eq!(action("B", false, false, true), Some(("ban", 0)));
        assert_eq!(action("b", false, false, false), None);
    }
}
