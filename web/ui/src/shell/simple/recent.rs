//! "Done in the last 24 hours": rules, allowances and changes of the global mode made by people; a sentence and a button each.
use super::super::settings::{focus_row, focused_row, mark_undone, sentence_html, undo_cell, undo_entry};
use super::*;

#[derive(Default)]
struct S {
    el: Option<HtmlElement>,
    items: Vec<Value>,
    seq: u64,
}
thread_local! {
    static S_: RefCell<S> = RefCell::default();
}
fn list() -> Option<HtmlElement> {
    S_.with_borrow(|s| s.el.clone())
}

pub fn mount(el: &HtmlElement) {
    el.html(&cat!(
        "<div class=\"panel au-recent\"><div class=\"ph wrap\"><h3>",
        te("audit.recent.title"),
        "</h3><span class=\"hint\">",
        te("audit.recent.sub"),
        "</span></div><div data-list>",
        loading(),
        "</div></div>"
    ));
    let bx = el.must("[data-list]");
    bx.on("click", |e| {
        if let Some(b) = e.hit("[data-undo]") {
            spawn(undo(b.data("undo")))
        }
    });
    S_.with_borrow_mut(|s| s.el = Some(bx));
}
async fn undo(id: String) {
    let Some(it) = S_.with_borrow(|s| by_id(&s.items, &id).cloned()) else { return };
    if !undo_entry(&it).await {
        return;
    }
    S_.with_borrow_mut(|s| {
        // an answer that was on its way before the undo must not bring the old state back
        s.seq += 1;
        mark_undone(&mut s.items, &id)
    });
    paint();
    if let Some(e) = list().and_then(|b| b.q(&format!("[data-state=\"{id}\"]"))) {
        e.focus_()
    }
}
fn paint() {
    let Some(bx) = list() else { return };
    let row = |it: &Value| {
        cat!(
            "<li class=\"",
            pick(it.g("undone").on(), "au-undone", ""),
            "\"><div class=\"au-line\"><span class=\"au-text\">",
            sentence_html(it),
            "</span> <span class=\"mut\" title=\"",
            esc(dtfull(it.g("ts"))),
            "\">· ",
            esc(ago(it.g("ts"))),
            "</span></div>",
            undo_cell(it),
            "</li>"
        )
    };
    let rows = S_.with_borrow(|s| s.items.iter().map(row).collect::<String>());
    let at = focused_row(&bx);
    bx.html(&if rows.is_empty() { empty(&t("audit.recent.empty")) } else { cat!("<ul class=\"s-list\">", rows, "</ul>") });
    focus_row(&bx, at);
}
pub async fn refresh() {
    let seq = S_.with_borrow_mut(|s| {
        s.seq += 1;
        s.seq
    });
    let from = (now().floor() as i64 - 86400).to_string();
    let r = api(&format!("/api/audit{}", qs(&[("group", "rule,allow,mode"), ("by", "people"), ("from", &from), ("limit", "20")]))).await;
    if seq != S_.with_borrow(|s| s.seq) {
        return;
    }
    match r {
        Ok(mut r) => {
            if let Some(Value::Array(l)) = r.get_mut("items").map(Value::take) {
                S_.with_borrow_mut(|s| s.items = l)
            }
            paint()
        }
        Err(x) => {
            if let Some(bx) = list().filter(|_| S_.with_borrow(|s| s.items.is_empty())) {
                bx.html(&failed(&x.message))
            }
        }
    }
}
