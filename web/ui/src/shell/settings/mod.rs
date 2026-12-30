//! Settings: a page of sections. A section is built when it is first opened; only the visible one is refreshed.
//! Address: #ayarlar?s=<section>.
use super::kit::*;
use crate::prelude::*;
use futures_channel::oneshot;

pub(crate) mod access;
mod account;
mod alerts;
mod audit;
mod backup;
mod phrases;
mod product;
mod restore;
mod sites;
mod users;

pub use audit::{can_undo, focus_row, focused_row, mark_undone, undo_cell, undo_entry};
pub use phrases::{phrase, sentence, sentence_html};
pub use product::plugin_row;
pub use sites::no_sites;

pub(crate) trait Section: Sync {
    fn id(&self) -> &'static str;
    fn title(&self) -> String;
    fn admin_only(&self) -> bool {
        false
    }
    fn mount(&self, el: &HtmlElement);
    fn refresh(&self) -> Job;
}
const OPEN: &[&dyn Section] = &[&product::General, &account::Account, &users::Users, &access::Access, &alerts::Alerts, &backup::Backup, &audit::Audit];
/// In the order of the page; the paid modules add theirs.
fn sections() -> Vec<&'static dyn Section> {
    crate::screens::merged(OPEN, crate::pro::SECTIONS, |s| s.id())
}
/// An account limited to some sites sees its own account and the log of its sites; the other sections are closed to it.
fn visible() -> impl Iterator<Item = &'static dyn Section> {
    let (scoped, admin) = (scoped(), super::is_admin());
    sections().into_iter().filter(move |s| if scoped { matches!(s.id(), "account" | "audit") } else { !s.admin_only() || admin })
}

type Waiting = Vec<oneshot::Sender<Res<()>>>;
#[derive(Default)]
struct S {
    el: Option<HtmlElement>,
    cur: &'static str,
    boxes: Vec<(&'static str, HtmlElement)>,
    /// Sections being read, and who else waits for the answer.
    busy: Vec<(&'static str, Waiting)>,
}
thread_local! {
    static S_: RefCell<S> = RefCell::default();
}
fn cur() -> &'static str {
    S_.with_borrow(|s| s.cur)
}
fn part(sel: &str) -> Option<HtmlElement> {
    S_.with_borrow(|s| s.el.clone())?.q(sel)
}

pub struct Settings;
impl Tab for Settings {
    fn init(&self, el: &HtmlElement) {
        S_.with_borrow_mut(|s| {
            s.el = Some(el.clone());
            s.cur = visible().next().map_or("account", |x| x.id());
        });
        el.html(&cat!(
            "<nav class=\"subnav\" role=\"tablist\" id=\"a-secs\" aria-label=\"",
            te("settings.sec.nav"),
            "\"></nav><div class=\"empty err\" id=\"a-err\" role=\"alert\" hidden></div><div id=\"a-body\"></div>"
        ));
        let nav = el.must("#a-secs");
        let tab = |s: &dyn Section| {
            let on = s.id() == cur();
            cat!(
                "<button type=\"button\" role=\"tab\" id=\"a-t-",
                s.id(),
                "\" data-s=\"",
                s.id(),
                "\" class=\"",
                pick(on, "on", ""),
                "\" aria-selected=\"",
                on,
                "\" tabindex=\"",
                pick(on, "0", "-1"),
                "\">",
                esc(s.title()),
                "</button>"
            )
        };
        nav.html(&visible().map(tab).collect::<String>());
        nav.on("click", |e| {
            if let Some(b) = e.hit("[data-s]") {
                select(&b.data("s"))
            }
        });
        let n = nav.clone();
        nav.on("keydown", move |e| {
            let list = n.qa("[data-s]");
            let step = match e.key().as_str() {
                "ArrowRight" => 1,
                "ArrowLeft" => list.len() - 1,
                _ => return,
            };
            let at = active().and_then(|a| list.iter().position(|b| *b == a)).unwrap_or(0);
            let b = &list[(at + step) % list.len()];
            e.prevent_default();
            b.focus_();
            select(&b.data("s"))
        });
    }
    fn params(&self, p: &Value) {
        let id = p.g("s").s();
        if id != cur() && visible().any(|s| s.id() == id) {
            select(id)
        }
    }
    fn refresh(&self, _: bool) -> Option<Job> {
        Some(load())
    }
}

fn select(id: &str) {
    let Some(sec) = visible().find(|s| s.id() == id) else { return };
    if id != cur() {
        S_.with_borrow_mut(|s| s.cur = sec.id());
        for b in part("#a-secs").map(|n| n.qa("[data-s]")).unwrap_or_default() {
            let on = b.data("s") == id;
            b.cls("on", on);
            b.set("aria-selected", pick(on, "true", "false"));
            b.set("tabindex", pick(on, "0", "-1"));
        }
    }
    if hash().starts_with("#ayarlar") {
        set_url(&format!("#ayarlar?s={id}"))
    }
    let job = load();
    // a failure is shown above the section
    spawn(async {
        let _ = job.await;
    });
}

/// Shows the active section (builds it if needed) and refreshes it. Several calls share one reading.
fn load() -> Job {
    let id = cur();
    let Some(sec) = sections().into_iter().find(|s| s.id() == id) else { return Box::pin(async { Ok(()) }) };
    if S_.with_borrow(|s| s.boxes.iter().all(|b| b.0 != id)) {
        let b = create("div", "set-sec");
        b.set("role", "tabpanel");
        b.set("aria-labelledby", &format!("a-t-{id}"));
        if let Some(x) = part("#a-body") {
            x.add(&b)
        }
        S_.with_borrow_mut(|s| s.boxes.push((id, b.clone())));
        sec.mount(&b);
    }
    for (k, b) in S_.with_borrow(|s| s.boxes.clone()) {
        b.hide(k != id)
    }
    let shared = S_.with_borrow_mut(|s| match s.busy.iter_mut().find(|b| b.0 == id) {
        Some(b) => {
            let (tx, rx) = oneshot::channel();
            b.1.push(tx);
            Some(rx)
        }
        None => {
            s.busy.push((id, vec![]));
            None
        }
    });
    if let Some(rx) = shared {
        return Box::pin(async move { rx.await.unwrap_or(Ok(())) });
    }
    set_err("");
    let job = sec.refresh();
    Box::pin(async move {
        let r = job.await;
        let waiting = S_.with_borrow_mut(|s| s.busy.iter().position(|b| b.0 == id).map(|i| s.busy.swap_remove(i).1)).unwrap_or_default();
        if let Err(e) = &r {
            if cur() == id {
                set_err(&tf("settings.sec.failed", &[("err", &e.message)]))
            }
        }
        for tx in waiting {
            let _ = tx.send(r.clone());
        }
        r
    })
}
fn set_err(msg: &str) {
    if let Some(b) = part("#a-err") {
        show_err(&b, msg)
    }
}

/// Note for those who may only look.
pub(crate) fn admin_note() -> String {
    when(!super::is_admin(), || cat!("<div class=\"hint\">", te("product.admin_only"), "</div>"))
}
/// Closes a form to everyone but administrators.
pub(crate) fn lock(form: &HtmlElement) {
    if !super::is_admin() {
        form.qa("input, select, textarea, button").iter().for_each(|c| c.disable(true))
    }
}
/// The element of a section, kept from `mount` on.
macro_rules! section_state {
    ($s:ty) => {
        thread_local! {
            static S_: RefCell<$s> = RefCell::default();
        }
        #[allow(dead_code)]
        fn st<T>(f: impl FnOnce(&$s) -> T) -> T {
            S_.with_borrow(f)
        }
        fn set<T>(f: impl FnOnce(&mut $s) -> T) -> T {
            S_.with_borrow_mut(f)
        }
        fn part(sel: &str) -> HtmlElement {
            st(|s| s.el.clone()).expect("mounted").must(sel)
        }
    };
}
pub(crate) use section_state;
