//! Section list on the left, folding, summary mode and the addresses looked at last (this browser only).
use super::html::*;
use super::{ip, root_el, st};
use crate::prelude::*;

thread_local! {
    static FOLD: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
}
fn fold_list<T>(f: impl FnOnce(&mut Vec<String>) -> T) -> T {
    FOLD.with_borrow_mut(|l| f(l.get_or_insert_with(|| pref("ippFold").arr().iter().map(|x| x.text()).collect())))
}
pub fn folded(k: &str) -> bool {
    fold_list(|l| l.iter().any(|x| x == k))
}

fn recent() -> Vec<Value> {
    let me = ip();
    pref("ippRecent").arr().iter().filter(|x| x.g("ip").s() != &*me).cloned().collect()
}
pub fn remember() {
    let mut l = recent();
    l.insert(0, json!({ "ip": &*ip(), "t": now_ms(), "cc": val(&st().p).g("cc").s() }));
    l.truncate(20);
    set_pref("ippRecent", l);
}

pub fn summary() -> bool {
    body().has_cls("ipp-sum")
}
pub fn set_summary(on: bool) {
    body().cls("ipp-sum", on);
    ls_set("hpm.ippSum", if on { "1" } else { "" });
    find_all("[data-sumtog]").iter().for_each(|x| x.set_checked(on));
    build();
}

pub fn build() {
    let nav = find("#ipp-nav").unwrap_or_else(|| {
        let n = create("nav", "ipp-nav");
        n.set_id("ipp-nav");
        body().add(&n);
        n
    });
    let sum = summary();
    let mut last = recent();
    last.truncate(10);
    let last = if last.is_empty() {
        String::new()
    } else {
        let links = join(&last, "", |x| format!("<a class=\"mono\" href=\"{}\">{}</a>", ip_url(x.g("ip").s()), ev(x.g("ip"))));
        format!("<details class=\"ipp-recent\"><summary class=\"small\">{}</summary>{links}</details>", tx!("ip.nav.recent", n = last.len()))
    };
    let secs = root_el().qa(".ipp-sec[data-sec]");
    let links = join(secs.iter().filter(|s| !sum || s.has_cls("core")), "", |s| {
        format!("<a href=\"#{}\" class=\"{}\">{}</a>", s.id(), if s.has_cls("folded") { "mut" } else { "" }, esc(s.data("title")))
    });
    nav.html(&format!(
        "<div class=\"ipp-nav-top\"><b class=\"mono\">{ip}</b>
    <label class=\"chk small\"><input type=\"checkbox\" data-sumtog{on}> {l_sum}</label>
    <button class=\"btn xs ghost\" data-foldall=\"1\">{l_fold}</button><button class=\"btn xs ghost\" data-foldall=\"0\">{l_open}</button>
    {last}</div>{links}",
        ip = esc(&*ip()),
        on = if sum { " checked" } else { "" },
        l_sum = t("ip.nav.summary"),
        l_fold = t("ip.nav.fold_all"),
        l_open = t("ip.nav.open_all"),
    ));
}

fn paint(s: &HtmlElement, on: bool) {
    s.cls("folded", on);
    if let Some(b) = s.q(".ipp-fold") {
        b.set("aria-expanded", if on { "false" } else { "true" })
    }
}
fn save() {
    set_pref("ippFold", fold_list(|l| l.clone()));
}
pub fn set_fold(k: &str, on: bool) {
    fold_list(|l| {
        l.retain(|x| x != k);
        if on {
            l.push(k.into())
        }
    });
    save();
    root_el().qa(".ipp-sec[data-sec]").iter().filter(|s| s.data("sec") == k).for_each(|s| paint(s, on));
    build();
}
pub fn fold_all(on: bool) {
    for s in root_el().qa(".ipp-sec[data-sec]") {
        let k = s.data("sec");
        fold_list(|l| {
            l.retain(|x| *x != k);
            if on {
                l.push(k)
            }
        });
        paint(&s, on);
    }
    save();
    build();
}
