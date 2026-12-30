//! Command palette (Ctrl/⌘ K): go to a tab, open an IP profile, ban an address or network, change theme and language.
//! When the text is an address or a CIDR, its own actions come first.
use super::frame::{other_theme, set_theme};
use super::kit::*;
use super::tab_title;
use crate::i18n::{lang_name, langs, set_lang};
use crate::prelude::*;
use crate::screens;

#[derive(Clone)]
struct Cmd {
    label: String,
    hint: String,
    /// What the typed text is looked up in.
    find: String,
    run: Rc<dyn Fn()>,
}
thread_local! {
    static OPEN: Cell<bool> = const { Cell::new(false) };
}
/// Lower case in the panel's language, without accents.
fn norm(s: &str) -> String {
    let low = js_sys::JsString::from(s).to_locale_lower_case(Some(&lang()));
    String::from(low.normalize("NFD")).chars().filter(|c| !('\u{300}'..='\u{36f}').contains(c)).map(|c| if c == 'ı' { 'i' } else { c }).collect()
}
fn cmd(label: String, hint: String, run: impl Fn() + 'static) -> Cmd {
    Cmd { find: String::new(), label, hint, run: Rc::new(run) }
}

fn commands() -> Vec<Cmd> {
    let mut out = vec![];
    let mut seen = vec![];
    for (g, ids) in screens::menu(true).into_iter().chain(screens::menu(false)) {
        for id in ids {
            if !seen.contains(&id) && screens::there(id) {
                seen.push(id);
                out.push(cmd(tab_title(id), t(&format!("shell.group.{g}")), move || go(id, Value::Null)));
            }
        }
    }
    out.push(cmd(t(&format!("shell.theme.{}", other_theme())), t("shell.cmd.appearance"), || set_theme(other_theme())));
    for c in langs().into_iter().filter(|c| *c != lang()) {
        out.push(cmd(lang_name(&c), t("shell.language"), move || set_lang(&c)));
    }
    out.push(cmd(t("shell.logout"), String::new(), || {
        let _ = window().location().set_href("/logout");
    }));
    for c in &mut out {
        c.find = norm(&format!("{} {}", c.label, c.hint));
    }
    out
}
fn for_input(q: &str) -> Vec<Cmd> {
    let Some(c) = parse_cidr(q) else { return vec![] };
    let single = c.single();
    let v = if single { c.addr } else { c.str };
    let mut out = vec![];
    if single {
        let ip = v.clone();
        out.push(cmd(tf("shell.cmd.open_ip", &[("ip", &v)]), "IP".into(), move || open_window(&format!("/ip/{}", encode(&ip)), "_blank")));
    }
    out.push(cmd(tf("shell.cmd.ban", &[("v", &v)]), t("shell.qb.title"), move || {
        let r = Rule::of(if single { "ip" } else { "net" }, &v);
        spawn(async move {
            action_dialog(r).await;
        })
    }));
    out
}

#[derive(Default)]
struct List {
    rows: Vec<Cmd>,
    cur: usize,
}
fn open() {
    if OPEN.replace(true) {
        return;
    }
    let all = commands();
    let html = cat!(
        "<div class=\"cmdk\"><input class=\"in\" id=\"cmdk-in\" autofocus placeholder=\"",
        te("shell.cmd.placeholder"),
        "\" autocomplete=\"off\" spellcheck=\"false\" role=\"combobox\" aria-expanded=\"true\" aria-controls=\"cmdk-list\">\n<ul id=\"cmdk-list\" role=\"listbox\"></ul><div class=\"mut small cmdk-foot\">",
        te("shell.cmd.keys"),
        "</div></div>"
    );
    let m = open_modal_with(&html, "cmdk-dlg", || OPEN.set(false));
    let (inp, list) = (m.dlg.must("#cmdk-in"), m.dlg.must("#cmdk-list"));
    let st: Rc<RefCell<List>> = Rc::default();
    let paint: Rc<dyn Fn()> = {
        let (inp, list, st) = (inp.clone(), list.clone(), st.clone());
        Rc::new(move || {
            let q = inp.val();
            let q = q.trim();
            let nq = norm(q);
            let mut rows = for_input(q);
            rows.extend(all.iter().filter(|c| c.find.contains(&nq)).cloned());
            rows.truncate(12);
            let cur = st.borrow().cur.min(rows.len().saturating_sub(1));
            let html = if rows.is_empty() {
                cat!("<li class=\"mut\">", te("shell.cmd.none"), "</li>")
            } else {
                let li = |(i, r): (usize, &Cmd)| cat!("<li role=\"option\" data-i=\"", i, "\" aria-selected=\"", i == cur, "\"><span>", esc(&r.label), "</span><span class=\"mut small\">", esc(&r.hint), "</span></li>");
                rows.iter().enumerate().map(li).collect()
            };
            *st.borrow_mut() = List { rows, cur };
            list.html(&html);
        })
    };
    let run: Rc<dyn Fn(usize)> = {
        let st = st.clone();
        Rc::new(move |i| {
            let r = st.borrow().rows.get(i).map(|r| r.run.clone());
            if let Some(f) = r {
                m.close();
                f()
            }
        })
    };
    let (p, s) = (paint.clone(), st.clone());
    inp.on("input", move |_| {
        s.borrow_mut().cur = 0;
        p()
    });
    let (p, r) = (paint.clone(), run.clone());
    inp.on("keydown", move |e| {
        let (cur, n) = {
            let s = st.borrow();
            (s.cur, s.rows.len().max(1))
        };
        let to = match e.key().as_str() {
            "ArrowDown" => (cur + 1) % n,
            "ArrowUp" => (cur + n - 1) % n,
            "Enter" => {
                e.prevent_default();
                return r(cur);
            }
            _ => return,
        };
        st.borrow_mut().cur = to;
        p();
        e.prevent_default();
    });
    list.on("click", move |e| {
        if let Some(i) = e.hit("li[data-i]").and_then(|l| l.data("i").parse().ok()) {
            run(i)
        }
    });
    paint();
    inp.focus_();
}

pub fn init() {
    listen(&document(), "keydown", |e| {
        if e.key().eq_ignore_ascii_case("k") && (e.kbd().ctrl_key() || e.kbd().meta_key()) {
            e.prevent_default();
            open()
        }
    });
    listen(&document(), "click", |e| {
        if e.hit("[data-cmd]").is_some() {
            open()
        }
    });
}
