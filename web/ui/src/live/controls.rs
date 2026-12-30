//! Query box, filter buttons, address of the view, pause, line of information.
use super::filter::{view, view_label, Filter, Over, Snap, ACTS, HIDES, STS, VIEW_IDS};
use super::query::{add_term, fmt_term, has_term, remove_term, Query};
use super::state::{def_cols, dom, keep, ok_cols, st, Dom};
use super::stream::{self, events, now_t, rate};
use super::{range, replay, report, screen, side, table, tn, ua_rule};
use crate::prelude::*;

/// A button that is on or off.
pub fn press(b: &HtmlElement, on: bool) {
    b.cls("on", on);
    b.set("aria-pressed", if on { "true" } else { "false" })
}

// ---------- query ----------
/// False when the text is no query; the error is shown and the last good one stays.
pub fn set_query(text: &str, typed: bool) -> bool {
    let Some(d) = dom() else { return false };
    let (qi, bx) = (d.id("l-q"), d.id("l-qerr"));
    if !typed {
        qi.set_val(text)
    }
    let q = Query::new(text);
    let err = q.as_ref().err().cloned().unwrap_or_default();
    qi.cls("bad", !err.is_empty());
    qi.set("aria-invalid", if err.is_empty() { "false" } else { "true" });
    bx.txt(&if err.is_empty() { String::new() } else { tf("live.msg.q_error", &[("err", &err)]) });
    bx.hide(err.is_empty());
    st(|s| s.f.err = err);
    let Ok(q) = q else { return false };
    st(|s| {
        s.f.text = text.trim().into();
        s.f.over = Over::of(&q);
        s.f.q = q;
    });
    paint_presets(&d);
    true
}
/// Sets the query and draws.
pub fn run_query(text: &str) {
    if set_query(text, false) {
        table::rebuild();
        sync_hash()
    }
}
/// What a click edits: the box, or the last good query while the box holds an error.
fn base(d: &Dom) -> String {
    let (bad, text) = st(|s| (!s.f.err.is_empty(), s.f.text.clone()));
    if bad { text } else { d.id("l-q").val() }
}
pub fn add_filter(term: Option<String>) {
    let Some(d) = dom() else { return };
    match term {
        None => toast_err(&t("live.msg.no_filter")),
        Some(x) => run_query(&add_term(&base(&d), &x)),
    }
}
fn paint_presets(d: &Dom) {
    let text = st(|s| s.f.text.clone());
    for b in d.el.qa("#l-pre [data-pre]") {
        b.set("aria-pressed", if has_term(&text, &b.data("pre")) { "true" } else { "false" })
    }
}
fn reset() {
    run_query("");
    if let Some(d) = dom() {
        d.id("l-q").focus_()
    }
}

/// Value of the first `ua:` term of the query, without its wildcards.
fn query_ua(q: &str) -> Option<String> {
    let q = Query::new(q).ok()?;
    let v = q.terms.iter().find(|t| !t.neg && t.field == Some("ua"))?.orig.trim_matches('*').trim().to_string();
    (!v.is_empty()).then_some(v)
}
pub async fn ua_ban() {
    let Some(d) = dom() else { return };
    let Some(v) = query_ua(&base(&d)).or_else(|| query_ua(&st(|s| s.f.text.clone()))) else { return toast_err(&t("live.msg.no_ua_term")) };
    if !(3..=200).contains(&v.chars().count()) {
        return toast_err(&t("live.msg.ua_len"));
    }
    ua_rule(v.to_string(), "canlı log sorgusu").await
}
/// The filters as one query, for a watch rule; says what cannot be put into it.
fn composed() -> String {
    let (q, hosts, attack) = st(|s| (s.f.composed(), s.f.hosts.len(), s.f.attack));
    if hosts > 1 {
        toast_err(&t("live.msg.multi_host"))
    }
    if attack {
        toast_err(&t("liverow.view.no_query"))
    }
    q
}

// ---------- views ----------
pub fn set_view(id: &str) {
    let Some(id) = VIEW_IDS.into_iter().find(|v| *v == id) else { return };
    let q = st(|s| {
        if s.view == "all" {
            let f = &s.f;
            s.own = Snap {
                q: f.text.clone(),
                st: f.st.clone(),
                act: f.act.clone(),
                ban_st: f.ban_st.clone(),
                nets: f.nets.clone(),
                methods: f.methods.clone(),
                cols: s.cols.clone(),
                sort: s.sort.clone(),
                fold: s.fold,
                group: s.group,
                hide: f.hide,
                attack: false,
            };
        }
        s.view = id;
        let o = view(id).unwrap_or_else(|| s.own.clone());
        s.cols = ok_cols(if o.cols.is_empty() { def_cols() } else { o.cols }.as_slice());
        (s.sort, s.fold, s.group) = (o.sort, o.fold, o.group);
        let f = &mut s.f;
        (f.st, f.act, f.ban_st, f.nets, f.methods, f.hide, f.attack) = (o.st, o.act, o.ban_st, o.nets, o.methods, o.hide, o.attack);
        o.q
    });
    set_query(&q, false);
    table::paint_head();
    paint();
    screen::sync_scores();
    table::rebuild()
}

// ---------- buttons ----------
/// State of every filter button.
pub fn paint() {
    let Some(d) = dom() else { return };
    let (f, on, group, fold, view_id, hosts) = st(|s| {
        let f = Filter { st: s.f.st.clone(), act: s.f.act.clone(), ban_st: s.f.ban_st.clone(), nets: s.f.nets.clone(), methods: s.f.methods.clone(), hide: s.f.hide, ..Filter::default() };
        (f, s.filters_on, s.group, s.fold, s.view, s.f.hosts.clone())
    });
    d.el.qa("#l-st button").iter().for_each(|b| press(b, b.data("v") == f.st));
    d.el.qa("#l-view button").iter().for_each(|b| press(b, b.data("v") == view_id));
    d.id("l-act").set_val(&f.act);
    d.id("l-banst").set_val(&f.ban_st);
    for (i, (id, ..)) in HIDES.iter().enumerate() {
        d.id(id).set_checked(f.hide[i])
    }
    for (sel, k, l) in [("#l-net [data-net]", "net", &f.nets), ("#l-meth [data-m]", "m", &f.methods)] {
        for b in d.el.qa(sel) {
            let v = b.data(k);
            let on = if v.is_empty() { l.is_empty() } else { l.contains(&v) };
            b.set("aria-pressed", if on { "true" } else { "false" })
        }
    }
    let n = f.hide.iter().filter(|x| **x).count() + [f.act.is_empty(), f.ban_st.is_empty(), f.nets.is_empty(), f.methods.is_empty()].iter().filter(|x| !**x).count();
    let fb = d.id("l-filters");
    fb.txt(&if n > 0 { tf("liverow.more.filters_n", &[("n", &n)]) } else { t("liverow.more.filters") });
    fb.cls("on", on);
    fb.set("aria-expanded", if on { "true" } else { "false" });
    d.id("l-fbox").hide(!on);
    let hb = d.id("l-hosts");
    hb.txt(&match hosts.as_slice() {
        [] => t("live.head.host_all"),
        [h] => tf("live.head.host_one", &[("v", h)]),
        l => tf("live.head.host_n", &[("n", &l.len())]),
    });
    hb.cls("on", !hosts.is_empty());
    press(&d.id("l-group"), group);
    press(&d.id("l-fold"), fold);
    paint_presets(&d)
}
/// After a filter changed.
fn changed() {
    paint();
    table::rebuild();
    sync_hash()
}
/// Chips of which several may be on; an empty value clears them.
fn chips(d: &Dom, id: &str, key: &'static str, pref: &'static str, list: fn(&mut Filter) -> &mut Vec<String>) {
    let Some(bx) = d.opt(id) else { return };
    bx.on("click", move |e| {
        let Some(b) = e.hit(&format!("[data-{key}]")) else { return };
        let v = b.data(key);
        let now = st(|s| {
            let l = list(&mut s.f);
            if v.is_empty() {
                l.clear()
            } else if l.contains(&v) {
                l.retain(|x| *x != v)
            } else {
                l.push(v)
            }
            l.clone()
        });
        keep(pref, now);
        paint();
        table::rebuild()
    });
}
pub fn wire(d: &Rc<Dom>) {
    let qi = d.id("l-q");
    let q = qi.clone();
    let apply: Rc<dyn Fn()> = Rc::new(move || {
        if set_query(&q.val(), true) {
            table::rebuild();
            sync_hash()
        }
    });
    let a = apply.clone();
    let late = debounce(220, move || a());
    qi.on("input", move |_| late());
    let q = qi.clone();
    qi.on("keydown", move |e| match e.key().as_str() {
        "Enter" => {
            e.prevent_default();
            apply()
        }
        "Escape" if !q.val().is_empty() => {
            e.prevent_default();
            reset()
        }
        _ => {}
    });
    let on = |id: &str, f: fn()| super::click(&d.el, &format!("#{id}"), f);
    on("l-pause", || set_paused(!st(|s| s.paused)));
    on("l-qclr", reset);
    on("l-filters", || {
        st(|s| s.filters_on = !s.filters_on);
        paint()
    });
    on("l-group", || {
        let v = st(|s| {
            s.group = !s.group;
            s.group
        });
        keep("l-group", v);
        paint();
        table::rebuild()
    });
    on("l-fold", || {
        let v = st(|s| {
            s.fold = !s.fold;
            s.fold
        });
        keep("l-fold", v);
        paint();
        table::rebuild()
    });
    d.id("l-st").on("click", |e| {
        if let Some(b) = e.hit("button") {
            st(|s| s.f.st = b.data("v"));
            changed()
        }
    });
    d.id("l-view").on("click", |e| {
        if let Some(b) = e.hit("button") {
            set_view(&b.data("v"));
            sync_hash()
        }
    });
    let sel = d.id("l-act");
    sel.clone().on("change", move |_| {
        st(|s| s.f.act = sel.val());
        changed()
    });
    let sel = d.id("l-banst");
    sel.clone().on("change", move |_| {
        let v = sel.val();
        st(|s| s.f.ban_st = v.clone());
        keep("l-banst", v);
        changed()
    });
    for (i, (id, ..)) in HIDES.into_iter().enumerate() {
        let b = d.id(id);
        b.clone().on("change", move |_| {
            let v = b.checked();
            st(|s| s.f.hide[i] = v);
            keep(id, v);
            changed()
        });
    }
    chips(d, "l-net", "net", "l-netonly", |f| &mut f.nets);
    chips(d, "l-meth", "m", "l-methods", |f| &mut f.methods);
    let d2 = d.clone();
    d.id("l-pre").on("click", move |e| {
        let Some(p) = e.hit("[data-pre]").map(|b| b.data("pre")) else { return };
        let base = base(&d2);
        run_query(&if has_term(&base, &p) { remove_term(&base, &p) } else { add_term(&base, &p) })
    });
    let d2 = d.clone();
    d.id("l-rise").on("click", move |e| {
        let Some(b) = e.hit("[data-t]") else { return };
        let (all, mut next) = (b.data("t"), base(&d2));
        let l: Vec<&str> = all.split('\n').collect();
        // Shift leaves the page out, but keeps its site
        for (i, x) in l.iter().enumerate() {
            let not = e.mouse().shift_key() && i == l.len() - 1;
            next = add_term(&next, &if not { format!("-{x}") } else { x.to_string() });
        }
        run_query(&next)
    });
    super::click(&d.el, "#l-watch", || spawn(super::watch::dialog(composed())));
}

pub fn set_paused(p: bool) {
    let Some(d) = dom() else { return };
    st(|s| s.paused = p);
    let b = d.id("l-pause");
    b.txt(&t(if p { "live.head.resume" } else { "live.head.pause" }));
    press(&b, p);
    if !p {
        side::fill();
        table::rebuild()
    }
    info()
}
pub fn info() {
    let Some(d) = dom() else { return };
    let (rows, n, files, group, fold, paused, missed, cur) =
        st(|s| (s.rows.len(), s.list().map(|r| r.n).sum::<usize>(), s.list().map(|r| r.files).sum::<usize>(), s.group, s.fold, s.paused, s.missed, s.cur));
    let mut p = vec![tn("live.info.rows", rows)];
    if group && n != rows {
        p.push(tn("live.info.events", n));
    }
    if fold && files > 0 {
        p.push(tn("liverow.fold.info", files));
    }
    if replay::on() {
        p.push(t("live.info.replay"));
    } else {
        if paused {
            p.push(tn("live.info.paused", missed));
        }
        if !crate::ws::connected() {
            p.push(t("live.info.offline"));
        }
    }
    if cur != 0 {
        p.push(t("liverow.keys.held"));
    }
    d.id("l-info").txt(&p.join(" · "))
}
/// "Clear": everything up to now goes from the screen, not from memory.
pub fn clear() {
    let at = if replay::on() { replay::time() } else { stream::last_ts().unwrap_or_else(crate::ws::server_now) };
    st(|s| s.f.cleared = at);
    table::rebuild()
}

// ---------- incident ----------
/// Filters on screen and the period chosen on top (in a replay: the one played).
pub fn incident() {
    let tape = replay::tape().filter(|_| replay::on());
    let (from, to) = match &tape {
        Some(x) => (x.t0.floor() as i64, x.t1.floor() as i64),
        None => {
            let r = range::range();
            (r.from, r.to)
        }
    };
    let src = tape.as_ref().map_or_else(events, |x| x.evs.clone());
    let mut said = vec![];
    let evs: Vec<Rc<Value>> = st(|s| {
        let f = &s.f;
        if s.view != "all" {
            said.push(view_label(s.view));
        }
        if !f.text.is_empty() {
            said.push(f.text.clone());
        }
        let name = |l: &[(&str, &str)], v: &str| l.iter().find(|x| x.0 == v).map(|x| t(x.1)).unwrap_or_default();
        if !f.st.is_empty() {
            said.push(format!("{} {}", t("live.head.status"), name(&STS, &f.st)));
        }
        if !f.act.is_empty() {
            said.push(name(&ACTS, &f.act));
        }
        for l in [f.hosts.clone(), f.methods.clone(), f.nets.iter().map(|k| crate::pro::facts::net_name(k)).collect()] {
            if !l.is_empty() {
                said.push(l.join(", "));
            }
        }
        for (i, (.., n)) in HIDES.iter().enumerate() {
            if f.hide[i] {
                said.push(t(&format!("live.hide.{n}")));
            }
        }
        src.iter().filter(|e| (from as f64..=to as f64 + 1.0).contains(&e.g("ts").f()) && f.fits(e, true)).cloned().collect()
    });
    let partial = match &tape {
        Some(x) => x.truncated,
        None => src.first().is_none_or(|e| e.g("ts").f() > from as f64 + 1.0) || stream::hole() >= from as f64,
    };
    report::incident(evs, from, to, said.join(" · "), partial)
}

// ---------- address of the view ----------
fn hash() -> String {
    let Ok(p) = web_sys::UrlSearchParams::new() else { return "#canli".into() };
    st(|s| {
        let f = &s.f;
        let set = |k: &str, v: &str| {
            if !v.is_empty() {
                p.set(k, v)
            }
        };
        set("v", if s.view == "all" { "" } else { s.view });
        set("q", &f.text);
        set("st", &f.st);
        set("act", &f.act);
        set("hosts", &f.hosts.join(","));
        for (i, (_, h, _)) in HIDES.iter().enumerate() {
            set(h, if f.hide[i] { "1" } else { "0" })
        }
        set("bs", &f.ban_st);
    });
    format!("#canli?{}", String::from(p.to_string()))
}
pub fn sync_hash() {
    if !st(|s| s.visible) {
        return;
    }
    let h = hash();
    if window().location().hash().ok().as_deref() != Some(&h) {
        if let Ok(x) = window().history() {
            let _ = x.replace_state_with_url(&x.state().unwrap_or(JsValue::NULL), "", Some(&h));
        }
    }
}
pub fn share() {
    sync_hash();
    spawn(async { report::copy_text(&window().location().href().unwrap_or_default(), &t("live.msg.link_copied")).await })
}
/// `#canli?v=…&q=…&st=…&act=…&hosts=a,b&hb=1&…`, or `go("canli", {q})` with an address.
pub fn params(p: &Value) {
    if dom().is_none() || !p.is_object() {
        return;
    }
    let get = |k: &str| p.get(k).filter(|v| !v.is_null()).map(|v| v.text());
    let v = get("v").filter(|v| VIEW_IDS.contains(&v.as_str())).unwrap_or_else(|| "all".into());
    if st(|s| s.view != v) {
        set_view(&v)
    }
    if let Some(q) = get("q") {
        let q = q.trim();
        set_query(&if parse_ip(q).is_some() { format!("ip:{q}") } else { q.into() }, false);
    }
    let known = |l: &[(&str, &str)], v: String| if l.iter().any(|x| x.0 == v) { v } else { String::new() };
    st(|s| {
        if let Some(v) = get("st") {
            s.f.st = known(&STS, v)
        }
        if let Some(v) = get("act") {
            s.f.act = known(&ACTS, v)
        }
        if let Some(v) = get("hosts") {
            s.f.hosts = vec![];
            for h in v.split(',').map(str::trim).filter(|h| !h.is_empty()) {
                if !s.f.hosts.iter().any(|x| x == h) {
                    s.f.hosts.push(h.into())
                }
            }
        }
        for (i, (_, h, _)) in HIDES.iter().enumerate() {
            if let Some(v) = get(h) {
                s.f.hide[i] = v == "1"
            }
        }
        if let Some(v) = get("bs") {
            s.f.ban_st = if v == "only" || v == "hide" { v } else { String::new() }
        }
    });
    changed()
}

// ---------- once a second ----------
/// What rose in the last minute against the one before.
pub fn paint_rise() {
    let Some(bx) = dom().map(|d| d.id("l-rise")) else { return };
    let items = stream::engine(|w| w.rising(now_t().floor() as i64, 6));
    bx.hide(items.is_empty());
    if items.is_empty() {
        return;
    }
    let mut o = format!("<span class=\"lbl\">{} <span class=\"mut\">{}</span></span>", t("live.stats.rising"), t("live.stats.rising_sub"));
    for x in items {
        let (term, label) = match x.key.split_once('\t').filter(|_| x.kind == "path") {
            Some((h, p)) => ([fmt_term("host", h, false), fmt_term("path", p, false)].into_iter().flatten().collect::<Vec<_>>().join("\n"), format!("{h}{p}")),
            None => (fmt_term(x.kind, &x.key, false).unwrap_or_default(), if x.kind == "ip" { x.key.clone() } else { format!("ASN {}", x.key) }),
        };
        let tip = format!("{label} · {} · {}", tf("live.stats.rise_tip", &[("prev", &fmt(x.prev)), ("cur", &fmt(x.cur))]), t("live.stats.filter_tip"));
        o += &format!(
            "<button type=\"button\" class=\"lv-chip\" data-t=\"{}\"{} title=\"{}\"><span class=\"clip\">{}</span> <b>+{}</b></button>",
            esc(&term),
            if term.is_empty() { " disabled" } else { "" },
            esc(tip),
            esc(label),
            fmt(x.d())
        );
    }
    thread_local!(static LAST: RefCell<String> = const { RefCell::new(String::new()) });
    if LAST.with_borrow(|l| *l != o) {
        bx.html(&o);
        LAST.with_borrow_mut(|l| *l = o)
    }
}
/// Under load the server shows only a part of the requests: both rates are written.
pub fn paint_sample() {
    let Some(bx) = dom().map(|d| d.id("l-samp")) else { return };
    let (n, sent) = rate();
    let on = !replay::on() && n > sent;
    bx.hide(!on);
    if on {
        bx.must("b").txt(&tf("liverow.samp.line", &[("x", &fmt1(n as f64 / 5.0)), ("y", &fmt1(sent as f64 / 5.0))]))
    }
}
