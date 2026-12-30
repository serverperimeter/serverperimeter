//! Active rules: filter, sorting over all rows, drawing in portions, times that run every second.
use super::*;
use std::cmp::Ordering;
use wasm_bindgen::closure::Closure;

/// Hits within the last hour: an attack going on.
const HOT_SEC: f64 = 3600.0;
const NUMBERS: [&str; 5] = ["created", "last", "idle", "exp", "hits"];

enum Time {
    End,
    Idle,
    Last,
}
struct TimeCell {
    node: web_sys::Node,
    kind: Time,
    at: f64,
    text: String,
}
thread_local! {
    static MORE: RefCell<Option<web_sys::IntersectionObserver>> = const { RefCell::new(None) };
    /// Cells that show a time.
    static TIMES: RefCell<Vec<TimeCell>> = const { RefCell::new(Vec::new()) };
}

pub fn init() {
    f("k-kinds").on("click", |e| {
        if let Some(b) = e.hit("button") {
            S_.with_borrow_mut(|s| s.kind = b.data("v"));
            render(true);
        }
    });
    f("k-hot").on("change", |e| {
        S_.with_borrow_mut(|s| s.hot = e.target_el().is_some_and(|x| x.checked()));
        render(true);
    });
    let find = debounce(120, || {
        let q = f("k-q").val().trim().to_lowercase();
        S_.with_borrow_mut(|s| s.q = q);
        render(true);
    });
    f("k-q").on("input", move |_| find());
    f("k-bans").on("click", |e| {
        if let Some(b) = e.hit("[data-unban]") {
            run(unban(b.data("unban"), b.data("label")))
        } else if let Some(th) = e.hit("thead th[data-sort]") {
            sort_by(&th)
        }
    });
    f("k-clear").on("click", |_| run(clear()));
    on("bans", |b| {
        S_.with_borrow_mut(|s| s.bans = bans().unwrap_or_else(|| Rc::new(b.clone())));
        if !me().hidden() {
            render(false)
        }
    });
}

fn last_hit(b: &Value) -> Option<f64> {
    to_epoch(b.g("last_hit"))
}
fn expiry(b: &Value) -> Option<f64> {
    to_epoch(if b.g("expires_at").is_null() { b.g("expires") } else { b.g("expires_at") })
}
fn is_hot(b: &Value) -> bool {
    last_hit(b).is_some_and(|l| now() - l <= HOT_SEC)
}
fn action_name(a: &str) -> String {
    action_label(a).unwrap_or_else(|| a.into())
}

// ---------- sorting ----------
// The table is drawn in portions, so all the data is sorted, not the rows (th[data-sort]: the general table sorting skips it).
// Click: numbers from the largest, text from A; again: reversed; third: the first order.
enum Key {
    None,
    Num(f64),
    Text(String),
}
fn key(b: &Value, k: &str) -> Key {
    let age = |v: &Value| to_epoch(v).map_or(Key::None, |s| Key::Num(now() - s));
    let text = |s: String| if s.is_empty() { Key::None } else { Key::Text(s) };
    match k {
        "kind" => text(kind_name(b.g("kind").s())),
        "action" => text(action_name(b.g("action").s())),
        "by" => text(b.g("created_by").text()),
        "created" => age(b.g("created")),
        "last" | "idle" => age(b.g("last_hit")),
        "exp" => Key::Num(expiry(b).unwrap_or(f64::INFINITY)),
        "hits" => Key::Num(b.g("hits_60m").f()),
        k => text(b.g(k).text()),
    }
}
fn sort_rows(l: &[Value], rows: &mut [usize], sort: Option<&(String, f64)>) {
    let Some((k, dir)) = sort else {
        rows.sort_by_cached_key(|i| {
            let b = &l[*i];
            (!is_hot(b), std::cmp::Reverse((to_epoch(b.g("created")).unwrap_or(0.0) * 1000.0) as i64))
        });
        return;
    };
    let mut keyed: Vec<(usize, Key)> = rows.iter().map(|i| (*i, key(&l[*i], k))).collect();
    let turn = |o: Ordering| if *dir < 0.0 { o.reverse() } else { o };
    keyed.sort_by(|a, b| match (&a.1, &b.1) {
        (Key::Num(a), Key::Num(b)) => turn(a.total_cmp(b)),
        (Key::Text(a), Key::Text(b)) => turn(collate(a, b)),
        // empty ones always last
        (Key::None, Key::None) => Ordering::Equal,
        (Key::None, _) => Ordering::Greater,
        _ => Ordering::Less,
    });
    for (r, k) in rows.iter_mut().zip(keyed) {
        *r = k.0
    }
}
fn sort_by(th: &HtmlElement) {
    let k = th.data("sort");
    let first = if NUMBERS.contains(&k.as_str()) { -1.0 } else { 1.0 };
    let sort = S_.with_borrow_mut(|s| {
        s.sort = match s.sort.take() {
            Some((old, d)) if old == k => (d == first).then_some((k, -first)),
            _ => Some((k, first)),
        };
        s.sort.clone()
    });
    for h in f("k-bans").qa("th[data-sort]") {
        let d = sort.as_ref().filter(|s| s.0 == h.data("sort")).map(|s| s.1);
        h.cls("sorted", d.is_some());
        match d {
            Some(d) => h.set_data("dir", if d > 0.0 { "▲" } else { "▼" }),
            None => h.unset("data-dir"),
        }
    }
    render(true);
}

// ---------- drawing ----------
fn more_row(s: &S) -> String {
    when(s.view.len() > s.shown, || {
        h!["<tr class=\"k-more\"><td colspan=\"12\" class=\"empty\">", tx!("rules.list.more", shown = fmt(s.shown), total = fmt(s.view.len())), "</td></tr>"]
    })
}
fn rows_html(s: &S, from: usize) -> String {
    let (l, end) = (s.bans.arr(), s.shown.min(s.view.len()));
    s.view[from.min(end)..end].iter().map(|i| row(&l[*i])).collect()
}
fn watch_more() {
    let io = MORE.with_borrow(Clone::clone).or_else(|| {
        let seen = Closure::<dyn FnMut(js_sys::Array)>::new(|l: js_sys::Array| {
            if l.iter().any(|x| x.unchecked_into::<web_sys::IntersectionObserverEntry>().is_intersecting()) {
                append()
            }
        });
        let o = web_sys::IntersectionObserverInit::new();
        o.set_root(me().q(".k-bans-wrap").as_deref());
        o.set_root_margin("0px 0px 300px 0px");
        let io = web_sys::IntersectionObserver::new_with_options(seen.into_js_value().unchecked_ref(), &o).ok()?;
        MORE.with_borrow_mut(|m| *m = Some(io.clone()));
        Some(io)
    });
    let Some(io) = io else { return };
    io.disconnect();
    if let Some(m) = me().q("#k-bans .k-more") {
        io.observe(&m)
    }
}
fn append() {
    let Some(m) = me().q("#k-bans .k-more") else { return };
    let (rows, more) = S_.with_borrow_mut(|s| {
        let from = s.shown;
        s.shown += PAGE;
        (rows_html(s, from), more_row(s))
    });
    m.insert("beforebegin", &rows);
    m.set_outer_html(&more);
    collect_times();
    watch_more();
}

/// `reset`: filter or sorting changed, start at the top; a refresh of the data keeps the open rows and the scroll place.
fn render(reset: bool) {
    let me = me();
    if reset {
        S_.with_borrow_mut(|s| s.shown = PAGE);
        me.must(".k-bans-wrap").set_scroll_top(0);
    }
    let mut s = S_.with_borrow(Clone::clone);
    let l = s.bans.arr();
    let mut kinds = vec![""];
    for b in l {
        let k = b.g("kind").s();
        if !kinds.contains(&k) {
            kinds.push(k)
        }
    }
    f("k-kinds").html(&joined(kinds, "", |k| {
        let name = if k.is_empty() { t("common.all") } else { esc(kind_name(k)) };
        h!["<button type=\"button\" data-v=\"", esc(k), "\" class=\"", pick(s.kind == k, "on"), "\">", name, "</button>"]
    }));
    let mut rows: Vec<usize> = (0..l.len())
        .filter(|i| {
            let b = &l[*i];
            (s.kind.is_empty() || b.g("kind").s() == s.kind)
                && (!s.hot || is_hot(b))
                && (s.q.is_empty() || format!("{} {} {} {}", b.g("value").text(), b.g("note").text(), b.g("host").text(), b.g("created_by").text()).to_lowercase().contains(&s.q))
        })
        .collect();
    sort_rows(l, &mut rows, s.sort.as_ref());
    let (all, hot) = (l.len(), l.iter().filter(|b| is_hot(b)).count());
    s.view = Rc::new(rows);
    S_.with_borrow_mut(|x| x.view = s.view.clone());
    let n = s.view.len();
    let clear = f("k-clear");
    clear.disable(n == 0);
    clear.txt(&h![t(if filtered(&s) { "rules.list.clear_vis" } else { "rules.clear_all" }), " (", fmt(n), ")"]);
    f("k-count").html(&h![tx!("rules.list.count", n = fmt(all)), when(hot > 0, || h![" · <span class=\"c-deny\">", tx!("rules.list.n_hot", n = fmt(hot)), "</span>"])]);
    let html = if n == 0 {
        h!["<tr><td colspan=\"12\" class=\"empty\">", t(if all > 0 { "rules.list.no_match" } else { "rules.list.none" }), "</td></tr>"]
    } else {
        rows_html(&s, 0) + &more_row(&s)
    };
    me.must("#k-bans tbody").html(&html);
    collect_times();
    watch_more();
}
fn filtered(s: &S) -> bool {
    s.hot || !s.kind.is_empty() || !s.q.is_empty()
}

fn row(b: &Value) -> String {
    let (hot, v, kind) = (is_hot(b), b.g("value"), b.g("kind").s());
    let value = match kind {
        "ip" => ipl(v),
        "cc" => h!["<span class=\"mono\">", v, "</span> <span class=\"mut\">", esc(cc_name(v.s())), "</span>"],
        "url" => h!["<span class=\"mono clip w-val\" title=\"", v, "\">", v, "</span>"],
        _ => h!["<span class=\"mono\">", v, "</span>"],
    };
    let host = if b.g("host").on() { ev(b.g("host")) } else { h!["<span class=\"mut\">", t("common.all"), "</span>"] };
    let (last, end, hits) = (last_hit(b), expiry(b), b.g("hits_60m").f());
    let at = last.map(|l| l.to_string()).unwrap_or_default();
    let ends = if b.g("idle_days").on() {
        tx!("rules.list.idle_drop", n = fmt(b.g("idle_days")))
    } else if end.is_none() {
        dur_label("perm")
    } else {
        t("rules.list.fixed_dur")
    };
    h![
        "<tr class=\"", pick(hot, "hot"), "\">
<td>", esc(kind_name(kind)), "</td>
<td class=\"k-val\">", value, when(hot, || h![" <span class=\"tag deny attack\" title=\"", t("rules.list.hot_tip"), "\">", t("rules.list.hot"), "</span>"]), "</td>
<td class=\"clip k-host\" title=\"", b.g("host"), "\">", host, "</td>
<td><span class=\"tag ", if b.g("action").s() == "challenge" { "chal" } else { "deny" }, "\">", esc(action_name(b.g("action").s())), "</span></td>
<td class=\"clip w-note mut\" title=\"", b.g("note"), "\">", b.g("note"), "</td>
<td class=\"mut\">", b.g("created_by"), "</td>
<td class=\"mut\" title=\"", esc(dtf(b.g("created"))), "\">", esc(ago(b.g("created"))), "</td>
<td data-last=\"", at, "\">", last.map_or_else(|| h!["<span class=\"mut\">", t("rules.list.no_req"), "</span>"], |l| esc(ago(l))), "</td>
<td data-idle=\"", at, "\">", last.map_or_else(|| "—".into(), |l| esc(spanf(now() - l))), "</td>
<td data-exp=\"", end.map(|e| e.to_string()).unwrap_or_default(), "\" title=\"", esc(ends), "\">", esc(leftf(end)), pick(b.g("idle_days").on(), " <span class=\"mut\">↻</span>"), "</td>
<td class=\"num ", if hits != 0.0 { "c-deny" } else { "mut" }, "\">", if hits != 0.0 { fmt(hits) } else { "·".into() }, "</td>
<td class=\"r\"><button type=\"button\" class=\"btn xs ghost\" data-unban=\"", b.g("id"), "\" data-label=\"", v, "\">", t("rules.remove_sm"), "</button></td>
</tr>"
    ]
}

// ---------- running times ----------
/// Remembers the cells with a time, so that a tick only writes the texts that changed.
fn collect_times() {
    let mut l = vec![];
    for td in f("k-bans").qa("td[data-exp],td[data-idle],td[data-last]") {
        let (kind, v) = if let Some(v) = td.attr("data-exp") {
            (Time::End, v)
        } else if let Some(v) = td.attr("data-idle") {
            (Time::Idle, v)
        } else {
            (Time::Last, td.data("last"))
        };
        let (Ok(at), Some(node)) = (v.parse(), td.first_child()) else { continue };
        l.push(TimeCell { node, kind, at, text: String::new() });
    }
    TIMES.with_borrow_mut(|t| *t = l);
}
/// Once a second while the screen is shown.
pub fn tick() {
    if document().hidden() {
        return;
    }
    let now = now();
    TIMES.with_borrow_mut(|l| {
        for c in l {
            let s = match c.kind {
                Time::End => leftf(c.at),
                Time::Idle => spanf(now - c.at),
                Time::Last => ago(c.at),
            };
            if s != c.text {
                c.node.set_node_value(Some(&s));
                c.text = s;
            }
        }
    });
}

// ---------- removing ----------
async fn clear() -> Res<()> {
    let s = S_.with_borrow(Clone::clone);
    let l = s.bans.arr();
    let rows: Vec<&Value> = s.view.iter().filter_map(|i| l.get(*i)).collect();
    if rows.is_empty() {
        return Ok(());
    }
    let mut by: Vec<(String, usize)> = vec![];
    for b in &rows {
        let k = kind_name(b.g("kind").s());
        match by.iter_mut().find(|x| x.0 == k) {
            Some(x) => x.1 += 1,
            None => by.push((k, 1)),
        }
    }
    let by = joined(by, " · ", |(k, n)| h![k, " ", fmt(n)]);
    let body = h![
        "<p>", t(if filtered(&s) { "rules.list.clear_match" } else { "rules.list.clear_every" }), " ", esc(by), "</p>
<p class=\"mut small\">", t("rules.list.clear_note"), "</p>"
    ];
    if !confirm_box(&tx!("rules.list.clear_q", n = fmt(rows.len())), &body, &t("rules.remove_all"), true).await {
        return Ok(());
    }
    let ids: Vec<&Value> = rows.iter().map(|b| b.g("id")).collect();
    let r = post_ok("/api/unban/bulk", &json!({ "ids": ids }), "rules.err.remove").await?;
    toast(&tx!("rules.n_removed", n = fmt(r.g("removed"))));
    emit("unbanned", &json!({}));
    load_bans().await.map(|_| ())
}
async fn unban(id: String, label: String) -> Res<()> {
    if !confirm_box(&t("rules.list.del_q"), &h!["<code>", esc(&label), "</code>"], &t("common.remove"), true).await {
        return Ok(());
    }
    post_ok("/api/unban", &json!({ "id": id.parse::<i64>().unwrap_or(0) }), "rules.err.remove").await?;
    toast(&tx!("rules.list.deleted", v = label));
    emit("unbanned", &json!({}));
    load_bans().await?;
    quiet(panels::load_audit());
    Ok(())
}
