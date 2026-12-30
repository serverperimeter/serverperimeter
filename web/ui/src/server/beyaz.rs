//! Whitelist: every source that keeps an address out of the blocks; add, remove and clear the manual one,
//! "where is this IP?". Source: /api/whitelist, /api/whitelist/check, /api/ban (action=allow), /api/unban(/bulk)
use super::kit::*;
use crate::i18n::has;
use crate::prelude::*;

pub struct Beyaz;

#[derive(Clone)]
struct S {
    d: Rc<Value>,
    q: String,
    open: Vec<String>,
}
thread_local! {
    static S_: RefCell<S> = RefCell::new(S { d: Rc::default(), q: String::new(), open: vec!["manual".into()] });
}
fn me() -> HtmlElement {
    el("#tab-beyaz")
}
/// Name or description of a source: translated by its key, the server's text when it is not known here. Escaped.
fn src(s: &Value, f: &str) -> String {
    let k = format!("rules.wl.src.{}.{f}", s.g("key").s());
    if has(&k) { te(&k) } else { ev(s.g(f)) }
}

impl Tab for Beyaz {
    fn interval(&self) -> i32 {
        30000
    }
    fn init(&self, el: &HtmlElement) {
        el.html(&h![
            r#"<div class="panel">
  <div class="ph wrap"><h3>"#, t("rules.wl.title"), r#"</h3><span class="sub">"#, t("rules.wl.sub"), r#"</span>
    <span class="sp"></span><input class="in" id="w-q" type="search" placeholder=""#, t("rules.wl.search_ph"), r#"" spellcheck="false"></div>
  <div class="w-kpis" id="w-kpis"></div>
</div>
<div class="cols2">
  <div class="panel"><div class="ph"><h3>"#, t("rules.wl.add_title"), r#"</h3></div>
    <form class="pb w-form" id="w-form" autocomplete="off" novalidate>
      <input class="in mono" id="w-v" placeholder=""#, t("rules.wl.value_ph"), r#"" spellcheck="false">
      <select class="in" id="w-dur">"#, dur_options("perm"), r#"</select>
      <input class="in" id="w-note" maxlength="120" placeholder=""#, t("rules.wl.note_ph"), r#"">
      <button type="submit" class="btn ok">"#, t("common.add"), r#"</button>
      <span class="dlg-err inline" id="w-err" hidden></span>
    </form></div>
  <div class="panel"><div class="ph"><h3>"#, t("rules.wl.check_title"), r#"</h3></div>
    <form class="pb w-form" id="w-chk" autocomplete="off"><input class="in mono" name="ip" placeholder="IP" required><button class="btn pri" type="submit">"#, t("rules.wl.check_btn"), r#"</button></form>
    <div class="pb" id="w-chkr"></div></div>
</div>
<div id="w-src"></div>"#
        ]);
        let q = el.must("#w-q");
        let q2 = q.clone();
        let find = debounce(250, move || {
            S_.with_borrow_mut(|s| s.q = q2.val().trim().into());
            quiet(load(false));
        });
        q.on("input", move |_| find());
        el.must("#w-form").on("submit", |e| {
            e.prevent_default();
            spawn(add());
        });
        el.must("#w-chk").on("submit", |e| {
            e.prevent_default();
            spawn(check());
        });
        el.must("#w-src").on("click", on_click);
        el.must("#w-kpis").on("click", |e| {
            let Some(k) = e.hit("[data-k]").map(|k| k.data("k")) else { return };
            S_.with_borrow_mut(|s| {
                if !s.open.contains(&k) {
                    s.open.push(k.clone())
                }
            });
            render();
            if let Some(p) = me().q(&format!("#w-src [data-src=\"{k}\"]")) {
                smooth_to(&p, true)
            }
        });
        let el = el.clone();
        on("wl", move |_| {
            if !el.hidden() {
                quiet(load(false))
            }
        });
    }
    fn refresh(&self, force: bool) -> Option<Job> {
        Some(Box::pin(load(force)))
    }
}

async fn load(fresh: bool) -> Res<()> {
    let q = S_.with_borrow(|s| s.q.clone());
    let d = api(&format!("/api/whitelist?m={}{}{}", state().m, and("q", &q), pick(fresh, "&fresh=1"))).await?;
    // a slower answer to an earlier search must not cover this one
    if S_.with_borrow(|s| s.q != q) {
        return Ok(());
    }
    S_.with_borrow_mut(|s| s.d = Rc::new(d));
    render();
    Ok(())
}

fn render() {
    let s = S_.with_borrow(Clone::clone);
    let (d, sources) = (&s.d, s.d.g("sources").arr());
    let kpis = each(sources, |x| {
        h![
            "<button type=\"button\" class=\"w-kpi", pick(x.g("key").s() == "manual", " k-ok"), "\" data-k=\"", x.g("key"), "\" title=\"", src(x, "desc"), "\">
<span class=\"mut small\">", src(x, "label"), "</span><b>", fmt(x.g("count")), "</b>
<span class=\"mut small\">", tx!("rules.wl.kpi_hits", n = fmt(x.g("hits")), ips = fmt(x.g("hit_ips")), m = d.g("m")), "</span></button>"
        ]
    });
    me().must("#w-kpis").html(&h![
        kpis, "<div class=\"w-kpi\"><span class=\"mut small\">", t("rules.wl.sys"), "</span><b>", fmt(d.g("hidden_sys")), "</b><span class=\"mut small\">", t("rules.wl.sys_sub"), "</span></div>"
    ]);
    me().must("#w-src").html(&each(sources, |x| source(&s, x)));
}

fn source(s: &S, x: &Value) -> String {
    let (key, entries, edit) = (x.g("key"), x.g("entries").arr(), x.g("editable").on());
    let open = !s.q.is_empty() || s.open.iter().any(|k| k == key.s());
    let hits = tx!("rules.wl.n_hits", n = fmt(x.g("hits")), m = s.d.g("m"));
    h![
        "<div class=\"panel\" data-src=\"", key, "\">
<div class=\"ph wrap\"><button type=\"button\" class=\"btn xs ghost\" data-tg=\"", key, "\">", if open { "▾" } else { "▸" }, "</button><h3>", src(x, "label"), "</h3>
<span class=\"sub\">", src(x, "desc"), "</span><span class=\"sp\"></span>
<span class=\"sub\">", tx!("rules.wl.n_entries", n = fmt(x.g("count"))), when(!s.q.is_empty(), || h![" · ", tx!("rules.wl.n_match", n = fmt(x.g("match")))]), " · ", hits, "</span>",
        when(edit && x.g("count").on(), || h!["<button type=\"button\" class=\"btn danger sm\" data-clear>", t("rules.clear_all"), "</button>"]), "</div>",
        when(open, || {
            let groups = x.g("groups").arr();
            let rows = or(each(entries, |e| entry(e, edit)), || h!["<tr><td colspan=\"6\" class=\"empty\">", t(if s.q.is_empty() { "rules.wl.empty" } else { "rules.wl.no_match" }), "</td></tr>"]);
            h![
                when(!groups.is_empty(), || {
                    h!["<div class=\"pb w-grp\">", joined(groups, " ", |g| h!["<span class=\"tag mut\">", g.at(0), " <b>", fmt(g.at(1)), "</b></span>"]), "</div>"]
                }),
                "<div class=\"tablewrap", pick(entries.len() > 12, " tall"), "\"><table class=\"tbl compact w-tbl\"><colgroup><col style=\"width:220px\"><col>",
                pick(edit, "<col style=\"width:90px\"><col style=\"width:90px\"><col style=\"width:110px\"><col style=\"width:70px\">"), "</colgroup>
<thead><tr><th>", t("rules.wl.col_ip"), "</th><th>", t(if edit { "rules.col.note" } else { "rules.col.source" }), "</th>",
                when(edit, || h!["<th>", t("rules.col.by"), "</th><th>", t("rules.col.created"), "</th><th>", t("rules.col.drop"), "</th><th></th>"]), "</tr></thead>
<tbody>", rows, "</tbody></table></div>",
                when(x.g("match").f() > entries.len() as f64, || h!["<div class=\"pb mut small\">", tx!("rules.wl.first_n", n = fmt(entries.len())), "</div>"])
            ]
        }),
        "</div>"
    ]
}
fn entry(e: &Value, edit: bool) -> String {
    let v = e.g("value");
    h![
        "<tr><td class=\"mono\">",
        if v.s().contains('/') { ev(v) } else { h!["<span class=\"ipl\" data-ip=\"", v, "\" role=\"button\" tabindex=\"0\">", v, "</span>"] },
        "</td><td class=\"ell\">", e.g("label"), "</td>",
        when(edit, || {
            h![
                "<td>", e.g("created_by"), "</td><td title=\"", esc(dtf(e.g("created"))), "\">", esc(ago(e.g("created"))), "</td><td>", esc(leftf(e.g("expires"))), "</td>
<td class=\"r\"><button type=\"button\" class=\"btn xs ghost danger\" data-del=\"", e.g("id"), "\" data-label=\"", v, "\">", t("rules.remove_sm"), "</button></td>"
            ]
        }),
        "</tr>"
    ]
}

fn on_click(e: Event) {
    if let Some(b) = e.hit("[data-tg]") {
        S_.with_borrow_mut(|s| flip(&mut s.open, &b.data("tg")));
        render();
    } else if let Some(b) = e.hit("[data-del]") {
        run(remove(b.data("del"), b.data("label")));
    } else if e.hit("[data-clear]").is_some() {
        run(clear());
    }
}
async fn remove(id: String, label: String) -> Res<()> {
    if !confirm_box(&t("rules.wl.del_title"), &h!["<code>", esc(&label), "</code>"], &t("common.remove"), true).await {
        return Ok(());
    }
    post_ok("/api/unban", &json!({ "id": id.parse::<i64>().unwrap_or(0) }), "rules.err.remove").await?;
    toast(&tx!("rules.wl.deleted", v = label));
    emit("unbanned", &json!({}));
    load(true).await
}
async fn clear() -> Res<()> {
    let count = S_.with_borrow(|s| s.d.g("sources").arr().iter().find(|x| x.g("key").s() == "manual").map(|x| fmt(x.g("count"))).unwrap_or_default());
    let all = api("/api/bans?all=1").await?;
    let ids: Vec<&Value> = all.arr().iter().filter(|b| b.g("action").s() == "allow" && b.g("created_by").s() != "bots").map(|b| b.g("id")).collect();
    if ids.is_empty() {
        return Ok(());
    }
    let body = h!["<p>", tx!("rules.wl.clear_body", count = count), "</p><p class=\"mut small\">", t("rules.wl.clear_note"), "</p>"];
    if !confirm_box(&tx!("rules.wl.clear_title", n = fmt(ids.len())), &body, &t("rules.remove_all"), true).await {
        return Ok(());
    }
    let r = post_ok("/api/unban/bulk", &json!({ "ids": ids }), "rules.err.remove").await?;
    toast(&tx!("rules.wl.cleared", n = fmt(r.g("removed"))));
    emit("unbanned", &json!({}));
    load(true).await
}

async fn add() {
    let me = me();
    let (v, note, err) = (me.must("#w-v"), me.must("#w-note"), me.must("#w-err"));
    err.hide(true);
    let show = |m: &str| {
        err.txt(m);
        err.hide(false);
    };
    let Some(c) = parse_cidr(&v.val()) else { return show(&t("rules.wl.bad_value")) };
    let single = c.single();
    let value = if single { &c.addr } else { &c.str };
    let mut b = json!({ "kind": if single { "ip" } else { "net" }, "value": value, "action": "allow", "duration": me.must("#w-dur").val() });
    let n = note.val();
    if !n.trim().is_empty() {
        b["note"] = n.trim().into();
    }
    let r = async {
        post_ok("/api/ban", &b, "rules.err.add").await?;
        toast(&tx!("rules.wl.added", v = value));
        v.set_val("");
        note.set_val("");
        emit("wl", &json!({}));
        load(true).await
    };
    if let Err(e) = r.await {
        show(&e.message);
        toast_err(&e.message);
    }
}

async fn check() {
    let ip = me().must("#w-chk [name=ip]").val();
    let ip = ip.trim();
    if ip.is_empty() {
        return;
    }
    let html = match api(&format!("/api/whitelist/check?ip={}", encode(ip))).await {
        Ok(r) => {
            let l = r.g("in").arr();
            let (cls, key) = if l.is_empty() { ("mut", "rules.wl.not_in") } else { ("c-ok", "rules.wl.in") };
            h![
                "<div><span class=\"mono\">", r.g("ip"), "</span> → <b class=\"", cls, "\">", t(key), "</b></div>",
                each(l, |x| {
                    let e = x.g("entry");
                    let hit = when(e.on(), || h!["<span class=\"mono\">", e.g("value"), "</span> <span class=\"mut\">", e.g("label"), "</span>"]);
                    h!["<div class=\"small\"><span class=\"tag ok\">", src(x, "label"), "</span> ", hit, "</div>"]
                })
            ]
        }
        Err(e) => failed(&e.message),
    };
    me().must("#w-chkr").html(&html);
}
