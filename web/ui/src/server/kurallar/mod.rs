//! Rules: active rules (last request / idle / end), the form for a new rule, rate limit, challenge and bot settings,
//! Cloudflare zones, audit log (undo).
mod form;
mod list;
mod panels;

use super::kit::*;
use crate::prelude::*;

pub struct Kurallar;

/// Rows added to the table at a time; the next ones come when the last row is seen.
const PAGE: usize = 200;

#[derive(Clone)]
struct S {
    bans: Rc<Value>,
    /// Rows of `bans` after filter and sorting.
    view: Rc<Vec<usize>>,
    shown: usize,
    /// Column and direction (1 or -1).
    sort: Option<(String, f64)>,
    kind: String,
    q: String,
    hot: bool,
    action: &'static str,
}
thread_local! {
    static S_: RefCell<S> = RefCell::new(S { bans: Rc::default(), view: Rc::default(), shown: PAGE, sort: None, kind: String::new(), q: String::new(), hot: false, action: "deny" });
    static TICK: Interval = Interval::default();
}
fn me() -> HtmlElement {
    el("#tab-kurallar")
}
fn f(id: &str) -> HtmlElement {
    me().must(&format!("#{id}"))
}
fn kind_name(k: &str) -> String {
    kind_label(k).unwrap_or_else(|| k.into())
}

impl Tab for Kurallar {
    fn interval(&self) -> i32 {
        20000
    }
    fn init(&self, el: &HtmlElement) {
        el.html(&markup());
        form::init();
        list::init();
        panels::init();
    }
    fn show(&self) {
        TICK.with(|t| t.set(1000, list::tick));
        spawn(panels::load_settings());
    }
    fn hide(&self) {
        TICK.with(Interval::clear)
    }
    fn params(&self, p: &Value) {
        if p.g("prefill").on() {
            form::prefill(p.g("prefill"))
        }
    }
    fn refresh(&self, _: bool) -> Option<Job> {
        Some(Box::pin(async {
            let jobs: Vec<Job> = vec![
                Box::pin(async {
                    // the "bans" event draws the table
                    load_bans().await.map(|_| ()).inspect_err(|e| {
                        let m = tx!("rules.list.load_err", v = esc(&e.message));
                        me().must("#k-bans tbody").html(&h!["<tr><td colspan=\"12\" class=\"empty err\">", m, "</td></tr>"]);
                    })
                }),
                Box::pin(async {
                    panels::load_audit().await.inspect_err(|e| {
                        let m = tx!("rules.audit.load_err", v = esc(&e.message));
                        me().must("#k-audit tbody").html(&h!["<tr><td colspan=\"5\" class=\"empty err\">", m, "</td></tr>"]);
                    })
                }),
                Box::pin(async {
                    if load_stats(false).await.is_ok() {
                        form::fill_hosts()
                    }
                    Ok(())
                }),
            ];
            join(jobs).await.into_iter().collect()
        }))
    }
}

fn markup() -> String {
    let st = state();
    let wait = |cols: usize| h!["<tr><td colspan=\"", cols, "\" class=\"empty\">", t("common.loading"), "</td></tr>"];
    let th = |k: &str, l: String| h!["<th data-sort=\"", k, "\">", l, "</th>"];
    let number = |name: &str, key: &str| {
        let l = t(key);
        h!["<label>", l, "</label><input class=\"in num\" type=\"number\" min=\"1\" name=\"", name, "\" aria-label=\"", l, "\">"]
    };
    let check = |name: &str, key: &str| h!["<span></span><label class=\"chk\"><input type=\"checkbox\" name=\"", name, "\"> ", t(key), "</label>"];
    let save = |more: String| h!["<span></span><div class=\"btnrow\"><button class=\"btn pri\" type=\"submit\">", t("common.save"), "</button>", more, "</div>"];
    let form = h![
        r#"<div class="panel">
  <div class="ph"><h3>"#, t("rules.form.title"), r#"</h3></div>
  <form class="pb frm" id="k-form" autocomplete="off" novalidate>
    <label for="k-kind">"#, t("rules.col.kind"), r#"</label>
    <select class="in" id="k-kind">
      <option value="ip">IP</option><option value="net">"#, t("rules.form.k_net"), r#"</option><option value="asn">ASN</option>
      <option value="cc">"#, t("rules.form.k_cc"), r#"</option><option value="fp">"#, kind_name("fp"), r#"</option><option value="url">URL regex</option>
    </select>
    <label for="k-value">"#, t("rules.col.value"), r#"</label>
    <div class="stack"><textarea class="in mono" id="k-value" rows="1" spellcheck="false"></textarea><div class="hint" id="k-hint"></div></div>
    <label for="k-host" class="k-hostrow">Host</label>
    <div class="k-hostrow"><input class="in" id="k-host" list="k-hosts" placeholder=""#, t("rules.form.host_ph"), r#""><datalist id="k-hosts"></datalist></div>
    <label>"#, t("rules.col.action"), r#"</label>
    <div class="seg sm" id="k-action"><button type="button" data-v="deny" class="on">"#, t("rules.form.deny"), r#"</button><button type="button" data-v="challenge">Challenge</button></div>
    <label for="k-dur">"#, t("rules.col.duration"), r#"</label>
    <select class="in" id="k-dur">"#, dur_options(&st.dur), r#"</select>
    <label for="k-note">"#, t("rules.col.note"), r#"</label>
    <input class="in" id="k-note" maxlength="120" placeholder=""#, t("rules.form.optional"), r#"">
    <span></span>
    <label class="chk"><input type="checkbox" id="k-cf""#, pick(st.cf, " checked"), "> ", t("rules.form.push_cf"), r#"</label>
    <span></span>
    <div class="k-test" id="k-test" hidden></div>
    <span></span>
    <div class="btnrow"><button type="submit" class="btn danger" id="k-submit">"#, t("rules.form.title"), r#"</button><span class="dlg-err inline" id="k-err" hidden></span></div>
  </form>
</div>"#
    ];
    let list = h![
        r#"<div class="panel">
  <div class="ph wrap"><h3>"#, t("rules.list.title"), r#"</h3><span class="sub" id="k-count"></span>
    <div class="seg sm" id="k-kinds"></div>
    <label class="chk"><input type="checkbox" id="k-hot"> "#, t("rules.list.only_hot"), r#"</label>
    <span class="sp"></span>
    <input class="in" id="k-q" type="search" placeholder=""#, t("rules.list.filter_ph"), r#"" spellcheck="false">
    <button type="button" class="btn danger sm" id="k-clear" title=""#, t("rules.list.clear_tip"), "\">", t("rules.clear_all"), r#"</button></div>
  <div class="tablewrap tall k-bans-wrap">
    <table class="tbl" id="k-bans"><thead><tr>"#,
        th("kind", t("rules.col.kind")), th("value", t("rules.col.value")), th("host", "Host".into()), th("action", t("rules.col.action")), th("note", t("rules.col.note")), th("by", t("rules.col.by")),
        th("created", t("rules.col.created")), th("last", t("rules.col.last")), th("idle", t("rules.col.idle")), th("exp", t("rules.col.drop")),
        "<th data-sort=\"hits\" class=\"num\" title=\"", t("rules.list.h60_tip"), "\">60 ", t("core.unit.min"), "</th><th></th>
</tr></thead><tbody>", wait(12), "</tbody></table>
  </div>
</div>"
    ];
    let panel = |title: String, sub: &str, id: &str, body: String| {
        let sub = when(!sub.is_empty(), || h!["<span class=\"sp\"></span><span class=\"sub\">", sub, "</span>"]);
        h!["<div class=\"panel\"><div class=\"ph\"><h3>", title, "</h3>", sub, "</div><form class=\"pb frm\" id=\"", id, "\">", body, "</form></div>"]
    };
    let rl = h![
        check("enabled", "rules.set.enabled"), number("req_per_min", "rules.set.rpm"), number("block_minutes", "rules.set.block_min"), check("exempt_verified_bots", "rules.set.exempt"),
        save(h!["<span class=\"sub\">", t("rules.set.reloads"), "</span>"])
    ];
    let ch = h![number("ttl_hours", "rules.set.ttl"), number("difficulty", "rules.set.difficulty"), save(String::new())];
    let bots = h![check("auto_whitelist_verified", "rules.set.auto_wl"), check("auto_ban_fake", "rules.set.auto_ban"), save(String::new())];
    h![
        "<div class=\"rules-top\">", form, list, "</div>
<div class=\"panel\"><div class=\"ph\"><h3>", t("rules.wl.title"), "</h3><span class=\"sub\">", t("rules.list.wl_sub"), "</span><span class=\"sp\"></span><a class=\"btn ok sm\" href=\"#beyaz\">", t("rules.list.wl_go"), "</a></div></div>
<div class=\"cols4\">",
        panel(t("rules.set.rl"), &t("rules.set.per_ip"), "k-rl", rl),
        panel("Challenge".into(), "", "k-ch", ch),
        panel(t("rules.set.bots"), "", "k-bot", bots),
        "<div class=\"panel\"><div class=\"ph\"><h3>", t("rules.set.zones"), "</h3></div><div class=\"tablewrap\"><table class=\"tbl compact\" id=\"k-cf-zones\"><tbody><tr><td class=\"empty\">", t("common.loading"), "</td></tr></tbody></table></div></div>
</div>
<div class=\"panel\">
<div class=\"ph\"><h3>", t("rules.audit.title"), "</h3><span class=\"sub\">", t("rules.audit.sub"), "</span></div>
<div class=\"tablewrap tall\"><table class=\"tbl\" id=\"k-audit\">",
        thead(&[&t("rules.audit.time"), &t("rules.audit.who"), &t("rules.audit.what"), &t("rules.audit.detail"), ""]), "<tbody>", wait(5), "</tbody></table></div>
</div>"
    ]
}
