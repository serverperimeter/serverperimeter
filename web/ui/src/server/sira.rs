//! Order of decisions: order of the allow and block layers (drag and drop), on / off, "where does this request stop",
//! conflicts between allow and block. Source: /api/order, /api/order/trace, /api/order/conflicts
use super::kit::*;
use crate::i18n::has;
use crate::prelude::*;

pub struct Sira;

#[derive(Default)]
struct S {
    d: Value,
    order: Vec<String>,
    off: Vec<String>,
    dirty: bool,
    drag: Option<String>,
}
impl S {
    fn take(&mut self, d: Value) {
        let l = d.g("layers").arr();
        self.order = l.iter().map(|l| l.g("id").text()).collect();
        self.off = l.iter().filter(|l| !l.g("on").on()).map(|l| l.g("id").text()).collect();
        self.dirty = false;
        self.d = d;
    }
    fn layer(&self, id: &str) -> &Value {
        self.d.g("layers").arr().iter().find(|l| l.g("id").s() == id).unwrap_or(&Value::Null)
    }
}
thread_local! {
    static S_: RefCell<S> = RefCell::default();
}
fn me() -> HtmlElement {
    el("#tab-sira")
}
/// Name or description of a layer: translated by its id, the server's text when it is not known here. Escaped.
fn lay(l: &Value, f: &str) -> String {
    let k = format!("rules.order.layer.{}.{f}", l.g("id").s());
    if has(&k) { te(&k) } else { ev(l.g(f)) }
}
/// Results arrive as codes; a value without a code is data.
fn res(code: &str) -> String {
    t(&format!("rules.order.res.{code}"))
}

impl Tab for Sira {
    fn interval(&self) -> i32 {
        20000
    }
    fn init(&self, el: &HtmlElement) {
        el.html(&h![
            r#"<div class="panel">
  <div class="ph wrap"><h3>"#, t("rules.order.title"), r#"</h3><span class="sub">"#, t("rules.order.sub"), r#"</span>
    <span class="sp"></span><span class="sub" id="o-tot"></span>
    <button type="button" class="btn ghost" id="o-reset" title=""#, t("rules.order.reset_tip"), r#"">"#, t("rules.order.reset"), r#"</button>
    <button type="button" class="btn ghost" id="o-undo" disabled>"#, t("common.cancel"), r#"</button>
    <button type="button" class="btn pri" id="o-save" disabled>"#, t("rules.order.save"), r#"</button></div>
  <div class="o-flow" id="o-flow"></div>
</div>
<div class="cols2">
  <div class="panel">
    <div class="ph"><h3>"#, t("rules.order.trace_title"), r#"</h3><span class="sp"></span><span class="sub">"#, t("rules.order.trace_sub"), r#"</span></div>
    <form class="pb o-tf" id="o-tf" autocomplete="off">
      <input class="in mono" name="ip" placeholder=""#, t("rules.order.ip_ph"), r#"" required>
      <input class="in" name="host" placeholder=""#, t("rules.order.host_ph"), r#"">
      <input class="in mono" name="path" placeholder=""#, t("rules.order.path_ph"), r#"">
      <input class="in" name="ua" placeholder="User-Agent">
      <button class="btn pri" type="submit">"#, t("rules.order.trace_btn"), r#"</button>
    </form>
    <div class="pb" id="o-trace">"#, empty(&t("rules.order.enter_ip")), r#"</div>
  </div>
  <div class="panel">
    <div class="ph"><h3>"#, t("rules.order.conf_title"), r#"</h3><span class="sp"></span><span class="sub" id="o-csub">"#, t("rules.last60"), r#"</span></div>
    <div class="tablewrap tall" id="o-conf">"#, empty(&t("common.loading")), "</div>\n  </div>\n</div>"
        ]);
        let flow = el.must("#o-flow");
        flow.on("click", on_flow);
        flow.on("dragstart", |e| {
            let Some(r) = e.hit("[data-l]") else { return };
            S_.with_borrow_mut(|s| s.drag = Some(r.data("l")));
            if let Some(d) = drag(&e) {
                d.set_effect_allowed("move")
            }
            r.cls("drag", true);
        });
        flow.on("dragend", |e| {
            if let Some(r) = e.hit("[data-l]") {
                r.cls("drag", false)
            }
            S_.with_borrow_mut(|s| s.drag = None);
        });
        flow.on("dragover", |e| {
            if S_.with_borrow(|s| s.drag.is_some()) && e.hit("[data-l]:not(.pin)").is_some() {
                e.prevent_default()
            }
        });
        flow.on("drop", |e| {
            let Some(r) = e.hit("[data-l]:not(.pin)") else { return };
            let to = r.data("l");
            let Some(from) = S_.with_borrow(|s| s.drag.clone()).filter(|d| *d != to) else { return };
            e.prevent_default();
            let b = r.get_bounding_client_rect();
            let below = e.mouse().client_y() as f64 - b.top() > b.height() / 2.0;
            S_.with_borrow_mut(|s| {
                s.order.retain(|x| *x != from);
                if let Some(i) = s.order.iter().position(|x| *x == to) {
                    s.order.insert(i + below as usize, from)
                }
                s.dirty = true;
            });
            render_flow();
        });
        el.must("#o-save").on("click", |_| run(save()));
        el.must("#o-undo").on("click", |_| quiet(load()));
        el.must("#o-reset").on("click", |_| run(reset()));
        el.must("#o-tf").on("submit", |e| {
            e.prevent_default();
            spawn(trace());
        });
    }
    fn refresh(&self, _: bool) -> Option<Job> {
        Some(Box::pin(async {
            let d = api("/api/order").await?;
            S_.with_borrow_mut(|s| {
                if !s.dirty {
                    return s.take(d);
                }
                // the order being edited stays, only the counters are new
                s.d["total"] = d.g("total").clone();
                let Some(Value::Array(l)) = s.d.get_mut("layers") else { return };
                for x in l {
                    if let Some(n) = d.g("layers").arr().iter().find(|n| n.g("id") == x.g("id")) {
                        x["hits"] = n.g("hits").clone();
                    }
                }
            });
            render_flow();
            render_conf(&api("/api/order/conflicts").await?);
            Ok(())
        }))
    }
}

async fn load() -> Res<()> {
    let d = api("/api/order").await?;
    S_.with_borrow_mut(|s| s.take(d));
    render_flow();
    Ok(())
}

fn row(s: &S, l: &Value, i: usize, fixed: bool) -> String {
    let (name, cls) = match l.g("kind").s() {
        "allow" => (t("rules.order.kind.allow"), "ok"),
        "deny" => (t("rules.order.kind.deny"), "deny"),
        _ => ("CHALLENGE".into(), "chal"),
    };
    let (id, pinned) = (l.g("id"), l.g("pinned").on());
    let still = pinned || fixed;
    let on = fixed || !s.off.iter().any(|x| x == id.s());
    let total = s.d.g("total").f();
    let share = if total > 0.0 { 100.0 * l.g("hits").f() / total } else { 0.0 };
    let desc = lay(l, "desc");
    h![
        "<div class=\"o-row k-", cls, pick(pinned, " pin"), pick(!on, " off"), "\" data-l=\"", id, "\" ", pick(!still, "draggable=\"true\""), ">
<span class=\"o-n\">", when(!fixed, || (i + 1).to_string()), "</span>
<span class=\"o-h\" aria-hidden=\"true\">", if still { "—" } else { "⋮⋮" }, "</span>
<span class=\"tag ", cls, "\">", name, "</span>
<span class=\"o-lbl\"><b>", lay(l, "label"), "</b><span class=\"mut small\" title=\"", desc, "\">", desc, "</span></span>
<span class=\"o-hits\" title=\"", t("rules.order.hits_tip"), "\">", fmt(l.g("hits")), " <span class=\"mut small\">", pct(share), "</span></span>
<span class=\"o-act\">",
        when(!still, || {
            h![
                "<button type=\"button\" class=\"btn xs ghost\" data-mv=\"-1\" title=\"", t("rules.order.up"), "\">▲</button><button type=\"button\" class=\"btn xs ghost\" data-mv=\"1\" title=\"",
                t("rules.order.down"), "\">▼</button>"
            ]
        }),
        " ", when(!fixed && l.g("toggle").on(), || h!["<label class=\"chk\"><input type=\"checkbox\" data-tg", pick(on, " checked"), "> ", t("rules.order.on"), "</label>"]), "</span>
</div>"
    ]
}

fn render_flow() {
    const ARROW: &str = "<div class=\"o-arrow\">↓</div>";
    let (head, flow, dirty) = S_.with_borrow(|s| {
        let mode = s.d.g("mode");
        let mode = when(mode.s() != "normal", || h![" · ", tx!("rules.order.mode", v = mode)]);
        let rows = joined(s.order.iter().enumerate(), ARROW, |(i, id)| row(s, s.layer(id), i, false));
        let fixed = joined(s.d.g("fixed_after").arr(), ARROW, |l| row(s, l, 0, true));
        (
            h![tx!("rules.order.total", n = fmt(s.d.g("total"))), mode],
            h![rows, "<div class=\"o-sep\">", t("rules.order.fixed"), "</div>", fixed, ARROW, "<div class=\"o-row o-end\">", t("rules.order.end"), "</div>"],
            s.dirty,
        )
    });
    let me = me();
    me.must("#o-tot").txt(&head);
    me.must("#o-flow").html(&flow);
    me.must("#o-save").disable(!dirty);
    me.must("#o-undo").disable(!dirty);
}

fn on_flow(e: Event) {
    let Some(id) = e.hit("[data-l]").map(|r| r.data("l")) else { return };
    let done = if let Some(mv) = e.hit("[data-mv]") {
        let up = mv.data("mv") == "-1";
        S_.with_borrow_mut(|s| {
            let Some(i) = s.order.iter().position(|x| *x == id) else { return false };
            let Some(j) = (if up { i.checked_sub(1) } else { Some(i + 1) }).filter(|j| *j < s.order.len()) else { return false };
            if s.layer(&s.order[j]).g("pinned").on() {
                return false;
            }
            s.order.swap(i, j);
            true
        })
    } else if let Some(tg) = e.hit("[data-tg]") {
        let on = tg.checked();
        S_.with_borrow_mut(|s| {
            s.off.retain(|x| *x != id);
            if !on {
                s.off.push(id)
            }
        });
        true
    } else {
        false
    };
    if done {
        S_.with_borrow_mut(|s| s.dirty = true);
        render_flow();
    }
}

async fn save() -> Res<()> {
    let mut b = S_.with_borrow(|s| json!({ "order": s.order, "off": s.off, "simulate": true }));
    let sim = post("/api/order", &b).await?;
    let body = h![
        "<p>", tx!("rules.order.sim_changed", ips = fmt(sim.g("changed_ips")), req = fmt(sim.g("changed_requests"))), "</p>
<p>", tx!("rules.order.sim_split", deny = fmt(sim.g("newly_blocked_requests")), allow = fmt(sim.g("newly_allowed_requests"))), "</p>
<p class=\"mut small\">", t("rules.order.sim_note"), "</p>
<p class=\"mut small\">", t("rules.order.reload_note"), "</p>"
    ];
    if !confirm_box(&t("rules.order.save_title"), &body, &t("rules.apply"), false).await {
        return Ok(());
    }
    if let Some(o) = b.as_object_mut() {
        o.remove("simulate");
    }
    let r = post_ok("/api/order", &b, "rules.err.apply").await?;
    toast(&t(if r.g("changed").on() { "rules.order.applied" } else { "rules.order.nochange" }));
    S_.with_borrow_mut(|s| s.take(r));
    render_flow();
    Ok(())
}
async fn reset() -> Res<()> {
    if !confirm_box(&t("rules.order.reset_title"), &h!["<p>", t("rules.order.reset_body"), "</p>"], &t("rules.order.reset"), false).await {
        return Ok(());
    }
    post_ok("/api/order/reset", &json!({}), "rules.err.apply").await?;
    toast(&t("rules.order.reset_done"));
    load().await
}

async fn trace() {
    let form = me().must("#o-tf");
    let f = |k: &str| form.must(&format!("[name={k}]")).val().trim().to_string();
    let (ip, host, pq) = (f("ip"), f("host"), f("path"));
    if ip.is_empty() {
        return;
    }
    let mut p = pq.split('?');
    let path = p.next().filter(|p| !p.is_empty()).unwrap_or("/");
    let query = p.next().unwrap_or("");
    let ua = form.must("[name=ua]").val();
    let bx = me().must("#o-trace");
    bx.html(&empty(&t("rules.order.tracing")));
    let q = qs(&[("ip", &ip), ("host", &host), ("path", path), ("query", query), ("ua", &ua)]);
    bx.html(&match api(&format!("/api/order/trace{q}")).await {
        Ok(r) => trace_html(&r),
        Err(e) => failed(&e.message),
    });
}
fn trace_html(r: &Value) -> String {
    let code = r.g("final_code").s();
    let (cls, name) = if code == "deny" { ("c-deny", ev(r.g("final"))) } else { ("c-ok", esc(res(&format!("final_{code}")))) };
    let steps = each(r.g("steps").arr(), |s| {
        let cls = match s.g("result_code").s() {
            "deny" | "deny_lock" => "c-deny",
            "allow" => "c-ok",
            "no" | "off" => "mut",
            _ => "c-chal",
        };
        let v = when(s.g("value").on(), || {
            let v = if s.g("value_code").on() { res(s.g("value_code").s()) } else { s.g("value").text() };
            h![" <span class=\"mut small\">(", esc(cut(&v, 40)), ")</span>"]
        });
        h!["<li class=\"", cls, "\"><span>", lay(s, "label"), "</span><span>", esc(res(s.g("result_code").s())), v, "</span></li>"]
    });
    h![
        "<div class=\"o-tr-h\"><span class=\"mono\">", r.g("ip"), "</span> <span class=\"mut\">", r.g("cc"), " · ", r.g("asn"), "</span> → <b class=\"", cls, "\">", name, "</b></div>
<ol class=\"o-tr\">", steps, "</ol>"
    ]
}

/// Name of a source of a conflict. Escaped.
fn src(k: &Value) -> String {
    match k.s() {
        "abuse" => "AbuseIPDB".into(),
        s @ ("wl" | "bot_allow" | "rdns_allow" | "ban" | "feed") => te(&format!("rules.order.src.{s}")),
        _ => ev(k),
    }
}
fn render_conf(d: &Value) {
    let items = d.g("items").arr();
    me().must("#o-csub").txt(&h![fmt(items.len()), " IP · ", t("rules.last60")]);
    let tags = |v: &Value, cls: &str| joined(v.arr(), " ", |a| h!["<span class=\"tag ", cls, "\">", src(a), "</span>"]);
    me().must("#o-conf").html(&if items.is_empty() {
        empty(&t("rules.order.no_conf"))
    } else {
        h![
            "<table class=\"tbl compact\"><colgroup><col style=\"width:150px\"><col><col><col style=\"width:60px\"><col style=\"width:80px\"></colgroup>
<thead><tr><th>IP</th><th>", t("rules.order.col_allow"), "</th><th>", t("rules.order.col_deny"), "</th><th class=\"num\">", t("rules.col.req"), "</th><th>", t("rules.order.col_winner"), "</th></tr></thead><tbody>",
            each(items, |c| {
                let w = c.g("winner_code").s();
                h![
                    "<tr><td>", ipl(c.g("ip")), "</td><td>", tags(c.g("allow"), "ok"), "</td><td>", tags(c.g("deny"), "deny"), "</td><td class=\"num\">", fmt(c.g("n")), "</td>
<td><span class=\"tag ", if w == "allow" { "ok" } else { "deny" }, "\">", esc(res(w)), "</span></td></tr>"
                ]
            }),
            "</tbody></table>"
        ]
    });
}
