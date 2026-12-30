//! Heart of the panel: preferences, event bus, API, shared data, toast / tooltip / dialog, rule dialog.
use crate::dom::*;
use crate::i18n::{lang, t, tf};
use crate::json::{json, Jx, Value};
use crate::util::*;
use futures_channel::oneshot;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;

// ---------- lasting preferences ----------
pub fn pref(k: &str) -> Value {
    ls_get(&format!("hpm.{k}")).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null)
}
pub fn set_pref(k: &str, v: impl Into<Value>) {
    ls_set(&format!("hpm.{k}"), &v.into().to_string())
}

#[derive(Clone)]
pub struct State {
    /// Global window in minutes: 1, 5, 15, 30, 60.
    pub m: i64,
    pub tab: String,
    /// Global country filter.
    pub cc: Option<String>,
    /// Default rule duration.
    pub dur: String,
    /// "Send to Cloudflare too" by default.
    pub cf: bool,
}
thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
    static HANDLERS: RefCell<Vec<(u64, String, Handler)>> = const { RefCell::new(Vec::new()) };
    static NEXT: Cell<u64> = const { Cell::new(1) };
    static LEAVING: Cell<bool> = const { Cell::new(false) };
    static STORE: RefCell<Store> = RefCell::default();
    static STATS_REQ: Cell<(i64, u64)> = const { Cell::new((0, 0)) };
    static ROUTER: RefCell<Option<Rc<dyn Fn(&str, Value)>>> = const { RefCell::new(None) };
    static IP_OPENER: RefCell<Option<Rc<dyn Fn(&str)>>> = const { RefCell::new(None) };
    static MODAL: RefCell<Option<Close>> = const { RefCell::new(None) };
}
type Handler = Rc<dyn Fn(&Value)>;
type Close = Rc<dyn Fn()>;

fn first_state() -> State {
    let m = pref("m").i();
    let d = pref("dur").text();
    State {
        m: if [1, 5, 15, 30, 60].contains(&m) { m } else { 5 },
        tab: "genel".into(),
        cc: None,
        dur: if DURATIONS.contains(&d.as_str()) { d } else { DEFAULT_DUR.into() },
        cf: pref("cf") == Value::Bool(true),
    }
}
/// A copy of the shared state.
pub fn state() -> State {
    STATE.with_borrow_mut(|s| s.get_or_insert_with(first_state).clone())
}
pub fn set_state(f: impl FnOnce(&mut State)) {
    STATE.with_borrow_mut(|s| f(s.get_or_insert_with(first_state)))
}
pub fn set_defaults(dur: Option<&str>, cf: Option<bool>) {
    set_state(|s| {
        if let Some(d) = dur.filter(|d| DURATIONS.contains(d)) {
            s.dur = d.into();
            set_pref("dur", d);
        }
        if let Some(c) = cf {
            s.cf = c;
            set_pref("cf", c);
        }
    });
    emit("defaults", &Value::Null);
}

// ---------- event bus ----------
/// Subscription; `off()` ends it, dropping it does not.
pub struct Sub(u64);
impl Sub {
    pub fn off(&self) {
        HANDLERS.with_borrow_mut(|h| h.retain(|x| x.0 != self.0))
    }
}
/// Events: stats, bans, banned, unbanned, window, defaults, server, cc and those of single screens.
pub fn on(ev: &str, f: impl Fn(&Value) + 'static) -> Sub {
    let id = NEXT.replace(NEXT.get() + 1);
    HANDLERS.with_borrow_mut(|h| h.push((id, ev.into(), Rc::new(f))));
    Sub(id)
}
pub fn emit(ev: &str, data: &Value) {
    let l: Vec<Handler> = HANDLERS.with_borrow(|h| h.iter().filter(|x| x.1 == ev).map(|x| x.2.clone()).collect());
    for f in l {
        f(data)
    }
}

// ---------- API ----------
#[derive(Clone, Debug)]
pub struct ApiError {
    pub message: String,
    /// HTTP status; 0 when the server could not be reached.
    pub status: u16,
    pub data: Value,
}
impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
pub type Res<T = Value> = Result<T, ApiError>;

pub fn to_login() {
    if !LEAVING.replace(true) {
        let _ = window().location().set_href("/login");
    }
}

pub async fn fetch_text(path: &str) -> Option<String> {
    let r: web_sys::Response = JsFuture::from(window().fetch_with_str(path)).await.ok()?.unchecked_into();
    if !r.ok() {
        return None;
    }
    JsFuture::from(r.text().ok()?).await.ok()?.as_string()
}
async fn request(path: &str, method: &str, body: Option<&Value>) -> Res {
    if let Some(e) = crate::pro::licence::refusal(path) {
        return Err(e);
    }
    let init = web_sys::RequestInit::new();
    init.set_method(method);
    init.set_credentials(web_sys::RequestCredentials::SameOrigin);
    let h = web_sys::Headers::new().expect("headers");
    let _ = h.set("Accept", "application/json");
    let _ = h.set("X-SP-Lang", &lang());
    if let Some(b) = body {
        let _ = h.set("Content-Type", "application/json");
        init.set_body(&b.to_string().into());
    }
    init.set_headers(&h);
    let gone = |_| ApiError { message: t("core.api.unreachable"), status: 0, data: Value::Null };
    let r: web_sys::Response = JsFuture::from(window().fetch_with_str_and_init(path, &init)).await.map_err(gone)?.unchecked_into();
    let status = r.status();
    if status == 401 {
        to_login();
        return Err(ApiError { message: t("core.api.session_ended"), status, data: Value::Null });
    }
    let mut data = Value::Null;
    if r.headers().get("content-type").ok().flatten().is_some_and(|c| c.contains("json")) {
        if let Ok(p) = r.text() {
            data = JsFuture::from(p).await.ok().and_then(|s| s.as_string()).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null);
        }
    }
    if !r.ok() {
        let m = [data.g("err"), data.g("error")].into_iter().find(|v| v.on()).map(|v| v.text()).unwrap_or_else(|| format!("HTTP {status}"));
        return Err(ApiError { message: m, status, data });
    }
    Ok(data)
}
/// GET
pub async fn api(path: &str) -> Res {
    request(path, "GET", None).await
}
/// POST with a JSON body
pub async fn post(path: &str, body: &Value) -> Res {
    request(path, "POST", Some(body)).await
}
/// POST whose answer has to carry `ok`; `{ok: false, err}` becomes an error as well.
pub async fn post_ok(path: &str, body: &Value, fallback: &str) -> Res {
    let r = post(path, body).await?;
    if !r.on() || r.g("ok") == &Value::Bool(false) {
        return Err(ApiError { message: Some(r.g("err").text()).filter(|s| !s.is_empty()).unwrap_or_else(|| t(fallback)), status: 200, data: r });
    }
    Ok(r)
}
/// `?a=1&b=2`; empty values are left out.
pub fn qs(p: &[(&str, &str)]) -> String {
    let l: Vec<String> = p.iter().filter(|x| !x.1.is_empty()).map(|(k, v)| format!("{}={}", encode(k), encode(v))).collect();
    if l.is_empty() { String::new() } else { format!("?{}", l.join("&")) }
}

// ---------- shared data ----------
#[derive(Default)]
struct Store {
    stats: Option<Rc<Value>>,
    stats_at: f64,
    stats_m: i64,
    bans: Option<Rc<Value>>,
    ban_nets: Vec<Net>,
    /// Rules just added: they hide addresses before the lists are read again.
    pending: Vec<(Net, f64)>,
    server: Rc<Vec<(f64, Value)>>,
    server_err: Option<String>,
}
pub fn stats() -> Option<Rc<Value>> {
    STORE.with_borrow(|s| s.stats.clone())
}
/// Time and window of the last statistics.
pub fn stats_at() -> (f64, i64) {
    STORE.with_borrow(|s| (s.stats_at, s.stats_m))
}
/// Rules as an array; `None` until they were read.
pub fn bans() -> Option<Rc<Value>> {
    STORE.with_borrow(|s| s.bans.clone())
}
/// Ten minutes of /api/server: (epoch ms, answer).
pub fn server_history() -> Rc<Vec<(f64, Value)>> {
    STORE.with_borrow(|s| s.server.clone())
}
pub fn server_err() -> Option<String> {
    STORE.with_borrow(|s| s.server_err.clone())
}
pub fn push_server(r: Result<Value, String>) {
    STORE.with_borrow_mut(|s| match r {
        Ok(d) => {
            let l = Rc::make_mut(&mut s.server);
            l.push((now_ms(), d));
            if l.len() > 120 {
                l.drain(..l.len() - 120);
            }
            s.server_err = None;
        }
        Err(e) => s.server_err = Some(e),
    });
    emit("server", &Value::Null);
}

/// Statistics of the global window; shared by everyone who asks within 4 seconds.
pub async fn load_stats(force: bool) -> Res<Rc<Value>> {
    let m = state().m;
    let fresh = || STORE.with_borrow(|s| s.stats.clone().filter(|_| s.stats_m == m && now_ms() - s.stats_at < 4000.0));
    if !force {
        if let Some(d) = fresh() {
            return Ok(d);
        }
        // somebody else is asking already
        let id = STATS_REQ.get();
        if id.0 == m {
            while STATS_REQ.get() == id {
                sleep(30).await;
            }
            if let Some(d) = fresh() {
                return Ok(d);
            }
        }
    }
    let mine = (m, NEXT.replace(NEXT.get() + 1));
    STATS_REQ.set(mine);
    let r = api(&format!("/api/stats?m={m}")).await;
    if STATS_REQ.get() == mine {
        STATS_REQ.set((0, 0));
    }
    let d = Rc::new(r?);
    if m == state().m {
        STORE.with_borrow_mut(|s| (s.stats, s.stats_at, s.stats_m) = (Some(d.clone()), now_ms(), m));
        emit("stats", &d);
    }
    Ok(d)
}
pub async fn load_bans() -> Res<Rc<Value>> {
    let b = api("/api/bans").await?;
    let b = Rc::new(if b.is_array() { b } else { json!([]) });
    let nets = b.arr().iter().filter(|x| matches!(x.g("kind").s(), "ip" | "net")).filter_map(|x| parse_cidr(x.g("value").s())).collect();
    STORE.with_borrow_mut(|s| (s.bans, s.ban_nets) = (Some(b.clone()), nets));
    emit("bans", &b);
    Ok(b)
}
fn covered(s: &Store, ip: Ip) -> bool {
    s.ban_nets.iter().chain(s.pending.iter().map(|p| &p.0)).any(|n| contains(n, ip))
}
/// Rows whose `ip` no active rule covers.
pub fn visible_ips(list: &[Value]) -> Vec<&Value> {
    STORE.with_borrow_mut(|s| {
        let now = now_ms();
        s.pending.retain(|p| p.1 > now);
        list.iter().filter(|e| parse_ip(e.g("ip").s()).is_none_or(|ip| !covered(s, ip))).collect()
    })
}
/// Does an active or just added rule cover the address?
pub fn ip_covered(ip: &str) -> bool {
    parse_ip(ip).is_some_and(|ip| {
        STORE.with_borrow_mut(|s| {
            let now = now_ms();
            s.pending.retain(|p| p.1 > now);
            covered(s, ip)
        })
    })
}
/// Networks of the rules added in the last two minutes.
pub fn pending_nets() -> Vec<Net> {
    let now = now_ms();
    STORE.with_borrow_mut(|s| {
        s.pending.retain(|p| p.1 > now);
        s.pending.iter().map(|p| p.0.clone()).collect()
    })
}
pub fn add_pending(net: Net) {
    STORE.with_borrow_mut(|s| s.pending.push((net, now_ms() + 120_000.0)))
}
/// The rule for this single address was taken back.
pub fn drop_pending_ip(ip: &str) {
    STORE.with_borrow_mut(|s| s.pending.retain(|(n, _)| n.addr != ip && n.str.split('/').next() != Some(ip)))
}

// ---------- hooks filled by the shell and the drawer ----------
pub fn set_router(f: impl Fn(&str, Value) + 'static) {
    ROUTER.with_borrow_mut(|r| *r = Some(Rc::new(f)))
}
/// Opens a tab; `params` is an object or null.
pub fn go(tab: &str, params: Value) {
    if let Some(f) = ROUTER.with_borrow(|r| r.clone()) {
        f(tab, params)
    }
}
pub fn set_ip_opener(f: impl Fn(&str) + 'static) {
    IP_OPENER.with_borrow_mut(|r| *r = Some(Rc::new(f)))
}
pub fn open_ip(ip: &str) {
    if let Some(f) = IP_OPENER.with_borrow(|r| r.clone()) {
        f(ip)
    }
}

// ---------- toast ----------
pub fn toast(msg: &str) {
    toast_as(msg, "ok")
}
pub fn toast_err(msg: &str) {
    toast_as(msg, "err")
}
pub fn toast_as(msg: &str, kind: &str) {
    if LEAVING.get() {
        return;
    }
    let bx = el("#toasts");
    let b = create("div", &format!("toast {kind}"));
    let err = kind == "err";
    b.set("role", if err { "alert" } else { "status" });
    b.txt(msg);
    bx.add(&b);
    while bx.child_element_count() > 4 {
        bx.first_element_child().map(|e| e.remove());
    }
    after(if err { 7000 } else { 3500 }, move || {
        b.cls("out", true);
        after(250, move || b.remove());
    });
}

// ---------- tooltip ----------
pub mod tip {
    use super::*;
    pub fn show(html: &str, e: &MouseEvent) {
        let b = el("#tip");
        b.html(html);
        b.hide(false);
        follow(e)
    }
    pub fn follow(e: &MouseEvent) {
        let b = el("#tip");
        if b.hidden() {
            return;
        }
        let (pad, w, h) = (14.0, b.offset_width() as f64, b.offset_height() as f64);
        let size = |v: Result<wasm_bindgen::JsValue, _>| v.ok().and_then(|v| v.as_f64()).unwrap_or(0.0);
        let (iw, ih) = (size(window().inner_width()), size(window().inner_height()));
        let (cx, cy) = (e.client_x() as f64, e.client_y() as f64);
        let x = if cx + pad + w > iw - 6.0 { (cx - w - pad).max(6.0) } else { cx + pad };
        let y = if cy + pad + h > ih - 6.0 { (cy - h - pad).max(6.0) } else { cy + pad };
        b.css("transform", &format!("translate({x}px,{y}px)"));
    }
    pub fn hide() {
        if let Some(b) = find("#tip") {
            b.hide(true)
        }
    }
}

// ---------- dialog ----------
#[derive(Clone)]
pub struct Modal {
    pub dlg: HtmlElement,
    close: Close,
}
impl Modal {
    pub fn close(&self) {
        (self.close)()
    }
}
pub fn open_modal(html: &str, cls: &str) -> Modal {
    open_modal_with(html, cls, || {})
}
/// `on_close` runs once, however the dialog is closed.
pub fn open_modal_with(html: &str, cls: &str, on_close: impl FnOnce() + 'static) -> Modal {
    let old = MODAL.with_borrow(|m| m.clone());
    if let Some(c) = old {
        c()
    }
    let back = el("#modal");
    back.html(&format!("<div class=\"dlg {cls}\" role=\"dialog\" aria-modal=\"true\" tabindex=\"-1\">{html}</div>"));
    back.hide(false);
    let dlg: HtmlElement = back.first_element_child().expect("dialog").unchecked_into();
    let prev = document().active_element();
    let subs: Rc<RefCell<Vec<Listener>>> = Rc::default();
    let done = RefCell::new(Some(on_close));
    let close: Close = {
        let (subs, back) = (subs.clone(), back.clone());
        Rc::new(move || {
            let Some(f) = done.borrow_mut().take() else { return };
            subs.borrow().iter().for_each(Listener::off);
            back.hide(true);
            back.html("");
            MODAL.with_borrow_mut(|m| *m = None);
            if let Some(p) = prev.as_ref().filter(|p| p.is_connected()) {
                p.focus_()
            }
            f()
        })
    };
    let (c, b, c2) = (close.clone(), back.clone(), close.clone());
    subs.borrow_mut().extend([
        Listener::new(&document(), "keydown", true, move |e| {
            if e.key() == "Escape" {
                e.stop_propagation();
                c()
            }
        }),
        Listener::new(&back, "mousedown", false, move |e| {
            if e.target_el().as_ref() == Some(&b) {
                c2()
            }
        }),
    ]);
    for x in dlg.qa("[data-x]") {
        let c = close.clone();
        x.on("click", move |_| c());
    }
    MODAL.with_borrow_mut(|m| *m = Some(close.clone()));
    let d = dlg.clone();
    after(0, move || d.q("[autofocus]").or_else(|| d.q("[data-ok]")).unwrap_or(d).focus_());
    Modal { dlg, close }
}

/// `body` is markup, the rest is text. `ok`: "" = "Confirm".
pub async fn confirm_box(title: &str, body: &str, ok: &str, danger: bool) -> bool {
    let (tx, rx) = oneshot::channel();
    let tx = Rc::new(RefCell::new(Some(tx)));
    let send = |tx: &Rc<RefCell<Option<oneshot::Sender<bool>>>>, v| {
        if let Some(t) = tx.borrow_mut().take() {
            let _ = t.send(v);
        }
    };
    let ok = if ok.is_empty() { t("common.confirm") } else { ok.into() };
    let body = if body.is_empty() { String::new() } else { format!("<div class=\"dlg-body\">{body}</div>") };
    let tx2 = tx.clone();
    let m = open_modal_with(
        &format!(
            "<h4>{}</h4>{body}<div class=\"dlg-foot\"><button type=\"button\" class=\"btn ghost\" data-x>{}</button><button type=\"button\" class=\"btn {}\" data-ok>{}</button></div>",
            esc(title),
            t("common.cancel"),
            if danger { "danger" } else { "pri" },
            esc(ok)
        ),
        "",
        move || send(&tx2, false),
    );
    let m2 = m.clone();
    m.dlg.must("[data-ok]").on("click", move |_| {
        send(&tx, true);
        m2.close()
    });
    rx.await.unwrap_or(false)
}

// ---------- rule dialog ----------
/// What to make a rule for: either `ip` (with `scope` "ip" or "net") or `kind` + `value`.
#[derive(Clone, Default)]
pub struct Rule {
    pub ip: String,
    pub scope: String,
    pub kind: String,
    pub value: String,
    pub name: String,
    pub host: String,
    pub action: String,
    pub duration: String,
    pub push_cf: Option<bool>,
    pub note: String,
    pub title: String,
    pub warn: String,
    /// Sites offered for a country rule; `None`: those of the statistics.
    pub hosts: Option<Vec<String>>,
}
impl Rule {
    pub fn ip(ip: &str) -> Rule {
        Rule { ip: ip.into(), scope: "ip".into(), ..Rule::default() }
    }
    pub fn net_of_ip(ip: &str) -> Rule {
        Rule { ip: ip.into(), scope: "net".into(), ..Rule::default() }
    }
    pub fn of(kind: &str, value: &str) -> Rule {
        Rule { kind: kind.into(), value: value.into(), ..Rule::default() }
    }
}
#[derive(Default)]
struct Described {
    label: String,
    sub: String,
    net: Option<Net>,
    warn: String,
}
fn describe(o: &Rule) -> Described {
    if !o.ip.is_empty() {
        let Some(ip) = parse_ip(&o.ip) else { return Described { label: o.ip.clone(), ..Default::default() } };
        if o.scope == "net" {
            let n = net_of(ip, if ip.v == 4 { 24 } else { 64 });
            return Described { label: n.str.clone(), sub: tf("core.rule.block_of", &[("ip", &o.ip), ("size", &net_size(&n))]), net: Some(n), warn: String::new() };
        }
        return Described { label: o.ip.clone(), sub: t("core.rule.single_ip"), net: Some(net_of(ip, if ip.v == 4 { 32 } else { 128 })), warn: String::new() };
    }
    match o.kind.as_str() {
        "ip" | "net" => {
            let Some(n) = parse_cidr(&o.value) else { return Described { label: o.value.clone(), ..Default::default() } };
            let single = n.single();
            let mut d = Described { label: if single { n.addr.clone() } else { n.str.clone() }, sub: if single { t("core.rule.single_ip") } else { net_size(&n) }, ..Default::default() };
            if !single && !n.exact {
                d.sub += &format!(" · {}", tf("core.rule.net_applied", &[("addr", &n.addr), ("net", &n.str)]));
            }
            if !single && n.bits < if n.v == 4 { 16 } else { 32 } {
                d.warn = t("core.rule.wide_warn");
            }
            d.net = Some(n);
            d
        }
        "cc" => Described { label: format!("{} · {}", o.value, cc_name(&o.value)), ..Default::default() },
        "asn" if !o.name.is_empty() => Described { label: format!("{} · {}", o.value, o.name), ..Default::default() },
        _ => Described { label: o.value.clone(), ..Default::default() },
    }
}
fn ok_label(action: &str) -> String {
    t(if action == "challenge" { "core.rule.do_challenge" } else { "core.rule.do_ban" })
}

/// Asks for action, duration and note, adds the rule. `None`: cancelled.
pub async fn action_dialog(o: Rule) -> Option<Value> {
    let mut d = describe(&o);
    if !o.warn.is_empty() {
        d.warn = o.warn.clone();
    }
    let kind = if o.ip.is_empty() { o.kind.clone() } else { "ip".to_string() };
    if kind == "asn" && is_protected_asn(&o.value) {
        toast_err(&tf("core.rule.protected_asn", &[("asn", &o.value)]));
        return None;
    }
    let can_chal = kind != "fp";
    let action = Rc::new(RefCell::new(if o.action == "challenge" && can_chal { "challenge" } else { "deny" }.to_string()));
    let hosts = (kind == "cc").then(|| o.hosts.clone().unwrap_or_else(|| stats().map(|s| s.g("hosts").arr().iter().map(|h| h.g("host").text()).collect()).unwrap_or_default()));
    let st = state();
    let title = if !o.title.is_empty() {
        o.title.clone()
    } else if ["ip", "net", "asn", "cc", "fp", "url"].contains(&kind.as_str()) {
        t(&format!("core.rule.title.{kind}"))
    } else {
        t("core.rule.title.any")
    };
    let sub = if d.sub.is_empty() { String::new() } else { format!("<span class=\"mut\">{}</span>", esc(&d.sub)) };
    let warn = if d.warn.is_empty() { String::new() } else { format!("<div class=\"warnline\">{}</div>", esc(&d.warn)) };
    let host = hosts
        .map(|l| {
            let opts: String = l.iter().map(|h| format!("<option{}>{}</option>", if *h == o.host { " selected" } else { "" }, esc(h))).collect();
            format!("<label for=\"dlg-host\">Host</label><select class=\"in\" id=\"dlg-host\" data-f=\"host\"><option value=\"\">{}</option>{opts}</select>", t("core.rule.all_hosts"))
        })
        .unwrap_or_default();
    let html = format!(
        r#"<h4>{title}</h4>
<div class="dlg-target"><code>{label}</code>{sub}</div>{warn}
<div class="frm">
<label>{l_action}</label>
<div class="seg sm" data-seg="action"><button type="button" data-v="deny">{l_deny}</button><button type="button" data-v="challenge"{chal}>Challenge</button></div>
<label for="dlg-dur">{l_dur}</label><select class="in" id="dlg-dur" data-f="dur">{durs}</select>
{host}
<label for="dlg-note">{l_note}</label><input class="in" id="dlg-note" data-f="note" maxlength="120" value="{note}" placeholder="{optional}">
<span></span><label class="chk"><input type="checkbox" data-f="cf"{cf}> {l_cf}</label>
</div>
<div class="dlg-err" hidden></div>
<div class="dlg-foot"><button type="button" class="btn ghost" data-x>{cancel}</button><button type="button" class="btn danger" data-ok>{ok}</button></div>"#,
        title = esc(title),
        label = esc(&d.label),
        l_action = t("core.rule.action"),
        l_deny = t("core.rule.deny"),
        chal = if can_chal { String::new() } else { format!(" disabled title=\"{}\"", t("core.rule.no_fp_challenge")) },
        l_dur = t("core.rule.duration"),
        durs = dur_options(if o.duration.is_empty() { &st.dur } else { &o.duration }),
        l_note = t("core.rule.note"),
        note = esc(&o.note),
        optional = t("core.rule.optional"),
        cf = if o.push_cf.unwrap_or(st.cf) { " checked" } else { "" },
        l_cf = t("core.rule.push_cf"),
        cancel = t("common.cancel"),
        ok = ok_label(&action.borrow()),
    );
    let (tx, rx) = oneshot::channel::<Option<Value>>();
    let tx = Rc::new(RefCell::new(Some(tx)));
    let tx2 = tx.clone();
    let m = open_modal_with(&html, "", move || {
        if let Some(t) = tx2.borrow_mut().take() {
            let _ = t.send(None);
        }
    });
    let ok = m.dlg.must("[data-ok]");
    let seg = m.dlg.must("[data-seg=\"action\"]");
    let paint = {
        let (seg, ok, action) = (seg.clone(), ok.clone(), action.clone());
        move || {
            let a = action.borrow();
            seg.qa("button").iter().for_each(|b| b.cls("on", b.data("v") == *a));
            ok.txt(&ok_label(&a));
            ok.set_class_name(if *a == "challenge" { "btn warn" } else { "btn danger" });
        }
    };
    paint();
    let act = action.clone();
    seg.on("click", move |e| {
        if let Some(b) = e.hit("button").filter(|b| !b.disabled()) {
            *act.borrow_mut() = b.data("v");
            paint()
        }
    });
    let (d, o) = (Rc::new(d), Rc::new(o));
    ok.clone().on("click", move |_| {
        let (m, ok, tx, d, o, kind, action) = (m.clone(), ok.clone(), tx.clone(), d.clone(), o.clone(), kind.clone(), action.borrow().clone());
        spawn(async move {
            let f = |k: &str| m.dlg.q(&format!("[data-f=\"{k}\"]"));
            let val = |k: &str| f(k).map(|e| e.val()).unwrap_or_default();
            let (duration, push_cf, note) = (val("dur"), f("cf").is_some_and(|e| e.checked()), val("note").trim().to_string());
            let mut b = json!({ "action": action, "duration": duration, "push_cf": push_cf });
            if o.ip.is_empty() {
                b["kind"] = kind.as_str().into();
                b["value"] = if d.net.is_some() { d.label.as_str() } else { o.value.as_str() }.into();
            } else {
                b["ip"] = o.ip.as_str().into();
                b["scope"] = if o.scope.is_empty() { "ip" } else { o.scope.as_str() }.into();
            }
            let host = if f("host").is_some() { val("host") } else { o.host.clone() };
            if !host.is_empty() {
                b["host"] = host.as_str().into();
            }
            if !note.is_empty() {
                b["note"] = note.into();
            }
            let err = m.dlg.must(".dlg-err");
            ok.disable(true);
            err.hide(true);
            let r = match post_ok("/api/ban", &b, "core.rule.add_failed").await {
                Ok(r) => r,
                Err(e) => {
                    err.txt(&e.message);
                    err.hide(false);
                    ok.disable(false);
                    toast_err(&e.message);
                    return;
                }
            };
            let done = tx.borrow_mut().take();
            m.close();
            let at = if host.is_empty() { String::new() } else { format!(" @ {host}") };
            toast(&tf(if action == "challenge" { "core.rule.challenge_added" } else { "core.rule.banned" }, &[("v", &format!("{}{at}", d.label))]));
            set_defaults(Some(&duration), Some(push_cf));
            mark_banned(d.net.as_ref(), &kind, &action, if o.ip.is_empty() { b["value"].s() } else { &o.ip });
            if let Some(t) = done {
                let _ = t.send(Some(r));
            }
        });
    });
    rx.await.ok().flatten()
}

/// After an address or network rule: covered addresses leave every table at once, then the data is read again.
pub fn mark_banned(net: Option<&Net>, kind: &str, action: &str, value: &str) {
    if let Some(n) = net {
        add_pending(n.clone())
    }
    emit("banned", &json!({ "net": net.map(|n| n.str.as_str()), "kind": kind, "action": action, "value": value }));
}
/// Undo of a rule just added: its addresses may show again at once.
pub fn unmark_banned(net: &Net) {
    STORE.with_borrow_mut(|s| s.pending.retain(|p| p.0 != *net))
}
/// Adds a rule without a dialog; `label`: how to name it in the toast ("" = its value).
pub async fn post_ban(body: &Value, label: &str) -> Option<Value> {
    match post_ok("/api/ban", body, "core.rule.add_failed").await {
        Err(e) => {
            toast_err(&e.message);
            None
        }
        Ok(r) => {
            let (kind, action, value) = (body.g("kind").s(), body.g("action").s(), body.g("value").s());
            toast(&tf(if action == "challenge" { "core.rule.challenge_added" } else { "core.rule.added" }, &[("v", &if label.is_empty() { value } else { label })]));
            let net = if matches!(kind, "ip" | "net") { parse_cidr(value) } else { None };
            mark_banned(net.as_ref(), kind, action, value);
            Some(r)
        }
    }
}
