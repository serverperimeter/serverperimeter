//! Form for a new rule: checks the value while it is typed and tries a URL pattern on the last requests.
use super::*;

pub fn init() {
    f("k-kind").on("change", |_| {
        sync_kind();
        test_value();
    });
    let test = debounce(150, test_value);
    f("k-value").on("input", move |_| test());
    f("k-action").on("click", |e| {
        if let Some(b) = e.hit("button").filter(|b| !b.disabled()) {
            set_action(&b.data("v"))
        }
    });
    f("k-dur").on("change", |e| {
        if let Some(x) = e.target_el() {
            set_defaults(Some(&x.val()), None)
        }
    });
    f("k-cf").on("change", |e| {
        if let Some(x) = e.target_el() {
            set_defaults(None, Some(x.checked()))
        }
    });
    f("k-form").on("submit", |e| {
        e.prevent_default();
        spawn(submit());
    });
    on("defaults", |_| {
        let s = state();
        f("k-dur").set_val(&s.dur);
        f("k-cf").set_checked(s.cf);
    });
    sync_kind();
}
pub fn prefill(x: &Value) {
    f("k-kind").set_val(&or(x.g("kind").text(), || "url".into()));
    sync_kind();
    f("k-value").set_val(&x.g("value").text());
    f("k-note").set_val(&x.g("note").text());
    set_action(x.g("action").s());
    test_value();
    smooth_to(&f("k-form"), true);
    f("k-value").focus_();
}
pub fn fill_hosts() {
    let hosts = stats().map(|s| each(s.g("hosts").arr(), |h| h!["<option value=\"", h.g("host"), "\">"])).unwrap_or_default();
    f("k-hosts").html(&hosts);
}

fn set_action(a: &str) {
    let a = if a == "challenge" { "challenge" } else { "deny" };
    S_.with_borrow_mut(|s| s.action = a);
    f("k-action").qa("button").iter().for_each(|b| b.cls("on", b.data("v") == a));
    f("k-submit").set_class_name(if a == "challenge" { "btn warn" } else { "btn danger" });
}
fn sync_kind() {
    let kind = f("k-kind").val();
    let v = f("k-value");
    let hint = if kind == "asn" { "AS12345".into() } else { t(&format!("rules.form.ph_{kind}")) };
    v.set("placeholder", &hint);
    v.set("rows", if kind == "url" { "3" } else { "1" });
    me().qa(".k-hostrow").iter().for_each(|x| x.hide(kind != "cc"));
    let fp = kind == "fp";
    let chal = f("k-action").must("button[data-v=\"challenge\"]");
    chal.disable(fp);
    chal.set("title", &when(fp, || t("rules.form.fp_nochal")));
    set_action(if fp { "deny" } else { S_.with_borrow(|s| s.action) });
    f("k-hint").txt("");
    f("k-test").hide(kind != "url");
}
fn autosize() {
    if f("k-kind").val() == "url" {
        let v = f("k-value");
        v.set("rows", &v.val().encode_utf16().count().div_ceil(48).clamp(3, 6).to_string());
    }
}

#[derive(Default)]
struct Valid {
    value: String,
    msg: String,
    warn: String,
    net: Option<Net>,
}
/// Checks a value; the error is the text to show.
fn validate(kind: &str, raw: &str) -> Result<Valid, String> {
    let s = raw.trim();
    let plain = |v: String| Ok(Valid { value: v, ..Valid::default() });
    if s.is_empty() {
        return Err(t("rules.v.empty"));
    }
    match kind {
        "ip" => {
            let n = parse_cidr(s).filter(|_| parse_ip(s).is_some()).ok_or_else(|| t("rules.v.ip"))?;
            Ok(Valid { value: n.addr.clone(), net: Some(n), ..Valid::default() })
        }
        "net" => {
            let n = parse_cidr(s).ok_or_else(|| t("rules.v.cidr"))?;
            Ok(Valid {
                value: n.str.clone(),
                msg: when(!n.exact, || tx!("rules.v.net_adj", addr = n.addr, net = n.str)),
                warn: when(n.bits < if n.v == 4 { 16 } else { 32 }, || t("rules.v.wide")),
                net: Some(n),
            })
        }
        "asn" => {
            let d = s.get(..2).filter(|p| p.eq_ignore_ascii_case("as")).map_or(s, |_| &s[2..]);
            if d.is_empty() || d.len() > 10 || !d.bytes().all(|c| c.is_ascii_digit()) {
                return Err(t("rules.v.asn"));
            }
            let v = format!("AS{d}");
            if is_protected_asn(&v) { Err(tx!("rules.v.asn_prot", v = v)) } else { plain(v) }
        }
        "cc" => {
            if s.len() != 2 || !s.bytes().all(|c| c.is_ascii_alphabetic()) {
                return Err(t("rules.v.cc"));
            }
            let v = s.to_ascii_uppercase();
            Ok(Valid { msg: cc_name(&v), value: v, ..Valid::default() })
        }
        "fp" if s.len() == 8 && s.bytes().all(|c| c.is_ascii_hexdigit()) => plain(s.to_ascii_lowercase()),
        "fp" => Err(t("rules.v.fp")),
        "url" => regex(s).map_err(|e| tx!("rules.v.regex", v = e)).and_then(|_| plain(s.into())),
        _ => Err(t("rules.v.kind")),
    }
}
/// `new RegExp(s)`, with its error as a text instead of an exception.
fn regex(s: &str) -> Result<js_sys::RegExp, String> {
    let ctor: js_sys::Function = js_sys::Reflect::get(&js_sys::global(), &"RegExp".into()).map_err(|_| String::new())?.unchecked_into();
    js_sys::Reflect::construct(&ctor, &js_sys::Array::of1(&s.into()))
        .map(|r| r.unchecked_into())
        .map_err(|e| js_sys::Reflect::get(&e, &"message".into()).ok().and_then(|m| m.as_string()).unwrap_or_default())
}

fn test_value() {
    let (kind, raw, hint, bx) = (f("k-kind").val(), f("k-value").val(), f("k-hint"), f("k-test"));
    autosize();
    if raw.trim().is_empty() {
        hint.txt("");
        hint.set_class_name("hint");
        bx.html("");
        return;
    }
    let v = validate(&kind, &raw);
    let (text, cls) = match &v {
        Ok(v) => (joined([&v.msg, &v.warn].into_iter().filter(|x| !x.is_empty()), " · ", String::clone), if v.warn.is_empty() { "hint" } else { "hint warn" }),
        Err(m) => (m.clone(), "hint bad"),
    };
    hint.txt(&text);
    hint.set_class_name(cls);
    if kind != "url" {
        return;
    }
    let Some(re) = v.ok().and_then(|v| regex(&v.value).ok()) else { return bx.html("") };
    let ring = crate::ws::ring();
    let (mut hit, mut samples) = (0, vec![]);
    for e in &ring {
        let q = e.g("query").text();
        let q = if q.is_empty() || q.starts_with('?') { q } else { format!("?{q}") };
        let key = format!("{}{}{q}", e.g("host").text(), e.g("path").text());
        if re.test(&key) {
            hit += 1;
            if samples.len() < 4 {
                samples.push(esc(key))
            }
        }
    }
    let l = joined(&samples, "", |s| h!["<div class=\"mono clip\" title=\"", s, "\">", s, "</div>"]);
    bx.html(&h!["<div>", tx!("rules.form.test", total = fmt(ring.len()), hit = fmt(hit)), "</div>", l]);
}

async fn submit() {
    let kind = f("k-kind").val();
    let err = f("k-err");
    err.hide(true);
    let show = |m: &str| {
        err.txt(m);
        err.hide(false);
    };
    let v = match validate(&kind, &f("k-value").val()) {
        Ok(v) => v,
        Err(m) => {
            show(&m);
            return f("k-value").focus_();
        }
    };
    let host = when(kind == "cc", || f("k-host").val().trim().into());
    let action = S_.with_borrow(|s| s.action);
    let mut b = json!({ "kind": kind, "value": v.value, "action": action, "duration": f("k-dur").val(), "push_cf": f("k-cf").checked() });
    if !host.is_empty() {
        b["host"] = host.as_str().into();
    }
    let note = f("k-note").val();
    if !note.trim().is_empty() {
        b["note"] = note.trim().into();
    }
    let everywhere = kind == "cc" && host.is_empty();
    if everywhere || !v.warn.is_empty() {
        let why = if kind == "cc" { t("rules.form.no_host") } else { esc(&v.warn) };
        let body = h!["<code>", esc(kind_name(&kind)), " ", esc(&v.value), "</code><p>", why, "</p>"];
        if !confirm_box(&t("rules.form.wide_title"), &body, &t("rules.form.add_anyway"), true).await {
            return;
        }
    }
    let btn = f("k-submit");
    btn.disable(true);
    let r = post_ok("/api/ban", &b, "rules.err.add_rule").await;
    btn.disable(false);
    if let Err(e) = r {
        show(&e.message);
        return toast_err(&e.message);
    }
    let at = when(!host.is_empty(), || format!(" @ {host}"));
    toast(&tx!("rules.form.added", v = h![kind_name(&kind), " ", v.value, at]));
    f("k-value").set_val("");
    f("k-note").set_val("");
    test_value();
    mark_banned(v.net.as_ref(), &kind, action, &v.value);
}
