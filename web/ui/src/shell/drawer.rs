//! Drawer with the details of an ASN: GET /api/asn/<asn>?m=60. Addresses open their profile page in a window of their own.
use super::kit::*;
use crate::prelude::*;

thread_local! {
    /// "AS123" while the drawer is open.
    static CUR: RefCell<Option<String>> = const { RefCell::new(None) };
    static SEQ: Cell<u64> = const { Cell::new(0) };
}
fn cur() -> Option<String> {
    CUR.with_borrow(|c| c.clone())
}
fn bx() -> HtmlElement {
    el("#drawer")
}

pub fn init() {
    // the same address opens again in the same (named) window, others in windows of their own
    set_ip_opener(|ip| {
        let name: String = ip.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
        open_window(&format!("/ip/{}", encode(ip)), &format!("hpm_ip_{name}"))
    });
    bx().on("click", click);
    listen(&document(), "keydown", |e| {
        if e.key() == "Escape" && !bx().hidden() && el("#modal").hidden() {
            close()
        }
    });
    // buttons (ban ↔ lift) follow the rules
    on("banned", |_| {
        spawn(async {
            let _ = load_bans().await;
            reload()
        })
    });
    on("unbanned", |_| reload());
}
fn reload() {
    if let Some(a) = cur() {
        spawn(load(a))
    }
}

fn click(e: Event) {
    if e.hit("[data-close]").is_some() {
        return close();
    }
    if let Some(u) = e.hit("[data-unban]") {
        spawn(unban(u.data("unban"), u.data("label")));
        return;
    }
    if let Some(c) = e.hit("[data-gocc]") {
        // sets the global country filter and opens the tab
        let cc = c.data("gocc");
        set_state(|s| s.cc = Some(cc.clone()));
        emit("cc", &cc.into());
        let tab = c.data("tab");
        go(if tab.is_empty() { "cografya" } else { &tab }, Value::Null);
        return close();
    }
    if let Some(g) = e.hit("[data-go]") {
        let to = g.data("go");
        if let (Some((tab, key)), Some(asn)) = (to.split_once(':'), cur()) {
            let mut p = serde_json::Map::new();
            p.insert(key.into(), asn.into());
            go(tab, Value::Object(p))
        }
    }
}
async fn unban(id: String, label: String) {
    if !confirm_box(&t("core.unban.ask"), &cat!("<code>", esc(&label), "</code>"), &t("common.remove"), true).await {
        return;
    }
    match post_ok("/api/unban", &json!({ "id": id_of(&id) }), "core.unban.failed").await {
        Ok(_) => {
            toast(&tf("core.unban.done", &[("v", &label)]));
            let _ = load_bans().await;
            emit("unbanned", &json!({}));
        }
        Err(e) => toast_err(&e.message),
    }
}

pub fn open_asn(asn: &str) {
    let asn = asn.to_uppercase();
    if !asn.strip_prefix("AS").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) {
        return;
    }
    CUR.with_borrow_mut(|c| *c = Some(asn.clone()));
    let d = bx();
    d.hide(false);
    raf(|_| bx().cls("open", cur().is_some()));
    d.html(&cat!(head(&asn), "<div class=\"dr-body\">", loading(), "</div>"));
    let o = web_sys::FocusOptions::new();
    o.set_prevent_scroll(true);
    let _ = d.focus_with_options(&o);
    spawn(load(asn));
}
fn close() {
    bx().cls("open", false);
    CUR.with_borrow_mut(|c| *c = None);
    after(180, || {
        if cur().is_none() {
            bx().hide(true);
            bx().html("")
        }
    });
}

async fn load(asn: String) {
    let my = SEQ.get() + 1;
    SEQ.set(my);
    if bans().is_none() {
        let _ = load_bans().await;
    }
    let r = api(&format!("/api/asn/{}?m=60", encode(&asn))).await;
    if my != SEQ.get() || cur().as_deref() != Some(&asn) {
        return;
    }
    let html = match r {
        Ok(r) => page(&asn, &r),
        Err(e) => cat!(head(&asn), "<div class=\"dr-body\"><div class=\"empty err\">", tf("core.asn.failed", &[("e", &esc(&e.message))]), "</div></div>"),
    };
    bx().html(&html);
}

/// ipinfo.io in one named window, without a referrer.
fn ext_link(q: &str) -> String {
    cat!(
        "<a class=\"btn xs ghost ext\" href=\"https://ipinfo.io/",
        encode(q),
        "\" target=\"hpm_ipinfo\" rel=\"noreferrer noopener\" referrerpolicy=\"no-referrer\" title=\"",
        t("core.asn.ipinfo_tip"),
        "\">ipinfo.io ↗</a>"
    )
}
fn head_with(asn: &str, more: &str) -> String {
    cat!(
        "<div class=\"dr-head\"><div class=\"dr-title\"><span class=\"mono\">",
        esc(asn),
        "</span>",
        more,
        ext_link(asn),
        "</div><button type=\"button\" class=\"btn ghost x\" data-close aria-label=\"",
        t("common.close"),
        "\">✕</button></div>"
    )
}
fn head(asn: &str) -> String {
    head_with(asn, "")
}

fn rows_table(rows: &[Value], f: impl Fn(&Value) -> String) -> String {
    if rows.is_empty() {
        return cat!("<div class=\"empty\">", t("common.none"), "</div>");
    }
    cat!("<table class=\"tbl compact\"><tbody>", rows.iter().map(f).collect::<String>(), "</tbody></table>")
}
fn section(title: &str, note: &str, body: &str) -> String {
    let note = when(!note.is_empty(), || cat!(" <span class=\"mut\">", note, "</span>"));
    cat!("<div class=\"dr-sec\"><h5>", t(title), note, "</h5>", body, "</div>")
}

fn page(asn: &str, r: &Value) -> String {
    let prot = r.g("protected").on();
    let label = format!("ASN {asn}");
    let actions = if prot { cat!("<span class=\"tag prot\">", t("core.asn.protected_note"), "</span>") } else { rule_buttons("asn", asn, &label, &r.g("name").text()) };

    let mut st = r.g("statuses").entries();
    st.sort_by(|a, b| b.1.f().total_cmp(&a.1.f()));
    let max = st.first().map_or(1.0, |x| x.1.f().max(1.0));
    let statuses = if st.is_empty() {
        cat!("<div class=\"empty\">", t("core.asn.no_requests"), "</div>")
    } else {
        let bar = |(k, n): &(&str, &Value)| {
            let cls = ev_class(&json!({ "st": k, "act": "-" }));
            cat!(
                "<div class=\"strow\"><span class=\"stc ",
                cls,
                "\">",
                esc(k),
                "</span><span class=\"track\"><i style=\"width:",
                format!("{:.1}", 100.0 * n.f() / max),
                "%\"></i></span><span class=\"num\">",
                fmt(*n),
                "</span></div>"
            )
        };
        st.iter().map(bar).collect()
    };
    let countries = rows_table(r.g("countries").arr(), |c| {
        let cc = ev(c.g("cc"));
        cat!("<tr><td><button type=\"button\" class=\"cclink\" data-gocc=\"", cc, "\" data-tab=\"genel\">", cc, "</button> ", esc(cc_name(c.g("cc").s())), "</td><td class=\"num\">", fmt(c.g("n")), "</td></tr>")
    });
    let hosts = rows_table(r.g("hosts").arr(), |h| cat!("<tr><td class=\"clip\">", ev(h.g("host")), "</td><td class=\"num\">", fmt(h.g("n")), "</td></tr>"));
    let ips = r.g("ips").arr();
    let ips_html = if ips.is_empty() {
        cat!("<div class=\"empty\">", t("core.asn.no_ips"), "</div>")
    } else {
        cat!(
            "<table class=\"tbl compact\"><thead><tr><th>IP</th><th>",
            t("core.asn.col_country"),
            "</th><th class=\"num\">",
            t("core.asn.col_requests"),
            "</th><th class=\"num\">403</th><th>",
            t("core.asn.hosts"),
            "</th><th></th></tr></thead><tbody>",
            ips.iter().map(|e| ip_row(e, prot)).collect::<String>(),
            "</tbody></table>"
        )
    };
    let count = r.g("prefix_count");
    let prefixes_n = tf("core.n.prefixes", &[("n", &count.f()), ("v", &fmt(count))]);
    let name = cat!(
        " <span>",
        ev(r.g("name")),
        "</span>",
        when(prot, || cat!("<span class=\"tag prot\">", t("core.asn.protected"), "</span>")),
    );
    let bold = |k: &str| cat!("<b>", fmt(r.g(k)), "</b>");
    cat!(
        head_with(asn, &name),
        "<div class=\"dr-body\"><div class=\"dr-meta\"><span>",
        tf("core.n.requests", &[("n", &r.g("n").f()), ("v", &bold("n"))]),
        "</span><span class=\"dot-sep\"></span><span>",
        tf("core.n.ips", &[("n", &r.g("unique_ips").f()), ("v", &bold("unique_ips"))]),
        "</span><span class=\"dot-sep\"></span><span class=\"",
        pick(r.g("blocked").on(), "c-deny", "mut"),
        "\">",
        tf("core.n.blocked", &[("v", &bold("blocked"))]),
        "</span><span class=\"dot-sep\"></span><span class=\"mut\">",
        prefixes_n,
        " · ",
        tf("core.n.ipv4", &[("n", &r.g("ipv4_addresses").f()), ("v", &fmt(r.g("ipv4_addresses")))]),
        "</span></div><div class=\"dr-actions\">",
        actions,
        "<button class=\"btn\" data-go=\"gecmis:asn\">",
        t("core.asn.search_history"),
        "</button></div>",
        section("core.asn.statuses", "", &statuses),
        "<div class=\"dr-cols\">",
        section("core.asn.countries", "", &countries),
        section("core.asn.hosts", "", &hosts),
        "</div>",
        section("core.asn.ips", &tf("core.asn.last60", &[("v", &fmt(ips.len()))]), &ips_html),
        section("core.asn.blocks", &prefixes_n, &prefixes(r, prot)),
        "</div>",
    )
}
fn ip_row(e: &Value, prot: bool) -> String {
    let ip = ev(e.g("ip"));
    let blocked = e.g("blocked").on();
    let act = if e.g("banned").on() {
        cat!("<span class=\"tag deny\">", t("core.asn.banned"), "</span>")
    } else {
        when(!prot, || cat!("<button class=\"btn xs danger\" data-do=\"ban\" data-ip=\"", ip, "\" data-scope=\"ip\">", t("core.asn.ban"), "</button>"))
    };
    cat!(
        "<tr><td><span class=\"ipl mono\" data-ip=\"",
        ip,
        "\" role=\"button\" tabindex=\"0\">",
        ip,
        "</span></td><td>",
        ev(e.g("cc")),
        "</td><td class=\"num\">",
        fmt(e.g("n")),
        "</td><td class=\"num ",
        pick(blocked, "c-deny", "mut"),
        "\">",
        if blocked { fmt(e.g("blocked")) } else { "·".into() },
        "</td><td class=\"clip\" title=\"",
        ev(e.g("hosts")),
        "\">",
        ev(e.g("hosts")),
        "</td><td class=\"r\">",
        act,
        "</td></tr>"
    )
}
fn prefixes(r: &Value, prot: bool) -> String {
    let l = r.g("prefixes").arr();
    if l.is_empty() {
        return cat!("<div class=\"empty\">", t("core.asn.no_prefixes"), "</div>");
    }
    let chip = |p: &Value| {
        let ban = when(!prot, || cat!("<button class=\"btn xs danger\" data-do=\"ban\" data-kind=\"net\" data-value=\"", ev(p), "\">", t("core.asn.ban"), "</button>"));
        cat!("<span class=\"fpchip\"><span class=\"mono\">", ev(p), "</span>", ban, "</span>")
    };
    let total = r.g("prefix_count");
    let more = when(total.f() > l.len() as f64, || cat!("<div class=\"mut\">", tf("core.asn.prefixes_shown", &[("n", &fmt(l.len())), ("total", &fmt(total))]), "</div>"));
    cat!("<div class=\"pfxs\">", l.iter().map(chip).collect::<String>(), "</div>", more)
}

/// Lifts the active rule of the ASN that covers every site, or offers to add one.
fn rule_buttons(kind: &str, value: &str, label: &str, name: &str) -> String {
    let all = bans();
    let find = |action: &str| all.as_ref().and_then(|l| l.arr().iter().find(|b| b.g("kind").s() == kind && b.g("value").s() == value && !b.g("host").on() && b.g("action").s() == action).map(|b| b.g("id").text()));
    let (deny, chal) = (find("deny"), find("challenge"));
    let label = esc(label);
    let v: &[(&str, &dyn std::fmt::Display)] = &[("v", &label)];
    let lift = |id: &str, suffix: &str, tip: &str, text: &str| {
        cat!("<button class=\"btn ok\" data-unban=\"", esc(id), "\" data-label=\"", label, suffix, "\" title=\"", tf(tip, v), "\">🔓 ", tf(text, v), "</button>")
    };
    let add = |cls: &str, action: &str, text: String| {
        cat!("<button class=\"btn ", cls, "\" data-do=\"ban\" data-kind=\"", kind, "\" data-value=\"", esc(value), "\" data-name=\"", esc(name), "\"", action, ">", text, "</button>")
    };
    let first = match &deny {
        Some(id) => lift(id, "", "core.asn.unban_tip", "core.asn.unban"),
        None => add("danger", "", tf("core.asn.ban_v", v)),
    };
    let second = match &chal {
        Some(id) => lift(id, " challenge", "core.asn.unchallenge_tip", "core.asn.unchallenge"),
        None => when(deny.is_none(), || add("warn", " data-action=\"challenge\"", format!("{label} challenge"))),
    };
    first + &second
}
