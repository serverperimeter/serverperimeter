//! Settings dialog of a bot: fake policy, site policies, rate limit, path rules, time window.
use super::table::{paths_list, windows};
use super::*;

/// "Disallow: /search @site.com" per line, as in robots.txt; Err: line number and text.
fn parse_paths(text: &str) -> Result<Vec<Value>, (usize, String)> {
    let mut out = vec![];
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = || (i + 1, line.to_string());
        let (word, rest) = line.split_once(':').ok_or_else(bad)?;
        let kind = match word.trim_end().to_ascii_lowercase().as_str() {
            "allow" => "allow",
            "disallow" => "deny",
            _ => return Err(bad()),
        };
        let l: Vec<&str> = rest.split_whitespace().collect();
        let (path, host) = match l[..] {
            [p] => (p, ""),
            [p, h] if h.len() > 1 && h.starts_with('@') => (p, &h[1..]),
            _ => return Err(bad()),
        };
        out.push(json!({ "t": kind, "p": path, "host": host }));
    }
    Ok(out)
}
/// "01:00-07:00, 13:00-14:00"; Err: the part that is no window.
fn parse_windows(text: &str) -> Result<Vec<Value>, String> {
    let time = |s: &str| s.split_once(':').is_some_and(|(h, m)| (1..=2).contains(&h.len()) && m.len() == 2 && (h.to_owned() + m).bytes().all(|b| b.is_ascii_digit()));
    text.split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(|x| match x.split_once('-').map(|(a, b)| (a.trim(), b.trim())) {
            Some((a, b)) if time(a) && time(b) => Ok(json!({ "from": a, "to": b })),
            _ => Err(x.to_string()),
        })
        .collect()
}

fn site_row(host: &str, pol: &str, verifiable: bool) -> String {
    let all = [("allow", "bots.cfg.hp_allow"), ("challenge", "bots.cfg.hp_chal"), ("deny", "bots.pol.deny403")];
    let opts: String = all[if verifiable { 0 } else { 2 }..].iter().map(|(v, l)| format!("<option value=\"{v}\"{}>{}</option>", when(*v == pol, " selected"), t(l))).collect();
    format!(
        "<div class=\"bt-hrow\"><input class=\"in sm mono\" list=\"bt-sites\" value=\"{}\" placeholder=\"site.com\" data-h aria-label=\"Site\"><select class=\"in sm\" data-p aria-label=\"{}\">{opts}</select><button type=\"button\" class=\"btn xs ghost danger\" data-hdel aria-label=\"{}\">✕</button></div>",
        esc(host),
        t("bots.cfg.site_pol"),
        t("bots.cfg.row_del")
    )
}
fn form_html(ov: &Value, b: &Value) -> String {
    let c = b.g("cfg");
    let verifiable = b.g("verifiable").on();
    let name = b.g("name").s();
    let chk = |on: bool| when(on, " checked");
    let set = |title: &str, feat: &str, body: String| {
        let off = if ov.g("integration").g("features").g(feat) == &Value::Bool(false) { format!(" <span class=\"tag chal\" title=\"{}\">{}</span>", t("bots.cfg.inactive_tip"), t("bots.cfg.inactive")) } else { String::new() };
        format!("<fieldset><legend>{}{off}</legend>{body}</fieldset>", t(title))
    };
    let small = |s: String| format!("<p class=\"mut small\">{s}</p>");
    let mut sites: Vec<String> = ov.g("sites").arr().iter().map(Jx::text).chain(b.g("hosts").arr().iter().map(|h| h.g("site").text())).filter(|s| !s.is_empty() && s != "-").collect();
    sites.sort();
    sites.dedup();
    let mut h = format!("<datalist id=\"bt-sites\">{}</datalist>", sites.iter().map(|s| format!("<option value=\"{}\"></option>", esc(s))).collect::<String>());
    if verifiable {
        let excl = ov.g("fake_map_excluded").arr().iter().any(|x| x.s() == name);
        let cur = if c.g("fake").on() { c.g("fake").s() } else { "inherit" };
        let opts: String = FAKE.iter().filter(|v| !(excl && matches!(**v, "deny" | "challenge"))).map(|v| format!("<button type=\"button\" data-v=\"{v}\" class=\"{}\">{}</button>", when(*v == cur, "on"), fake_name(v))).collect();
        let auto = t(if ov.g("settings").g("auto_ban_fake").on() { "bots.cfg.fake_on" } else { "bots.cfg.fake_off" });
        let note = if excl { small(t("bots.cfg.excl")) } else { String::new() };
        h += &set("bots.cfg.fake_pol", "fake", small(tf("bots.cfg.fake_txt", &[("b", &esc(name)), ("s", &auto)])) + &format!("<div class=\"seg sm\" role=\"group\" data-fake>{opts}</div>{note}"));
    }
    let rows: String = c.g("hosts").entries().iter().map(|(h, p)| site_row(h, p.s(), verifiable)).collect();
    h += &set(
        "bots.cfg.site_pol",
        "host",
        small(t(if verifiable { "bots.cfg.site_txt" } else { "bots.cfg.site_txt_u" })) + &format!("<div data-hosts>{rows}</div><button type=\"button\" class=\"btn xs\" data-hadd>{}</button>", t("bots.cfg.site_add")),
    );
    let per_site = c.g("rl_scope").s() == "site";
    h += &set(
        "bots.cfg.rl",
        "rl",
        format!(
            r#"<div class="bt-frm"><label>{}</label><input class="in sm num" type="number" min="0" max="100000" step="1" name="rl" value="{}" aria-label="{}">
<label>{}</label><select class="in sm" name="rl_scope"><option value="total"{}>{}</option><option value="site"{}>{}</option></select></div>
<label class="chk"><input type="checkbox" name="rl_exempt"{}> {}</label>{}"#,
            t("bots.cfg.rl_unit"),
            c.g("rl").f(),
            t("bots.cfg.rl_aria"),
            t("bots.cfg.scope"),
            when(!per_site, " selected"),
            t("bots.cfg.scope_total"),
            when(per_site, " selected"),
            t("bots.c.site_each"),
            chk(b.g("rl_exempt").on()),
            t("bots.cfg.rl_exempt"),
            small(format!("{} {}", t("bots.cfg.rl_txt"), if verifiable { t("bots.cfg.rl_allow") } else { String::new() }))
        ),
    );
    h += &set(
        "bots.cfg.paths",
        "path",
        format!("<textarea class=\"in mono\" rows=\"4\" name=\"paths\" spellcheck=\"false\" placeholder=\"{}\">{}</textarea>{}", t("bots.cfg.paths_ph"), esc(paths_list(c.g("paths")).join("\n")), small(t("bots.cfg.paths_txt"))),
    );
    let sch = c.g("sched");
    let utc = sch.g("tz").s() == "UTC";
    let on_day = |i: i64| if sch.on() { sch.g("days").arr().iter().any(|d| d.as_i64() == Some(i)) } else { true };
    let days: String = day_names().iter().enumerate().map(|(i, d)| format!("<label class=\"chk\"><input type=\"checkbox\" name=\"sched_day\" value=\"{i}\"{}> {d}</label>", chk(on_day(i as i64)))).collect();
    h + &set(
        "bots.cfg.sched",
        "sched",
        format!(
            r#"<label class="chk"><input type="checkbox" name="sched_on"{}> {}</label>
<div class="bt-frm"><label>{}</label><input class="in sm mono" name="sched_win" value="{}" placeholder="01:00-07:00, 13:00-14:00">
<label>{}</label><select class="in sm" name="sched_tz"><option value="Europe/Istanbul"{}>{}</option><option value="UTC"{}>UTC</option></select></div><div class="bt-days">{days}</div>{}"#,
            chk(sch.g("on").on()),
            t("bots.cfg.sched_on"),
            t("bots.cfg.windows"),
            esc(windows(sch)),
            t("bots.cfg.tz"),
            when(!utc, " selected"),
            t("bots.cfg.tz_ist"),
            when(utc, " selected"),
            small(t("bots.cfg.sched_txt"))
        ),
    )
}
/// Monday first.
pub fn day_names() -> Vec<String> {
    ["mon", "tue", "wed", "thu", "fri", "sat", "sun"].iter().map(|d| t(&format!("bots.day.{d}"))).collect()
}

pub fn open(key: &str) {
    let ov = s().get("ov");
    let Some(b) = ov.g("bots").arr().iter().find(|b| b.g("key").s() == key).cloned() else { return };
    let verifiable = b.g("verifiable").on();
    let m = open_modal(
        &format!(
            "<h4>{}</h4><form class=\"bt-cfg\" autocomplete=\"off\" novalidate>{}<div class=\"dlg-err\" hidden></div><div class=\"dlg-foot\"><button type=\"button\" class=\"btn ghost\" data-x>{}</button><button type=\"submit\" class=\"btn pri\" data-ok>{}</button></div></form>",
            tf("bots.cfg.title", &[("b", &ev(b.g("name")))]),
            form_html(&ov, &b),
            t("common.cancel"),
            t("common.save")
        ),
        "bt-dlg",
    );
    m.dlg.on("click", move |e| {
        if let Some(v) = e.hit("[data-fake] [data-v]") {
            if let Some(seg) = v.up("[data-fake]") {
                paint_seg(&seg, &v.data("v"))
            }
        } else if e.hit("[data-hadd]").is_some() {
            if let Some(l) = e.hit("fieldset").and_then(|f| f.q("[data-hosts]")) {
                l.insert("beforeend", &site_row("", "deny", verifiable))
            }
        } else if let Some(r) = e.hit("[data-hdel]").and_then(|x| x.up(".bt-hrow")) {
            r.remove()
        }
    });
    let name = b.g("name").text();
    let form = m.dlg.must("form");
    form.on("submit", move |e| {
        e.prevent_default();
        spawn(save(m.clone(), name.clone(), verifiable))
    });
}
fn body(form: &HtmlElement, name: &str, verifiable: bool) -> Result<Value, String> {
    let field = |n: &str| form.q(&format!("[name=\"{n}\"]"));
    let val = |n: &str| field(n).map(|x| x.val()).unwrap_or_default();
    let on = |n: &str| field(n).is_some_and(|x| x.checked());
    let mut hosts = json!({});
    for r in form.qa(".bt-hrow") {
        let h = r.q("[data-h]").map(|x| x.val().trim().to_lowercase()).unwrap_or_default();
        if !h.is_empty() {
            hosts[h] = r.q("[data-p]").map(|x| x.val()).unwrap_or_default().into();
        }
    }
    let win = parse_windows(&val("sched_win")).map_err(|x| tf("bots.cfg.sched_err", &[("x", &x)]))?;
    let paths = parse_paths(&val("paths")).map_err(|(n, l)| tf("bots.cfg.path_err", &[("n", &n), ("l", &l)]))?;
    let days: Vec<i64> = form.qa("[name=\"sched_day\"]:checked").iter().filter_map(|x| x.val().parse().ok()).collect();
    let rl = val("rl").parse::<f64>().unwrap_or(0.0).max(0.0).round() as i64;
    let mut b = json!({
        "name": name, "hosts": hosts, "rl": rl, "rl_scope": val("rl_scope"), "rl_exempt": on("rl_exempt"), "paths": paths,
        "sched": { "on": on("sched_on"), "win": win, "tz": val("sched_tz"), "days": days },
    });
    if verifiable {
        b["fake"] = form.q("[data-fake] .on").map(|x| x.data("v")).unwrap_or_else(|| "inherit".into()).into();
    }
    Ok(b)
}
async fn save(m: Modal, name: String, verifiable: bool) {
    let err = m.dlg.must(".dlg-err");
    let fail = |msg: &str| {
        err.txt(msg);
        err.hide(false)
    };
    err.hide(true);
    let b = match body(&m.dlg, &name, verifiable) {
        Ok(b) => b,
        Err(e) => return fail(&e),
    };
    let r = match post("/api/bots/cfg", &b).await {
        Ok(r) => r,
        Err(e) => return fail(&e.message),
    };
    let why = |key: &str| if r.g("err").on() { r.g("err").text() } else { t(key) };
    if r.on() && r.g("ok") != &Value::Bool(false) {
        toast(&tf("bots.cfg.saved", &[("b", &name)]))
    } else if r.g("cfg").on() {
        // saved, but HAProxy did not take it over
        toast_err(&tf("bots.cfg.saved_err", &[("b", &name), ("e", &why("bots.cfg.map_err"))]))
    } else {
        return fail(&why("bots.c.err_save"));
    }
    m.close();
    emit("botpolicy", &json!({ "name": name }));
    reload()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn path_rules() {
        let p = parse_paths("# note\nDisallow: /search\n\n allow : /a:b  @site.com ").unwrap();
        assert_eq!(p, [json!({ "t": "deny", "p": "/search", "host": "" }), json!({ "t": "allow", "p": "/a:b", "host": "site.com" })]);
        for (text, line) in [("Disallow: /a\nBlock: /x", 2), ("Allow:", 1), ("/x", 1), ("Allow: /a b", 1), ("Allow: /a @", 1)] {
            assert_eq!(parse_paths(text).unwrap_err().0, line, "{text}");
        }
    }
    #[test]
    fn time_windows() {
        assert_eq!(parse_windows("1:00 - 07:00,,13:00-14:00").unwrap(), [json!({ "from": "1:00", "to": "07:00" }), json!({ "from": "13:00", "to": "14:00" })]);
        assert_eq!(parse_windows("").unwrap(), Vec::<Value>::new());
        for bad in ["1-2", "01:00", "01:0-02:00", "001:00-02:00", "aa:00-02:00", "01:00-02:00-03:00"] {
            assert_eq!(parse_windows(bad).unwrap_err(), bad);
        }
    }
}
