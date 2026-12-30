//! Markup of the geography screen.
use super::*;

#[derive(Default)]
pub struct Flow {
    pub n: usize,
    pub deny: usize,
    pub chal: usize,
}

pub fn shell(hide_map: bool, hide_globe: bool, hide_flow: bool) -> String {
    let ck = |on: bool| if on { " checked" } else { "" };
    let ln = |c: &str, l: String| format!("<span class=\"lg\"><i class=\"sw ln\" style=\"background:var(--{c})\"></i>{l}</span>");
    let req = t("dash.w.requests");
    let legend = format!(
        "<span class=\"lg\"><i class=\"sw grad\"></i>{req}</span><span class=\"lg\"><i class=\"sw dot\" style=\"background:var(--deny)\"></i>403</span>
      {}{}{}",
        ln("acc", req.clone()),
        ln("deny", t("dash.w.blocked")),
        ln("chal", "challenge".into())
    );
    format!(
        r#"
      <div class="geo-top">
        <div class="panel">
          <div class="ph"><h3>{}</h3><span class="sub" id="c-sub"></span><span class="sp"></span>
            <label class="chk" title="{tip}"><input type="checkbox" id="c-hidemap"{}> {hide}</label>
            <div class="legend static" id="c-legend">{legend}</div></div>
          <div id="c-map"></div>
        </div>
        <div class="panel side">
          <div class="ph"><h3 id="c-sideh">{}</h3><span class="sp"></span><button type="button" class="btn xs ghost" id="c-clear" hidden>{}</button></div>
          <div class="side-body" id="c-side"></div>
        </div>
      </div>
      <div class="geo-bottom">
        <div class="panel">
          <div class="ph"><h3>{}</h3><span class="sub" id="c-sub2"></span><span class="sub">{}</span><span class="sp"></span>
            <label class="chk" title="{tip}"><input type="checkbox" id="c-hideglobe"{}> {hide}</label></div>
          <div class="globe-wrap" id="c-globe"></div>
        </div>
        <div class="panel">
          <div class="ph"><h3>{}</h3><label class="chk" title="{}"><input type="checkbox" id="c-flowhide"{}> {}</label><span class="sp"></span><span class="sub" id="c-flowsum"></span></div>
          <div class="lst" id="c-flow"></div>
        </div>
      </div>"#,
        t("dash.geo.world"),
        ck(hide_map),
        t("dash.h.countries"),
        t("dash.geo.clear_sel"),
        t("dash.geo.globe"),
        t("dash.geo.globe_sub"),
        ck(hide_globe),
        t("dash.geo.last60"),
        t("dash.geo.flow_hide_tip"),
        ck(hide_flow),
        t("dash.geo.hide_100"),
        tip = t("dash.geo.hide_banned_tip"),
        hide = t("dash.geo.hide_banned"),
    )
}

/// Share of a country in all requests, in percent.
pub fn share(geo: &Value, cc: &str) -> f64 {
    let l = geo.g("countries").arr();
    let tot: f64 = l.iter().map(|c| c.g("n").f()).sum();
    match l.iter().find(|c| c.g("cc").s() == cc) {
        Some(d) if tot > 0.0 => 100.0 * d.g("n").f() / tot,
        _ => 0.0,
    }
}
pub fn hosts() -> Vec<String> {
    stats().map(|s| s.g("hosts").arr().iter().map(|h| h.g("host").text()).collect()).unwrap_or_default()
}
/// A number in its colour, "·" for none.
fn cell(v: f64, cls: &str) -> String {
    if v > 0.0 { format!("<span class=\"num {cls}\">{}</span>", fmt(v)) } else { "<span class=\"num mut\">·</span>".into() }
}
fn bar(n: f64, max: f64) -> String {
    format!("<i class=\"share\" style=\"width:{:.1}%\"></i>", 100.0 * n / max)
}
fn rule_tag(action: &Value) -> String {
    if action.s() == "deny" { format!("<span class=\"tag deny\">{}</span>", t("dash.w.banned")) } else { "<span class=\"tag chal\">challenge</span>".into() }
}

/// (heading, list) of all countries.
pub fn countries(geo: &Value, rules: &Value, hide_full: bool) -> (String, String) {
    let mut l: Vec<&Value> = geo.g("countries").arr().iter().collect();
    let all = l.len();
    if hide_full {
        // blocked entirely: requests = 403 + challenge
        l.retain(|c| !(c.g("n").f() > 0.0 && c.g("blocked").f() + c.g("challenged").f() >= c.g("n").f()));
    }
    let hidden = all - l.len();
    let tail = if hidden > 0 { format!(" <span class=\"mut\">{}</span>", tf("dash.geo.n_hidden", &[("v", &fmt(hidden))])) } else { String::new() };
    let head = format!(
        "{} <label class=\"chk\" style=\"font-weight:400;margin-left:8px\" title=\"{}\">
      <input type=\"checkbox\" id=\"c-hidefull\"{}> {}{tail}</label>",
        t("dash.h.countries"),
        t("dash.geo.hide_100_tip"),
        if hide_full { " checked" } else { "" },
        t("dash.geo.hide_100")
    );
    if l.is_empty() {
        return (head, empty(&t("dash.msg.no_data_win")));
    }
    l.sort_by(|a, b| b.g("n").f().total_cmp(&a.g("n").f()));
    let max = l[0].g("n").f().max(1.0);
    let rows: String = l
        .iter()
        .map(|c| {
            let (code, n) = (ev(c.g("cc")), c.g("n").f());
            let rule = rules.g(c.g("cc").s());
            format!(
                "
      <div class=\"li\" data-sel=\"{code}\" role=\"button\" tabindex=\"0\">
        <span class=\"code\">{code}</span><span class=\"name\">{}{}</span>
        <span class=\"num\">{}</span>{}{}
        {}</div>",
                esc(cc_name(c.g("cc").s())),
                if rule.on() { format!(" {}", rule_tag(rule)) } else { String::new() },
                fmt(n),
                cell(c.g("blocked").f(), "c-deny"),
                cell(c.g("challenged").f(), "c-chal"),
                bar(n, max)
            )
        })
        .collect();
    (head, format!("<div class=\"lst scroll tall\">{rows}</div>"))
}

/// Details of one country; `host`: site the rule buttons apply to.
pub fn country(geo: &Value, cc: &str, host: &str) -> String {
    let none = Value::Null;
    let d = geo.g("countries").arr().iter().find(|c| c.g("cc").s() == cc).unwrap_or(&none);
    let (n, blocked, chal) = (d.g("n").f(), d.g("blocked").f(), d.g("challenged").f());
    let opts: String = hosts().iter().map(|h| format!("<option{}>{}</option>", if h == host { " selected" } else { "" }, esc(h))).collect();
    format!(
        "
    <div class=\"cdet\">
      <div class=\"kv3\">
        <div><span class=\"k\">{}</span><b>{}</b><span class=\"mut\">{}</span></div>
        <div><span class=\"k\">403</span><b class=\"{}\">{}</b><span class=\"mut\">{}</span></div>
        <div><span class=\"k\">challenge</span><b class=\"{}\">{}</b></div>
      </div>
      <div class=\"frm tight\">
        <label for=\"c-host\">{}</label>
        <select class=\"in\" id=\"c-host\"><option value=\"\">{}</option>{opts}</select>
      </div>
      {}
      <h5>{}</h5>
      {}
    </div>",
        t("dash.w.requests"),
        fmt(n),
        tf("dash.msg.share_of", &[("v", &pct(share(geo, cc)))]),
        if blocked > 0.0 { "c-deny" } else { "" },
        fmt(blocked),
        pct(if n > 0.0 { 100.0 * blocked / n } else { 0.0 }),
        if chal > 0.0 { "c-chal" } else { "" },
        fmt(chal),
        t("dash.geo.scope"),
        t("dash.msg.all_hosts"),
        rules(cc, host),
        t("dash.h.top_ips"),
        top_ips(cc)
    )
}
fn rules(cc: &str, host: &str) -> String {
    let bans = bans();
    let all: Vec<&Value> = bans.iter().flat_map(|b| b.arr()).filter(|b| b.g("kind").s() == "cc" && b.g("value").s() == cc).collect();
    let label = |b: &Value| {
        let at = if b.g("host").on() { format!(" @ {}", b.g("host").text()) } else { String::new() };
        esc(format!("{cc}{at}{}", if b.g("action").s() == "challenge" { " challenge" } else { "" }))
    };
    let mut o = String::new();
    if !all.is_empty() {
        o += "<div class=\"crules\">";
        for b in &all {
            o += &format!(
                "<div class=\"crule\">{}
            <span>{}</span><span class=\"sp\"></span>
            <button type=\"button\" class=\"btn xs ok\" data-cunban=\"{}\" data-label=\"{}\">🔓 {}</button></div>",
                rule_tag(b.g("action")),
                if b.g("host").on() { ev(b.g("host")) } else { t("dash.msg.all_hosts_lc") },
                ev(b.g("id")),
                label(b),
                t("dash.geo.unban")
            );
        }
        o += "</div>";
    }
    let here = |a: &str| all.iter().find(|b| b.g("host").text() == host && b.g("action").s() == a);
    let lift = |b: &Value, l: String| format!("<button type=\"button\" class=\"btn ok\" data-cunban=\"{}\" data-label=\"{}\">🔓 {l}</button>", ev(b.g("id")), label(b));
    let deny = here("deny");
    o += "<div class=\"btnrow\">";
    o += &match deny {
        Some(b) => lift(b, tf("dash.geo.cc_banned", &[("cc", &esc(cc))])),
        None => format!("<button type=\"button\" class=\"btn danger\" data-cact=\"deny\">{}</button>", t("dash.geo.ban_cc")),
    };
    o += &match here("challenge") {
        Some(b) => lift(b, t("dash.geo.chal_on")),
        None if deny.is_some() => String::new(),
        None => "<button type=\"button\" class=\"btn warn\" data-cact=\"challenge\">Challenge</button>".into(),
    };
    o + &format!("<span class=\"sp\"></span><button type=\"button\" class=\"btn\" id=\"c-togenel\" title=\"{}\">{}</button></div>", t("dash.geo.open_table_tip"), t("dash.geo.open_table"))
}
fn top_ips(cc: &str) -> String {
    let st = stats();
    let ips: Vec<&Value> = st.iter().flat_map(|s| visible_ips(s.g("ips").arr())).filter(|e| e.g("cc").s() == cc).take(25).collect();
    if ips.is_empty() {
        return empty(&t("dash.geo.no_ips"));
    }
    let rows: String = ips
        .iter()
        .map(|e| {
            let (ip, name, asn) = (ev(e.g("ip")), ev(e.g("asn_name")), e.g("asn").text());
            let link = if asn.is_empty() || asn == "-" { String::new() } else { cells::asn_link(&asn) };
            let act = if e.g("protected").on() { format!("<span class=\"tag prot\">{}</span>", t("dash.w.protected")) } else { format!("<button class=\"btn xs danger\" data-do=\"ban\" data-ip=\"{ip}\" data-scope=\"ip\">{}</button>", t("dash.w.ban")) };
            format!(
                "<tr>
        <td><span class=\"ipl mono\" data-ip=\"{ip}\" role=\"button\" tabindex=\"0\">{ip}</span></td>
        <td class=\"clip asnname\" title=\"{name}\">{link} {name}</td>
        <td class=\"num\">{}</td>
        <td>{}</td>
        <td class=\"acts\">{act}</td>
      </tr>",
                fmt(e.g("n")),
                bot_badge(e.g("bot"))
            )
        })
        .collect();
    format!("<table class=\"tbl compact\"><tbody>{rows}</tbody></table>")
}

pub fn flow(rows: &[(String, Flow)], sel: Option<&str>) -> String {
    let Some(max) = rows.first().map(|r| r.1.n as f64) else { return empty(&t("dash.geo.flow_wait")) };
    rows.iter()
        .take(14)
        .map(|(cc, v)| {
            let e = esc(cc);
            format!(
                "
    <div class=\"li{}\" data-sel=\"{e}\" role=\"button\" tabindex=\"0\">
      <span class=\"code\">{e}</span><span class=\"name\">{}</span>
      <span class=\"num\">{}</span>{}{}
      {}</div>",
                if sel == Some(cc) { " sel" } else { "" },
                esc(cc_name(cc)),
                fmt(v.n),
                cell(v.deny as f64, "c-deny"),
                cell(v.chal as f64, "c-chal"),
                bar(v.n as f64, max)
            )
        })
        .collect()
}
