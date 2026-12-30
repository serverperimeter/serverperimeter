//! What can be done with a row: ban, check page, allow, rule for a pattern or a user agent, message to Telegram.
use super::look::{act_name, dash, q_of};
use super::place::Row;
use super::signs::{signs, sus_label};
use super::stream::{engine, now_t};
use super::{cut, is_false, is_true, pattern, ua_rule};
use crate::prelude::*;
use std::cell::OnceCell;

/// The part of the server's protection that is known here: private, loopback and link-local networks, the server's own
/// address, Cloudflare and the "protected" mark of /api/stats. The rest is refused by the server.
const LOCAL: [&str; 10] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8", "::1/128", "::/128", "fc00::/7", "fe80::/10"];
thread_local!(static NETS: OnceCell<Vec<Net>> = const { OnceCell::new() });

pub fn is_protected(ip: &str, asn: &str) -> bool {
    if asn.eq_ignore_ascii_case("AS13335") {
        return true;
    }
    let Some(a) = parse_ip(ip) else { return true };
    NETS.with(|n| n.get_or_init(|| LOCAL.iter().filter_map(|x| parse_cidr(x)).chain(parse_cidr(&server_ip())).collect()).iter().any(|n| contains(n, a)))
        || stats().is_some_and(|s| s.g("ips").arr().iter().any(|x| x.g("protected").on() && x.g("ip").s() == ip))
}
pub fn asn_bannable(asn: &str) -> bool {
    !asn.is_empty() && asn != "-" && !is_protected_asn(asn)
}

// ---------- row menu ----------
pub fn menu_html(e: &Value, w: bool, pinned: bool) -> String {
    let (ip, asn) = (e.g("ip").s(), e.g("asn").s());
    let prot = is_protected(ip, asn);
    let asn_ok = asn_bannable(asn);
    let it = |k: &str, label: String, cls: &str| format!("<button type=\"button\" role=\"menuitem\" tabindex=\"-1\" class=\"lv-mi{}{cls}\" data-mi=\"{k}\">{label}</button>", if cls.is_empty() { "" } else { " " });
    let sep = "<div class=\"lv-msep\" role=\"separator\"></div>";
    let tag = if prot {
        format!("<span class=\"tag prot\" title=\"{}\">{}</span>", t("live.menu.protected_tip"), t("live.menu.protected"))
    } else if ip_covered(ip) {
        format!("<span class=\"tag deny\">{}</span>", t("live.menu.covered"))
    } else {
        String::new()
    };
    let mut o = format!("<div class=\"lv-mh\" role=\"presentation\"><span class=\"mono\">{}</span>{tag}</div>", esc(ip));
    o += &it("drawer", t("live.menu.drawer"), "");
    if w && !prot {
        let quick = ["10m", "1h", "24h"].map(|d| it(&format!("q-{d}"), t(&format!("liverow.quick.d{d}")), "danger")).concat();
        o += &format!("<div class=\"lv-mq\" role=\"presentation\"><span class=\"mut small\">{}</span>{quick}</div>", t("liverow.quick.label"));
        o += &it("ban", t("live.menu.ban"), "danger");
        o += &it("net", tf("live.menu.ban_net", &[("net", &if ip.contains(':') { "/64" } else { "/24" })]), "danger");
    }
    if w && asn_ok {
        o += &it("asn", format!("{} <span class=\"mut\">{}</span>", t("live.menu.ban_asn"), esc(asn)), "danger");
    }
    if w && !prot {
        o += &it("chal", "Challenge…".into(), "warn");
    }
    if w {
        o += &it("allow", t("live.menu.allow"), "ok");
    }
    if !prot && crate::pro::sim::can() {
        o += &it("sim", t("liverow.sim.menu"), "");
    }
    if w && !asn_ok && !dash(e, "asn").is_empty() {
        o += &format!("<div class=\"lv-mnote\" role=\"presentation\">{}</div>", tf("live.menu.asn_protected", &[("asn", &esc(asn))]));
    }
    o += sep;
    o += &it("pin", t(if pinned { "liverow.pin.off" } else { "liverow.pin.on" }), "");
    o += &it("side", t("liverow.side.menu_ip"), "");
    if !dash(e, "host").is_empty() {
        o += &it("sideh", t("liverow.side.menu_host"), "");
    }
    o += sep;
    if w {
        o += &it("pattern", t("live.menu.pattern"), "");
        let tok = ua_token(e.g("ua").s());
        if !tok.is_empty() {
            o += &it("uatok", tf("live.menu.ua_token", &[("v", &esc(cut(&tok, 28)))]), "warn");
        }
        o += &it("tg", t("live.menu.tg"), "");
    }
    o += &it("hist", t("live.menu.history"), "");
    if !prot {
        o += &it("mail", t("liverow.mail.menu"), "");
    }
    o
}

/// Text of a user agent that a rule can stand on: the bot's site (+https://crawler.exa.ai → exa.ai), else its name.
pub fn ua_token(ua: &str) -> String {
    let low = ua.to_ascii_lowercase();
    for (i, _) in low.match_indices("http") {
        let r = &low[i + 4..];
        let Some(r) = r.strip_prefix("://").or_else(|| r.strip_prefix("s://")) else { continue };
        let host = &r[..r.find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-')).unwrap_or(r.len())];
        // up to the last dot that two letters follow
        let Some(end) = host.rmatch_indices('.').find_map(|(j, _)| {
            let n = host[j + 1..].bytes().take_while(u8::is_ascii_alphabetic).count();
            (j > 0 && n >= 2).then_some(j + 1 + n)
        }) else {
            continue;
        };
        // the registered name covers every bot of the company: images.crawler.exa.ai → exa.ai, but x.com.tr
        let p: Vec<&str> = host[..end].split('.').collect();
        let two = p.len() > 2 && ["com", "net", "org", "gov", "edu", "co", "ac"].contains(&p[p.len() - 2]);
        return p[p.len().saturating_sub(if two { 3 } else { 2 })..].join(".");
    }
    let word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-');
    let name = ua.split(|c| !word(c)).map(|w| w.trim_start_matches(|c: char| !c.is_ascii_alphabetic())).find(|w| {
        let l = w.to_ascii_lowercase();
        // a letter comes before the word itself
        ["bot", "spider", "crawler", "fetcher", "agent", "scraper"].iter().any(|k| l.char_indices().nth(1).is_some_and(|(i, _)| l[i..].contains(k)))
    });
    name.unwrap_or_default().into()
}

/// What the row knows beyond the event.
#[derive(Default)]
pub struct Extra {
    flood: bool,
    n: usize,
    chal: Option<&'static str>,
}
impl Extra {
    pub fn of(r: &Row) -> Extra {
        Extra { flood: r.flood, n: r.n, chal: engine(|w| w.chal(&r.ev, now_t())) }
    }
}
/// Warning in a rule dialog for a verified crawler; "" for others.
pub fn bot_warn(e: &Value) -> String {
    if is_true(e.g("bv")) { tf("liverow.quick.bot_warn", &[("bot", &e.g("bot").text())]) } else { String::new() }
}
pub async fn run(k: &str, e: &Value, x: Extra) {
    let ip = e.g("ip").s();
    let warn = bot_warn(e);
    match k {
        "drawer" => open_ip(ip),
        "ban" => drop(action_dialog(Rule { warn, ..Rule::ip(ip) }).await),
        "net" => drop(action_dialog(Rule { warn, ..Rule::net_of_ip(ip) }).await),
        "chal" => drop(action_dialog(Rule { warn, action: "challenge".into(), push_cf: Some(false), ..Rule::ip(ip) }).await),
        "asn" => {
            let asn = e.g("asn").s();
            let name = stats().and_then(|s| s.g("asns").arr().iter().find(|a| a.g("asn").s() == asn).map(|a| a.g("name").text())).unwrap_or_default();
            drop(action_dialog(Rule { name, ..Rule::of("asn", asn) }).await)
        }
        "allow" => allow(ip).await,
        "pattern" => pattern::dialog(e),
        "uatok" => ua_rule(ua_token(e.g("ua").s()).to_string(), "canlı log").await,
        "tg" => match post_ok("/api/alerts/send", &json!({ "text": tg_text(e, &x) }), "live.tg.failed").await {
            Ok(_) => toast(&tf("live.tg.done", &[("ip", &ip)])),
            Err(e) => toast_err(&tf("live.tg.error", &[("err", &e)])),
        },
        "hist" => go("gecmis", json!({ "ip": ip })),
        _ => {}
    }
}
async fn allow(ip: &str) {
    if !confirm_box(&t("live.wl.ask"), &format!("<code>{}</code><p class=\"mut\">{}</p>", esc(ip), t("live.wl.body")), &t("common.add"), false).await {
        return;
    }
    match post_ok("/api/ban", &json!({ "kind": "ip", "value": ip, "action": "allow", "duration": "perm", "note": "canlı log" }), "live.wl.failed").await {
        Ok(_) => {
            toast(&tf("live.wl.done", &[("ip", &ip)]));
            emit("wl", &json!({}))
        }
        Err(e) => toast_err(&e.message),
    }
}

fn tg_text(e: &Value, x: &Extra) -> String {
    let mut tags = vec![];
    if e.g("bot").on() {
        let bot = e.g("bot").text();
        tags.push(match e.g("bv") {
            v if is_true(v) => format!("✓ {bot}"),
            v if is_false(v) => format!("✗ {}", tf("live.tg.fake", &[("bot", &bot)])),
            _ => format!("? {bot}"),
        });
    }
    let sus = signs(e);
    if !sus.is_empty() {
        tags.push(tf("live.tg.sus", &[("v", &sus.into_iter().map(sus_label).collect::<Vec<_>>().join(", "))]));
    }
    if x.flood {
        tags.push("⚡ flood".into());
    }
    if is_true(e.g("new")) {
        tags.push(t("live.tg.new_ip"));
    }
    if x.n > 1 {
        tags.push(tf("live.tg.repeat", &[("n", &x.n)]));
    }
    match x.chal {
        Some("ok") => tags.push(t("live.tg.chal_ok")),
        Some("bot") => tags.push(t("live.tg.chal_bot")),
        _ => {}
    }
    let or = |k: &str, none: &str| if e.g(k).on() { e.g(k).text() } else { none.to_string() };
    let q = q_of(e);
    let act = dash(e, "act");
    let mut l = vec![
        format!("🔎 {} · {}", t("live.title"), dtf(e.g("ts"))),
        format!("{} · {} · {}{}", e.g("ip").s(), or("cc", "--"), or("asn", "-"), if e.g("via").s() == "cf" { " · cf" } else { "" }),
        format!("{} {}{}{}", e.g("method").s(), e.g("host").s(), e.g("path").s(), if q.is_empty() { String::new() } else { format!("?{}", cut(q, 500)) }),
        format!("→ {} · {} · {}{}", e.g("st").text(), msf(e.g("ms")), bytesf(e.g("bytes")), if act.is_empty() { String::new() } else { format!(" · {}", act_name(act)) }),
        format!("UA: {}", cut(&or("ua", "-"), 400)),
    ];
    if !dash(e, "fp").is_empty() {
        l.push(format!("fp: {}", dash(e, "fp")));
    }
    if !tags.is_empty() {
        l.push(tags.join(" · "));
    }
    l.join("\n")
}
#[cfg(test)]
mod tests {
    use super::ua_token;
    #[test]
    fn token_of_a_user_agent() {
        for (ua, tok) in [
            ("Mozilla/5.0 (compatible; X; +https://images.crawler.exa.ai/info)", "exa.ai"),
            ("a (http://www.site.com.tr)", "site.com.tr"),
            ("Mozilla/5.0 (compatible; AhrefsBot/7.0)", "AhrefsBot"),
            ("Mozilla/5.0 (X11) AppleWebKit/537", ""),
            ("Bot", ""),
            ("-", ""),
            ("", ""),
        ] {
            assert_eq!(ua_token(ua), tok, "{ua}");
        }
    }
}
