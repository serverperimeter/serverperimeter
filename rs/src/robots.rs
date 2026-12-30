//! The robots.txt of every site: read once a day (from the site's folder, or over HTTPS from this server), and used
//! for three things. Verified crawlers are held against it (`rules_for`, `allowed`); with "enforce" on, a crawler that
//! broke it lately gets its prohibitions as path rules in HAProxy (`enforced`); and a new file can be suggested from
//! the bot settings (`generate`).

use crate::bot_info;
use crate::message::{format as fill, Arg};
use crate::lock::Mutex;
use crate::setup::truthy;
use crate::App;
use futures_util::StreamExt;
use indexmap::IndexMap;
use serde_json::{json, Value};
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MOST: usize = 500 * 1024;
const EVERY: f64 = 86400.0;
const AGENT: &str = "Mozilla/5.0 (compatible; ServerPerimeter-robots/1.0)";

/// Prohibitions and exceptions: (allowed, path pattern).
pub type Rules = Vec<(bool, String)>;

#[derive(Default, Debug, PartialEq)]
struct Group {
    /// in lower case
    agents: Vec<String>,
    rules: Rules,
    delay: Option<f64>,
}

/// What was fetched, before it is taken apart.
struct Fetched {
    src: &'static str,
    status: i64,
    err: Option<String>,
    body: String,
}

struct File {
    fetched: f64,
    src: String,
    status: i64,
    err: Option<String>,
    body: String,
    groups: Vec<Group>,
    sitemaps: Vec<String>,
}

#[derive(Default)]
struct Inner {
    files: HashMap<String, Arc<File>>,
    /// (site, user agent) → its rules
    asked: HashMap<(String, String), Arc<Rules>>,
}

/// (bot, site) → the rules put into HAProxy
type Enforced = Arc<Vec<((usize, String), Rules)>>;

pub struct Robots {
    inner: Mutex<Inner>,
    enforced: Mutex<Option<(Instant, Enforced)>>,
    fetching: tokio::sync::Mutex<()>,
    http: Option<reqwest::Client>,
}

// ---------- the file ----------

/// RFC 9309: the groups, and the sitemaps named.
fn parse(text: &str) -> (Vec<Group>, Vec<String>) {
    let (mut groups, mut sitemaps, mut naming) = (Vec::<Group>::new(), Vec::new(), false);
    for line in text.lines() {
        let Some((k, v)) = line.split('#').next().unwrap_or("").split_once(':') else { continue };
        let (k, v) = (k.trim().to_lowercase(), v.trim());
        if matches!(k.as_str(), "user-agent" | "useragent") {
            if !naming {
                groups.push(Group::default());
            }
            naming = true;
            if let Some(g) = groups.last_mut() {
                g.agents.push(v.to_lowercase());
            }
            continue;
        }
        naming = false;
        match (k.as_str(), groups.last_mut()) {
            ("sitemap", _) => sitemaps.push(v.to_string()),
            ("allow" | "disallow", Some(g)) if !v.is_empty() => g.rules.push((k == "allow", if v.starts_with(['/', '*']) { v.to_string() } else { format!("/{v}") })),
            ("crawl-delay", Some(g)) => g.delay = v.parse().ok().filter(|d: &f64| d.is_finite()).or(g.delay),
            _ => {}
        }
    }
    (groups, sitemaps)
}

/// The rules of the most specific group that names one of `tokens` (groups of the same name count together), else
/// those of `*`; and the name they were found under. `strict`: `*` does not count (Google's ad crawlers).
fn group_rules(groups: &[Group], tokens: &[&str], strict: bool) -> (Rules, Option<String>) {
    let mut best: Option<&str> = None;
    for a in groups.iter().flat_map(|g| &g.agents) {
        if a != "*" && !a.is_empty() && best.is_none_or(|b| a.len() > b.len()) && tokens.iter().any(|t| t.contains(a.as_str())) {
            best = Some(a);
        }
    }
    let of = |name: &str| -> Rules { groups.iter().filter(|g| g.agents.iter().any(|a| a == name)).flat_map(|g| g.rules.iter().cloned()).collect() };
    match best {
        Some(b) => (of(b), Some(b.to_string())),
        None if strict => (Vec::new(), None),
        None => (of("*"), groups.iter().any(|g| g.agents.iter().any(|a| a == "*")).then(|| "*".to_string())),
    }
}

/// Letters outside ASCII as crawlers send them.
fn encoded(p: &str) -> Cow<'_, str> {
    if p.is_ascii() {
        return p.into();
    }
    p.bytes().map(|b| if b.is_ascii() { char::from(b).to_string() } else { format!("%{b:02X}") }).collect::<String>().into()
}

/// The pattern as an expression HAProxy reads: `*` is anything, a `$` at the end is the end.
pub fn expression(pattern: &str) -> String {
    let p = encoded(pattern);
    let (body, end) = p.strip_suffix('$').map_or((&*p, ""), |b| (b, "$"));
    let mut out = String::with_capacity(body.len() + 8);
    for c in body.chars() {
        match c {
            '*' => out.push_str(".*"),
            c if c.is_ascii_alphanumeric() || c == '/' => out.push(c),
            c => out.push_str(&format!("\\x{:02x}", u32::from(c))),
        }
    }
    out + end
}

/// Does a pattern match the start of `path?query`. The same as `expression`, without building one for each request.
fn matches(pattern: &str, url: &str) -> bool {
    let p = encoded(pattern);
    let (body, end) = p.strip_suffix('$').map_or((&*p, false), |b| (b, true));
    let Some((first, more)) = body.split_once('*') else { return if end { url == body } else { url.starts_with(body) } };
    let Some(mut rest) = url.strip_prefix(first) else { return false };
    let mut parts = more.split('*').peekable();
    while let Some(part) = parts.next() {
        if end && parts.peek().is_none() {
            return rest.ends_with(part);
        }
        match rest.find(part) {
            Some(i) => rest = &rest[i + part.len()..],
            None => return false,
        }
    }
    true
}

/// The longest rule that matches decides; of two equally long ones the permission.
pub fn allowed(rules: &[(bool, String)], url: &str) -> bool {
    rules.iter().filter(|r| matches(&r.1, url)).map(|r| (r.1.len(), r.0)).max().is_none_or(|r| r.1)
}

// ---------- fetching ----------

/// The file in the site's folder. No link is followed and only a plain file is read: the folder is the customer's.
fn from_folder(dir: &str) -> Option<Fetched> {
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(std::path::Path::new(dir).join("robots.txt")).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut b = Vec::new();
    f.take(MOST as u64).read_to_end(&mut b).ok()?;
    Some(Fetched { src: "docroot", status: 200, err: None, body: String::from_utf8_lossy(&b).into_owned() })
}

async fn over_https(http: &reqwest::Client, site: &str) -> Result<Fetched, String> {
    let bare = |h: &str| h.strip_prefix("www.").unwrap_or(h).to_string();
    let done = |status: u16, body: String, err: Option<String>| Fetched { src: "http", status: i64::from(status), err, body };
    let mut url = reqwest::Url::parse(&format!("https://{site}/robots.txt")).map_err(|e| e.to_string())?;
    for _ in 0..4 {
        let resp = http.get(url.clone()).header("User-Agent", AGENT).header("Accept", "text/plain,*/*;q=0.5").send().await.map_err(crate::fetch::why)?;
        let status = resp.status().as_u16();
        let to = resp.headers().get("location").and_then(|l| l.to_str().ok()).filter(|_| matches!(status, 301 | 302 | 303 | 307 | 308));
        if let Some(to) = to {
            let next = url.join(to).map_err(|e| e.to_string())?;
            let host = next.host_str().unwrap_or("").to_lowercase();
            if bare(&host) != bare(site) {
                return Ok(done(status, String::new(), Some(format!("başka alana yönlendiriyor: {host}"))));
            }
            // always asked over HTTPS, also after a step back to http
            let query = next.query().map(|q| format!("?{q}")).unwrap_or_default();
            url = reqwest::Url::parse(&format!("https://{host}{}{query}", next.path())).map_err(|e| e.to_string())?;
            continue;
        }
        if status != 200 {
            return Ok(done(status, String::new(), Some(format!("HTTP {status}"))));
        }
        let (mut body, mut parts) = (Vec::new(), resp.bytes_stream());
        while let Some(part) = parts.next().await {
            body.extend_from_slice(&part.map_err(crate::fetch::why)?);
            if body.len() >= MOST {
                body.truncate(MOST);
                break;
            }
        }
        let text = String::from_utf8_lossy(&body).into_owned();
        if text.trim_start().starts_with('<') {
            return Ok(done(status, String::new(), Some("robots.txt yerine HTML döndü".into())));
        }
        return Ok(done(status, text, None));
    }
    Ok(done(0, String::new(), Some("çok fazla yönlendirme".into())))
}

/// site → its folder when it is known.
fn folders(app: &App) -> Vec<(String, Option<String>)> {
    let mut v: Vec<(String, Option<String>)> = app.sites.known(&app.db).sites.iter().filter(|(h, _)| !h.starts_with("*.")).map(|(h, s)| (h.clone(), s.docroot.clone())).collect();
    v.sort();
    v
}

/// Reads the files again, of one site or of all.
pub async fn refresh(app: &Arc<App>, only: Option<String>) {
    let me = &app.botpolicy.robots;
    let _one = me.fetching.lock().await;
    let a = app.clone();
    let Ok(all) = tokio::task::spawn_blocking(move || folders(&a)).await else { return };
    for (site, dir) in all.iter().filter(|s| only.as_ref().is_none_or(|o| *o == s.0)) {
        let dir = dir.clone();
        let here = tokio::task::spawn_blocking(move || dir.and_then(|d| from_folder(&d))).await.ok().flatten();
        let got = match (here, &me.http) {
            (Some(f), _) => Ok(f),
            (None, Some(http)) => over_https(http, site).await,
            (None, None) => Err("server_ip".into()),
        };
        let f = got.unwrap_or_else(|e| Fetched { src: "http", status: 0, err: Some(e), body: String::new() });
        let now = crate::db::now();
        let (a, site) = (app.clone(), site.clone());
        let _ = tokio::task::spawn_blocking(move || {
            let r = a.db.conn().execute(
                "INSERT INTO bot_robots_txt(site, fetched, src, status, err, body) VALUES (?,?,?,?,?,?) ON CONFLICT(site) DO UPDATE SET fetched=excluded.fetched, src=excluded.src, status=excluded.status, err=excluded.err, body=excluded.body",
                rusqlite::params![site, now, f.src, f.status, f.err, f.body],
            );
            if let Err(e) = r {
                eprintln!("serverperimeter: robots.txt of {site} not stored: {e}");
            }
            a.botpolicy.robots.put(site, now, f.src.into(), f.status, f.err, f.body);
        })
        .await;
    }
    me.inner().files.retain(|s, _| all.iter().any(|x| x.0 == *s));
    app.botpolicy.wake();
}

impl Robots {
    /// `server`: the address the sites are asked at, whatever the name servers say of them.
    pub fn new(server: &str) -> Robots {
        let http = server.parse::<IpAddr>().ok().and_then(|ip| {
            reqwest::Client::builder()
                .danger_accept_invalid_certs(true)
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .http1_only()
                .pool_max_idle_per_host(0)
                .timeout(Duration::from_secs(12))
                .dns_resolver(Arc::new(crate::fetch::Always(SocketAddr::new(ip, 443))))
                .build()
                .ok()
        });
        Robots { inner: Mutex::default(), enforced: Mutex::default(), fetching: tokio::sync::Mutex::new(()), http }
    }

    #[track_caller]
    fn inner(&self) -> crate::lock::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn put(&self, site: String, fetched: f64, src: String, status: i64, err: Option<String>, body: String) {
        let (groups, sitemaps) = if status == 200 { parse(&body) } else { Default::default() };
        let mut g = self.inner();
        g.files.insert(site, Arc::new(File { fetched, src, status, err, body, groups, sitemaps }));
        g.asked.clear();
    }

    pub fn sites(&self) -> Vec<String> {
        let mut v: Vec<String> = self.inner().files.keys().cloned().collect();
        v.sort();
        v
    }

    /// The site a Host header belongs to, if its file is known.
    pub fn site_of(&self, host: &str) -> Option<String> {
        let h = host.split(':').next().unwrap_or("").trim_end_matches('.').to_lowercase();
        let names = [h.as_str(), h.strip_prefix("www.").unwrap_or("")];
        let g = self.inner();
        names.iter().find(|h| g.files.contains_key(**h)).map(|h| h.to_string())
    }

    /// The rules a user agent has to follow on a site; `None` when the site has no readable robots.txt.
    pub fn rules_for(&self, site: &str, ua: &str) -> Option<Arc<Rules>> {
        let mut g = self.inner();
        let f = g.files.get(site).filter(|f| f.status == 200)?.clone();
        let key = (site.to_string(), ua.to_string());
        if let Some(r) = g.asked.get(&key) {
            return Some(r.clone());
        }
        let low = ua.to_lowercase();
        let (mut rules, _) = group_rules(&f.groups, &[&low], low.contains("adsbot-google") || low.contains("mediapartners-google"));
        if low.contains("applebot") && !f.groups.iter().flat_map(|g| &g.agents).any(|a| a != "*" && !a.is_empty() && low.contains(a.as_str())) {
            // Apple: without rules of its own it follows Googlebot's
            let (google, name) = group_rules(&f.groups, &["googlebot"], false);
            if name.is_some_and(|n| n != "*") {
                rules = google;
            }
        }
        if g.asked.len() > 20_000 {
            g.asked.clear();
        }
        let rules = Arc::new(rules);
        g.asked.insert(key, rules.clone());
        Some(rules)
    }

    fn bot_rules(&self, site: &str, bot: usize) -> Rules {
        let Some(f) = self.inner().files.get(site).filter(|f| f.status == 200).cloned() else { return Vec::new() };
        let mut tokens: Vec<String> = bot_info::info(bot).tokens.iter().map(|t| t.to_lowercase()).collect();
        if bot_info::name(bot) == "Applebot" {
            tokens.push("googlebot".into());
        }
        group_rules(&f.groups, &tokens.iter().map(String::as_str).collect::<Vec<_>>(), false).0
    }

    /// The rules to enforce are worked out anew.
    pub fn forget(&self) {
        *self.enforced.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// With "enforce" on: every bot that broke a site's file within the days set, and the rules it broke.
    pub fn enforced(&self, app: &App) -> Enforced {
        let (on, days) = settings(app);
        if !on {
            return Enforced::default();
        }
        if let Some((_, v)) = self.enforced.lock().unwrap_or_else(|e| e.into_inner()).as_ref().filter(|(at, _)| at.elapsed() < Duration::from_secs(300)) {
            return v.clone();
        }
        let since = crate::botpolicy::day(crate::db::now() - days as f64 * 86400.0);
        let pairs: rusqlite::Result<Vec<(String, String)>> =
            app.db.conn().prepare("SELECT DISTINCT bot, site FROM bot_robots_viol WHERE day >= ?1").and_then(|mut q| q.query_map([since], |r| Ok((r.get(0)?, r.get(1)?)))?.collect());
        let mut out: Vec<((usize, String), Rules)> = pairs
            .unwrap_or_else(|e| {
                eprintln!("serverperimeter: robots.txt violations not read: {e}");
                Vec::new()
            })
            .into_iter()
            .filter_map(|(bot, site)| {
                let bot = bot_info::by_name(&bot)?;
                let rules = self.bot_rules(&site, bot);
                rules.iter().any(|r| !r.0).then_some(((bot, site), rules))
            })
            .collect();
        out.sort_by(|a, b| (bot_info::name(a.0 .0), &a.0 .1).cmp(&(bot_info::name(b.0 .0), &b.0 .1)));
        let out = Arc::new(out);
        *self.enforced.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), out.clone()));
        out
    }
}

/// (enforce, how many days a violation counts)
fn settings(app: &App) -> (bool, i64) {
    let v = app.db.setting("bot_robots").unwrap_or(Value::Null);
    (truthy(&v["enforce"]), crate::enforce::whole(&v["days"]).filter(|d| *d > 0).unwrap_or(7))
}

pub fn enforcing(app: &App) -> bool {
    settings(app).0
}

pub fn settings_json(app: &App) -> Value {
    let (on, days) = settings(app);
    json!({"enforce": on, "days": days})
}

/// The settings a request asks for.
pub fn wanted(app: &App, j: &Value) -> Value {
    let (on, days) = settings(app);
    let days = match &j["days"] {
        v if !truthy(v) => days,
        v => crate::enforce::whole(v).filter(|d| *d >= 0).unwrap_or(7),
    };
    json!({"enforce": j.get("enforce").map_or(on, crate::enforce::switched), "days": days.clamp(1, 30)})
}

// ---------- the screen ----------

pub fn overview(app: &App, days: i64) -> Result<Value, String> {
    let me = &app.botpolicy.robots;
    let enforced = me.enforced(app);
    let since = crate::botpolicy::day(crate::db::now() - days as f64 * 86400.0);
    let rows: Vec<(String, String, i64, String, Option<String>)> = app
        .db
        .conn()
        .prepare("SELECT bot, site, n, day, paths FROM bot_robots_viol WHERE day >= ?1 ORDER BY rowid")
        .and_then(|mut q| q.query_map([since], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?.collect())
        .map_err(|e| e.to_string())?;
    let mut by: IndexMap<(String, String), (i64, String, Vec<String>)> = IndexMap::new();
    for (bot, site, n, day, paths) in rows {
        let v = by.entry((bot, site)).or_default();
        v.0 += n;
        if day > v.1 {
            v.1 = day;
        }
        for p in paths.and_then(|p| serde_json::from_str::<Vec<String>>(&p).ok()).unwrap_or_default() {
            if !v.2.contains(&p) {
                v.2.push(p);
            }
        }
    }
    by.sort_by(|_, a, _, b| b.0.cmp(&a.0));
    let violations: Vec<Value> = by
        .into_iter()
        .map(|((bot, site), (n, last, mut paths))| {
            paths.truncate(6);
            let known = bot_info::by_name(&bot);
            json!({"bot": bot, "site": site, "n": n, "last_day": last, "paths": paths, "verifiable": known.is_some_and(bot_info::verifiable),
                   "enforced": enforced.iter().any(|e| Some(e.0 .0) == known && e.0 .1 == site)})
        })
        .collect();
    let mut files: Vec<(String, Arc<File>)> = me.inner().files.iter().map(|(s, f)| (s.clone(), f.clone())).collect();
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let sites: Vec<Value> = files
        .iter()
        .map(|(site, f)| {
            let agents: BTreeSet<&str> = f.groups.iter().flat_map(|g| g.agents.iter().map(String::as_str)).collect();
            json!({"site": site, "src": f.src, "status": f.status, "err": f.err, "fetched": f.fetched, "groups": f.groups.len(), "rules": f.groups.iter().map(|g| g.rules.len()).sum::<usize>(),
                   "agents": agents.into_iter().take(12).collect::<Vec<_>>(), "sitemaps": f.sitemaps.len(), "size": f.body.chars().count()})
        })
        .collect();
    Ok(json!({"settings": settings_json(app), "sites": sites, "violations": violations, "days": days, "enforced_pairs": enforced.len()}))
}

fn line(r: &(bool, String)) -> String {
    format!("{}: {}", if r.0 { "Allow" } else { "Disallow" }, r.1)
}

/// A robots.txt that says what the bot settings say: the groups there are stay, a bot with settings gets a group of
/// its own. The remarks are in the language of whoever asks. `None`: the site's file has not been read.
pub fn generate(app: &App, site: &str, lang: &str) -> Option<Value> {
    let f = app.botpolicy.robots.inner().files.get(site).cloned()?;
    let say = |t: &str, args: &[Arg]| if args.is_empty() { app.i18n.text(t, lang).to_string() } else { fill(app.i18n.template(t, lang), args) };
    let text = |s: &str| Arg::S(s.to_string());
    let (policies, cfg) = (crate::botpolicy::decided(app), crate::botpolicy::configs(app));
    // (bot, its lines, remarks)
    let mut plan: Vec<(usize, Vec<String>, Vec<String>)> = Vec::new();
    for bot in 0..bot_info::COUNT {
        let (c, info, policy) = (&cfg[bot], bot_info::info(bot), policies.get(bot).copied().unwrap_or("default"));
        let (mut lines, mut notes) = (Vec::new(), Vec::new());
        let here = c.hosts.get(site).copied();
        let ruled = crate::useragents::deny_rule_for(app, site, info.ua);
        if policy == "deny" || here == Some("deny") || ruled.is_some() {
            lines.push("Disallow: /".to_string());
            if let Some(r) = &ruled {
                notes.push(say("User-Agent kuralı engelliyor: %s", &[text(r)]));
            }
        } else {
            lines.extend(c.paths.iter().filter(|p| p.host.is_empty() || p.host == site).map(|p| line(&(p.allow, p.path.clone()))));
            if c.rl > 0 && info.delay {
                lines.push(format!("Crawl-delay: {}", ((60.0 / c.rl as f64).round_ties_even() as i64).max(1)));
            } else if c.rl > 0 {
                notes.push(say("hız sınırı %s/dk (bu bot Crawl-delay okumuyor; HAProxy uygular)", &[text(&c.rl.to_string())]));
            }
        }
        if c.sched.on {
            notes.push(say("saat penceresi: %s dışında 403 (robots.txt ile ifade edilemez)", &[text(&c.sched.shown())]));
        }
        if policy == "challenge" || here == Some("challenge") {
            notes.push(say("challenge: doğrulanmamış istekler doğrulama sayfası alır", &[]));
        }
        if !lines.is_empty() || !notes.is_empty() {
            plan.push((bot, lines, notes));
        }
    }
    let managed: Vec<String> = plan.iter().filter(|p| !p.1.is_empty()).flat_map(|p| bot_info::info(p.0).tokens).map(|t| t.to_lowercase()).collect();
    let now = jiff::Timestamp::now().strftime("%Y-%m-%d %H:%M").to_string();
    let mut out = vec![
        say("# %s robots.txt: ServerPerimeter bot politikalarından üretildi (%s UTC)", &[text(site), text(&now)]),
        say("# Mevcut gruplar korunur; politikası olan botlara ayrı grup yazılır (o bot artık '*' grubunu okumaz,", &[]),
        say("# bu yüzden '*' grubundaki kurallar o gruba da kopyalanır).", &[]),
    ];
    for g in &f.groups {
        let agents: Vec<&String> = g.agents.iter().filter(|a| !managed.contains(a)).collect();
        if agents.is_empty() {
            continue;
        }
        out.push(String::new());
        out.extend(agents.iter().map(|a| format!("User-agent: {a}")));
        out.extend(g.delay.map(|d| format!("Crawl-delay: {d}")));
        out.extend(g.rules.iter().map(line));
        if g.rules.is_empty() {
            out.push("Disallow:".into());
        }
    }
    let star = group_rules(&f.groups, &[], false).0;
    for (bot, lines, notes) in &plan {
        let info = bot_info::info(*bot);
        out.push(String::new());
        out.push(format!("# {}{}", bot_info::name(*bot), if notes.is_empty() { String::new() } else { format!(": {}", notes.join("; ")) }));
        if lines.is_empty() {
            continue;
        }
        out.extend(info.tokens.iter().map(|t| format!("User-agent: {t}")));
        if !lines.iter().any(|l| l == "Disallow: /") {
            let own = info.tokens.iter().find_map(|t| {
                let (rules, name) = group_rules(&f.groups, &[&t.to_lowercase()], false);
                name.is_some_and(|n| n != "*").then_some(rules)
            });
            out.extend(own.as_ref().unwrap_or(&star).iter().map(line).filter(|l| !lines.contains(l)));
        }
        out.extend(lines.iter().cloned());
    }
    if !f.sitemaps.is_empty() {
        out.push(String::new());
        out.extend(f.sitemaps.iter().map(|s| format!("Sitemap: {s}")));
    }
    let mut names: Vec<&str> = plan.iter().filter(|p| !p.1.is_empty()).map(|p| bot_info::name(p.0)).collect();
    names.sort_unstable();
    Some(json!({"site": site, "current": f.body, "current_src": f.src, "current_status": f.status, "generated": out.join("\n") + "\n", "managed": names}))
}

/// Takes up what was read before and keeps the files a day old at most.
pub fn start(app: &Arc<App>) {
    type Row = (String, Option<f64>, Option<String>, Option<i64>, Option<String>, Option<String>);
    let rows: rusqlite::Result<Vec<Row>> = app
        .db
        .conn()
        .prepare("SELECT site, fetched, src, status, err, body FROM bot_robots_txt")
        .and_then(|mut q| q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?.collect());
    match rows {
        Ok(rows) => {
            for (site, fetched, src, status, err, body) in rows {
                app.botpolicy.robots.put(site, fetched.unwrap_or(0.0), src.unwrap_or_default(), status.unwrap_or(0), err, body.unwrap_or_default());
            }
        }
        Err(e) => eprintln!("serverperimeter: robots.txt files not read back: {e}"),
    }
    let app = app.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(90)).await;
        loop {
            let last = app.botpolicy.robots.inner().files.values().map(|f| f.fetched).fold(0.0, f64::max);
            if crate::db::now() - last >= EVERY - 600.0 {
                refresh(&app, None).await;
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_of_a_robots_file() {
        for (p, url, yes) in [
            ("/ara", "/arama?q=1", true), ("/ara$", "/arama", false), ("/ara$", "/ara", true), ("/*?sort=", "/x?sort=1", true), ("/*.pdf$", "/a.pdf/b.pdf", true), ("/*.pdf$", "/a.pdf?x", false),
            ("*/x*y", "/a/x/1y2", true), ("/a*b*c", "/acb", false), ("/", "/", true), ("/a*", "/a", true), ("/ı", "/%C4%B1x", true), ("/*$", "/any", true), ("/a*a$", "/a", false),
        ] {
            assert_eq!(matches(p, url), yes, "{p} {url}");
            let rx = regex::Regex::new(&format!("^{}", expression(p))).unwrap();
            assert_eq!(rx.is_match(url), yes, "{p} {url} as an expression");
        }
        assert_eq!(expression("/a-b*?x$"), r"/a\x2db.*\x3fx$");
        let r = |v: &[(bool, &str)]| -> Rules { v.iter().map(|x| (x.0, x.1.to_string())).collect() };
        assert!(allowed(&r(&[(false, "/a"), (true, "/a/b")]), "/a/b/c") && !allowed(&r(&[(false, "/a"), (true, "/a/b")]), "/a/c"));
        assert!(allowed(&r(&[(false, "/a"), (true, "/a")]), "/a") && allowed(&[], "/x"));
    }

    #[test]
    fn groups() {
        let (g, s) = parse("# x\nUser-agent: A\nUser-agent: Googlebot # y\nDisallow: priv\nAllow:\nCrawl-delay: 2.5\nSitemap: https://a/s.xml\nUser-agent: *\nDisallow: /\nuser-agent: googlebot\nAllow: /q");
        assert_eq!((g.len(), s, g[0].delay), (3, vec!["https://a/s.xml".to_string()], Some(2.5)));
        assert_eq!(g[0].agents, ["a", "googlebot"]);
        assert_eq!(group_rules(&g, &["mozilla googlebot/2.1"], false), (vec![(false, "/priv".into()), (true, "/q".into())], Some("googlebot".into())));
        assert_eq!(group_rules(&g, &["bingbot"], false), (vec![(false, "/".into())], Some("*".into())));
        assert_eq!(group_rules(&g, &["bingbot"], true), (vec![], None));
    }
}
