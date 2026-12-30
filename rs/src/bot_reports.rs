//! What the bot screen shows: every bot with its traffic, one bot in detail, where its requests go, forged crawlers,
//! rules that hit verified ones, errors by site, and what each bot costs.

use crate::bot_info;
use crate::bot_track::refused;
use crate::botcheck::{ASN_VERIFY, BOTS, FEEDS, STATIC_NETS};
use crate::botpolicy::{self, norm_site};
use crate::charts::norm_asn;
use crate::collector::{Event, Sym};
use crate::enforce::{whole, Wanted};
use crate::util::{most_common, r};
use crate::lock::Mutex;
use crate::netset::{Net, NetSet};
use crate::db::reader;
use crate::rules::Rule;
use crate::cache::{cached, drop_stale, Slot};
use crate::App;
use fancy_regex::Regex;
use indexmap::{IndexMap, IndexSet};
use rusqlite::{Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

/// One address of a bot in the window.
pub struct Seen {
    n: u64,
    pub verified: Option<bool>,
    cc: Sym,
    asn: Sym,
    first: f64,
    last: f64,
    blocked: u64,
}

/// The requests of one bot in the window.
#[derive(Default)]
pub struct Traffic {
    verified: u64,
    forged: u64,
    pending: u64,
    blocked: u64,
    chal: u64,
    bytes: i64,
    ms: i64,
    hosts: IndexMap<String, u64>,
    pub ips: IndexMap<Sym, Seen>,
    uas: IndexMap<Sym, u64>,
    evs: Vec<Arc<Event>>,
}

type All = Arc<IndexMap<usize, Traffic>>;

#[derive(Default)]
pub struct Reports {
    windows: Mutex<HashMap<i64, Slot<All>>>,
    conflicts: Mutex<HashMap<(), Slot<Result<Arc<Value>, String>>>>,
}

impl Reports {
    /// A window holds on to its requests: not longer than it is of use.
    pub fn forget_old(&self) {
        drop_stale(&self.windows, Duration::from_secs(60));
        drop_stale(&self.conflicts, Duration::from_secs(60));
    }
}

fn site(host: &str) -> String {
    let s = norm_site(host);
    if s.is_empty() { "-".into() } else { s }
}

fn bump<K: std::hash::Hash + Eq>(m: &mut IndexMap<K, u64>, k: K) {
    *m.entry(k).or_default() += 1;
}

/// The bots of the last `m` minutes.
pub fn traffic(app: &App, m: i64) -> All {
    cached(&app.botpolicy.reports.windows, m, Duration::from_secs(8), || {
        let mut out: IndexMap<usize, Traffic> = IndexMap::new();
        for e in app.log.window(m) {
            let Some(bot) = app.botpolicy.track.named.of(&e.ua) else { continue };
            let verified = if bot_info::verifiable(bot) { app.botcheck.look_as(&e.ip, bot, true) } else { None };
            let t = out.entry(bot).or_default();
            let blocked = u64::from(refused(&e.act));
            *match verified {
                Some(true) => &mut t.verified,
                Some(false) => &mut t.forged,
                None => &mut t.pending,
            } += 1;
            t.blocked += blocked;
            t.chal += u64::from(&*e.act == "chal");
            t.bytes += e.bytes;
            t.ms += e.ms;
            bump(&mut t.hosts, site(&e.host));
            bump(&mut t.uas, e.ua.clone());
            let s = t.ips.entry(e.ip.clone()).or_insert_with(|| Seen { n: 0, verified, cc: e.cc.clone(), asn: e.asn.clone(), first: e.ts, last: 0.0, blocked: 0 });
            s.n += 1;
            s.blocked += blocked;
            s.last = s.last.max(e.ts);
            t.evs.push(e);
        }
        Arc::new(out)
    })
}

fn rows<T>(c: &Connection, sql: &str, args: impl rusqlite::Params, f: impl FnMut(&rusqlite::Row) -> rusqlite::Result<T>) -> Result<Vec<T>, String> {
    c.prepare(sql).and_then(|mut q| q.query_map(args, f)?.collect()).map_err(|e| e.to_string())
}

/// The hour a table of the last `hours` begins with.
fn first_hour(hours: i64) -> i64 {
    (crate::db::now() / 3600.0) as i64 - hours + 1
}

// ---------- the list and one bot ----------

/// What all rows of the list share.
struct Common {
    policy: Arc<Vec<&'static str>>,
    cfg: Arc<Vec<botpolicy::Config>>,
    /// requests by hour, and the sums, of the last day
    hourly: HashMap<String, [i64; 24]>,
    day: HashMap<String, Value>,
    features: Value,
}

impl Common {
    fn read(app: &App, c: &Connection) -> Result<Common, String> {
        let h0 = first_hour(24);
        let mut hourly: HashMap<String, [i64; 24]> = HashMap::new();
        for (bot, hour, n) in rows(c, "SELECT bot, hour, SUM(n) FROM bot_hour WHERE hour >= ? GROUP BY bot, hour", [h0], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)))? {
            if let Some(x) = hourly.entry(bot).or_default().get_mut((hour - h0) as usize) {
                *x = n;
            }
        }
        let day = rows(c, "SELECT bot, SUM(n), SUM(bytes), SUM(ms), SUM(blk), SUM(fake) FROM bot_hour WHERE hour >= ? GROUP BY bot", [h0], |r| {
            Ok((r.get(0)?, json!({"n": r.get::<_, i64>(1)?, "bytes": r.get::<_, i64>(2)?, "ms": r.get::<_, i64>(3)?, "blocked": r.get::<_, i64>(4)?, "fake": r.get::<_, i64>(5)?})))
        })?;
        Ok(Common { policy: botpolicy::decided(app), cfg: botpolicy::configs(app), hourly, day: day.into_iter().collect(), features: botpolicy::features(app) })
    }
}

fn suffixes(bot: usize) -> Vec<&'static str> {
    BOTS.get(bot).map_or(&[][..], |b| b.2).iter().copied().filter(|s| !s.starts_with("asn:")).collect()
}

fn of(table: &'static [(&'static str, &'static [&'static str])], name: &str) -> Option<&'static [&'static str]> {
    table.iter().find(|x| x.0 == name).map(|x| x.1)
}

fn operator(name: &str) -> Option<&'static str> {
    ASN_VERIFY.iter().find(|x| x.0 == name).map(|x| x.1)
}

fn list_state(app: &App, bot: usize) -> (usize, Value) {
    if bot_info::verifiable(bot) { app.botcheck.list_state(bot) } else { (0, Value::Null) }
}

/// How the User-Agent screen sorts it.
fn sorted(ua: &str) -> Value {
    let o = crate::useragents::parse(ua);
    let (op, src) = crate::useragents::operator_of(&o.fam);
    json!({"fam": o.fam, "cat": o.cat, "sub": o.sub, "op": op, "src": src})
}

fn row(app: &App, bot: usize, t: Option<&Traffic>, x: &Common, most: usize) -> Value {
    let (name, info, cfg) = (bot_info::name(bot), bot_info::info(bot), &x.cfg[bot]);
    let verifiable = bot_info::verifiable(bot);
    let none = Traffic::default();
    let t = t.unwrap_or(&none);
    let mut ips: Vec<(&Sym, &Seen)> = t.ips.iter().collect();
    ips.sort_by(|a, b| b.1.n.cmp(&a.1.n));
    let how = crate::botcheck::method_of(name);
    let label = match how {
        "ip" => "IP listesi",
        "rdns" => "rDNS",
        "both" => "IP listesi + rDNS",
        _ => "doğrulanamaz",
    };
    let (listed, state) = list_state(app, bot);
    let feed = of(FEEDS, name).map(|urls| json!({"urls": urls, "updated": state["updated"], "tried": state["tried"], "err": state["err"], "created": state["created"], "n": state["n"]}));
    let count = |v: Option<bool>| ips.iter().filter(|x| x.1.verified == v).count();
    let tracked = bot_info::tracked(bot);
    let ua = most_common(&t.uas).into_iter().next().map(|u| u.0);
    let ua_cat = sorted(ua.as_deref().unwrap_or(info.ua));
    let mut v = json!({
        "name": name, "key": crate::botcheck::key_of(name), "verifiable": verifiable, "policy": x.policy.get(bot), "pattern": bot_info::pattern(bot),
        "method": if operator(name).is_some() { format!("{label} + ASN") } else { label.into() }, "method_id": how,
        "feed_prefixes": listed, "rdns_suffixes": suffixes(bot), "asn": operator(name), "static": of(STATIC_NETS, name).unwrap_or_default(), "feed": feed,
        "op": info.op, "cat": info.cat, "doc": info.doc, "ua_cat": ua_cat,
        "n": t.evs.len(), "blocked": t.blocked, "chal": t.chal, "req_verified": t.verified, "req_fake": t.forged, "req_pending": t.pending, "bytes": t.bytes, "ms": t.ms,
        "ips_verified": count(Some(true)), "ips_fake": count(Some(false)), "ips_pending": count(None),
    });
    let more = json!({
        "ips": ips.iter().take(most).map(|(ip, s)| json!({"ip": &***ip, "n": s.n, "verified": s.verified, "cc": &*s.cc, "asn": &*s.asn, "last": s.last, "first": s.first, "blocked": s.blocked})).collect::<Vec<_>>(),
        "hosts": most_common(&t.hosts).into_iter().take(8).map(|(h, n)| json!({"site": h, "n": n})).collect::<Vec<_>>(),
        "spark": x.hourly.get(name).copied().unwrap_or_default(), "d24": x.day.get(name).cloned().unwrap_or_else(|| json!({"n": 0, "bytes": 0, "ms": 0, "blocked": 0, "fake": 0})),
        "cfg": cfg.json(), "fake_policy": verifiable.then(|| botpolicy::forged_policy(app, bot, cfg)), "rl_exempt": botpolicy::exempt(bot, cfg), "sched_blocked": cfg.sched.closed(crate::db::now()),
        "why": tracked.map(|t| t.why), "why_doc": tracked.and_then(|t| t.doc), "features": x.features,
    });
    join(&mut v, more);
    v
}

fn join(v: &mut Value, more: Value) {
    if let (Value::Object(v), Value::Object(more)) = (v, more) {
        v.extend(more);
    }
}

/// Every bot with its traffic: the verifiable ones first, the busiest first among them.
pub fn list(app: &App, m: i64) -> Result<Vec<Value>, String> {
    let t = traffic(app, m);
    let x = Common::read(app, &reader(app)?)?;
    let mut order: Vec<usize> = (0..bot_info::COUNT).collect();
    order.sort_by_key(|b| (!bot_info::verifiable(*b), std::cmp::Reverse(t.get(b).map_or(0, |t| t.evs.len())), bot_info::name(*b)));
    Ok(order.into_iter().map(|b| row(app, b, t.get(&b), &x, 200)).collect())
}

pub fn detail(app: &App, bot: usize, hours: i64) -> Result<Value, String> {
    let (c, name, h0) = (reader(app)?, bot_info::name(bot), first_hour(hours));
    let t = traffic(app, 60);
    let mut v = row(app, bot, t.get(&bot), &Common::read(app, &c)?, 100);
    const SERIES: [&str; 9] = ["n", "ver", "fake", "blk", "chal", "s4", "s5", "bytes", "ms"];
    let sums = SERIES.map(|k| format!("SUM({k})")).join(", ");
    let by: HashMap<i64, [i64; 9]> = rows(&c, &format!("SELECT hour, {sums} FROM bot_hour WHERE bot=? AND hour>=? GROUP BY hour"), (name, h0), |r| {
        let mut n = [0; 9];
        for (i, x) in n.iter_mut().enumerate() {
            *x = r.get(i + 1)?;
        }
        Ok((r.get(0)?, n))
    })?
    .into_iter()
    .collect();
    let series: Vec<Value> = (h0..h0 + hours)
        .map(|h| {
            let n = by.get(&h).copied().unwrap_or_default();
            let mut p = Map::from_iter([("t".to_string(), json!(h * 3600))]);
            p.extend(SERIES.iter().zip(n).map(|(k, n)| (k.to_string(), n.into())));
            p.into()
        })
        .collect();
    let sites = rows(&c, "SELECT site, SUM(n), SUM(blk), SUM(s4), SUM(s5), SUM(bytes), SUM(ms), SUM(fake) FROM bot_hour WHERE bot=? AND hour>=? GROUP BY site ORDER BY 2 DESC LIMIT 40", (name, h0), |r| {
        let n = |i| r.get::<_, i64>(i);
        Ok(json!({"site": r.get::<_, String>(0)?, "n": n(1)?, "blk": n(2)?, "s4": n(3)?, "s5": n(4)?, "bytes": n(5)?, "ms": n(6)?, "fake": n(7)?}))
    })?;
    let days = rows(&c, "SELECT day, SUM(n), COUNT(*), SUM(v = 1), SUM(v = 0) FROM bot_ipday WHERE bot=? GROUP BY day ORDER BY day DESC LIMIT 31", [name], |r| {
        Ok(json!({"day": r.get::<_, String>(0)?, "n": r.get::<_, i64>(1)?, "ips": r.get::<_, i64>(2)?, "ver_ips": r.get::<_, Option<i64>>(3)?, "fake_ips": r.get::<_, Option<i64>>(4)?}))
    })?;
    let broken = rows(&c, "SELECT site, SUM(n) FROM bot_robots_viol WHERE bot=? AND day>=? GROUP BY site ORDER BY 2 DESC LIMIT 20", (name, botpolicy::day(crate::db::now() - 7.0 * 86400.0)), |r| {
        Ok(json!({"site": r.get::<_, String>(0)?, "n": r.get::<_, i64>(1)?}))
    })?;
    let seen: Option<(f64, f64, i64)> = c.query_row("SELECT first, last, n FROM bot_seen WHERE name=? AND kind='bot'", [name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional().map_err(|e| e.to_string())?;
    let uas: Vec<Value> = t.get(&bot).map(|t| most_common(&t.uas)).unwrap_or_default().into_iter().take(8).map(|(u, n)| json!({"ua": &*u, "n": n})).collect();
    join(&mut v, json!({
        "series": series, "sites24": sites, "days": days, "robots_viol": broken, "uas": uas,
        "first_seen": seen.map(|s| s.0), "last_seen": seen.map(|s| s.1), "total_seen": seen.map_or(0, |s| s.2), "hours": hours,
    }));
    Ok(v)
}

/// The published lists: where each comes from and how old it is.
pub fn lists(app: &App) -> Value {
    let now = crate::db::now();
    (0..bot_info::COUNT)
        .map(|b| {
            let (name, (n, s)) = (bot_info::name(b), list_state(app, b));
            json!({"name": name, "method": crate::botcheck::method_of(name), "urls": of(FEEDS, name).unwrap_or_default(), "static": of(STATIC_NETS, name).unwrap_or_default(), "rdns": suffixes(b),
                   "asn": operator(name), "n": n, "updated": s["updated"], "age_h": s["updated"].as_f64().filter(|t| *t > 0.0).map(|t| r((now - t) / 3600.0, 1)),
                   "tried": s["tried"], "err": s["err"], "created": s["created"], "doc": bot_info::info(b).doc})
        })
        .collect()
}

// ---------- where the requests go ----------

fn pattern(p: &str) -> regex::Regex {
    regex::Regex::new(p).expect("a fixed expression")
}
static SEARCH_PATH: LazyLock<regex::Regex> = LazyLock::new(|| pattern(r"(?i)(?:^|/)(?:search|ara|arama|aramalar|find|bul|sorgu|s)(?:/|$)"));
static PAGE_PATH: LazyLock<regex::Regex> = LazyLock::new(|| pattern(r"(?i)/(?:page|sayfa|p)/\d+"));
static FILTER_PATH: LazyLock<regex::Regex> = LazyLock::new(|| pattern(r"(?i)/(?:filtre|filter|filters)/"));
static STATIC: LazyLock<regex::Regex> = LazyLock::new(|| pattern(r"(?i)\.(?:css|js|mjs|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|map|mp4|webm|pdf)$"));
const SEARCH: &[&str] = &["q", "s", "query", "search", "keyword", "keywords", "k", "ara", "aranan", "kelime", "term", "text", "wd", "word", "search_query", "searchterm"];
const PAGE: &[&str] = &["page", "p", "sayfa", "pg", "paged", "start", "offset", "pagenum", "pn", "sf", "pagina"];
const FILTER: &[&str] = &[
    "filter", "filtre", "filters", "f", "sort", "order", "orderby", "sirala", "siralama", "sort_by", "dir", "min", "max", "price", "fiyat", "min_price", "max_price", "brand", "marka", "color",
    "renk", "size", "beden", "kategori", "category", "cat", "tag", "etiket", "attr", "attribute", "ozellik", "durum", "sehir", "il", "ilce", "limit", "view", "gorunum", "per_page", "show", "m",
    "deal", "foto", "bayi", "fiyat_min", "fiyat_max", "yil", "km", "model",
];

fn parameters(query: &str) -> Vec<String> {
    query
        .split('&')
        .map(|p| {
            let k = p.split('=').next().unwrap_or("").trim().to_lowercase();
            k.strip_suffix("[]").map(str::to_string).unwrap_or(k)
        })
        .filter(|k| !k.is_empty())
        .collect()
}

/// [a search, a filter, a further page, a file]
fn sort_url(path: &str, parameters: &[String]) -> [bool; 4] {
    let any = |words: &[&str]| parameters.iter().any(|p| words.contains(&p.as_str()));
    let other: HashSet<&str> = parameters.iter().map(String::as_str).filter(|p| !SEARCH.contains(p) && !PAGE.contains(p)).collect();
    [
        SEARCH_PATH.is_match(path) || any(SEARCH),
        FILTER_PATH.is_match(path) || other.iter().any(|p| FILTER.contains(p)) || other.len() >= 3,
        PAGE_PATH.is_match(path) || any(PAGE),
        STATIC.is_match(path),
    ]
}

fn status_name(st: i32) -> &'static str {
    match st {
        200..=299 => "2xx",
        301 => "301",
        302 | 303 | 307 | 308 => "302",
        300..=399 => "3xx",
        404 => "404",
        410 => "410",
        403 => "403",
        400..=499 => "4xx",
        500.. => "5xx",
        _ => "diğer",
    }
}

/// What a bot spends its requests on, on one site or on all.
pub fn budget(app: &App, bot: usize, only: Option<&str>, m: i64) -> Value {
    #[derive(Default)]
    struct Path<'a> {
        n: u64,
        queries: HashSet<&'a str>,
        s404: u64,
        s3: u64,
        s5: u64,
        blocked: u64,
    }
    let (all, name) = (traffic(app, m), bot_info::name(bot));
    let evs: Vec<(&Event, String)> = all.get(&bot).into_iter().flat_map(|t| &t.evs).map(|e| (&**e, norm_site(&e.host))).filter(|e| only.is_none_or(|s| e.1 == s)).collect();
    let n = evs.len() as u64;
    if n == 0 {
        return json!({"bot": name, "site": only, "m": m, "n": 0});
    }
    let (mut urls, mut paths) = (IndexMap::<String, u64>::new(), IndexMap::<String, Path>::new());
    let (mut status, mut names, mut sites) = (IndexMap::<&str, u64>::new(), IndexMap::<String, u64>::new(), IndexMap::<&str, u64>::new());
    let mut kinds: IndexMap<&str, u64> = ["search", "filter", "page", "static", "query", "blocked"].into_iter().map(|k| (k, 0)).collect();
    let (mut bytes, mut ms) = (0, 0);
    for (e, host) in &evs {
        bump(&mut status, status_name(e.st));
        bump(&mut urls, if e.query.is_empty() { format!("{host}{}", e.path) } else { format!("{host}{}?{}", e.path, e.query) });
        let keys = parameters(&e.query);
        let blocked = refused(&e.act);
        let [search, filter, page, file] = sort_url(&e.path, &keys);
        kinds.values_mut().zip([search, filter, page, file, !e.query.is_empty(), blocked]).for_each(|(k, x)| *k += u64::from(x));
        keys.into_iter().for_each(|k| bump(&mut names, k));
        let p = paths.entry(if only.is_some() { e.path.to_string() } else { format!("{host}{}", e.path) }).or_default();
        p.n += 1;
        if !e.query.is_empty() {
            p.queries.insert(&e.query);
        }
        p.s404 += u64::from(e.st == 404);
        p.s3 += u64::from((300..400).contains(&e.st));
        p.s5 += u64::from(e.st >= 500);
        p.blocked += u64::from(blocked);
        bump(&mut sites, host);
        bytes += e.bytes;
        ms += e.ms;
    }
    let again = n - urls.len() as u64;
    let percent = |x: u64| r(100.0 * x as f64 / n as f64, 1);
    let mut top: Vec<(&String, &Path)> = paths.iter().collect();
    top.sort_by(|a, b| b.1.n.cmp(&a.1.n));
    json!({
        "bot": name, "site": only, "m": m, "n": n, "unique": urls.len(), "dup": again, "dup_pct": percent(again), "bytes": bytes, "ms": ms, "avg_ms": (ms as f64 / n as f64).round_ties_even() as i64,
        "status": status, "pct": kinds.iter().map(|(k, x)| (k.to_string(), json!(percent(*x)))).collect::<Map<_, _>>(), "counts": kinds,
        "top_paths": top.iter().take(25).map(|(k, p)| json!({"path": k, "n": p.n, "variants": p.queries.len(), "s404": p.s404, "s3": p.s3, "s5": p.s5, "blk": p.blocked})).collect::<Vec<_>>(),
        "top_dup": most_common(&urls).into_iter().take(15).filter(|u| u.1 > 1).map(|(u, n)| json!({"url": u, "n": n})).collect::<Vec<_>>(),
        "params": most_common(&names).into_iter().take(15).map(|(k, n)| json!({"k": k, "n": n})).collect::<Vec<_>>(),
        "sites": most_common(&sites).into_iter().take(15).map(|(s, n)| json!({"site": s, "n": n})).collect::<Vec<_>>(),
    })
}

// ---------- forged crawlers ----------

/// The block and challenge rules for addresses.
struct Bans<'a> {
    all: NetSet,
    each: Vec<(Net, &'a Rule)>,
}

impl<'a> Bans<'a> {
    fn new(rules: &'a [Rule]) -> Bans<'a> {
        let each: Vec<(Net, &Rule)> = rules.iter().filter(|r| r.action != "allow" && matches!(r.kind.as_str(), "ip" | "net")).filter_map(|r| Some((Net::parse(&r.value)?, r))).collect();
        Bans { all: NetSet::new(each.iter().map(|x| x.1.value.as_str())), each }
    }

    fn covering(&self, ip: &str) -> Vec<&'a Rule> {
        match ip.parse::<IpAddr>() {
            Ok(a) if self.all.contains(a) => self.each.iter().filter(|x| x.0.contains(a)).map(|x| x.1).collect(),
            _ => Vec::new(),
        }
    }
}

struct Forgery {
    bot: String,
    ip: String,
    n: i64,
    first: f64,
    last: f64,
    cc: String,
    asn: String,
}

fn forged_lately(app: &App, hours: i64) -> Result<Vec<Forgery>, String> {
    let dash = |s: Option<String>| s.filter(|s| !s.is_empty()).unwrap_or_else(|| "-".into());
    let stored = rows(&reader(app)?, "SELECT bot, ip, SUM(n), MIN(first), MAX(last), MAX(cc), MAX(asn) FROM bot_ipday WHERE v = 0 AND last >= ? GROUP BY bot, ip", [crate::db::now() - hours as f64 * 3600.0], |r| {
        Ok(Forgery { bot: r.get(0)?, ip: r.get(1)?, n: r.get(2)?, first: r.get(3)?, last: r.get(4)?, cc: dash(r.get(5)?), asn: dash(r.get(6)?) })
    })?;
    let mut all: IndexMap<(String, String), Forgery> = stored.into_iter().map(|f| ((f.bot.clone(), f.ip.clone()), f)).collect();
    // the last minute is not written yet
    for (bot, t) in traffic(app, 60).iter() {
        for (ip, s) in t.ips.iter().filter(|x| x.1.verified == Some(false)) {
            let name = bot_info::name(*bot);
            let f = all.entry((name.into(), ip.to_string())).or_insert_with(|| Forgery { bot: name.into(), ip: ip.to_string(), n: s.n as i64, first: s.first, last: s.last, cc: s.cc.to_string(), asn: s.asn.to_string() });
            f.last = f.last.max(s.last);
        }
    }
    let mut all: Vec<Forgery> = all.into_values().collect();
    all.sort_by(|a, b| b.n.cmp(&a.n));
    all.truncate(1500);
    Ok(all)
}

pub fn forgeries(app: &App, hours: i64) -> Result<Value, String> {
    #[derive(Default)]
    struct Operator<'a> {
        ips: u64,
        n: i64,
        bots: IndexMap<&'a str, u64>,
        cc: IndexMap<&'a str, u64>,
    }
    let all = forged_lately(app, hours)?;
    let rules = crate::rules::load(&app.db).map_err(|e| e.to_string())?;
    let (bans, protected, spared) = (Bans::new(&rules), app.protected(), app.cfg.list("protected_asns"));
    let name_of = |asn: &str| if asn == "-" { String::new() } else { app.asn_names.name(asn) };
    let (mut operators, mut bots) = (IndexMap::<&str, Operator>::new(), IndexMap::<&str, u64>::new());
    let mut ips = Vec::with_capacity(all.len());
    for f in &all {
        let rule = bans.covering(&f.ip).first().map(|r| r.action.as_str());
        ips.push(json!({"bot": f.bot, "ip": f.ip, "n": f.n, "first": f.first, "last": f.last, "cc": f.cc, "asn": f.asn, "asn_name": name_of(&f.asn), "protected": f.ip.parse().map_or(true, |a| protected.contains(a)),
                        "banned": rule.is_some(), "rule": rule, "handled": app.botpolicy.handled(&f.ip)}));
        let o = operators.entry(&f.asn).or_default();
        o.ips += 1;
        o.n += f.n;
        bump(&mut o.bots, &f.bot);
        bump(&mut o.cc, &f.cc);
        bump(&mut bots, &f.bot);
    }
    operators.sort_by(|_, a, _, b| b.n.cmp(&a.n));
    let asns: Vec<Value> = operators
        .iter()
        .take(60)
        .map(|(asn, o)| {
            json!({"asn": asn, "name": name_of(asn), "ips": o.ips, "n": o.n, "bots": most_common(&o.bots).into_iter().take(4).map(|b| b.0).collect::<Vec<_>>(),
                   "cc": most_common(&o.cc).first().map(|c| c.0), "protected": spared.contains(&norm_asn(asn))})
        })
        .collect();
    Ok(json!({"hours": hours, "ips": ips, "asns": asns, "by_bot": most_common(&bots).into_iter().map(|(b, n)| json!({"bot": b, "ips": n})).collect::<Vec<_>>(),
              "total_ips": all.len(), "total_n": all.iter().map(|f| f.n).sum::<i64>()}))
}

/// `{ips}` or `{bot, hours}`: rules for many forged crawlers at once. Protected and verified addresses are passed over.
pub fn ban_forgeries(app: &App, user: &str, j: &Value) -> (u16, Value) {
    let refuse = |e: &str| (400, json!({"ok": false, "err": e}));
    let mut ips: Vec<String> = j["ips"].as_array().into_iter().flatten().filter_map(Value::as_str).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    if let (true, Some(bot)) = (ips.is_empty(), j["bot"].as_str().and_then(bot_info::find)) {
        let hours = whole(&j["hours"]).filter(|h| *h != 0).unwrap_or(24).clamp(1, 168);
        match forged_lately(app, hours) {
            Ok(all) => ips = all.into_iter().filter(|f| f.bot == bot_info::name(bot)).map(|f| f.ip).collect(),
            Err(e) => return (500, json!({"ok": false, "err": e})),
        }
    }
    if ips.is_empty() {
        return refuse("IP yok");
    }
    if ips.len() > 2000 {
        return refuse("tek seferde en fazla 2000 IP");
    }
    let w = &app.writer;
    let text = |k: &str, d: &str| j[k].as_str().filter(|s| !s.is_empty()).unwrap_or(d).to_string();
    let action = j["action"].as_str().filter(|a| matches!(*a, "deny" | "challenge")).unwrap_or("deny");
    let (t, protected) = (traffic(app, 60), app.protected());
    let real: HashSet<&str> = t.values().flat_map(|t| &t.ips).filter(|x| x.1.verified == Some(true)).map(|x| &**x.0).collect();
    let (mut added, mut skipped, mut errors) = (0, Vec::new(), Vec::new());
    for ip in ips {
        if real.contains(ip.as_str()) || ip.parse().map_or(true, |a| protected.contains(a)) {
            skipped.push(ip);
            continue;
        }
        let done = w.add(&app.db, &Wanted { kind: "ip".into(), value: ip.clone(), action: action.into(), duration: text("duration", "24h"), note: text("note", "sahte bot (Botlar → Sahte botlar)"), actor: user.into(), ..Default::default() });
        if done.body["ok"] == true {
            added += 1;
        } else {
            errors.push(format!("{ip}: {}", done.body["err"].as_str().unwrap_or("")));
        }
    }
    let ok = added > 0 || errors.is_empty();
    errors.truncate(20);
    (200, json!({"ok": ok, "added": added, "skipped": skipped, "errors": errors}))
}

// ---------- rules that hit verified bots ----------

struct Conflict {
    kind: &'static str,
    rule: String,
    bot: String,
    ips: IndexSet<String>,
    n_ips: u64,
    actual: u64,
    /// what lets the address through before the rule is reached
    spared: Option<&'static str>,
    layer: Option<&'static str>,
}

struct Conflicts<'a> {
    app: &'a App,
    listed: NetSet,
    order: Vec<&'static str>,
    off: Vec<&'static str>,
    policy: Arc<Vec<&'static str>>,
    found: IndexMap<(&'static str, String, String), Conflict>,
}

impl Conflicts<'_> {
    fn spared(&self, bot: usize, ip: &str, layer: Option<&str>) -> Option<&'static str> {
        if ip.parse().is_ok_and(|a| self.listed.contains(a)) {
            return Some("whitelist");
        }
        let place = |id: &str| self.order.iter().position(|x| *x == id);
        let before = |id: &str| !self.off.contains(&id) && place(id).is_some_and(|p| layer.and_then(place).is_none_or(|l| p < l));
        if bot_info::name(bot) == "Googlebot" && before("google_ok") {
            return Some("Google (doğrulanmış) katmanı");
        }
        (self.policy.get(bot) == Some(&"allow") && before("bot_allow")).then_some("İzin ver politikası")
    }

    fn add(&mut self, kind: &'static str, rule: String, bot: Option<usize>, ip: Option<&str>, layer: Option<&'static str>, actual: u64) {
        let spared = bot.zip(ip).and_then(|(b, ip)| self.spared(b, ip, layer));
        let name = bot.map_or("*", bot_info::name).to_string();
        let c = self.found.entry((kind, rule.clone(), name.clone())).or_insert(Conflict { kind, rule, bot: name, ips: IndexSet::new(), n_ips: 0, actual: 0, spared, layer });
        if let Some(ip) = ip {
            c.n_ips += 1;
            if c.ips.len() < 8 {
                c.ips.insert(ip.into());
            }
        }
        c.actual += actual;
        if spared.is_none() {
            c.spared = None;
        }
    }
}

/// The keys of a map file: up to the first blank of each line.
fn map_keys(app: &App, name: &str) -> Vec<String> {
    let path = std::path::Path::new(app.cfg.get("map_dir")).join(format!("{name}.map"));
    let text = std::fs::read(path).unwrap_or_default();
    String::from_utf8_lossy(&text).lines().filter_map(|l| l.split(' ').next().filter(|k| !k.is_empty()).map(str::to_string)).collect()
}

/// An expression in PCRE that this library cannot read is passed over.
fn map_patterns(app: &App, name: &str) -> Vec<(String, Regex)> {
    map_keys(app, name).into_iter().filter_map(|k| Some((Regex::new(&k).ok()?, k))).map(|(rx, k)| (k, rx)).collect()
}

fn act_name(act: &str) -> Option<&'static str> {
    Some(match act {
        "ban" => "IP / ağ banı",
        "abuse" => "AbuseIPDB",
        "feed" => "tehdit akışı",
        "trap" => "honeypot",
        "lock" => "All deny",
        "rdns" => "rDNS engeli",
        "ua" | "uatp" => "UA kuralı",
        "bot" => "bot kuralı",
        "fp" => "parmak izi",
        "asn" => "ASN banı",
        "cc" => "ülke banı",
        "url" => "URL kuralı",
        "rl" => "hız sınırı",
        "chal" => "challenge",
        "gfake" => "Sahte Google katmanı (Google listeleriyle uyuşmazlık)",
        _ => return None,
    })
}

/// Rules that stop a verified bot, or would: what happened in the last hour, every rule that covers an address of
/// the last day, and rules that reach into a published range.
pub fn conflicts(app: &App) -> Result<Arc<Value>, String> {
    cached(&app.botpolicy.reports.conflicts, (), Duration::from_secs(20), || find_conflicts(app).map(Arc::new))
}

fn find_conflicts(app: &App) -> Result<Value, String> {
    let now = crate::db::now();
    let rules = crate::rules::load(&app.db).map_err(|e| e.to_string())?;
    let (order, off) = crate::order::state(&app.db);
    let listed = NetSet::new(rules.iter().filter(|r| r.action == "allow" && matches!(r.kind.as_str(), "ip" | "net")).map(|r| r.value.as_str()));
    let mut out = Conflicts { app, listed, order, off, policy: botpolicy::decided(app), found: IndexMap::new() };
    let t = traffic(app, 60);
    let real = |t: &Traffic, ip: &str| t.ips.get(ip).is_some_and(|s| s.verified == Some(true));
    // what happened
    for (bot, t) in t.iter().filter(|x| bot_info::verifiable(*x.0)) {
        // a bot that is refused on purpose is no conflict
        let meant = out.policy[*bot] == "deny";
        let mut acts: IndexMap<(&str, &str), u64> = IndexMap::new();
        for e in t.evs.iter().filter(|e| real(t, &e.ip) && !(meant && &*e.act == "bot")) {
            if let Some(what) = act_name(&e.act) {
                bump(&mut acts, (what, &e.ip));
            }
        }
        for ((what, ip), n) in acts {
            out.add("actual", what.into(), Some(*bot), Some(ip), None, n);
        }
    }
    // what could
    let mut verified: IndexMap<(usize, String), (String, String)> = rows(&reader(app)?, "SELECT bot, ip, MAX(cc), MAX(asn) FROM bot_ipday WHERE v = 1 AND last >= ? GROUP BY bot, ip", [now - 86400.0], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, Option<String>>(3)?))
    })?
    .into_iter()
    .filter_map(|(bot, ip, cc, asn)| Some(((bot_info::by_name(&bot).filter(|b| bot_info::verifiable(*b))?, ip), (cc.unwrap_or_default(), asn.unwrap_or_default()))))
    .collect();
    for (bot, t) in t.iter().filter(|x| bot_info::verifiable(*x.0)) {
        for (ip, s) in t.ips.iter().filter(|x| x.1.verified == Some(true)) {
            verified.insert((*bot, ip.to_string()), (s.cc.to_string(), s.asn.to_string()));
        }
    }
    let (mut by_asn, mut by_cc): (HashMap<String, Vec<&Rule>>, HashMap<String, Vec<&Rule>>) = Default::default();
    for r in rules.iter().rev().filter(|r| r.action != "allow") {
        match r.kind.as_str() {
            "asn" => by_asn.entry(norm_asn(&r.value)).or_default().push(r),
            "cc" => by_cc.entry(r.value.to_uppercase()).or_default().push(r),
            _ => {}
        }
    }
    let nets = |name: &str| NetSet::new(map_keys(app, name).iter().map(String::as_str));
    let (bans, rdns, feed, lists) = (Bans::new(&rules), nets("rdns_deny"), nets("feed"), app.netkind.view(app));
    let hosts: HashMap<usize, HashSet<String>> = t.iter().map(|(b, t)| (*b, most_common(&t.hosts).into_iter().take(30).map(|h| h.0).collect())).collect();
    let only = |r: &Rule, layer: &'static str| (r.action == "deny").then_some(layer);
    for ((bot, ip), (cc, asn)) in verified.iter().take(5000) {
        let (b, a) = (Some(*bot), Some(ip.as_str()));
        for r in bans.covering(ip) {
            out.add("ip", format!("{} {} (#{})", if r.action == "challenge" { "challenge" } else { "ban" }, r.value, r.id), b, a, only(r, "ban"), 0);
        }
        for r in by_asn.get(&norm_asn(asn)).into_iter().flatten() {
            out.add("asn", format!("ASN {} {} (#{})", r.value, r.action, r.id), b, a, only(r, "asn"), 0);
        }
        for r in by_cc.get(&cc.to_uppercase()).into_iter().flatten() {
            if r.host.as_ref().is_some_and(|h| !hosts.get(bot).is_some_and(|x| x.contains(&norm_site(h)))) {
                continue;
            }
            let at = r.host.as_ref().map(|h| format!(" @{h}")).unwrap_or_default();
            out.add("cc", format!("ülke {}{at} {} (#{})", r.value, r.action, r.id), b, a, only(r, "cc"), 0);
        }
        let Ok(addr) = ip.parse::<IpAddr>() else { continue };
        if rdns.contains(addr) {
            out.add("rdns", "rDNS engel kalıbı".into(), b, a, Some("rdns"), 0);
        }
        if out.app.pro.abuse_listed(ip) {
            out.add("abuse", "AbuseIPDB kara listesi".into(), b, a, Some("abuse"), 0);
        }
        if feed.contains(addr) {
            let names = lists.enrich(ip, asn).feeds;
            out.add("feed", format!("tehdit akışı: {}", if names.is_empty() { "feed.map".into() } else { names.join(", ") }), b, a, Some("feed"), 0);
        }
    }
    // user agent rules, tried on what the bot sends
    let ua_rules = [("ua_rule_deny", "UA engel kuralı", Some("ua"), false), ("ua_chal", "UA challenge kuralı", None, false), ("ua_host_deny", "UA site engel kuralı", Some("ua"), true), ("ua_host_chal", "UA site challenge kuralı", None, true)]
        .map(|(map, label, layer, by_site)| (map_patterns(app, map), label, layer, by_site));
    for bot in 0..BOTS.len() {
        let mut samples: Vec<String> = t.get(&bot).map(|t| most_common(&t.uas).into_iter().take(5).map(|u| u.0.to_string()).collect()).unwrap_or_default();
        if samples.is_empty() {
            samples.push(bot_info::info(bot).ua.into());
        }
        let at_sites: Vec<String> = hosts.get(&bot).into_iter().flatten().flat_map(|h| samples.iter().flat_map(move |u| [format!("{h}|{u}"), format!("www.{h}|{u}")])).collect();
        for (patterns, label, layer, by_site) in &ua_rules {
            for (k, rx) in patterns {
                if (if *by_site { &at_sites } else { &samples }).iter().any(|u| rx.is_match(u).unwrap_or(false)) {
                    out.add("ua", format!("{label}: {}", k.chars().take(120).collect::<String>()), Some(bot), None, *layer, 0);
                }
            }
        }
    }
    for (net, rule) in bans.each.iter().rev() {
        for name in app.botcheck.overlapping(net) {
            out.add("range", format!("{} {} (#{}) resmî {name} aralığıyla kesişiyor", rule.action, rule.value, rule.id), bot_info::by_name(name), None, only(rule, "ban"), 0);
        }
    }
    let limit = crate::ratelimit::Limit::stored(&app.db);
    if limit.enabled && !limit.exempt_verified_bots {
        out.add("rl", format!("genel hız sınırı ({}/dk) doğrulanmış botları da sayıyor", limit.req_per_min), None, None, None, 0);
    }
    let mut found: Vec<Conflict> = out.found.into_values().collect();
    found.sort_by_key(|c| (c.spared.is_some(), c.kind != "actual", std::cmp::Reverse(c.actual), std::cmp::Reverse(c.n_ips)));
    let open = found.iter().filter(|c| c.spared.is_none()).count();
    let items: Vec<Value> =
        found.iter().map(|c| json!({"kind": c.kind, "rule": c.rule, "bot": c.bot, "ips": c.ips, "n_ips": c.n_ips, "actual": c.actual, "suppressed": c.spared, "layer": c.layer})).collect();
    Ok(json!({"items": items, "risk": open, "suppressed": found.len() - open, "ts": now}))
}

// ---------- errors and cost ----------

/// Refusals, errors and timeouts of a verified bot, by site and hour.
pub fn health(app: &App, bot: usize, hours: i64) -> Result<Value, String> {
    const KEYS: [&str; 4] = ["vn", "v403", "v5", "vtmo"];
    #[derive(Default)]
    struct Site {
        by: [Vec<i64>; 4],
        n: i64,
        fake: i64,
    }
    let (h0, name, len) = (first_hour(hours), bot_info::name(bot), hours as usize);
    let empty = || [0; 4].map(|_: i64| vec![0i64; len]);
    let (mut sites, mut total) = (IndexMap::<String, Site>::new(), empty());
    let found = rows(&reader(app)?, "SELECT site, hour, SUM(vn), SUM(v403), SUM(v5), SUM(vtmo), SUM(n), SUM(fake) FROM bot_hour WHERE bot=? AND hour>=? GROUP BY site, hour", (name, h0), |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, [r.get::<_, i64>(2)?, r.get(3)?, r.get(4)?, r.get(5)?], r.get::<_, i64>(6)?, r.get::<_, i64>(7)?))
    })?;
    for (site, hour, counts, n, fake) in found {
        let i = (hour - h0) as usize;
        if i >= len {
            continue;
        }
        let s = sites.entry(site).or_insert_with(|| Site { by: empty(), ..Site::default() });
        for (k, x) in counts.into_iter().enumerate() {
            s.by[k][i] = x;
            total[k][i] += x;
        }
        s.n += n;
        s.fake += fake;
    }
    let mut out: Vec<(f64, i64, Value)> = Vec::new();
    for (site, s) in sites {
        let sums = [0, 1, 2, 3].map(|k: usize| s.by[k].iter().sum::<i64>());
        if sums[0] == 0 && s.n == 0 {
            continue;
        }
        let bad = if sums[0] > 0 { r(100.0 * (sums[1] + sums[2] + sums[3]) as f64 / sums[0] as f64, 1) } else { 0.0 };
        let mut v = json!({"site": site});
        join(&mut v, KEYS.iter().zip(&s.by).map(|(k, x)| (k.to_string(), json!(x))).collect::<Map<_, _>>().into());
        join(&mut v, json!({"n": s.n, "fake": s.fake, "tot": KEYS.iter().zip(sums).map(|(k, x)| (k.to_string(), json!(x))).collect::<Map<_, _>>(), "bad_pct": bad}));
        // a share of a handful of requests says little
        out.push((if sums[0] >= 20 { bad } else { 0.0 }, sums[0], v));
    }
    out.sort_by(|a, b| b.0.total_cmp(&a.0).then(b.1.cmp(&a.1)));
    let total: Map<String, Value> = KEYS.iter().zip(total).map(|(k, x)| (k.to_string(), json!(x))).collect();
    Ok(json!({"bot": name, "hours": hours, "t0": h0 * 3600, "sites": out.into_iter().take(80).map(|x| x.2).collect::<Vec<_>>(), "total": total}))
}

/// What each bot took (requests, bytes, time of the server) and how many visitors came from its operator.
pub fn cost(app: &App, days: i64) -> Result<Value, String> {
    let c = reader(app)?;
    let since = botpolicy::day(crate::db::now() - (days - 1) as f64 * 86400.0);
    let visits: HashMap<String, i64> = rows(&c, "SELECT bot, SUM(n) FROM bot_ref WHERE day>=? GROUP BY bot", [since], |r| Ok((r.get(0)?, r.get(1)?)))?.into_iter().collect();
    let counted: Option<String> = c.query_row("SELECT MIN(day) FROM bot_ref", [], |r| r.get(0)).map_err(|e| e.to_string())?;
    let found = rows(&c, "SELECT bot, SUM(n), SUM(bytes), SUM(ms), SUM(blk), SUM(ver), COUNT(DISTINCT site) FROM bot_hour WHERE hour>=? GROUP BY bot ORDER BY SUM(ms) DESC", [first_hour(days * 24)], |r| {
        let n = |i| r.get::<_, i64>(i);
        Ok((r.get::<_, String>(0)?, [n(1)?, n(2)?, n(3)?, n(4)?, n(5)?, n(6)?]))
    })?;
    let all = found.iter().map(|x| x.1[2]).sum::<i64>().max(1) as f64;
    let bots: Vec<Value> = found
        .iter()
        .map(|(bot, [n, bytes, ms, blk, ver, sites])| {
            let sent = visits.get(bot).copied();
            json!({"bot": bot, "n": n, "bytes": bytes, "ms": ms, "blk": blk, "ver": ver, "sites": sites, "op": bot_info::by_name(bot).map_or("", |b| bot_info::info(b).op), "refs": sent,
                   "per_visit": sent.filter(|s| *s > 0).map(|s| r(*n as f64 / s as f64, 1)), "ms_pct": r(100.0 * *ms as f64 / all, 1)})
        })
        .collect();
    Ok(json!({"days": days, "bots": bots, "ref_since": counted, "ref_bots": crate::bot_track::senders()}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_of_addresses() {
        let k = |p: &str, q: &str| sort_url(p, &parameters(q));
        assert_eq!(k("/arama", "sayfa=2"), [true, false, true, false]);
        assert_eq!(k("/urun/x.JPG", ""), [false, false, false, true]);
        assert_eq!(k("/liste", "marka[]=a&marka[]=b"), [false, true, false, false]);
        assert_eq!((k("/x", "a1=1&b1=2&c1=3")[1], k("/x", "a1=1&b1=2&a1=3")[1]), (true, false));
        assert_eq!(k("/arabalar", ""), [false; 4]);
    }
}
