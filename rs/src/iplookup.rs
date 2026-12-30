//! What others know of an address, asked only on a person's request: who it is registered to (RDAP), its names, the published
//! ranges of cloud operators, AbuseIPDB's reports and a report to it.

use crate::dns::Answer;
use crate::App;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use crate::lock::{Mutex, MutexGuard};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

const DAY: f64 = 86400.0;
/// (operator, where its ranges are published, as a geofeed (RFC 8805: range, country, region, city)?)
const CLOUDS: [(&str, &str, bool); 7] = [
    ("AWS", "https://ip-ranges.amazonaws.com/ip-ranges.json", false),
    ("Google Cloud", "https://www.gstatic.com/ipranges/cloud.json", false),
    ("Oracle Cloud", "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json", false),
    ("DigitalOcean", "https://digitalocean.com/geo/google.csv", true),
    ("Linode (Akamai)", "https://geoip.linode.com/", true),
    ("Vultr", "https://geofeed.constant.com/?text", true),
    (RELAY, "https://mask-api.icloud.com/egress-ip-ranges.csv", true),
];
const RELAY: &str = "iCloud Private Relay";
/// Operators without a published list, by their network: says who owns it, not what runs there.
const NETWORKS: [(&str, &str); 18] = [
    ("AS24940", "Hetzner"), ("AS213230", "Hetzner"), ("AS16276", "OVHcloud"), ("AS8075", "Microsoft (Azure olabilir)"), ("AS45102", "Alibaba Cloud"), ("AS37963", "Alibaba Cloud"), ("AS132203", "Tencent Cloud"),
    ("AS45090", "Tencent Cloud"), ("AS12876", "Scaleway"), ("AS51167", "Contabo"), ("AS63949", "Akamai (Linode)"), ("AS20473", "Vultr (The Constant Company)"), ("AS14061", "DigitalOcean"), ("AS16509", "Amazon (AWS)"),
    ("AS14618", "Amazon (AWS)"), ("AS396982", "Google Cloud"), ("AS31898", "Oracle Cloud"), ("AS13335", "Cloudflare (WARP / Workers çıkışı olabilir)"),
];
const CATEGORIES: [(i64, &str); 13] = [
    (3, "Fraud Orders"), (4, "DDoS Attack"), (9, "Open Proxy"), (10, "Web Spam"), (11, "Email Spam"), (14, "Port Scan"), (15, "Hacking"), (16, "SQL Injection"), (18, "Brute-Force"), (19, "Bad Web Bot"), (20, "Exploited Host"),
    (21, "Web App Attack"), (22, "SSH"),
];
const IOT: (i64, &str) = (23, "IoT Targeted");

fn all_categories() -> impl Iterator<Item = (i64, &'static str)> {
    CATEGORIES.into_iter().chain([IOT])
}

fn category(id: i64) -> String {
    all_categories().find(|c| c.0 == id).map_or_else(|| id.to_string(), |c| c.1.to_string())
}

pub fn categories() -> Value {
    all_categories().map(|(id, name)| json!({"id": id, "name": name})).collect::<Vec<_>>().into()
}

// ---------- the ranges of the clouds ----------

/// One published range. IPv4 as mapped IPv6 numbers would mix the two: `v6` keeps them apart.
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
struct Range {
    v6: bool,
    len: u8,
    first: u128,
    cloud: u8,
    region: u32,
    service: u32,
}

#[derive(Default)]
struct Clouds {
    /// ordered, so that the ranges of one length and start stand together
    ranges: Vec<Range>,
    words: Vec<String>,
    lengths: Vec<(bool, u8)>,
}

fn number(ip: IpAddr) -> (bool, u128) {
    match ip {
        IpAddr::V4(a) => (false, u32::from(a) as u128),
        IpAddr::V6(a) => (true, u128::from(a)),
    }
}

fn cut(v6: bool, n: u128, len: u8) -> u128 {
    let free = (if v6 { 128 } else { 32 }) - u32::from(len);
    if free >= 128 { 0 } else { n >> free << free }
}

fn shown(r: &Range) -> String {
    let ip = if r.v6 { IpAddr::V6(r.first.into()) } else { IpAddr::V4((r.first as u32).into()) };
    format!("{ip}/{}", r.len)
}

#[derive(Default)]
struct Builder {
    clouds: Clouds,
    known: HashMap<String, u32>,
}

impl Builder {
    fn word(&mut self, w: &str) -> u32 {
        if let Some(i) = self.known.get(w) {
            return *i;
        }
        let i = self.clouds.words.len() as u32;
        self.clouds.words.push(w.into());
        self.known.insert(w.into(), i);
        i
    }

    fn add(&mut self, cloud: u8, net: &str, region: &str, service: &str) {
        let (ip, len) = net.split_once('/').map_or((net, None), |(a, l)| (a, l.parse::<u8>().ok()));
        let Ok(ip) = ip.trim().parse::<IpAddr>() else { return };
        let (v6, n) = number(ip);
        let most = if v6 { 128 } else { 32 };
        let len = if net.contains('/') { len.filter(|l| *l <= most) } else { Some(most) };
        let Some(len) = len else { return };
        let (region, service) = (self.word(region), self.word(service));
        self.clouds.ranges.push(Range { v6, len, first: cut(v6, n, len), cloud, region, service });
    }

    fn read(&mut self, cloud: u8, raw: &[u8]) -> Result<(), String> {
        let (name, _, geofeed) = CLOUDS[cloud as usize];
        if geofeed {
            let service = if name == RELAY { "gizlilik aktarıcısı (relay)" } else { "" };
            for l in String::from_utf8_lossy(raw).lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
                let f: Vec<&str> = l.split(',').collect();
                if f.len() >= 2 && !f[0].is_empty() {
                    let place: Vec<&str> = f[1..f.len().min(4)].iter().filter(|x| !x.is_empty()).copied().collect();
                    self.add(cloud, f[0].trim(), place.join(" ").trim(), service);
                }
            }
            return Ok(());
        }
        let j: Value = serde_json::from_slice(raw).map_err(|e| format!("ayrıştırılamadı: {e}"))?;
        let s = |v: &Value| v.as_str().unwrap_or("").to_string();
        let each = |v: &Value| v.as_array().cloned().unwrap_or_default();
        match name {
            "AWS" => {
                for (l, k) in [("prefixes", "ip_prefix"), ("ipv6_prefixes", "ipv6_prefix")] {
                    for p in each(&j[l]) {
                        self.add(cloud, &s(&p[k]), &s(&p["region"]), &s(&p["service"]));
                    }
                }
            }
            "Google Cloud" => {
                for p in each(&j["prefixes"]) {
                    let net = p["ipv4Prefix"].as_str().or(p["ipv6Prefix"].as_str()).unwrap_or("").to_string();
                    self.add(cloud, &net, &s(&p["scope"]), &s(&p["service"]));
                }
            }
            _ => {
                for r in each(&j["regions"]) {
                    for c in each(&r["cidrs"]) {
                        let tags: Vec<String> = each(&c["tags"]).iter().map(s).collect();
                        self.add(cloud, &s(&c["cidr"]), &s(&r["region"]), &tags.join(","));
                    }
                }
            }
        }
        Ok(())
    }

    fn done(mut self) -> Clouds {
        self.clouds.ranges.sort_unstable();
        self.clouds.ranges.dedup();
        self.clouds.ranges.shrink_to_fit();
        let mut l: Vec<(bool, u8)> = self.clouds.ranges.iter().map(|r| (r.v6, r.len)).collect();
        l.dedup();
        self.clouds.lengths = l;
        self.clouds
    }
}

impl Clouds {
    /// The ranges around an address, the narrowest first.
    fn around(&self, ip: IpAddr) -> Vec<Value> {
        let (v6, n) = number(ip);
        let word = |i: u32| self.words.get(i as usize).filter(|w| !w.is_empty());
        let mut out = Vec::new();
        for (_, len) in self.lengths.iter().rev().filter(|l| l.0 == v6) {
            let key = (v6, *len, cut(v6, n, *len));
            let from = self.ranges.partition_point(|r| (r.v6, r.len, r.first) < key);
            for r in self.ranges[from..].iter().take_while(|r| (r.v6, r.len, r.first) == key) {
                out.push(json!({"provider": CLOUDS[r.cloud as usize].0, "region": word(r.region), "service": word(r.service), "cidr": shown(r)}));
                if out.len() == 5 {
                    return out;
                }
            }
        }
        out
    }
}

#[derive(Default)]
struct State {
    clouds: Option<Arc<Clouds>>,
    at: f64,
    err: serde_json::Map<String, Value>,
    loading: bool,
    rdap: HashMap<String, (f64, Value)>,
}

pub struct Lookup {
    state: Mutex<State>,
    dns: crate::dns::Resolver,
    /// `SP_RDAP`, `SP_CLOUDS`: other places to ask, for the tests (`<base>/<number>`)
    rdap: String,
    clouds: Option<String>,
}

impl Lookup {
    pub fn new() -> Lookup {
        Lookup { state: Mutex::default(), dns: crate::dns::Resolver::system(), rdap: std::env::var("SP_RDAP").unwrap_or_else(|_| "https://rdap.org/ip/".into()), clouds: std::env::var("SP_CLOUDS").ok() }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Fetches what is older than a day (kept under `feedcache/`) and builds the table anew.
async fn load(app: Arc<App>) {
    let dir = app.cfg.base.join("feedcache");
    let _ = std::fs::create_dir_all(&dir);
    let (mut raw, mut err) = (Vec::new(), serde_json::Map::new());
    for (i, (name, url, _)) in CLOUDS.iter().enumerate() {
        let file = dir.join(format!("cloud_{}", name.to_lowercase().replace(' ', "_")));
        let fresh = std::fs::metadata(&file).and_then(|m| m.modified()).ok().and_then(|t| SystemTime::now().duration_since(t).ok()).is_some_and(|a| a.as_secs_f64() < DAY);
        if !fresh {
            let url = app.extra.look.clouds.as_ref().map_or_else(|| url.to_string(), |b| format!("{b}/{i}"));
            if let Err(e) = fetch(&app, &url, &file).await {
                err.insert(name.to_string(), e.chars().take(200).collect::<String>().into());
            }
        }
        if let Ok(b) = std::fs::read(&file) {
            raw.push((i as u8, b));
        }
    }
    let built = tokio::task::spawn_blocking(move || {
        let mut b = Builder::default();
        let bad: Vec<(&str, String)> = raw.iter().filter_map(|(i, r)| b.read(*i, r).err().map(|e| (CLOUDS[*i as usize].0, e))).collect();
        (b.done(), bad)
    });
    let built = built.await;
    let mut s = app.extra.look.state();
    if let Ok((c, bad)) = built {
        err.extend(bad.into_iter().map(|(n, e)| (n.to_string(), e.into())));
        s.clouds = Some(Arc::new(c));
    }
    (s.at, s.err, s.loading) = (crate::db::now(), err, false);
}

async fn fetch(app: &App, url: &str, file: &Path) -> Result<(), String> {
    let say = |e: reqwest::Error| e.without_url().to_string();
    let b = app.extra.http.get(url).send().await.and_then(|r| r.error_for_status()).map_err(say)?.bytes().await.map_err(say)?;
    let tmp = file.with_file_name(format!("{}.tmp", file.file_name().unwrap_or_default().to_string_lossy()));
    std::fs::write(&tmp, &b).and_then(|_| std::fs::rename(&tmp, file)).map_err(|e| e.to_string())
}

fn cloud(app: &Arc<App>, ip: IpAddr, asn: Option<&String>) -> Value {
    let (table, at, err) = {
        let mut s = app.extra.look.state();
        if (s.clouds.is_none() || crate::db::now() - s.at > DAY) && !s.loading {
            s.loading = true;
            tokio::spawn(load(app.clone()));
        }
        (s.clouds.clone(), s.at, s.err.clone())
    };
    let found = table.as_ref().map(|t| t.around(ip));
    let asn = asn.cloned().filter(|a| !a.is_empty()).or_else(|| crate::botcheck::runtime_value(app, "asn_map", &ip.to_string())).unwrap_or_default();
    let l = found.clone().unwrap_or_default();
    let relay: Vec<&Value> = l.iter().filter(|x| x["provider"] == RELAY).collect();
    json!({"loading": found.is_none(), "matches": l, "errors": err, "loaded": (at > 0.0).then_some(at), "sources": CLOUDS.iter().map(|c| c.0).collect::<Vec<_>>(), "asn": asn,
           "asn_provider": NETWORKS.iter().find(|n| n.0 == asn).map(|n| n.1), "relay": relay})
}

// ---------- the registry ----------

fn card<'a>(entity: &'a Value, key: &str) -> Option<&'a Value> {
    entity["vcardArray"][1].as_array()?.iter().find(|i| i[0] == key).map(|i| &i[3])
}

/// The abuse address and the organisation, wherever they stand among the nested entities.
fn contacts(l: &Value, mail: &mut Value, org: &mut Value) {
    for e in l.as_array().into_iter().flatten() {
        let role = |r: &str| e["roles"].as_array().is_some_and(|l| l.iter().any(|x| x == r));
        if role("abuse") && mail.is_null() {
            *mail = card(e, "email").cloned().unwrap_or_default();
        }
        if (role("registrant") || role("administrative")) && org.is_null() {
            *org = card(e, "fn").cloned().unwrap_or_default();
        }
        contacts(&e["entities"], mail, org);
    }
}

fn registration(d: &Value) -> Value {
    let (mut mail, mut org) = (Value::Null, Value::Null);
    contacts(&d["entities"], &mut mail, &mut org);
    let s = |v: &Value| v.as_str().unwrap_or("").to_string();
    let range = d["startAddress"].as_str().map(|a| format!("{a} – {}", s(&d["endAddress"])));
    let nets: Vec<String> = d["cidr0_cidrs"].as_array().into_iter().flatten().map(|c| format!("{}/{}", c["v4prefix"].as_str().or(c["v6prefix"].as_str()).unwrap_or(""), c["length"])).collect();
    let events: Vec<Value> = d["events"].as_array().into_iter().flatten().take(4).map(|e| json!({"action": e["eventAction"], "date": e["eventDate"]})).collect();
    json!({"handle": d["handle"], "name": d["name"], "type": d["type"], "country": d["country"], "range": range, "cidr": nets, "org": org, "abuse_email": mail, "port43": d["port43"], "events": events, "source": d["links"][0]["href"]})
}

async fn rdap(app: &App, ip: &str) -> Result<Value, String> {
    let look = &app.extra.look;
    if let Some((_, v)) = look.state().rdap.get(ip).filter(|h| crate::db::now() - h.0 < DAY) {
        return Ok(v.clone());
    }
    let say = |e: reqwest::Error| e.without_url().to_string();
    let r = app.extra.http.get(format!("{}{ip}", look.rdap)).header("Accept", "application/rdap+json").timeout(Duration::from_secs(10)).send().await.map_err(say)?;
    let status = r.status();
    if !status.is_success() {
        return Err(format!("HTTP {}", status.as_u16()));
    }
    let v = registration(&serde_json::from_slice(&r.bytes().await.map_err(say)?).map_err(|e| e.to_string())?);
    let mut s = look.state();
    if s.rdap.len() > 2000 {
        s.rdap.clear();
    }
    s.rdap.insert(ip.into(), (crate::db::now(), v.clone()));
    Ok(v)
}

// ---------- the names ----------

/// Address → name → addresses → is it among them, step by step.
async fn names(app: &App, ip: IpAddr, claimed: Option<&String>) -> Value {
    use crate::dns::{reverse_name, A, AAAA, PTR};
    let dns = &app.extra.look.dns;
    let mut steps = Vec::new();
    let first = |ok: bool| json!({"step": "PTR (ters DNS)", "step_code": "ptr", "ok": ok});
    let mut name = None;
    match dns.ask(&reverse_name(ip), PTR).await {
        Answer::Names(mut l) if !l.is_empty() => {
            let n = l.remove(0);
            let mut s = first(true);
            (s["value"], s["extra"]) = (n.as_str().into(), json!(l));
            steps.push(s);
            name = Some(n);
        }
        Answer::Unknown => {
            let mut s = first(false);
            (s["value"], s["value_code"], s["error"]) = ("sorgu başarısız: DNS sunucusu yanıt vermedi".into(), "failed".into(), "DNS sunucusu yanıt vermedi".into());
            steps.push(s);
        }
        _ => {
            let mut s = first(false);
            (s["value"], s["value_code"]) = ("PTR kaydı yok".into(), "no_ptr".into());
            steps.push(s);
        }
    }
    let mut forward: Vec<IpAddr> = Vec::new();
    if let Some(n) = &name {
        let (four, six) = tokio::join!(dns.ask(n, A), dns.ask(n, AAAA));
        for a in [four, six] {
            if let Answer::Addresses(l) = a {
                forward.extend(l);
            }
        }
        forward.sort_by_key(|a| a.to_string());
        forward.dedup();
        let shown = forward.iter().map(IpAddr::to_string).collect::<Vec<_>>().join(", ");
        steps.push(json!({"step": "İleri çözümleme (A/AAAA)", "step_code": "forward", "ok": !forward.is_empty(), "value": shown}));
        let same = forward.contains(&ip);
        steps.push(json!({"step": "IP ileri çözümlemede var mı", "step_code": "match", "ok": same, "value": if same { "evet (FCrDNS geçerli)" } else { "hayır" }, "value_code": if same { "yes" } else { "no" }}));
    }
    let bot = claimed.filter(|b| !b.is_empty());
    json!({"ptr": name, "forward": forward, "fcrdns": forward.contains(&ip), "steps": steps, "bot": bot, "bot_method": bot.map(|b| crate::botcheck::method_of(b))})
}

// ---------- AbuseIPDB ----------

async fn reports(app: &App, ip: &str) -> Result<Value, String> {
    let ask = [("ipAddress", ip.to_string()), ("maxAgeInDays", "90".into()), ("verbose", String::new())];
    let d = app.abuseipdb.api_get(&app.db, crate::abuseipdb::Ep::Check, &ask, 10.0).await.map_err(|e| e.msg)?;
    Ok(read_reports(&d["data"]))
}

fn read_reports(d: &Value) -> Value {
    let none = Vec::new();
    let l = d["reports"].as_array().unwrap_or(&none);
    let mut n: indexmap::IndexMap<i64, u64> = Default::default();
    let of = |r: &Value| r["categories"].as_array().into_iter().flatten().filter_map(Value::as_i64).collect::<Vec<_>>();
    l.iter().flat_map(of).for_each(|c| *n.entry(c).or_default() += 1);
    n.sort_by(|_, a, _, b| b.cmp(a));
    let kinds: Vec<Value> = n.iter().map(|(c, n)| json!({"id": c, "name": category(*c), "n": n})).collect();
    let rows: Vec<Value> = l
        .iter()
        .take(25)
        .map(|r| json!({"at": r["reportedAt"], "cats": of(r).into_iter().map(category).collect::<Vec<_>>(), "cc": r["reporterCountryCode"], "comment": r["comment"].as_str().unwrap_or("").chars().take(300).collect::<String>()}))
        .collect();
    json!({"score": d["abuseConfidenceScore"], "total": d["totalReports"], "users": d["numDistinctUsers"], "last": d["lastReportedAt"], "isp": d["isp"], "usage": d["usageType"], "domain": d["domain"], "tor": d["isTor"],
           "whitelisted": d["isWhitelisted"], "cc": d["countryCode"], "categories": kinds, "reports": rows})
}

async fn send_report(app: &App, user: &str, ip: IpAddr, j: &Value) -> (u16, Value) {
    let refuse = |status: u16, e: &str| (status, json!({"err": e}));
    if !crate::abuseipdb::is_global(ip) || crate::protected_set(app).contains(ip) {
        return refuse(400, "korumalı / özel adres bildirilemez");
    }
    let mut cats: Vec<i64> = j["categories"].as_array().into_iter().flatten().filter_map(|c| c.as_i64().or_else(|| c.as_str()?.trim().parse().ok())).filter(|c| all_categories().any(|k| k.0 == *c)).collect();
    cats.sort_unstable();
    cats.dedup();
    if cats.is_empty() {
        return refuse(400, "en az bir kategori seçin");
    }
    let Some(key) = crate::abuseipdb::keys(&app.db).into_iter().next() else { return refuse(400, "AbuseIPDB anahtarı tanımlı değil") };
    let comment: String = j["comment"].as_str().unwrap_or("").chars().take(1024).collect();
    let (ok, status, err, score, _) = app.abuseipdb.report(&key, &ip.to_string(), &cats, &comment, crate::db::now()).await;
    if !ok {
        return refuse(502, &err.unwrap_or_else(|| format!("bildirim başarısız (HTTP {})", status.unwrap_or(0))));
    }
    crate::enforce::record(&app.db, user, "abuse-report", &json!({"ip": ip.to_string(), "categories": cats, "source": "IP profili"}), None);
    (200, json!({"ok": true, "score": score}))
}

pub async fn answer(app: &Arc<App>, user: &str, ip: &str, what: &str, q: &HashMap<String, String>, j: Option<&Value>) -> (u16, Value) {
    let Ok(a) = ip.parse::<IpAddr>() else { return (400, json!({"err": "geçersiz IP"})) };
    match what {
        "rdap" if !crate::abuseipdb::is_global(a) => (400, json!({"err": "özel / ayrılmış adres: RDAP kaydı yok"})),
        "rdap" => rdap(app, ip).await.map_or_else(|e| (502, json!({"err": format!("RDAP sorgusu başarısız: {e}")})), |v| (200, v)),
        "rdns" => (200, names(app, a, q.get("bot")).await),
        "cloud" => (200, cloud(app, a, q.get("asn"))),
        "abuse" => reports(app, ip).await.map_or_else(|e| (502, json!({"err": format!("AbuseIPDB: {e}")})), |v| (200, v)),
        _ => send_report(app, user, a, j.unwrap_or(&Value::Null)).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn narrowest_first() {
        let mut b = Builder::default();
        b.read(0, br#"{"prefixes": [{"ip_prefix": "3.0.0.0/8", "region": "GLOBAL", "service": "AMAZON"}, {"ip_prefix": "3.5.140.0/22", "region": "ap-2", "service": "S3"}, {"ip_prefix": "x"}], "ipv6_prefixes": [{"ipv6_prefix": "2600::/12"}]}"#).unwrap();
        b.read(6, "# x\n3.5.140.7/32,TR,TR-35,Izmir\n2600:1::/45,DE,,\n".as_bytes()).unwrap();
        assert!(b.read(1, b"<html>").is_err());
        let c = b.done();
        let of = |ip: &str| c.around(ip.parse().unwrap()).iter().map(|x| x["cidr"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!(of("3.5.140.7"), ["3.5.140.7/32", "3.5.140.0/22", "3.0.0.0/8"]);
        assert_eq!(of("2600:1::5"), ["2600:1::/45", "2600::/12"]);
        assert!(of("4.0.0.1").is_empty() && of("::3.5.140.7").is_empty());
        assert_eq!(c.around("3.5.140.7".parse().unwrap())[0], json!({"provider": RELAY, "region": "TR TR-35 Izmir", "service": "gizlilik aktarıcısı (relay)", "cidr": "3.5.140.7/32"}));
    }

}
