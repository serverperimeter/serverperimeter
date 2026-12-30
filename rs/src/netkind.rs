//! What kind of network an address belongs to: Tor exit, commercial VPN, data centre range, hosting operator,
//! mobile operator or a home/office line.
//!
//! The lists are the files `feeds` downloads (`feedcache/<name>.txt`) and the list of hosting operators this module
//! downloads itself once a day (`dc_asns.txt`); they are read again when a file or the feed settings change.

use crate::charts::AsnNames;
use crate::netset::{Net, NetSet};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use crate::lock::Mutex;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime};

/// name, holds operator numbers instead of ranges, may be used to deny (not only to tag)
const FEEDS: &[(&str, bool, bool)] = &[
    ("spamhaus_drop", false, true),
    ("spamhaus_edrop", false, true),
    ("firehol_level1", false, true),
    ("firehol_level2", false, true),
    ("firehol_level3", false, true),
    ("tor_exit", false, true),
    ("et_compromised", false, true),
    ("x4b_datacenter", false, false),
    ("x4b_vpn", false, false),
    ("x4b_hosting_asn", true, false),
];
/// ranges that never count, whatever a list says
pub(crate) const BOGONS: &[&str] = &[
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "::/8", "100::/64", "2001:db8::/32", "fc00::/7",
    "fe80::/10", "fec0::/10", "ff00::/8",
];

static DC_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)host|cloud|server|data[ -]?cent(?:er|re)|\bvps\b|colo(?:cation)?\b|dedicated|hetzner|\bovh",
        r"|digitalocean|linode|vultr|contabo|leaseweb|amazon|\baws\b|azure|alibaba|tencent|oracle",
        r"|scaleway|\bm247\b|choopa|ionos|hostinger|godaddy|akamai|psychz|quadranet|frantech"
    ))
    .expect("pattern")
});
static MOBILE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)mobil|mobile|gsm|cellular|wireless|\blte\b|\b5g\b|t-mobile|\bmts\b|beeline|megafon").expect("pattern"));
/// operator names appear on fixed and mobile lines alike, so these mobile operators are listed (Turkcell, Vodafone TR, TT Mobil)
const MOBILE_ASN: [&str; 3] = ["AS16135", "AS15897", "AS20978"];

pub fn norm_asn(asn: &str) -> String {
    let s = asn.trim().to_uppercase();
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        format!("AS{s}")
    } else {
        s
    }
}

pub(crate) fn asn_like(s: &str) -> bool {
    s.strip_prefix("AS").is_some_and(|d| (1..=10).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
}

/// The first word of each line, without comments (`#`, `;`).
pub(crate) fn tokens(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter_map(|l| l.split('#').next()?.split(';').next()?.split_whitespace().next())
}

#[derive(Default)]
struct Feed {
    enabled: bool,
    ranges: Option<NetSet>,
    asns: Option<HashSet<String>>,
}

#[derive(Default)]
struct Lists {
    feeds: Vec<(&'static str, Feed)>,
    /// the hosting operators of `dc_asns.txt`
    dc: HashSet<String>,
    dc_written: Option<f64>,
}

impl Lists {
    fn feed(&self, name: &str) -> Option<&Feed> {
        self.feeds.iter().find(|f| f.0 == name).map(|f| &f.1).filter(|f| f.enabled)
    }
}

pub struct Enriched {
    pub tor: Option<bool>,
    pub dc: bool,
    pub vpn: Option<bool>,
    pub hosting_asn: bool,
    pub feeds: Vec<&'static str>,
}

const DC_URL: &str = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/input/datacenter/ASN.txt";
const DC_EVERY: f64 = 86400.0;
const DC_RETRY: f64 = 1800.0;
const DC_MAX: usize = 8 << 20;
static DC_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?im)^\s*(AS\d+)\b").expect("pattern"));

pub struct NetKind {
    /// why the last download of the hosting operators failed
    dc_err: Mutex<Option<String>>,
    feed_dir: PathBuf,
    dc_file: PathBuf,
    state: Mutex<(Option<Instant>, Vec<Option<SystemTime>>, String, Arc<Lists>)>,
}

impl NetKind {
    pub fn new(base: &Path) -> NetKind {
        NetKind { dc_err: Mutex::default(), feed_dir: base.join("feedcache"), dc_file: base.join("dc_asns.txt"), state: Mutex::default() }
    }

    pub fn dc_error(&self) -> Option<String> {
        self.dc_err.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Seconds since the list of hosting operators was written; `None` when there is none, or nothing in it.
    fn dc_age(&self) -> Option<f64> {
        let written = std::fs::metadata(&self.dc_file).and_then(|m| m.modified()).ok()?;
        let text = std::fs::read(&self.dc_file).ok()?;
        DC_LINE.is_match(&String::from_utf8_lossy(&text)).then(|| written.elapsed().map_or(0.0, |d| d.as_secs_f64()))
    }

    async fn dc_download(&self, http: &reqwest::Client) -> Result<(), String> {
        let r = http.get(DC_URL).send().await.map_err(|e| e.without_url().to_string())?;
        if !r.status().is_success() {
            return Err(format!("HTTP {}", r.status().as_u16()));
        }
        let body = r.bytes().await.map_err(|e| e.without_url().to_string())?;
        let text = String::from_utf8_lossy(&body[..body.len().min(DC_MAX)]);
        let n = DC_LINE.captures_iter(&text).map(|c| c[1].to_uppercase()).collect::<HashSet<_>>().len();
        if n < 100 {
            return Err(format!("liste beklenenden kısa ({n} ASN)"));
        }
        let tmp = self.dc_file.with_extension("txt.tmp");
        std::fs::write(&tmp, text.as_bytes()).and_then(|()| std::fs::rename(&tmp, &self.dc_file)).map_err(|e| e.to_string())?;
        // the next look reads it
        self.state.lock().unwrap_or_else(|e| e.into_inner()).0 = None;
        eprintln!("serverperimeter: hosting operators: {n}");
        Ok(())
    }

    /// The lists as they are on disk; looked at once a minute. `settings` is the stored `feeds` setting, `protected`
    /// the networks no list may cover.
    fn lists(&self, settings: &Value, protected: &dyn Fn() -> NetSet) -> Arc<Lists> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.0.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
            return s.3.clone();
        }
        let files: Vec<PathBuf> = FEEDS.iter().map(|f| self.feed_dir.join(format!("{}.txt", f.0))).chain([self.dc_file.clone()]).collect();
        let stamps: Vec<Option<SystemTime>> = files.iter().map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok()).collect();
        let chosen = settings.to_string();
        if s.0.is_none() || stamps != s.1 || chosen != s.2 {
            let (bogons, protected) = (NetSet::new(BOGONS.iter().copied()), protected());
            let read = |p: &Path| std::fs::read(p).ok().map(|b| String::from_utf8_lossy(&b).into_owned());
            let mut lists = Lists::default();
            for (&(name, by_asn, _), path) in FEEDS.iter().zip(&files) {
                // a feed is on unless it was switched off
                let enabled = settings[name].get("enabled").is_none_or(crate::setup::truthy);
                let mut feed = Feed { enabled, ..Feed::default() };
                if let Some(text) = read(path) {
                    if by_asn {
                        feed.asns = Some(tokens(&text).map(norm_asn).filter(|a| asn_like(a)).collect());
                    } else {
                        // too wide a range, a reserved one, or one covering a protected network is dropped
                        let keep = tokens(&text).filter(|t| Net::parse(t).is_some_and(|n| u32::from(n.len) >= if n.first.is_ipv4() { 8 } else { 16 } && !bogons.overlaps(&n) && !protected.overlaps(&n)));
                        feed.ranges = Some(NetSet::new(keep));
                    }
                }
                lists.feeds.push((name, feed));
            }
            if let Some(text) = read(&self.dc_file) {
                lists.dc = DC_LINE.captures_iter(&text).map(|c| c[1].to_uppercase()).collect();
                lists.dc_written = stamps.last().copied().flatten().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs_f64());
            }
            s.3 = Arc::new(lists);
            s.1 = stamps;
            s.2 = chosen;
        }
        s.0 = Some(Instant::now());
        s.3.clone()
    }

    pub fn view<'a>(&self, app: &'a crate::App) -> View<'a> {
        let settings = app.db.setting("feeds").filter(Value::is_object).unwrap_or_else(|| json!({}));
        View { lists: self.lists(&settings, &|| crate::protected_set(app)), names: &app.asn_names }
    }
}

/// Fetches the list of hosting operators once a day; half an hour after a failure again.
pub fn start(app: &Arc<crate::App>) {
    let app = app.clone();
    tokio::spawn(async move {
        loop {
            let left = app.netkind.dc_age().map_or(0.0, |age| DC_EVERY - age);
            let pause = if left > 0.0 {
                left.max(60.0)
            } else {
                let err = app.netkind.dc_download(&app.extra.http).await.err();
                if let Some(e) = &err {
                    eprintln!("serverperimeter: hosting operators not fetched: {e}");
                }
                let pause = if err.is_some() { DC_RETRY } else { DC_EVERY };
                *app.netkind.dc_err.lock().unwrap_or_else(|e| e.into_inner()) = err;
                pause
            };
            tokio::time::sleep(Duration::from_secs_f64(pause)).await;
        }
    });
}

/// The lists at one moment, for classifying many addresses in a row.
pub struct View<'a> {
    lists: Arc<Lists>,
    names: &'a AsnNames,
}

impl View<'_> {
    /// "liste" (the operator is in the hosting list), "ad" (its name reads like a hosting company) or nothing.
    pub fn dc_source(&self, asn: &str) -> Option<&'static str> {
        let asn = norm_asn(asn);
        if asn.is_empty() || asn == "-" {
            None
        } else if self.lists.dc.contains(&asn) {
            Some("liste")
        } else if DC_NAME.is_match(&self.names.name(&asn)) {
            Some("ad")
        } else {
            None
        }
    }

    /// (how many hosting operators are listed, when the list was last written)
    pub fn dc_list(&self) -> (usize, Option<f64>) {
        (self.lists.dc.len(), self.lists.dc_written)
    }

    pub fn is_dc_asn(&self, asn: &str) -> bool {
        self.dc_source(asn).is_some()
    }

    /// What the lists alone say (`GET /api/feeds/enrich/<ip>`); a list that is off or not loaded says nothing.
    pub fn listed(&self, addr: IpAddr, asn: &str) -> Value {
        let within = |name: &str| self.lists.feed(name).and_then(|f| f.ranges.as_ref()).map(|r| r.contains(addr));
        let mut feeds: Vec<&'static str> = FEEDS.iter().filter(|f| !f.1 && within(f.0) == Some(true)).map(|f| f.0).collect();
        let hosting = self.lists.feed("x4b_hosting_asn").and_then(|f| f.asns.as_ref()).map(|a| a.contains(&norm_asn(asn)));
        if hosting == Some(true) {
            feeds.push("x4b_hosting_asn");
        }
        json!({"tor": within("tor_exit"), "dc": within("x4b_datacenter"), "vpn": within("x4b_vpn"), "hosting_asn": hosting, "feeds": feeds})
    }

    pub fn enrich(&self, ip: &str, asn: &str) -> Enriched {
        let own = self.is_dc_asn(asn);
        let Ok(addr) = ip.trim().parse::<IpAddr>() else { return Enriched { tor: None, dc: own, vpn: None, hosting_asn: own, feeds: Vec::new() } };
        let within = |name: &str| self.lists.feed(name).and_then(|f| f.ranges.as_ref()).map(|r| r.contains(addr));
        let mut feeds: Vec<&'static str> = FEEDS.iter().filter(|f| !f.1 && within(f.0) == Some(true)).map(|f| f.0).collect();
        let listed = self.lists.feed("x4b_hosting_asn").and_then(|f| f.asns.as_ref()).is_some_and(|a| a.contains(&norm_asn(asn)));
        if listed {
            feeds.push("x4b_hosting_asn");
        }
        let hosting = listed || own;
        Enriched { tor: within("tor_exit"), dc: within("x4b_datacenter") == Some(true) || hosting, vpn: within("x4b_vpn"), hosting_asn: hosting, feeds }
    }

    /// What the lists alone say, `null` where one is off or not there yet: `{tor, dc, vpn, hosting_asn, feeds}`.
    pub fn flags(&self, ip: &str, asn: &str) -> Value {
        let addr = ip.trim().parse::<IpAddr>().ok();
        let within = |name: &str| Some(self.lists.feed(name)?.ranges.as_ref()?.contains(addr?));
        let hosting = self.lists.feed("x4b_hosting_asn").and_then(|f| f.asns.as_ref()).map(|a| a.contains(&norm_asn(asn)));
        let mut feeds: Vec<&'static str> = FEEDS.iter().filter(|f| !f.1 && within(f.0) == Some(true)).map(|f| f.0).collect();
        feeds.extend((hosting == Some(true)).then_some("x4b_hosting_asn"));
        json!({"tor": within("tor_exit"), "dc": within("x4b_datacenter"), "vpn": within("x4b_vpn"), "hosting_asn": hosting, "feeds": feeds})
    }

    /// (kind, why): tor > vpn > dc (data centre range) > hosting (hosting operator) > mobil > konut (home or office line).
    pub fn kind(&self, ip: &str, asn: &str) -> (&'static str, &'static str) {
        let e = self.enrich(ip, asn);
        let src = self.dc_source(asn);
        if e.tor == Some(true) {
            ("tor", "Tor çıkış düğümü listesinde")
        } else if e.vpn == Some(true) {
            ("vpn", "ticari VPN çıkış aralığında (X4BNet)")
        } else if e.feeds.contains(&"x4b_datacenter") {
            ("dc", "veri merkezi IP aralığında (X4BNet)")
        } else if e.hosting_asn || src.is_some() {
            ("hosting", if src == Some("liste") || e.feeds.contains(&"x4b_hosting_asn") { "barındırma ASN listesinde" } else { "ASN adı barındırma/bulut şirketi gibi görünüyor" })
        } else if MOBILE_ASN.contains(&norm_asn(asn).as_str()) || MOBILE.is_match(&self.asn_name(asn)) {
            ("mobil", "ASN adı mobil operatör")
        } else {
            ("konut", "listelerde yok: büyük ihtimalle ev/işyeri internet (ISS)")
        }
    }

    fn asn_name(&self, asn: &str) -> String {
        if asn.is_empty() || asn == "-" {
            String::new()
        } else {
            self.names.name(asn)
        }
    }

    /// The badge of the live log: `{k, label, why, asn_name}`.
    pub fn class(&self, ip: &str, asn: &str) -> Value {
        let (k, why) = self.kind(ip, asn);
        let label = match k {
            "tor" => "Tor",
            "vpn" => "VPN",
            "dc" => "Veri merkezi",
            "hosting" => "Hosting",
            "mobil" => "Mobil",
            _ => "Ev/ISS",
        };
        json!({"k": k, "label": label, "why": why, "asn_name": self.asn_name(asn)})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operator_numbers_and_list_lines() {
        assert_eq!((norm_asn("13335"), norm_asn(" as13335 "), norm_asn("-"), norm_asn("")), ("AS13335".into(), "AS13335".into(), "-".into(), String::new()));
        assert!(asn_like("AS1") && !asn_like("AS") && !asn_like("ASX") && !asn_like("13335"));
        let text = "# comment\n1.2.3.0/24 ; note\n\n  5.6.7.8\t# x\n; only a comment\nAS13335 Cloudflare\n";
        assert_eq!(tokens(text).collect::<Vec<_>>(), ["1.2.3.0/24", "5.6.7.8", "AS13335"]);
        assert!(DC_NAME.is_match("Hetzner Online GmbH") && DC_NAME.is_match("ACME Data Centre") && !DC_NAME.is_match("Turk Telekom"));
        assert!(MOBILE.is_match("Vodafone Mobile") && !MOBILE.is_match("Turk Telekom"));
    }
}
