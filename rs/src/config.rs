//! Installation settings: paths, ports, certificate. The environment comes first, then the JSON file, then the default.

use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub const DEFAULT_FILE: &str = on("/etc/serverperimeter/config.json", "/usr/local/etc/serverperimeter/config.json");

/// The default on Linux, and the one on OPNsense (FreeBSD).
const fn on(linux: &'static str, opnsense: &'static str) -> &'static str {
    if cfg!(target_os = "freebsd") { opnsense } else { linux }
}

/// key, environment variable, default
const SPEC: &[(&str, &str, &str)] = &[
    ("stats_socket", "SP_STATS_SOCK", on("/var/lib/haproxy/stats", "/var/run/haproxy.socket")),
    ("log_file", "SP_LOG_FILE", on("/var/log/haproxy.log", "/var/db/serverperimeter/requests.log")),
    ("log_listen", "SP_LOG_LISTEN", on("", "127.0.0.1:5514")),
    ("map_dir", "SP_MAP_DIR", on("/etc/haproxy/hpm", "/usr/local/etc/serverperimeter/maps")),
    ("geoip_map", "SP_GEOIP_MAP", on("/etc/haproxy/geoip.map", "/usr/local/etc/serverperimeter/geoip.map")),
    ("asn_map", "SP_ASN_MAP", on("/etc/haproxy/asn.map", "/usr/local/etc/serverperimeter/asn.map")),
    ("asn_names", "SP_ASN_NAMES", on("/etc/haproxy/asn_names.tsv", "/usr/local/etc/serverperimeter/asn_names.tsv")),
    ("cloudflare_ips", "SP_CF_FILE", on("/etc/haproxy/cf_ips.txt", "/usr/local/etc/serverperimeter/cf_ips.txt")),
    ("haproxy_cfg", "SP_HAPROXY_CFG", on("/etc/haproxy/haproxy.cfg", "/usr/local/etc/haproxy.conf")),
    ("haproxy_cfg_dir", "SP_HAPROXY_CFG_DIR", on("/etc/haproxy/conf.d", "/usr/local/etc/haproxy.d")),
    ("haproxy_certs", "SP_HAPROXY_CERTS", on("/etc/haproxy/certs", "/usr/local/etc/serverperimeter/certs")),
    ("cpanel_domains", "SP_CPANEL_DOMAINS", "/etc/userdatadomains"),
    ("cert", "SP_CERT", "auto"),
    ("listen_host", "SP_HOST", "0.0.0.0"),
    ("listen_port", "SP_PORT", "6969"),
    ("challenge_port", "SP_CHALLENGE_PORT", "6970"),
    ("data_dir", "SP_DATA_DIR", on("", "/var/db/serverperimeter")),
    ("db_path", "SP_DB", ""),
    ("server_ip", "SP_SERVER_IP", "auto"),
    ("protected_asns", "SP_PROTECTED_ASNS", "AS13335"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Env,
    File,
    Default,
}

#[derive(Debug)]
pub struct Config {
    /// program directory: `static/`, `templates/`, and `local.json` of a development copy
    pub base: PathBuf,
    values: HashMap<&'static str, (String, Source)>,
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Array(a) => Some(a.iter().filter_map(text).collect::<Vec<_>>().join(",")),
        _ => None,
    }
}

const PORTS: [&str; 2] = ["listen_port", "challenge_port"];

pub fn env_name(key: &str) -> &'static str {
    SPEC.iter().find(|s| s.0 == key).map_or("", |s| s.1)
}

/// The default of a key, in the type the file holds it in.
pub fn default_of(key: &str, base: &Path) -> Value {
    let d = SPEC.iter().find(|s| s.0 == key).map_or("", |s| s.2);
    match key {
        "listen_port" | "challenge_port" => d.parse::<u16>().map_or(Value::Null, Into::into),
        "protected_asns" => d.split(',').collect(),
        "data_dir" if d.is_empty() => base.to_string_lossy().into(),
        "db_path" => base.join("hpm.db").to_string_lossy().into(),
        _ => d.into(),
    }
}

/// Checks a raw value (from the file, a form or the environment) and gives it its type.
pub fn parse(key: &str, v: &Value) -> Result<Value, String> {
    if !SPEC.iter().any(|s| s.0 == key) {
        return Err(format!("Bilinmeyen yapılandırma anahtarı: {key}"));
    }
    if PORTS.contains(&key) {
        let p = match v {
            Value::Number(n) => n.as_u64().or_else(|| n.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64)),
            Value::String(s) => s.trim().parse().ok(),
            _ => None,
        };
        return p.filter(|p| (1..=65535).contains(p)).map(Into::into).ok_or_else(|| format!("{key}: 1 ile 65535 arasında bir port olmalı."));
    }
    if key == "protected_asns" {
        let bad = || format!("{key}: AS numaralarının listesi olmalı.");
        let items: Vec<String> = match v {
            Value::String(s) => s.split(|c: char| c.is_whitespace() || c == ',' || c == ';').map(str::to_string).collect(),
            Value::Array(a) => a.iter().map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string)).collect(),
            _ => return Err(bad()),
        };
        let out: Vec<String> = items.iter().map(|a| a.trim().to_uppercase()).filter(|a| !a.is_empty()).collect();
        let number = |a: &str| a.strip_prefix("AS").is_some_and(|d| (1..=10).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()));
        return if out.iter().all(|a| number(a)) { Ok(out.into()) } else { Err(bad()) };
    }
    let Some(s) = v.as_str().filter(|s| !s.trim().is_empty() && !s.chars().any(|c| (c as u32) < 0x20)) else {
        return Err(format!("{key}: boş olmayan bir metin olmalı."));
    };
    let s = s.trim();
    if matches!(key, "listen_host" | "server_ip") && !(key == "server_ip" && s == "auto") && s.parse::<std::net::IpAddr>().is_err() {
        return Err(format!("{key}: geçerli bir IP adresi olmalı."));
    }
    if key == "log_listen" {
        return match s.parse::<std::net::SocketAddr>() {
            Ok(a) if a.ip().is_loopback() => Ok(s.into()),
            _ => Err(format!("{key}: 127.0.0.1:port biçiminde olmalı.")),
        };
    }
    // certificate: a file, auto (self-signed) or off (plain HTTP; for tests only)
    let is_path = match key {
        "cert" => !matches!(s.to_lowercase().as_str(), "auto" | "off" | "none"),
        "listen_host" | "server_ip" => false,
        _ => true,
    };
    if is_path && !s.starts_with('/') {
        return Err(format!("{key}: / ile başlayan tam yol olmalı."));
    }
    Ok(s.into())
}

/// The values in the file, checked; nothing when there is no file. Unknown keys are left out.
pub fn read_file(path: &Path) -> Result<serde_json::Map<String, Value>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
        Err(e) => return Err(format!("Yapılandırma dosyası okunamadı ({}): {e}", path.display())),
    };
    let raw: Value = serde_json::from_str(&text).map_err(|e| format!("Yapılandırma dosyası geçerli JSON değil ({}): {e}", path.display()))?;
    let Value::Object(raw) = raw else { return Err(format!("Yapılandırma dosyası geçerli JSON değil ({}): {{…}}", path.display())) };
    let mut out = serde_json::Map::new();
    for (k, v) in raw {
        if SPEC.iter().any(|s| s.0 == k) && !v.is_null() {
            let checked = parse(&k, &v)?;
            out.insert(k, checked);
        }
    }
    Ok(out)
}

/// What a start would run with now: environment, then these file values, then the defaults.
pub fn resolve(file: &serde_json::Map<String, Value>, base: &Path) -> Result<HashMap<&'static str, Value>, String> {
    let mut out = HashMap::new();
    for &(key, env, _) in SPEC {
        let v = match std::env::var(env).ok().filter(|v| !v.is_empty()) {
            Some(v) => parse(key, &Value::String(v))?,
            None => match file.get(key) {
                Some(v) => v.clone(),
                None if key == "db_path" => Value::Null,
                None => default_of(key, base),
            },
        };
        out.insert(key, v);
    }
    if out["db_path"].is_null() {
        let db = Path::new(out["data_dir"].as_str().unwrap_or("")).join("hpm.db");
        out.insert("db_path", db.to_string_lossy().into());
    }
    Ok(out)
}

/// Writes the file whole: a temporary file beside it (0600), then a rename.
pub fn write_file(path: &Path, values: &serde_json::Map<String, Value>) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    std::fs::DirBuilder::new().recursive(true).mode(0o755).create(dir)?;
    let tmp = dir.join(format!(".config-{}", std::process::id()));
    let write = || -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(serde_json::to_string_pretty(values)?.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    };
    write().inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// The address this server uses towards the outside. Nothing is sent: connecting a datagram socket only asks the
/// routing table. `server_ip: auto` (what the installer writes) means this.
fn detect_ip() -> String {
    for (bind, target) in [("0.0.0.0:0", "192.0.2.1:9"), ("[::]:0", "[2001:db8::1]:9")] {
        let found = std::net::UdpSocket::bind(bind).and_then(|s| s.connect(target).and_then(|()| s.local_addr()));
        if let Ok(a) = found {
            return a.ip().to_string();
        }
    }
    "127.0.0.1".into()
}

#[cfg(test)]
mod tests {
    #[test]
    fn auto_becomes_an_address() {
        // what lands in HAProxy's maps must be an address: a map with the word "auto" stops HAProxy 3 from starting
        std::env::set_var("SP_SERVER_IP", "auto");
        let cfg = super::Config::load(std::env::temp_dir().join("gw-no-such-dir")).unwrap();
        std::env::remove_var("SP_SERVER_IP");
        assert!(cfg.get("server_ip").parse::<std::net::IpAddr>().is_ok(), "{}", cfg.get("server_ip"));
    }
}

impl Config {
    pub fn file_path(base: &Path) -> PathBuf {
        if let Some(p) = std::env::var_os("SERVERPERIMETER_CONFIG").filter(|p| !p.is_empty()) {
            return p.into();
        }
        let local = base.join("local.json");
        if !Path::new(DEFAULT_FILE).exists() && local.exists() {
            return local;
        }
        DEFAULT_FILE.into()
    }

    pub fn load(base: PathBuf) -> Result<Config, String> {
        let path = Self::file_path(&base);
        let file: HashMap<String, Value> = match std::fs::read_to_string(&path) {
            Ok(s) => serde_json::from_str(&s).map_err(|e| format!("{}: not valid JSON: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let mut values = HashMap::new();
        for &(key, env, default) in SPEC {
            let v = match std::env::var(env).ok().filter(|v| !v.is_empty()) {
                Some(v) => (v, Source::Env),
                None => match file.get(key).and_then(text) {
                    Some(v) => (v, Source::File),
                    None => (default.to_string(), Source::Default),
                },
            };
            values.insert(key, v);
        }
        if values["server_ip"].0 == "auto" {
            let src = values["server_ip"].1;
            values.insert("server_ip", (detect_ip(), src));
        }
        if values["data_dir"].0.is_empty() {
            values.insert("data_dir", (base.to_string_lossy().into_owned(), Source::Default));
        }
        if values["db_path"].0.is_empty() {
            let (dir, src) = values["data_dir"].clone();
            values.insert("db_path", (Path::new(&dir).join("hpm.db").to_string_lossy().into_owned(), src));
        }
        for key in ["listen_port", "challenge_port"] {
            let v = &values[key].0;
            if v.parse::<u16>().map_or(true, |p| p == 0) {
                return Err(format!("{key}: not a port: {v}"));
            }
        }
        Ok(Config { base, values })
    }

    pub fn get(&self, key: &str) -> &str {
        &self.values[key].0
    }

    /// `serverperimeter config show | get KEY | set KEY=VALUE…` (an empty value: back to the default).
    pub fn command(&self, args: &[String]) -> i32 {
        let path = Self::file_path(&self.base);
        let done = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
            ["show"] => {
                println!("# {}{}", path.display(), if path.exists() { "" } else { " (not present)" });
                for (key, ..) in SPEC {
                    println!("{key:<16} {:<8} {}", format!("{:?}", self.source(key)).to_lowercase(), self.get(key));
                }
                Ok(())
            }
            ["get", key] if self.values.contains_key(key) => {
                println!("{}", self.get(key));
                Ok(())
            }
            ["set", ref pairs @ ..] if !pairs.is_empty() && pairs.iter().all(|p| p.contains('=')) => read_file(&path).and_then(|mut file| {
                for (key, value) in pairs.iter().filter_map(|p| p.split_once('=')) {
                    if value.is_empty() {
                        file.remove(key);
                    } else {
                        file.insert(key.into(), parse(key, &value.into())?);
                    }
                }
                write_file(&path, &file).map_err(|e| format!("{}: {e}", path.display()))?;
                println!("{}", path.display());
                Ok(())
            }),
            _ => {
                eprintln!("serverperimeter config show\nserverperimeter config get KEY\nserverperimeter config set KEY=VALUE [KEY=VALUE …]");
                return 2;
            }
        };
        done.map_or_else(
            |e| {
                eprintln!("{e}");
                1
            },
            |()| 0,
        )
    }

    pub fn source(&self, key: &str) -> Source {
        self.values[key].1
    }

    /// A list setting (blanks, commas or semicolons between entries), upper case, sorted.
    pub fn list(&self, key: &str) -> Vec<String> {
        let mut v: Vec<String> = self.get(key).split([' ', '\t', ',', ';']).map(|s| s.trim().to_uppercase()).filter(|s| !s.is_empty()).collect();
        v.sort();
        v.dedup();
        v
    }

    pub fn port(&self, key: &str) -> u16 {
        self.get(key).parse().expect("checked in load")
    }

    /// The PEM file (key and certificate together) the panel serves; `auto` is the self-signed one in the data directory.
    pub fn cert_path(&self) -> PathBuf {
        let v = self.get("cert");
        if v.eq_ignore_ascii_case("auto") {
            Path::new(self.get("data_dir")).join("tls").join("panel.pem")
        } else {
            v.into()
        }
    }
}
