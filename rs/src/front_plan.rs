//! What has to change on a server to put HAProxy in front of the web server that holds ports 80 and 443, whether that
//! can be done by script, and the plan as text. Nothing here changes a file or runs a command: `front` carries out
//! exactly the list made here, so the printed plan shows what will really happen.

use crate::config::Config;
use crate::snippet::{self, Stack};
use crate::webstack::{self as ws, rx, Edit, Parsed};
use regex::{Captures, Regex};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

pub const TIMER: &str = "serverperimeter-certsync";
pub const GUARD: &str = "serverperimeter-backend-guard";
pub const CERTBOT: &str = "/etc/letsencrypt/cli.ini";
/// put in front of a line that is switched off
const MARK: &str = "# serverperimeter: ";
/// first line of example.cfg.tpl
const HEADER: &str = "# Complete configuration for a server where HAProxy stands in front";
const LSWS_XML: &str = "/usr/local/lsws/conf/httpd_config.xml";
const CPANEL_INC: &str = "/etc/apache2/conf.d/includes/pre_main_global.conf";
const NO_HAPROXY: &str = "HAProxy is not installed (add --install-haproxy)";

pub type Cmd = Vec<String>;

pub fn cmd(words: &[&str]) -> Cmd {
    words.iter().map(|w| w.to_string()).collect()
}

/// A word as a shell reads it back.
pub fn quote(s: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&b);
    if !s.is_empty() && s.bytes().all(plain) { s.to_string() } else { format!("'{}'", s.replace('\'', "'\"'\"'")) }
}

pub fn shown(c: &[String]) -> String {
    c.iter().map(|w| quote(w)).collect::<Vec<_>>().join(" ")
}

/// Where the web server listens after the move.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Ports {
    pub http: u16,
    pub https: u16,
}

impl Ports {
    /// The new port in place of 80 or 443; `None` for every other port, which stays as it is.
    fn of(self, port: Option<i64>) -> Option<u16> {
        match port {
            Some(80) => Some(self.http),
            Some(443) => Some(self.https),
            _ => None,
        }
    }

    /// (old, new)
    pub fn moves(self) -> [(u16, u16); 2] {
        [(80, self.http), (443, self.https)]
    }
}

// ---------------- may we do it ----------------

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Situation {
    /// HAProxy has the ports
    Fronted,
    /// the detected web server has them
    Web,
    Empty,
    /// something else has them
    Other,
}

impl Situation {
    pub fn word(self) -> &'static str {
        match self {
            Situation::Fronted => "fronted",
            Situation::Web => "web",
            Situation::Empty => "empty",
            Situation::Other => "other",
        }
    }
}

pub fn situation(d: &Value) -> Situation {
    let own: Vec<Option<&str>> = ["80", "443"].iter().map(|p| &d["ports"][*p]).filter(|o| !o.is_null()).map(|o| o["process"].as_str()).collect();
    if own.is_empty() {
        Situation::Empty
    } else if own.iter().all(|n| *n == Some("haproxy")) {
        Situation::Fronted
    } else if d["web"]["kind"].as_str().is_some_and(|kind| own.iter().all(|n| n.is_some_and(|n| ws::runs(kind, n)))) {
        Situation::Web
    } else {
        Situation::Other
    }
}

/// A server this tool can switch.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    Apache,
    Nginx,
    OpenLiteSpeed,
    CpanelApache,
    CpanelLiteSpeed,
}

impl Kind {
    /// cPanel writes the sites itself and has its ports in a setting of its own.
    pub fn cpanel(self) -> bool {
        matches!(self, Kind::CpanelApache | Kind::CpanelLiteSpeed)
    }
}

fn kind_of(d: &Value) -> Option<Kind> {
    let (web, layout) = (d["web"]["kind"].as_str()?, d["web"]["layout"].as_str()?);
    if d["panel"]["id"] == "cpanel" {
        return match (web, layout) {
            ("apache", "cpanel") => Some(Kind::CpanelApache),
            ("litespeed", "cpanel") => Some(Kind::CpanelLiteSpeed),
            _ => None,
        };
    }
    if !d["panel"].is_null() || layout == "cpanel" {
        return None;
    }
    match web {
        "apache" => Some(Kind::Apache),
        "nginx" => Some(Kind::Nginx),
        "openlitespeed" => Some(Kind::OpenLiteSpeed),
        _ => None,
    }
}

/// haproxy.cfg has frontends or backends that are neither ours nor the sample the distribution ships.
fn custom_cfg(text: Option<&str>, proxies: &[&str]) -> bool {
    let Some(text) = text.filter(|t| !t.starts_with(HEADER)) else { return false };
    // the panel adds the table st_uaq by itself
    let own: Vec<&&str> = proxies.iter().filter(|p| **p != "st_uaq").collect();
    let el_sample = own.iter().all(|p| ["main", "static", "app"].contains(p)) && text.contains(":5000") && text.contains("127.0.0.1:5001");
    !own.is_empty() && !el_sample
}

fn numbers(version: &str) -> Vec<u64> {
    version.split(|c: char| !c.is_ascii_digit()).filter_map(|x| x.parse().ok()).collect()
}

/// Reasons not to change this server by script.
pub fn blockers(cfg: &Config, d: &Value, parsed: &Parsed, root: &str) -> Vec<String> {
    if situation(d) != Situation::Web {
        return vec!["ports 80 and 443 are not held by a web server this tool knows".into()];
    }
    let (h, web, kind) = (&d["haproxy"], &d["web"], kind_of(d));
    let mut out = Vec::new();
    if kind.is_none() {
        out.push(match d["panel"]["name"].as_str() {
            Some(panel) => format!("{panel} manages the web server configuration and would overwrite the changes"),
            None => format!("{} is configured in its WebAdmin console; there is no script for it", text(&web["name"])),
        });
    }
    if d["init"] != "systemd" {
        out.push("systemd is not running".into());
    }
    let version = text(&h["version"]);
    if h["installed"] != true {
        out.push(NO_HAPROXY.into());
    } else if h["lua"] == false {
        out.push("this HAProxy was built without Lua".into());
    } else if !version.is_empty() && numbers(version) < vec![1, 8] {
        out.push(format!("HAProxy {version} is older than 1.8"));
    }
    let proxies: Vec<&str> = h["proxies"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let file = cfg.get("haproxy_cfg");
    if !h.is_null() && custom_cfg(ws::read(root, file).as_deref(), &proxies) {
        out.push(format!("{file} already has frontends or backends of your own ({}); add the frontends by hand", proxies[..proxies.len().min(5)].join(", ")));
    }
    out.extend(parsed.problems.iter().cloned());
    if kind.is_some_and(|k| !k.cpanel()) {
        for port in [80, 443] {
            for (v6, what) in [(false, "IPv4"), (true, "IPv6")] {
                let listens = parsed.vhosts.iter().flat_map(|v| &v.listen);
                let addrs: BTreeSet<&str> = listens.filter(|x| x.port == Some(port) && x.addr.starts_with('[') == v6).map(|x| x.addr.as_str()).collect();
                if addrs.len() > 1 {
                    let addrs = addrs.into_iter().collect::<Vec<_>>().join(", ");
                    out.push(format!("the sites use different {what} addresses on port {port} ({addrs}); after the move they would share one"));
                }
            }
        }
    }
    if parsed.vhosts.is_empty() {
        out.push(format!("no virtual host was found in {}", text(&web["config"])));
    }
    out
}

// ---------------- what changes ----------------

type Files = BTreeMap<String, String>;

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn loopback(addr: &str, port: u16) -> String {
    format!("{}:{port}", if addr.starts_with('[') { "[::1]" } else { "127.0.0.1" })
}

fn swap(re: &Regex, line: &str, with: impl Fn(&Captures) -> String) -> String {
    re.replace(line, |m: &Captures| with(m)).into_owned()
}

fn switch_off(line: &mut String) {
    let blank = line.len() - line.trim_start().len();
    line.insert_str(blank, MARK);
}

/// Files being edited line by line.
struct Lines<'a> {
    root: &'a str,
    files: HashMap<String, Vec<String>>,
}

impl Lines<'_> {
    fn new(root: &str) -> Lines<'_> {
        Lines { root, files: HashMap::new() }
    }

    fn file(&mut self, path: &str) -> Result<&mut Vec<String>, String> {
        if !self.files.contains_key(path) {
            let t = ws::read(self.root, path).ok_or_else(|| format!("{path} could not be read"))?;
            self.files.insert(path.to_string(), t.split('\n').map(str::to_string).collect());
        }
        self.files.get_mut(path).ok_or_else(|| format!("{path} could not be read"))
    }

    /// The lines of this place. An error when the file got shorter since it was looked at.
    fn at(&mut self, e: &Edit) -> Result<&mut [String], String> {
        self.file(&e.file)?.get_mut(e.start..e.end).filter(|l| !l.is_empty()).ok_or_else(|| format!("{} has just been changed", e.file))
    }

    fn done(self) -> Files {
        self.files.into_iter().map(|(p, t)| (p, t.join("\n"))).collect()
    }
}

/// `Listen` and `<VirtualHost>` lines; X-Forwarded-For is trusted from this server only.
fn apache(d: &Value, parsed: &Parsed, root: &str, new: Ports) -> Result<Files, String> {
    static LISTEN: LazyLock<Regex> = LazyLock::new(|| rx(r"(?i)^(\s*Listen\s+)\S+"));
    static VHOST: LazyLock<Regex> = LazyLock::new(|| rx(r"(?i)^(\s*<\s*VirtualHost\s+)[^>]*>"));
    // Apache 2.4.37 (EL 8) logs the address of the connection for %h, whatever mod_remoteip says; 2.4.52 logs the visitor
    let version = d["web"]["version"].as_str().filter(|v| !v.is_empty()).unwrap_or("9");
    let old = numbers(version) < vec![2, 4, 52];
    let mut t = Lines::new(root);
    let mut seen = HashSet::new();
    for e in &parsed.edits {
        let lines = t.at(e)?;
        match e.kind {
            "log" if old && e.active => lines.iter_mut().for_each(|l| *l = l.replace("%h", "%a")),
            "realip" if e.active => switch_off(&mut lines[0]),
            "listen" => {
                let Some(port) = new.of(ws::split_addr(&e.args[0], None).1) else { continue };
                // `Listen 80` and `Listen [::]:80`: one is enough now
                if e.active && !seen.insert(port) {
                    switch_off(&mut lines[0]);
                } else {
                    lines[0] = swap(&LISTEN, &lines[0], |m| format!("{}127.0.0.1:{port}", &m[1]));
                }
            }
            "vhost" => {
                let mut addrs: Vec<String> = Vec::new();
                for a in &e.args {
                    let a = new.of(ws::split_addr(a, None).1).map_or_else(|| a.clone(), |p| format!("*:{p}"));
                    if !addrs.contains(&a) {
                        addrs.push(a);
                    }
                }
                lines[0] = swap(&VHOST, &lines[0], |m| format!("{}{}>", &m[1], addrs.join(" ")));
            }
            _ => {}
        }
    }
    let (dir, name, module) = if d["web"]["layout"] == "debian" {
        ("/etc/apache2/conf-enabled", "serverperimeter.conf", "/usr/lib/apache2/modules/mod_remoteip.so")
    } else {
        ("/etc/httpd/conf.d", "00-serverperimeter.conf", "modules/mod_remoteip.so")
    };
    if !parsed.files.contains(dir) {
        return Err(format!("the web server configuration does not read {dir}"));
    }
    let mut out = t.done();
    out.insert(
        format!("{dir}/{name}"),
        format!(
            "# Written by ServerPerimeter. HAProxy on this server puts the visitor's address into X-Forwarded-For; nobody else may.\n\
             <IfModule !remoteip_module>\n    LoadModule remoteip_module {module}\n</IfModule>\n\
             RemoteIPHeader X-Forwarded-For\nRemoteIPInternalProxy 127.0.0.1 ::1\n"
        ),
    );
    Ok(out)
}

/// `listen` lines, `$server_port` and redirects without the internal port, realip module.
fn nginx(parsed: &Parsed, root: &str, new: Ports) -> Result<Files, String> {
    static PORT: LazyLock<Regex> = LazyLock::new(|| rx(r"\$(?:server_port\b|\{server_port\})"));
    // file → (start, end, new text; none: rename the variable in the old text)
    let mut todo: BTreeMap<&str, Vec<(usize, usize, Option<String>)>> = BTreeMap::new();
    let mut seen = HashSet::new();
    for e in &parsed.edits {
        let with = match e.kind {
            "listen" => {
                if e.args[0].starts_with("unix:") {
                    continue;
                }
                let (addr, port) = ws::split_addr(&e.args[0], Some(80));
                let Some(port) = new.of(port) else { continue };
                let to = loopback(&addr, port);
                let line = format!("listen {};", [std::slice::from_ref(&to), &e.args[1..]].concat().join(" "));
                // two public addresses became one: the same line twice in a server is an error
                let first = seen.insert((&e.server, to, e.args.iter().any(|a| a == "quic")));
                Some(if first { line } else { String::new() })
            }
            "nolisten" => Some(format!("\n        listen {};", loopback("*", new.http))),
            "realip" | "port_in_redirect" => Some(String::new()),
            "server_port" => None,
            _ => continue,
        };
        todo.entry(&e.file).or_default().push((e.start, e.end, with));
    }
    let mut out = Files::new();
    for (path, mut rows) in todo {
        let mut t = ws::read(root, path).ok_or_else(|| format!("{path} could not be read"))?;
        // from the end of the file, so that the places before stay where they are
        rows.sort_by_key(|r| std::cmp::Reverse((r.0, r.1)));
        for (a, b, with) in rows {
            let old = t.get(a..b).ok_or_else(|| format!("{path} has just been changed"))?;
            let with = with.unwrap_or_else(|| PORT.replace_all(old, regex::NoExpand("$serverperimeter_port")).into_owned());
            t.replace_range(a..b, &with);
        }
        out.insert(path.to_string(), t);
    }
    let dirs: Vec<&str> = parsed.edits.iter().filter(|e| e.kind == "include").filter_map(|e| e.args[0].strip_suffix("*.conf")).filter(|p| p.ends_with('/')).collect();
    let Some(dir) = dirs.iter().find(|p| p.ends_with("/conf.d/")).or(dirs.first()) else {
        return Err("nginx.conf has no `include <directory>/*.conf;` in its http block".into());
    };
    out.insert(
        format!("{dir}serverperimeter.conf"),
        format!(
            "# Written by ServerPerimeter. HAProxy on this server puts the visitor's address into X-Forwarded-For; nobody else may.\n\
             set_real_ip_from 127.0.0.1;\nset_real_ip_from ::1;\nreal_ip_header X-Forwarded-For;\n\n\
             # Visitors use ports 80 and 443; redirects and applications must not see the internal ports.\n\
             port_in_redirect off;\nmap $server_port $serverperimeter_port {{\n    default $server_port;\n    {} 80;\n    {} 443;\n}}\n",
            new.http, new.https
        ),
    );
    Ok(out)
}

/// Listener addresses and `Use Client IP in Header: Trusted IP Only`.
fn openlitespeed(d: &Value, parsed: &Parsed, root: &str, new: Ports) -> Result<Files, String> {
    static ADDRESS: LazyLock<Regex> = LazyLock::new(|| rx(r"(?i)^(\s*address\s+)\S+"));
    static VALUE: LazyLock<Regex> = LazyLock::new(|| rx(r"^(\s*\S+\s+)\S+"));
    let main = ws::real(root, text(&d["web"]["config"]));
    let mut t = Lines::new(root);
    let mut seen = HashSet::new();
    let (mut proxy, mut access) = (false, false);
    for e in &parsed.edits {
        let line = &mut t.at(e)?[0];
        match e.kind {
            "listen" => {
                let (addr, port) = ws::split_addr(&e.args[0], None);
                let Some(moved) = new.of(port) else { continue };
                let to = loopback(&addr, moved);
                if !seen.insert(to.clone()) {
                    return Err(format!("two listeners use port {}", port.unwrap_or_default()));
                }
                *line = swap(&ADDRESS, line, |m| format!("{}{to}", &m[1]));
            }
            "realip" => {
                *line = swap(&VALUE, line, |m| format!("{}2", &m[1]));
                proxy = true;
            }
            "access" => {
                access = true;
                match e.args.first() {
                    None => line.push_str("\n    allow                   ALL, 127.0.0.1T"),
                    Some(have) if !have.contains("127.0.0.1T") => *line = format!("{}, 127.0.0.1T", line.trim_end()),
                    Some(_) => {}
                }
            }
            _ => {}
        }
    }
    let lines = t.file(&main)?;
    if !proxy {
        lines.insert(0, "useIpInProxyHeader        2".into());
    }
    if !access {
        lines.extend(["accessControl  {", "    allow                   ALL, 127.0.0.1T", "}", ""].map(String::from));
    }
    Ok(t.done())
}

/// Only the visitor's address; the ports are a cPanel setting (see `cpanel_commands`).
fn cpanel(kind: Kind, parsed: &Parsed, root: &str, addr: &str) -> Result<Files, String> {
    static HEADER_USE: LazyLock<Regex> = LazyLock::new(|| rx(r"(<useIpInProxyHeader>)[^<]*"));
    static ALLOW: LazyLock<Regex> = LazyLock::new(|| rx(r"(?s)<security>.*?<accessControl>\s*<allow>([^<]*)</allow>"));
    let public: BTreeSet<&str> = if addr == "0.0.0.0" {
        parsed.vhosts.iter().flat_map(|v| &v.listen).map(|x| x.addr.as_str()).filter(|a| a.starts_with(|c: char| c.is_ascii_digit())).collect()
    } else {
        [addr].into()
    };
    let ips: Vec<&str> = std::iter::once("127.0.0.1").chain(public.into_iter().filter(|a| *a != "127.0.0.1")).collect();
    if kind == Kind::CpanelLiteSpeed {
        let t = ws::read(root, LSWS_XML).ok_or_else(|| format!("{LSWS_XML} could not be read"))?;
        let t = if HEADER_USE.is_match(&t) {
            swap(&HEADER_USE, &t, |m| format!("{}2", &m[1]))
        } else {
            t.replace("</httpServerConfig>", "  <useIpInProxyHeader>2</useIpInProxyHeader>\n</httpServerConfig>")
        };
        let Some(m) = ALLOW.captures(&t).and_then(|m| m.get(1)) else { return Err(format!("{LSWS_XML} has no server level access control list")) };
        let mut have: Vec<String> = m.as_str().split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
        for ip in ips.iter().map(|ip| format!("{ip}T")) {
            if !have.contains(&ip) {
                have.push(ip);
            }
        }
        return Ok([(LSWS_XML.to_string(), format!("{}{}{}", &t[..m.start()], have.join(", "), &t[m.end()..]))].into());
    }
    let mut t = ws::read(root, CPANEL_INC).unwrap_or_default().trim_end_matches('\n').to_string();
    if !t.is_empty() {
        t.push('\n');
    }
    t.push_str(&format!(
        "# BEGIN SERVERPERIMETER: the visitor's address comes from HAProxy on this server\n<IfModule remoteip_module>\n    \
         RemoteIPHeader X-Forwarded-For\n    RemoteIPInternalProxy {}\n</IfModule>\n# END SERVERPERIMETER\n",
        ips.join(" ")
    ));
    Ok([(CPANEL_INC.to_string(), t)].into())
}

/// The value of a line `key=value` in cPanel's settings.
pub fn cpanel_setting(root: &str, key: &str) -> Option<String> {
    let conf = ws::read(root, "/var/cpanel/cpanel.config")?;
    conf.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')?.split_whitespace().next().map(str::to_string))
}

/// One of cPanel's port settings, and how to change it there and back.
pub struct Setting {
    pub key: &'static str,
    pub value: String,
    pub set: Cmd,
    pub undo: Cmd,
}

fn cpanel_commands(root: &str, new: Ports) -> Vec<Setting> {
    let make = |key: &str, value: &str| cmd(&["/usr/local/cpanel/bin/whmapi1", "set_tweaksetting", &format!("key={key}"), &format!("value={value}")]);
    [("apache_port", 80, new.http), ("apache_ssl_port", 443, new.https)]
        .into_iter()
        .map(|(key, from, to)| {
            let (value, before) = (format!("0.0.0.0:{to}"), cpanel_setting(root, key).unwrap_or_else(|| format!("0.0.0.0:{from}")));
            Setting { key, set: make(key, &value), undo: make(key, &before), value }
        })
        .collect()
}

pub fn rebuild() -> Cmd {
    cmd(&["/usr/local/cpanel/scripts/rebuildhttpdconf"])
}

/// Everything the printed plan names and `front::apply` does.
pub struct Plan<'a> {
    pub d: &'a Value,
    pub parsed: &'a Parsed,
    pub root: &'a str,
    pub kind: Kind,
    pub new: Ports,
    pub values: Stack,
    /// the new haproxy.cfg
    pub cfg: String,
    /// path → new content; only files that really change
    pub files: Files,
    pub commands: Vec<Setting>,
    pub restart: Cmd,
    /// the web server's own check of its configuration, when it has one
    pub test: Option<Cmd>,
}

impl<'a> Plan<'a> {
    pub fn new(cfg: &Config, d: &'a Value, parsed: &'a Parsed, root: &'a str) -> Result<Plan<'a>, String> {
        let kind = kind_of(d).ok_or("there is no script for this web server")?;
        let (http, https) = snippet::free_ports(d)?;
        let new = Ports { http, https };
        let values = snippet::stack(d);
        let addr = values.http.as_deref().and_then(|a| a.rsplit_once(':')).map_or("127.0.0.1", |a| a.0);
        let mut files = match kind {
            Kind::Apache => apache(d, parsed, root, new)?,
            Kind::Nginx => nginx(parsed, root, new)?,
            Kind::OpenLiteSpeed => openlitespeed(d, parsed, root, new)?,
            Kind::CpanelApache | Kind::CpanelLiteSpeed => cpanel(kind, parsed, root, addr)?,
        };
        files.retain(|p, t| ws::read(root, p).as_ref() != Some(t));
        certbot(d, root, new, &mut files);
        // the Debian package brings only the init script lsws, others lshttpd.service
        let has_unit = ["/etc", "/usr/lib", "/lib"].iter().any(|p| ws::exists(root, &format!("{p}/systemd/system/lshttpd.service")));
        let lsws = if has_unit { "lshttpd" } else { "lsws" };
        let debian = d["web"]["layout"] == "debian";
        let unit = |name: &str| cmd(&["systemctl", "restart", name]);
        let (restart, test) = match kind {
            Kind::Apache if debian => (unit("apache2"), Some(cmd(&["apache2ctl", "-t"]))),
            Kind::Apache => (unit("httpd"), Some(cmd(&["apachectl", "-t"]))),
            Kind::Nginx => (unit("nginx"), Some(cmd(&["nginx", "-t"]))),
            Kind::OpenLiteSpeed => (unit(lsws), Some(cmd(&[&format!("{}/bin/openlitespeed", ws::LSWS), "-t"]))),
            Kind::CpanelApache => (cmd(&["/usr/local/cpanel/scripts/restartsrv_httpd"]), Some(cmd(&["apachectl", "-t"]))),
            Kind::CpanelLiteSpeed => (unit(lsws), None),
        };
        let commands = if kind.cpanel() { cpanel_commands(root, new) } else { Vec::new() };
        Ok(Plan { cfg: snippet::example(cfg, &values)?, d, parsed, root, kind, new, values, files, commands, restart, test })
    }

    /// (command, command that takes it back)
    pub fn selinux(&self) -> Vec<(Cmd, Cmd)> {
        if self.d["security"]["selinux"] == "disabled" {
            return Vec::new();
        }
        let mut out = vec![(cmd(&["setsebool", "-P", "haproxy_connect_any", "1"]), cmd(&["setsebool", "-P", "haproxy_connect_any", "0"]))];
        for (_, p) in self.new.moves() {
            let p = p.to_string();
            out.push((cmd(&["semanage", "port", "-a", "-t", "http_port_t", "-p", "tcp", &p]), cmd(&["semanage", "port", "-d", "-p", "tcp", &p])));
        }
        out
    }
}

/// certbot's web server plugins look for virtual hosts on ports 80 and 443 unless they are told otherwise.
fn certbot(d: &Value, root: &str, new: Ports, files: &mut Files) {
    static PORTS: LazyLock<Regex> = LazyLock::new(|| rx(r"^\s*(http-01-port|https-port)\s*="));
    if !d["certs"]["authenticators"].as_array().is_some_and(|a| a.iter().any(|x| x == "apache" || x == "nginx")) {
        return;
    }
    let old = ws::read(root, CERTBOT).unwrap_or_default();
    let mut t = String::new();
    for l in old.trim_end_matches('\n').lines().filter(|l| !PORTS.is_match(l)) {
        t.push_str(l);
        t.push('\n');
    }
    t.push_str(&format!("http-01-port = {}\nhttps-port = {}\n", new.http, new.https));
    files.insert(CERTBOT.into(), t);
}

// ---------------- changed lines ----------------

/// The lines that differ, as `-old` and `+new`: around the longest common run of lines, then the same on both sides.
fn changed(a: &[&str], b: &[&str]) -> Vec<String> {
    let mut places: HashMap<&str, Vec<usize>> = HashMap::new();
    for (j, l) in b.iter().enumerate() {
        places.entry(l).or_default().push(j);
    }
    // a line that is everywhere (empty, `}`) says nothing about what belongs together, and makes long files slow
    if b.len() >= 200 {
        places.retain(|_, at| at.len() <= b.len() / 100 + 1);
    }
    let mut same: Vec<(usize, usize, usize)> = Vec::new();
    let mut todo = vec![(0, a.len(), 0, b.len())];
    while let Some((alo, ahi, blo, bhi)) = todo.pop() {
        let (mut i, mut j, mut n) = (alo, blo, 0);
        // length of the common run that ends at a line of b, for the line of a before
        let mut runs: HashMap<usize, usize> = HashMap::new();
        for (x, line) in a.iter().enumerate().take(ahi).skip(alo) {
            let mut next = HashMap::new();
            for &y in places.get(line).into_iter().flatten().filter(|y| (blo..bhi).contains(*y)) {
                let k = if y > 0 { runs.get(&(y - 1)).copied().unwrap_or(0) } else { 0 } + 1;
                next.insert(y, k);
                if k > n {
                    (i, j, n) = (x + 1 - k, y + 1 - k, k);
                }
            }
            runs = next;
        }
        while i > alo && j > blo && a[i - 1] == b[j - 1] {
            (i, j, n) = (i - 1, j - 1, n + 1);
        }
        while i + n < ahi && j + n < bhi && a[i + n] == b[j + n] {
            n += 1;
        }
        if n > 0 {
            same.push((i, j, n));
            todo.push((alo, i, blo, j));
            todo.push((i + n, ahi, j + n, bhi));
        }
    }
    same.sort_unstable();
    same.push((a.len(), b.len(), 0));
    let (mut i, mut j, mut out) = (0, 0, Vec::new());
    for (x, y, n) in same {
        out.extend(a[i..x].iter().map(|l| format!("-{l}")));
        out.extend(b[j..y].iter().map(|l| format!("+{l}")));
        (i, j) = (x + n, y + n);
    }
    out.retain(|l| !l[1..].trim().is_empty());
    out
}

fn diff(plan: &Plan, path: &str, new: &str) -> Vec<String> {
    const LIMIT: usize = 12;
    let old = ws::read(plan.root, path).unwrap_or_default();
    let rows = changed(&old.split('\n').collect::<Vec<_>>(), &new.split('\n').collect::<Vec<_>>());
    let more = (rows.len() > LIMIT).then(|| format!("    ... {} more lines", rows.len() - LIMIT));
    rows.iter().take(LIMIT).map(|l| format!("    {l}")).chain(more).collect()
}

// ---------------- the plan as text ----------------

fn steps(cfg: &Config, plan: &Plan, data: &str) -> Vec<(String, Vec<String>)> {
    let (d, new, tls) = (plan.d, plan.new, plan.values.tls);
    let (file, http, https) = (cfg.get("haproxy_cfg"), plan.values.http.as_deref().unwrap_or(""), plan.values.https.as_deref().unwrap_or(""));
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    if d["haproxy"]["installed"] != true {
        out.push(("Install HAProxy".into(), vec![format!("{} install haproxy", d["os"]["package_manager"].as_str().unwrap_or("dnf"))]));
    }
    out.push((
        "Take a reading and a backup".into(),
        vec![
            format!("Request every site ({} host names) once and remember status and certificate.", ws::site_hosts(&plan.parsed.vhosts).len()),
            format!("Copy every file below to {data}/backups/front-<time>/ and write rollback.sh there."),
        ],
    ));
    if tls {
        let source = if d["certs"]["cpanel"].is_null() {
            format!("the certificates in the virtual hosts ({})", d["certs"]["pairs"].as_array().map_or(0, Vec::len))
        } else {
            format!("cPanel ({})", ws::CPANEL_TLS)
        };
        let mut lines = vec![
            format!("Source: {source}. Copied to {}, checked again every 15 minutes by {TIMER}.timer.", cfg.get("haproxy_certs")),
            "The web server keeps its own certificate settings; renewals keep working as before.".into(),
        ];
        if plan.files.contains_key(CERTBOT) {
            lines.push(format!("certbot is told the new ports in {CERTBOT}."));
        }
        if d["certs"]["authenticators"].as_array().is_some_and(|a| a.iter().any(|x| x == "standalone")) {
            lines.push(
                "Attention: certbot renews with `standalone`, which needs port 80 for itself. HAProxy must be stopped during a renewal, \
                 so change its pre and post hooks from the web server to haproxy, or switch to `webroot`."
                    .into(),
            );
        }
        out.push(("Give HAProxy the TLS certificates".into(), lines));
    } else {
        out.push(("TLS".into(), vec!["This server does not serve HTTPS now, and HAProxy will not either.".into()]));
    }
    let backends = if tls { format!("Ports 80 and 443, the panel's rules, backend {http} and {https} (TLS).") } else { format!("Ports 80, the panel's rules, backend {http}.") };
    out.push((format!("Write {file}"), vec![backends, format!("Checked with: haproxy -c -f {file}")]));
    let selinux = plan.selinux();
    if !selinux.is_empty() {
        out.push((format!("SELinux ({})", text(&d["security"]["selinux"])), selinux.iter().map(|(c, _)| shown(c)).collect()));
    }
    let mut lines: Vec<String> = plan.commands.iter().map(|c| shown(&c.set)).collect();
    if !lines.is_empty() {
        lines.push(shown(&rebuild()));
    }
    for (n, (p, t)) in plan.files.iter().filter(|(p, _)| *p != CERTBOT).enumerate() {
        lines.push(format!("{p}{}", if ws::exists(plan.root, p) { "" } else { " (new)" }));
        if n < 12 {
            lines.extend(diff(plan, p, t));
        }
    }
    if let Some(test) = &plan.test {
        lines.push(format!("Checked with: {}", shown(test)));
    }
    out.push((format!("Move {} from 80/443 to {}/{}", text(&d["web"]["name"]), new.http, new.https), lines));
    if plan.kind.cpanel() {
        out.push((
            format!("Close ports {} and {} to other machines", new.http, new.https),
            vec![
                "cPanel binds its sites to the server's public address, so without this step visitors could go around HAProxy.".into(),
                format!("/etc/systemd/system/{GUARD}.service (new): iptables and ip6tables rules that only let this server itself connect"),
            ],
        ));
    }
    out.push((
        "Switch over".into(),
        vec![
            shown(&plan.restart),
            "systemctl enable haproxy && systemctl restart haproxy".into(),
            "The sites do not answer between these two commands, usually for a few seconds.".into(),
        ],
    ));
    out.push((
        "Test".into(),
        vec![
            "Request every site again, now through HAProxy: same status, same certificate, no internal port in redirects.".into(),
            "If one of them differs, everything is put back automatically.".into(),
        ],
    ));
    out
}

pub fn notes(plan: &Plan) -> Vec<String> {
    let Ports { http, https } = plan.new;
    let mut out: Vec<String> = vec![
        "Visitor addresses: HAProxy overwrites X-Forwarded-For and X-Real-IP with the visitor's address, and the web server believes \
         the header only from this server."
            .into(),
    ];
    if plan.kind.cpanel() {
        out.push(format!(
            "Ports {http} and {https} are closed to other machines by {GUARD}.service. Do not open them in csf or firewalld: requests sent there directly bypass HAProxy."
        ));
        out.push("This variant was tested only with simulated cPanel commands. Run it at a quiet hour.".into());
        if plan.kind == Kind::CpanelApache && ws::expand(plan.root, "/etc/apache2/conf.modules.d/*remoteip*").is_empty() {
            out.push("mod_remoteip is not installed; without it Apache logs the server's own address: dnf install ea-apache24-mod_remoteip".into());
        }
    } else {
        out.push("The web server then listens on the loopback address only; no firewall change is needed.".into());
        out.push(format!("New sites must use ports {http} and {https} in the web server configuration."));
    }
    if matches!(plan.kind, Kind::OpenLiteSpeed | Kind::CpanelLiteSpeed) {
        out.push(format!(
            "LiteSpeed tells rewrite rules and applications its own port ({http} or {https}) as SERVER_PORT. Rules that test for port 80 or 443 must test %{{HTTPS}} instead."
        ));
    }
    out.push("Visitors get HTTP/1.1 from HAProxy; HTTP/2 and HTTP/3 of the web server are no longer used.".into());
    out
}

fn by_hand(cfg: &Config, d: &Value, out: &mut Vec<String>) -> Result<(), String> {
    let (http, https) = snippet::free_ports(d)?;
    let web = text(&d["web"]["name"]);
    let who = d["panel"]["name"].as_str().filter(|_| d["panel"]["id"] != "cpanel").unwrap_or(web);
    let file = cfg.get("haproxy_cfg");
    out.push(format!("Plan by hand for {who}"));
    let lines = [
        format!("Back up /etc/haproxy and the configuration of {web}."),
        "Get the certificates ready for HAProxy: serverperimeter certsync --no-reload".into(),
        format!(
            "Take haproxy-snippet/example-haproxy.cfg as haproxy.cfg, with the backends at 127.0.0.1:{http} and 127.0.0.1:{https}. Check it with: haproxy -c -f {file}"
        ),
        format!("In the settings of {who}, change the HTTP port from 80 to {http} and the HTTPS port from 443 to {https}."),
        "Make the web server take the visitor's address from X-Forwarded-For, only for requests from 127.0.0.1. In LiteSpeed: \
         Server > General > Use Client IP in Header = Trusted IP Only, and 127.0.0.1T in Server > Security > Access Control."
            .into(),
        "Restart the web server, then: systemctl enable --now haproxy. The sites are down between the two.".into(),
        "Open every site once. To go back, stop HAProxy and undo the port change.".into(),
    ];
    out.extend(lines.iter().enumerate().map(|(n, l)| format!("{}. {l}", n + 1)));
    Ok(())
}

/// The plan for this server. `data`: where the backups will go.
pub fn show(cfg: &Config, d: &Value, parsed: &Parsed, root: &str, data: &str) -> Result<String, String> {
    let mut out: Vec<String> = ws::summary(d, ws::site_hosts(&parsed.vhosts).len()).into_iter().map(|(k, v)| format!("  {k:<14} {v}")).collect();
    out.push(String::new());
    match situation(d) {
        Situation::Web => switchable(cfg, d, parsed, root, data, &mut out)?,
        Situation::Fronted => {
            out.push("HAProxy already stands in front on this server; there is nothing to switch.".into());
            let mut ports: Vec<(&String, &Value)> = d["haproxy"]["backends"].as_object().into_iter().flatten().collect();
            ports.sort_by_key(|(p, _)| p.parse::<u16>().unwrap_or(0));
            for (port, servers) in ports {
                let servers: Vec<&str> = servers.as_array().into_iter().flatten().filter_map(Value::as_str).collect();
                out.push(format!("  port {port} -> {}", if servers.is_empty() { "(chosen by rules)".into() } else { servers.join(", ") }));
            }
            if d["haproxy"]["serverperimeter"] != true {
                out.push("The panel's rules are not in haproxy.cfg yet: install.sh --apply-haproxy".into());
            }
        }
        Situation::Empty => {
            out.push("Nothing listens on ports 80 and 443. Install your web server first, or use haproxy-snippet/example-haproxy.cfg as a start.".into());
        }
        Situation::Other => {
            let who = |p: &str| {
                let o = &d["ports"][p];
                (!o.is_null()).then(|| format!("port {p}: {}", o["process"].as_str().unwrap_or("unknown (run as root)")))
            };
            let who = ["443", "80"].into_iter().filter_map(who).collect::<Vec<_>>().join(", ");
            out.push(format!("Ports 80 and 443 are used by a program this tool cannot move ({who})."));
            out.push("Move it to other ports yourself, then use haproxy-snippet/example-haproxy.cfg.".into());
        }
    }
    Ok(out.join("\n"))
}

fn switchable(cfg: &Config, d: &Value, parsed: &Parsed, root: &str, data: &str, out: &mut Vec<String>) -> Result<(), String> {
    let mut why = blockers(cfg, d, parsed, root);
    // installing HAProxy is the first step of the plan, not a reason against it
    let found = why.len();
    why.retain(|w| w != NO_HAPROXY);
    let get = why.len() < found;
    if kind_of(d).is_none() {
        by_hand(cfg, d, out)?;
    } else {
        match Plan::new(cfg, d, parsed, root) {
            Err(e) => {
                why.push(e);
                by_hand(cfg, d, out)?;
            }
            Ok(p) => {
                out.push(format!("Plan: put HAProxy in front of {}", text(&d["web"]["name"])));
                for (n, (title, lines)) in steps(cfg, &p, data).into_iter().enumerate() {
                    out.push(format!("\n{}. {title}", n + 1));
                    out.extend(lines.iter().map(|l| format!("   {l}")));
                }
                out.push("\nTo go back: install.sh --front rollback   (or <data>/backups/front-<time>/rollback.sh)".into());
                out.push("\nGood to know".into());
                out.extend(notes(&p).iter().map(|l| format!(" - {l}")));
            }
        }
    }
    if why.is_empty() {
        out.push(format!("\nRun it with: install.sh{} --front apply", if get { " --install-haproxy" } else { "" }));
    } else {
        out.push("\n`--front apply` will not do this for you:".into());
        out.extend(why.iter().map(|w| format!(" - {w}")));
    }
    Ok(())
}
