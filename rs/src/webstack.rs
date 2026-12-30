//! What runs on this server: operating system, control panel, the web server and its virtual hosts, HAProxy, who
//! listens on ports 80 and 443, the system log, the firewall, SELinux and where the TLS certificates are. It changes
//! nothing.
//!
//! Every reader takes a root directory, so a copy of another server's `/etc` can be read as well; with a root other
//! than "/" no program is run and versions come from files only.

use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

pub(crate) const LSWS: &str = "/usr/local/lsws";
pub(crate) const CPANEL_TLS: &str = "/var/cpanel/ssl/apache_tls";

pub(crate) fn rx(p: &str) -> Regex {
    Regex::new(p).expect("pattern")
}

// ---------------- files ----------------

pub(crate) fn live(root: &str) -> bool {
    root.is_empty() || root == "/"
}

/// The real path of `path` under the root directory.
pub(crate) fn at(root: &str, path: &str) -> String {
    if live(root) { path.to_string() } else { format!("{}/{}", root.trim_end_matches('/'), path.trim_start_matches('/')) }
}

fn guest(root: &str, path: &str) -> String {
    let r = if live(root) { "" } else { root.trim_end_matches('/') };
    match path.strip_prefix(r) {
        Some(rest) if !r.is_empty() && rest.starts_with('/') => rest.to_string(),
        _ => path.to_string(),
    }
}

pub(crate) fn dirname(p: &str) -> String {
    match p.trim_end_matches('/').rfind('/') {
        Some(0) => "/".into(),
        Some(i) => p[..i].to_string(),
        None => String::new(),
    }
}

pub(crate) fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

fn join(dir: &str, p: &str) -> String {
    if p.starts_with('/') {
        p.to_string()
    } else if dir.is_empty() || dir.ends_with('/') {
        format!("{dir}{p}")
    } else {
        format!("{dir}/{p}")
    }
}

/// Resolves symbolic links without leaving the root (Debian's sites-enabled → sites-available).
pub(crate) fn real(root: &str, path: &str) -> String {
    let mut done = String::new();
    let mut rest: Vec<String> = path.split('/').filter(|p| !p.is_empty()).map(str::to_string).collect();
    rest.reverse();
    let mut hops = 0;
    while let Some(p) = rest.pop() {
        if p == "." {
            continue;
        }
        if p == ".." {
            done = match done.rfind('/') {
                Some(i) => done[..i].to_string(),
                None => String::new(),
            };
            continue;
        }
        let cur = format!("{done}/{p}");
        let full = at(root, &cur);
        match std::fs::read_link(&full) {
            Ok(to) if hops < 40 => {
                hops += 1;
                let to = to.to_string_lossy().into_owned();
                if to.starts_with('/') {
                    done.clear();
                }
                rest.extend(to.split('/').filter(|x| !x.is_empty()).rev().map(str::to_string));
            }
            _ => done = cur,
        }
    }
    if done.is_empty() { "/".into() } else { done }
}

/// Bytes 0x80..=0xFF that are not UTF-8 are kept as characters from here on, the last 128 private ones.
const RAW: u32 = 0x10_FF80 - 0x80;

fn is_raw(c: char) -> bool {
    c as u32 >= RAW + 0x80
}

/// The text of a file; `encode` gives back exactly the same bytes, whatever its character set is.
pub(crate) fn decode(bytes: Vec<u8>) -> String {
    let bytes = match String::from_utf8(bytes) {
        Ok(s) if !s.chars().any(is_raw) => return s,
        Ok(s) => s.into_bytes(),
        Err(e) => e.into_bytes(),
    };
    let raw = |out: &mut String, part: &[u8]| out.extend(part.iter().filter_map(|b| char::from_u32(RAW + u32::from(*b))));
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if is_raw(c) { raw(&mut out, c.encode_utf8(&mut [0; 4]).as_bytes()) } else { out.push(c) }
        }
        raw(&mut out, chunk.invalid());
    }
    out
}

pub(crate) fn encode(text: &str) -> std::borrow::Cow<'_, [u8]> {
    if !text.chars().any(is_raw) {
        return text.as_bytes().into();
    }
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        if is_raw(c) { out.push((c as u32 - RAW) as u8) } else { out.extend(c.encode_utf8(&mut [0; 4]).as_bytes()) }
    }
    out.into()
}

pub(crate) fn read(root: &str, path: &str) -> Option<String> {
    std::fs::read(at(root, &real(root, path))).ok().map(decode)
}

pub(crate) fn exists(root: &str, path: &str) -> bool {
    std::path::Path::new(&at(root, &real(root, path))).exists()
}

/// A shell pattern → the paths it names, sorted, as they are called inside the root; without a pattern, the path itself.
pub(crate) fn expand(root: &str, pattern: &str) -> Vec<String> {
    if !pattern.contains(['*', '?', '[']) {
        return if exists(root, pattern) { vec![pattern.to_string()] } else { Vec::new() };
    }
    let opts = glob::MatchOptions { case_sensitive: true, require_literal_separator: true, require_literal_leading_dot: true };
    let mut out: Vec<String> = glob::glob_with(&at(root, pattern), opts).map(|g| g.flatten().map(|p| guest(root, &p.to_string_lossy())).collect()).unwrap_or_default();
    out.sort();
    out
}

pub(crate) fn out_of(argv: &[&str]) -> String {
    let r = std::process::Command::new("timeout").arg("10").args(argv).env("LC_ALL", "C").output();
    r.map(|o| format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))).unwrap_or_default()
}

pub(crate) fn which(root: &str, name: &str) -> Option<String> {
    ["/usr/sbin", "/usr/bin", "/usr/local/sbin", "/usr/local/bin", "/sbin", "/bin"].iter().map(|d| format!("{d}/{name}")).find(|p| exists(root, p))
}

/// Words of a line the way a shell splits them: quotes group, a backslash keeps the next character. `None` when a
/// quote is left open.
fn shell_words(s: &str) -> Option<Vec<String>> {
    let (mut out, mut cur, mut open) = (Vec::new(), String::new(), false);
    let mut it = s.chars();
    while let Some(c) = it.next() {
        match c {
            '\'' => {
                open = true;
                loop {
                    match it.next()? {
                        '\'' => break,
                        x => cur.push(x),
                    }
                }
            }
            '"' => {
                open = true;
                loop {
                    match it.next()? {
                        '"' => break,
                        '\\' => match it.next()? {
                            x @ ('"' | '\\') => cur.push(x),
                            x => {
                                cur.push('\\');
                                cur.push(x);
                            }
                        },
                        x => cur.push(x),
                    }
                }
            }
            '\\' => {
                open = true;
                cur.push(it.next()?);
            }
            c if c.is_whitespace() => {
                if open || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    open = false;
                }
            }
            c => cur.push(c),
        }
    }
    if open || !cur.is_empty() {
        out.push(cur);
    }
    Some(out)
}

// ---------------- processes and ports ----------------

fn comms(root: &str) -> HashMap<u32, String> {
    let mut out = HashMap::new();
    for e in std::fs::read_dir(at(root, "/proc")).into_iter().flatten().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        if let Ok(c) = std::fs::read_to_string(e.path().join("comm")) {
            out.insert(pid, c.trim().to_string());
        }
    }
    out
}

pub(crate) struct Listener {
    addr: String,
    pub(crate) port: u16,
    pid: Option<u32>,
    pub(crate) process: Option<String>,
}

/// "0100007F:1B39" as /proc/net/tcp writes it → (address, port)
fn kernel_addr(hex: &str) -> Option<(String, u16)> {
    let (h, port) = hex.split_once(':')?;
    let mut raw = Vec::new();
    for i in (0..h.len()).step_by(8) {
        let word = u32::from_str_radix(h.get(i..i + 8)?, 16).ok()?;
        raw.extend(word.to_le_bytes());
    }
    let host = match raw.len() {
        4 => std::net::Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]).to_string(),
        16 => {
            let a = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(raw).ok()?);
            // an IPv4 address written as IPv6 is shown in hexadecimal groups
            match a.to_ipv4_mapped() {
                Some(_) => format!("::ffff:{:x}:{:x}", a.segments()[6], a.segments()[7]),
                None => a.to_string(),
            }
        }
        _ => return None,
    };
    Some((host, u16::from_str_radix(port, 16).ok()?))
}

/// TCP ports being listened on. Who listens is only known to root.
pub(crate) fn listening(root: &str) -> Vec<Listener> {
    let mut rows: Vec<(String, u16, String)> = Vec::new();
    for name in ["tcp", "tcp6"] {
        for ln in read(root, &format!("/proc/net/{name}")).unwrap_or_default().lines().skip(1) {
            let f: Vec<&str> = ln.split_whitespace().collect();
            if f.len() > 9 && f[3] == "0A" {
                if let Some((a, p)) = kernel_addr(f[1]) {
                    rows.push((a, p, f[9].to_string()));
                }
            }
        }
    }
    let want: HashSet<&str> = rows.iter().map(|r| r.2.as_str()).collect();
    let mut owner: HashMap<String, u32> = HashMap::new();
    if !want.is_empty() {
        let mut pids: Vec<u32> = std::fs::read_dir(at(root, "/proc")).into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect();
        pids.sort_unstable();
        for pid in pids {
            for fd in std::fs::read_dir(at(root, &format!("/proc/{pid}/fd"))).into_iter().flatten().flatten() {
                let Ok(to) = std::fs::read_link(fd.path()) else { continue };
                if let Some(ino) = to.to_str().and_then(|t| t.strip_prefix("socket:[")).and_then(|t| t.strip_suffix(']')) {
                    if want.contains(ino) {
                        owner.entry(ino.to_string()).or_insert(pid);
                    }
                }
            }
        }
    }
    let names = comms(root);
    let mut out: Vec<Listener> = rows
        .into_iter()
        .map(|(addr, port, ino)| {
            let pid = owner.get(&ino).copied();
            Listener { addr, port, pid, process: pid.and_then(|p| names.get(&p).cloned()) }
        })
        .collect();
    out.sort_by(|a, b| (a.port, &a.addr).cmp(&(b.port, &b.addr)));
    out
}

fn port_owner(rows: &[Listener], port: u16) -> Value {
    let hit: Vec<&Listener> = rows.iter().filter(|r| r.port == port).collect();
    if hit.is_empty() {
        return Value::Null;
    }
    let addrs: BTreeSet<&str> = hit.iter().map(|r| r.addr.as_str()).collect();
    json!({"process": hit.iter().find_map(|r| r.process.clone()), "pid": hit[0].pid, "addrs": addrs})
}

// ---------------- operating system, control panel ----------------

fn os_info(root: &str) -> Value {
    let text = read(root, "/etc/os-release").filter(|t| !t.is_empty()).or_else(|| read(root, "/usr/lib/os-release")).unwrap_or_default();
    let mut kv: HashMap<String, String> = HashMap::new();
    for ln in text.lines() {
        if let Some((k, v)) = ln.split_once('=') {
            kv.insert(k.trim().to_string(), shell_words(v).map_or_else(|| v.trim().to_string(), |w| w.concat()));
        }
    }
    let get = |k: &str| kv.get(k).cloned().unwrap_or_default();
    let ids: Vec<String> = std::iter::once(get("ID")).chain(get("ID_LIKE").split_whitespace().map(str::to_string)).collect();
    let any = |names: &[&str]| ids.iter().any(|i| names.contains(&i.as_str()));
    let family = if any(&["debian", "ubuntu"]) { "debian" } else if any(&["rhel", "fedora", "centos"]) { "rhel" } else { "unknown" };
    let pm = ["apt-get", "dnf", "yum", "zypper"].into_iter().find(|p| which(root, p).is_some());
    let or_unknown = |k: &str| Some(get(k)).filter(|v| !v.is_empty()).unwrap_or_else(|| "unknown".into());
    json!({"id": or_unknown("ID"), "version": get("VERSION_ID"), "name": or_unknown("PRETTY_NAME"), "family": family, "package_manager": pm})
}

fn init_system(root: &str) -> String {
    if std::path::Path::new(&at(root, "/run/systemd/system")).is_dir() {
        return "systemd".into();
    }
    let target = real(root, "/sbin/init");
    match basename(&target) {
        "systemd" => "systemd".into(),
        p if p != "init" && exists(root, "/sbin/init") => p.to_string(),
        _ => "unknown".into(),
    }
}

fn panel(root: &str) -> Value {
    let known = [
        ("cpanel", "cPanel/WHM", "/usr/local/cpanel/version"),
        ("plesk", "Plesk", "/usr/local/psa/version"),
        ("directadmin", "DirectAdmin", "/usr/local/directadmin/directadmin"),
        ("cyberpanel", "CyberPanel", "/usr/local/CyberCP"),
        ("cloudpanel", "CloudPanel", "/home/clp/htdocs"),
        ("aapanel", "aaPanel", "/www/server/panel/class"),
    ];
    for (id, name, probe) in known {
        if exists(root, probe) {
            let version = probe.ends_with("/version").then(|| read(root, probe).unwrap_or_default().trim().split(' ').next().unwrap_or("").to_string()).filter(|v| !v.is_empty());
            return json!({"id": id, "name": name, "version": version});
        }
    }
    Value::Null
}

// ---------------- virtual hosts: what all servers share ----------------

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Listen {
    pub addr: String,
    pub port: Option<i64>,
    pub ssl: bool,
}

/// names: full host names in lower case; proxied: `/` goes on to another server; default: answers names nobody claims.
#[derive(Debug, Clone, Default)]
pub struct Vhost {
    pub names: Vec<String>,
    pub docroot: Option<String>,
    pub cert: Option<String>,
    pub key: Option<String>,
    pub chain: Option<String>,
    pub listen: Vec<Listen>,
    pub file: Option<String>,
    pub line: usize,
    pub proxied: bool,
    pub default: bool,
    ssl: bool,
}

impl Vhost {
    fn at(file: &str, line: usize) -> Vhost {
        Vhost { file: Some(file.to_string()), line, ..Default::default() }
    }

    fn json(&self) -> Value {
        let listen: Vec<Value> = self.listen.iter().map(|l| json!({"addr": l.addr, "port": l.port, "ssl": l.ssl})).collect();
        json!({
            "names": self.names, "docroot": self.docroot, "cert": self.cert, "key": self.key, "chain": self.chain, "listen": listen,
            "file": self.file, "line": self.line, "proxied": self.proxied, "default": self.default,
        })
    }
}

/// A place in a configuration file that has to change when the web server leaves ports 80 and 443.
#[derive(Debug, Clone, Default)]
pub struct Edit {
    /// listen, nolisten, vhost, realip, log, access, include, port_in_redirect, server_port
    pub kind: &'static str,
    pub file: String,
    /// `start..end`: lines counted from 0 for Apache and OpenLiteSpeed, bytes of the text for nginx
    pub start: usize,
    pub end: usize,
    pub args: Vec<String>,
    /// false: in a section that is switched off
    pub active: bool,
    /// nginx: the `server` block a `listen` belongs to, as (file, start of its content)
    pub server: (String, usize),
}

#[derive(Default)]
pub struct Parsed {
    pub vhosts: Vec<Vhost>,
    pub edits: Vec<Edit>,
    /// files and directories read, for noticing a change
    pub files: BTreeSet<String>,
    pub problems: BTreeSet<String>,
}

fn unique(v: &mut Vec<String>) {
    let mut seen = HashSet::new();
    v.retain(|x| seen.insert(x.clone()));
}

fn host_name(n: &str) -> String {
    static SCHEME: LazyLock<Regex> = LazyLock::new(|| rx(r"^https?://"));
    static PORT: LazyLock<Regex> = LazyLock::new(|| rx(r":\d+$"));
    let n = n.trim().to_lowercase();
    let n = n.trim_end_matches('.');
    let n = SCHEME.replace(n, "");
    let n = PORT.replace(&n, "");
    if n.starts_with('.') { format!("*{n}") } else { n.into_owned() }
}

/// `*:80`, `[::]:443`, `1.2.3.4`, `8080` → (address, port); "*" is every IPv4 address, "[::]" every IPv6 address.
pub(crate) fn split_addr(s: &str, default_port: Option<i64>) -> (String, Option<i64>) {
    static BRACKET: LazyLock<Regex> = LazyLock::new(|| rx(r"^(\[[^\]]*\])(?::(\d+|\*))?$"));
    let s = s.trim();
    let (mut a, p): (String, String) = if let Some(m) = BRACKET.captures(s) {
        (m[1].to_string(), m.get(2).map_or("", |x| x.as_str()).to_string())
    } else if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        ("*".into(), s.to_string())
    } else {
        let (a, p) = s.split_once(':').unwrap_or((s, ""));
        (a.to_string(), p.to_string())
    };
    if matches!(a.as_str(), "0.0.0.0" | "" | "_default_" | "ALL") {
        a = "*".into();
    }
    if a == "[ANY]" {
        a = "[::]".into();
    }
    let port = if p.is_empty() || p == "*" { default_port } else { p.parse().ok().or(default_port) };
    (a, port)
}

// ---------------- Apache ----------------

const AP_SKIP: [&str; 16] = ["directory", "directorymatch", "files", "filesmatch", "location", "locationmatch", "if", "elseif", "else", "limit", "limitexcept", "proxy", "proxymatch", "requireall", "requireany", "requirenone"];

struct Apache<'a> {
    root: &'a str,
    sroot: String,
    env: HashMap<String, String>,
    every: bool,
    loaded: HashSet<String>,
    vhosts: Vec<Vhost>,
    out: Parsed,
    global: Vhost,
    /// index of the virtual host being read
    vh: Option<usize>,
    depth: usize,
    unknown_variable: bool,
}

impl Apache<'_> {
    fn path(&self, p: &str) -> String {
        join(&self.sroot, p)
    }

    fn subst(&self, s: &str) -> String {
        static VAR: LazyLock<Regex> = LazyLock::new(|| rx(r"\$\{(\w+)\}"));
        VAR.replace_all(s, |m: &regex::Captures| self.env.get(&m[1]).cloned().unwrap_or_else(|| m[0].to_string())).into_owned()
    }

    fn has(&self, cond: &str) -> bool {
        static MOD_C: LazyLock<Regex> = LazyLock::new(|| rx(r"^mod_\w+\.c$"));
        let neg = cond.starts_with('!');
        let name = cond.trim_start_matches('!').trim().to_lowercase();
        if self.every || self.loaded.is_empty() {
            return !neg;
        }
        let name = if MOD_C.is_match(&name) { format!("{}_module", &name[4..name.len() - 2]) } else { name };
        self.loaded.contains(&name) != neg
    }

    fn include(&mut self, pat: &str, live: bool) {
        self.depth += 1;
        if self.depth < 30 {
            for p in expand(self.root, &self.path(pat)) {
                if std::path::Path::new(&at(self.root, &p)).is_dir() {
                    self.include(&format!("{p}/*"), live);
                } else {
                    self.file(&p, live);
                }
            }
        }
        self.out.files.insert(dirname(&self.path(pat)));
        self.depth -= 1;
    }

    fn target(&mut self) -> &mut Vhost {
        match self.vh {
            Some(i) => &mut self.vhosts[i],
            None => &mut self.global,
        }
    }

    fn edit(&mut self, kind: &'static str, file: &str, lines: std::ops::Range<usize>, args: &[String], active: bool) {
        self.out.edits.push(Edit { kind, file: file.to_string(), start: lines.start, end: lines.end, args: args.to_vec(), active, ..Default::default() });
    }

    fn file(&mut self, path: &str, live: bool) {
        static CLOSE: LazyLock<Regex> = LazyLock::new(|| rx(r"^</\s*(\w+)"));
        static OPEN: LazyLock<Regex> = LazyLock::new(|| rx(r"^<\s*(\w+)\s*(.*)$"));
        static URL: LazyLock<Regex> = LazyLock::new(|| rx(r"^\w+://"));
        let Some(text) = read(self.root, path) else { return };
        let rp = real(self.root, path);
        self.out.files.insert(rp.clone());
        let lines: Vec<&str> = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).collect();
        // (name, this section applies, its content is skipped)
        let mut stack: Vec<(String, bool, bool)> = Vec::new();
        let mut i = 0;
        while i < lines.len() {
            let n = i + 1;
            let mut ln = lines[i].to_string();
            while ln.ends_with('\\') && i + 1 < lines.len() {
                i += 1;
                ln.pop();
                ln.push_str(lines[i]);
            }
            i += 1;
            let s = self.subst(ln.trim());
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            let on = live && stack.iter().all(|x| x.1);
            let skip = stack.iter().any(|x| x.2);
            if let Some(m) = CLOSE.captures(&s) {
                let k = m[1].to_lowercase();
                while let Some(top) = stack.pop() {
                    if top.0 == k {
                        break;
                    }
                }
                if k == "virtualhost" && self.vh.is_some() && !skip && on {
                    self.vh = None;
                }
                continue;
            }
            if let Some(m) = OPEN.captures(&s) {
                let k = m[1].to_lowercase();
                let rest = m[2].trim_end();
                let arg = rest.strip_suffix('>').unwrap_or(rest).trim();
                match k.as_str() {
                    "ifmodule" => stack.push((k, self.has(arg.trim_matches('"')), false)),
                    "ifdefine" => stack.push((k, self.env.contains_key(arg.trim_start_matches('!')) != arg.starts_with('!'), false)),
                    "virtualhost" => {
                        let addrs: Vec<String> = arg.replace('"', "").split_whitespace().map(str::to_string).collect();
                        self.unknown_variable |= addrs.iter().any(|a| a.contains('$'));
                        self.edit("vhost", &rp, n - 1..i, &addrs, on && !skip);
                        stack.push((k, true, false));
                        if on && !skip {
                            let mut v = Vhost::at(&rp, n);
                            v.listen = addrs.iter().map(|a| split_addr(a, None)).map(|(addr, port)| Listen { addr, port, ssl: false }).collect();
                            self.vhosts.push(v);
                            self.vh = Some(self.vhosts.len() - 1);
                        }
                    }
                    "macro" => {
                        self.out.problems.insert(format!("{rp} uses <Macro> (mod_macro); its virtual hosts are not read"));
                        stack.push((k, true, true));
                    }
                    _ if AP_SKIP.contains(&k.as_str()) => {
                        // what stands in <Location /> holds for the whole site
                        let whole_site = k == "location" && arg.trim_matches('"') == "/";
                        stack.push((k, true, !whole_site));
                    }
                    _ => stack.push((k, true, false)),
                }
                continue;
            }
            let w = shell_words(&s).unwrap_or_else(|| s.split_whitespace().map(str::to_string).collect());
            let Some(first) = w.first() else { continue };
            let (k, a) = (first.to_lowercase(), &w[1..]);
            if k == "listen" && !a.is_empty() {
                self.edit("listen", &rp, n - 1..i, a, on && !skip);
            } else if k.starts_with("remoteip") {
                self.edit("realip", &rp, n - 1..i, &w, on);
            } else if matches!(k.as_str(), "logformat" | "customlog") && s.contains("%h") {
                self.edit("log", &rp, n - 1..i, a, on && !skip);
            }
            if !on || skip || a.is_empty() {
                continue;
            }
            match k.as_str() {
                "include" | "includeoptional" => self.include(&a[0], on),
                "serverroot" => self.sroot = a[0].clone(),
                "define" => {
                    self.env.insert(a[0].clone(), a.get(1).cloned().unwrap_or_default());
                }
                "undefine" => {
                    self.env.remove(&a[0]);
                }
                "loadmodule" => {
                    self.loaded.insert(a[0].to_lowercase());
                }
                _ => {}
            }
            let file = self.path(&a[0]);
            let t = self.target();
            match k.as_str() {
                "servername" => t.names.insert(0, host_name(&a[0])),
                "serveralias" => t.names.extend(a.iter().map(|x| host_name(x))),
                "documentroot" => t.docroot = Some(file),
                // a second file is the ECDSA/RSA twin of the same site
                "sslcertificatefile" if t.cert.is_none() => t.cert = Some(file),
                "sslcertificatekeyfile" if t.key.is_none() => t.key = Some(file),
                "sslcertificatechainfile" => t.chain = Some(file),
                "sslengine" => t.ssl = a[0].to_lowercase() == "on",
                "proxypass" | "proxypassmatch" if matches!(a[0].as_str(), "/" | "^/(.*)$" | "^(.*)$") || URL.is_match(&a[0]) => t.proxied = true,
                _ => {}
            }
        }
    }
}

/// httpd.conf and what it includes. `every_module`: LiteSpeed reads the configuration, module conditions are not
/// decided by which Apache modules are loaded.
fn apache_vhosts(root: &str, conf: &str, server_root: Option<&str>, every_module: bool, port_offset: i64) -> Parsed {
    static ENVVAR: LazyLock<Regex> = LazyLock::new(|| rx(r"^\s*(?:export\s+)?(\w+)=(.*)$"));
    static SUFFIX: LazyLock<Regex> = LazyLock::new(|| rx(r"\$\{?SUFFIX\}?"));
    static OPTIONS: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^OPTIONS=(.*)$"));
    static DEFINE: LazyLock<Regex> = LazyLock::new(|| rx(r"-D\s*(\w+)"));
    let sroot = server_root.map(str::to_string).unwrap_or_else(|| {
        let d = dirname(conf);
        if basename(&d) == "conf" { dirname(&d) } else { d }
    });
    let mut env = HashMap::new();
    for ln in read(root, &format!("{sroot}/envvars")).unwrap_or_default().lines() {
        if let Some(m) = ENVVAR.captures(ln) {
            env.insert(m[1].to_string(), SUFFIX.replace_all(&m[2], "").trim_matches(['"', '\'']).to_string());
        }
    }
    let sysconfig = read(root, "/etc/sysconfig/httpd").unwrap_or_default();
    if let Some(m) = OPTIONS.captures(&sysconfig) {
        for d in DEFINE.captures_iter(&m[1]) {
            env.insert(d[1].to_string(), String::new());
        }
    }
    let mut p = Apache { root, sroot, env, every: every_module, loaded: HashSet::new(), vhosts: Vec::new(), out: Parsed::default(), global: Vhost::default(), vh: None, depth: 0, unknown_variable: false };
    p.file(conf, true);
    if p.unknown_variable {
        p.out.problems.insert("a <VirtualHost> address uses an unknown variable".into());
    }
    let mut first: HashSet<Option<i64>> = HashSet::new();
    let (global, mut out) = (p.global, p.out);
    for mut v in p.vhosts {
        let ssl = v.ssl;
        for x in &mut v.listen {
            x.ssl = ssl;
            x.port = x.port.map(|p| p + port_offset);
            // the first host of a port answers the names nobody claims
            if first.insert(x.port) {
                v.default = true;
            }
        }
        if ssl {
            v.cert = v.cert.or_else(|| global.cert.clone());
            v.key = v.key.or_else(|| global.key.clone());
            // one PEM file may hold both
            v.key = v.key.or_else(|| v.cert.clone());
        } else {
            (v.cert, v.key, v.chain) = (None, None, None);
        }
        v.docroot = v.docroot.or_else(|| global.docroot.clone());
        unique(&mut v.names);
        out.vhosts.push(v);
    }
    out
}

// ---------------- nginx ----------------

struct Node {
    words: Vec<String>,
    /// where each word stands in the text of the file
    spans: Vec<(usize, usize)>,
    start: usize,
    /// after the `;`, or after the `{` of a block
    end: usize,
    children: Option<Vec<Node>>,
    file: String,
}

fn nginx_parse(text: &str, path: &str) -> Result<Vec<Node>, String> {
    let b = text.as_bytes();
    let n = b.len();
    let mut i = 0;
    // the open blocks; statements are added to the innermost
    let mut stack: Vec<(Node, Vec<Node>)> = Vec::new();
    let mut top: Vec<Node> = Vec::new();
    let mut words: Vec<(String, (usize, usize))> = Vec::new();
    while i < n {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'#' {
            i = text[i..].find('\n').map_or(n, |x| i + x);
        } else if c == b';' || c == b'{' {
            let start = words.first().map_or(i, |w| w.1 .0);
            let (words, spans) = std::mem::take(&mut words).into_iter().unzip();
            let node = Node { words, spans, start, end: i + 1, children: None, file: path.to_string() };
            i += 1;
            if c == b'{' {
                if node.words.first().is_some_and(|w| w.ends_with("_by_lua_block")) {
                    let mut depth = 1;
                    while i < n && depth > 0 {
                        depth += match b[i] {
                            b'{' => 1,
                            b'}' => -1,
                            _ => 0,
                        };
                        i += 1;
                    }
                    let mut node = node;
                    node.children = Some(Vec::new());
                    stack.last_mut().map_or(&mut top, |s| &mut s.1).push(node);
                } else {
                    stack.push((node, Vec::new()));
                }
            } else {
                stack.last_mut().map_or(&mut top, |s| &mut s.1).push(node);
            }
        } else if c == b'}' {
            let Some((mut node, kids)) = stack.pop() else { return Err(format!("unexpected }} in {path}")) };
            node.children = Some(kids);
            stack.last_mut().map_or(&mut top, |s| &mut s.1).push(node);
            words.clear();
            i += 1;
        } else {
            let mut j = i;
            let mut buf: Vec<u8> = Vec::new();
            if c == b'"' || c == b'\'' {
                j += 1;
                while j < n && b[j] != c {
                    if b[j] == b'\\' && j + 1 < n {
                        j += 1;
                    }
                    buf.push(b[j]);
                    j += 1;
                }
                j += 1;
            } else {
                while j < n && !b[j].is_ascii_whitespace() && !matches!(b[j], b';' | b'{' | b'}') {
                    if b[j] == b'$' && b.get(j + 1) == Some(&b'{') {
                        let e = text[j..].find('}').map_or(n - 1, |x| j + x);
                        buf.extend(&b[j..=e]);
                        j = e + 1;
                        continue;
                    }
                    if b[j] == b'\\' && j + 1 < n {
                        buf.push(b[j]);
                        j += 1;
                    }
                    buf.push(b[j]);
                    j += 1;
                }
            }
            j = j.min(n);
            words.push((String::from_utf8_lossy(&buf).into_owned(), (i, j)));
            i = j;
        }
    }
    if !stack.is_empty() {
        return Err(format!("missing }} in {path}"));
    }
    Ok(top)
}

struct Nginx<'a> {
    root: &'a str,
    prefix: String,
    out: Parsed,
    depth: usize,
    text: HashMap<String, String>,
    /// places already noted: one file can be included from several others
    seen: HashSet<(&'static str, String, usize)>,
}

impl Nginx<'_> {
    fn load(&mut self, path: &str) -> Vec<Node> {
        let Some(text) = read(self.root, path) else { return Vec::new() };
        let rp = real(self.root, path);
        self.out.files.insert(rp.clone());
        let parsed = nginx_parse(&text, &rp);
        self.text.insert(rp, text);
        parsed.unwrap_or_else(|e| {
            self.out.problems.insert(e);
            Vec::new()
        })
    }

    fn edit(&mut self, e: Edit) {
        if self.seen.insert((e.kind, e.file.clone(), e.start)) {
            self.out.edits.push(Edit { active: true, ..e });
        }
    }

    /// What has to change wherever it stands. `http`: directly in the http block.
    fn common(&mut self, nd: &Node, http: bool) {
        static PORT: LazyLock<Regex> = LazyLock::new(|| rx(r"\$(server_port\b|\{server_port\})"));
        let place = |kind, start, end| Edit { kind, file: nd.file.clone(), start, end, args: nd.words.clone(), ..Default::default() };
        match nd.words.first().map(String::as_str) {
            Some("real_ip_header" | "set_real_ip_from" | "real_ip_recursive") => self.edit(place("realip", nd.start, nd.end)),
            Some("port_in_redirect") if http => self.edit(place("port_in_redirect", nd.start, nd.end)),
            _ => {}
        }
        for (w, (start, end)) in nd.words.iter().zip(&nd.spans) {
            if PORT.is_match(w) {
                self.edit(place("server_port", *start, *end));
            }
        }
    }

    fn kids(&mut self, nodes: Vec<Node>) -> Vec<Node> {
        self.open(nodes, false)
    }

    /// The statements with included files opened in their place. `http`: they stand directly in the http block, where
    /// an include shows which directory a new file can go to.
    fn open(&mut self, nodes: Vec<Node>, http: bool) -> Vec<Node> {
        let mut out = Vec::new();
        for nd in nodes {
            if nd.words.first().map(String::as_str) == Some("include") && nd.words.len() > 1 && nd.children.is_none() {
                let pat = join(&self.prefix, &nd.words[1]);
                self.out.files.insert(dirname(&pat));
                if http {
                    self.out.edits.push(Edit { kind: "include", file: nd.file.clone(), start: nd.start, end: nd.end, args: vec![pat.clone()], active: true, ..Default::default() });
                }
                self.depth += 1;
                if self.depth < 30 {
                    for p in expand(self.root, &pat) {
                        let loaded = self.load(&p);
                        out.extend(self.open(loaded, http));
                    }
                }
                self.depth -= 1;
            } else {
                out.push(nd);
            }
        }
        out
    }

    /// Opens every include below, so that the files read are all known.
    fn walk(&mut self, nodes: Vec<Node>) {
        for nd in self.kids(nodes) {
            self.common(&nd, false);
            if let Some(ch) = nd.children.filter(|c| !c.is_empty()) {
                self.walk(ch);
            }
        }
    }

    fn http(&mut self, nodes: Vec<Node>) {
        let mut inherited: HashMap<String, String> = HashMap::new();
        let mut servers = Vec::new();
        for nd in self.open(nodes, true) {
            let Some(first) = nd.words.first().cloned() else { continue };
            if first == "server" && nd.children.is_some() {
                servers.push(nd);
                continue;
            }
            self.common(&nd, true);
            if matches!(first.as_str(), "ssl_certificate" | "ssl_certificate_key" | "root") && nd.words.len() > 1 {
                inherited.entry(first).or_insert_with(|| nd.words[1].clone());
            }
            if let Some(ch) = nd.children.filter(|c| !c.is_empty()) {
                self.walk(ch);
            }
        }
        for nd in servers {
            self.server(nd, &inherited);
        }
    }

    fn server(&mut self, nd: Node, inherited: &HashMap<String, String>) {
        let line = self.text.get(&nd.file).map_or(1, |t| t.as_bytes()[..nd.start.min(t.len())].iter().filter(|c| **c == b'\n').count() + 1);
        let mut v = Vhost::at(&nd.file, line);
        let mut got: HashMap<String, String> = HashMap::new();
        let (mut old_style_ssl, mut any_listen) = (false, false);
        let (file, body) = (nd.file.clone(), nd.end);
        for ch in self.kids(nd.children.unwrap_or_default()) {
            self.common(&ch, false);
            let w = &ch.words;
            let Some(first) = w.first().map(String::as_str) else { continue };
            let has = |x: &str| w.iter().any(|y| y == x);
            match first {
                "listen" if w.len() > 1 => {
                    any_listen = true;
                    self.edit(Edit { kind: "listen", file: ch.file.clone(), start: ch.start, end: ch.end, args: w[1..].to_vec(), server: (file.clone(), body), ..Default::default() });
                    if w[1].starts_with("unix:") {
                        continue;
                    }
                    if has("proxy_protocol") {
                        self.out.problems.insert(format!("{}: a server listens with proxy_protocol, another proxy already stands in front", ch.file));
                    }
                    let (addr, port) = split_addr(&w[1], Some(80));
                    if has("quic") {
                        continue;
                    }
                    v.listen.push(Listen { addr, port, ssl: has("ssl") });
                    v.default = v.default || has("default_server") || has("default");
                }
                "server_name" => v.names.extend(w[1..].iter().filter(|x| !x.is_empty() && *x != "_" && !x.starts_with('~') && !x.contains('$')).map(|x| host_name(x))),
                "ssl_certificate" | "ssl_certificate_key" | "root" if w.len() > 1 => {
                    got.entry(first.to_string()).or_insert_with(|| w[1].clone());
                }
                "ssl" if w.len() == 2 && w[1] == "on" => old_style_ssl = true,
                "location" if ch.children.as_ref().is_some_and(|c| !c.is_empty()) => {
                    let whole_site = (w.len() == 2 && w[1] == "/") || (w.len() == 3 && w[1] == "^~" && w[2] == "/");
                    let inner = self.kids(ch.children.unwrap_or_default());
                    if whole_site {
                        v.proxied = v.proxied || inner.iter().any(|g| g.words.first().map(String::as_str) == Some("proxy_pass"));
                        if !got.contains_key("root") {
                            // the last `root` of the block holds
                            if let Some(g) = inner.iter().rev().find(|g| g.words.len() > 1 && g.words[0] == "root") {
                                got.insert("root".into(), g.words[1].clone());
                            }
                        }
                    }
                    self.walk(inner);
                }
                _ => {
                    if let Some(c) = ch.children.filter(|c| !c.is_empty()) {
                        self.walk(c);
                    }
                }
            }
        }
        if v.listen.is_empty() && !any_listen {
            v.listen = vec![Listen { addr: "*".into(), port: Some(80), ssl: false }];
            self.edit(Edit { kind: "nolisten", file: file.clone(), start: body, end: body, ..Default::default() });
        }
        if old_style_ssl {
            v.listen.iter_mut().for_each(|x| x.ssl = true);
        }
        let mut path = |k: &str| -> Option<String> {
            let p = got.get(k).or_else(|| inherited.get(k)).filter(|p| !p.is_empty())?;
            if k != "root" && p.contains('$') {
                self.out.problems.insert(format!("{file}: {k} contains a variable"));
            }
            if p.contains('$') || p.split('/').next().is_some_and(|x| x.contains(':')) {
                return None;
            }
            Some(join(&self.prefix, p))
        };
        v.docroot = path("root");
        if v.listen.iter().any(|x| x.ssl) {
            v.cert = path("ssl_certificate");
            v.key = path("ssl_certificate_key");
        }
        unique(&mut v.names);
        self.out.vhosts.push(v);
    }
}

fn nginx_vhosts(root: &str, conf: &str) -> Parsed {
    let mut p = Nginx { root, prefix: dirname(conf), out: Parsed::default(), depth: 0, text: HashMap::new(), seen: HashSet::new() };
    let loaded = p.load(conf);
    for nd in p.kids(loaded) {
        match (nd.words.first().map(String::as_str), nd.children) {
            (Some("http"), Some(ch)) => p.http(ch),
            (Some("stream"), Some(ch)) => {
                for s in p.kids(ch) {
                    if s.words.first().map(String::as_str) != Some("server") {
                        continue;
                    }
                    for c in p.kids(s.children.unwrap_or_default()) {
                        if c.words.first().map(String::as_str) == Some("listen") && c.words.len() > 1 {
                            if let Some(port @ (80 | 443)) = split_addr(&c.words[1], None).1 {
                                p.out.problems.insert(format!("{}: a stream server listens on port {port}", c.file));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    // without default_server the first server block of a port answers
    let mut first: HashSet<Option<i64>> = HashSet::new();
    for i in 0..p.out.vhosts.len() {
        for port in p.out.vhosts[i].listen.iter().map(|x| x.port).collect::<Vec<_>>() {
            if !first.contains(&port) && !p.out.vhosts.iter().any(|o| o.default && o.listen.iter().any(|y| y.port == port)) {
                p.out.vhosts[i].default = true;
            }
            first.insert(port);
        }
    }
    p.out
}

// ---------------- OpenLiteSpeed ----------------

/// `name value` lines and `name value { … }` blocks
#[derive(Clone)]
struct Ols {
    key: String,
    value: String,
    line: usize,
    children: Option<Vec<Ols>>,
    file: String,
}

fn ols_parse(text: &str) -> Vec<Ols> {
    static HEREDOC: LazyLock<Regex> = LazyLock::new(|| rx(r"<<<(\w+)\s*$"));
    let mut stack: Vec<Vec<Ols>> = vec![Vec::new()];
    let mut open: Vec<Ols> = Vec::new();
    let mut heredoc: Option<String> = None;
    for (i, ln) in text.split('\n').enumerate() {
        let mut s = ln.trim().to_string();
        if let Some(end) = &heredoc {
            if &s == end {
                heredoc = None;
            }
            continue;
        }
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        if let Some(m) = HEREDOC.captures(&s) {
            heredoc = Some(m[1].to_string());
            let at = m.get(0).map_or(s.len(), |x| x.start());
            s = s[..at].trim().to_string();
        }
        if s.starts_with('}') {
            if let Some(mut node) = open.pop() {
                node.children = stack.pop();
                stack.last_mut().expect("the top level").push(node);
            }
            continue;
        }
        let block = s.ends_with('{');
        let t = s.trim_end_matches('{').trim();
        let (k, v) = t.split_once(if t.contains(' ') { ' ' } else { '\t' }).unwrap_or((t, ""));
        let node = Ols { key: k.to_lowercase(), value: v.trim().to_string(), line: i + 1, children: None, file: String::new() };
        if block {
            open.push(node);
            stack.push(Vec::new());
        } else {
            stack.last_mut().expect("the top level").push(node);
        }
    }
    // blocks left open at the end of the file still count
    while let Some(mut node) = open.pop() {
        node.children = stack.pop();
        stack.last_mut().expect("the top level").push(node);
    }
    stack.pop().unwrap_or_default()
}

fn ols_get<'a>(nodes: &'a [Ols], key: &str) -> Option<&'a str> {
    nodes.iter().find(|n| n.key == key && n.children.is_none() && !n.value.is_empty()).map(|n| n.value.as_str())
}

/// A path without `.` and `..` and doubled slashes.
fn normpath(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for x in p.split('/') {
        match x {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|l| *l != "..") {
                    parts.pop();
                } else if !p.starts_with('/') {
                    parts.push("..");
                }
            }
            x => parts.push(x),
        }
    }
    let joined = parts.join("/");
    if p.starts_with('/') { format!("/{joined}") } else if joined.is_empty() { ".".into() } else { joined }
}

fn list(s: &str) -> Vec<&str> {
    s.split(|c: char| c.is_whitespace() || c == ',').filter(|x| !x.is_empty()).collect()
}

fn openlitespeed_vhosts(root: &str, conf: &str) -> Parsed {
    let home = dirname(&dirname(conf));
    let mut out = Parsed::default();
    out.files.insert(conf.to_string());
    out.files.insert(format!("{home}/conf/vhosts"));

    fn load(root: &str, home: &str, path: &str, files: &mut BTreeSet<String>) -> Vec<Ols> {
        let Some(text) = read(root, path) else { return Vec::new() };
        let rp = real(root, path);
        files.insert(rp.clone());
        let mut out = Vec::new();
        for mut nd in ols_parse(&text) {
            if nd.key == "include" && nd.children.is_none() {
                for p in expand(root, &join(home, &nd.value)) {
                    out.extend(load(root, home, &p, files));
                }
            } else {
                nd.file = rp.clone();
                out.push(nd);
            }
        }
        out
    }
    let path = |v: &str, vars: &[(&str, &str)]| -> Option<String> {
        let mut v = v.to_string();
        for (k, x) in vars {
            v = rx(&format!(r"(?i)\${k}\b")).replace_all(&v, regex::NoExpand(x)).into_owned();
        }
        (!v.contains('$')).then(|| normpath(&join(&home, &v)))
    };
    let build = |name: &str, vh_root: &str, nodes: &[Ols], file: &str, line: usize, domain: &str| -> Vhost {
        let base = [("SERVER_ROOT", home.as_str()), ("VH_NAME", name), ("VH_DOMAIN", domain)];
        let vh_root = path(vh_root, &base).unwrap_or_else(|| home.clone());
        let vars = [base[0], base[1], base[2], ("VH_ROOT", vh_root.as_str())];
        let mut v = Vhost::at(file, line);
        v.docroot = ols_get(nodes, "docroot").and_then(|d| path(d, &vars));
        v.names = ["vhdomain", "vhaliases"].iter().flat_map(|k| list(ols_get(nodes, k).unwrap_or(""))).filter(|x| !x.contains('$')).map(host_name).collect();
        let none = Vec::new();
        let ssl = nodes.iter().find(|n| n.key == "vhssl" && n.children.is_some()).and_then(|n| n.children.as_ref()).unwrap_or(&none);
        v.cert = ols_get(ssl, "certfile").and_then(|p| path(p, &vars));
        v.key = ols_get(ssl, "keyfile").and_then(|p| path(p, &vars));
        v.proxied = nodes.iter().any(|n| n.key == "context" && n.value == "/" && n.children.as_ref().is_some_and(|c| ols_get(c, "type") == Some("proxy")));
        v
    };

    let top = load(root, &home, conf, &mut out.files);
    // insertion order is the order of the result
    let mut order: Vec<String> = Vec::new();
    let mut vhosts: HashMap<String, Vhost> = HashMap::new();
    // template members: (key in `vhosts`, the listeners of the template)
    let mut templates: Vec<(String, Vec<String>)> = Vec::new();
    let put = |k: String, v: Vhost, order: &mut Vec<String>, vhosts: &mut HashMap<String, Vhost>| {
        if !vhosts.contains_key(&k) {
            order.push(k.clone());
        }
        vhosts.insert(k, v);
    };
    for nd in &top {
        let Some(ch) = &nd.children else { continue };
        let name = nd.value.as_str();
        if nd.key == "virtualhost" {
            let vh_root = ols_get(ch, "vhroot").unwrap_or(name);
            let cf = ols_get(ch, "configfile").and_then(|cf| {
                let r = path(vh_root, &[("SERVER_ROOT", &home), ("VH_NAME", name)]).unwrap_or_else(|| home.clone());
                path(cf, &[("SERVER_ROOT", &home), ("VH_NAME", name), ("VH_ROOT", &r)])
            });
            let mut nodes = cf.as_ref().map(|cf| load(root, &home, cf, &mut out.files)).unwrap_or_default();
            nodes.extend(ch.iter().cloned());
            let (file, line) = match &cf {
                Some(cf) => (real(root, cf), 1),
                None => (nd.file.clone(), nd.line),
            };
            put(name.to_string(), build(name, vh_root, &nodes, &file, line, name), &mut order, &mut vhosts);
        } else if nd.key == "vhtemplate" {
            let tnodes = ols_get(ch, "templatefile").and_then(|tf| path(tf, &[("SERVER_ROOT", &home)])).map(|tf| load(root, &home, &tf, &mut out.files)).unwrap_or_default();
            let inner = tnodes.iter().find(|n| n.key == "virtualhostconfig" && n.children.is_some()).and_then(|n| n.children.clone()).unwrap_or_else(|| tnodes.clone());
            let listeners: Vec<String> = list(ols_get(ch, "listeners").unwrap_or("")).into_iter().map(str::to_string).collect();
            for m in ch.iter().filter(|m| m.key == "member") {
                let name2 = m.value.trim();
                let none = Vec::new();
                let mine = m.children.as_ref().unwrap_or(&none);
                let dom = ols_get(mine, "vhdomain").unwrap_or(name2);
                let vh_root = ols_get(mine, "vhroot").or_else(|| ols_get(&tnodes, "vhroot")).unwrap_or(name2);
                let mut v = build(name2, vh_root, &inner, &nd.file, m.line, dom);
                v.names = list(&format!("{dom},{}", ols_get(mine, "vhaliases").unwrap_or(""))).into_iter().map(host_name).collect();
                let key = format!("{name}/{name2}");
                templates.push((key.clone(), listeners.clone()));
                put(key, v, &mut order, &mut vhosts);
            }
        }
    }
    // `args`: the value there now, nothing when the access list has no `allow` line; then the place is the block's first line
    let place = |kind, nd: &Ols, line: usize, value: Option<&String>| Edit { kind, file: nd.file.clone(), start: line - 1, end: line, args: value.into_iter().cloned().collect(), active: true, ..Default::default() };
    for nd in &top {
        match (nd.key.as_str(), &nd.children) {
            ("useipinproxyheader", None) => out.edits.push(place("realip", nd, nd.line, Some(&nd.value))),
            ("accesscontrol", Some(ch)) => {
                let allow = ch.iter().find(|c| c.key == "allow");
                out.edits.push(place("access", nd, allow.map_or(nd.line, |a| a.line), allow.map(|a| &a.value)));
            }
            _ => {}
        }
        let (Some(ch), "listener") = (&nd.children, nd.key.as_str()) else { continue };
        let Some(address) = ch.iter().find(|c| c.key == "address" && c.children.is_none()) else { continue };
        if address.value.to_lowercase().starts_with("uds:") {
            continue;
        }
        out.edits.push(place("listen", nd, address.line, Some(&address.value)));
        let (addr, port) = split_addr(&address.value, None);
        let ssl = ols_get(ch, "secure") == Some("1");
        let mut used: Vec<(String, String)> = ch.iter().filter(|c| c.key == "map").map(|c| c.value.split_once(' ').map_or((c.value.clone(), String::new()), |(a, b)| (a.to_string(), b.to_string()))).collect();
        // a template's members are served by the listeners the template names
        used.extend(order.iter().filter(|k| templates.iter().any(|(t, ls)| t == *k && ls.iter().any(|l| l == &nd.value))).map(|k| (k.clone(), String::new())));
        for (vn, doms) in used {
            let Some(v) = vhosts.get_mut(&vn) else { continue };
            v.listen.push(Listen { addr: addr.clone(), port, ssl });
            let names: Vec<String> = list(doms.trim()).into_iter().map(host_name).collect();
            v.default = v.default || names.iter().any(|d| d == "*");
            v.names.extend(names.into_iter().filter(|d| d != "*"));
            if ssl {
                v.cert = v.cert.take().or_else(|| ols_get(ch, "certfile").and_then(|p| path(p, &[("SERVER_ROOT", &home)])));
                v.key = v.key.take().or_else(|| ols_get(ch, "keyfile").and_then(|p| path(p, &[("SERVER_ROOT", &home)])));
            }
        }
    }
    for k in order {
        let Some(mut v) = vhosts.remove(&k) else { continue };
        unique(&mut v.names);
        if !v.listen.iter().any(|x| x.ssl) {
            (v.cert, v.key) = (None, None);
        }
        if !v.listen.is_empty() {
            out.vhosts.push(v);
        }
    }
    out
}

// ---------------- LiteSpeed Enterprise (its own XML) ----------------

fn litespeed_vhosts(root: &str, conf: &str) -> Parsed {
    let home = dirname(&dirname(conf));
    let mut out = Parsed::default();
    out.files.insert(conf.to_string());
    let path = |v: &str, vars: &[(&str, &str)]| -> Option<String> {
        let mut v = v.to_string();
        for (k, x) in vars {
            v = v.replace(&format!("${k}"), x);
        }
        (!v.is_empty() && !v.contains('$')).then(|| normpath(&join(&home, &v)))
    };
    fn child_text<'a>(n: roxmltree::Node<'a, 'a>, path: &str) -> &'a str {
        let mut cur = Some(n);
        for part in path.split('/') {
            cur = cur.and_then(|c| c.children().find(|x| x.has_tag_name(part)));
        }
        cur.and_then(|c| c.text()).unwrap_or("").trim()
    }
    let Some(text) = read(root, conf) else { return out };
    out.files.insert(real(root, conf));
    let doc = match roxmltree::Document::parse(&text) {
        Ok(d) => d,
        Err(e) => {
            out.problems.insert(format!("{conf}: {e}"));
            return out;
        }
    };
    let mut order: Vec<String> = Vec::new();
    let mut vhosts: HashMap<String, Vhost> = HashMap::new();
    for vh in doc.descendants().filter(|n| n.has_tag_name("virtualHost")) {
        let name = child_text(vh, "name");
        let wanted_root = Some(child_text(vh, "vhRoot")).filter(|r| !r.is_empty()).unwrap_or(name);
        let vh_root = path(wanted_root, &[("SERVER_ROOT", &home), ("VH_NAME", name)]).unwrap_or_else(|| home.clone());
        let vars = [("SERVER_ROOT", home.as_str()), ("VH_NAME", name), ("VH_ROOT", vh_root.as_str())];
        let cf = path(child_text(vh, "configFile"), &vars);
        let mut v = Vhost::at(cf.as_deref().unwrap_or(conf), 1);
        if let Some(cf) = &cf {
            if let Some(body) = read(root, cf) {
                out.files.insert(real(root, cf));
                match roxmltree::Document::parse(&body) {
                    Ok(c) => {
                        let r = c.root_element();
                        v.docroot = path(child_text(r, "docRoot"), &vars);
                        v.cert = path(child_text(r, "vhssl/certFile"), &vars);
                        v.key = path(child_text(r, "vhssl/keyFile"), &vars);
                    }
                    Err(e) => {
                        out.problems.insert(format!("{cf}: {e}"));
                    }
                }
            }
        }
        if !vhosts.contains_key(name) {
            order.push(name.to_string());
        }
        vhosts.insert(name.to_string(), v);
    }
    for ls in doc.descendants().filter(|n| n.has_tag_name("listener")) {
        let address = Some(child_text(ls, "address")).filter(|a| !a.is_empty()).unwrap_or("*");
        let (addr, port) = split_addr(address, None);
        let ssl = child_text(ls, "secure") == "1";
        for m in ls.descendants().filter(|n| n.has_tag_name("vhostMap")) {
            let Some(v) = vhosts.get_mut(child_text(m, "vhost")) else { continue };
            v.listen.push(Listen { addr: addr.clone(), port, ssl });
            let names: Vec<String> = list(child_text(m, "domain")).into_iter().map(host_name).collect();
            v.default = v.default || names.iter().any(|d| d == "*");
            for d in names {
                if d != "*" && !v.names.contains(&d) {
                    v.names.push(d);
                }
            }
            if ssl {
                v.cert = v.cert.take().or_else(|| path(child_text(ls, "certFile"), &[("SERVER_ROOT", &home)]));
                v.key = v.key.take().or_else(|| path(child_text(ls, "keyFile"), &[("SERVER_ROOT", &home)]));
            }
        }
    }
    out.vhosts = order.into_iter().filter_map(|k| vhosts.remove(&k)).filter(|v| !v.listen.is_empty()).collect();
    out
}

// ---------------- the web server ----------------

#[derive(Debug, Clone)]
pub struct Web {
    pub kind: &'static str,
    pub name: &'static str,
    pub version: Option<String>,
    pub layout: &'static str,
    pub config: String,
    pub server_root: &'static str,
    pub running: bool,
}

/// The process family of a web server kind, and of a process name.
fn family(kind: &str) -> &str {
    if kind.contains("litespeed") { "lsws" } else { kind }
}

/// Whether this process belongs to a web server of this kind.
pub(crate) fn runs(kind: &str, comm: &str) -> bool {
    family_of_process(comm) == Some(family(kind))
}

fn family_of_process(comm: &str) -> Option<&'static str> {
    match comm {
        "httpd" | "apache2" => Some("apache"),
        "nginx" => Some("nginx"),
        "litespeed" | "openlitespeed" | "lshttpd" => Some("lsws"),
        _ => None,
    }
}

fn web_servers(root: &str) -> Vec<Web> {
    static LOADS_APACHE: LazyLock<Regex> = LazyLock::new(|| rx(r"<loadApacheConf>\s*(\d)"));
    static APACHE_FILE: LazyLock<Regex> = LazyLock::new(|| rx(r"<apacheConfFile>\s*([^<\s]+)"));
    let mut out = Vec::new();
    let version = || read(root, &format!("{LSWS}/VERSION")).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let web = |kind, name, layout, config: String, server_root, version| Web { kind, name, version, layout, config, server_root, running: false };
    let (ols, lsws) = (format!("{LSWS}/conf/httpd_config.conf"), format!("{LSWS}/conf/httpd_config.xml"));
    if exists(root, &ols) && exists(root, &format!("{LSWS}/bin/openlitespeed")) {
        out.push(web("openlitespeed", "OpenLiteSpeed", "native", ols, LSWS, version()));
    } else if exists(root, &lsws) {
        let x = read(root, &lsws).unwrap_or_default();
        let apache = (LOADS_APACHE.captures(&x).is_some_and(|m| &m[1] == "1")).then(|| APACHE_FILE.captures(&x).map(|m| m[1].to_string())).flatten();
        let layout = match &apache {
            None => "native",
            Some(_) if exists(root, "/usr/local/cpanel/version") => "cpanel",
            Some(_) => "apacheconf",
        };
        out.push(web("litespeed", "LiteSpeed Enterprise", layout, apache.unwrap_or(lsws), LSWS, version()));
    }
    if exists(root, "/etc/nginx/nginx.conf") {
        out.push(web("nginx", "nginx", "native", "/etc/nginx/nginx.conf".into(), "/etc/nginx", None));
    }
    for (conf, layout) in [("/etc/apache2/apache2.conf", "debian"), ("/etc/httpd/conf/httpd.conf", "rhel"), ("/etc/apache2/conf/httpd.conf", "cpanel")] {
        if exists(root, conf) {
            out.push(web("apache", "Apache", layout, conf.into(), if layout == "rhel" { "/etc/httpd" } else { "/etc/apache2" }, None));
            break;
        }
    }
    out
}

/// The web server that serves the sites: the one holding 80/443, else one that runs, else the first installed.
fn active_web_with(root: &str, rows: Option<&[Listener]>) -> Option<Web> {
    let mut ws = web_servers(root);
    let running: HashSet<&'static str> = comms(root).values().filter_map(|c| family_of_process(c)).collect();
    for w in &mut ws {
        w.running = running.contains(family(w.kind));
    }
    for port in [80u16, 443] {
        let Some(rows) = rows else { break };
        let owner = rows.iter().filter(|r| r.port == port).find_map(|r| r.process.as_deref());
        if let Some(fam) = owner.and_then(family_of_process) {
            if let Some(w) = ws.iter().find(|w| family(w.kind) == fam) {
                return Some(w.clone());
            }
        }
    }
    ws.iter().find(|w| w.running).or(ws.first()).cloned()
}

pub fn active_web(root: &str) -> Option<Web> {
    active_web_with(root, None)
}

pub fn vhosts_of(web: &Web, root: &str) -> Parsed {
    static OFFSET: LazyLock<Regex> = LazyLock::new(|| rx(r"<apachePortOffset>\s*(\d+)"));
    match (web.kind, web.layout) {
        ("nginx", _) => nginx_vhosts(root, &web.config),
        ("openlitespeed", _) => openlitespeed_vhosts(root, &web.config),
        ("litespeed", "native") => litespeed_vhosts(root, &web.config),
        ("litespeed", _) => {
            let xml = read(root, &format!("{LSWS}/conf/httpd_config.xml")).unwrap_or_default();
            let offset = OFFSET.captures(&xml).and_then(|m| m[1].parse().ok()).unwrap_or(0);
            apache_vhosts(root, &web.config, None, true, offset)
        }
        _ => apache_vhosts(root, &web.config, Some(web.server_root), false, 0),
    }
}

/// host name → folder; `www.` is left off, and a site served through a proxy has no folder here.
pub fn site_hosts(vhosts: &[Vhost]) -> Vec<(String, Option<String>)> {
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    for v in vhosts {
        for n in &v.names {
            let n = n.strip_prefix("www.").unwrap_or(n);
            let folder = if v.proxied { None } else { v.docroot.clone() };
            match out.iter_mut().find(|x| x.0 == n) {
                Some(x) if x.1.is_none() => x.1 = folder,
                Some(_) => {}
                None => out.push((n.to_string(), folder)),
            }
        }
    }
    out
}

// ---------------- HAProxy, system log, security ----------------

/// From haproxy.cfg: the sections that bind 80/443 and their servers, the admin socket, the user, the proxy names.
fn haproxy_cfg(text: &str) -> serde_json::Map<String, Value> {
    static SECTION: LazyLock<Regex> = LazyLock::new(|| rx(r"^(global|defaults|frontend|backend|listen)\b\s*(\S*)"));
    static WORD: LazyLock<Regex> = LazyLock::new(|| rx(r"^\w"));
    static BLANKS: LazyLock<Regex> = LazyLock::new(|| rx(r"\s+"));
    static ADMIN: LazyLock<Regex> = LazyLock::new(|| rx(r"\blevel admin\b"));
    struct Sec {
        kind: String,
        name: String,
        lines: Vec<String>,
    }
    let mut secs: Vec<Sec> = Vec::new();
    let mut open = false;
    for ln in text.lines() {
        let s = ln.split('#').next().unwrap_or("").trim();
        if s.is_empty() {
            continue;
        }
        let indented = ln.chars().next().is_some_and(char::is_whitespace);
        if let Some(m) = (!indented).then(|| SECTION.captures(s)).flatten() {
            secs.push(Sec { kind: m[1].to_string(), name: m[2].to_string(), lines: Vec::new() });
            open = true;
        } else if WORD.is_match(ln) {
            open = false;
        } else if open {
            if let Some(cur) = secs.last_mut() {
                cur.lines.push(s.to_string());
            }
        }
    }
    let mut servers: HashMap<&str, Vec<&str>> = HashMap::new();
    for s in secs.iter().filter(|s| matches!(s.kind.as_str(), "backend" | "listen")) {
        servers.insert(&s.name, s.lines.iter().filter(|l| l.starts_with("server ")).filter_map(|l| l.split_whitespace().nth(2)).collect());
    }
    let mut back = serde_json::Map::new();
    for s in secs.iter().filter(|s| matches!(s.kind.as_str(), "frontend" | "listen")) {
        let binds = s.lines.iter().filter(|l| l.starts_with("bind ")).cloned().collect::<Vec<_>>().join(" ");
        let target = s.lines.iter().filter(|l| l.starts_with("default_backend ")).find_map(|l| l.split_whitespace().nth(1)).unwrap_or(&s.name);
        for port in ["80", "443"] {
            if rx(&format!(r":{port}\b")).is_match(&binds) {
                back.insert(port.into(), json!(servers.get(target).cloned().unwrap_or_default()));
            }
        }
    }
    let global: Vec<&String> = secs.iter().filter(|s| s.kind == "global").flat_map(|s| &s.lines).collect();
    let socket = global.iter().find_map(|l| {
        let l = BLANKS.replace_all(l, " ");
        let path = l.strip_prefix("stats socket ")?.split(' ').next().filter(|p| p.starts_with('/'))?.to_string();
        ADMIN.is_match(&l[("stats socket ".len() + path.len())..]).then_some(path)
    });
    let val = |k: &str| global.iter().find_map(|l| {
        let mut w = l.split_whitespace();
        (w.next() == Some(k)).then(|| w.next().map(str::to_string)).flatten()
    });
    let proxies: Vec<&str> = secs.iter().filter(|s| matches!(s.kind.as_str(), "frontend" | "backend" | "listen")).map(|s| s.name.as_str()).collect();
    let Value::Object(m) = json!({"backends": back, "socket": socket, "user": val("user"), "group": val("group"), "chroot": val("chroot"), "proxies": proxies, "serverperimeter": text.contains("HPM-DECISION")}) else { unreachable!() };
    m
}

fn haproxy(root: &str, rows: &[Listener]) -> Value {
    static VERSION: LazyLock<Regex> = LazyLock::new(|| rx(r"(?:HA-?Proxy) version (\d+\.\d+(?:\.\d+)?)"));
    static HAS_HAPROXY: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^haproxy:"));
    let exe = which(root, "haproxy");
    let text = read(root, "/etc/haproxy/haproxy.cfg");
    if exe.is_none() && text.is_none() {
        return Value::Null;
    }
    let (mut version, mut lua) = (None, None);
    if let (Some(exe), true) = (&exe, live(root)) {
        let o = out_of(&[exe, "-vv"]);
        version = VERSION.captures(&o).map(|m| m[1].to_string());
        lua = Some(o.contains("Built with Lua"));
    }
    let mut out = json!({
        "installed": exe.is_some(), "version": version, "lua": lua, "cfg": text.is_some().then_some("/etc/haproxy/haproxy.cfg"),
        "cfg_dir": exists(root, "/etc/haproxy/conf.d").then_some("/etc/haproxy/conf.d"),
    });
    for (k, v) in haproxy_cfg(text.as_deref().unwrap_or("")) {
        out[k] = v;
    }
    let known = |file: &str| HAS_HAPROXY.is_match(&read(root, file).unwrap_or_default()).then_some("haproxy");
    if out["user"].is_null() {
        out["user"] = json!(known("/etc/passwd"));
    }
    if out["group"].is_null() {
        out["group"] = json!(known("/etc/group"));
    }
    out["owns"] = json!([80u16, 443].into_iter().filter(|p| rows.iter().filter(|r| r.port == *p).find_map(|r| r.process.as_deref()) == Some("haproxy")).collect::<Vec<_>>());
    out
}

/// rsyslog / syslog-ng / journald, and the file that opens the UDP 514 input.
pub(crate) fn syslog(root: &str, names: &HashSet<String>) -> Value {
    static COMMENT: LazyLock<Regex> = LazyLock::new(|| rx(r"^\s*#"));
    static IMUDP: LazyLock<Regex> = LazyLock::new(|| rx(r#"(?m)load\s*=\s*"imudp"|^\s*\$ModLoad\s+imudp"#));
    static INPUT: LazyLock<Regex> = LazyLock::new(|| rx(r#"input\s*\(([^)]*type\s*=\s*"imudp"[^)]*)\)"#));
    static PORT: LazyLock<Regex> = LazyLock::new(|| rx(r#"port\s*=\s*"514""#));
    static OLD_STYLE: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^\s*\$UDPServerRun\s+514\b"));
    static RULESET: LazyLock<Regex> = LazyLock::new(|| rx(r#"ruleset\s*=\s*"([^"]+)""#));
    static LOG_TO: LazyLock<Regex> = LazyLock::new(|| rx(r"(/var/log/haproxy\S*?\.log)\b"));
    let mut out = json!({"daemon": "journald", "running": true, "udp514": null, "imudp": null, "log_to": null});
    if which(root, "rsyslogd").is_some() {
        out["daemon"] = "rsyslog".into();
        out["running"] = (names.contains("rsyslogd") || names.contains("in:imuxsock")).into();
        let mut files = vec!["/etc/rsyslog.conf".to_string()];
        files.extend(expand(root, "/etc/rsyslog.d/*.conf"));
        for p in files {
            let text = read(root, &p).unwrap_or_default().lines().filter(|l| !COMMENT.is_match(l)).collect::<Vec<_>>().join("\n");
            if IMUDP.is_match(&text) {
                out["imudp"] = p.clone().into();
            }
            let input = INPUT.captures(&text);
            if input.as_ref().is_some_and(|m| PORT.is_match(&m[1])) || OLD_STYLE.is_match(&text) {
                out["udp514"] = p.clone().into();
                let ruleset = input.as_ref().and_then(|m| RULESET.captures(&m[1]).map(|r| r[1].to_string()));
                let body = match &ruleset {
                    // the rules of the input's own ruleset, when it has one
                    Some(rs) => text.find(&format!("ruleset(name=\"{rs}\"")).map_or_else(|| text.chars().last().map(String::from).unwrap_or_default(), |i| text[i..].to_string()),
                    None => text.clone(),
                };
                out["log_to"] = json!(LOG_TO.captures(&body).map(|m| m[1].to_string()));
            }
        }
    } else if which(root, "syslog-ng").is_some() {
        out["daemon"] = "syslog-ng".into();
        out["running"] = names.contains("syslog-ng").into();
    }
    out
}

fn firewall(root: &str, names: &HashSet<String>) -> Option<&'static str> {
    static UFW_ON: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^ENABLED=yes"));
    if exists(root, "/etc/csf/csf.conf") && !exists(root, "/etc/csf/csf.disable") {
        Some("csf")
    } else if UFW_ON.is_match(&read(root, "/etc/ufw/ufw.conf").unwrap_or_default()) {
        Some("ufw")
    } else if names.contains("firewalld") {
        Some("firewalld")
    } else {
        None
    }
}

fn security(root: &str) -> Value {
    let get = |p: &str| read(root, p).unwrap_or_default().trim().to_string();
    let selinux = match get("/sys/fs/selinux/enforce").as_str() {
        "1" => "enforcing",
        "0" => "permissive",
        _ => "disabled",
    };
    json!({"selinux": selinux, "apparmor": get("/sys/module/apparmor/parameters/enabled") == "Y"})
}

/// Let's Encrypt: the names with a live certificate and how they are renewed.
pub(crate) fn letsencrypt(root: &str) -> (Vec<String>, BTreeSet<String>) {
    static AUTH: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^authenticator\s*=\s*(\S+)"));
    let names = expand(root, "/etc/letsencrypt/live/*/fullchain.pem").iter().filter_map(|p| p.rsplit('/').nth(1).map(str::to_string)).collect();
    let how = expand(root, "/etc/letsencrypt/renewal/*.conf").iter().filter_map(|p| AUTH.captures(&read(root, p)?).map(|m| m[1].to_string())).collect();
    (names, how)
}

fn web_version(w: &Web) -> Option<String> {
    static VERSION: LazyLock<Regex> = LazyLock::new(|| rx(r"(?:Apache|nginx)/(\S+)"));
    let exe = match (w.kind, w.layout) {
        ("apache", "debian") => "/usr/sbin/apache2",
        ("apache", _) => "/usr/sbin/httpd",
        ("nginx", _) => "/usr/sbin/nginx",
        _ => return None,
    };
    VERSION.captures(&out_of(&[exe, "-v"])).map(|m| m[1].to_string())
}

/// A readable summary of what `detect` found: (title, value) lines.
pub fn summary(d: &Value, hosts: usize) -> Vec<(&'static str, String)> {
    let text = |v: &Value| v.as_str().unwrap_or("").to_string();
    let (w, h, p) = (&d["web"], &d["haproxy"], &d["panel"]);
    let mut rows = vec![
        ("System", text(&d["os"]["name"])),
        ("Control panel", if p.is_null() { "none".into() } else { format!("{} {}", text(&p["name"]), text(&p["version"])) }),
        ("Web server", if w.is_null() { "none".into() } else { format!("{} {}{}", text(&w["name"]), text(&w["version"]), if w["running"] == true { "" } else { " (not running)" }) }),
        (
            "HAProxy",
            if h["installed"] == true {
                let lua = match h["lua"].as_bool() {
                    Some(true) => "Lua",
                    Some(false) => "no Lua",
                    None => "Lua unknown",
                };
                format!("{}, {lua}", h["version"].as_str().unwrap_or("version unknown"))
            } else {
                "not installed".into()
            },
        ),
    ];
    for (title, port) in [("Port 80", "80"), ("Port 443", "443")] {
        let o = &d["ports"][port];
        rows.push((title, if o.is_null() { "free".into() } else { o["process"].as_str().unwrap_or("in use (run as root to see by what)").to_string() }));
    }
    rows.push(("Virtual hosts", format!("{}, {hosts} host names", d["vhosts"].as_array().map_or(0, Vec::len))));
    rows.push(("System log", text(&d["syslog"]["daemon"])));
    rows.push(("Firewall", d["firewall"].as_str().unwrap_or("none found").to_string()));
    rows.push(("SELinux", text(&d["security"]["selinux"])));
    rows.into_iter().map(|(k, v)| (k, v.trim().to_string())).collect()
}

/// `serverperimeter detect [--json | --firewall] [--root DIR]`: prints what this server runs and changes nothing.
/// `--firewall`: only the name of the active firewall, for the installer.
pub fn command(args: &[String]) -> i32 {
    let root = args.iter().position(|a| a == "--root").and_then(|i| args.get(i + 1)).map_or("/", String::as_str);
    if args.iter().any(|a| a == "--firewall") {
        println!("{}", firewall(root, &comms(root).into_values().collect()).unwrap_or(""));
        return 0;
    }
    let (mut d, parsed) = detect(root);
    if args.iter().any(|a| a == "--json") {
        if let Some(m) = d.as_object_mut() {
            m.remove("files");
        }
        println!("{}", serde_json::to_string_pretty(&d).unwrap_or_default());
    } else {
        for (k, v) in summary(&d, site_hosts(&parsed.vhosts).len()) {
            println!("{k:<14} {v}");
        }
        for p in &parsed.problems {
            println!("Note: {p}");
        }
    }
    0
}

/// Everything at once, as the setup screen and the `detect` command show it.
pub fn detect(root: &str) -> (Value, Parsed) {
    let rows = listening(root);
    let names: HashSet<String> = comms(root).into_values().collect();
    let mut web = active_web_with(root, Some(&rows));
    let mut parsed = Parsed::default();
    let mut web_json = Value::Null;
    if let Some(w) = &mut web {
        if w.version.is_none() && live(root) {
            w.version = web_version(w);
        }
        parsed = vhosts_of(w, root);
        let ports: BTreeSet<u16> = rows.iter().filter(|r| r.process.as_deref().and_then(family_of_process) == Some(family(w.kind))).map(|r| r.port).collect();
        let others: Vec<&str> = web_servers(root).iter().filter(|o| o.kind != w.kind).map(|o| o.name).collect();
        web_json = json!({
            "kind": w.kind, "name": w.name, "version": w.version, "layout": w.layout, "config": w.config, "server_root": w.server_root,
            "running": w.running, "ports": ports, "others": others,
        });
    }
    let (le_names, le_how) = letsencrypt(root);
    let pairs: BTreeSet<(&str, &str)> = parsed.vhosts.iter().filter_map(|v| Some((v.cert.as_deref()?, v.key.as_deref()?))).collect();
    let pairs: Vec<Value> = pairs.into_iter().map(|(c, k)| json!({"cert": c, "key": k})).collect();
    let all_ports: BTreeSet<u16> = rows.iter().map(|r| r.port).collect();
    let out = json!({
        "os": os_info(root), "init": init_system(root), "panel": panel(root), "web": web_json,
        "ports": {"80": port_owner(&rows, 80), "443": port_owner(&rows, 443)}, "listening": all_ports,
        "haproxy": haproxy(root, &rows), "syslog": syslog(root, &names), "firewall": firewall(root, &names), "security": security(root),
        "certs": {"cpanel": exists(root, CPANEL_TLS).then_some(CPANEL_TLS), "letsencrypt": le_names, "authenticators": le_how, "pairs": pairs},
        "ipv6": read(root, "/proc/net/if_inet6").is_some_and(|t| !t.is_empty()),
        "vhosts": parsed.vhosts.iter().map(Vhost::json).collect::<Vec<_>>(), "problems": parsed.problems, "files": parsed.files,
    });
    (out, parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_and_names() {
        assert_eq!(split_addr("*:80", None), ("*".into(), Some(80)));
        assert_eq!(split_addr("[::]:443", None), ("[::]".into(), Some(443)));
        assert_eq!(split_addr("1.2.3.4", Some(80)), ("1.2.3.4".into(), Some(80)));
        assert_eq!(split_addr("8080", None), ("*".into(), Some(8080)));
        assert_eq!(split_addr("_default_:*", None), ("*".into(), None));
        assert_eq!(split_addr("[ANY]:80", None), ("[::]".into(), Some(80)));
        assert_eq!((host_name(" Shop.Example:8443 "), host_name(".example.com"), host_name("https://a.example.")), ("shop.example".into(), "*.example.com".into(), "a.example".into()));
        assert_eq!(kernel_addr("0100007F:1B39"), Some(("127.0.0.1".into(), 6969)));
        assert_eq!(kernel_addr("00000000000000000000000000000000:01BB"), Some(("::".into(), 443)));
        assert_eq!(shell_words(r#"ServerAlias "a b" c\ d 'e'"#), Some(vec!["ServerAlias".into(), "a b".into(), "c d".into(), "e".into()]));
        assert_eq!(shell_words(r#"x "open"#), None);
        assert_eq!((normpath("/a/./b/../c//d"), normpath("a/../../b")), ("/a/c/d".into(), "../b".into()));
    }

    #[test]
    fn a_file_keeps_its_bytes() {
        for b in [&b"plain \xc3\xbc"[..], b"latin \xfc\xe4 \xc3", "private \u{10ffff} \u{10ff80}".as_bytes(), b"\xff\xfe\x00"] {
            let t = decode(b.to_vec());
            assert_eq!(encode(&t), b, "{t:?}");
        }
    }

    #[test]
    fn haproxy_configuration() {
        let m = haproxy_cfg("global\n    user haproxy\n    stats socket /run/h.sock mode 600   level admin\n    stats socket /run/ro.sock\ndefaults\n    mode http\nfrontend fe\n    bind :80\n    bind :443 ssl crt /x\n    # BEGIN HPM-DECISION fe\n    default_backend web\nbackend web\n    server a 127.0.0.1:8080 check\n    server b 127.0.0.1:8081\nlisten stats\n    bind :8404\n");
        assert_eq!(m["backends"], json!({"80": ["127.0.0.1:8080", "127.0.0.1:8081"], "443": ["127.0.0.1:8080", "127.0.0.1:8081"]}));
        assert_eq!((m["socket"].as_str(), m["user"].as_str(), m["group"].is_null(), m["serverperimeter"].as_bool()), (Some("/run/h.sock"), Some("haproxy"), true, Some(true)));
        assert_eq!(m["proxies"], json!(["fe", "web", "stats"]));
    }

}
