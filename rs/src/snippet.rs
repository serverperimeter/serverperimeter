//! Fills in the HAProxy templates of `deploy/haproxy` and, on request, merges them into haproxy.cfg
//! (`serverperimeter snippet …`). Paths and ports come from the panel's configuration.
//!
//! Everything a merge adds stands between marker lines, and a line it replaces is kept as a comment, so `remove` gives
//! back the file it started from. HAProxy checks a new text before it takes the place of the old one, and is never
//! reloaded here.

use crate::config::Config;
use crate::webstack::{at, detect, dirname, live, out_of, rx, which};
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::LazyLock;

const USAGE: &str = "Fills in the HAProxy templates and, on request, merges them into haproxy.cfg.

    serverperimeter snippet socket                 admin-level stats socket path found in haproxy.cfg (empty if none)
    serverperimeter snippet render <dir>           writes the filled-in snippets, hpm.lua and an example config to <dir>
    serverperimeter snippet blocks <frontend ...>  the same as JSON, for a program that keeps haproxy.cfg itself (OPNsense)
    serverperimeter snippet files                  creates the files HAProxy needs if they are missing: the map directory with
                                              empty maps, challenge.html, hpm.lua, country/ASN maps, Cloudflare addresses
    serverperimeter snippet apply [frontend ...]   merges into haproxy.cfg (default: every HTTP frontend) if `haproxy -c`
                                              accepts the result; keeps a copy of the old file; never reloads HAProxy
    serverperimeter snippet remove                 takes the merged blocks out again, with the same check";

const PORT_PAIRS: [(u16, u16); 5] = [(9080, 9443), (8080, 8443), (10080, 10443), (18080, 18443), (28080, 28443)];
const SYSLOG: &str = "127.0.0.1:514";
/// The time of a request in UTC. On Linux HAProxy itself is started with TZ=UTC, which OPNsense gives no way to do.
const TIME: &str = if cfg!(target_os = "freebsd") { "%[request_date(ms),ms_utime(%d/%b/%Y:%H:%M:%S.%3N)]" } else { "%tr" };
/// Written later by the panel (rate limit exemptions, URL protection); the first configuration does not name them.
const LATER_MAPS: [&str; 6] = ["rl_exempt", "url_rl", "url_rlw", "url_rln", "url_rla", "url_rls"];
/// Starts a line of a merged frontend that ours replaces; `unmerge` puts the line back.
const OFF: &str = "# serverperimeter-off: ";
const BEGIN: &str = "# BEGIN SERVERPERIMETER";
const END: &str = "# END SERVERPERIMETER";

// ---------------- templates ----------------

pub fn lua_path(cfg: &Config) -> String {
    let beside = if cfg!(target_os = "freebsd") { cfg.get("map_dir").trim_end_matches('/') } else { cfg.get("haproxy_cfg") };
    Path::new(&dirname(beside)).join("hpm.lua").to_string_lossy().into_owned()
}

fn haproxy_bin() -> String {
    which("/", "haproxy").unwrap_or_else(|| "haproxy".into())
}

/// HAProxy 3.1 and newer warn on every start unless this is set before lua-load. hpm.lua registers an action and a
/// service only, no fetch or converter that returns a boolean, so both values behave the same; `normal` is the fixed
/// one. `version`: what `haproxy -v` prints.
fn lua_tune(version: &str) -> &'static str {
    static VERSION: LazyLock<Regex> = LazyLock::new(|| rx(r"version (\d+)\.(\d+)"));
    let new = VERSION.captures(version).and_then(|m| Some((m[1].parse::<u32>().ok()?, m[2].parse::<u32>().ok()?))).is_some_and(|v| v >= (3, 1));
    if new { "    # Needed from HAProxy 3.1 on, before lua-load.\n    tune.lua.bool-sample-conversion normal\n" } else { "" }
}

fn template(cfg: &Config, name: &str) -> Result<String, String> {
    let path = cfg.base.join("deploy/haproxy").join(name);
    std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Replaces every match of `pattern` with what `with` makes of its first group.
fn replaced(text: &str, pattern: &Regex, with: impl Fn(&str) -> Result<String, String>) -> Result<String, String> {
    let (mut out, mut done) = (String::with_capacity(text.len()), 0);
    for m in pattern.captures_iter(text) {
        let whole = m.get_match();
        out.push_str(&text[done..whole.start()]);
        out.push_str(&with(&m[1])?);
        done = whole.end();
    }
    out.push_str(&text[done..]);
    Ok(out)
}

/// `tune`: what stands for @LUA_TUNE@.
fn fill_text(cfg: &Config, text: &str, tune: &str, extra: &[(&str, &str)]) -> Result<String, String> {
    static NAME: LazyLock<Regex> = LazyLock::new(|| rx(r"@([A-Z_]+)@"));
    replaced(text, &NAME, |name| {
        if let Some((_, v)) = extra.iter().find(|x| x.0 == name) {
            return Ok(v.to_string());
        }
        Ok(match name {
            "LUA_TUNE" => tune.into(),
            "MAP_DIR" => cfg.get("map_dir").trim_end_matches('/').into(),
            "GEOIP_MAP" => cfg.get("geoip_map").into(),
            "ASN_MAP" => cfg.get("asn_map").into(),
            "CF_IPS" => cfg.get("cloudflare_ips").into(),
            "CHALLENGE_PORT" => cfg.get("challenge_port").into(),
            "LUA" => lua_path(cfg),
            "STATS_SOCKET" => cfg.get("stats_socket").into(),
            "SYSLOG" => Some(cfg.get("log_listen")).filter(|a| !a.is_empty()).unwrap_or(SYSLOG).into(),
            "TIME" => TIME.into(),
            "CERT_DIR" => cfg.get("haproxy_certs").trim_end_matches('/').into(),
            _ => return Err(format!("no value for @{name}@")),
        })
    })
}

/// A template with its `@NAME@` places filled in; `extra` goes before the configuration.
pub fn fill(cfg: &Config, name: &str, extra: &[(&str, &str)]) -> Result<String, String> {
    let text = template(cfg, name)?;
    let tune = if text.contains("@LUA_TUNE@") { lua_tune(&out_of(&[&haproxy_bin(), "-v"])) } else { "" };
    fill_text(cfg, &text, tune, extra).map_err(|e| format!("{name}: {e}"))
}

pub fn rules(cfg: &Config, frontend: &str) -> Result<String, String> {
    fill(cfg, "frontend-rules.cfg.tpl", &[("FRONTEND", frontend)])
}

pub fn block(name: &str, body: &str) -> String {
    format!("    {BEGIN} {name}\n{}\n    {END} {name}", body.trim_end_matches('\n'))
}

/// Values of the example configuration: where the web server is, or will be after `serverperimeter front apply`; whether it
/// serves TLS; the user and group HAProxy runs as.
#[derive(Debug, Clone, PartialEq)]
pub struct Stack {
    pub user: String,
    pub group: String,
    pub http: Option<String>,
    pub https: Option<String>,
    pub tls: bool,
    pub ipv6: bool,
}

impl Default for Stack {
    fn default() -> Stack {
        Stack { user: "haproxy".into(), group: "haproxy".into(), http: None, https: None, tls: true, ipv6: true }
    }
}

fn listens(d: &Value) -> impl Iterator<Item = &Value> {
    d["vhosts"].as_array().into_iter().flatten().flat_map(|v| v["listen"].as_array().into_iter().flatten())
}

/// The stack for a detected server (`webstack::detect`). With no free port pair the addresses stay open; a caller that
/// cannot go on without them asks `free_ports` for the reason.
pub fn stack(d: &Value) -> Stack {
    let (h, web) = (&d["haproxy"], &d["web"]);
    let name = |k: &str| h[k].as_str().filter(|v| !v.is_empty()).unwrap_or("haproxy").to_string();
    let mut out = Stack { user: name("user"), group: name("group"), ipv6: d["ipv6"] == true, ..Stack::default() };
    if h["owns"].as_array().is_some_and(|o| !o.is_empty()) {
        let first = |port: &str| h["backends"][port][0].as_str().map(str::to_string);
        (out.http, out.https) = (first("80"), first("443"));
        return out;
    }
    if web.is_null() {
        return out;
    }
    let Ok((http, https)) = free_ports(d) else { return out };
    let mut addr = "127.0.0.1";
    if web["layout"] == "cpanel" {
        // cPanel binds its virtual hosts to the server's addresses; 0.0.0.0: the address the visitor connected to
        let ips: BTreeSet<&str> = listens(d).filter_map(|x| x["addr"].as_str()).filter(|a| a.starts_with(|c: char| c.is_ascii_digit()) && *a != "127.0.0.1").collect();
        addr = match ips.len() {
            0 => addr,
            1 => ips.first().copied().unwrap_or(addr),
            _ => "0.0.0.0",
        };
    }
    out.http = Some(format!("{addr}:{http}"));
    out.https = Some(format!("{addr}:{https}"));
    out.tls = !d["ports"]["443"].is_null() || listens(d).any(|x| x["ssl"] == true);
    out
}

/// The HTTP and HTTPS port the web server moves to.
pub fn free_ports(d: &Value) -> Result<(u16, u16), String> {
    let busy: HashSet<u64> = d["listening"].as_array().into_iter().flatten().filter_map(Value::as_u64).chain(listens(d).filter_map(|x| x["port"].as_u64())).collect();
    PORT_PAIRS.into_iter().find(|(a, b)| !busy.contains(&u64::from(*a)) && !busy.contains(&u64::from(*b))).ok_or_else(|| {
        let all: Vec<String> = PORT_PAIRS.iter().map(|(a, b)| format!("{a}/{b}")).collect();
        format!("none of these port pairs is free: {}", all.join(", "))
    })
}

/// A complete configuration for a server where HAProxy stands in front of the web server.
pub fn example(cfg: &Config, s: &Stack) -> Result<String, String> {
    static TLS_PART: LazyLock<Regex> = LazyLock::new(|| rx(r"(?s)# \{\{TLS\}\}\n.*?# \{\{/TLS\}\}\n\n"));
    static TLS_MARK: LazyLock<Regex> = LazyLock::new(|| rx(r"# \{\{/?TLS\}\}\n"));
    static BIND6: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^    bind :::.*\n"));
    static RULES: LazyLock<Regex> = LazyLock::new(|| rx(r"\{\{RULES (\w+)\}\}"));
    let here = "<backend-ip:port>";
    let https = format!("{} ssl verify none sni ssl_fc_sni", s.https.as_deref().unwrap_or(here));
    let mut text = fill(cfg, "example.cfg.tpl", &[("USER", &s.user), ("GROUP", &s.group), ("BACKEND_HTTP", s.http.as_deref().unwrap_or(here)), ("BACKEND_HTTPS", &https)])?;
    if !s.tls {
        text = TLS_PART.replace_all(&text, "").into_owned();
    }
    text = TLS_MARK.replace_all(&text, "").into_owned();
    if !s.ipv6 {
        text = BIND6.replace_all(&text, "").into_owned();
    }
    let text = text
        .replace("{{GLOBAL}}", fill(cfg, "global.cfg.tpl", &[])?.trim_end_matches('\n'))
        .replace("{{BACKENDS}}", fill(cfg, "backends.cfg.tpl", &[])?.trim_end_matches('\n'));
    replaced(&text, &RULES, |fe| Ok(rules(cfg, fe)?.trim_end_matches('\n').to_string()))
}

/// The admin-level stats socket of a haproxy.cfg.
fn find_socket(text: &str) -> Option<&str> {
    static SOCKET: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^\s*stats\s+socket\s+(/\S+)[^\n]*\blevel\s+admin\b"));
    SOCKET.captures(text)?.get(1).map(|m| m.as_str())
}

// ---------------- merge ----------------

/// The sections of a haproxy.cfg: (kind, name, first line, line after the last).
pub fn sections(lines: &[&str]) -> Vec<(String, String, usize, usize)> {
    static SECTION: LazyLock<Regex> = LazyLock::new(|| {
        rx(r"^(global|defaults|frontend|backend|listen|userlist|peers|resolvers|cache|program|ring|mailers|http-errors|fcgi-app|log-forward|crt-store|log-profile|traces)\b\s*(\S*)")
    });
    let mut out: Vec<(String, String, usize, usize)> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if let Some(m) = SECTION.captures(line) {
            if let Some(last) = out.last_mut() {
                last.3 = i;
            }
            out.push((m[1].to_string(), m[2].to_string(), i, lines.len()));
        }
    }
    out
}

/// haproxy.cfg with the panel's blocks in it, and the frontends they went into. `only`: the frontends to use, all HTTP
/// ones when empty. `global`: the filled-in global template.
fn merge(cfg: &Config, text: &str, only: &[&str], global: &str) -> Result<(String, Vec<String>), String> {
    static MODE: LazyLock<Regex> = LazyLock::new(|| rx(r"^mode\s+(tcp|http)\b"));
    static SOCKET: LazyLock<Regex> = LazyLock::new(|| rx(r"^\s*stats\s+socket\s+(\S+)"));
    static TO_BACKEND: LazyLock<Regex> = LazyLock::new(|| rx(r"^\s*(use_backend|default_backend)\b"));
    static LOGGING: LazyLock<Regex> = LazyLock::new(|| rx(r"^\s*(no\s+log\s*$|log\s|log-format\s|option\s+(httplog|tcplog|dontlognull|dontlog-normal)\b)"));
    if text.contains("HPM-DECISION") {
        return Err("haproxy.cfg already contains the panel's rules; nothing was changed (run `remove` first to start over)".into());
    }
    let lines: Vec<&str> = text.trim_end_matches('\n').split('\n').collect();
    let secs = sections(&lines);
    let globals: Vec<_> = secs.iter().filter(|s| s.0 == "global").collect();
    let Some(first_global) = globals.first() else { return Err("haproxy.cfg has no global section".into()) };

    let has_mode = |s: &(String, String, usize, usize), mode: &str| lines[s.2 + 1..s.3].iter().any(|l| MODE.captures(l.trim()).is_some_and(|m| &m[1] == mode));
    let tcp_default = secs.iter().any(|s| s.0 == "defaults" && has_mode(s, "tcp"));
    let http: Vec<_> = secs.iter().filter(|s| s.0 == "frontend" && !has_mode(s, "tcp") && (!tcp_default || has_mode(s, "http"))).collect();
    let missing: Vec<&str> = only.iter().copied().filter(|n| !http.iter().any(|s| s.1 == *n)).collect();
    if !missing.is_empty() {
        return Err(format!("no HTTP frontend named: {}", missing.join(", ")));
    }
    let chosen: Vec<_> = http.into_iter().filter(|s| only.is_empty() || only.contains(&s.1.as_str())).collect();
    if chosen.is_empty() {
        return Err("haproxy.cfg has no HTTP frontend (`listen` sections must be split into frontend + backend first)".into());
    }

    // line number → the blocks that follow it, and the lines ours replace
    let (mut after, mut off): (HashMap<usize, Vec<String>>, HashSet<usize>) = Default::default();
    let mut want: Vec<&str> = global.trim_end_matches('\n').split('\n').collect();
    if find_socket(text).is_some() {
        want.retain(|l| !l.contains("stats socket") && !l.contains("through this socket"));
    } else {
        // The package's sample configuration (EL) opens the same path without admin level. Two lines for one path leave
        // the socket with the rights of the last one, and the panel could not change a rule.
        let same = |i: &usize| SOCKET.captures(lines[*i]).is_some_and(|m| &m[1] == cfg.get("stats_socket"));
        off.extend(globals.iter().flat_map(|s| s.2 + 1..s.3).filter(same));
    }
    after.entry(first_global.2).or_default().push(block("GLOBAL", &want.join("\n")));
    for (_, name, start, end) in &chosen {
        let body = rules(cfg, name)?;
        // the last line is a use_backend: it has to follow all http-request rules
        let (body, to_panel) = body.trim_end_matches('\n').rsplit_once('\n').ok_or("frontend-rules.cfg.tpl: only one line")?;
        after.entry(*start).or_default().push(block(&format!("RULES {name}"), body));
        let own = (start + 1..*end).take_while(|i| !TO_BACKEND.is_match(lines[*i]));
        let last = own.filter(|i| !lines[*i].trim().is_empty()).last().unwrap_or(*start);
        after.entry(last).or_default().push(block(&format!("BACKEND {name}"), to_panel));
        off.extend((start + 1..*end).filter(|i| LOGGING.is_match(lines[*i])));
    }
    let mut out = String::with_capacity(text.len() + 32 * 1024);
    for (i, line) in lines.iter().enumerate() {
        if off.contains(&i) {
            let bare = line.trim_start();
            out.push_str(&line[..line.len() - bare.len()]);
            out.push_str(OFF);
            out.push_str(bare);
        } else {
            out.push_str(line);
        }
        out.push('\n');
        for b in after.remove(&i).unwrap_or_default() {
            out.push_str(&b);
            out.push('\n');
        }
    }
    let backends = fill(cfg, "backends.cfg.tpl", &[])?;
    out.push_str(&format!("\n{BEGIN} BACKENDS\n{}\n{END} BACKENDS\n", backends.trim_end_matches('\n')));
    Ok((out, chosen.into_iter().map(|s| s.1.clone()).collect()))
}

/// haproxy.cfg without the merged blocks and what the panel wrote into them since.
fn unmerge(text: &str) -> Result<String, String> {
    if !text.contains(BEGIN) {
        return Err("haproxy.cfg has no block added by this tool; blocks pasted by hand must be removed by hand".into());
    }
    let (mut out, mut until): (Vec<String>, Option<String>) = Default::default();
    for line in text.trim_end_matches('\n').split('\n') {
        let s = line.trim();
        if let Some(end) = &until {
            if s.starts_with(end.as_str()) {
                until = None;
            }
        } else if let Some(name) = s.strip_prefix(BEGIN) {
            until = Some(format!("{END}{name}"));
        } else if s.starts_with("# BEGIN HPM-URLGUARD-TABLES") {
            // added at the end of the file by the panel
            until = Some("# END HPM-URLGUARD-TABLES".into());
        } else if s.starts_with(OFF) {
            out.push(line.replacen(OFF, "", 1));
        } else {
            out.push(line.into());
        }
    }
    match until {
        Some(end) => Err(format!("missing line: {end}")),
        None => Ok(format!("{}\n", out.join("\n").trim_end_matches('\n'))),
    }
}

/// `haproxy -c` on a configuration file; `Err` is what it printed. Under a root other than "/" no program is run.
pub fn check(cfg: &Config, root: &str, path: &str) -> Result<(), String> {
    if !live(root) {
        return Ok(());
    }
    let mut cmd = std::process::Command::new(haproxy_bin());
    cmd.args(["-c", "-f", path]);
    if Path::new(cfg.get("haproxy_cfg_dir")).is_dir() {
        cmd.args(["-f", cfg.get("haproxy_cfg_dir")]);
    }
    let r = cmd.output().map_err(|e| format!("haproxy: {e}"))?;
    if r.status.success() {
        return Ok(());
    }
    let said = format!("{}{}", String::from_utf8_lossy(&r.stdout), String::from_utf8_lossy(&r.stderr));
    Err(if said.trim().is_empty() { format!("haproxy: {}", r.status) } else { said.trim().to_string() })
}

/// Checks the new text, then puts it in place of haproxy.cfg with the owner and permissions of the old file. Returns
/// where the copy of the old one is.
fn install(cfg: &Config, text: &str) -> Result<String, String> {
    let path = cfg.get("haproxy_cfg");
    let tmp = format!("{}/.serverperimeter-{}.cfg", dirname(path), std::process::id());
    let placed = place(cfg, path, &tmp, text);
    if placed.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    placed
}

fn place(cfg: &Config, path: &str, tmp: &str, text: &str) -> Result<String, String> {
    use std::os::unix::fs::MetadataExt;
    let new = |e: std::io::Error| format!("{tmp}: {e}");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(tmp).map_err(new)?;
    f.write_all(text.as_bytes()).and_then(|()| f.sync_all()).map_err(new)?;
    check(cfg, "/", tmp).map_err(|e| format!("haproxy -c rejected the result; haproxy.cfg was not changed:\n{e}"))?;
    let old = format!("{path}.serverperimeter-{}", jiff::Zoned::now().strftime("%Y%m%d-%H%M%S"));
    std::fs::copy(path, &old).map_err(|e| format!("{old}: {e}"))?;
    let meta = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    std::os::unix::fs::chown(tmp, Some(meta.uid()), Some(meta.gid())).map_err(new)?;
    std::fs::set_permissions(tmp, meta.permissions()).map_err(new)?;
    std::fs::rename(tmp, path).map_err(|e| format!("{path}: {e}"))?;
    Ok(old)
}

// ---------------- files ----------------

/// Creates the file unless it exists; true if it was created.
fn create(path: &str, text: &str) -> Result<bool, String> {
    let fail = |e: std::io::Error| format!("{path}: {e}");
    if Path::new(path).exists() {
        return Ok(false);
    }
    std::fs::create_dir_all(dirname(path)).map_err(fail)?;
    std::fs::write(path, text).map_err(fail)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).map_err(fail)?;
    Ok(true)
}

/// Creates a file under the root unless it exists, and says so unless `quiet`. A terminal that is gone does not stop
/// the work, here and in `files`: `serverperimeter front` goes on without one.
pub fn put(root: &str, path: &str, text: &str, quiet: bool) -> Result<(), String> {
    let full = at(root, path);
    if create(&full, text)? && !quiet {
        let _ = writeln!(std::io::stdout(), "created {full}");
    }
    Ok(())
}

/// Creates what the configuration refers to: HAProxy does not start when one of these files is missing.
pub fn files(cfg: &Config, root: &str) -> Result<(), String> {
    let dir = cfg.get("map_dir").trim_end_matches('/');
    let named = rx(&format!(r"{}/(\w+)\.map", regex::escape(dir)));
    let text = rules(cfg, "x")?;
    let names: BTreeSet<&str> = named.captures_iter(&text).filter_map(|m| m.get(1)).map(|m| m.as_str()).chain(LATER_MAPS).collect();
    let mut made = 0;
    for n in names {
        made += usize::from(create(&at(root, &format!("{dir}/{n}.map")), "")?);
    }
    if made > 0 {
        let _ = writeln!(std::io::stdout(), "created {made} empty map files in {dir}");
    }
    put(root, &format!("{dir}/challenge.html"), &template(cfg, "challenge.html")?, false)?;
    put(root, cfg.get("cloudflare_ips"), &template(cfg, "cf_ips.txt")?, false)?;
    put(root, &lua_path(cfg), &fill(cfg, "hpm.lua.tpl", &[])?, false)?;
    // empty until `serverperimeter geoip` runs: the country shows as "--"
    for k in ["geoip_map", "asn_map", "asn_names"] {
        put(root, cfg.get(k), "", false)?;
    }
    Ok(())
}

fn render(cfg: &Config, dir: &str) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{dir}: {e}"))?;
    for (name, text) in [
        ("1-global.cfg", fill(cfg, "global.cfg.tpl", &[])?),
        ("2-frontend-fe_http.cfg", rules(cfg, "fe_http")?),
        ("2-frontend-fe_https.cfg", rules(cfg, "fe_https")?),
        ("3-backends.cfg", fill(cfg, "backends.cfg.tpl", &[])?),
        ("example-haproxy.cfg", example(cfg, &stack(&detect("/").0))?),
        ("hpm.lua", fill(cfg, "hpm.lua.tpl", &[])?),
    ] {
        let path = Path::new(dir).join(name);
        std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

/// The blocks a merge would add. `socket` and tuning lines are left out: whoever asks writes the global section itself.
fn blocks(cfg: &Config, names: &[&str]) -> Result<Value, String> {
    let mut frontends = serde_json::Map::new();
    let mut to_panel = String::new();
    for name in names {
        let body = rules(cfg, name)?;
        let (body, last) = body.trim_end_matches('\n').rsplit_once('\n').ok_or("frontend-rules.cfg.tpl: only one line")?;
        frontends.insert(name.to_string(), block(&format!("RULES {name}"), body).into());
        to_panel = last.trim().into();
    }
    let backends = fill(cfg, "backends.cfg.tpl", &[])?;
    Ok(serde_json::json!({
        "global": block("GLOBAL", &format!("    lua-load {}", lua_path(cfg))),
        "backends": format!("{BEGIN} BACKENDS\n{}\n{END} BACKENDS", backends.trim_end_matches('\n')),
        "frontends": frontends,
        "to_panel": to_panel,
    }))
}

/// Puts a changed haproxy.cfg in place and says what is left to do.
fn change(cfg: &Config, text: &str) -> Result<(), String> {
    let old = install(cfg, text)?;
    println!("haproxy.cfg updated; the previous file is {old}\nApply it with: systemctl reload haproxy");
    Ok(())
}

/// `serverperimeter snippet …`; `args`: what follows that word. Returns the exit status.
pub fn command(cfg: &Config, args: &[String]) -> i32 {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let current = || std::fs::read_to_string(cfg.get("haproxy_cfg")).map_err(|e| format!("{}: {e}", cfg.get("haproxy_cfg")));
    let done = match words.as_slice() {
        ["render", dir] => render(cfg, dir),
        ["blocks", names @ ..] => blocks(cfg, names).map(|v| println!("{v}")),
        ["files"] => files(cfg, "/"),
        ["socket"] => current().map(|text| println!("{}", find_socket(&text).unwrap_or(""))),
        ["apply", only @ ..] => current().and_then(|text| {
            let (new, names) = merge(cfg, &text, only, &fill(cfg, "global.cfg.tpl", &[])?)?;
            println!("frontends: {}", names.join(", "));
            change(cfg, &new)
        }),
        ["remove"] => current().and_then(|text| change(cfg, &unmerge(&text)?)),
        _ => {
            eprintln!("{USAGE}");
            return 2;
        }
    };
    match done {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("serverperimeter snippet: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cfg() -> Config {
        Config::load(Path::new(env!("CARGO_MANIFEST_DIR")).join("..")).unwrap()
    }

    fn sample(socket: &str) -> String {
        format!("global\n    log 127.0.0.1 local2\n    {socket}\n    user haproxy\n\ndefaults\n    mode http\n    log global\n\nfrontend main\n    bind *:5000\n    log global\n    option httplog\n    http-request set-header X-Own 1\n\n    default_backend app\n\nbackend app\n    server app1 127.0.0.1:5001 check\n")
    }

    fn merged(cfg: &Config, text: &str, only: &[&str]) -> Result<(String, Vec<String>), String> {
        let global = fill_text(cfg, &template(cfg, "global.cfg.tpl").unwrap(), lua_tune("HAProxy version 3.2.1"), &[]).unwrap();
        merge(cfg, text, only, &global)
    }

    fn sockets(text: &str) -> Vec<&str> {
        text.lines().map(str::trim).filter(|l| l.starts_with("stats socket")).collect()
    }

    #[test]
    fn a_merge_is_taken_back_whole() {
        let c = cfg();
        let old = sample(&format!("stats socket {}", c.get("stats_socket")));
        let (new, names) = merged(&c, &old, &[]).unwrap();
        assert_eq!(names, ["main"]);
        let live = sockets(&new);
        assert!(live.len() == 1 && live[0].contains("level admin"), "one line for the path, ours: {live:?}");
        assert!(new.contains("\n    # serverperimeter-off: option httplog\n") && !new.contains("@LUA"));
        assert!(new.contains("tune.lua.bool-sample-conversion normal\n    # Loads"));
        let at = |s: &str| new.find(s).unwrap_or_else(|| panic!("{s}"));
        assert!(at("X-Own 1") < at("use_backend be_hpm") && at("use_backend be_hpm") < at("default_backend app"), "the way to the panel stands before the site's own");
        assert_eq!(unmerge(&new).unwrap(), old);
        // the panel's own additions go as well
        assert_eq!(unmerge(&format!("{new}\n# BEGIN HPM-URLGUARD-TABLES\nbackend st_url\n# END HPM-URLGUARD-TABLES\n")).unwrap(), old);
        assert!(merged(&c, &new, &[]).unwrap_err().contains("already contains"));
        assert_eq!(unmerge(&new.replace("# END SERVERPERIMETER BACKENDS\n", "")), Err("missing line: # END SERVERPERIMETER BACKENDS".into()));
        assert!(unmerge(&old).is_err());
    }

    #[test]
    fn sockets_of_the_administrator_stay() {
        let c = cfg();
        let own = "stats socket /run/own.sock mode 660 level admin";
        assert_eq!(sockets(&merged(&c, &sample(own), &[]).unwrap().0), [own]);
        assert_eq!(find_socket(&sample(own)), Some("/run/own.sock"));
        assert_eq!(sockets(&merged(&c, &sample("stats socket /run/readonly.sock"), &[]).unwrap().0).len(), 2);
    }

    #[test]
    fn which_frontends() {
        let c = cfg();
        let text = "global\ndefaults\n    mode tcp\nfrontend a\n    bind :1\nfrontend b\n    mode http\n    bind :2\nfrontend c\n    mode http\n    bind :3\n";
        assert_eq!(merged(&c, text, &[]).unwrap().1, ["b", "c"]);
        let (new, names) = merged(&c, text, &["c"]).unwrap();
        assert_eq!((names, unmerge(&new).unwrap().as_str()), (vec!["c".to_string()], text));
        assert_eq!(merged(&c, text, &["a", "c"]).unwrap_err(), "no HTTP frontend named: a");
        assert!(merged(&c, "global\nlisten x\n    bind :1\n", &[]).unwrap_err().contains("no HTTP frontend"));
        assert_eq!(merged(&c, "frontend a\n", &[]).unwrap_err(), "haproxy.cfg has no global section");
    }

    #[test]
    fn the_stack_of_a_server() {
        let d = json!({"haproxy": null, "web": {"layout": "cpanel"}, "ipv6": false, "ports": {"80": null, "443": null}, "listening": [22, 9443],
                       "vhosts": [{"listen": [{"addr": "192.0.2.5", "port": 80, "ssl": false}, {"addr": "127.0.0.1", "port": null, "ssl": true}]}]});
        let s = stack(&d);
        assert_eq!((s.http.as_deref(), s.https.as_deref(), s.tls, s.ipv6, s.user.as_str()), (Some("192.0.2.5:8080"), Some("192.0.2.5:8443"), true, false, "haproxy"));
        let full = json!({"listening": [9080, 8443, 10080, 18080, 28443], "web": {"layout": "native"}, "haproxy": null});
        assert!(free_ports(&full).unwrap_err().starts_with("none of these port pairs is free: 9080/9443, ") && stack(&full).http.is_none());
        let owns = json!({"haproxy": {"owns": [80], "user": "hap", "backends": {"80": ["10.0.0.1:81"]}}, "web": {}, "ipv6": true});
        assert_eq!(stack(&owns), Stack { user: "hap".into(), http: Some("10.0.0.1:81".into()), ..Stack::default() });
    }

    #[test]
    fn files_are_created_once() {
        let c = cfg();
        let root = std::env::temp_dir().join(format!("gw-snippet-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let r = root.to_str().unwrap();
        files(&c, r).unwrap();
        let ban = at(r, &format!("{}/ban.map", c.get("map_dir")));
        assert!(Path::new(&ban).exists() && Path::new(&at(r, &format!("{}/url_rl.map", c.get("map_dir")))).exists());
        assert!(!std::fs::read_to_string(at(r, &lua_path(&c))).unwrap().contains("@MAP_DIR@"));
        std::fs::write(&ban, "192.0.2.1 1\n").unwrap();
        files(&c, r).unwrap();
        assert_eq!(std::fs::read_to_string(&ban).unwrap(), "192.0.2.1 1\n");
        let _ = std::fs::remove_dir_all(root);
    }
}
