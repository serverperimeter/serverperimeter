//! What the server itself is doing: load, CPU, memory, disks, and the services a web server usually runs beside
//! (MySQL, Redis, OpenSearch), plus HAProxy's own counters.
//!
//! Every source is asked in parallel and gets one second; an answer is kept for five. A source that hangs is not
//! started a second time while the first attempt is still out.

use crate::haproxy::Socket;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const KEEP: Duration = Duration::from_secs(5);
const PATIENCE: Duration = Duration::from_secs(1);
const NAMES: [&str; 8] = ["load", "cpu", "mem", "disk", "mysql", "opensearch", "redis", "haproxy"];
#[cfg(not(target_os = "freebsd"))]
const REAL_FS: [&str; 9] = ["ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "reiserfs"];
const REDIS_CONFS: [&str; 2] = ["/etc/redis.conf", "/etc/redis/redis.conf"];
const OPENSEARCH: &str = "localhost:9200";
/// What a service leaves on the disk where it is installed. One that is neither found here nor answers is not shown;
/// one that is installed and does not answer is an error.
const TRACES: [(&str, &[&str]); 4] = [
    ("mysql", &["/usr/sbin/mysqld", "/usr/libexec/mysqld", "/usr/sbin/mariadbd", "/usr/libexec/mariadbd", "/usr/local/mysql", "/var/lib/mysql"]),
    ("opensearch", &["/usr/share/opensearch", "/etc/opensearch", "/usr/share/elasticsearch", "/etc/elasticsearch"]),
    ("redis", &["/usr/bin/redis-server", "/usr/sbin/redis-server", "/usr/local/bin/redis-server", "/usr/bin/valkey-server", "/etc/redis.conf", "/etc/redis/redis.conf"]),
    ("lsphp", &["/usr/local/lsws"]),
];

/// Has this service left its traces on the disk (whether it runs or not).
pub fn installed(name: &str) -> bool {
    TRACES.iter().any(|(n, traces)| *n == name && traces.iter().any(|p| std::path::Path::new(p).exists()))
}

type Answer = Result<Value, String>;

#[derive(Default)]
struct State {
    kept: HashMap<&'static str, (Instant, Answer)>,
    out: HashSet<&'static str>,
}

pub struct Sources {
    state: Mutex<State>,
    arrived: Condvar,
    cpu_before: Mutex<Option<(Instant, (u64, u64))>>,
    haproxy: PathBuf,
}

fn one(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

fn short(s: &str) -> String {
    s.trim().chars().take(200).collect()
}

fn load() -> Answer {
    let mut v = [0f64; 3];
    // SAFETY: `v` has room for the three values asked for.
    if unsafe { libc::getloadavg(v.as_mut_ptr(), 3) } != 3 {
        return Err("getloadavg".into());
    }
    Ok(json!(v.map(|x| (x * 100.0).round() / 100.0)))
}

/// (all ticks, idle ticks) since boot
#[cfg(not(target_os = "freebsd"))]
fn cpu_ticks() -> Result<(u64, u64), String> {
    let s = std::fs::read_to_string("/proc/stat").map_err(|e| e.to_string())?;
    let p: Vec<u64> = s.lines().next().unwrap_or("").split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
    if p.len() < 4 {
        return Err("/proc/stat".into());
    }
    Ok((p.iter().take(8).sum(), p[3] + p.get(4).copied().unwrap_or(0)))
}

/// (all ticks, idle ticks) since boot
#[cfg(target_os = "freebsd")]
fn cpu_ticks() -> Result<(u64, u64), String> {
    let p = crate::bsd::numbers("kern.cp_time")?;
    Ok((p.iter().sum(), *p.last().ok_or("kern.cp_time")?))
}

#[cfg(not(target_os = "freebsd"))]
fn memory() -> Answer {
    let s = std::fs::read_to_string("/proc/meminfo").map_err(|e| e.to_string())?;
    let mb: HashMap<&str, u64> = s.lines().filter_map(|l| l.split_once(':')).filter_map(|(k, v)| Some((k, v.split_whitespace().next()?.parse::<u64>().ok()? / 1024))).collect();
    let get = |k: &str| mb.get(k).copied();
    let total = get("MemTotal").ok_or("MemTotal")?;
    let avail = get("MemAvailable").or(get("MemFree")).unwrap_or(0);
    let (st, sf) = (get("SwapTotal").unwrap_or(0), get("SwapFree").unwrap_or(0));
    Ok(json!({"mem": {"total": total, "used": total.saturating_sub(avail), "avail": avail}, "swap": {"total": st, "used": st.saturating_sub(sf)}}))
}

#[cfg(target_os = "freebsd")]
fn memory() -> Answer {
    use crate::bsd::number;
    const MB: u64 = 1 << 20;
    let pages = |k: &str| number(&format!("vm.stats.vm.v_{k}_count"));
    // the file cache of ZFS is given back when a program needs the memory
    let cache = number("kstat.zfs.misc.arcstats.size").unwrap_or(0);
    let total = number("hw.physmem")?;
    let avail = ((pages("free")? + pages("inactive")? + pages("laundry").unwrap_or(0)) * number("vm.stats.vm.v_page_size")? + cache).min(total);
    let swap = run(&["swapinfo", "-k"], &[])?;
    let sum = |col: usize| swap.lines().skip(1).filter(|l| l.starts_with('/')).filter_map(|l| l.split_whitespace().nth(col)?.parse::<u64>().ok()).sum::<u64>() / 1024;
    Ok(json!({"mem": {"total": total / MB, "used": (total - avail) / MB, "avail": avail / MB}, "swap": {"total": sum(1), "used": sum(2)}}))
}

#[cfg(not(target_os = "freebsd"))]
fn disks() -> Answer {
    let mounts = std::fs::read_to_string("/proc/mounts").map_err(|e| e.to_string())?;
    let mut seen = HashSet::new();
    let mut out: Vec<(String, Value)> = Vec::new();
    for line in mounts.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() < 3 || !REAL_FS.contains(&p[2]) || !seen.insert(p[0]) {
            continue;
        }
        let mount = p[1].replace("\\040", " ");
        let Ok(c) = std::ffi::CString::new(mount.as_bytes()) else { continue };
        // SAFETY: `c` is a valid C string and `s` is a properly sized, zeroed out-parameter.
        let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
            return Err(format!("{mount}: {}", std::io::Error::last_os_error()));
        }
        let unit = s.f_frsize as f64;
        let (used, avail) = ((s.f_blocks - s.f_bfree) as f64 * unit, s.f_bavail as f64 * unit);
        if used + avail <= 0.0 {
            continue;
        }
        let gb = 1024f64.powi(3);
        out.push((mount.clone(), json!({"mount": mount, "used_pct": one(used * 100.0 / (used + avail)), "size_gb": one((used + avail) / gb), "free_gb": one(avail / gb)})));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Value::Array(out.into_iter().map(|x| x.1).collect()))
}

/// The file systems of one ZFS pool share its space: the pool is shown once.
#[cfg(target_os = "freebsd")]
fn disks() -> Answer {
    let mut seen = HashSet::new();
    let gb = |kb: f64| one(kb / 1024.0 / 1024.0);
    let out: Vec<Value> = run(&["df", "-k", "-t", "ufs,zfs"], &[])?
        .lines()
        .skip(1)
        .filter_map(|l| {
            let p: Vec<&str> = l.split_whitespace().collect();
            let (used, free) = (p.get(2)?.parse::<f64>().ok()?, p.get(3)?.parse::<f64>().ok()?);
            (used + free > 0.0 && seen.insert(p[0].split('/').next()?.to_string() + if p[0].starts_with('/') { p[0] } else { "" }))
                .then(|| json!({"mount": p[5..].join(" "), "used_pct": one(used * 100.0 / (used + free)), "size_gb": gb(used + free), "free_gb": gb(free)}))
        })
        .collect();
    Ok(out.into())
}

/// The home directory of the user this program runs as: the command-line clients read their credentials there.
pub(crate) fn home() -> String {
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    std::fs::read_to_string("/etc/passwd")
        .unwrap_or_default()
        .lines()
        .find_map(|l| {
            let p: Vec<&str> = l.split(':').collect();
            (p.len() > 5 && p[2].parse::<u32>().ok() == Some(uid)).then(|| p[5].to_string())
        })
        .unwrap_or_else(|| "/root".into())
}

fn run(argv: &[&str], env: &[(&str, &str)]) -> Result<String, String> {
    let out = Command::new("timeout").arg("1").args(argv).env("HOME", home()).envs(env.iter().copied()).stdin(std::process::Stdio::null()).output().map_err(|e| e.to_string())?;
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    if out.status.success() {
        return Ok(text(&out.stdout));
    }
    let said = [text(&out.stderr), text(&out.stdout)].into_iter().find(|s| !s.trim().is_empty());
    Err(short(&said.unwrap_or_else(|| match out.status.code() {
        Some(124) => "zaman aşımı (1 sn)".into(),
        Some(127) => format!("{}: komut yok", argv[0]),
        c => format!("çıkış kodu {}", c.unwrap_or(-1)),
    })))
}

fn mysql() -> Answer {
    let out = run(&["mysql", "-Nse", "SHOW GLOBAL STATUS WHERE Variable_name IN ('Threads_connected','Threads_running');SHOW GLOBAL VARIABLES LIKE 'max_connections'"], &[])?;
    let kv: HashMap<&str, &str> = out.lines().filter_map(|l| l.split_once('\t')).collect();
    let num = |k: &str| kv.get(k).and_then(|v| v.trim().parse::<i64>().ok());
    Ok(json!({"threads": num("Threads_connected").ok_or("Threads_connected")?, "max": num("max_connections").ok_or("max_connections")?, "running": num("Threads_running").unwrap_or(0)}))
}

/// One GET to a local HTTP service, read to the end; the body as JSON.
fn http_json(host: &str, path: &str) -> Result<Value, String> {
    use std::net::ToSocketAddrs;
    // "localhost" may name ::1 first while the service listens on 127.0.0.1 only: every address is tried
    let mut reached = Err("no address".to_string());
    for addr in host.to_socket_addrs().map_err(|e| e.to_string())? {
        reached = std::net::TcpStream::connect_timeout(&addr, PATIENCE).map_err(|e| e.to_string());
        if reached.is_ok() {
            break;
        }
    }
    let mut s = reached?;
    s.set_read_timeout(Some(PATIENCE)).and_then(|()| s.set_write_timeout(Some(PATIENCE))).map_err(|e| e.to_string())?;
    s.write_all(format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nAccept: application/json\r\n\r\n").as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text.split_once("\r\n\r\n").ok_or("no answer")?;
    if !head.lines().next().is_some_and(|l| l.split(' ').nth(1) == Some("200")) {
        return Err(short(head.lines().next().unwrap_or("")));
    }
    serde_json::from_str(body).map_err(|e| e.to_string())
}

fn opensearch() -> Answer {
    let nodes = http_json(OPENSEARCH, "/_cat/nodes?format=json&h=heap.percent,name")?;
    let health = http_json(OPENSEARCH, "/_cluster/health")?;
    let nodes = nodes.as_array().cloned().unwrap_or_default();
    let heap = nodes.iter().map(|n| n["heap.percent"].as_str().and_then(|s| s.parse::<i64>().ok()).or(n["heap.percent"].as_i64()).unwrap_or(0)).max();
    Ok(json!({"heap_pct": heap, "status": health["status"], "nodes": nodes.len()}))
}

/// (password, port, host) from the Redis configuration.
fn redis_conf(text: &str) -> (Option<String>, u16, String) {
    let (mut pw, mut port, mut host) = (None, 6379, "127.0.0.1".to_string());
    for line in text.lines() {
        let Some((k, v)) = line.trim_start().split_once(char::is_whitespace) else { continue };
        if k.starts_with('#') {
            continue;
        }
        let v = v.trim();
        match k.to_lowercase().as_str() {
            "requirepass" => {
                let quoted = v.len() >= 2 && (v.starts_with('"') && v.ends_with('"') || v.starts_with('\'') && v.ends_with('\''));
                pw = Some(if quoted { v[1..v.len() - 1].to_string() } else { v.to_string() });
            }
            "port" => port = v.parse().unwrap_or(port),
            "bind" => {
                let addrs: Vec<&str> = v.split_whitespace().map(|a| a.trim_start_matches('-')).collect();
                if !addrs.contains(&"127.0.0.1") && !addrs.is_empty() && !matches!(addrs[0], "*" | "0.0.0.0") {
                    host = addrs[0].to_string();
                }
            }
            _ => {}
        }
    }
    (pw, port, host)
}

/// (password, port, host) of the Redis on this server.
pub(crate) fn redis_access() -> Result<(Option<String>, u16, String), String> {
    let path = REDIS_CONFS.iter().find(|p| std::path::Path::new(p).exists()).unwrap_or(&REDIS_CONFS[0]);
    Ok(redis_conf(&std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?))
}

fn redis() -> Answer {
    let (pw, port, host) = redis_access()?;
    let port = port.to_string();
    let env: Vec<(&str, &str)> = pw.as_deref().map(|p| ("REDISCLI_AUTH", p)).into_iter().collect();
    let out = run(&["redis-cli", "-h", &host, "-p", &port, "INFO", "memory"], &env)?;
    let kv: HashMap<&str, &str> = out.lines().filter_map(|l| l.trim().split_once(':')).collect();
    let used: f64 = kv.get("used_memory").and_then(|v| v.parse().ok()).ok_or_else(|| if out.trim().is_empty() { "INFO memory boş döndü".to_string() } else { short(&out) })?;
    let max: f64 = kv.get("maxmemory").and_then(|v| v.parse().ok()).unwrap_or(0.0);
    let mb = 1024f64.powi(2);
    Ok(json!({"used_mb": one(used / mb), "max_mb": (max > 0.0).then(|| one(max / mb))}))
}

impl Sources {
    pub fn new(haproxy_socket: &str) -> Arc<Sources> {
        Arc::new(Sources { state: Mutex::default(), arrived: Condvar::new(), cpu_before: Mutex::default(), haproxy: haproxy_socket.into() })
    }

    /// CPU in use, in percent, since the previous look (a quarter of a second ago on the first one).
    fn cpu(&self) -> Answer {
        let mut before = self.cpu_before.lock().unwrap_or_else(|e| e.into_inner());
        let prev = match *before {
            Some((_, v)) => v,
            None => {
                let v = cpu_ticks()?;
                std::thread::sleep(Duration::from_millis(250));
                v
            }
        };
        let mut cur = cpu_ticks()?;
        if cur.0 == prev.0 {
            std::thread::sleep(Duration::from_millis(250));
            cur = cpu_ticks()?;
        }
        *before = Some((Instant::now(), cur));
        let (all, idle) = (cur.0.saturating_sub(prev.0) as f64, cur.1.saturating_sub(prev.1) as f64);
        Ok(json!(if all > 0.0 { one(100.0 * (all - idle) / all) } else { 0.0 }))
    }

    fn haproxy(&self) -> Answer {
        let out = Socket(self.haproxy.clone()).command("show info").map_err(|e| e.to_string())?;
        let kv: HashMap<&str, &str> = out.lines().filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim(), v.trim())).collect();
        if !kv.contains_key("CurrConns") {
            return Err(if out.trim().is_empty() { "show info boş döndü".into() } else { short(&out) });
        }
        let num = |k: &str| kv.get(k).filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())).and_then(|v| v.parse::<u64>().ok());
        Ok(json!({"cur_conns": num("CurrConns"), "rate": num("ConnRate"), "sess_rate": num("SessRate"), "maxconn": num("Maxconn"), "uptime_s": num("Uptime_sec")}))
    }

    fn ask(&self, name: &str) -> Answer {
        match name {
            "load" => load(),
            "cpu" => self.cpu(),
            "mem" => memory(),
            "disk" => disks(),
            "mysql" => mysql(),
            "opensearch" => opensearch(),
            "redis" => redis(),
            _ => self.haproxy(),
        }
    }

    fn gather(self: &Arc<Self>) -> HashMap<&'static str, Answer> {
        let start = Instant::now();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = HashMap::new();
        let mut wanted = Vec::new();
        for name in NAMES {
            if let Some((at, a)) = st.kept.get(name).filter(|k| k.0.elapsed() < KEEP) {
                let _ = at;
                out.insert(name, a.clone());
                continue;
            }
            if st.out.insert(name) {
                let me = self.clone();
                std::thread::spawn(move || {
                    let a = me.ask(name);
                    let mut st = me.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.kept.insert(name, (Instant::now(), a));
                    st.out.remove(name);
                    me.arrived.notify_all();
                });
            }
            wanted.push(name);
        }
        loop {
            wanted.retain(|name| match st.kept.get(name).filter(|k| k.0 >= start) {
                Some((_, a)) => {
                    out.insert(name, a.clone());
                    false
                }
                None => true,
            });
            let left = PATIENCE.saturating_sub(start.elapsed());
            if wanted.is_empty() || left.is_zero() {
                break;
            }
            st = self.arrived.wait_timeout(st, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        for name in wanted {
            let late: Answer = Err("zaman aşımı (1 sn)".into());
            // remembered, so the next looks within five seconds do not wait for it again
            if !st.kept.get(name).is_some_and(|k| k.1.is_ok() && k.0.elapsed() < KEEP) {
                st.kept.insert(name, (Instant::now(), late.clone()));
            }
            out.insert(name, late);
        }
        out
    }

    /// The answer for the screen. `php_workers`: how many PHP workers are running, counted elsewhere.
    pub fn info(self: &Arc<Self>, php_workers: u64) -> Value {
        let mut src = self.gather();
        let mut errors = serde_json::Map::new();
        let mut take = |name: &'static str| match src.remove(name) {
            Some(Ok(v)) => v,
            Some(Err(e)) => {
                errors.insert(name.into(), e.into());
                Value::Null
            }
            None => Value::Null,
        };
        let mut absent: Vec<&str> = Vec::new();
        let (load, cpu, mem, disk, mysql, opensearch, redis, haproxy) = (take("load"), take("cpu"), take("mem"), take("disk"), take("mysql"), take("opensearch"), take("redis"), take("haproxy"));
        for (name, traces) in TRACES {
            let answers = match name {
                "mysql" => !mysql.is_null(),
                "opensearch" => !opensearch.is_null(),
                "redis" => !redis.is_null(),
                _ => php_workers > 0,
            };
            if !answers && !traces.iter().any(|p| std::path::Path::new(p).exists()) {
                errors.remove(name);
                absent.push(name);
            }
        }
        json!({
            "load": load, "cpu_pct": cpu, "mem": mem.get("mem"), "swap": mem.get("swap"), "disk": disk, "mysql": mysql, "opensearch": opensearch,
            "redis": redis, "lsphp_total": php_workers, "haproxy": haproxy, "errors": errors, "absent": absent,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redis_settings() {
        assert_eq!(redis_conf(""), (None, 6379, "127.0.0.1".into()));
        assert_eq!(redis_conf("# requirepass no\nport 6380\nrequirepass \"s3 cret\"\nbind 10.0.0.5 -::1\n"), (Some("s3 cret".into()), 6380, "10.0.0.5".into()));
        assert_eq!(redis_conf("bind -::1 127.0.0.1\nRequirePass plain\n"), (Some("plain".into()), 6379, "127.0.0.1".into()));
        assert_eq!(redis_conf("bind * -::*\n").2, "127.0.0.1");
    }

    #[test]
    fn the_machine_answers_and_a_missing_service_is_an_error_not_a_failure() {
        let s = Sources::new("/nonexistent/haproxy.sock");
        let v = s.info(3);
        assert!(v["load"].as_array().is_some_and(|a| a.len() == 3) && v["cpu_pct"].is_number());
        assert!(v["mem"]["total"].as_u64().unwrap() > 0 && v["mem"]["used"].as_u64().unwrap() <= v["mem"]["total"].as_u64().unwrap());
        assert!(v["disk"].as_array().is_some_and(|d| d.iter().all(|x| x["used_pct"].as_f64().is_some_and(|p| (0.0..=100.0).contains(&p)))));
        assert_eq!((v["lsphp_total"].as_u64(), v["haproxy"].is_null(), v["errors"]["haproxy"].is_string()), (Some(3), true, true));
        for (name, traces) in TRACES {
            let (absent, installed) = (v["absent"].as_array().unwrap().iter().any(|a| a == name), traces.iter().any(|p| std::path::Path::new(p).exists()));
            assert!(!(absent && (installed || v["errors"].get(name).is_some() || !v[name].is_null())), "{name}: {v}");
        }
        let again = s.info(3);
        assert_eq!(again["mem"], v["mem"], "within five seconds the kept answer is given");
    }
}
